package roles

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/testcontainers/testcontainers-go"
	tcpostgres "github.com/testcontainers/testcontainers-go/modules/postgres"
)

var testDSN string

func TestMain(m *testing.M) {
	ctx := context.Background()
	pg, err := tcpostgres.Run(ctx, "postgres:18",
		tcpostgres.WithUsername("postgres"), tcpostgres.WithPassword("postgres"), tcpostgres.BasicWaitStrategies())
	if err != nil {
		fmt.Fprintln(os.Stderr, "start postgres:", err)
		os.Exit(1)
	}
	code := func() int {
		defer testcontainers.TerminateContainer(pg)
		dsn, err := pg.ConnectionString(ctx, "sslmode=disable")
		if err != nil {
			fmt.Fprintln(os.Stderr, "dsn:", err)
			return 1
		}
		conn, err := pgx.Connect(ctx, dsn)
		if err != nil {
			fmt.Fprintln(os.Stderr, "connect:", err)
			return 1
		}
		if _, err := conn.Exec(ctx, `CREATE ROLE pgauth_temp NOLOGIN`); err != nil {
			fmt.Fprintln(os.Stderr, "setup:", err)
			conn.Close(ctx)
			return 1
		}
		conn.Close(ctx)
		testDSN = dsn
		return m.Run()
	}()
	os.Exit(code)
}

func newTestPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	pool, err := pgxpool.New(context.Background(), testDSN)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return pool
}

func terminateOwner(t *testing.T, ctx context.Context, m *Manager) {
	t.Helper()
	admin, err := pgx.Connect(ctx, testDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close(ctx)
	pid := m.ownerConn.Conn().PgConn().PID()
	if _, err := admin.Exec(ctx, "SELECT pg_terminate_backend($1)", pid); err != nil {
		t.Fatal(err)
	}
	// Wait until the backend is gone so the advisory lock is free before the caller proceeds.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		var exists bool
		if err := admin.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE pid = $1)", pid).Scan(&exists); err != nil {
			t.Fatal(err)
		}
		if !exists {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("backend %d did not terminate", pid)
}

func TestEnsureOwnerLock(t *testing.T) {
	ctx := context.Background()
	discard := slog.New(slog.NewTextHandler(io.Discard, nil))

	tests := []struct {
		name     string
		holdLock bool
	}{
		{name: "reacquires immediately when lock is free", holdLock: false},
		{name: "retries without panicking while lock is held", holdLock: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pool := newTestPool(t)
			mgr := NewManager(pool, Options{TempGroup: "pgauth_temp", Prefix: "pgauth_", Log: discard})
			if err := mgr.Start(ctx); err != nil {
				t.Fatal(err)
			}
			defer mgr.Stop()

			terminateOwner(t, ctx, mgr)

			var holder *pgx.Conn
			if tt.holdLock {
				var err error
				holder, err = pgx.Connect(ctx, testDSN)
				if err != nil {
					t.Fatal(err)
				}
				defer holder.Close(ctx)
				class, key := OwnerLock(mgr.Nonce())
				if _, err := holder.Exec(ctx, "SELECT pg_advisory_lock($1, $2)", class, key); err != nil {
					t.Fatal(err)
				}
				// First call hits the broken ownerConn; second call hits ownerConn == nil (previously panicked).
				for attempt := range 2 {
					err := mgr.ensureOwnerLock(ctx)
					if err == nil {
						t.Fatalf("attempt %d: expected error while lock is held", attempt)
					}
					if strings.Contains(err.Error(), "<nil>") {
						t.Fatalf("attempt %d: unexpected <nil> in error: %v", attempt, err)
					}
					if mgr.ownerConn != nil {
						t.Fatalf("attempt %d: ownerConn must be nil after failed relock", attempt)
					}
				}
				if err := holder.Close(ctx); err != nil {
					t.Fatal(err)
				}
			}

			// Postgres frees a closed session's advisory locks after Close returns.
			err := mgr.ensureOwnerLock(ctx)
			for deadline := time.Now().Add(2 * time.Second); err != nil && time.Now().Before(deadline); err = mgr.ensureOwnerLock(ctx) {
				time.Sleep(10 * time.Millisecond)
			}
			if err != nil {
				t.Fatalf("expected relock to succeed: %v", err)
			}
			if mgr.ownerConn == nil {
				t.Fatal("ownerConn is nil after successful relock")
			}
			alive, err := mgr.ownerAlive(ctx, mgr.Nonce())
			if err != nil || !alive {
				t.Fatalf("ownerAlive = (%v, %v), want (true, nil)", alive, err)
			}
		})
	}
}

func TestRunRecoversAfterRelockFailure(t *testing.T) {
	ctx := context.Background()
	discard := slog.New(slog.NewTextHandler(io.Discard, nil))
	pool := newTestPool(t)

	mgr := NewManager(pool, Options{TempGroup: "pgauth_temp", Prefix: "pgauth_", Log: discard})
	if err := mgr.Start(ctx); err != nil {
		t.Fatal(err)
	}

	terminateOwner(t, ctx, mgr)

	holder, err := pgx.Connect(ctx, testDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Close(ctx)
	class, key := OwnerLock(mgr.Nonce())
	if _, err := holder.Exec(ctx, "SELECT pg_advisory_lock($1, $2)", class, key); err != nil {
		t.Fatal(err)
	}

	if _, err := pool.Exec(ctx, `CREATE ROLE pgauth_orphan_test LOGIN IN ROLE pgauth_temp`); err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = pool.Exec(ctx, `DROP ROLE IF EXISTS pgauth_orphan_test`) }()

	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		mgr.Run(runCtx, 25*time.Millisecond)
	}()

	// Let several sweep ticks fail while the lock is held to prove Run does not panic.
	time.Sleep(100 * time.Millisecond)

	if err := holder.Close(ctx); err != nil {
		t.Fatal(err)
	}

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		var exists bool
		if err := pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'pgauth_orphan_test')`).Scan(&exists); err != nil {
			t.Fatal(err)
		}
		if !exists {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	var exists bool
	if err := pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'pgauth_orphan_test')`).Scan(&exists); err != nil {
		t.Fatal(err)
	}
	if exists {
		t.Fatal("orphan role was not swept after relock recovered")
	}

	cancel()
	<-done

	alive, err := mgr.ownerAlive(ctx, mgr.Nonce())
	if err != nil || alive {
		t.Fatalf("ownerAlive after Run exit = (%v, %v), want (false, nil)", alive, err)
	}
}
