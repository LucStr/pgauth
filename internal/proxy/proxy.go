// Package proxy accepts Postgres connections whose password is a database token, logs in upstream as
// a temporary role carrying the token's rights, and splices bytes between the two.
package proxy

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgproto3"
	"github.com/jackc/pgx/v5/pgxpool"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"

	"github.com/LucStr/pgauth/internal/api"
	"github.com/LucStr/pgauth/internal/config"
	"github.com/LucStr/pgauth/internal/rbac"
	"github.com/LucStr/pgauth/internal/roles"
	"github.com/LucStr/pgauth/internal/token"
	"github.com/LucStr/pgauth/pkg/rar"
)

const handshakeTimeout = 30 * time.Second

// issuerTimeout bounds the issuer's dial and the table-group grants, which can queue behind locks.
const issuerTimeout = 15 * time.Second

type Server struct {
	cfg      *config.Config
	verifier *token.Verifier
	rbac     *rbac.Store
	tls      *tls.Config
	log      *slog.Logger
	tracer   trace.Tracer

	instances map[string]*instance
	cancels   sync.Map // uint32 client-facing pid -> *cancelTarget
	conns     sync.WaitGroup
	stopping  chan struct{}

	userMu    sync.Mutex
	userConns map[string]int

	selfTestRuns             metric.Int64Counter
	selfTestOK, selfTestTime metric.Int64Gauge
}

type instance struct {
	cfg   config.Instance
	ready atomic.Bool
	pool  *pgxpool.Pool
	roles *roles.Manager
	swept int
	check func(context.Context) (step string, err error)
}

type cancelTarget struct {
	secret   []byte
	upstream *pgconn.HijackedConn
}

func New(cfg *config.Config, verifier *token.Verifier, store *rbac.Store, tlsConfig *tls.Config, log *slog.Logger) *Server {
	s := &Server{
		cfg:       cfg,
		verifier:  verifier,
		rbac:      store,
		tls:       tlsConfig,
		log:       log,
		tracer:    otel.Tracer("github.com/LucStr/pgauth"),
		instances: map[string]*instance{},
		stopping:  make(chan struct{}),
		userConns: map[string]int{},
	}
	meter := otel.Meter("github.com/LucStr/pgauth")
	s.selfTestRuns, _ = meter.Int64Counter("pgauth.selftest.runs", metric.WithDescription("Temporary-role self-tests by result, pass or fail"))
	s.selfTestOK, _ = meter.Int64Gauge("pgauth.selftest.ok", metric.WithDescription("1 when the last temporary-role self-test passed, else 0"))
	s.selfTestTime, _ = meter.Int64Gauge("pgauth.selftest.time", metric.WithDescription("When the last temporary-role self-test finished"), metric.WithUnit("s"))
	for _, c := range cfg.Instances {
		in := &instance{cfg: c}
		in.check = func(ctx context.Context) (string, error) { return s.check(ctx, in) }
		s.instances[c.Name] = in
	}
	return s
}

// Start makes each instance ready once the issuer login, its owner lock, a sweep and a self-test
// pass; the self-test then repeats every selfTestInterval and gates readiness.
func (s *Server) Start(ctx context.Context) {
	for _, in := range s.instances {
		go s.watch(ctx, in)
	}
}

const (
	// failuresToUnready consecutive failed checks make a ready instance not ready.
	failuresToUnready = 3
	maxRetryWait      = 5 * time.Second
	selfTestTimeout   = time.Minute
)

// watch checks in until ctx ends: not ready until the first pass, then not ready only after
// failuresToUnready failures in a row, retried a second apart; one pass makes it ready again.
// Not ready is logged again whenever the failed step or its error changes.
func (s *Server) watch(ctx context.Context, in *instance) {
	interval := time.Duration(s.cfg.SelfTestInterval)
	fails, logged := 0, ""
	roleName := regexp.MustCompile(regexp.QuoteMeta(s.cfg.RolePrefix+"_selftest_") + `[a-z2-7]+`)
	for wait := time.Second; ; {
		step, err := in.check(ctx)
		if ctx.Err() != nil {
			return
		}
		s.recordSelfTest(ctx, in.cfg.Name, err)
		next := interval
		switch {
		case err == nil:
			fails, wait = 0, time.Second
			in.ready.Store(true)
			if logged != "ready" {
				logged = "ready"
				s.log.Info("instance ready", "instance", in.cfg.Name, "groups", s.selfTestGroups(in.cfg), "swept", in.swept, "pod", in.roles.Nonce())
			}
		case in.ready.Load() && fails+1 < failuresToUnready:
			fails, next = fails+1, time.Second
		default:
			fails++
			in.ready.Store(false)
			if key := "not ready: " + step + ": " + roleName.ReplaceAllString(err.Error(), ""); logged != key {
				logged = key
				s.log.Warn("instance not ready", "instance", in.cfg.Name, "step", step, "error", err, "failures", fails)
			}
			next, wait = min(wait, interval), min(2*wait, maxRetryWait)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(next):
		}
	}
}

// check starts the instance on first use, then proves a temporary role in every group can log in to
// every served database; it returns the failed step.
func (s *Server) check(ctx context.Context, in *instance) (string, error) {
	if in.roles == nil {
		if step, err := s.startInstance(ctx, in); err != nil {
			return step, err
		}
	}
	ctx, cancel := context.WithTimeout(ctx, selfTestTimeout)
	defer cancel()
	if err := in.pool.Ping(ctx); err != nil {
		return "issuer login", err
	}
	err := in.roles.SelfTest(ctx, s.selfTestGroups(in.cfg), func(role, password string) error {
		for _, db := range in.cfg.Databases {
			cfg, err := pgconn.ParseConfig(in.cfg.ConnString(role, password, db))
			if err != nil {
				return err
			}
			guard(cfg, in.cfg)
			pc, err := pgconn.ConnectConfig(ctx, cfg)
			if err != nil {
				return fmt.Errorf("database %s: %w", db, err)
			}
			_ = pc.Close(ctx)
		}
		return nil
	})
	if se := (*roles.StepError)(nil); errors.As(err, &se) {
		return "self-test: " + se.Step, se.Err
	}
	return "self-test", err
}

// selfTestGroups are every group a temporary role on in can join, table groups aside.
func (s *Server) selfTestGroups(in config.Instance) []string {
	var groups []string
	for _, db := range in.Databases {
		groups = append(groups, s.cfg.GroupRole("read", db), s.cfg.GroupRole("write", db))
	}
	if in.StatsRole != "" {
		groups = append(groups, in.StatsRole)
	}
	return groups
}

func (s *Server) recordSelfTest(ctx context.Context, instance string, err error) {
	ok, result := int64(0), "fail"
	if err == nil {
		ok, result = 1, "pass"
	}
	at := metric.WithAttributes(attribute.String("pgauth.instance", instance))
	s.selfTestRuns.Add(ctx, 1, at, metric.WithAttributes(attribute.String("result", result)))
	s.selfTestOK.Record(ctx, ok, at)
	s.selfTestTime.Record(ctx, time.Now().Unix(), at)
}

func (s *Server) startInstance(ctx context.Context, in *instance) (string, error) {
	creds, err := in.cfg.Credentials()
	if err != nil {
		return "issuer credentials", err
	}
	poolCfg, err := pgxpool.ParseConfig(in.cfg.ConnString(creds.Username, creds.Password, in.cfg.AdminDatabase))
	if err != nil {
		return "issuer credentials", err
	}
	guard(&poolCfg.ConnConfig.Config, in.cfg)
	poolCfg.MaxConns = 8
	pool, err := pgxpool.NewWithConfig(ctx, poolCfg)
	if err != nil {
		return "issuer login", err
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return "issuer login", err
	}
	mgr := roles.NewManager(pool, roles.Options{
		TempGroup: s.cfg.TempGroup, Prefix: s.cfg.RolePrefix, ConnectionLimit: s.cfg.RoleConnectionLimit,
		MaxConnectionAge: time.Duration(s.cfg.MaxConnectionAge), Log: s.log.With("instance", in.cfg.Name),
	})
	if err := mgr.Start(ctx); err != nil {
		pool.Close()
		return "owner lock", err
	}
	removed, err := mgr.Sweep(ctx)
	if err != nil {
		mgr.Stop()
		pool.Close()
		return "sweep", err
	}
	go mgr.Run(ctx, time.Duration(s.cfg.SweepInterval))
	in.pool, in.roles, in.swept = pool, mgr, removed
	return "", nil
}

// Ready reports whether the issuer's keys and a valid set of access rules are loaded and every
// instance passed its last self-test and accepts the issuer login.
func (s *Server) Ready(ctx context.Context) error {
	if !s.verifier.Ready() {
		return errors.New("oidc keys not loaded")
	}
	if st := s.rbac.Status(); !st.Loaded {
		if st.Rejected != nil {
			return fmt.Errorf("no valid access rules loaded: %w", st.Rejected)
		}
		return errors.New("access rules not loaded")
	}
	for name, in := range s.instances {
		if !in.ready.Load() {
			return fmt.Errorf("instance %s not ready", name)
		}
		if err := in.pool.Ping(ctx); err != nil {
			return fmt.Errorf("instance %s: %w", name, err)
		}
	}
	return nil
}

// Serve accepts connections until ctx ends, then closes the open ones so their roles are dropped.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	go func() {
		<-ctx.Done()
		close(s.stopping)
		ln.Close()
	}()
	defer s.conns.Wait()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		s.conns.Add(1)
		go func() {
			defer s.conns.Done()
			s.handle(conn)
		}()
	}
}

func (s *Server) handle(raw net.Conn) {
	conn := raw
	defer func() { conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(handshakeTimeout))
	backend := pgproto3.NewBackend(conn, conn)
	backend.SetMaxBodyLen(maxAuthMessage)

	for range 3 {
		msg, err := backend.ReceiveStartupMessage()
		if err != nil {
			return
		}
		switch msg := msg.(type) {
		case *pgproto3.SSLRequest:
			if conn != raw {
				return
			}
			if _, err := conn.Write([]byte{'S'}); err != nil {
				return
			}
			tlsConn := tls.Server(conn, s.tls)
			if err := tlsConn.Handshake(); err != nil {
				return
			}
			conn = tlsConn
			backend = pgproto3.NewBackend(conn, conn)
			backend.SetMaxBodyLen(maxAuthMessage)
		case *pgproto3.GSSEncRequest:
			if _, err := conn.Write([]byte{'N'}); err != nil {
				return
			}
		case *pgproto3.CancelRequest:
			s.cancel(msg)
			return
		case *pgproto3.StartupMessage:
			if conn == raw {
				fail(backend, "28000", "pgauth requires TLS: connect with sslmode=require or stricter")
				return
			}
			s.connect(conn, backend, msg)
			return
		}
	}
}

// attempt collects what one connection attempt logs and records on its span.
type attempt struct {
	sub, user, clientID, instance, db, role string
	groups, bindings                        []string
	granted, level                          string
	tables                                  []string
}

func (s *Server) connect(conn net.Conn, backend *pgproto3.Backend, startup *pgproto3.StartupMessage) {
	start := time.Now()
	ctx, span := s.tracer.Start(context.Background(), "pgauth.connect", trace.WithSpanKind(trace.SpanKindServer))
	var a attempt
	finish := func(decision, reason string) {
		d := time.Since(start)
		span.SetAttributes(
			attribute.String("pgauth.sub", a.sub),
			attribute.String("pgauth.user", a.user),
			attribute.StringSlice("pgauth.groups", a.groups),
			attribute.String("pgauth.client_id", a.clientID),
			attribute.String("pgauth.instance", a.instance),
			attribute.String("db.namespace", a.db),
			attribute.StringSlice("pgauth.bindings", a.bindings),
			attribute.String("pgauth.granted", a.granted),
			attribute.String("pgauth.level", a.level),
			attribute.StringSlice("pgauth.tables", a.tables),
			attribute.String("pgauth.decision", decision),
			attribute.String("pgauth.reason", reason),
			attribute.String("pgauth.role", a.role),
		)
		if decision != "allow" {
			span.SetStatus(codes.Error, reason)
		}
		span.End()
		s.log.InfoContext(ctx, "connect", "sub", a.sub, "user", a.user, "groups", a.groups, "client_id", a.clientID,
			"instance", a.instance, "db", a.db, "bindings", a.bindings, "granted", a.granted, "level", a.level,
			"tables", a.tables, "decision", decision, "reason", reason, "role", a.role, "duration_ms", d.Milliseconds())
	}

	var dbOK bool
	a.instance, a.db, dbOK = strings.Cut(startup.Parameters["database"], "/")
	if !dbOK {
		a.instance, a.db = "", startup.Parameters["database"]
		finish("deny", "database must be <instance>/<db>")
		fail(backend, "3D000", `pgauth: database must be "<instance>/<db>"`)
		return
	}

	backend.Send(&pgproto3.AuthenticationCleartextPassword{})
	if err := backend.Flush(); err != nil {
		finish("deny", "client went away")
		return
	}
	if err := backend.SetAuthType(pgproto3.AuthTypeCleartextPassword); err != nil {
		finish("deny", err.Error())
		return
	}
	msg, err := backend.Receive()
	if err != nil {
		finish("deny", "no password")
		return
	}
	pw, ok := msg.(*pgproto3.PasswordMessage)
	if !ok {
		finish("deny", "no password")
		fail(backend, "28000", "pgauth: expected a password message")
		return
	}

	claims, err := s.verifier.Verify(ctx, pw.Password)
	if err != nil {
		finish("deny", err.Error())
		fail(backend, "28P01", "pgauth: "+err.Error())
		return
	}
	a.sub, a.user, a.groups, a.clientID = claims.Subject, claims.Username, claims.Groups, claims.ClientID

	in, d, reason := s.authorize(claims, a.instance, a.db)
	a.bindings, a.granted, a.level = d.bindings, d.granted.String(), d.level.String()
	for _, t := range d.tables {
		a.tables = append(a.tables, t.String())
	}
	if reason != "" {
		finish("deny", reason)
		fail(backend, "28000", "pgauth: "+reason)
		return
	}
	if len(d.tables) > 0 {
		groups, err := s.tableGroups(ctx, in, a.db, d.tables)
		if err != nil {
			finish("error", err.Error())
			fail(backend, "28000", "pgauth: could not prepare the table grants: "+err.Error())
			return
		}
		d.groupRoles = append(groups, d.groupRoles...)
	}

	if !s.admit(claims.Subject) {
		reason := fmt.Sprintf("too many connections for %s (limit %d)", claims.Username, s.cfg.MaxConnectionsPerUser)
		finish("deny", reason)
		fail(backend, "53300", "pgauth: "+reason)
		return
	}
	defer s.leave(claims.Subject)

	spec := roles.Spec{
		Subject: claims.Subject, Username: claims.Username, ClientID: claims.ClientID, Expiry: claims.Expiry,
		Roles: append([]string{a.instance + "/" + a.db + ":" + d.level.String()}, d.groupRoles...), Groups: d.groupRoles,
	}
	var upstream *pgconn.HijackedConn
	role, err := in.roles.Acquire(ctx, spec, func(role, password string) error {
		up, err := s.dial(ctx, in.cfg, role, password, a.db, startup.Parameters)
		upstream = up
		return err
	})
	a.role = role
	if err != nil {
		finish("error", err.Error())
		fail(backend, "08006", "pgauth: could not open the upstream connection")
		return
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		in.roles.Release(ctx, role)
	}()
	defer upstream.Conn.Close()

	clientPID, err := s.greet(backend, startup, upstream)
	if err != nil {
		finish("error", "client went away")
		return
	}
	defer s.cancels.Delete(clientPID)
	finish("allow", "")

	_ = conn.SetDeadline(time.Time{})
	maxAge := time.Duration(s.cfg.MaxConnectionAge)
	if len(d.tables) > 0 && !claims.Expiry.IsZero() {
		maxAge = min(maxAge, time.Until(claims.Expiry))
	}
	spliced := time.Now()
	in2up, up2in, reason := splice(conn, upstream.Conn, maxAge, s.stopping)
	s.log.InfoContext(ctx, "disconnect", "sub", a.sub, "user", a.user, "client_id", a.clientID, "instance", a.instance, "db", a.db,
		"role", a.role, "reason", reason, "duration_ms", time.Since(spliced).Milliseconds(), "bytes_in", in2up, "bytes_out", up2in)
}

type decision struct {
	bindings []string
	granted  rbac.Level // from the bindings alone
	level    rbac.Level // the highest the connection reaches after every level
	// tables are the table grants beyond what groupRoles give on the whole database.
	tables     []rbac.TableGrant
	groupRoles []string
}

// authorize decides the access on instance/db from the role bindings narrowed by the token's
// authorization details, or returns a reason to deny.
func (s *Server) authorize(claims token.Claims, instName, db string) (*instance, decision, string) {
	var d decision
	in, ok := s.instances[instName]
	if !ok {
		return nil, d, fmt.Sprintf("unknown instance %q", instName)
	}
	if !in.cfg.Serves(db) {
		return nil, d, fmt.Sprintf("database %s/%s is not served", instName, db)
	}
	if !in.ready.Load() {
		return nil, d, fmt.Sprintf("instance %s is not ready", instName)
	}
	policy := s.rbac.Policy()
	if policy == nil {
		return nil, d, "access rules are not loaded"
	}
	who := rbac.Who{User: claims.Username, Groups: claims.Groups, FoldUser: s.cfg.OIDC.FoldUsername()}
	bindings, matched := policy.Rows(who, instName, db)
	d.bindings, d.granted = matched, rbac.Granted(bindings, instName, db)
	if len(matched) == 0 {
		return nil, d, denial(instName, db, claims.Username, s.cfg.AccessHelp)
	}
	access, err := rbac.Effective([][]rar.Row{bindings, claims.Details}, instName, db)
	if err != nil {
		return nil, d, err.Error()
	}
	d.level, d.tables = access.Max(), access.Tables
	if access.Level >= rbac.Read {
		d.groupRoles = []string{s.cfg.GroupRole("read", db)}
		if access.Level == rbac.Write {
			d.groupRoles = append(d.groupRoles, s.cfg.GroupRole("write", db))
		}
		if in.cfg.StatsRole != "" {
			d.groupRoles = append(d.groupRoles, in.cfg.StatsRole)
		}
	}
	return in, d, ""
}

// tableGroups ensures the table group of every grant, connected as the issuer to db.
func (s *Server) tableGroups(ctx context.Context, in *instance, db string, tables []rbac.TableGrant) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, issuerTimeout)
	defer cancel()
	conn, err := s.issuerConn(ctx, in.cfg, db)
	if err != nil {
		return nil, err
	}
	defer conn.Close(context.Background())
	groups := make([]string, 0, len(tables))
	for _, t := range tables {
		level := "read"
		if t.Verb != "select" {
			level = "write"
		}
		g, err := in.roles.TableGroup(ctx, conn, db, s.cfg.GroupRole(level, db), t)
		if err != nil {
			return nil, err
		}
		groups = append(groups, g)
	}
	return groups, nil
}

// issuerConn connects the issuer login to db on in.
func (s *Server) issuerConn(ctx context.Context, in config.Instance, db string) (*pgx.Conn, error) {
	creds, err := in.Credentials()
	if err != nil {
		return nil, err
	}
	cfg, err := pgx.ParseConfig(in.ConnString(creds.Username, creds.Password, db))
	if err != nil {
		return nil, err
	}
	guard(&cfg.Config, in)
	ctx, cancel := context.WithTimeout(ctx, issuerTimeout)
	defer cancel()
	return pgx.ConnectConfig(ctx, cfg)
}

// Tables lists the tables of instance/db the read group can select, with their estimated rows; partitioned tables sum their
// partitions, and a table never analyzed falls back to the live-tuple count.
func (s *Server) Tables(ctx context.Context, instance, db string) ([]api.Table, error) {
	in, ok := s.instances[instance]
	if !ok || !in.cfg.Serves(db) {
		return nil, fmt.Errorf("database %s/%s is not served", instance, db)
	}
	ctx, cancel := context.WithTimeout(ctx, issuerTimeout)
	defer cancel()
	conn, err := s.issuerConn(ctx, in.cfg, db)
	if err != nil {
		return nil, err
	}
	defer conn.Close(context.Background())
	rows, err := conn.Query(ctx, `
		WITH est AS (
			SELECT c.oid, CASE WHEN c.reltuples >= 0 THEN c.reltuples ELSE coalesce(st.n_live_tup, 0) END AS n
			FROM pg_class c LEFT JOIN pg_stat_all_tables st ON st.relid = c.oid
			WHERE c.relkind = 'r')
		SELECT n.nspname, c.relname,
			CASE WHEN c.relkind = 'p'
				THEN (SELECT coalesce(sum(e.n), 0) FROM pg_partition_tree(c.oid) t JOIN est e ON e.oid = t.relid WHERE t.isleaf)
				ELSE (SELECT e.n FROM est e WHERE e.oid = c.oid) END::bigint
		FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE c.relkind IN ('r', 'p') AND NOT c.relispartition
			AND n.nspname <> 'information_schema' AND NOT starts_with(n.nspname, 'pg_')
			AND has_schema_privilege($1, n.oid, 'USAGE') AND has_table_privilege($1, c.oid, 'SELECT')
		ORDER BY 1, 2`, s.cfg.GroupRole("read", db))
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[api.Table])
}

// denial is the one-line reason a holder without a binding is refused, with where to ask for access.
func denial(instance, db, user, help string) string {
	msg := fmt.Sprintf("no access to %s/%s for %s: no binding grants it.", instance, db, user)
	if help = strings.Join(strings.Fields(help), " "); help != "" {
		msg += " " + help
	}
	return msg
}

func (s *Server) dial(ctx context.Context, in config.Instance, role, password, db string, params map[string]string) (*pgconn.HijackedConn, error) {
	cfg, err := pgconn.ParseConfig(in.ConnString(role, password, db))
	if err != nil {
		return nil, err
	}
	cfg.MinProtocolVersion, cfg.MaxProtocolVersion = "3.0", "3.0"
	guard(cfg, in)
	for k, v := range params {
		if k == "user" || k == "database" || k == "replication" || strings.HasPrefix(k, "_pq_.") {
			continue
		}
		cfg.RuntimeParams[k] = v
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	pc, err := pgconn.ConnectConfig(ctx, cfg)
	if err != nil {
		return nil, err
	}
	if err := pc.SyncConn(ctx); err != nil {
		pc.Close(ctx)
		return nil, err
	}
	return pc.Hijack()
}

// guard makes connections of cfg refuse every upstream password method but SCRAM when in requires it.
func guard(cfg *pgconn.Config, in config.Instance) {
	if !in.ScramOnly() {
		return
	}
	cfg.BuildFrontend = func(r io.Reader, w io.Writer) *pgproto3.Frontend {
		return pgproto3.NewFrontend(&scramGuard{r: r}, w)
	}
}

// admit counts one more connection for subject unless that would pass MaxConnectionsPerUser.
func (s *Server) admit(subject string) bool {
	s.userMu.Lock()
	defer s.userMu.Unlock()
	if s.userConns[subject] >= s.cfg.MaxConnectionsPerUser {
		return false
	}
	s.userConns[subject]++
	return true
}

func (s *Server) leave(subject string) {
	s.userMu.Lock()
	defer s.userMu.Unlock()
	if s.userConns[subject]--; s.userConns[subject] <= 0 {
		delete(s.userConns, subject)
	}
}

// greet finishes the client's startup as if it had logged in directly, with a cancel key of pgauth's own.
func (s *Server) greet(backend *pgproto3.Backend, startup *pgproto3.StartupMessage, up *pgconn.HijackedConn) (uint32, error) {
	var unknown []string
	for k := range startup.Parameters {
		if strings.HasPrefix(k, "_pq_.") {
			unknown = append(unknown, k)
		}
	}
	if startup.ProtocolVersion != pgproto3.ProtocolVersion30 || len(unknown) > 0 {
		backend.Send(&pgproto3.NegotiateProtocolVersion{NewestMinorProtocol: 0, UnrecognizedOptions: unknown})
	}
	backend.Send(&pgproto3.AuthenticationOk{})
	for k, v := range up.ParameterStatuses {
		backend.Send(&pgproto3.ParameterStatus{Name: k, Value: v})
	}
	key := make([]byte, 8)
	_, _ = rand.Read(key)
	pid := binary.BigEndian.Uint32(key[:4]) &^ (1 << 31)
	for {
		if _, loaded := s.cancels.LoadOrStore(pid, &cancelTarget{secret: key[4:], upstream: up}); !loaded {
			break
		}
		pid++
	}
	backend.Send(&pgproto3.BackendKeyData{ProcessID: pid, SecretKey: key[4:]})
	backend.Send(&pgproto3.ReadyForQuery{TxStatus: up.TxStatus})
	if err := backend.Flush(); err != nil {
		s.cancels.Delete(pid)
		return 0, err
	}
	return pid, nil
}

// cancel forwards a cancel request to the upstream backend it was issued for.
func (s *Server) cancel(req *pgproto3.CancelRequest) {
	v, ok := s.cancels.Load(req.ProcessID)
	if !ok {
		return
	}
	t := v.(*cancelTarget)
	if subtle.ConstantTimeCompare(t.secret, req.SecretKey) != 1 {
		return
	}
	cfg := t.upstream.Config
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", net.JoinHostPort(cfg.Host, fmt.Sprint(cfg.Port)))
	if err != nil {
		s.log.Warn("cancel request", "error", err)
		return
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if t.upstream.TLSConfig != nil {
		buf, _ := (&pgproto3.SSLRequest{}).Encode(nil)
		if _, err := conn.Write(buf); err != nil {
			return
		}
		resp := make([]byte, 1)
		if _, err := io.ReadFull(conn, resp); err != nil || resp[0] != 'S' {
			return
		}
		tlsConn := tls.Client(conn, t.upstream.TLSConfig)
		defer tlsConn.Close()
		conn = tlsConn
	}
	buf, _ := (&pgproto3.CancelRequest{ProcessID: t.upstream.PID, SecretKey: t.upstream.SecretKey}).Encode(nil)
	_, _ = conn.Write(buf)
}

// splice copies bytes both ways until either side closes, maxAge passes or stop closes, and says
// how many bytes went each way and why it ended.
func splice(client, upstream net.Conn, maxAge time.Duration, stop <-chan struct{}) (in, out int64, reason string) {
	done := make(chan string, 2)
	go func() {
		in, _ = io.Copy(upstream, client)
		done <- "client closed"
	}()
	go func() {
		out, _ = io.Copy(client, upstream)
		done <- "upstream closed"
	}()
	timer := time.NewTimer(maxAge)
	defer timer.Stop()
	pending := 2
	select {
	case reason = <-done:
		pending--
	case <-timer.C:
		reason = "maxConnectionAge"
	case <-stop:
		reason = "shutdown"
	}
	client.Close()
	upstream.Close()
	for ; pending > 0; pending-- {
		<-done
	}
	return in, out, reason
}

func fail(backend *pgproto3.Backend, code, msg string) {
	backend.Send(&pgproto3.ErrorResponse{Severity: "FATAL", SeverityUnlocalized: "FATAL", Code: code, Message: msg})
	_ = backend.Flush()
}
