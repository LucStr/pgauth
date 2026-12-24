package rbac

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// level is what the bindings alone give who on instance/db.
func (p *Policy) level(who Who, instance, db string) (Level, []string) {
	rows, matched := p.Rows(who, instance, db)
	return Granted(rows, instance, db), matched
}

var instances = Instances{"cloudsql-main": {"order", "assignment"}}

const header = "apiVersion: pgauth.dev/v1alpha1\n"

func TestLint(t *testing.T) {
	tests := []struct {
		name      string
		yaml      string
		instances Instances
		want      []string // each a substring of one error, in order; empty = valid
		warn      []string
	}{
		{"valid role, bindings to built-in and generated roles", header + `kind: PgRole
metadata: {name: analyst}
spec:
  rows:
    - {identifier: cloudsql-main/order/*, actions: [read]}
    - {identifier: cloudsql-main/assignment/*, actions: [read]}
---
` + header + `kind: PgRoleBinding
metadata: {name: analysts}
spec:
  roleRef: {kind: PgRole, name: analyst}
  subjects: [{kind: Group, name: analysts}]
---
` + header + `kind: PgRoleBinding
metadata: {name: admins}
spec:
  roleRef: {kind: PgRole, name: pg-admin}
  subjects: [{kind: Group, name: postgres-admins}, {kind: User, name: mari@example.com}]
---
` + header + `kind: PgRoleBinding
metadata: {name: mari-order}
spec:
  roleRef: {kind: PgRole, name: cloudsql-main.order.read}
  subjects: [{kind: User, name: mari@example.com}]
`, instances, nil, nil},
		{"unknown field", header + `kind: PgRoleBinding
metadata: {name: x}
spec:
  roleRef: {kind: PgRole, name: pg-admin}
  subject: [{kind: User, name: a}]
`, instances, []string{"a.yaml:6: unknown field spec.subject", "a.yaml:5: spec.subjects is required"}, nil},
		{"wrong apiVersion and kind", `apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: x}
spec: {}
`, instances, []string{"a.yaml:1: apiVersion must be pgauth.dev/v1alpha1", "a.yaml:2: kind must be PgRole or PgRoleBinding"}, nil},
		{"duplicate binding", header + `kind: PgRoleBinding
metadata: {name: x}
spec: {roleRef: {kind: PgRole, name: pg-admin}, subjects: [{kind: User, name: a}]}
---
` + header + `kind: PgRoleBinding
metadata: {name: x}
spec: {roleRef: {kind: PgRole, name: pg-reader}, subjects: [{kind: User, name: b}]}
`, instances, []string{"a.yaml:6: duplicate PgRoleBinding x, first defined at a.yaml:1"}, nil},
		{"role with a built-in name", header + `kind: PgRole
metadata: {name: cloudsql-main.order.read}
spec: {rows: [{identifier: cloudsql-main/order/*, actions: [write]}]}
`, instances, []string{"a.yaml:1: PgRole cloudsql-main.order.read has the name of a built-in role"}, nil},
		{"roleRef to a missing role", header + `kind: PgRoleBinding
metadata: {name: x}
spec:
  roleRef: {kind: PgRole, name: cloudsql-main.billing.read}
  subjects: [{kind: User, name: a}]
`, instances, []string{"a.yaml:5: roleRef cloudsql-main.billing.read names no PgRole"}, nil},
		{"bad subject kind and missing rows", header + `kind: PgRole
metadata: {name: x}
spec: {grants: [{instance: cloudsql-main, database: order, level: read}]}
---
` + header + `kind: PgRoleBinding
metadata: {name: y}
spec:
  roleRef: {kind: PgRole, name: x}
  subjects:
    - {kind: ServiceAccount, name: a}
`, instances, []string{"a.yaml:4: unknown field spec.grants", "a.yaml:4: spec.rows is required", "a.yaml:12: spec.subjects[].kind must be User or Group"}, nil},
		{"role written as rows", header + `kind: PgRole
metadata: {name: jobs-writer}
spec:
  rows:
    - {identifier: cloudsql-main/order/*, actions: [read]}
    - {identifier: cloudsql-main/order/public/jobs, actions: [append, modify]}
`, instances, nil, nil},
		{"bad rows", header + `kind: PgRole
metadata: {name: x}
spec:
  rows:
    - {identifier: cloudsql-main/order/public/*, actions: [read]}
    - {identifier: "*", actions: [select]}
`, instances, []string{"a.yaml:6: spec.rows[]: bad identifier", "a.yaml:7: spec.rows[]: *: bad action"}, nil},
		{"row outside the config", header + `kind: PgRole
metadata: {name: x}
spec: {rows: [{identifier: cloudsql-main/billing/*, actions: [read]}]}
`, instances, []string{"a.yaml:1: row cloudsql-main/billing/* names a database that is not configured"}, nil},
		{"alias for an action", header + "kind: PgRole\nmetadata: {name: &read read}\nspec: {rows: [{identifier: 'cloudsql-main/order/*', actions: [*read]}]}\n", instances, []string{"a.yaml:4: spec.rows[].actions must be plain strings"}, nil},
		{"alias for a key", header + "kind: PgRole\nmetadata: {name: &rows rows}\nspec: {*rows : []}\n", instances, []string{"a.yaml:4: spec has a key that is not a plain string", "a.yaml:4: spec.rows is required"}, nil},
		{"alias for a name", header + "kind: PgRoleBinding\nmetadata: {name: &admin x}\nspec: {roleRef: {kind: PgRole, name: *admin}, subjects: [{kind: User, name: *admin}]}\n", instances, []string{"spec.roleRef.name must be a non-empty string", "spec.subjects[].name must be a non-empty string"}, nil},
		{"field given twice", header + "kind: PgRole\nmetadata: {name: x}\nspec:\n  rows: []\n  rows: [{identifier: '*', actions: [write]}]\n", instances, []string{"a.yaml:6: spec.rows is given twice"}, nil},
		{"names that YAML reads as numbers", header + "kind: PgRole\nmetadata: {name: 2024}\nspec: {rows: []}\n---\n" + header + "kind: PgRoleBinding\nmetadata: {name: b}\nspec: {roleRef: {kind: PgRole, name: 2024}, subjects: [{kind: User, name: 1234}]}\n", instances, nil, nil},
		{"empty file", "", instances, []string{"a.yaml:1: file has no PgRole or PgRoleBinding"}, nil},
		{"file with only comments", "# bindings go here\n---\n", instances, []string{"a.yaml:1: file has no PgRole or PgRoleBinding"}, nil},
		{"broken YAML", header + "kind: PgRole\nmetadata: {name: x\n", instances, []string{"a.yaml:2: yaml: line 2:"}, nil},
		{"without a config, instances and generated roles are not checked", header + `kind: PgRole
metadata: {name: x}
spec: {rows: [{identifier: bidder/bids/*, actions: [read]}]}
---
` + header + `kind: PgRoleBinding
metadata: {name: y}
spec: {roleRef: {kind: PgRole, name: bidder.bids.write}, subjects: [{kind: User, name: a}]}
`, nil, nil, nil},
		{"uppercase user is valid, warned only under exact matching", header + `kind: PgRoleBinding
metadata: {name: x}
spec:
  roleRef: {kind: PgRole, name: pg-reader}
  subjects: [{kind: User, name: Mari@example.com}, {kind: Group, name: Admins}]
`, instances, nil, []string{"a.yaml:6: warning: User Mari@example.com has uppercase letters"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			files := []File{{Name: "a.yaml", Data: []byte(tt.yaml)}}
			_, err := Load(files, tt.instances)
			res, _ := Parse(files)
			if w := res.Warnings(false); len(w) != len(tt.warn) || len(w) > 0 && !strings.Contains(w.Error(), tt.warn[0]) {
				t.Errorf("exact matching: warnings = %v, want %q", w, tt.warn)
			}
			if w := res.Warnings(true); len(w) > 0 {
				t.Errorf("case-insensitive matching: warnings = %v, want none", w)
			}
			var got []string
			if err != nil {
				got = strings.Split(err.Error(), "\n")
			}
			if len(got) != len(tt.want) {
				t.Fatalf("errors:\n%s\nwant %d matching %q", strings.Join(got, "\n"), len(tt.want), tt.want)
			}
			for i := range got {
				if !strings.Contains(got[i], tt.want[i]) {
					t.Errorf("error %d = %q, want it to contain %q", i, got[i], tt.want[i])
				}
			}
		})
	}
}

func TestUserMatching(t *testing.T) {
	b := &Binding{Subjects: []Subject{{Kind: "User", Name: "Tom_Mitchell@gmail.com"}}}
	tests := []struct {
		user string
		fold bool
		want bool
	}{
		{"Tom_Mitchell@gmail.com", false, true},
		{"tom_mitchell@gmail.com", false, false},
		{"tom_mitchell@gmail.com", true, true},
		{"TOM_MITCHELL@GMAIL.COM", true, true},
		{"tom.mitchell@gmail.com", true, false},
	}
	for _, tt := range tests {
		if got := b.matches(Who{User: tt.user, FoldUser: tt.fold}); got != tt.want {
			t.Errorf("user %q fold %v: match = %v, want %v", tt.user, tt.fold, got, tt.want)
		}
	}
}

func TestReloadWaitsForFilesToSettle(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "bindings.yaml")
	write := func(user string) {
		b := header + "kind: PgRoleBinding\nmetadata: {name: mari}\nspec:\n  roleRef: {kind: PgRole, name: pg-reader}\n" +
			"  subjects: [{kind: User, name: " + user + "}]\n"
		if err := os.WriteFile(path, []byte(b), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	store := NewStore(instances, slog.New(slog.NewTextHandler(io.Discard, nil)))
	write("first@example.com")

	// The file changes between the two reads: not settled, nothing to load yet.
	store.sleep = func(time.Duration) { write("second@example.com") }
	if _, settled, err := store.readSettled(dir); err != nil || settled {
		t.Fatalf("settled = %v, err %v; want a changing file left for the next tick", settled, err)
	}

	store.sleep = func(time.Duration) {}
	files, settled, err := store.readSettled(dir)
	if err != nil || !settled {
		t.Fatalf("settled = %v, err %v; want two identical reads to settle", settled, err)
	}
	if err := store.Update(files); err != nil {
		t.Fatal(err)
	}
	if l, _ := store.Policy().level(Who{User: "second@example.com"}, "cloudsql-main", "order"); l != Read {
		t.Fatalf("level = %v, want read from the settled file", l)
	}
}

func TestLastValidWins(t *testing.T) {
	dir := t.TempDir()
	// Replace the file atomically, as a ConfigMap update does: an in-place write can be read while
	// empty, and an empty set is valid, so the watcher would load "no bindings" in between.
	write := func(content string) {
		tmp := filepath.Join(dir, ".bindings.tmp")
		if err := os.WriteFile(tmp, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(tmp, filepath.Join(dir, "bindings.yaml")); err != nil {
			t.Fatal(err)
		}
	}
	bindTo := func(role string) string {
		return header + "kind: PgRoleBinding\nmetadata: {name: mari}\nspec:\n  roleRef: {kind: PgRole, name: " + role +
			"}\n  subjects: [{kind: User, name: mari@example.com}]\n"
	}
	level := func(s *Store) Level {
		if s.Policy() == nil {
			return None
		}
		l, _ := s.Policy().level(Who{User: "mari@example.com"}, "cloudsql-main", "order")
		return l
	}
	waitFor := func(what string, ok func() bool) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for !ok() {
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for %s", what)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	store := NewStore(instances, slog.New(slog.NewTextHandler(io.Discard, nil)))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	write(bindTo("cloudsql-main.order.missing"))
	go store.WatchDir(ctx, dir, 20*time.Millisecond)
	waitFor("the first invalid set to be rejected", func() bool { return store.Status().Rejected != nil })
	if store.Status().Loaded || store.Policy() != nil {
		t.Fatal("an invalid first set must leave pgauth without rules")
	}

	write(bindTo("cloudsql-main.order.read"))
	waitFor("the valid set to load", func() bool { return store.Status().Loaded && store.Status().Rejected == nil })
	if level(store) != Read {
		t.Fatalf("level = %v, want read", level(store))
	}

	write("")
	waitFor("the emptied file to be rejected", func() bool { return store.Status().Rejected != nil })
	if level(store) != Read {
		t.Fatalf("after emptying the file: level %v, want the previous set (read) still live", level(store))
	}
	write(bindTo("cloudsql-main.order.read"))
	waitFor("the restored set to clear the rejection", func() bool { return store.Status().Rejected == nil })

	write(bindTo("pg-admin") + "  extra: field\n")
	waitFor("the bad change to be rejected", func() bool { return store.Status().Rejected != nil })
	if !store.Status().Loaded || level(store) != Read {
		t.Fatalf("after a rejected change: loaded %v, level %v; want the previous set (read) still live", store.Status().Loaded, level(store))
	}

	write(bindTo("pg-admin"))
	waitFor("the fixed set to load", func() bool { return store.Status().Rejected == nil })
	if level(store) != Write {
		t.Fatalf("level = %v, want write", level(store))
	}
}
