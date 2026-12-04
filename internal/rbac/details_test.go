package rbac

import (
	"fmt"
	"strings"
	"testing"

	"github.com/LucStr/pgauth/pkg/rar"
)

func TestEffective(t *testing.T) {
	const aud = "https://postgres.example.test"
	rows := func(t *testing.T, s string) []rar.Row {
		r, err := rar.ParseRows(rar.Postgres, []byte(s))
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	claim := func(rows ...string) string {
		for i, r := range rows {
			rows[i] = `{"type":"postgres","locations":["` + aud + `"],` + r + `}`
		}
		return "[" + strings.Join(rows, ",") + "]"
	}
	const (
		write = `[{"identifier":"main/order/*","actions":["write"]}]`
		read  = `[{"identifier":"main/order/*","actions":["read"]}]`
	)
	tests := []struct {
		name     string
		bindings string
		ceiling  string // "" for a client without one
		claim    string // "" for a token without the claim
		want     string // "<level> <table grants>", or "deny"
	}{
		{"no claim caps write bindings at read", write, "", "", "read"},
		{"no claim keeps read bindings", read, "", "", "read"},
		{"empty claim denies", write, "", "[]", "deny"},
		{"* read caps write", write, "", claim(`"identifier":"*","actions":["read"]`), "read"},
		{"database write wins over * read", write, "", claim(`"identifier":"*","actions":["read"]`, `"identifier":"main/order/*","actions":["write"]`), "write"},
		{"database read wins over * write", write, "", claim(`"identifier":"*","actions":["write"]`, `"identifier":"main/order/*","actions":["read"]`), "read"},
		{"details never raise the bindings", read, "", claim(`"identifier":"main/order/*","actions":["write"]`), "read"},
		{"other database only denies", write, "", claim(`"identifier":"main/assignment/*","actions":["write"]`), "deny"},
		{"database read plus one table modify", write, "", claim(`"identifier":"main/order/*","actions":["read"]`, `"identifier":"main/order/public/jobs","actions":["modify"]`), "write public.jobs:update"},
		{"tables only", write, "", claim(`"identifier":"main/order/public/jobs","actions":["remove"]`, `"identifier":"main/order/public/c","actions":["append"]`), "write public.c:insert,public.jobs:select,public.jobs:delete"},
		{"table rows over read bindings drop to select", read, "", claim(`"identifier":"main/order/public/jobs","actions":["write"]`), "read public.jobs:select"},
		{"an excluded table lowers the database to nothing", write, "", claim(`"identifier":"main/order/*","actions":["write"]`, `"identifier":"main/order/public/secret","actions":[]`), "deny"},
		{"table bindings reach that table only", `[{"identifier":"main/order/public/jobs","actions":["read"]}]`, "", claim(`"identifier":"*","actions":["write"]`), "read public.jobs:select"},
		{"ceiling caps the token", write, `[{"identifier":"*","actions":["read"]}]`, claim(`"identifier":"*","actions":["write"]`), "read"},
		{"empty ceiling denies", write, `[]`, claim(`"identifier":"*","actions":["write"]`), "deny"},
		{"ceiling on another database denies", write, `[{"identifier":"main/assignment/*","actions":["write"]}]`, claim(`"identifier":"*","actions":["write"]`), "deny"},
		{"legacy consent database", write, "", claim(`"identifier":"main/order","actions":["read","write"]`), "write"},
		{"legacy run row", write, "", claim(`"identifier":"main/order","tables":[{"name":"public.jobs","verbs":["delete","select"]}]`), "write public.jobs:select,public.jobs:delete"},
		{"legacy run row capped by consent", write, "", claim(`"identifier":"*","actions":["read"]`, `"identifier":"main/order","tables":[{"name":"public.jobs","verbs":["insert"]}]`), "deny"},
		{"legacy run row of another database does not narrow this one", write, "", claim(`"identifier":"*","actions":["write"]`, `"identifier":"main/assignment","tables":[{"name":"public.jobs","verbs":["select"]}]`), "write"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var raw []byte
			if tt.claim != "" {
				raw = []byte(tt.claim)
			}
			token, err := rar.Parse(rar.Postgres, aud, raw)
			if err != nil {
				t.Fatal(err)
			}
			levels := [][]rar.Row{rows(t, tt.bindings)}
			if tt.ceiling != "" {
				levels = append(levels, rows(t, tt.ceiling))
			}
			got, err := Effective(append(levels, token), "main", "order")
			s := got.Max().String()
			if got.Tables != nil {
				var ts []string
				for _, g := range got.Tables {
					ts = append(ts, g.String())
				}
				s = fmt.Sprintf("%s %s", s, strings.Join(ts, ","))
			}
			if err != nil {
				s = "deny"
			}
			if s != tt.want {
				t.Fatalf("Effective = %q (%v), want %q", s, err, tt.want)
			}
		})
	}
}
