package roles

import (
	"strings"
	"testing"
)

func TestRoleName(t *testing.T) {
	const sub = "1b9d6bcd-bbfd-4b2d-9b5d-ab8dfbbd4bed"
	tests := []struct {
		name, prefix, username, sub, want string
	}{
		{"email", "pgauth_", "mari@example.com", sub, "pgauth_mari_1b9d6bcd_"},
		{"mixed case and separators", "pgauth_", "Mari.Van-Dijk+db@example.com", sub, "pgauth_mari_van_dijk_db_1b9d6bcd_"},
		{"no at sign", "pgauth_", "ci-runner", sub, "pgauth_ci_runner_1b9d6bcd_"},
		{"cut to 24", "pgauth_", strings.Repeat("a", 40) + "@example.com", sub, "pgauth_" + strings.Repeat("a", 24) + "_1b9d6bcd_"},
		{"cut at a separator", "pgauth_", strings.Repeat("a", 23) + ".b@example.com", sub, "pgauth_" + strings.Repeat("a", 23) + "_1b9d6bcd_"},
		{"long prefix leaves less room", strings.Repeat("p", 30) + "_", "abcdefghijklmnop@example.com", sub, strings.Repeat("p", 30) + "_abcdefghij_1b9d6bcd_"},
		{"prefix leaves no room", strings.Repeat("p", 41) + "_", "mari@example.com", sub, strings.Repeat("p", 41) + "_1b9d6bcd_"},
		{"no username", "pgauth_", "", sub, "pgauth_1b9d6bcd_"},
		{"nothing readable", "pgauth_", "üñî@example.com", sub, "pgauth_1b9d6bcd_"},
		{"self-test lookalike", "pgauth_", "_selftest_@example.com", sub, "pgauth_selftest_1b9d6bcd_"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := &Manager{nonce: "abcdef", opts: Options{Prefix: tt.prefix}}
			got := m.roleName(Spec{Subject: tt.sub, Username: tt.username})
			if !strings.HasPrefix(got, tt.want+m.nonce) || len(got) != len(tt.want)+12 {
				t.Errorf("roleName = %q, want %q plus nonce and 6 random characters", got, tt.want)
			}
			if len(got) > maxIdentifier {
				t.Errorf("roleName %q is %d bytes, over %d", got, len(got), maxIdentifier)
			}
		})
	}
}
