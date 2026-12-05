package rar

import (
	"encoding/json"
	"errors"
	"os"
	"slices"
	"testing"
)

type vecRow struct {
	Identifier string   `json:"identifier"`
	Actions    []string `json:"actions"`
}

type vectors struct {
	Audiences map[string]string `json:"audiences"`
	Parse     []struct {
		Name      string          `json:"name"`
		Engine    string          `json:"engine"`
		Claim     json.RawMessage `json:"claim"`
		ClaimText *string         `json:"claimText"`
		Rows      []vecRow        `json:"rows"`
		Error     string          `json:"error"`
	} `json:"parse"`
	Resolve []struct {
		Name     string     `json:"name"`
		Bindings [][]vecRow `json:"bindings"`
		Levels   [][]vecRow `json:"levels"`
		Expect   []vecRow   `json:"expect"`
	} `json:"resolve"`
	Covers []struct {
		Name      string   `json:"name"`
		Outer     []vecRow `json:"outer"`
		Inner     []vecRow `json:"inner"`
		OK        bool     `json:"ok"`
		Uncovered string   `json:"uncovered"`
	} `json:"covers"`
	Compile []struct {
		Name   string   `json:"name"`
		Engine string   `json:"engine"`
		DB     string   `json:"db"`
		Access []vecRow `json:"access"`
		Grants []struct {
			Identifier string   `json:"identifier"`
			Actions    []string `json:"actions"`
			Privileges []string `json:"privileges"`
		} `json:"grants"`
	} `json:"compile"`
}

var engines = map[string]Engine{"postgres": Postgres, "clickhouse": ClickHouse}

func load(t *testing.T) vectors {
	t.Helper()
	b, err := os.ReadFile("testdata/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vectors
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func level(t *testing.T, rows []vecRow) []Row {
	t.Helper()
	out := []Row{}
	for _, r := range rows {
		row, err := Postgres.NewRow(r.Identifier, r.Actions)
		if err != nil {
			row, err = ClickHouse.NewRow(r.Identifier, r.Actions)
		}
		if err != nil {
			t.Fatalf("vector row %v: %v", r, err)
		}
		out = append(out, row)
	}
	return out
}

func TestParseVectors(t *testing.T) {
	v := load(t)
	for _, tt := range v.Parse {
		t.Run(tt.Name, func(t *testing.T) {
			raw := []byte(tt.Claim)
			if tt.ClaimText != nil {
				raw = []byte(*tt.ClaimText)
			}
			got, err := Parse(engines[tt.Engine], v.Audiences[tt.Engine], raw)
			if tt.Error != "" {
				if Kind(err) != tt.Error {
					t.Fatalf("error = %v (kind %q), want kind %q", err, Kind(err), tt.Error)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			want := []vecRow{}
			for _, r := range got {
				want = append(want, vecRow{r.Identifier, r.Actions.Names()})
			}
			if !slices.EqualFunc(want, tt.Rows, func(a, b vecRow) bool {
				return a.Identifier == b.Identifier && slices.Equal(a.Actions, b.Actions)
			}) {
				t.Fatalf("rows = %v, want %v", want, tt.Rows)
			}
		})
	}
}

func TestResolveVectors(t *testing.T) {
	for _, tt := range load(t).Resolve {
		t.Run(tt.Name, func(t *testing.T) {
			var levels [][]Row
			if tt.Bindings != nil {
				var bs [][]Row
				for _, b := range tt.Bindings {
					bs = append(bs, level(t, b))
				}
				levels = append(levels, Union(bs...))
			}
			for _, l := range tt.Levels {
				levels = append(levels, level(t, l))
			}
			a := Resolve(levels...)
			for _, p := range tt.Expect {
				if got := a.Eff(p.Identifier).Names(); !slices.Equal(got, p.Actions) {
					t.Errorf("%s = %v, want %v", p.Identifier, got, p.Actions)
				}
			}
		})
	}
}

func TestCoversVectors(t *testing.T) {
	for _, tt := range load(t).Covers {
		t.Run(tt.Name, func(t *testing.T) {
			err := Covers(level(t, tt.Outer), level(t, tt.Inner))
			var u *UncoveredError
			switch {
			case tt.OK && err != nil:
				t.Fatalf("Covers = %v, want ok", err)
			case !tt.OK && !errors.As(err, &u):
				t.Fatalf("Covers = %v, want uncovered %s", err, tt.Uncovered)
			case !tt.OK && u.Identifier != tt.Uncovered:
				t.Fatalf("uncovered %s (%v), want %s", u.Identifier, err, tt.Uncovered)
			}
		})
	}
}

func TestCompileVectors(t *testing.T) {
	for _, tt := range load(t).Compile {
		t.Run(tt.Name, func(t *testing.T) {
			got := Compile(engines[tt.Engine], Access(level(t, tt.Access)).Database(tt.DB))
			if len(got) != len(tt.Grants) {
				t.Fatalf("grants = %v, want %v", got, tt.Grants)
			}
			for i, g := range got {
				w := tt.Grants[i]
				if g.Identifier != w.Identifier || !slices.Equal(g.Actions.Names(), w.Actions) || !slices.Equal(g.Privileges, w.Privileges) {
					t.Fatalf("grant %d = %+v, want %+v", i, g, w)
				}
			}
		})
	}
}

func TestFindClaim(t *testing.T) {
	tests := []struct {
		name, payload string
		absent        bool
		wantErr       bool
	}{
		{"present", `{"sub":"x","authorization_details":[]}`, false, false},
		{"absent", `{"sub":"x"}`, true, false},
		{"null is present", `{"authorization_details":null}`, false, false},
		{"twice", `{"authorization_details":[],"authorization_details":[{"type":"postgres"}]}`, false, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			raw, err := FindClaim([]byte(tt.payload))
			if (err != nil) != tt.wantErr || !tt.wantErr && (raw == nil) != tt.absent {
				t.Fatalf("FindClaim = %s, %v", raw, err)
			}
		})
	}
}
