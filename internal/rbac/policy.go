package rbac

import (
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/LucStr/pgauth/pkg/rar"
)

// Built-in role names; generated roles are "<instance>.<db>.read" and "<instance>.<db>.write".
const (
	AdminRole  = "pg-admin"
	ReaderRole = "pg-reader"
)

// Policy is a checked set of roles and bindings, ready to answer access questions.
type Policy struct {
	roles    map[string]*Role
	bindings []*Binding
}

// Instances maps each configured instance to the databases pgauth serves on it.
type Instances map[string][]string

var generatedRole = regexp.MustCompile(`\.(read|write)$`)

// Compile adds the built-in roles and checks the resources as a whole: duplicate names, role
// references, and grants against instances. With nil instances it skips every instance check.
func Compile(res *Resources, instances Instances) (*Policy, Errors) {
	var errs Errors
	p := &Policy{roles: map[string]*Role{}}
	for _, r := range builtinRoles(instances) {
		p.roles[r.Name] = r
	}
	for _, r := range res.Roles {
		if prev, ok := p.roles[r.Name]; ok {
			if prev.Builtin {
				errs = append(errs, Error{r.Pos, fmt.Sprintf("PgRole %s has the name of a built-in role", r.Name)})
			} else {
				errs = append(errs, Error{r.Pos, fmt.Sprintf("duplicate PgRole %s, first defined at %s", r.Name, prev.Pos)})
			}
			continue
		}
		if r.Name != "" {
			p.roles[r.Name] = r
		}
		for _, row := range r.Rows {
			inst, rest, _ := strings.Cut(row.Identifier, "/")
			db, _, _ := strings.Cut(rest, "/")
			if instances != nil && row.Identifier != "*" && !slices.Contains(instances[inst], db) {
				errs = append(errs, Error{r.Pos, fmt.Sprintf("row %s names a database that is not configured", row.Identifier)})
			}
		}
	}
	seen := map[string]*Binding{}
	for _, b := range res.Bindings {
		if prev, ok := seen[b.Name]; ok && b.Name != "" {
			errs = append(errs, Error{b.Pos, fmt.Sprintf("duplicate PgRoleBinding %s, first defined at %s", b.Name, prev.Pos)})
			continue
		}
		seen[b.Name] = b
		if b.RoleRef != "" && p.roles[b.RoleRef] == nil && (instances != nil || !generatedRole.MatchString(b.RoleRef)) {
			errs = append(errs, Error{b.RoleRefPos, fmt.Sprintf("roleRef %s names no PgRole", b.RoleRef)})
		}
		p.bindings = append(p.bindings, b)
	}
	if len(errs) > 0 {
		return nil, errs
	}
	return p, nil
}

func builtinRoles(instances Instances) []*Role {
	out := []*Role{
		{Name: AdminRole, Builtin: true, Rows: []rar.Row{{Identifier: "*", Actions: rar.Write}}},
		{Name: ReaderRole, Builtin: true, Rows: []rar.Row{{Identifier: "*", Actions: rar.Read}}},
	}
	names := make([]string, 0, len(instances))
	for name := range instances {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, inst := range names {
		for _, db := range instances[inst] {
			for _, lv := range []rar.Actions{rar.Read, rar.Write} {
				level := Read
				if lv == rar.Write {
					level = Write
				}
				out = append(out, &Role{
					Name:    fmt.Sprintf("%s.%s.%s", inst, db, level),
					Rows:    []rar.Row{{Identifier: inst + "/" + db + "/*", Actions: lv}},
					Builtin: true,
				})
			}
		}
	}
	return out
}

// Who is the holder a binding is matched against.
type Who struct {
	User   string
	Groups []string
	// FoldUser compares User subjects case-insensitively (Unicode simple case folding).
	FoldUser bool
}

// Rows returns the union of the rows of every binding of who that grants something on instance/db,
// and the names of those bindings.
func (p *Policy) Rows(who Who, instance, db string) ([]rar.Row, []string) {
	var sets [][]rar.Row
	var matched []string
	for _, b := range p.bindings {
		role := p.roles[b.RoleRef]
		if role == nil || !b.matches(who) || rar.Resolve(role.Rows).Database(instance+"/"+db).Empty() {
			continue
		}
		sets = append(sets, role.Rows)
		matched = append(matched, b.Name)
	}
	return rar.Union(sets...), matched
}

func (b *Binding) matches(who Who) bool {
	for _, s := range b.Subjects {
		switch {
		case s.Kind == "Group" && slices.Contains(who.Groups, s.Name):
			return true
		case s.Kind != "User" || who.User == "":
		case s.Name == who.User, who.FoldUser && strings.EqualFold(s.Name, who.User):
			return true
		}
	}
	return false
}

// Size reports the number of user-defined roles and bindings, for logs.
func (p *Policy) Size() (roles, bindings int) {
	for _, r := range p.roles {
		if !r.Builtin {
			roles++
		}
	}
	return roles, len(p.bindings)
}
