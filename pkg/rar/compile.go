package rar

import (
	"slices"
	"strings"
)

// Grant is one SQL grant a proxy hands out: on a database wildcard ("<db>/*", or "*" for every
// database), carried by its read or write group role, or on one table.
type Grant struct {
	Identifier string
	// Actions is Read or Write on a database wildcard, what the table gets on a table.
	Actions    Actions
	Privileges []string
}

// Privileges maps actions to the engine's SQL privileges, in a fixed order.
func (e Engine) Privileges(a Actions) []string {
	var out []string
	for i, n := range actionNames {
		if a&n.a == 0 {
			continue
		}
		for _, p := range e.privileges[i] {
			if !slices.Contains(out, p) {
				out = append(out, p)
			}
		}
	}
	return out
}

// Compile maps a to grants for every database it names (narrow it with Access.Database first).
// Database grants are read or write group roles, which cannot leave a table out, so a database gets
// only what every row below it also keeps, rounded down to read or write; table grants add the rest.
func Compile(e Engine, a Access) []Grant {
	a = slices.Clone(a)
	slices.SortFunc(a, func(x, y Row) int { return strings.Compare(x.Identifier, y.Identifier) })
	var dbs []string
	for _, r := range a {
		db := e.database(r.Identifier)
		if !slices.Contains(dbs, db) {
			dbs = append(dbs, db)
		}
	}
	slices.Sort(dbs)
	out := []Grant{}
	for _, db := range dbs {
		wild, below := "*", ""
		if db != "" {
			wild, below = db+"/*", db+"/"
		}
		level := eff(a, wild)
		for _, r := range a {
			if strings.HasPrefix(r.Identifier, below) {
				level &= r.Actions
			}
		}
		switch {
		case level == Write:
		case level&Read != 0:
			level = Read
		default:
			level = 0
		}
		if level != 0 {
			out = append(out, Grant{wild, level, e.Privileges(level)})
		}
		if db == "" {
			continue
		}
		have := e.Privileges(level)
		for _, r := range a {
			if !strings.HasPrefix(r.Identifier, below) || split(r.Identifier).wild {
				continue
			}
			extra := slices.DeleteFunc(e.Privileges(r.Actions), func(p string) bool { return slices.Contains(have, p) })
			if len(extra) > 0 {
				out = append(out, Grant{r.Identifier, r.Actions, extra})
			}
		}
	}
	return out
}

// database is the database part of a canonical identifier, "" for "*".
func (e Engine) database(id string) string {
	if id == "*" {
		return ""
	}
	return strings.Join(strings.Split(id, "/")[:e.dbDepth], "/")
}
