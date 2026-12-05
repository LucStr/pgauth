package rar

import (
	"fmt"
	"slices"
	"strings"
)

// path is an identifier split into segments; wild marks a trailing "*", which as a probe stands for
// a table under it that no row names.
type path struct {
	segs []string
	wild bool
}

func split(id string) path {
	if id == "*" {
		return path{wild: true}
	}
	segs := strings.Split(id, "/")
	if segs[len(segs)-1] == "*" {
		return path{segs[:len(segs)-1], true}
	}
	return path{segs: segs}
}

// matches reports whether row r applies to probe p, and how specifically: a table row only to that
// table, a wildcard to everything below its prefix.
func (r path) matches(p path) (int, bool) {
	if !r.wild {
		return 1 << 20, !p.wild && slices.Equal(r.segs, p.segs)
	}
	return len(r.segs), len(r.segs) <= len(p.segs) && slices.Equal(r.segs, p.segs[:len(r.segs)])
}

// best is the most specific row of one level that applies to id.
func best(rows []Row, id string) (Row, bool) {
	p := split(id)
	var out Row
	top := -1
	for _, r := range rows {
		if s, ok := split(r.Identifier).matches(p); ok && s > top {
			out, top = r, s
		}
	}
	return out, top >= 0
}

// eff is what one level grants on id: the most specific row wins, no row grants nothing.
func eff(rows []Row, id string) Actions {
	r, _ := best(rows, id)
	return r.Actions
}

// Access is the combined result of levels: rows sorted by identifier, one per identifier, read
// most-specific-first like any level.
type Access []Row

// Eff is what a grants on identifier; a wildcard asks about a table under it that no row names.
func (a Access) Eff(identifier string) Actions { return eff(a, identifier) }

// Empty reports whether a grants nothing anywhere.
func (a Access) Empty() bool {
	for _, r := range a {
		if r.Actions != 0 {
			return false
		}
	}
	return true
}

// Database restricts a to one database (an identifier without the trailing "/*"): its wildcard row
// carries what a fresh table there gets, followed by every row below it.
func (a Access) Database(db string) Access {
	wild := db + "/*"
	out := Access{{wild, eff(a, wild)}}
	for _, r := range a {
		if r.Identifier != wild && strings.HasPrefix(r.Identifier, db+"/") {
			out = append(out, r)
		}
	}
	return out
}

func combine(sets [][]Row, op func(a, b Actions) Actions) Access {
	ids := map[string]bool{}
	for _, s := range sets {
		for _, r := range s {
			ids[r.Identifier] = true
		}
	}
	out := Access{}
	for id := range ids {
		acts := eff(sets[0], id)
		for _, s := range sets[1:] {
			acts = op(acts, eff(s, id))
		}
		out = append(out, Row{id, acts})
	}
	slices.SortFunc(out, func(x, y Row) int { return strings.Compare(x.Identifier, y.Identifier) })
	return out
}

// Resolve intersects levels table by table; each level is read most-specific-first. No levels
// grant nothing.
func Resolve(levels ...[]Row) Access {
	if len(levels) == 0 {
		return Access{}
	}
	return combine(levels, func(a, b Actions) Actions { return a & b })
}

// Union combines role bindings: each binding's rows are read most-specific-first, then the
// bindings add up table by table.
func Union(bindings ...[]Row) []Row {
	if len(bindings) == 0 {
		return []Row{}
	}
	return combine(bindings, func(a, b Actions) Actions { return a | b })
}

// UncoveredError names the first table on which inner grants more than outer.
type UncoveredError struct {
	// Identifier is a table, or a wildcard standing for a table under it that no row names.
	Identifier   string
	Extra, Outer Actions
}

func (e *UncoveredError) Error() string {
	what := e.Identifier
	if split(what).wild {
		what = "a table under " + what + " that no row names"
	}
	return fmt.Sprintf("%s: %s exceeds %s", what, e.Extra, e.Outer)
}

// Covers checks that inner grants nothing outer does not, on every table: each identifier either
// side names, and a fresh table under each of their wildcards. It returns the first uncovered one,
// in identifier order, as an *UncoveredError.
func Covers(outer, inner []Row) error {
	for _, r := range Union(outer, inner) {
		in, out := eff(inner, r.Identifier), eff(outer, r.Identifier)
		if extra := in &^ out; extra != 0 {
			return &UncoveredError{r.Identifier, extra, out}
		}
	}
	return nil
}
