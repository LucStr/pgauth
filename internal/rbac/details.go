package rbac

import (
	"fmt"
	"strings"

	"github.com/LucStr/pgauth/pkg/rar"
)

// Access is what one connection gets on a database: Level through the database's group roles, plus
// Tables through table groups.
type Access struct {
	Level  Level
	Tables []TableGrant
}

// Max is the highest level the connection reaches, through its groups or any table verb.
func (a Access) Max() Level {
	level := a.Level
	for _, t := range a.Tables {
		if t.Verb != "select" {
			return Write
		}
		level = max(level, Read)
	}
	return level
}

// Granted is the highest level rows give anywhere on instance/db, before any narrowing or the
// rounding of database grants: write when any action beyond read is left.
func Granted(rows []rar.Row, instance, db string) Level {
	level := None
	for _, r := range rar.Resolve(rows).Database(instance + "/" + db) {
		switch {
		case r.Actions&^rar.Read != 0:
			return Write
		case r.Actions != 0:
			level = Read
		}
	}
	return level
}

// TableGrant is one verb (select, insert, update, delete) on one table.
type TableGrant struct{ Schema, Table, Verb string }

func (t TableGrant) String() string { return t.Schema + "." + t.Table + ":" + t.Verb }

// Effective intersects the levels (the bindings, then the token's authorization details) on
// instance/db and maps the result to group roles and table grants.
func Effective(levels [][]rar.Row, instance, db string) (Access, error) {
	id := instance + "/" + db
	var out Access
	for _, g := range rar.Compile(rar.Postgres, rar.Resolve(levels...).Database(id)) {
		if g.Identifier == id+"/*" {
			out.Level = Read
			if g.Actions == rar.Write {
				out.Level = Write
			}
			continue
		}
		segs := strings.Split(g.Identifier, "/")
		for _, p := range g.Privileges {
			out.Tables = append(out.Tables, TableGrant{segs[2], segs[3], strings.ToLower(p)})
		}
	}
	if out.Level == None && len(out.Tables) == 0 {
		return Access{}, fmt.Errorf("nothing on %s is left once the bindings and the token's authorization details intersect (a database grant drops to what every table named below it keeps)", id)
	}
	return out, nil
}
