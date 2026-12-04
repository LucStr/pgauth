// Package rar decides database access from RFC 9396 authorization_details rows. A row names a path
// ("*", a database wildcard or one table) and engine-neutral actions; levels (bindings, client
// ceiling, consent, run) combine table by table. Engines map the result to SQL privileges.
package rar

import (
	"errors"
	"fmt"
	"strings"
)

// Actions is a set of read, append, modify and remove, closed under modify ⇒ read and remove ⇒ read.
type Actions uint8

const (
	Read Actions = 1 << iota
	Append
	Modify
	Remove

	Write = Read | Append | Modify | Remove
)

var actionNames = []struct {
	name string
	a    Actions
}{{"read", Read}, {"append", Append}, {"modify", Modify}, {"remove", Remove}}

func (a Actions) closed() Actions {
	if a&(Modify|Remove) != 0 {
		a |= Read
	}
	return a
}

// Names lists the actions in the fixed order read, append, modify, remove.
func (a Actions) Names() []string {
	out := []string{}
	for _, n := range actionNames {
		if a&n.a != 0 {
			out = append(out, n.name)
		}
	}
	return out
}

func (a Actions) String() string { return "[" + strings.Join(a.Names(), ",") + "]" }

// ParseActions reads action names; "write" expands to every action. Unknown, mixed-case or repeated
// names fail.
func ParseActions(names []string) (Actions, error) {
	var a Actions
	seen := map[string]bool{}
	for _, n := range names {
		if seen[n] {
			return 0, fmt.Errorf("%w: %q given twice", ErrAction, n)
		}
		seen[n] = true
		switch n {
		case "read":
			a |= Read
		case "append":
			a |= Append
		case "modify":
			a |= Modify
		case "remove":
			a |= Remove
		case "write":
			a |= Write
		default:
			return 0, fmt.Errorf("%w: unknown action %q", ErrAction, n)
		}
	}
	return a.closed(), nil
}

// Row grants Actions on everything Identifier names, in canonical form.
type Row struct {
	Identifier string
	Actions    Actions
}

// MaxRows is the most rows one level may hold.
const MaxRows = 64

// Errors, matched with errors.Is; the vectors name them by Kind.
var (
	ErrShape               = errors.New("malformed")
	ErrUnknownField        = errors.New("unknown field")
	ErrDuplicateField      = errors.New("duplicate field")
	ErrLocation            = errors.New("wrong location")
	ErrIdentifier          = errors.New("bad identifier")
	ErrAction              = errors.New("bad action")
	ErrDuplicateIdentifier = errors.New("duplicate identifier")
	ErrTooManyRows         = errors.New("too many rows")
)

var kinds = map[error]string{
	ErrShape: "shape", ErrUnknownField: "unknown_field", ErrDuplicateField: "duplicate_field",
	ErrLocation: "location", ErrIdentifier: "identifier", ErrAction: "action",
	ErrDuplicateIdentifier: "duplicate_identifier", ErrTooManyRows: "too_many_rows",
}

// Kind is the stable name of err's class, as the golden vectors spell it; "" for other errors.
func Kind(err error) string {
	for e, k := range kinds {
		if errors.Is(err, e) {
			return k
		}
	}
	return ""
}

// Engine is one database engine's identifier grammar and SQL mapping.
type Engine struct {
	// Type is the authorization_details type the engine's rows carry.
	Type string
	// dbDepth segments name a database, tableDepth a table; segment dotted may also hold '.'.
	dbDepth, tableDepth, dotted int
	privileges                  [4][]string
}

var (
	Postgres = Engine{Type: "postgres", dbDepth: 2, tableDepth: 4, dotted: 0, privileges: [4][]string{
		{"SELECT"}, {"INSERT"}, {"UPDATE", "SELECT"}, {"DELETE", "SELECT"}}}
	ClickHouse = Engine{Type: "clickhouse", dbDepth: 1, tableDepth: 2, dotted: -1, privileges: [4][]string{
		{"SELECT"}, {"INSERT"}, {"ALTER UPDATE", "SELECT"}, {"ALTER DELETE", "SELECT"}}}
)

// WithType returns the engine reading rows of another authorization_details type.
func (e Engine) WithType(typ string) Engine { e.Type = typ; return e }

func validSegment(s string, dotted bool) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		switch {
		case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', '0' <= c && c <= '9', c == '_', c == '$', c == '-':
		case c == '.' && dotted:
		default:
			return false
		}
	}
	return true
}

// Identifier checks id against the engine's grammar: "*", a database wildcard, or one table.
// legacy also accepts a bare database, read as its wildcard.
func (e Engine) Identifier(id string, legacy bool) (string, error) {
	if id == "*" {
		return id, nil
	}
	segs := strings.Split(id, "/")
	n, wild := len(segs), segs[len(segs)-1] == "*"
	if wild {
		n--
	}
	for i, s := range segs[:n] {
		if !validSegment(s, i == e.dotted) {
			return "", fmt.Errorf("%w: %q", ErrIdentifier, id)
		}
	}
	switch {
	case wild && n == e.dbDepth, !wild && n == e.tableDepth:
		return id, nil
	case legacy && !wild && n == e.dbDepth:
		return id + "/*", nil
	}
	return "", fmt.Errorf("%w: %q is not *, a database wildcard or a table", ErrIdentifier, id)
}

// NewRow builds one row from its identifier and action names, without legacy shapes.
func (e Engine) NewRow(identifier string, actions []string) (Row, error) {
	id, err := e.Identifier(identifier, false)
	if err != nil {
		return Row{}, err
	}
	a, err := ParseActions(actions)
	if err != nil {
		return Row{}, fmt.Errorf("%s: %w", id, err)
	}
	return Row{id, a}, nil
}

// Check rejects a level with more than MaxRows rows or an identifier given twice.
func Check(rows []Row) error {
	if len(rows) > MaxRows {
		return fmt.Errorf("%w: %d rows, at most %d", ErrTooManyRows, len(rows), MaxRows)
	}
	return unique(rows)
}

func unique(rows []Row) error {
	seen := map[string]bool{}
	for _, r := range rows {
		if seen[r.Identifier] {
			return fmt.Errorf("%w: %s", ErrDuplicateIdentifier, r.Identifier)
		}
		seen[r.Identifier] = true
	}
	return nil
}
