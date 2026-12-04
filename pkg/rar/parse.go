package rar

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
)

// Default is the token level of a token without an authorization_details claim.
func Default() []Row { return []Row{{"*", Read}} }

// wireRow is one claim row; legacy run rows carry tables instead of actions.
type wireRow struct {
	Type       *string     `json:"type"`
	Locations  []string    `json:"locations"`
	Identifier *string     `json:"identifier"`
	Actions    *[]string   `json:"actions"`
	Tables     *[]wireRule `json:"tables"`
}

type wireRule struct {
	Name  string   `json:"name"`
	Verbs []string `json:"verbs"`
}

var (
	rowKeys  = []string{"type", "locations", "identifier", "actions", "tables"}
	ruleKeys = []string{"name", "verbs"}
	bareKeys = []string{"identifier", "actions"}
	verbs    = map[string]Actions{"select": Read, "insert": Append, "update": Modify, "delete": Remove}
)

// Parse reads an authorization_details claim and returns the token level of rows of e.Type. Rows of
// other types are skipped once their keys check out. nil raw (no claim) is Default; [] grants nothing.
// Legacy shapes are translated: "<instance>/<db>" is its wildcard, and a run row's tables become
// table rows (capped by the claim's own other rows, as before) after which that database reaches
// only them.
func Parse(e Engine, audience string, raw []byte) ([]Row, error) {
	if raw == nil {
		return Default(), nil
	}
	if err := checkKeys(raw, rowKeys, true); err != nil {
		return nil, err
	}
	var wire []wireRow
	if err := json.Unmarshal(raw, &wire); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrShape, err)
	}
	var rows, tables []Row
	var runDBs []string
	for i, w := range wire {
		if w.Type == nil || *w.Type == "" {
			return nil, fmt.Errorf("row %d: %w: no type", i, ErrShape)
		}
		if *w.Type != e.Type {
			continue
		}
		t, dbs, err := e.wireRow(w, audience)
		if err != nil {
			return nil, fmt.Errorf("row %d: %w", i, err)
		}
		if dbs == "" {
			rows = append(rows, t...)
		} else {
			tables, runDBs = append(tables, t...), append(runDBs, dbs)
		}
	}
	if err := Check(rows); err != nil {
		return nil, err
	}
	for i, t := range tables {
		if r, ok := best(rows, t.Identifier); ok {
			tables[i].Actions &= r.Actions
		}
	}
	for _, db := range runDBs {
		rows = slices.DeleteFunc(rows, func(r Row) bool { return r.Identifier == db+"/*" })
		rows = append(rows, Row{db + "/*", 0})
	}
	rows = append(rows, tables...)
	if err := unique(rows); err != nil {
		return nil, err
	}
	if rows == nil {
		rows = []Row{}
	}
	return rows, nil
}

// wireRow checks one row of e.Type; for a legacy run row it also returns the database it narrows.
func (e Engine) wireRow(w wireRow, audience string) ([]Row, string, error) {
	if len(w.Locations) != 1 || w.Locations[0] != audience {
		return nil, "", fmt.Errorf("%w: locations must be exactly [%q]", ErrLocation, audience)
	}
	if w.Identifier == nil {
		return nil, "", fmt.Errorf("%w: no identifier", ErrShape)
	}
	switch {
	case w.Actions != nil && w.Tables != nil:
		return nil, "", fmt.Errorf("%w: a row has actions or tables, not both", ErrShape)
	case w.Actions != nil:
		id, err := e.Identifier(*w.Identifier, true)
		if err != nil {
			return nil, "", err
		}
		a, err := ParseActions(*w.Actions)
		if err != nil {
			return nil, "", fmt.Errorf("%s: %w", id, err)
		}
		return []Row{{id, a}}, "", nil
	case w.Tables != nil:
		return e.runRow(*w.Identifier, *w.Tables)
	}
	return nil, "", fmt.Errorf("%w: a row needs actions", ErrShape)
}

// runRow translates a legacy {identifier: <db>, tables: [{name, verbs}]} row into table rows.
func (e Engine) runRow(db string, rules []wireRule) ([]Row, string, error) {
	id, err := e.Identifier(db, true)
	if err != nil || id == db {
		return nil, "", fmt.Errorf("%w: table rows need a bare database, got %q", ErrIdentifier, db)
	}
	db = strings.TrimSuffix(id, "/*")
	var out []Row
	for _, t := range rules {
		segs := strings.Split(t.Name, ".")
		if len(segs) != e.tableDepth-e.dbDepth {
			return nil, "", fmt.Errorf("%w: table %q", ErrIdentifier, t.Name)
		}
		tid, err := e.Identifier(db+"/"+strings.Join(segs, "/"), false)
		if err != nil {
			return nil, "", err
		}
		if len(t.Verbs) == 0 {
			return nil, "", fmt.Errorf("%w: table %s has no verbs", ErrAction, t.Name)
		}
		var a Actions
		for i, v := range t.Verbs {
			va, ok := verbs[v]
			if !ok || slices.Contains(t.Verbs[:i], v) {
				return nil, "", fmt.Errorf("%w: table %s: verb %q unknown or repeated", ErrAction, t.Name, v)
			}
			a |= va
		}
		out = append(out, Row{tid, a.closed()})
	}
	return out, db, nil
}

// ParseRows reads a level written in configuration: [{"identifier", "actions"}], no legacy shapes.
func ParseRows(e Engine, raw []byte) ([]Row, error) {
	if err := checkKeys(raw, bareKeys, false); err != nil {
		return nil, err
	}
	var wire []struct {
		Identifier *string   `json:"identifier"`
		Actions    *[]string `json:"actions"`
	}
	if err := json.Unmarshal(raw, &wire); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrShape, err)
	}
	rows := []Row{}
	for i, w := range wire {
		if w.Identifier == nil || w.Actions == nil {
			return nil, fmt.Errorf("row %d: %w: needs identifier and actions", i, ErrShape)
		}
		r, err := e.NewRow(*w.Identifier, *w.Actions)
		if err != nil {
			return nil, fmt.Errorf("row %d: %w", i, err)
		}
		rows = append(rows, r)
	}
	return rows, Check(rows)
}

// FindClaim returns the raw authorization_details value of a JWT payload; a duplicate top-level key
// fails, so a second copy of the claim cannot win. raw is nil when the claim is absent.
func FindClaim(payload []byte) (raw json.RawMessage, err error) {
	dec := json.NewDecoder(bytes.NewReader(payload))
	err = object(dec, nil, func(key string) error {
		if key != "authorization_details" {
			return skip(dec)
		}
		if err := dec.Decode(&raw); err != nil {
			return err
		}
		if raw == nil {
			raw = json.RawMessage("null")
		}
		return nil
	})
	return raw, err
}

// checkKeys walks the claim before decoding: encoding/json folds key case and lets a repeated key
// win, so every key must be exact, allowed and single, and the array at most MaxRows long.
func checkKeys(raw []byte, keys []string, rules bool) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	n := 0
	return array(dec, func() error {
		if n++; n > MaxRows {
			return fmt.Errorf("%w: more than %d", ErrTooManyRows, MaxRows)
		}
		return object(dec, keys, func(key string) error {
			if key != "tables" || !rules {
				return skip(dec)
			}
			return array(dec, func() error {
				return object(dec, ruleKeys, func(string) error { return skip(dec) })
			})
		})
	})
}

func delim(dec *json.Decoder, want json.Delim, what string) error {
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("%w: %v", ErrShape, err)
	}
	if tok != want {
		return fmt.Errorf("%w: must be %s", ErrShape, what)
	}
	return nil
}

func array(dec *json.Decoder, elem func() error) error {
	if err := delim(dec, '[', "an array"); err != nil {
		return err
	}
	for dec.More() {
		if err := elem(); err != nil {
			return err
		}
	}
	_, err := dec.Token()
	return err
}

// object walks one JSON object; allowed nil accepts any key, but every key may appear only once.
func object(dec *json.Decoder, allowed []string, value func(key string) error) error {
	if err := delim(dec, '{', "an object"); err != nil {
		return err
	}
	seen := map[string]bool{}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return fmt.Errorf("%w: %v", ErrShape, err)
		}
		key := tok.(string)
		switch {
		case allowed != nil && !slices.Contains(allowed, key):
			return fmt.Errorf("%w %q", ErrUnknownField, key)
		case seen[key]:
			return fmt.Errorf("%w %q", ErrDuplicateField, key)
		}
		seen[key] = true
		if err := value(key); err != nil {
			return err
		}
	}
	_, err := dec.Token()
	return err
}

func skip(dec *json.Decoder) error {
	var v json.RawMessage
	if err := dec.Decode(&v); err != nil {
		return fmt.Errorf("%w: %v", ErrShape, err)
	}
	return nil
}
