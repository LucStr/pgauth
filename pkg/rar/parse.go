package rar

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
)

// Default is the token level of a token without an authorization_details claim.
func Default() []Row { return []Row{{"*", Read}} }

// wireRow is one claim row.
type wireRow struct {
	Type       *string   `json:"type"`
	Locations  []string  `json:"locations"`
	Identifier *string   `json:"identifier"`
	Actions    *[]string `json:"actions"`
}

var (
	rowKeys  = []string{"type", "locations", "identifier", "actions"}
	bareKeys = []string{"identifier", "actions"}
)

// Parse reads an authorization_details claim and returns the token level of rows of e.Type. Rows of
// other types are skipped once their keys check out. nil raw (no claim) is Default; [] grants nothing.
func Parse(e Engine, audience string, raw []byte) ([]Row, error) {
	if raw == nil {
		return Default(), nil
	}
	if err := checkKeys(raw, rowKeys); err != nil {
		return nil, err
	}
	var wire []wireRow
	if err := json.Unmarshal(raw, &wire); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrShape, err)
	}
	rows := []Row{}
	for i, w := range wire {
		if w.Type == nil || *w.Type == "" {
			return nil, fmt.Errorf("row %d: %w: no type", i, ErrShape)
		}
		if *w.Type != e.Type {
			continue
		}
		if len(w.Locations) != 1 || w.Locations[0] != audience {
			return nil, fmt.Errorf("row %d: %w: locations must be exactly [%q]", i, ErrLocation, audience)
		}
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

// ParseRows reads a level written in configuration: [{"identifier", "actions"}].
func ParseRows(e Engine, raw []byte) ([]Row, error) {
	if err := checkKeys(raw, bareKeys); err != nil {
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
func checkKeys(raw []byte, keys []string) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	n := 0
	return array(dec, func() error {
		if n++; n > MaxRows {
			return fmt.Errorf("%w: more than %d", ErrTooManyRows, MaxRows)
		}
		return object(dec, keys, func(string) error { return skip(dec) })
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
