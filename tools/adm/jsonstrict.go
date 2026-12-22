package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Check the entire JSON tree before typed decoding. The standard library
// accepts duplicate names and case-insensitive struct aliases; reject both
// ambiguous forms, including escaped spellings, at this boundary.
func foldedJSONKey(s string) string {
	var b strings.Builder
	for _, r := range s {
		lowest := r
		for n := unicode.SimpleFold(r); n != r; n = unicode.SimpleFold(n) {
			if n < lowest {
				lowest = n
			}
		}
		b.WriteRune(lowest)
	}
	return b.String()
}

func validateJSONTree(b []byte) error {
	return validateJSONTreeLimits(b, 64<<10, 32768)
}

// Persisted queues have a larger, separately bounded schema than RPC input.
func validateJSONTreeLimits(b []byte, maxBytes, maxTokens int) error {
	if len(b) > maxBytes || !utf8.Valid(b) {
		return errors.New("invalid JSON size or encoding")
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	tokens := 0
	next := func() (json.Token, error) {
		tokens++
		if tokens > maxTokens {
			return nil, errors.New("JSON token limit exceeded")
		}
		return d.Token()
	}
	var walk func(int) error
	walk = func(depth int) error {
		if depth > 32 {
			return errors.New("JSON nesting limit exceeded")
		}
		t, err := next()
		if err != nil {
			return err
		}
		switch t {
		case json.Delim('{'):
			seen := map[string]struct{}{}
			for d.More() {
				k, err := next()
				if err != nil {
					return err
				}
				key, ok := k.(string)
				if !ok {
					return errors.New("JSON object key required")
				}
				folded := foldedJSONKey(key)
				if _, ok := seen[folded]; ok {
					return errors.New("duplicate JSON object key")
				}
				seen[folded] = struct{}{}
				if err := walk(depth + 1); err != nil {
					return err
				}
			}
			t, err = next()
			if err != nil || t != json.Delim('}') {
				return errors.New("invalid JSON object")
			}
		case json.Delim('['):
			for d.More() {
				if err := walk(depth + 1); err != nil {
					return err
				}
			}
			t, err = next()
			if err != nil || t != json.Delim(']') {
				return errors.New("invalid JSON array")
			}
		case json.Delim('}'), json.Delim(']'):
			return errors.New("unexpected JSON delimiter")
		}
		return nil
	}
	if err := walk(1); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return errors.New("trailing JSON input")
	}
	return nil
}
