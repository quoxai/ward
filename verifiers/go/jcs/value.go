// Package jcs implements the `jcs-rfc8785` canonical profile (TRUST-LAYER P1
// draft section 1) for verifiers: RFC 8785 JSON Canonicalization Scheme with
// a strict JSON parser.
//
// Strings are held as UTF-16 code units, exactly like the JavaScript
// reference (ward-sdk src/jcs.ts), so that member names sort by UTF-16 code
// unit (RFC 8785 3.2.3) and unpaired surrogates survive parsing and are
// refused by the serialiser (LONE_SURROGATE).
//
// This package computes PLAIN RFC 8785, which is what a verifier computes.
// The P1 producer rule (refuse non-NFC strings) is not implemented: the Go
// standard library has no Unicode normalisation, and this module only
// verifies.
//
// Value model (a Value is one of):
//
//	nil      JSON null
//	bool     JSON true / false
//	float64  JSON number (IEEE 754 double, as in ECMAScript)
//	String   JSON string, UTF-16 code units
//	[]Value  JSON array
//	*Object  JSON object, members in document order
//
// Standard library only.
package jcs

import (
	"unicode/utf16"
	"unicode/utf8"
)

// Value is a JSON value in the model described in the package comment.
type Value = any

// String is a JSON string as UTF-16 code units (may hold unpaired surrogates).
type String []uint16

// Member is one object member.
type Member struct {
	Key   String
	Value Value
}

// Object is a JSON object; Members keeps document order and has no duplicate keys
// when produced by Parse.
type Object struct {
	Members []Member
}

// Str converts a Go (UTF-8) string to a String.
func Str(s string) String { return String(utf16.Encode([]rune(s))) }

// GoString converts to a Go string. ok is false when s holds an unpaired surrogate.
func (s String) GoString() (string, bool) {
	if !wellFormed(s) {
		return "", false
	}
	return string(utf16.Decode(s)), true
}

// Equal reports code-unit equality.
func (s String) Equal(o String) bool {
	if len(s) != len(o) {
		return false
	}
	for i := range s {
		if s[i] != o[i] {
			return false
		}
	}
	return true
}

// Get returns the member named name (a Go string) and whether it exists.
func (o *Object) Get(name string) (Value, bool) {
	if o == nil {
		return nil, false
	}
	k := Str(name)
	for _, m := range o.Members {
		if m.Key.Equal(k) {
			return m.Value, true
		}
	}
	return nil, false
}

// Without returns a shallow copy of o without the member named name.
func (o *Object) Without(name string) *Object {
	k := Str(name)
	out := &Object{Members: make([]Member, 0, len(o.Members))}
	for _, m := range o.Members {
		if !m.Key.Equal(k) {
			out.Members = append(out.Members, m)
		}
	}
	return out
}

// AsString returns v as a Go string when v is a well-formed String.
func AsString(v Value) (string, bool) {
	s, ok := v.(String)
	if !ok {
		return "", false
	}
	return s.GoString()
}

// AsObject returns v as an *Object.
func AsObject(v Value) (*Object, bool) {
	o, ok := v.(*Object)
	return o, ok && o != nil
}

// AsArray returns v as an array.
func AsArray(v Value) ([]Value, bool) {
	a, ok := v.([]Value)
	return a, ok
}

// UnitsFromUTF8 decodes strictly valid UTF-8 to UTF-16 code units.
func UnitsFromUTF8(b []byte) ([]uint16, bool) {
	if !utf8.Valid(b) {
		return nil, false
	}
	return utf16.Encode([]rune(string(b))), true
}

func wellFormed(s []uint16) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 0xd800 && c <= 0xdbff {
			if i+1 >= len(s) || s[i+1] < 0xdc00 || s[i+1] > 0xdfff {
				return false
			}
			i++
		} else if c >= 0xdc00 && c <= 0xdfff {
			return false
		}
	}
	return true
}
