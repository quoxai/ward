// Package wardcanon implements the `ward-canon-1` canonical profile (WARD
// SPEC 3.2, WARD-CANON-1), used for every WARD v0.2 hash.
//
// STUB (TRUST-LAYER P9 red step): every call refuses with NOT_IMPLEMENTED.
package wardcanon

import "github.com/quoxai/ward/verifiers/go/jcs"

// Error codes shared with vectors/trust/canon/ward-canon-1.
const (
	DuplicateKey     = "DUPLICATE_KEY"
	NonFinite        = "NON_FINITE"
	IntegerRange     = "INTEGER_RANGE"
	NonInteger       = "NON_INTEGER"
	LoneSurrogate    = "LONE_SURROGATE"
	NonNFC           = "NON_NFC"
	DepthExceeded    = "DEPTH_EXCEEDED"
	UnsupportedValue = "UNSUPPORTED_VALUE"
	// NFCUnverifiable is this verifier's own refusal: the string may be NFC,
	// but deciding it needs Unicode data the Go standard library does not ship.
	NFCUnverifiable = "NFC_UNVERIFIABLE"
)

// Error carries one of the codes above.
type Error struct {
	Code string
	Msg  string
}

func (e *Error) Error() string { return e.Code + ": " + e.Msg }

// NFC is the outcome of an NFC decision.
type NFC int

// NFC outcomes.
const (
	IsNFC NFC = iota
	NotNFC
	Unknown
)

// Latin1NFDPairs lists (ASCII base, combining mark, composed Latin-1 letter).
var Latin1NFDPairs = [][3]rune{}

// CheckNFC decides whether a well-formed string is NFC.
func CheckNFC(s jcs.String) NFC { return Unknown }

// Canonicalize returns the ward-canon-1 bytes of v.
func Canonicalize(v jcs.Value) ([]byte, error) {
	return nil, &Error{Code: "NOT_IMPLEMENTED", Msg: "stub"}
}

// Encode is Canonicalize, with the NFC rule skipped when checkNFC is false.
func Encode(v jcs.Value, checkNFC bool) ([]byte, error) {
	return nil, &Error{Code: "NOT_IMPLEMENTED", Msg: "stub"}
}
