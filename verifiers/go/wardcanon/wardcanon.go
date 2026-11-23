// Package wardcanon implements the `ward-canon-1` canonical profile (WARD
// SPEC 3.2, WARD-CANON-1), used for every WARD v0.2 hash:
//
//  1. UTF-8, no insignificant whitespace, minimal string escaping (the same
//     escaping as RFC 8785 and JSON.stringify).
//  2. Object member names sorted by their UTF-8 bytes (not UTF-16 code
//     units: U+E000 sorts before U+10000), at every level.
//  3. Strings and member names must be well-formed Unicode and already in
//     NFC; a string that is not is REJECTED, never repaired.
//  4. Numbers must be integers within +-(2^53 - 1); anything else is rejected.
//  5. Duplicate member names are rejected by the parser (jcs.Parse).
//
// Nesting deeper than 128 is DEPTH_EXCEEDED (CANON.md section 3).
//
// Values use the jcs package model (nil, bool, float64, jcs.String,
// []jcs.Value, *jcs.Object), so a document parsed once with jcs.ParseUTF8
// (which rejects duplicate member names) can be canonicalised under either
// profile.
//
// NFC, honestly: the Go standard library has no Unicode normalisation, and
// this module is standard library only. NFC is decided from two facts that
// the vector generator re-derives from String.prototype.normalize on every
// run (vectors/trust/canon/ward-canon-1/cases.json, nfc_tables):
//
//   - every code point in U+0000..U+00FF is NFC and no two of them compose,
//     so a string made only of them is NFC;
//   - Latin1NFDPairs lists every (ASCII base, combining mark) pair that
//     composes to a Latin-1 letter, so a string holding such a base
//     immediately followed by that mark, and no other code point outside
//     U+0000..U+00FF, is NOT NFC.
//
// Every other string is undecidable here (one undecidable code point makes
// the whole string undecidable) and is refused with NFC_UNVERIFIABLE: a
// refusal, never an accept. A definite failure anywhere
// in a value (NON_NFC, NON_INTEGER, ...) is reported in preference to an
// undecidable string.
//
// Standard library only.
package wardcanon

import (
	"bytes"
	"math"
	"sort"
	"strconv"
	"unicode/utf16"

	"github.com/quoxai/ward/verifiers/go/jcs"
)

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
	// NFCUnverifiable is this verifier's own refusal: the string may well be
	// NFC, but deciding it needs Unicode data the Go standard library does not
	// ship. It is never an accept.
	NFCUnverifiable = "NFC_UNVERIFIABLE"
)

// MaxDepth is the nesting limit (container counts: [] is depth 1).
const MaxDepth = jcs.MaxDepth

// MaxSafeInteger is 2^53 - 1 (SPEC 3.2 rule 4).
const MaxSafeInteger = float64(1<<53 - 1)

// Error carries one of the codes above.
type Error struct {
	Code string
	Msg  string
}

func (e *Error) Error() string { return e.Code + ": " + e.Msg }

func fail(code, msg string) error { return &Error{Code: code, Msg: msg} }

// NFC is the outcome of an NFC decision.
type NFC int

// NFC outcomes.
const (
	IsNFC NFC = iota
	NotNFC
	Unknown
)

func (n NFC) String() string {
	return [...]string{"IsNFC", "NotNFC", "Unknown"}[n]
}

// Latin1NFDPairs lists (ASCII base, combining mark, composed Latin-1 letter)
// for every Latin-1 letter with a canonical decomposition. The conformance
// test asserts it equals nfc_tables.latin1_nfd_pairs in the vectors, which the
// generator derives from String.prototype.normalize.
var Latin1NFDPairs = [][3]rune{
	{'A', 0x300, 0xc0}, {'A', 0x301, 0xc1}, {'A', 0x302, 0xc2}, {'A', 0x303, 0xc3}, {'A', 0x308, 0xc4}, {'A', 0x30a, 0xc5},
	{'C', 0x327, 0xc7},
	{'E', 0x300, 0xc8}, {'E', 0x301, 0xc9}, {'E', 0x302, 0xca}, {'E', 0x308, 0xcb},
	{'I', 0x300, 0xcc}, {'I', 0x301, 0xcd}, {'I', 0x302, 0xce}, {'I', 0x308, 0xcf},
	{'N', 0x303, 0xd1},
	{'O', 0x300, 0xd2}, {'O', 0x301, 0xd3}, {'O', 0x302, 0xd4}, {'O', 0x303, 0xd5}, {'O', 0x308, 0xd6},
	{'U', 0x300, 0xd9}, {'U', 0x301, 0xda}, {'U', 0x302, 0xdb}, {'U', 0x308, 0xdc},
	{'Y', 0x301, 0xdd},
	{'a', 0x300, 0xe0}, {'a', 0x301, 0xe1}, {'a', 0x302, 0xe2}, {'a', 0x303, 0xe3}, {'a', 0x308, 0xe4}, {'a', 0x30a, 0xe5},
	{'c', 0x327, 0xe7},
	{'e', 0x300, 0xe8}, {'e', 0x301, 0xe9}, {'e', 0x302, 0xea}, {'e', 0x308, 0xeb},
	{'i', 0x300, 0xec}, {'i', 0x301, 0xed}, {'i', 0x302, 0xee}, {'i', 0x308, 0xef},
	{'n', 0x303, 0xf1},
	{'o', 0x300, 0xf2}, {'o', 0x301, 0xf3}, {'o', 0x302, 0xf4}, {'o', 0x303, 0xf5}, {'o', 0x308, 0xf6},
	{'u', 0x300, 0xf9}, {'u', 0x301, 0xfa}, {'u', 0x302, 0xfb}, {'u', 0x308, 0xfc},
	{'y', 0x301, 0xfd}, {'y', 0x308, 0xff},
}

var composes = func() map[[2]uint16]bool {
	m := make(map[[2]uint16]bool, len(Latin1NFDPairs))
	for _, p := range Latin1NFDPairs {
		m[[2]uint16{uint16(p[0]), uint16(p[1])}] = true
	}
	return m
}()

// CheckNFC decides whether s is NFC, as far as the tables allow (see the
// package comment). s must be well-formed (no unpaired surrogate).
//
// A code point is decidable here when it is in U+0000..U+00FF, or is the mark
// of a Latin1NFDPairs entry right after its base. One undecidable code point
// makes the whole string Unknown, even when a pair elsewhere in it looks
// non-NFC: NFC status can depend on neighbouring characters (canonical
// reordering, composition with a following mark), and Python and TypeScript
// decide the same way (CANON.md section 4).
func CheckNFC(s jcs.String) NFC {
	pair := false
	for i, c := range s {
		if c <= 0xff {
			continue
		}
		if i > 0 && composes[[2]uint16{s[i-1], c}] {
			pair = true
			continue
		}
		return Unknown
	}
	if pair {
		return NotNFC
	}
	return IsNFC
}

func wellFormed(s jcs.String) bool {
	_, ok := s.GoString()
	return ok
}

// Canonicalize returns the ward-canon-1 bytes of v, or an *Error.
func Canonicalize(v jcs.Value) ([]byte, error) { return Encode(v, true) }

// Encode is Canonicalize with the NFC rule applied only when checkNFC is
// true. Well-formedness is always required. Encode(v, false) is for callers
// that have already decided NFC themselves (the chain walker's Step 0); the
// bytes never depend on the NFC rule, only acceptance does.
func Encode(v jcs.Value, checkNFC bool) ([]byte, error) {
	e := &encoder{checkNFC: checkNFC}
	if err := e.value(v, 0); err != nil {
		return nil, err
	}
	if e.undecided {
		return nil, fail(NFCUnverifiable, "a string outside U+0000..U+00FF needs Unicode normalisation data to decide NFC; refused, not accepted")
	}
	return e.out.Bytes(), nil
}

type encoder struct {
	out       bytes.Buffer
	checkNFC  bool
	undecided bool
}

// str validates a string or member name (well-formed, then NFC).
func (e *encoder) check(s jcs.String) error {
	if !wellFormed(s) {
		return fail(LoneSurrogate, "string contains an unpaired surrogate (SPEC 3.2 rule 3)")
	}
	if !e.checkNFC {
		return nil
	}
	switch CheckNFC(s) {
	case NotNFC:
		return fail(NonNFC, "string is not in NFC (SPEC 3.2 rule 3 rejects, never repairs)")
	case Unknown:
		e.undecided = true
	}
	return nil
}

func (e *encoder) writeString(s jcs.String) {
	const hexd = "0123456789abcdef"
	e.out.WriteByte('"')
	for _, r := range string(utf16.Decode(s)) {
		switch {
		case r == '"':
			e.out.WriteString(`\"`)
		case r == '\\':
			e.out.WriteString(`\\`)
		case r == '\b':
			e.out.WriteString(`\b`)
		case r == '\t':
			e.out.WriteString(`\t`)
		case r == '\n':
			e.out.WriteString(`\n`)
		case r == '\f':
			e.out.WriteString(`\f`)
		case r == '\r':
			e.out.WriteString(`\r`)
		case r < 0x20:
			e.out.WriteString(`\u00`)
			e.out.WriteByte(hexd[r>>4])
			e.out.WriteByte(hexd[r&0xf])
		default:
			e.out.WriteRune(r)
		}
	}
	e.out.WriteByte('"')
}

// FormatInteger serialises a WARD integer: exact decimal, no sign on zero,
// no fraction, no exponent. Errors: NON_FINITE, NON_INTEGER, INTEGER_RANGE.
func FormatInteger(x float64) (string, error) {
	if math.IsNaN(x) || math.IsInf(x, 0) {
		return "", fail(NonFinite, "non-finite number")
	}
	if x != math.Trunc(x) {
		return "", fail(NonInteger, "ward-canon-1 defines no serialisation for a non-integer (SPEC 3.2 rule 4)")
	}
	if math.Abs(x) > MaxSafeInteger {
		return "", fail(IntegerRange, "integer outside +-(2^53 - 1) (SPEC 3.2 rule 4)")
	}
	return strconv.FormatInt(int64(x), 10), nil
}

func (e *encoder) value(v jcs.Value, depth int) error {
	switch v.(type) {
	case []jcs.Value, *jcs.Object:
		if depth+1 > MaxDepth {
			return fail(DepthExceeded, "nesting deeper than "+strconv.Itoa(MaxDepth))
		}
	}
	switch x := v.(type) {
	case nil:
		e.out.WriteString("null")
	case bool:
		if x {
			e.out.WriteString("true")
		} else {
			e.out.WriteString("false")
		}
	case float64:
		s, err := FormatInteger(x)
		if err != nil {
			return err
		}
		e.out.WriteString(s)
	case jcs.String:
		if err := e.check(x); err != nil {
			return err
		}
		e.writeString(x)
	case []jcs.Value:
		e.out.WriteByte('[')
		for i, el := range x {
			if i > 0 {
				e.out.WriteByte(',')
			}
			if err := e.value(el, depth+1); err != nil {
				return err
			}
		}
		e.out.WriteByte(']')
	case *jcs.Object:
		if x == nil {
			return fail(UnsupportedValue, "nil object")
		}
		// Member names are checked first (as ward-sdk does), then values in sorted order.
		type part struct {
			key  []byte
			name jcs.String
			val  jcs.Value
		}
		parts := make([]part, len(x.Members))
		for i, m := range x.Members {
			if err := e.check(m.Key); err != nil {
				return err
			}
			parts[i] = part{[]byte(string(utf16.Decode(m.Key))), m.Key, m.Value}
		}
		sort.SliceStable(parts, func(i, j int) bool { return bytes.Compare(parts[i].key, parts[j].key) < 0 })
		e.out.WriteByte('{')
		for i, p := range parts {
			if i > 0 {
				e.out.WriteByte(',')
			}
			e.writeString(p.name)
			e.out.WriteByte(':')
			if err := e.value(p.val, depth+1); err != nil {
				return err
			}
		}
		e.out.WriteByte('}')
	default:
		return fail(UnsupportedValue, "value is not in the JSON model")
	}
	return nil
}
