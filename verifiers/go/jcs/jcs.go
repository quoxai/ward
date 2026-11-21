package jcs

import (
	"math"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
)

// Canonicalize returns the plain RFC 8785 canonical form of v as UTF-8 bytes.
//
// Errors (as *Error): NON_FINITE for NaN or an infinity, LONE_SURROGATE for a
// string or member name holding an unpaired surrogate, UNSUPPORTED_VALUE for
// a Go value outside the model, DEPTH_EXCEEDED for nesting deeper than
// MaxDepth. Within an object, member names are checked in
// document order before any member value, then values in canonical order,
// matching the reference.
func Canonicalize(v Value) ([]byte, error) {
	var out []uint16
	out, err := serialize(out, v, 0)
	if err != nil {
		return nil, err
	}
	// out is well formed (lone surrogates were refused), so this is exact UTF-8.
	return []byte(string(utf16.Decode(out))), nil
}

func appendASCII(out []uint16, s string) []uint16 {
	for i := 0; i < len(s); i++ {
		out = append(out, uint16(s[i]))
	}
	return out
}

func serializeString(out []uint16, s String) ([]uint16, error) {
	if !wellFormed(s) {
		return nil, fail(LoneSurrogate, "string contains an unpaired surrogate")
	}
	const hexd = "0123456789abcdef"
	out = append(out, '"')
	for _, c := range s {
		switch {
		case c == 0x22:
			out = append(out, '\\', '"')
		case c == 0x5c:
			out = append(out, '\\', '\\')
		case c == 0x08:
			out = append(out, '\\', 'b')
		case c == 0x09:
			out = append(out, '\\', 't')
		case c == 0x0a:
			out = append(out, '\\', 'n')
		case c == 0x0c:
			out = append(out, '\\', 'f')
		case c == 0x0d:
			out = append(out, '\\', 'r')
		case c < 0x20:
			out = append(out, '\\', 'u', '0', '0', uint16(hexd[c>>4]), uint16(hexd[c&0xf]))
		default:
			out = append(out, c)
		}
	}
	return append(out, '"'), nil
}

// compareUTF16 orders member names by UTF-16 code unit (RFC 8785 3.2.3).
func compareUTF16(a, b String) int {
	n := len(a)
	if len(b) < n {
		n = len(b)
	}
	for i := 0; i < n; i++ {
		if a[i] != b[i] {
			return int(a[i]) - int(b[i])
		}
	}
	return len(a) - len(b)
}

func serialize(out []uint16, v Value, depth int) ([]uint16, error) {
	switch v.(type) {
	case []Value, *Object:
		if depth+1 > MaxDepth {
			return nil, fail(DepthExceeded, "nesting deeper than "+strconv.Itoa(MaxDepth))
		}
	}
	switch x := v.(type) {
	case nil:
		return appendASCII(out, "null"), nil
	case bool:
		if x {
			return appendASCII(out, "true"), nil
		}
		return appendASCII(out, "false"), nil
	case float64:
		s, err := FormatNumber(x)
		if err != nil {
			return nil, err
		}
		return appendASCII(out, s), nil
	case String:
		return serializeString(out, x)
	case []Value:
		out = append(out, '[')
		for i, e := range x {
			if i > 0 {
				out = append(out, ',')
			}
			var err error
			if out, err = serialize(out, e, depth+1); err != nil {
				return nil, err
			}
		}
		return append(out, ']'), nil
	case *Object:
		if x == nil {
			return nil, fail(UnsupportedValue, "nil object")
		}
		type part struct {
			key  String
			text []uint16
			val  Value
		}
		parts := make([]part, len(x.Members))
		for i, m := range x.Members {
			ks, err := serializeString(nil, m.Key)
			if err != nil {
				return nil, err
			}
			parts[i] = part{m.Key, ks, m.Value}
		}
		sort.SliceStable(parts, func(i, j int) bool { return compareUTF16(parts[i].key, parts[j].key) < 0 })
		out = append(out, '{')
		for i, p := range parts {
			if i > 0 {
				out = append(out, ',')
			}
			out = append(out, p.text...)
			out = append(out, ':')
			var err error
			if out, err = serialize(out, p.val, depth+1); err != nil {
				return nil, err
			}
		}
		return append(out, '}'), nil
	}
	return nil, fail(UnsupportedValue, "value is not in the JSON model")
}

// FormatNumber is ECMAScript Number::toString(x) (ECMA-262 6.1.6.1.20), which
// RFC 8785 3.2.2.3 adopts: the shortest digit string that round-trips, in
// plain notation for exponents in [-6, 21) and exponent notation otherwise.
// -0 serialises as "0"; NaN and the infinities are NON_FINITE.
func FormatNumber(x float64) (string, error) {
	if math.IsNaN(x) || math.IsInf(x, 0) {
		return "", fail(NonFinite, "number "+strconv.FormatFloat(x, 'g', -1, 64)+" is not permitted")
	}
	if x == 0 {
		return "0", nil
	}
	sign := ""
	if x < 0 {
		sign = "-"
		x = -x
	}
	// 'e' with precision -1 gives the shortest round-trip digits: d[.ddd]e±XX.
	e := strconv.FormatFloat(x, 'e', -1, 64)
	mant, expPart, _ := strings.Cut(e, "e")
	digits := strings.Replace(mant, ".", "", 1)
	exp, err := strconv.Atoi(expPart)
	if err != nil {
		return "", fail(UnsupportedValue, "number formatting")
	}
	k := len(digits)
	n := exp + 1 // the decimal point sits after n digits
	var b strings.Builder
	b.WriteString(sign)
	switch {
	case k <= n && n <= 21:
		b.WriteString(digits)
		b.WriteString(strings.Repeat("0", n-k))
	case 0 < n && n <= 21:
		b.WriteString(digits[:n])
		b.WriteByte('.')
		b.WriteString(digits[n:])
	case -6 < n && n <= 0:
		b.WriteString("0.")
		b.WriteString(strings.Repeat("0", -n))
		b.WriteString(digits)
	default:
		b.WriteByte(digits[0])
		if k > 1 {
			b.WriteByte('.')
			b.WriteString(digits[1:])
		}
		b.WriteByte('e')
		if n-1 >= 0 {
			b.WriteByte('+')
		}
		b.WriteString(strconv.Itoa(n - 1))
	}
	return b.String(), nil
}
