package jcs

// Canonicalize returns the plain RFC 8785 canonical form of v as UTF-8 bytes.
func Canonicalize(v Value) ([]byte, error) { return nil, fail(UnsupportedValue, "not implemented") }

// Parse parses JSON text given as UTF-16 code units, strictly.
func Parse(text []uint16) (Value, error) { return nil, fail(ParseError, "not implemented") }

// ParseUTF8 parses JSON text given as UTF-8 bytes, strictly.
func ParseUTF8(b []byte) (Value, error) { return nil, fail(ParseError, "not implemented") }
