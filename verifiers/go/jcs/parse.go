package jcs

import (
	"strconv"
)

// Parse parses JSON text (as UTF-16 code units) strictly: RFC 8259 grammar,
// duplicate member names refused (DUPLICATE_KEY) at every level after
// unescaping, escaped unpaired surrogates preserved so that Canonicalize can
// refuse them. Any other defect is PARSE_ERROR. Numbers are read as IEEE 754
// doubles with correct rounding (as ECMAScript Number(text) does); a literal
// beyond the double range becomes an infinity and is refused later as
// NON_FINITE.
func Parse(text []uint16) (Value, error) {
	p := &parser{s: text}
	v, err := p.value(0)
	if err != nil {
		return nil, err
	}
	p.ws()
	if p.i != len(p.s) {
		return nil, p.fail("trailing data")
	}
	return v, nil
}

// ParseUTF8 parses JSON text given as UTF-8 bytes. Invalid UTF-8 is PARSE_ERROR.
func ParseUTF8(b []byte) (Value, error) {
	units, ok := UnitsFromUTF8(b)
	if !ok {
		return nil, fail(ParseError, "invalid UTF-8")
	}
	return Parse(units)
}

type parser struct {
	s []uint16
	i int
}

func (p *parser) fail(m string) error {
	return fail(ParseError, m+" at offset "+strconv.Itoa(p.i))
}

func (p *parser) ws() {
	for p.i < len(p.s) {
		switch p.s[p.i] {
		case ' ', '\t', '\n', '\r':
			p.i++
		default:
			return
		}
	}
}

func (p *parser) peek() int {
	if p.i < len(p.s) {
		return int(p.s[p.i])
	}
	return -1
}

func (p *parser) literal(word string) bool {
	if p.i+len(word) > len(p.s) {
		return false
	}
	for k := 0; k < len(word); k++ {
		if p.s[p.i+k] != uint16(word[k]) {
			return false
		}
	}
	p.i += len(word)
	return true
}

func hexVal(c uint16) int {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0')
	case c >= 'a' && c <= 'f':
		return int(c-'a') + 10
	case c >= 'A' && c <= 'F':
		return int(c-'A') + 10
	}
	return -1
}

func (p *parser) str() (String, error) {
	p.i++ // opening quote
	out := String{}
	for {
		if p.i >= len(p.s) {
			return nil, p.fail("unterminated string")
		}
		c := p.s[p.i]
		p.i++
		switch {
		case c == '"':
			return out, nil
		case c == '\\':
			if p.i >= len(p.s) {
				return nil, p.fail("invalid escape")
			}
			e := p.s[p.i]
			p.i++
			switch e {
			case '"', '\\', '/':
				out = append(out, e)
			case 'b':
				out = append(out, 0x08)
			case 'f':
				out = append(out, 0x0c)
			case 'n':
				out = append(out, 0x0a)
			case 'r':
				out = append(out, 0x0d)
			case 't':
				out = append(out, 0x09)
			case 'u':
				if p.i+4 > len(p.s) {
					return nil, p.fail("invalid \\u escape")
				}
				u := 0
				for k := 0; k < 4; k++ {
					h := hexVal(p.s[p.i+k])
					if h < 0 {
						return nil, p.fail("invalid \\u escape")
					}
					u = u<<4 | h
				}
				p.i += 4
				out = append(out, uint16(u))
			default:
				return nil, p.fail("invalid escape")
			}
		case c < 0x20:
			return nil, p.fail("unescaped control character")
		default:
			out = append(out, c)
		}
	}
}

func isDigit(c int) bool { return c >= '0' && c <= '9' }

// number scans -?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)? like the reference.
func (p *parser) number() (Value, error) {
	start := p.i
	if p.peek() == '-' {
		p.i++
	}
	switch {
	case p.peek() == '0':
		p.i++
	case isDigit(p.peek()):
		for isDigit(p.peek()) {
			p.i++
		}
	default:
		p.i = start
		return nil, p.fail("unexpected token")
	}
	if p.peek() == '.' && p.i+1 < len(p.s) && isDigit(int(p.s[p.i+1])) {
		p.i++
		for isDigit(p.peek()) {
			p.i++
		}
	}
	if c := p.peek(); c == 'e' || c == 'E' {
		save := p.i
		p.i++
		if c := p.peek(); c == '+' || c == '-' {
			p.i++
		}
		if !isDigit(p.peek()) {
			p.i = save // the optional exponent group did not match
		} else {
			for isDigit(p.peek()) {
				p.i++
			}
		}
	}
	lit := make([]byte, p.i-start)
	for k := range lit {
		lit[k] = byte(p.s[start+k])
	}
	f, err := strconv.ParseFloat(string(lit), 64)
	if err != nil {
		if ne, ok := err.(*strconv.NumError); !ok || ne.Err != strconv.ErrRange {
			return nil, p.fail("bad number")
		}
		// ErrRange: f is the correctly signed infinity or zero, as Number() gives.
	}
	return f, nil
}

func (p *parser) value(depth int) (Value, error) {
	p.ws()
	if c := p.peek(); (c == '{' || c == '[') && depth+1 > MaxDepth {
		return nil, fail(DepthExceeded, "nesting deeper than "+strconv.Itoa(MaxDepth)+" at offset "+strconv.Itoa(p.i))
	}
	switch c := p.peek(); {
	case c == '{':
		p.i++
		o := &Object{Members: []Member{}}
		seen := map[string]struct{}{}
		p.ws()
		if p.peek() == '}' {
			p.i++
			return o, nil
		}
		for {
			p.ws()
			if p.peek() != '"' {
				return nil, p.fail("expected member name")
			}
			k, err := p.str()
			if err != nil {
				return nil, err
			}
			id := unitsKey(k)
			if _, dup := seen[id]; dup {
				return nil, fail(DuplicateKey, "duplicate member name")
			}
			seen[id] = struct{}{}
			p.ws()
			if p.peek() != ':' {
				return nil, p.fail(`expected ":"`)
			}
			p.i++
			v, err := p.value(depth + 1)
			if err != nil {
				return nil, err
			}
			o.Members = append(o.Members, Member{Key: k, Value: v})
			p.ws()
			switch p.peek() {
			case ',':
				p.i++
				continue
			case '}':
				p.i++
				return o, nil
			}
			return nil, p.fail(`expected "," or "}"`)
		}
	case c == '[':
		p.i++
		a := []Value{}
		p.ws()
		if p.peek() == ']' {
			p.i++
			return a, nil
		}
		for {
			v, err := p.value(depth + 1)
			if err != nil {
				return nil, err
			}
			a = append(a, v)
			p.ws()
			switch p.peek() {
			case ',':
				p.i++
				continue
			case ']':
				p.i++
				return a, nil
			}
			return nil, p.fail(`expected "," or "]"`)
		}
	case c == '"':
		return p.str()
	case p.literal("true"):
		return true, nil
	case p.literal("false"):
		return false, nil
	case p.literal("null"):
		return nil, nil
	}
	return p.number()
}

func unitsKey(s String) string {
	b := make([]byte, 2*len(s))
	for i, u := range s {
		b[2*i] = byte(u >> 8)
		b[2*i+1] = byte(u)
	}
	return string(b)
}
