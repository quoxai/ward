package cose

import (
	"bytes"
	"encoding/binary"
	"sort"
	"unicode/utf8"
)

// CBOR value model (RFC 8949), exactly the types the COSE_Sign1 shapes use.
// An Item is one of: Int, Bytes, Text, Array, *Map, Tag, bool, nil (null).
type Item = any

// Int is a CBOR unsigned or negative integer (magnitude limited to 2^53-1, as in the reference).
type Int int64

// Bytes is a CBOR byte string.
type Bytes []byte

// Text is a CBOR text string.
type Text string

// Array is a CBOR array.
type Array []Item

// Entry is one map entry.
type Entry struct {
	Key   Item
	Value Item
}

// Map is a CBOR map with Int or Text keys, in decoded order.
type Map struct {
	Entries []Entry
}

// Tag is a CBOR tagged item.
type Tag struct {
	Number uint64
	Value  Item
}

// maxSafe is 2^53-1: integers and lengths beyond it are refused, as in the reference.
const maxSafe = 1<<53 - 1

func head(major byte, n uint64) []byte {
	switch {
	case n < 24:
		return []byte{major<<5 | byte(n)}
	case n < 0x100:
		return []byte{major<<5 | 24, byte(n)}
	case n < 0x10000:
		b := []byte{major<<5 | 25, 0, 0}
		binary.BigEndian.PutUint16(b[1:], uint16(n))
		return b
	case n < 0x100000000:
		b := []byte{major<<5 | 26, 0, 0, 0, 0}
		binary.BigEndian.PutUint32(b[1:], uint32(n))
		return b
	}
	b := make([]byte, 9)
	b[0] = major<<5 | 27
	binary.BigEndian.PutUint64(b[1:], n)
	return b
}

// Encode is deterministic CBOR (RFC 8949 4.2.1): shortest heads, definite
// lengths, map entries sorted by the bytewise order of their encoded keys.
func Encode(v Item) ([]byte, error) {
	switch x := v.(type) {
	case nil:
		return []byte{0xf6}, nil
	case bool:
		if x {
			return []byte{0xf5}, nil
		}
		return []byte{0xf4}, nil
	case Int:
		if x > maxSafe || x < -maxSafe {
			return nil, cborError("only safe integers are supported")
		}
		if x >= 0 {
			return head(0, uint64(x)), nil
		}
		return head(1, uint64(-1-x)), nil
	case Text:
		if !utf8.ValidString(string(x)) {
			return nil, cborError("text is not UTF-8")
		}
		return append(head(3, uint64(len(x))), x...), nil
	case Bytes:
		return append(head(2, uint64(len(x))), x...), nil
	case Array:
		out := head(4, uint64(len(x)))
		for _, e := range x {
			b, err := Encode(e)
			if err != nil {
				return nil, err
			}
			out = append(out, b...)
		}
		return out, nil
	case *Map:
		type kv struct{ k, v []byte }
		pairs := make([]kv, 0, len(x.Entries))
		for _, e := range x.Entries {
			k, err := Encode(e.Key)
			if err != nil {
				return nil, err
			}
			val, err := Encode(e.Value)
			if err != nil {
				return nil, err
			}
			pairs = append(pairs, kv{k, val})
		}
		sort.SliceStable(pairs, func(i, j int) bool { return bytes.Compare(pairs[i].k, pairs[j].k) < 0 })
		out := head(5, uint64(len(pairs)))
		for _, p := range pairs {
			out = append(append(out, p.k...), p.v...)
		}
		return out, nil
	case Tag:
		b, err := Encode(x.Value)
		if err != nil {
			return nil, err
		}
		return append(head(6, x.Number), b...), nil
	}
	return nil, cborError("unsupported value")
}

type cborError string

func (e cborError) Error() string { return "cbor: " + string(e) }

// maxDepth matches the reference decoder's nesting limit.
const maxDepth = 16

type decoder struct {
	b []byte
	i int
}

// Decode is a strict decode of the supported subset: integers, byte and text
// strings (text must be valid UTF-8), arrays, maps with Int or Text keys and
// no duplicates, tags, false/true/null. Definite lengths only; floats,
// undefined, other simple values, indefinite lengths, integers or lengths
// above 2^53-1, nesting deeper than 16 and trailing bytes are refused.
// Non-shortest heads are accepted (as the reference does).
func Decode(b []byte) (Item, error) {
	d := &decoder{b: b}
	v, err := d.item(0)
	if err != nil {
		return nil, err
	}
	if d.i != len(d.b) {
		return nil, cborError("trailing bytes")
	}
	return v, nil
}

func (d *decoder) need(n uint64) error {
	if uint64(len(d.b)-d.i) < n {
		return cborError("truncated")
	}
	return nil
}

func (d *decoder) arg(info byte) (uint64, error) {
	var n uint64
	switch {
	case info < 24:
		return uint64(info), nil
	case info == 24:
		if err := d.need(1); err != nil {
			return 0, err
		}
		n = uint64(d.b[d.i])
		d.i++
	case info == 25:
		if err := d.need(2); err != nil {
			return 0, err
		}
		n = uint64(binary.BigEndian.Uint16(d.b[d.i:]))
		d.i += 2
	case info == 26:
		if err := d.need(4); err != nil {
			return 0, err
		}
		n = uint64(binary.BigEndian.Uint32(d.b[d.i:]))
		d.i += 4
	case info == 27:
		if err := d.need(8); err != nil {
			return 0, err
		}
		n = binary.BigEndian.Uint64(d.b[d.i:])
		d.i += 8
		if n > maxSafe {
			return 0, cborError("integer too large")
		}
	default:
		return 0, cborError("indefinite or reserved length")
	}
	return n, nil
}

func (d *decoder) item(depth int) (Item, error) {
	if depth > maxDepth {
		return nil, cborError("nesting too deep")
	}
	if err := d.need(1); err != nil {
		return nil, err
	}
	ib := d.b[d.i]
	d.i++
	major, info := ib>>5, ib&0x1f
	if major == 7 {
		switch info {
		case 20:
			return false, nil
		case 21:
			return true, nil
		case 22:
			return nil, nil
		}
		return nil, cborError("unsupported simple/float")
	}
	n, err := d.arg(info)
	if err != nil {
		return nil, err
	}
	switch major {
	case 0:
		return Int(n), nil
	case 1:
		return Int(-1 - int64(n)), nil
	case 2, 3:
		if err := d.need(n); err != nil {
			return nil, err
		}
		raw := d.b[d.i : d.i+int(n)]
		d.i += int(n)
		if major == 2 {
			return Bytes(append([]byte{}, raw...)), nil
		}
		if !utf8.Valid(raw) {
			return nil, cborError("invalid UTF-8 text string")
		}
		return Text(raw), nil
	case 4:
		a := Array{}
		for k := uint64(0); k < n; k++ {
			e, err := d.item(depth + 1)
			if err != nil {
				return nil, err
			}
			a = append(a, e)
		}
		return a, nil
	case 5:
		m := &Map{}
		for k := uint64(0); k < n; k++ {
			key, err := d.item(depth + 1)
			if err != nil {
				return nil, err
			}
			switch key.(type) {
			case Int, Text:
			default:
				return nil, cborError("map key must be int or text")
			}
			if _, dup := m.Get(key); dup {
				return nil, cborError("duplicate map key")
			}
			val, err := d.item(depth + 1)
			if err != nil {
				return nil, err
			}
			m.Entries = append(m.Entries, Entry{Key: key, Value: val})
		}
		return m, nil
	case 6:
		v, err := d.item(depth + 1)
		if err != nil {
			return nil, err
		}
		return Tag{Number: n, Value: v}, nil
	}
	return nil, cborError("unsupported major type")
}

// Get returns the value under an Int or Text key.
func (m *Map) Get(key Item) (Item, bool) {
	if m == nil {
		return nil, false
	}
	for _, e := range m.Entries {
		if e.Key == key {
			return e.Value, true
		}
	}
	return nil, false
}
