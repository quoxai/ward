package cose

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

// Encode is deterministic CBOR (RFC 8949 4.2.1).
func Encode(v Item) ([]byte, error) { return nil, errNotImpl }

// Decode is a strict decode of the supported subset.
func Decode(b []byte) (Item, error) { return nil, errNotImpl }

type cborError string

func (e cborError) Error() string { return "cbor: " + string(e) }

var errNotImpl = cborError("not implemented")
