package cose

import (
	"testing"

	"github.com/quoxai/ward/verifiers/go/verify"
)

func TestDecodeRefusals(t *testing.T) {
	for name, b := range map[string][]byte{
		"float":          {0xf9, 0x3c, 0x00},
		"undefined":      {0xf7},
		"indefinite":     {0x9f, 0xff},
		"too large":      {0x1b, 0x00, 0x20, 0, 0, 0, 0, 0, 0},
		"truncated":      {0x43, 0x01},
		"trailing":       {0x01, 0x02},
		"dup key":        {0xa2, 0x01, 0x01, 0x01, 0x02},
		"bytes key":      {0xa1, 0x41, 0x00, 0x01},
		"bad utf8":       {0x61, 0xff},
		"utf8 surrogate": {0x63, 0xed, 0xa0, 0x80},
	} {
		if _, err := Decode(b); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	deep := make([]byte, 18)
	for i := range deep {
		deep[i] = 0x81
	}
	deep[17] = 0x00
	if _, err := Decode(deep); err == nil {
		t.Error("nesting 17 deep accepted")
	}
}

func TestEncodeDeterministic(t *testing.T) {
	b, err := Encode(&Map{Entries: []Entry{{Text("canon"), Int(0)}, {Int(4), Int(0)}, {Int(-1), Int(0)}, {Int(1), Int(0)}}})
	if err != nil {
		t.Fatal(err)
	}
	// keys sorted by encoded bytes: 0x01, 0x04, 0x20 (-1), 0x65 "canon"
	want := []byte{0xa4, 0x01, 0x00, 0x04, 0x00, 0x20, 0x00, 0x65, 'c', 'a', 'n', 'o', 'n', 0x00}
	if string(b) != string(want) {
		t.Fatalf("got % x", b)
	}
}

// Every truncation and single-bit flip of a well-formed COSE_Sign1 yields a
// result code, never a panic or VALID.
func TestVerifySign1NeverPanics(t *testing.T) {
	prot, _ := Encode(&Map{Entries: []Entry{{HeaderAlg, AlgEdDSA}, {HeaderKid, Bytes("01234567")}, {HeaderCanon, Text("jcs-rfc8785")}}})
	msg, _ := Encode(Tag{Number: TagSign1, Value: Array{Bytes(prot), &Map{}, Bytes(`{"a":1}`), Bytes(make([]byte, 64))}})
	opts := verify.EnvelopeOptions{Purpose: "report", ClaimedTime: "2026-01-01T00:00:00Z"}
	for n := 0; n <= len(msg); n++ {
		if r := VerifySign1(msg[:n], opts); r.Result == verify.Valid || r.Result == "" {
			t.Fatalf("truncation %d: %q", n, r.Result)
		}
	}
	for i := range msg {
		for bit := 0; bit < 8; bit++ {
			b := append([]byte{}, msg...)
			b[i] ^= 1 << bit
			if r := VerifySign1(b, opts); r.Result == verify.Valid || r.Result == "" {
				t.Fatalf("flip %d.%d: %q", i, bit, r.Result)
			}
		}
	}
}
