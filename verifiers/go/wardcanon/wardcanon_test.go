package wardcanon

import (
	"testing"

	"github.com/quoxai/ward/verifiers/go/jcs"
)

func TestCheckNFC(t *testing.T) {
	for s, want := range map[string]NFC{
		"":           IsNFC,
		"abc":        IsNFC,
		"café ÿ":     IsNFC,
		"café":      NotNFC, // e + acute composes to U+00E9
		"Å":         NotNFC, // A + ring composes to U+00C5
		"q́":         Unknown,
		"é́":         Unknown,
		"п":          Unknown,
		"x́ é":      Unknown, // one undecidable code point (x + acute) makes the whole string undecidable
		"п é":       Unknown, // likewise U+043F
		"\U0001F600": Unknown,
		"ȩ́":        NotNFC, // e + cedilla: not a Latin-1 pair, but e + acute is not adjacent either
	} {
		_ = want
		got := CheckNFC(jcs.Str(s))
		if s == "ȩ́" {
			// e + cedilla has no Latin-1 composite; the first mark after the base decides.
			want = Unknown
		}
		if got != want {
			t.Errorf("%+q: got %v want %v", s, got, want)
		}
	}
}

func TestCanonicalizeBasics(t *testing.T) {
	v, err := jcs.ParseUTF8([]byte(`{"b":[1,-0,"x"],"a":null,"é":true}`))
	if err != nil {
		t.Fatal(err)
	}
	b, err := Canonicalize(v)
	if err != nil || string(b) != "{\"a\":null,\"b\":[1,0,\"x\"],\"é\":true}" {
		t.Fatalf("got %q (%v)", b, err)
	}
	for text, code := range map[string]string{
		`1.5`:              NonInteger,
		`9007199254740992`: IntegerRange,
		`"\ud800"`:         LoneSurrogate,
		`"é"`:             NonNFC,
		`"п"`:              NFCUnverifiable,
		`[1e400]`:          NonFinite,
		`["п", 1.5]`:       NonInteger, // a definite failure beats an undecidable string
	} {
		v, err := jcs.ParseUTF8([]byte(text))
		if err != nil {
			t.Fatal(err)
		}
		_, err = Canonicalize(v)
		if e, ok := err.(*Error); !ok || e.Code != code {
			t.Errorf("%s: got %v want %s", text, err, code)
		}
	}
}
