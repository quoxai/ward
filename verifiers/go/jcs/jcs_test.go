package jcs

import "testing"

func code(err error) string {
	if e, ok := err.(*Error); ok {
		return e.Code
	}
	if err != nil {
		return "OTHER"
	}
	return ""
}

func TestParseStrict(t *testing.T) {
	for text, want := range map[string]string{
		`01`:            ParseError,
		`[1,]`:          ParseError,
		`{"a":1,}`:      ParseError,
		`1.`:            ParseError,
		`1e`:            ParseError,
		`"\x"`:          ParseError,
		"\"\x01\"":      ParseError,
		`[1] x`:         ParseError,
		"\xef\xbb\xbf1": ParseError,
		`{"a":1,"a":1}`: DuplicateKey,
		`-0`:            "",
		`1e400`:         "", // parses to +Inf; refused at Canonicalize
		`"\ud800"`:      "", // parses; refused at Canonicalize
	} {
		_, err := ParseUTF8([]byte(text))
		if code(err) != want {
			t.Errorf("%q: got %v want %s", text, err, want)
		}
	}
	if _, err := ParseUTF8([]byte{'"', 0xff, '"'}); code(err) != ParseError {
		t.Errorf("invalid UTF-8: %v", err)
	}
}

func TestCanonicalizeRefusals(t *testing.T) {
	for text, want := range map[string]string{
		`1e400`:               NonFinite,
		`[-1e400]`:            NonFinite,
		`{"\udc00":1}`:        LoneSurrogate,
		`["a\ud83d"]`:         LoneSurrogate,
		`{"b":[1,{"a":"é"}]}`: "",
	} {
		v, err := ParseUTF8([]byte(text))
		if err != nil {
			t.Fatalf("%q: %v", text, err)
		}
		if _, err := Canonicalize(v); code(err) != want {
			t.Errorf("%q: got %v want %s", text, err, want)
		}
	}
	if _, err := Canonicalize(int(1)); code(err) != UnsupportedValue {
		t.Errorf("Go int: %v", err)
	}
}
