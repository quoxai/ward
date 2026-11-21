package keyset

import (
	"testing"

	"github.com/quoxai/ward/verifiers/go/jcs"
)

// Strict RFC 3339 UTC profile (draft Addendum 2 rule 1), full precision.
func TestParseUTCTimeStrictProfile(t *testing.T) {
	for s, want := range map[string]Time{
		"2026-01-01T00:00:00.123456Z":    {1767225600, 123456000},
		"2026-01-01T00:00:00.9999Z":      {1767225600, 999900000},
		"2026-01-01T00:00:00.000000001Z": {1767225600, 1},
		"2024-02-29T00:00:00Z":           {1709164800, 0},
		"0000-01-01T00:00:00Z":           {-62167219200, 0},
	} {
		if got, ok := ParseUTCTime(s); !ok || got != want {
			t.Errorf("%s: got %v,%v want %v", s, got, ok, want)
		}
	}
	for _, s := range []string{"2026-13-01T00:00:00Z", "2026-01-01T23:60:00Z", "2026-01-01T23:59:60Z",
		"2026-01-00T00:00:00Z", "2026-01-32T00:00:00Z", "2026-01-01T24:00:00.5Z", "2026-01-01T24:00:00.0001Z",
		"2026-01-01T00:00:00+00:00", "2026-01-01 00:00:00Z",
		// no rollover, no hour 24, at most 9 fraction digits, uppercase T and Z, ASCII digits
		"2026-02-30T00:00:00Z", "2026-04-31T00:00:00Z", "2026-02-29T00:00:00Z", "1900-02-29T00:00:00Z",
		"2026-01-01T24:00:00Z", "2026-01-01T24:00:00.0000Z", "2026-01-01T00:00:00.0000000001Z",
		"2026-01-01T00:00:00z", "2026-01-01t00:00:00Z", "2026-01-01T00:00Z", "\u0662026-01-01T00:00:00Z"} {
		if _, ok := ParseUTCTime(s); ok {
			t.Errorf("%s: accepted", s)
		}
	}
	a, _ := ParseUTCTime("2026-07-01T00:00:00Z")
	b, _ := ParseUTCTime("2026-07-01T00:00:00.000000001Z")
	if !a.Before(b) || !b.After(a) || a.After(b) {
		t.Error("sub-millisecond order lost")
	}
}

func TestDecodeBase64URLStrict(t *testing.T) {
	for s, ok := range map[string]bool{"": true, "AA": true, "AB": false, "A": false, "AA==": false, "AA\n": false, "+/": false} {
		if _, got := DecodeBase64URL(s); got != ok {
			t.Errorf("%q: got %v want %v", s, got, ok)
		}
	}
}

func TestParseMissingIsNotNull(t *testing.T) {
	doc := `{"type":"quox-keyset","version":1,"issuer":"x","seq":1,"issued_at":"2026-01-01T00:00:00Z",
	"keys":[{"key_id":"0000000000000000","alg":"Ed25519","public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
	"purposes":["report"],"not_before":"2026-01-01T00:00:00Z","status":"active","revoked_at":null,"revocation_reason":null}],
	"set_signatures":[{"key_id":"0000000000000000","alg":"Ed25519","sig":""}]}`
	v, err := jcs.ParseUTF8([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Parse(v); err == nil || err.(*Error).Code != Invalid {
		t.Fatalf("missing not_after: got %v want KEYSET_INVALID", err)
	}
}
