package keyset

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"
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

// --- every pinned root must sign (FND_01M94FSW3660KZSME43G4ZJ9K4) -----------

type testRoot struct {
	priv ed25519.PrivateKey
	pin  PinnedKey
}

func newTestRoot(name string) testRoot {
	seed := sha256.Sum256([]byte("TEST ONLY ward keyset every-root unit test: " + name))
	priv := ed25519.NewKeyFromSeed(seed[:])
	pub := priv.Public().(ed25519.PublicKey)
	return testRoot{priv: priv, pin: PinnedKey{KeyID: hex.EncodeToString(pub[:8]), Alg: "Ed25519", PublicKey: base64.RawURLEncoding.EncodeToString(pub)}}
}

const everyRootBody = `"type":"quox-keyset","version":1,"issuer":"x","seq":1,"issued_at":"2026-01-01T00:00:00Z",
	"keys":[{"key_id":"0000000000000000","alg":"Ed25519","public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
	"purposes":["report"],"not_before":"2026-01-01T00:00:00Z","not_after":null,"status":"active","revoked_at":null,"revocation_reason":null}]`

// signedSet returns the test set with one set signature per signer; a signer
// paired with a non-nil "as" signs under that root's key_id instead (a forged entry).
func signedSet(t *testing.T, signers []testRoot, as []*testRoot) jcs.Value {
	t.Helper()
	body, err := jcs.ParseUTF8([]byte("{" + everyRootBody + "}"))
	if err != nil {
		t.Fatal(err)
	}
	msg, err := jcs.Canonicalize(body)
	if err != nil {
		t.Fatal(err)
	}
	entries := make([]string, 0, len(signers))
	for i, s := range signers {
		kid := s.pin.KeyID
		if as != nil && as[i] != nil {
			kid = as[i].pin.KeyID
		}
		sig := base64.RawURLEncoding.EncodeToString(ed25519.Sign(s.priv, msg))
		entries = append(entries, fmt.Sprintf(`{"key_id":%q,"alg":"Ed25519","sig":%q}`, kid, sig))
	}
	v, err := jcs.ParseUTF8([]byte("{" + everyRootBody + `,"set_signatures":[` + strings.Join(entries, ",") + "]}"))
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestVerifyRequiresEveryPinnedRoot(t *testing.T) {
	root, next, outsider := newTestRoot("root"), newTestRoot("root-next"), newTestRoot("root-outsider")
	pins := func(rs ...testRoot) []PinnedKey {
		out := make([]PinnedKey, 0, len(rs))
		for _, r := range rs {
			out = append(out, r.pin)
		}
		return out
	}
	ok := func(name string, doc jcs.Value, roots []PinnedKey) {
		if _, err := Verify(doc, roots, nil); err != nil {
			t.Errorf("%s: got %v want accepted", name, err)
		}
	}
	fails := func(name string, doc jcs.Value, roots []PinnedKey, missing string) {
		_, err := Verify(doc, roots, nil)
		ke, isKe := err.(*Error)
		if !isKe || ke.Code != SignatureInvalid {
			t.Errorf("%s: got %v want KEYSET_SIGNATURE_INVALID", name, err)
			return
		}
		if missing != "" && !strings.Contains(ke.Msg, "pinned root "+missing+" has no valid set signature") {
			t.Errorf("%s: message %q does not name root %s", name, ke.Msg, missing)
		}
	}
	ok("single pinned root signs", signedSet(t, []testRoot{root}, nil), pins(root))
	ok("two pinned roots both sign", signedSet(t, []testRoot{root, next}, nil), pins(root, next))
	fails("second root signature stripped", signedSet(t, []testRoot{root}, nil), pins(root, next), next.pin.KeyID)
	fails("first root signature stripped", signedSet(t, []testRoot{next}, nil), pins(root, next), root.pin.KeyID)
	// next's entry is present but signed by root's key: invalid for next.
	fails("pinned root signature present but invalid", signedSet(t, []testRoot{root, root}, []*testRoot{nil, &next}), pins(root, next), next.pin.KeyID)
	ok("unpinned new root signature ignored", signedSet(t, []testRoot{root, next}, nil), pins(root))
	ok("unpinned outsider signature ignored", signedSet(t, []testRoot{outsider, root}, nil), pins(root))
	fails("only unpinned signers", signedSet(t, []testRoot{outsider}, nil), pins(root), root.pin.KeyID)
	fails("no pinned roots", signedSet(t, []testRoot{root}, nil), nil, "")
}
