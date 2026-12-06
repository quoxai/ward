// Package keyset implements key set documents (TRUST-LAYER P1 draft sections 2 and 3).
//
// A key set lists every signing key a deployment uses, each with purposes, a
// validity window and a status (active | retired | revoked). It is signed by
// a ROOT key pinned out of band; the signed bytes are
// jcs-rfc8785(document minus set_signatures). A verifier never accepts a set
// whose seq is lower than one it has already seen (caller-supplied).
//
// key_id = hex(raw_public_key[0:8]). It is a lookup hint, never an authority:
// a resolved key must re-derive to the key_id it was found under.
//
// Ed25519 only. Mirrors ward-sdk src/keyset.ts.
package keyset

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"math"
	"regexp"

	"github.com/quoxai/ward/verifiers/go/jcs"
)

// PinnedKey is a key pinned out of band (a root) or trusted directly (a time authority).
type PinnedKey struct {
	KeyID     string
	Alg       string
	PublicKey string
}

// Error codes.
const (
	Invalid          = "KEYSET_INVALID"
	SignatureInvalid = "KEYSET_SIGNATURE_INVALID"
	Rollback         = "KEYSET_ROLLBACK"
)

// Error carries one of the codes above.
type Error struct {
	Code string
	Msg  string
}

func (e *Error) Error() string { return e.Code + ": " + e.Msg }

// Key is one key set entry.
type Key struct {
	KeyID     string
	Alg       string
	PublicKey string
	Raw       []byte
	Purposes  []string
	NotBefore string
	NotAfter  *string
	Status    string
	RevokedAt *string
}

// Keyset is a structurally valid key set.
type Keyset struct {
	Doc  *jcs.Object
	Seq  float64
	Keys []Key
}

var (
	b64url    = regexp.MustCompile(`^[A-Za-z0-9_-]*$`)
	hex16     = regexp.MustCompile(`^[0-9a-f]{16}$`)
	rfc3339Z  = regexp.MustCompile(`^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.([0-9]{1,9}))?Z$`)
	maxSafeIn = float64(1<<53 - 1)
)

// DecodeBase64URL is a strict base64url (no padding) decode; ok is false on any malformed input.
func DecodeBase64URL(s string) ([]byte, bool) {
	if !b64url.MatchString(s) || len(s)%4 == 1 {
		return nil, false
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil {
		return nil, false
	}
	return b, true
}

// Time is an instant under the strict time profile, at the full given
// precision: seconds since the epoch plus nanoseconds (0..999999999).
type Time struct {
	Sec  int64
	Nsec int64
}

// Before reports whether t is strictly earlier than u.
func (t Time) Before(u Time) bool { return t.Sec < u.Sec || (t.Sec == u.Sec && t.Nsec < u.Nsec) }

// After reports whether t is strictly later than u.
func (t Time) After(u Time) bool { return u.Before(t) }

// ParseUTCTime parses a time under the strict RFC 3339 UTC profile (draft
// Addendum 2 rule 1): YYYY-MM-DDTHH:MM:SS[.f{1,9}]Z, ASCII digits, uppercase
// T and Z, no other offset, a real calendar day (no rollover), hour 00..23,
// second 00..59. Fractions are kept at full precision (never truncated).
func ParseUTCTime(s string) (Time, bool) {
	m := rfc3339Z.FindStringSubmatch(s)
	if m == nil {
		return Time{}, false
	}
	n := func(x string) int64 {
		var v int64
		for i := 0; i < len(x); i++ {
			v = v*10 + int64(x[i]-'0')
		}
		return v
	}
	y, mo, d, hh, mi, ss := n(m[1]), n(m[2]), n(m[3]), n(m[4]), n(m[5]), n(m[6])
	if mo < 1 || mo > 12 || d < 1 || hh > 23 || mi > 59 || ss > 59 {
		return Time{}, false
	}
	dim := [12]int64{31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31}[mo-1]
	if mo == 2 && y%4 == 0 && (y%100 != 0 || y%400 == 0) {
		dim = 29
	}
	if d > dim {
		return Time{}, false
	}
	var nsec int64
	if f := m[7]; f != "" {
		nsec = n((f + "00000000")[:9])
	}
	return Time{Sec: ((daysFromCivil(y, mo, d)*24+hh)*60+mi)*60 + ss, Nsec: nsec}, true
}

// daysFromCivil is days since 1970-01-01 in the proleptic Gregorian calendar
// (H. Hinnant).
func daysFromCivil(y, m, d int64) int64 {
	if m <= 2 {
		y--
	}
	era := y / 400
	if y < 0 && y%400 != 0 {
		era = (y - 399) / 400
	}
	yoe := y - era*400
	mp := (m + 9) % 12
	doy := (153*mp+2)/5 + d - 1
	doe := yoe*365 + yoe/4 - yoe/100 + doy
	return era*146097 + doe - 719468
}

// KeyIDFromRaw is hex of the first 8 bytes of an Ed25519 raw public key (draft section 2).
func KeyIDFromRaw(raw []byte) string {
	if len(raw) < 8 {
		return hex.EncodeToString(raw)
	}
	return hex.EncodeToString(raw[:8])
}

// VerifyEd25519 verifies a base64url signature over msg with a raw public key. Never panics.
func VerifyEd25519(raw, msg []byte, sigB64u string) bool {
	sig, ok := DecodeBase64URL(sigB64u)
	if !ok || len(sig) != ed25519.SignatureSize || len(raw) != ed25519.PublicKeySize {
		return false
	}
	return ed25519.Verify(ed25519.PublicKey(raw), msg, sig)
}

// PinnedKeysFromValue reads an array of {key_id, alg, public_key}. A member
// that is not a string reads as "", which never matches (key_ids are 16 hex
// and alg must be Ed25519).
func PinnedKeysFromValue(v jcs.Value) []PinnedKey {
	a, _ := jcs.AsArray(v)
	out := make([]PinnedKey, 0, len(a))
	for _, e := range a {
		o, ok := jcs.AsObject(e)
		if !ok {
			continue
		}
		out = append(out, PinnedKey{KeyID: field(o, "key_id"), Alg: field(o, "alg"), PublicKey: field(o, "public_key")})
	}
	return out
}

func field(o *jcs.Object, name string) string {
	v, _ := o.Get(name)
	s, _ := jcs.AsString(v)
	return s
}

func isTime(v jcs.Value) bool {
	s, ok := jcs.AsString(v)
	if !ok {
		return false
	}
	_, ok = ParseUTCTime(s)
	return ok
}

// nullableTime is "present and (null or an RFC 3339 UTC time)"; a missing member is not null.
func nullableTime(o *jcs.Object, name string) bool {
	v, present := o.Get(name)
	return present && (v == nil || isTime(v))
}

func optString(v jcs.Value) *string {
	s, ok := jcs.AsString(v)
	if !ok {
		return nil
	}
	return &s
}

// Parse is structural validation (KEYSET_INVALID). It does NOT check signatures.
func Parse(doc jcs.Value) (*Keyset, error) {
	bad := func(m string) (*Keyset, error) { return nil, &Error{Code: Invalid, Msg: m} }
	o, ok := jcs.AsObject(doc)
	if !ok {
		return bad("not an object")
	}
	g := func(name string) jcs.Value { v, _ := o.Get(name); return v }
	if s, _ := jcs.AsString(g("type")); s != "quox-keyset" {
		return bad(`type must be "quox-keyset"`)
	}
	if f, ok := g("version").(float64); !ok || f != 1 {
		return bad("version must be 1")
	}
	if s, ok := g("issuer").(jcs.String); !ok || len(s) == 0 {
		return bad("issuer required")
	}
	seq, ok := g("seq").(float64)
	if !ok || seq != math.Trunc(seq) || math.Abs(seq) > maxSafeIn || seq < 0 {
		return bad("seq must be a non-negative integer")
	}
	if !isTime(g("issued_at")) {
		return bad("issued_at must be RFC 3339 UTC")
	}
	keysV, ok := jcs.AsArray(g("keys"))
	if !ok {
		return bad("keys must be an array")
	}
	ks := &Keyset{Doc: o, Seq: seq}
	for _, kv := range keysV {
		e, ok := jcs.AsObject(kv)
		if !ok {
			return bad("key entry must be an object")
		}
		eg := func(name string) jcs.Value { v, _ := e.Get(name); return v }
		keyID, ok := jcs.AsString(eg("key_id"))
		if !ok || !hex16.MatchString(keyID) {
			return bad("key_id must be 16 lowercase hex")
		}
		if s, _ := jcs.AsString(eg("alg")); s != "Ed25519" {
			return bad("unsupported key alg")
		}
		pubS, _ := jcs.AsString(eg("public_key"))
		raw, ok := DecodeBase64URL(pubS)
		if _, isStr := eg("public_key").(jcs.String); !isStr || !ok || len(raw) != 32 {
			return bad("public_key must be base64url of 32 bytes")
		}
		pv, ok := jcs.AsArray(eg("purposes"))
		if !ok {
			return bad("purposes must be strings")
		}
		purposes := make([]string, 0, len(pv))
		for _, p := range pv {
			ps, isStr := p.(jcs.String)
			if !isStr {
				return bad("purposes must be strings")
			}
			// A purpose with an unpaired surrogate is still a string in the reference;
			// it can never equal a well-formed requested purpose, so keep a sentinel.
			s, wf := ps.GoString()
			if !wf {
				s = "\x00<ill-formed>"
			}
			purposes = append(purposes, s)
		}
		if !isTime(eg("not_before")) {
			return bad("not_before must be RFC 3339 UTC")
		}
		if !nullableTime(e, "not_after") {
			return bad("not_after must be RFC 3339 UTC or null")
		}
		status, _ := jcs.AsString(eg("status"))
		if status != "active" && status != "retired" && status != "revoked" {
			return bad("status must be active|retired|revoked")
		}
		if !nullableTime(e, "revoked_at") {
			return bad("revoked_at must be RFC 3339 UTC or null")
		}
		if status == "revoked" && eg("revoked_at") == nil {
			return bad("revoked key needs revoked_at")
		}
		if rr, present := e.Get("revocation_reason"); !present || rr != nil {
			if _, isStr := rr.(jcs.String); !isStr {
				return bad("revocation_reason must be a string or null")
			}
		}
		nb, _ := jcs.AsString(eg("not_before"))
		ks.Keys = append(ks.Keys, Key{
			KeyID: keyID, Alg: "Ed25519", PublicKey: pubS, Raw: raw, Purposes: purposes,
			NotBefore: nb, NotAfter: optString(eg("not_after")), Status: status, RevokedAt: optString(eg("revoked_at")),
		})
	}
	sigs, ok := jcs.AsArray(g("set_signatures"))
	if !ok || len(sigs) == 0 {
		return bad("set_signatures required")
	}
	for _, sv := range sigs {
		s, ok := jcs.AsObject(sv)
		if !ok {
			return bad("malformed set signature")
		}
		_, kidStr := field2(s, "key_id").(jcs.String)
		_, sigStr := field2(s, "sig").(jcs.String)
		if alg, _ := jcs.AsString(field2(s, "alg")); !kidStr || alg != "Ed25519" || !sigStr {
			return bad("malformed set signature")
		}
	}
	return ks, nil
}

func field2(o *jcs.Object, name string) jcs.Value { v, _ := o.Get(name); return v }

// SignedBytes is jcs-rfc8785(document minus set_signatures), plain JCS.
func SignedBytes(doc *jcs.Object) ([]byte, error) {
	return jcs.Canonicalize(doc.Without("set_signatures"))
}

// Verify checks structure, a valid set signature by EVERY pinned root (each
// root must re-derive to its key_id; signatures by keys that are not pinned
// are ignored) and seq monotonicity (lower than lastSeenSeq is a rollback;
// equal is fine). Errors are *Error.
func Verify(doc jcs.Value, roots []PinnedKey, lastSeenSeq *float64) (*Keyset, error) {
	ks, err := Parse(doc)
	if err != nil {
		return nil, err
	}
	bytes, err := SignedBytes(ks.Doc)
	if err != nil {
		return nil, &Error{Code: Invalid, Msg: "not canonicalisable: " + err.Error()}
	}
	if len(roots) == 0 {
		return nil, &Error{Code: SignatureInvalid, Msg: "no set signature verifies against a pinned root"}
	}
	// EVERY pinned root must have a valid set signature (KEYSET.md: a rotation
	// set is signed by the old root AND the new root). Signatures by keys that
	// are not pinned are ignored.
	sigs, _ := jcs.AsArray(field2(ks.Doc, "set_signatures"))
	for _, root := range roots {
		raw, dok := DecodeBase64URL(root.PublicKey)
		usable := root.Alg == "Ed25519" && root.KeyID != "" && dok && len(raw) == 32 && KeyIDFromRaw(raw) == root.KeyID
		signed := false
		for _, sv := range sigs {
			if !usable {
				break
			}
			s, _ := jcs.AsObject(sv)
			kid, _ := jcs.AsString(field2(s, "key_id"))
			sig, _ := jcs.AsString(field2(s, "sig"))
			if kid == root.KeyID && VerifyEd25519(raw, bytes, sig) {
				signed = true
				break
			}
		}
		if !signed {
			return nil, &Error{Code: SignatureInvalid, Msg: "pinned root " + root.KeyID + " has no valid set signature"}
		}
	}
	if lastSeenSeq != nil && ks.Seq < *lastSeenSeq {
		return nil, &Error{Code: Rollback, Msg: "seq is lower than last seen"}
	}
	return ks, nil
}

// Resolve status values.
const (
	Found       = "found"
	UnknownKey  = "UNKNOWN_KEY"
	KeyIDDiffer = "KEY_ID_MISMATCH"
)

// Resolve returns every entry listed under keyID whose public key re-derives
// to it (a 64-bit collision yields more than one; the caller tries each).
// Purpose is checked by the caller so the rule order stays in one place.
func Resolve(ks *Keyset, keyID string) (string, []Key) {
	var listed, candidates []Key
	for _, k := range ks.Keys {
		if k.KeyID == keyID {
			listed = append(listed, k)
		}
	}
	if len(listed) == 0 {
		return UnknownKey, nil
	}
	for _, k := range listed {
		if KeyIDFromRaw(k.Raw) == keyID {
			candidates = append(candidates, k)
		}
	}
	if len(candidates) == 0 {
		return KeyIDDiffer, nil
	}
	return Found, candidates
}
