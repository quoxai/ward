// Package verify is the artifact verification rule engine (TRUST-LAYER P1
// draft section 4) and the JSON envelope (draft section 5). Every verifier in
// every language follows the same rule order, so the first failing rule
// names the result and the shared vectors (vectors/trust/keyset,
// vectors/trust/envelope) pass and fail identically everywhere.
//
// Rule order (vectors/trust/README.md "Rule order"):
//  1. alg must be Ed25519, else UNSUPPORTED_ALG.
//  2. Claimed time in the strict time profile, else ARTIFACT_INVALID.
//  3. No key set: embedded key gives at most INTEGRITY_ONLY; none is UNKNOWN_KEY.
//  4. Key set structure (KEYSET_INVALID), signature by a pinned root, seq not below last seen.
//  5. Resolve key_id (UNKNOWN_KEY, KEY_ID_MISMATCH); try each re-deriving candidate.
//  6. Purpose (KEY_PURPOSE). 7. Embedded key equality (EMBEDDED_KEY_MISMATCH).
//  8. Signature (SIGNATURE_INVALID). 9. Time proof (bad proof ignored, TIME_PROOF_INVALID warning).
//  10. Revocation (KEY_REVOKED unless a proof predates revoked_at: note SIGNED_BEFORE_REVOCATION).
//  11. Window (KEY_OUTSIDE_WINDOW); retired without proof warns TIME_UNCORROBORATED.
//
// Times are compared at full precision (keyset.Time).
//
// Mirrors ward-sdk src/verify-artifact.ts.
package verify

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"

	"github.com/quoxai/ward/verifiers/go/jcs"
	"github.com/quoxai/ward/verifiers/go/keyset"
)

// Result codes, notes and warnings (draft Addendum 2026-11-21).
const (
	Valid               = "VALID"
	IntegrityOnly       = "INTEGRITY_ONLY"
	UnknownKey          = "UNKNOWN_KEY"
	KeyPurpose          = "KEY_PURPOSE"
	EmbeddedKeyMismatch = "EMBEDDED_KEY_MISMATCH"
	KeyRevoked          = "KEY_REVOKED"
	KeyOutsideWindow    = "KEY_OUTSIDE_WINDOW"
	KeyIDMismatch       = "KEY_ID_MISMATCH"
	SignatureInvalid    = "SIGNATURE_INVALID"
	UnsupportedAlg      = "UNSUPPORTED_ALG"
	ArtifactInvalid     = "ARTIFACT_INVALID"
	KeysetInvalid       = keyset.Invalid
	KeysetSigInvalid    = keyset.SignatureInvalid
	KeysetRollback      = keyset.Rollback
	CoseMalformed       = "COSE_MALFORMED"
	CoseHeaderInvalid   = "COSE_HEADER_INVALID"
	CanonUnknown        = "CANON_UNKNOWN"
	CanonMismatch       = "CANON_MISMATCH"

	NoteSignedBeforeRevocation = "SIGNED_BEFORE_REVOCATION"

	WarnTimeUncorroborated = "TIME_UNCORROBORATED"
	WarnTimeProofInvalid   = "TIME_PROOF_INVALID"
)

// Result is the shared result: code, notes and warnings (never nil slices).
type Result struct {
	Result   string
	Notes    []string
	Warnings []string
	// KeyID is the key set entry the result was decided against, when one was resolved.
	KeyID  string
	Detail string
}

// Fail builds a result with no notes or warnings.
func Fail(code, detail string) Result {
	return Result{Result: code, Notes: []string{}, Warnings: []string{}, Detail: detail}
}

// Artifact is one artifact signature.
type Artifact struct {
	Alg     string
	KeyID   string
	Purpose string
	// Sig is the base64url Ed25519 signature.
	Sig         string
	SignedBytes []byte
	// ClaimedTime is the time the artifact claims (strict RFC 3339 UTC profile,
	// else ARTIFACT_INVALID). Never trusted for revocation.
	ClaimedTime string
	// EmbeddedPublicKey is the base64url raw public key carried inside the artifact, if any.
	EmbeddedPublicKey *string
	// TimeProof is a test-time-statement-v0 object; nil (absent or JSON null) means none.
	TimeProof jcs.Value
}

// Context is the trust context.
type Context struct {
	// Keyset is the (unverified) key set document; nil when none is available.
	Keyset                 jcs.Value
	PinnedRoots            []keyset.PinnedKey
	LastSeenSeq            *float64
	TrustedTimeAuthorities []keyset.PinnedKey
}

// EnvelopeOptions are the inputs to envelope verification beyond the envelope itself.
type EnvelopeOptions struct {
	Context
	Purpose           string
	ClaimedTime       string
	EmbeddedPublicKey *string
	TimeProof         jcs.Value
}

func member(o *jcs.Object, name string) jcs.Value { v, _ := o.Get(name); return v }

// checkTimeProof verifies a test-time-statement-v0 proof (a trusted time
// authority signs jcs({digest_alg: "sha-256", digest: hex sha256(signed bytes),
// time})) and returns the corroborated time. It is the P1
// stand-in for an RFC 3161 TSR (P4) or a log inclusion proof (P6).
func checkTimeProof(proof jcs.Value, signed []byte, tsas []keyset.PinnedKey) (keyset.Time, bool) {
	none := keyset.Time{}
	p, ok := jcs.AsObject(proof)
	if !ok {
		return none, false
	}
	if t, _ := jcs.AsString(member(p, "type")); t != "test-time-statement-v0" {
		return none, false
	}
	st, ok := jcs.AsObject(member(p, "statement"))
	if !ok {
		return none, false
	}
	tsaID, idOK := jcs.AsString(member(p, "tsa_key_id"))
	var tsa *keyset.PinnedKey
	for i := range tsas {
		if tsas[i].Alg == "Ed25519" && idOK && tsas[i].KeyID == tsaID {
			tsa = &tsas[i]
			break // first match only, as the reference does
		}
	}
	if tsa == nil {
		return none, false
	}
	raw, ok := keyset.DecodeBase64URL(tsa.PublicKey)
	if !ok || len(raw) != 32 || keyset.KeyIDFromRaw(raw) != tsa.KeyID {
		return none, false
	}
	if alg, _ := jcs.AsString(member(st, "digest_alg")); alg != "sha-256" {
		return none, false
	}
	sum := sha256.Sum256(signed)
	if d, ok := jcs.AsString(member(st, "digest")); !ok || d != hex.EncodeToString(sum[:]) {
		return none, false
	}
	ts, _ := jcs.AsString(member(st, "time"))
	t, ok := keyset.ParseUTCTime(ts)
	if !ok {
		return none, false
	}
	stBytes, err := jcs.Canonicalize(st)
	if err != nil {
		return none, false
	}
	sig, ok := member(p, "sig").(jcs.String)
	if !ok {
		return none, false
	}
	sigS, _ := sig.GoString()
	if !keyset.VerifyEd25519(raw, stBytes, sigS) {
		return none, false
	}
	return t, true
}

func contains(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}

func evaluateCandidate(key keyset.Key, a Artifact, tsas []keyset.PinnedKey) Result {
	r := func(code string, notes, warnings []string) Result {
		if notes == nil {
			notes = []string{}
		}
		if warnings == nil {
			warnings = []string{}
		}
		return Result{Result: code, Notes: notes, Warnings: warnings, KeyID: key.KeyID}
	}
	if !contains(key.Purposes, a.Purpose) {
		return r(KeyPurpose, nil, nil)
	}
	if a.EmbeddedPublicKey != nil {
		emb, ok := keyset.DecodeBase64URL(*a.EmbeddedPublicKey)
		if !ok || !bytes.Equal(emb, key.Raw) {
			return r(EmbeddedKeyMismatch, nil, nil)
		}
	}
	if !keyset.VerifyEd25519(key.Raw, a.SignedBytes, a.Sig) {
		return r(SignatureInvalid, nil, nil)
	}

	warnings := []string{}
	notes := []string{}
	var proven keyset.Time
	hasProof := false
	if a.TimeProof != nil {
		proven, hasProof = checkTimeProof(a.TimeProof, a.SignedBytes, tsas)
		if !hasProof {
			warnings = append(warnings, WarnTimeProofInvalid)
		}
	}

	if key.Status == "revoked" {
		var revokedAt keyset.Time
		revOK := false
		if key.RevokedAt != nil {
			revokedAt, revOK = keyset.ParseUTCTime(*key.RevokedAt)
		}
		if !hasProof || !revOK || !proven.Before(revokedAt) {
			return r(KeyRevoked, nil, warnings)
		}
		notes = append(notes, NoteSignedBeforeRevocation)
	}

	t, tOK := proven, hasProof
	if !hasProof {
		t, tOK = keyset.ParseUTCTime(a.ClaimedTime)
	}
	nb, nbOK := keyset.ParseUTCTime(key.NotBefore)
	outside := !tOK || !nbOK || t.Before(nb)
	if key.NotAfter != nil {
		na, naOK := keyset.ParseUTCTime(*key.NotAfter)
		// not_after was validated at parse time, so naOK holds.
		if naOK && t.After(na) {
			outside = true
		}
	}
	if outside {
		return r(KeyOutsideWindow, notes, warnings)
	}
	if key.Status == "retired" && !hasProof {
		warnings = append(warnings, WarnTimeUncorroborated)
	}
	return r(Valid, notes, warnings)
}

// VerifyArtifact applies the draft section 4 rules to one artifact signature.
func VerifyArtifact(a Artifact, ctx Context) Result {
	if a.Alg != "Ed25519" {
		return Fail(UnsupportedAlg, "alg "+a.Alg)
	}
	if _, ok := keyset.ParseUTCTime(a.ClaimedTime); !ok {
		return Fail(ArtifactInvalid, "claimed time is not strict RFC 3339 UTC")
	}
	if ctx.Keyset == nil {
		if a.EmbeddedPublicKey == nil {
			return Fail(UnknownKey, "no key set and no embedded key")
		}
		emb, ok := keyset.DecodeBase64URL(*a.EmbeddedPublicKey)
		if !ok || len(emb) != 32 {
			return Fail(SignatureInvalid, "malformed embedded key")
		}
		if keyset.VerifyEd25519(emb, a.SignedBytes, a.Sig) {
			return Fail(IntegrityOnly, "embedded key only: integrity, not identity")
		}
		return Fail(SignatureInvalid, "")
	}

	ks, err := keyset.Verify(ctx.Keyset, ctx.PinnedRoots, ctx.LastSeenSeq)
	if err != nil {
		if ke, ok := err.(*keyset.Error); ok {
			return Fail(ke.Code, ke.Msg)
		}
		return Fail(KeysetInvalid, err.Error())
	}
	status, candidates := keyset.Resolve(ks, a.KeyID)
	if status != keyset.Found {
		return Fail(status, "")
	}
	var first *Result
	for _, c := range candidates {
		res := evaluateCandidate(c, a, ctx.TrustedTimeAuthorities)
		if res.Result == Valid {
			return res
		}
		if first == nil {
			first = &res
		}
	}
	return *first
}

// VerifyJSONEnvelope verifies {message, signature: {canon, alg, key_id, sig}}:
// signature.canon must be jcs-rfc8785 (else CANON_UNKNOWN), the signed bytes
// are jcs(message) (a message plain JCS refuses is CANON_MISMATCH), then the
// shared rules.
func VerifyJSONEnvelope(env jcs.Value, opts EnvelopeOptions) Result {
	eo, _ := jcs.AsObject(env)
	var sigV jcs.Value
	if eo != nil {
		sigV = member(eo, "signature")
	}
	s, isObj := jcs.AsObject(sigV)
	if _, isArr := sigV.([]jcs.Value); !isObj && !isArr {
		return Fail(SignatureInvalid, "no signature object")
	}
	if !isObj { // an array: every member reads as undefined in the reference
		s = &jcs.Object{}
	}
	if canon, _ := jcs.AsString(member(s, "canon")); canon != "jcs-rfc8785" {
		return Fail(CanonUnknown, "canon is not jcs-rfc8785")
	}
	msg, present := eo.Get("message")
	if !present {
		return Fail(CanonMismatch, "no message")
	}
	signed, err := jcs.Canonicalize(msg)
	if err != nil {
		return Fail(CanonMismatch, err.Error())
	}
	alg, _ := jcs.AsString(member(s, "alg"))
	keyID, _ := jcs.AsString(member(s, "key_id"))
	sig, _ := jcs.AsString(member(s, "sig"))
	return VerifyArtifact(Artifact{
		Alg:               alg,
		KeyID:             keyID,
		Purpose:           opts.Purpose,
		Sig:               sig,
		SignedBytes:       signed,
		ClaimedTime:       opts.ClaimedTime,
		EmbeddedPublicKey: opts.EmbeddedPublicKey,
		TimeProof:         opts.TimeProof,
	}, opts.Context)
}
