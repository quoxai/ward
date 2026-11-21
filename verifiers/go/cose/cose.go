// Package cose verifies COSE_Sign1 envelopes (RFC 9052), Ed25519 only
// (TRUST-LAYER P1 draft section 5).
//
// Shape: tag 18 [protected bstr, unprotected map, payload bstr, signature bstr]
//
//	protected = {1: -8 (EdDSA), 3: content type, 4: kid (8 raw key_id bytes),
//	             "canon": "jcs-rfc8785"}
//	payload   = the JCS bytes of the message (attached, not detached)
//	signed    = Sig_structure ["Signature1", protected, h'', payload]
//
// alg and kid are accepted ONLY from the protected header; an unprotected
// alg (1) or kid (4) is COSE_HEADER_INVALID. Verification then runs the same
// draft section 4 rules as the JSON envelope. Mirrors ward-sdk src/cose.ts.
package cose

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"

	"github.com/quoxai/ward/verifiers/go/jcs"
	"github.com/quoxai/ward/verifiers/go/verify"
)

// Header labels and values.
const (
	TagSign1    = 18
	HeaderAlg   = Int(1)
	HeaderCType = Int(3)
	HeaderKid   = Int(4)
	HeaderCanon = Text("canon")
	AlgEdDSA    = Int(-8)
)

// SigStructure is the Sig_structure ["Signature1", protected, h”, payload].
func SigStructure(protected, payload []byte) []byte {
	b, err := Encode(Array{Text("Signature1"), Bytes(protected), Bytes{}, Bytes(payload)})
	if err != nil { // unreachable: every element is encodable
		panic(err)
	}
	return b
}

// VerifySign1 verifies a COSE_Sign1 with the shared rules. Never panics.
func VerifySign1(b []byte, opts verify.EnvelopeOptions) verify.Result {
	outer, err := Decode(b)
	if err != nil {
		return verify.Fail(verify.CoseMalformed, err.Error())
	}
	tag, ok := outer.(Tag)
	arr, isArr := tag.Value.(Array)
	if !ok || tag.Number != TagSign1 || !isArr || len(arr) != 4 {
		return verify.Fail(verify.CoseMalformed, "not a tagged COSE_Sign1 array of four")
	}
	protBytes, ok1 := arr[0].(Bytes)
	unprot, ok2 := arr[1].(*Map)
	payload, ok3 := arr[2].(Bytes)
	signature, ok4 := arr[3].(Bytes)
	if !ok1 || !ok2 || !ok3 || !ok4 {
		return verify.Fail(verify.CoseMalformed, "element types")
	}
	prot := &Map{}
	if len(protBytes) > 0 {
		pv, err := Decode(protBytes)
		if err != nil {
			return verify.Fail(verify.CoseMalformed, "protected header: "+err.Error())
		}
		pm, ok := pv.(*Map)
		if !ok {
			return verify.Fail(verify.CoseMalformed, "protected header is not a map")
		}
		prot = pm
	}

	if alg, _ := prot.Get(HeaderAlg); alg != AlgEdDSA {
		return verify.Fail(verify.UnsupportedAlg, "protected alg is not EdDSA (-8)")
	}
	_, uAlg := unprot.Get(HeaderAlg)
	_, uKid := unprot.Get(HeaderKid)
	if uAlg || uKid {
		return verify.Fail(verify.CoseHeaderInvalid, "alg/kid in the unprotected header")
	}
	kidV, _ := prot.Get(HeaderKid)
	kid, ok := kidV.(Bytes)
	if !ok || len(kid) != 8 {
		return verify.Fail(verify.CoseHeaderInvalid, "protected kid (8 bytes) required")
	}
	if canon, _ := prot.Get(HeaderCanon); canon != Text("jcs-rfc8785") {
		return verify.Fail(verify.CanonUnknown, "canon is not jcs-rfc8785")
	}

	msg, err := jcs.ParseUTF8(payload)
	if err != nil {
		return verify.Fail(verify.CanonMismatch, err.Error())
	}
	canonical, err := jcs.Canonicalize(msg)
	if err != nil {
		return verify.Fail(verify.CanonMismatch, err.Error())
	}
	if !bytes.Equal(canonical, payload) {
		return verify.Fail(verify.CanonMismatch, "payload is not its own JCS form")
	}

	return verify.VerifyArtifact(verify.Artifact{
		Alg:               "Ed25519",
		KeyID:             hex.EncodeToString(kid),
		Purpose:           opts.Purpose,
		Sig:               base64.RawURLEncoding.EncodeToString(signature),
		SignedBytes:       SigStructure(protBytes, payload),
		ClaimedTime:       opts.ClaimedTime,
		EmbeddedPublicKey: opts.EmbeddedPublicKey,
		TimeProof:         opts.TimeProof,
	}, opts.Context)
}

// Payload returns the attached payload of a structurally valid COSE_Sign1,
// without verifying anything (used by the CLI to read the claimed time).
func Payload(b []byte) ([]byte, bool) {
	outer, err := Decode(b)
	if err != nil {
		return nil, false
	}
	tag, ok := outer.(Tag)
	arr, isArr := tag.Value.(Array)
	if !ok || tag.Number != TagSign1 || !isArr || len(arr) != 4 {
		return nil, false
	}
	p, ok := arr[2].(Bytes)
	return p, ok
}
