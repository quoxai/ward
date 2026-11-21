// Package cose verifies COSE_Sign1 envelopes (RFC 9052), Ed25519 only (TRUST-LAYER P1 draft section 5).
package cose

import "github.com/quoxai/ward/verifiers/go/verify"

// VerifySign1 verifies a COSE_Sign1 with the shared rules. Never panics.
func VerifySign1(b []byte, opts verify.EnvelopeOptions) verify.Result {
	return verify.Result{Result: "NOT_IMPLEMENTED"}
}

// SigStructure is the Sig_structure ["Signature1", protected, h'', payload].
func SigStructure(protected, payload []byte) []byte { return nil }
