// Package verify is the artifact verification rule engine (TRUST-LAYER P1 draft section 4)
// and the JSON envelope (draft section 5).
package verify

import (
	"github.com/quoxai/ward/verifiers/go/jcs"
	"github.com/quoxai/ward/verifiers/go/keyset"
)

// Result is the shared result: code, notes and warnings.
type Result struct {
	Result   string
	Notes    []string
	Warnings []string
	KeyID    string
	Detail   string
}

// Artifact is one artifact signature.
type Artifact struct {
	Alg               string
	KeyID             string
	Purpose           string
	Sig               string
	SignedBytes       []byte
	ClaimedTime       string
	EmbeddedPublicKey *string
	TimeProof         jcs.Value
}

// Context is the trust context.
type Context struct {
	Keyset                 jcs.Value
	PinnedRoots            []keyset.PinnedKey
	LastSeenSeq            *float64
	TrustedTimeAuthorities []keyset.PinnedKey
}

// EnvelopeOptions are the inputs to envelope verification.
type EnvelopeOptions struct {
	Context
	Purpose           string
	ClaimedTime       string
	EmbeddedPublicKey *string
	TimeProof         jcs.Value
}

// VerifyArtifact applies the rules. Never panics.
func VerifyArtifact(a Artifact, ctx Context) Result { return Result{Result: "NOT_IMPLEMENTED"} }

// VerifyJSONEnvelope verifies {message, signature:{canon, alg, key_id, sig}}.
func VerifyJSONEnvelope(env jcs.Value, opts EnvelopeOptions) Result {
	return Result{Result: "NOT_IMPLEMENTED"}
}
