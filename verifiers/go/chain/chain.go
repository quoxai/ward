// Package chain verifies WARD chains (SPEC 4.3, 4.4, Appendix A, 16.1;
// VERIFICATION.md section 3).
//
// STUB (TRUST-LAYER P9 red step).
package chain

import (
	"crypto/ed25519"

	"github.com/quoxai/ward/verifiers/go/jcs"
	"github.com/quoxai/ward/verifiers/go/verify"
)

// Fields are the committed entry fields (SPEC 6.1 minus chain_hash).
type Fields struct {
	WardVersion   string
	WardEntryID   string
	ChainID       string
	Seq           int64
	WitnessedAt   string
	SourceKind    string
	SourceID      string
	PayloadHash   string
	PrevChainHash string
	IssuerID      string
}

// GenesisHash is SHA-256("WARD-GENESIS|" + chain_id), lowercase hex.
func GenesisHash(chainID string) string { return "" }

// HashV01 is the ward-pipe-v0.1 chain hash (SPEC Appendix A).
func HashV01(f Fields) string { return "" }

// HashV02 is the ward-canon-1 hash-body chain hash (SPEC 4.4).
func HashV02(f Fields) (string, error) { return "", nil }

// Statuses.
const (
	Intact       = "INTACT"
	Broken       = "BROKEN"
	Partial      = "PARTIAL"
	Unverifiable = "UNVERIFIABLE"
)

// KeysetTrust resolves tip keys through a key set.
type KeysetTrust struct {
	Context verify.Context
}

// Options are the verification inputs beyond the entries.
type Options struct {
	Tips              []jcs.Value
	PublicKey         ed25519.PublicKey
	ExpectedKeyID     *string
	Keyset            *KeysetTrust
	RequireSignatures bool
}

// Result is a ward_verification_result.
type Result struct {
	Status string
	Reason string
}

// JSON renders the result in the ward-sdk shape.
func (r Result) JSON() *jcs.Object { return &jcs.Object{} }

// Verify walks a chain.
func Verify(chainID string, entries []jcs.Value, opts Options) Result {
	return Result{Status: "NOT_IMPLEMENTED"}
}
