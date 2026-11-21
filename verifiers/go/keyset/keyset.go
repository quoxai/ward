// Package keyset implements key set documents (TRUST-LAYER P1 draft sections 2 and 3).
package keyset

import "github.com/quoxai/ward/verifiers/go/jcs"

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

// Keyset is a structurally valid key set.
type Keyset struct {
	Doc *jcs.Object
	Seq float64
}

// PinnedKeysFromValue reads an array of {key_id, alg, public_key}.
func PinnedKeysFromValue(v jcs.Value) []PinnedKey { return nil }

// Verify checks structure, a pinned-root set signature and seq monotonicity.
func Verify(doc jcs.Value, roots []PinnedKey, lastSeenSeq *float64) (*Keyset, error) {
	return nil, &Error{Code: Invalid, Msg: "not implemented"}
}

// SignedBytes is jcs-rfc8785(document minus set_signatures).
func SignedBytes(doc *jcs.Object) ([]byte, error) { return jcs.Canonicalize(doc.Without("set_signatures")) }
