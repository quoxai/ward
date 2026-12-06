# WARD Key Sets, Key Resolution and Signed Artifacts (draft, TRUST-LAYER P1)

Status: **Draft.** This document fills the gap WARD SPEC §4.5 leaves open ("key resolution and trust are
deployment-defined in v0.2"). It is normative for every Quox verifier once published. The shared vectors in
`vectors/trust/` are the executable form of this document: where prose and vectors disagree, the vectors win
and this document is fixed.

The key words MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119.

## 1. Why

Before this document, every verifier trusted one public key, or the key the artifact carried itself. That
has three faults:

1. **Rotation breaks history.** Replace the key and every earlier signature stops verifying.
2. **Revocation cannot be said.** There is no way to state "this key was compromised after time T".
3. **A self-carried key proves nothing about who signed.** Anyone can make a key pair. (Closed in P0 for
   the collector; this document makes it universal.)

## 2. Terms

- **Signing key:** an Ed25519 key that signs artifacts (WARD tips, VOLT bundles, reports, /facts receipts,
  approvals).
- **Root key:** an Ed25519 key that signs only key sets, never artifacts. Its public key is pinned out of
  band by every verifier.
- **Key set:** a signed document listing an issuer's signing keys and their state (§3).
- **Artifact:** anything signed by a signing key. It carries `alg`, `key_id`, `purpose`, a claimed time, a
  signature, and optionally an embedded public key and a time proof.
- **Time proof:** independent evidence that the signed bytes existed at a time (RFC 3161 token from P4; a
  transparency-log inclusion from P6). In the P1 vectors it is modelled as a statement signed by a separate
  test time-authority key.

## 3. Key set document

```json
{
  "type": "quox-keyset",
  "version": 1,
  "issuer": "quox:org/<org>",
  "seq": 7,
  "issued_at": "2026-11-21T00:00:00Z",
  "keys": [
    {
      "key_id": "53513dd352e4bd64",
      "alg": "Ed25519",
      "public_key": "<base64url, unpadded, 32 raw bytes>",
      "purposes": ["ward-tip", "volt-bundle", "report", "facts"],
      "not_before": "2026-07-01T00:00:00Z",
      "not_after": null,
      "status": "active",
      "revoked_at": null,
      "revocation_reason": null
    }
  ],
  "set_signatures": [{ "key_id": "<root key_id>", "alg": "Ed25519", "sig": "<base64url>" }]
}
```

Rules:

- `key_id` MUST equal `hex(raw_public_key[0:8])` (16 lowercase hex). It is a lookup hint, never an authority:
  a verifier MUST re-derive it from the resolved public key (§5 step 5).
- `purposes` values: `ward-tip`, `volt-bundle`, `report`, `facts`, `approval`. A key MUST NOT be used for a
  purpose it does not list.
- `status` is `active`, `retired` or `revoked`. `revocation_reason` is `key_compromise`, `superseded` or
  `other` when revoked.
- `not_after`, `revoked_at` and `revocation_reason` MUST be present, `null` when unset. An absent field makes
  the set `KEYSET_INVALID`.
- `seq` strictly increases with each new set from an issuer. A verifier that has seen `seq = n` MUST reject a
  set with `seq < n` (`KEYSET_ROLLBACK`); an equal `seq` is accepted. Verifiers that run for a long time MUST
  keep the highest `seq` seen durably, so a restart cannot be used to roll a set back.
- `set_signatures`: Ed25519 over `jcs-rfc8785(set without set_signatures)`, one entry per root that signs the
  set. A verifier requires a valid entry by EVERY root it pins (§5 step 4); entries by keys it does not pin are
  ignored.
- Root rotation: the new set is signed by the old root AND the new root, and the change is recorded in the
  transparency log (P6). During the rotation a verifier may pin the old root, the new root, or both, and the set
  verifies under each. Operators unpin the old root after the rotation completes; from then on sets signed only
  by the new root verify, and a verifier still pinning the old root rejects them.
- Publication: `GET /.well-known/quox-keyset.json` on the issuing instance, and a copy inside every exported
  evidence bundle so offline verification needs no network.

## 4. Time values

Every time in a key set or artifact MUST match `YYYY-MM-DDTHH:MM:SS[.f{1,9}]Z` (RFC 3339, UTC, uppercase `T`
and `Z`). A verifier MUST reject: any offset other than `Z`, lowercase `t` or `z`, a day past the end of its
month, hour `24`, second `60`, missing seconds, and non-ASCII digits. Fractions are compared at the precision
given (no truncation). A bad time is `KEYSET_INVALID` in a key set and `ARTIFACT_INVALID` in an artifact;
inside a time proof it makes the proof invalid (warning `TIME_PROOF_INVALID`), not the artifact.

Reason: lenient parsers (rollover of 2026-02-30 to March, `24:00`, millisecond truncation) differ between
languages, so two verifiers could disagree on whether a key was inside its window.

## 5. Verification (every verifier, every language)

Evaluate in this order; the first failing rule names the result.

1. `alg` MUST be `Ed25519`, else `UNSUPPORTED_ALG`.
2. The claimed time MUST be valid (§4), else `ARTIFACT_INVALID`.
3. **No key set available:** if the artifact embeds a public key, verify with it: `INTEGRITY_ONLY` if it
   verifies (the bytes are intact; who signed is unproven), else `SIGNATURE_INVALID`. With no embedded key:
   `UNKNOWN_KEY`. An embedded key MUST NEVER yield `VALID`.
4. **Key set:** structure first (`KEYSET_INVALID`); a `set_signatures` entry by EVERY pinned root MUST verify,
   each root re-deriving to its `key_id` (`KEYSET_SIGNATURE_INVALID`, naming the root that has no valid
   signature; with no pinned root at all, also `KEYSET_SIGNATURE_INVALID`). Entries by keys that are not pinned
   are ignored. Then the rollback check (`KEYSET_ROLLBACK`). A key set that fails MUST NOT fall back to any
   other key.
   A MALFORMED pinned root (not Ed25519, a public key that does not decode to 32 bytes, or a `key_id` that
   does not re-derive from it) fails closed with `KEYSET_SIGNATURE_INVALID`; it is never skipped. Change
   note (FND_01M94FSW3660KZSME43G4ZJ9K4): earlier verifiers skipped such a pin silently, so an operator with a
   bad pin will now see verification fail until the pin is fixed.
5. Entries with the artifact's `key_id`: none is `UNKNOWN_KEY`; if none re-derives to that `key_id`,
   `KEY_ID_MISMATCH`. Each re-deriving candidate is evaluated through steps 6 to 11; the first `VALID` wins,
   else the first candidate's result.
6. Purpose not listed: `KEY_PURPOSE`.
7. Embedded key present and not byte-equal to the resolved key: `EMBEDDED_KEY_MISMATCH`.
8. Signature over the signed bytes: `SIGNATURE_INVALID` if it fails.
9. Time proof, if present: from a trusted time authority, signature verifies, digest equals
   `sha256(signed bytes)`. A proof failing any of these is ignored with warning `TIME_PROOF_INVALID`. A good
   proof's time is the **corroborated time**.
10. Revoked key: `VALID` with note `SIGNED_BEFORE_REVOCATION` only if the corroborated time is before
    `revoked_at`; otherwise `KEY_REVOKED`. The artifact's own claimed time NEVER counts here.
11. Window: `T` = corroborated time, else claimed time. `T < not_before` or `T > not_after` is
    `KEY_OUTSIDE_WINDOW`. A retired key with no corroborated time is `VALID` with warning
    `TIME_UNCORROBORATED`.

Consequence for rotation (the plan's exit vector `RETIRED_KEY_TIP`): retiring a key sets `status: retired` and
`not_after`; every tip it signed inside its window still verifies. Consequence for compromise: revoking a key
rejects its signatures unless an independent time proof shows they predate the revocation. This is why a
second timestamp authority (P4) and the transparency log (P6) matter: they turn a compromise into a bounded
event instead of invalidating all history.

## 6. Envelopes

Two envelopes carry the same signed message; both verify against the same key set, rules and result codes.

- **JSON:** the signature object carries `canon: "jcs-rfc8785"` (else `CANON_UNKNOWN`); signed bytes =
  `jcs(message)`.
- **COSE_Sign1 (RFC 9052):** CBOR tag 18 with four elements; every text string strict UTF-8 with a leading
  U+FEFF kept, never stripped (else `COSE_MALFORMED`). Protected header: `1` (alg) MUST be `-8` (EdDSA, else
  `UNSUPPORTED_ALG`); `4` (kid, the 8 key_id bytes) is required; `3` content type
  `application/vnd.quox.<artifact>+json`; private label `"canon": "jcs-rfc8785"` (else `CANON_UNKNOWN`). The
  unprotected map MUST NOT carry `1` or `4` (else `COSE_HEADER_INVALID`). The payload MUST equal
  `jcs(parse(payload))` (else `CANON_MISMATCH`). Signed bytes = the COSE Sig_structure. This is the shape
  SCITT (RFC 9943) registers, so P11 is a registration, not a re-format.

## 7. Result codes

Results: `VALID`, `INTEGRITY_ONLY`. Notes and warnings: `SIGNED_BEFORE_REVOCATION`, `TIME_UNCORROBORATED`,
`TIME_PROOF_INVALID`. Failures: `UNSUPPORTED_ALG`, `ARTIFACT_INVALID`, `UNKNOWN_KEY`, `KEY_ID_MISMATCH`,
`KEY_PURPOSE`, `EMBEDDED_KEY_MISMATCH`, `SIGNATURE_INVALID`, `KEY_REVOKED`, `KEY_OUTSIDE_WINDOW`,
`KEYSET_INVALID`, `KEYSET_SIGNATURE_INVALID`, `KEYSET_ROLLBACK`, `CANON_UNKNOWN`, `CANON_MISMATCH`,
`COSE_MALFORMED`, `COSE_HEADER_INVALID`, `DEPTH_EXCEEDED`. A verifier MUST NOT invent other codes for these
cases; new cases get new codes in this document and new vectors in the same change.

When a canonical form or WARD chain holds a string whose NFC the verifier cannot decide, a decided failure
anywhere still wins (its own code or BROKEN reason, in the usual rule order) and only otherwise is the result
`NFC_UNVERIFIABLE` (chain status `UNVERIFIABLE`), the same precedence in every verifier (CANON.md section 4).

## 8. Conformance

`vectors/trust/` holds: `canon/jcs` (81), `keyset` (63), `envelope` (21), plus frozen `canon/legacy` cases
captured from production code. A conforming verifier passes and fails every vector identically. Current
verifiers: TypeScript (`@quox/ward`, ward-sdk), Python (`quoxproof`), Go (`verifiers/go` here). Rust pending.

## 9. What this does not establish

- That a signing key was not misused by whoever held it. That is the signer boundary (P2) and the log (P6).
- That any time proof is from a real timestamp authority: P1 vectors use a modelled time statement; RFC 3161
  vectors arrive with P4.
- Who holds the root key in a given deployment. That is a custody decision per deployment.
