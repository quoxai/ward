# Canonical Profiles (draft, TRUST-LAYER P1)

Status: **Draft.** Every hashed or signed Quox artifact is produced under one named canonical profile, and a
verifier dispatches on that name. It never guesses. Vectors for every profile live in `vectors/trust/canon/`.

| Profile id | Used by | Status |
|---|---|---|
| `ward-pipe-v0.1` | WARD entries with `ward_version` 0.1 (every production entry written before the v0.2 switch) | FROZEN, verify only |
| `ward-canon-1` | WARD v0.2 hash bodies (SPEC §3.2 and §4.4), ward-sdk, /facts | current for WARD hashing |
| `quox-sortkeys-v1` | VOLT bundle messages and Wazuh, Kuma, PDF and artifact reports signed before the cutover | FROZEN, verify only |
| `jcs-rfc8785` | every new signed JSON message | current for signatures |

## 1. Frozen means what production did

The two legacy profiles are pinned by vectors captured byte-for-byte from production code
(`canon/legacy/`, captured from quox-dashboard `d879e76e0`, reproducible with
`tools/capture-legacy.mjs --check`). Their quirks are part of the profile, documented rather than fixed,
because existing signatures were made over those exact bytes:

- `quox-sortkeys-v1` (the collector's `bundleSigner` and its copies): sorts keys by UTF-16 code units; drops
  an `undefined` object field; writes `undefined` inside an array as an empty slot (invalid JSON such as
  `[1,,2]`); writes `NaN` and `Infinity` as `null`; does no Unicode normalisation.
- `ward-pipe-v0.1`: `chain_hash = SHA-256(prev | chain_id | seq | ward_entry_id | timestamp | source_kind |
  source_id | payload_hash)` joined with `|`. **Known flaw:** fields may themselves contain `|`, so two
  different entries can produce the same hash input. `canon/legacy/ward-pipe-v0.1.json` holds two such pairs,
  both accepted by the production writer before P1. This is why WARD SPEC v0.2 replaced it; finding
  FND_01M7XWYZJ7D9KMXW679F8MHS61.

Producers MUST NOT write new artifacts under a frozen profile.

## 2. jcs-rfc8785

RFC 8785 (JSON Canonicalization Scheme) exactly: ES6 number serialisation, keys sorted by UTF-16 code units,
minimal escaping, no whitespace. Third-party JCS libraries interoperate.

Producer rules on top (they reject inputs, they never change the bytes of an accepted input):

- Strings MUST be well-formed Unicode in NFC when signing. Verifiers of third-party bytes follow plain JCS and
  need no normaliser.
- Non-finite numbers and lone surrogates are rejected.
- Parsers reject duplicate member names and handle a `__proto__` key as data.
- Nesting depth at most 128 for parse and canonicalise; 129 is `DEPTH_EXCEEDED`. The container counts: `[]` is
  depth 1.

## 3. ward-canon-1

As specified in WARD SPEC §3.2 (byte-order key sort, NFC reject, integers only, duplicate-key reject). For the
values WARD hashes it never conflicts with JCS. The same depth limit applies.

## 4. Where each verifier stands

| Verifier | jcs-rfc8785 | ward-canon-1 | ward-pipe-v0.1 | quox-sortkeys-v1 |
|---|---|---|---|---|
| TypeScript (`@quox/ward`) | yes | yes (non-integers and nesting over 128 rejected since ward-sdk 79c9578, finding FND_01M84HWG1A6KESWYMXY2XP0RDM) | yes (existing v0.1 code) | stub |
| Python (`quoxproof`) | yes | yes (strict, `quoxproof.wardcanon`; NFC decided with `unicodedata`, no vector skipped on Unicode 15.0.0) | yes (`quoxproof.chain`, with the chain walk) | stub |
| Go (`verifiers/go`) | yes (plain JCS; no NFC producer rule) | yes (NFC decided only inside U+0000..U+00FF; elsewhere refused as `NFC_UNVERIFIABLE`) | yes | not yet |
| quox-dashboard collector | yes (TRUST-LAYER P1) | yes (v0.2 writer, off by default) | yes | yes (production code) |

"stub" means the profile is recognised and refused honestly rather than guessed.

NFC verdicts never depend on the machine. By Unicode's Normalization Stability policy (UAX #15), a string
whose code points are all assigned in a Unicode version has the same NFC status in every later version, so
TypeScript and Python decide NFC whenever every code point is assigned in their local Unicode data, and
refuse a string holding a locally unassigned code point (General_Category Cn, noncharacters excepted) as
`NFC_UNVERIFIABLE`, verifier and writer alike. Go decides only inside U+0000..U+00FF. Two verifiers agree
or one refuses, never silently differ. The vector generators run only on Unicode 17.0, for reproducibility.

One precedence for ward-canon-1 and chain results, identical in TypeScript, Python and Go: any decided failure
(hash link, seq, chain hash, tip signature, or a schema reject not resting on an undecidable NFC answer) gives
that failure in the usual rule order, else any string whose NFC cannot be decided gives `NFC_UNVERIFIABLE`
(chain status `UNVERIFIABLE`), else the normal result; the `nfc_undecidable` vectors pin it. One undecidable
code point makes the whole string undecidable.

An exported window (a chain whose first entry has seq above 1) is verified the same way in TypeScript, Python
and Go: every link, seq continuity from that first seq, every chain hash, version monotonicity, duplicate
sources and the tips inside the window are checked (tips outside it are listed, never failed). With no decided
failure the status is `PARTIAL`, reason `WINDOWED` (the collector's reason for a windowed verify), with details
naming the unanchored start (`unanchored_seq`, `unanchored_prev_chain_hash`); never `INTACT`, since nothing
proves what precedes the window, and never `BROKEN`. A decided failure inside the window is `BROKEN` with that
reason, under the precedence above. A chain starting at seq 1 is unchanged; the `window_*` chain vectors pin it.
