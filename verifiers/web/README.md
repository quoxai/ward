# WARD web verifier (zero install)

`ward-verify.html` is one self-contained HTML file. Open it from disk (`file://`) in a current browser,
drop in or paste what you want checked, and it verifies in the page. Nothing is installed, nothing is
fetched: the page carries its CSS and JavaScript inline and its Content-Security-Policy allows no request
of any kind (`default-src 'none'`, `connect-src 'none'`), so it cannot send your data anywhere.

## What it checks

| Input | What happens | Result codes |
|---|---|---|
| WARD chain export `{chain_id, entries, tips?}` | the VERIFICATION.md walk: well-formedness, genesis, seq, links, chain hashes (`ward-pipe-v0.1` and `ward-canon-1`), duplicate sources, tips; tip signatures with a tip public key (PEM or base64url) or through a key set | `INTACT`, `BROKEN` (reason), `PARTIAL` (`INCOMPLETE_CHAIN`, `WINDOWED`), `UNVERIFIABLE` (`NFC_UNVERIFIABLE`) |
| JSON envelope `{message, signature: {canon, alg, key_id, sig}}` | KEYSET.md section 5 rule order against the key set and the root key(s) you pin | KEYSET.md section 7 codes (`VALID`, `SIGNATURE_INVALID`, `KEY_REVOKED`, ...) |
| COSE_Sign1 (binary file, or pasted as hex) | KEYSET.md section 6 COSE rules, then the same rule order | as above, plus `COSE_MALFORMED`, `COSE_HEADER_INVALID` |

Every failure comes with a plain-English reason naming what broke, for example
`BROKEN (CHAIN_HASH_MISMATCH): Entry seq 2 (01WARD-P9-E002) was changed after it was witnessed: ...`.
Input that is not a bundle gets `NOT CHECKED` with the reason, never a verdict.

Ed25519 comes from WebCrypto (`crypto.subtle`). At load the page runs RFC 8032 test 1 (a good signature
verifies, a flipped bit fails). If the browser has no Ed25519 it says so plainly and gives no verdicts.
Ed25519 in WebCrypto ships in current Chrome and Edge, Firefox and Safari; older browsers lack it.

The rules are ported, not invented: JCS from `verifiers/go/jcs`, key sets and the artifact rule engine from
`verifiers/go/keyset` and `verifiers/go/verify`, COSE from `verifiers/go/cose`, the chain walk from ward-sdk
`src/verify.ts` (as `verifiers/go/chain`, including its key set route for tips). NFC is decided as ward-sdk
does: with the engine's `String.prototype.normalize` when every code point is assigned in its Unicode data,
otherwise refused as `NFC_UNVERIFIABLE` (CANON.md section 4).

## Layout

- `src/ward-verify.mjs`: the verification module (no imports, no network). Inlined into the page unchanged.
- `src/ui.js`, `src/template.html`, `src/style.css`: the page.
- `build.mjs`: assembles `ward-verify.html` and writes `SHA256SUMS` and `SRI`. Deterministic: no timestamps,
  no minifier, no dependencies.
- `test/`: the conformance runner and the page tests (Node built-in test runner, no npm dependencies).

## Check you have the published page

The committed `ward-verify.html` is exactly what `build.mjs` produces from `src/`. To confirm a copy:

```sh
sha256sum ward-verify.html                 # Linux
shasum -a 256 ward-verify.html             # macOS
certutil -hashfile ward-verify.html SHA256 # Windows
```

and compare with `SHA256SUMS` (or run `sha256sum -c SHA256SUMS` in this directory). The SRI-style
`sha384` is in `SRI`; recompute it with:

```sh
printf 'sha384-%s\n' "$(openssl dgst -sha384 -binary ward-verify.html | openssl base64 -A)"
```

To rebuild from source and confirm nothing drifted (Node 18 or later, from the repo root):

```sh
node verifiers/web/build.mjs --check   # exit 0: byte-identical to the committed files
node verifiers/web/build.mjs           # rewrite ward-verify.html, SHA256SUMS, SRI
```

## Conformance

```sh
node --test verifiers/web/test/conformance.test.mjs verifiers/web/test/web.test.mjs
```

`conformance.test.mjs` runs every file under `vectors/trust` (the set the Go and TypeScript verifiers
agree on) through the same module the page inlines and prints `AGREE TOTAL: N/N`. A vector file with no
handler fails the run. The frozen `quox-sortkeys-v1` byte vectors are not run, as in the Go verifier: the
web verifier dispatches `jcs-rfc8785` only. `web.test.mjs` covers tampered bundles and their plain reasons,
the key set route for tips, the page entry point, and the reproducible build (two builds byte-identical,
committed page and `SHA256SUMS` current, the module inlined byte for byte, a policy that blocks requests).

## Tested browsers

Run on 2026-12-13 against the committed `ward-verify.html` (sha256
`3fe96d5f7920ebbb22ca8bb277c79d9d5b4c64f4e2fae2c99e3fe37e2ee14a97`), opened from `file://` in a context with networking off, driven
through Playwright 1.66.0 on Linux x86_64 (headless):

| Browser (as Playwright reported it) | Ed25519 self-test line on the page | Cases |
|---|---|---|
| Chromium 160.0.8195.19 (HeadlessChrome/160.0.8195.19) | `Ed25519 available (RFC 8032 test 1 verifies, a flipped bit fails). ward-web-verify/1` | 4 of 4 pass |
| Firefox 162.0 (rv:162.0) | `Ed25519 available (RFC 8032 test 1 verifies, a flipped bit fails). ward-web-verify/1` | 4 of 4 pass |

Each case is driven as a person would: the chain export is pasted into "What to verify" or picked with
its file input, the tip public key (PEM) is pasted, then Verify is pressed and the visible result is
read. The visible code must equal the vector's expected status, and the visible sentence must equal
what the same module says under Node for the same input. Both browsers showed, word for word:

| Case (vector from `vectors/trust/chain/cases.json`) | Input | Visible result |
|---|---|---|
| pass: `tip_signed_intact` | pasted, and again as a file | `INTACT: all 3 entries recompute and link from genesis to seq 3, 2 tip signature(s) verified. Nothing was changed, inserted, removed or reordered.` |
| tampered: `v0_2_issuer_id_tampered` | pasted | `BROKEN (CHAIN_HASH_MISMATCH): Entry seq 2 (01WARD-P9-E002) was changed after it was witnessed: the chain hash recomputed from its own fields is b8a7062b550a1e91e73a14360a0328ce0654a946526a8009fc293eb02b3ece24 but the entry says e981f1476c4a076a514d57f4ba8f74d506d64a6fbc061a9d0761b07929e46b56.` |
| tampered: `sdk_tampered_bad_signature` | file | `BROKEN (TIP_SIGNATURE_INVALID): the signature on tip tip-badsig-001 at seq 3 does not verify with the key given.` |

Neither browser made a request other than the `file://` page itself, and neither logged a page error.
Both browsers have Ed25519, so the page's "no Ed25519" message was not seen in this run. Screenshots
of the result box for the signed pass case and the bad tip signature case, in each browser, are in
`test/browser/out/`.

To rerun (Node 18 or later; Playwright is installed in a scratch directory, never as a dependency of
this repo):

```sh
export PW_DIR="$HOME/.cache/ward-pw"
npm install --prefix "$PW_DIR" playwright@1.66.0
(cd "$PW_DIR" && npx playwright install --with-deps chromium firefox)
PW_DIR="$PW_DIR" node verifiers/web/test/browser/drive.mjs           # exit 0: every case passed
SHOTS=1 PW_DIR="$PW_DIR" node verifiers/web/test/browser/drive.mjs   # also write result screenshots to test/browser/out/
```

## What this does not establish

- That a given browser runs the page correctly: the conformance runner runs the module under Node's
  WebCrypto. The page's own self-test is the in-browser check, and `test/browser/drive.mjs` is the
  real-browser run, proven only for the browsers and versions listed under "Tested browsers". Safari
  and Edge were not run.
- Who holds a key. A `VALID` result says the key set signed by the root you pinned vouches for the key;
  pinning the right root is your decision (KEYSET.md section 9).
- `quox-sortkeys-v1` (frozen VOLT bundle profile) verification.
