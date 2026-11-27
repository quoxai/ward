#!/usr/bin/env node
// Builds the TRUST-LAYER P9 WARD chain vectors: the WARD-CANON-1 profile
// (canon/ward-canon-1/) and whole-chain verification (chain/), with every
// expectation computed by RUNNING the TypeScript reference (ward-sdk at the
// ref pinned in chain-sources.json), never written by hand.
//
//   node vectors/trust/tools/build-chain-vectors.mjs           # (re)write vectors + README section
//   node vectors/trust/tools/build-chain-vectors.mjs --check   # exit 1 if any file would change
//   node vectors/trust/tools/build-chain-vectors.mjs --vendor  # refresh tools/chain-src from ../ward-sdk
//
// Options:
//   --ward-sdk <dir>    ward-sdk checkout (default: ../ward-sdk beside this repo)
//
// Sources are vendored byte for byte under tools/chain-src/ward-sdk/<path>
// (a .pem as <path>.txt, see vendorFile) with tools/chain-src/MANIFEST.json (pinned ref, sha256 and git blob id per
// file), exactly like capture-legacy.mjs. Every run refuses a vendored file
// whose sha256 or blob id differs from the manifest and, when the sibling
// checkout is present, compares each with `git show <ref>:<path>`.
//
// What is asserted on every run (write AND --check), before anything is written:
//   1. Each ward-sdk chain fixture verifies, under the vendored verifyChain,
//      to the status and reason ward-sdk's own conformance manifest records
//      (and the spec-v0.2 single chain to its published verification-result.json).
//   2. The generated chains (mixed versions, downgrade, unknown version,
//      schema faults, the ward-pipe-v0.1 delimiter-injection tuples as chain
//      entries, tips) record whatever the vendored verifyChain returns.
//   3. canon/ward-canon-1 records the vendored canonicalize output (or throw)
//      next to the profile expectation, which is derived from it; the run
//      refuses if the reference accepts a non-integer number or nesting over
//      128 (SPEC 3.2, CANON.md section 3), so the two never differ.
//   4. The NFC tables (Latin-1 range) a verifier without a Unicode normaliser
//      may use are derived from String.prototype.normalize here, and the
//      property that makes them safe (no two code points in U+0000..U+00FF
//      compose, and each is NFC) is checked pair by pair.
// Deterministic: fixed seeds, Ed25519 is deterministic, no clock reads.
// TEST KEYS ONLY, never production.

import { execFileSync } from 'node:child_process'
import { createHash, createPrivateKey, createPublicKey, sign as edSign } from 'node:crypto'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const TOOLS = dirname(fileURLToPath(import.meta.url))
const TRUST = resolve(TOOLS, '..')
const REPO_ROOT = resolve(TRUST, '..', '..')
const SOURCES = JSON.parse(readFileSync(join(TOOLS, 'chain-sources.json'), 'utf8'))
const VENDOR = join(TOOLS, 'chain-src')
const MANIFEST_PATH = join(VENDOR, 'MANIFEST.json')
const XCHECK = join(TOOLS, 'xcheck')
const REPO = 'ward-sdk'
const SRC = SOURCES[REPO]

const args = process.argv.slice(2)
const CHECK = args.includes('--check')
const VENDOR_MODE = args.includes('--vendor')
const wi = args.indexOf('--ward-sdk')
const SIBLING = wi >= 0 && args[wi + 1] ? resolve(args[wi + 1]) : resolve(REPO_ROOT, '..', 'ward-sdk')

function fail(msg) {
  console.error(`build-chain-vectors FAILED: ${msg}`)
  process.exit(1)
}
function assert(cond, msg) { if (!cond) fail(msg) }


// ---------------------------------------------------------------------------
// Vendored sources
// ---------------------------------------------------------------------------
const sha256Buf = (b) => createHash('sha256').update(b).digest('hex')
const sha256Hex = (s) => createHash('sha256').update(s, 'utf8').digest('hex')
const gitBlobId = (b) => createHash('sha1').update(Buffer.concat([Buffer.from(`blob ${b.length}\0`), b])).digest('hex')
const siblingPresent = existsSync(join(SIBLING, '.git'))
// A vendored *.pem (public keys only) is stored as *.pem.txt: secret-safe tooling (the offload sync,
// scanners) skips *.pem by design, and the generator must run on those hosts too.
const vendorFile = (path) => join(VENDOR, REPO, path.endsWith('.pem') ? `${path}.txt` : path)
function gitShowBytes(path) {
  try {
    return execFileSync('git', ['-C', SIBLING, 'show', `${SRC.ref}:${path}`], { maxBuffer: 1 << 26, stdio: ['ignore', 'pipe', 'pipe'] })
  } catch (e) {
    fail(`git show ${SRC.ref}:${path} in ${SIBLING} failed (${String(e.stderr || e.message).trim()})`)
  }
}

if (VENDOR_MODE) {
  if (CHECK) fail('--vendor and --check are exclusive')
  if (!siblingPresent) fail(`--vendor needs the ward-sdk checkout at ${SIBLING}`)
  const files = {}
  for (const path of SRC.files) {
    const b = gitShowBytes(path)
    const dest = vendorFile(path)
    mkdirSync(dirname(dest), { recursive: true })
    writeFileSync(dest, b)
    files[path] = { sha256: sha256Buf(b), git_blob: gitBlobId(b), bytes: b.length }
    console.log(`vendored ${dest.slice(REPO_ROOT.length + 1)}`)
  }
  const manifest = {
    note: 'GENERATED by build-chain-vectors.mjs --vendor. Byte-exact copies of ward-sdk files at the ref pinned in chain-sources.json. Do not edit; build-chain-vectors.mjs refuses any file whose sha256 or git blob id differs, and compares each with `git show <ref>:<path>` whenever the sibling checkout is present.',
    repos: { [REPO]: { remote: SRC.remote, ref: SRC.ref, files } },
  }
  writeFileSync(join(VENDOR, '.gitattributes'), '# Vendored ward-sdk files must stay byte-exact (sha256 + git blob id in MANIFEST.json).\n* -text\n')
  writeFileSync(MANIFEST_PATH, JSON.stringify(manifest, null, 2) + '\n')
  console.log(`wrote ${MANIFEST_PATH.slice(REPO_ROOT.length + 1)}`)
  process.exit(0)
}

// NFC expectations come from String.prototype.normalize, so they are pinned to one Unicode
// version (TRUST-LAYER-P9; ward-sdk src/nfc.ts NFC_TESTED_UNICODE, quoxproof.nfc pins Python's
// unicodedata the same way). A host on any other version refuses to generate or check (vendoring, above, runs anywhere).
const NFC_UNICODE = '17.0'
assert(process.versions.unicode === NFC_UNICODE, `NFC expectations are generated on Unicode ${NFC_UNICODE}; this Node reports ${process.versions.unicode}`)

if (!existsSync(MANIFEST_PATH)) fail('tools/chain-src/MANIFEST.json missing; run with --vendor on a host with the ward-sdk checkout')
const MANIFEST = JSON.parse(readFileSync(MANIFEST_PATH, 'utf8'))
const mrepo = MANIFEST.repos[REPO]
if (!mrepo || mrepo.ref !== SRC.ref) fail('chain-src manifest ref differs from chain-sources.json; re-run --vendor')
const VENDORED = {}
for (const path of SRC.files) {
  const want = mrepo.files[path]
  if (!want) fail(`manifest has no entry for ${path}`)
  const p = vendorFile(path)
  if (!existsSync(p)) fail(`vendored file missing: ${p.slice(REPO_ROOT.length + 1)}`)
  const b = readFileSync(p)
  if (sha256Buf(b) !== want.sha256) fail(`vendored ${path} sha256 differs from manifest`)
  if (gitBlobId(b) !== want.git_blob) fail(`vendored ${path} git blob differs from manifest`)
  if (siblingPresent && !gitShowBytes(path).equals(b)) fail(`vendored ${path} differs from git show ${SRC.ref}:${path} in ${SIBLING}`)
  VENDORED[path] = b
}
console.log(siblingPresent
  ? `source ward-sdk@${SRC.ref.slice(0, 12)}: vendored copies match manifest AND git show from ${SIBLING}`
  : `source ward-sdk@${SRC.ref.slice(0, 12)}: vendored copies match manifest (sibling checkout absent at ${SIBLING}, git show comparison NOT run)`)
const vtext = (path) => VENDORED[path].toString('utf8')
const vjson = (path) => JSON.parse(vtext(path))
const blobOf = (path) => gitBlobId(VENDORED[path])

// Transpile src/*.ts into a temp ESM package so the relative imports resolve.
if (!existsSync(join(XCHECK, 'node_modules', 'typescript'))) fail('typescript missing: run `npm ci --prefix vectors/trust/tools/xcheck` first')
const ts = createRequire(join(XCHECK, 'package.json'))('typescript')
const TMP = mkdtempSync(join(tmpdir(), 'trust-chain-'))
process.on('exit', () => rmSync(TMP, { recursive: true, force: true }))
writeFileSync(join(TMP, 'package.json'), '{"type":"module"}\n')
for (const path of SRC.files.filter((p) => p.startsWith('src/'))) {
  const out = ts.transpileModule(vtext(path), { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } }).outputText
  writeFileSync(join(TMP, path.slice(4).replace(/\.ts$/, '.js')), out)
}
const imp = (name) => import(pathToFileURL(join(TMP, name)).href)
const { canonicalize, chainHash, chainHashV2, genesisHash } = await imp('crypto.js')
const { verifyChain } = await imp('verify.js')
const { setUnassignedPredicateForTests } = await imp('nfc.js')
const { parseStrictJson } = await imp('strict-json.js')
const SOURCE_FILES = Object.fromEntries(SRC.files.map((p) => [p, blobOf(p)]))
const sourceInfo = (paths) => ({ repo: REPO, remote: SRC.remote, commit: SRC.ref, files: Object.fromEntries(paths.map((p) => [p, SOURCE_FILES[p]])) })

// ---------------------------------------------------------------------------
// Tagged inputs (same tags as canon/jcs): {"$f64": "<16 hex>"}, {"$utf16": [units]},
// {"$nest": {depth, container, leaf}}
// ---------------------------------------------------------------------------
const f64 = (x) => { const b = Buffer.alloc(8); b.writeDoubleBE(x); return { $f64: b.toString('hex') } }
const u16 = (s) => ({ $utf16: Array.from({ length: s.length }, (_, i) => s.charCodeAt(i)) })
const nest = (depth, container, leaf) => ({ $nest: { depth, container, leaf } })
function untag(v) {
  if (Array.isArray(v)) return v.map(untag)
  if (v && typeof v === 'object') {
    const ks = Object.keys(v)
    if (ks.length === 1 && ks[0] === '$f64') return Buffer.from(v.$f64, 'hex').readDoubleBE(0)
    if (ks.length === 1 && ks[0] === '$utf16') return String.fromCharCode(...v.$utf16)
    if (ks.length === 1 && ks[0] === '$nest') {
      let x = untag(v.$nest.leaf)
      for (let d = 0; d < v.$nest.depth; d++) x = v.$nest.container === 'array' ? [x] : { a: x }
      return x
    }
    const o = {}
    for (const k of ks) o[k] = untag(v[k])
    return o
  }
  return v
}
const hasLone = (s) => !s.isWellFormed()
function anyString(v, pred) {
  if (typeof v === 'string') return pred(v)
  if (Array.isArray(v)) return v.some((x) => anyString(x, pred))
  if (v && typeof v === 'object') return Object.keys(v).some((k) => pred(k) || anyString(v[k], pred))
  return false
}
function depthOf(v) {
  if (Array.isArray(v)) return 1 + v.reduce((m, x) => Math.max(m, depthOf(x)), 0)
  if (v && typeof v === 'object') return 1 + Object.values(v).reduce((m, x) => Math.max(m, depthOf(x)), 0)
  return 0
}
function anyNonInteger(v) {
  if (typeof v === 'number') return Number.isFinite(v) && !Number.isInteger(v)
  if (Array.isArray(v)) return v.some(anyNonInteger)
  if (v && typeof v === 'object') return Object.values(v).some(anyNonInteger)
  return false
}

// ---------------------------------------------------------------------------
// NFC tables for verifiers without a Unicode normaliser (Latin-1 range only)
// ---------------------------------------------------------------------------
for (let a = 0; a <= 0xff; a++) {
  const ca = String.fromCharCode(a)
  assert(ca.normalize('NFC') === ca, `U+${a.toString(16)} is not NFC`)
  for (let b = 0; b <= 0xff; b++) {
    const s = ca + String.fromCharCode(b)
    assert(s.normalize('NFC') === s, `U+${a.toString(16)} U+${b.toString(16)} composes`)
  }
}
const latin1NfdPairs = []
for (let c = 0xa0; c <= 0xff; c++) {
  const d = String.fromCharCode(c).normalize('NFD')
  if (d.length === 1) continue
  assert(d.length === 2 && d.charCodeAt(0) < 0x80 && d.charCodeAt(1) >= 0x300 && d.charCodeAt(1) <= 0x36f, `unexpected NFD shape for U+${c.toString(16)}`)
  assert((d[0] + d[1]).normalize('NFC') === String.fromCharCode(c), `NFD pair of U+${c.toString(16)} does not recompose`)
  latin1NfdPairs.push({ base: d.charCodeAt(0), mark: d.charCodeAt(1), composed: c })
}

// ---------------------------------------------------------------------------
// canon/ward-canon-1
// ---------------------------------------------------------------------------
function runTs(fn) {
  try {
    const out = fn()
    if (typeof out !== 'string') return { returns_non_string: typeof out }
    return { output: out, utf8_hex: Buffer.from(out, 'utf8').toString('hex'), sha256: sha256Hex(out) }
  } catch (e) {
    return { throws: String(e.message) }
  }
}
function codeOfThrow(msg, input) {
  if (/^parseStrictJson: duplicate/.test(msg)) return 'DUPLICATE_KEY'
  if (/non-finite number/.test(msg)) return 'NON_FINITE'
  if (/outside the WARD-CANON-1 range/.test(msg)) return 'INTEGER_RANGE'
  if (/NON_INTEGER/.test(msg)) return 'NON_INTEGER'
  if (/DEPTH_EXCEEDED/.test(msg)) return 'DEPTH_EXCEEDED'
  if (/NFC_UNVERIFIABLE/.test(msg)) return 'NFC_UNVERIFIABLE'
  if (/not well-formed Unicode in NFC/.test(msg)) return anyString(input, hasLone) ? 'LONE_SURROGATE' : 'NON_NFC'
  fail(`unclassified ward-sdk throw: ${msg}`)
}

const spec1 = ['entry-1', 'entry-2', 'entry-3'].map((n) => vjson(`conformance/fixtures/spec-v0.2/single-chain/${n}.json`))
const hashBody = (e) => ({
  chain_id: e.chain_id, issuer_id: e.issuer_id, payload_hash: e.payload_hash, prev_chain_hash: e.prev_chain_hash, seq: e.seq,
  source_id: e.source_id, source_kind: e.source_kind, ward_entry_id: e.ward_entry_id, ward_version: e.ward_version, witnessed_at: e.witnessed_at,
})

const CANON = [
  // [name, group, tagged input | {json: text}, note]
  ['hash_body_spec_single_chain_1', 'ward', hashBody(spec1[0]), 'SPEC 4.4 hash body of examples/single-chain entry 1; sha256 is its chain_hash'],
  ['hash_body_spec_single_chain_2', 'ward', hashBody(spec1[1]), 'entry 2'],
  ['hash_body_spec_single_chain_3', 'ward', hashBody(spec1[2]), 'entry 3'],
  ['hash_body_seq_max_safe', 'ward', { ...hashBody(spec1[0]), seq: 9007199254740991 }, 'seq at 2^53 - 1'],
  ['hash_body_escapes', 'ward', { ...hashBody(spec1[0]), source_id: 'a"b\\c/d\n\u0001\u007f\u2028' }, 'minimal escaping inside a hash body'],
  ['keys_ascii_order', 'structure', { b: 1, B: 2, a: 3, _: 4, aa: 5, '': 6 }, 'byte order on ASCII'],
  ['keys_integer_like', 'structure', { 10: 'ten', 9: 'nine', a: 'a', '-1': 'neg' }, 'integer-like keys sort as text'],
  ['keys_latin1_vs_ascii', 'structure', { '\u00e9': 1, z: 2, '\u00ff': 3, '~': 4 }, 'Latin-1 keys sort after ASCII by UTF-8 bytes'],
  ['keys_supplementary_vs_bmp', 'structure', { '\u{10000}': 'linear-b', '\ue000': 'bmp-private-use' }, 'SPEC 3.2 rule 2 counter-example: U+E000 before U+10000 (UTF-16 order is the reverse)'],
  ['keys_supplementary_vs_fffd', 'structure', { '\ufffd': 'replacement', '\u{1F600}': 'emoji', z: 'ascii' }, 'U+FFFD before U+1F600 by UTF-8 bytes'],
  ['nested_object', 'structure', { b: { d: 1, c: [3, 2, 1] }, a: 'x' }, 'sorted at every level, array order kept'],
  ['literals', 'structure', [null, true, false, {}, [], ''], 'null, booleans, empty containers'],
  ['depth_128', 'structure', nest(128, 'array', 0), 'deepest accepted nesting (container counts)'],
  ['depth_129', 'structure', nest(129, 'array', 0), 'one deeper than the CANON.md limit'],
  ['dup_key_top', 'structure', { json: '{"a":1,"a":2}' }, 'SPEC 3.2 rule 5'],
  ['dup_key_nested', 'structure', { json: '{"x":{"b":1,"b":1}}' }, 'SPEC 3.2 rule 5, nested'],
  ['dup_key_after_unescape', 'structure', { json: '{"a":1,"\\u0061":2}' }, 'duplicate once escapes are decoded'],
  ['int_zero', 'number', 0, ''],
  ['int_neg_zero', 'number', f64(-0), '-0 is the integer 0'],
  ['int_negative', 'number', -42, ''],
  ['int_max_safe', 'number', 9007199254740991, '2^53 - 1'],
  ['int_min_safe', 'number', -9007199254740991, '-(2^53 - 1)'],
  ['int_2_pow_53', 'number', 9007199254740992, 'outside the range'],
  ['int_neg_2_pow_53', 'number', -9007199254740992, 'outside the range'],
  ['int_1e21', 'number', 1e21, 'integer-valued, outside the range'],
  ['int_from_text_1_0', 'number', { json: '1.0' }, 'the parsed value is the integer 1'],
  ['num_1_5', 'number', 1.5, 'non-integer'],
  ['num_0_1', 'number', 0.1, 'non-integer'],
  ['num_1e-7', 'number', 1e-7, 'non-integer needing an exponent'],
  ['num_nan', 'number', f64(NaN), ''],
  ['num_infinity', 'number', f64(Infinity), ''],
  ['str_ascii_controls', 'string', '\u0000\u0001\b\t\n\f\r\u001f\u007f', 'two-character escapes where defined, else \\u00xx lowercase; DEL literal'],
  ['str_quote_backslash_slash', 'string', '"\\/', 'slash stays literal'],
  ['str_line_separators', 'string', 'a\u2028b\u2029c', 'U+2028/2029 literal (outside the Latin-1 NFC tables)'],
  ['str_latin1_nfc', 'string', 'caf\u00e9 \u00c5ngstr\u00f6m \u00ff\u00a0', 'precomposed Latin-1 is NFC'],
  ['str_nfd_e_acute', 'string', 'cafe\u0301', 'NFD: e + U+0301'],
  ['str_nfd_in_key', 'string', { 'Zoe\u0308': 1 }, 'NFD member name'],
  ['str_nfd_upper_ring', 'string', 'A\u030angstr\u00f6m', 'NFD: A + U+030A'],
  ['str_combining_no_precomposed', 'string', 'q\u0301', 'NFC: no precomposed q-acute exists'],
  ['str_combining_after_latin1', 'string', '\u00e9\u0301', 'NFC: e-acute then a second acute'],
  ['str_fb33', 'string', '\ufb33', 'U+FB33 is not NFC (composition exclusion)'],
  ['str_ohm_sign', 'string', '\u2126', 'U+2126 OHM SIGN is not NFC (singleton to U+03A9)'],
  ['str_cyrillic', 'string', '\u043f\u0440\u0438\u0432\u0435\u0442', 'NFC, outside Latin-1'],
  ['str_cjk', 'string', '\u65e5\u672c', 'NFC, outside Latin-1'],
  ['str_emoji', 'string', '\u{1F600}', 'NFC, supplementary plane'],
  ['str_hangul_jamo_nfd', 'string', '\u1100\u1161', 'NFD Hangul (composes to U+AC00)'],
  ['str_nfd_pair_with_undecidable', 'string', 'cafe\u0301-\u0436', 'NFD pair (e + U+0301) beside U+0436: NON_NFC with full data; one undecidable code point makes the whole string undecidable (nfc_undecidable)'],
  ['str_lone_high', 'string', u16('\ud800'), 'unpaired surrogate'],
  ['str_lone_low_in_key', 'string', { [String.fromCharCode(0xdc00)]: 1 }, 'unpaired surrogate member name'],
]
for (const c of latin1NfdPairs) {
  const s = String.fromCharCode(c.base, c.mark)
  CANON.push([`str_nfd_latin1_u${c.composed.toString(16).padStart(4, '0')}`, 'nfd-latin1', s, `NFD of U+${c.composed.toString(16).toUpperCase().padStart(4, '0')}`])
}

const canonVectors = CANON.map(([name, group, tagged, note]) => {
  const fromText = tagged && typeof tagged === 'object' && !Array.isArray(tagged) && Object.keys(tagged).length === 1 && typeof tagged.json === 'string'
  let value
  let ward_sdk
  if (fromText) {
    try { value = parseStrictJson(tagged.json) } catch (e) { ward_sdk = { throws: String(e.message) } }
  } else {
    value = untag(tagged)
  }
  if (!ward_sdk) ward_sdk = runTs(() => canonicalize(value))
  let expect
  if (ward_sdk.throws) {
    expect = { reject: codeOfThrow(ward_sdk.throws, value) }
  } else {
    assert(ward_sdk.output !== undefined, `${name}: ward-sdk returned a non-string`)
    expect = { output: ward_sdk.output, utf8_hex: ward_sdk.utf8_hex, sha256: ward_sdk.sha256 }
    // SPEC 3.2 rule 4 and scope note (no serialisation for non-integers) and the CANON.md section 3
    // depth limit: the pinned reference must refuse these. A reference that accepts one is not
    // recorded as a divergence any more; the generator refuses to write (FND_01M84HWG1A6KESWYMXY2XP0RDM).
    assert(!anyNonInteger(value), `${name}: ward-sdk canonicalize accepted a non-integer; WARD-CANON-1 rejects (NON_INTEGER)`)
    assert(depthOf(value) <= 128, `${name}: ward-sdk canonicalize accepted nesting deeper than 128; ward-canon-1 rejects (DEPTH_EXCEEDED)`)
  }
  if (name.startsWith('hash_body_spec_single_chain_')) {
    const e = spec1[Number(name.slice(-1)) - 1]
    assert(expect.sha256 === e.chain_hash, `${name}: sha256 of the canonical hash body is not the published chain_hash`)
  }
  const nonLatin1 = anyString(value ?? null, (s) => /[^\u0000-\u00ff]/.test(s))
  const v = { name, group, note }
  if (fromText) v.input_json_text = tagged.json
  else v.input = tagged
  v.ward_sdk = ward_sdk
  v.expect = expect
  v.outside_latin1 = nonLatin1
  return v
})

// One undecidable code point makes the whole string undecidable (CANON.md section 4): NFC status can
// depend on neighbouring characters (reordering, composition with a following mark), so a non-NFC
// Latin-1 pair inside such a string decides nothing. Modelled like the chain nfc_undecidable vectors.
const UNDECIDABLE_CP = 0x0436
const NFC_MODEL = {
  typescript: 'setUnassignedPredicateForTests((cp) => code_points.includes(cp)) from src/nfc.ts',
  python: 'quoxproof.nfc.is_unassigned replaced by (c) => c in code_points (monkeypatch)',
  go: 'nothing injected: wardcanon decides only strings whose every code point is Latin-1 or a latin1_nfd_pairs mark right after its base',
}
for (const v of canonVectors) {
  if (v.name !== 'str_nfd_pair_with_undecidable') continue
  assert(v.expect.reject === 'NON_NFC', `${v.name}: full data must say NON_NFC`)
  setUnassignedPredicateForTests((cp) => cp === UNDECIDABLE_CP)
  let r
  try { r = runTs(() => canonicalize(untag(v.input))) } finally { setUnassignedPredicateForTests(undefined) }
  assert(r.throws, `${v.name}: TS accepted with the code point undecidable`)
  const exp = { reject: codeOfThrow(r.throws, untag(v.input)) }
  assert(exp.reject === 'NFC_UNVERIFIABLE', `${v.name}: TS says ${exp.reject} with the code point undecidable`)
  v.nfc_undecidable = {
    code_points: [UNDECIDABLE_CP],
    note: 'Treat these code points as unassigned in the local Unicode data (NFC undecidable), as each verifier models it in `model`; the result must then equal `expected_by_verifier` for that verifier. `expect` is the full-data result.',
    model: NFC_MODEL,
    expected_by_verifier: { typescript: exp, python: exp, go: exp },
  }
}
assert(canonVectors.some((v) => v.nfc_undecidable), 'no canon nfc_undecidable vector')

const CODES = ['DUPLICATE_KEY', 'NON_FINITE', 'INTEGER_RANGE', 'NON_INTEGER', 'LONE_SURROGATE', 'NON_NFC', 'DEPTH_EXCEEDED']
const canonFile = {
  profile: 'ward-canon-1',
  producer: 'ward-sdk src/crypto.ts canonicalize (and src/strict-json.ts parseStrictJson for input_json_text)',
  source: sourceInfo(['src/crypto.ts', 'src/nfc.ts', 'src/strict-json.ts']),
  notes: 'WARD SPEC 3.2 (WARD-CANON-1). `ward_sdk` is what the pinned TS reference did; `expect` is what a conforming verifier must do: the same result, with a throw named by its code. `outside_latin1` marks vectors with a string outside U+0000..U+00FF, where a verifier without Unicode normalisation tables cannot decide NFC.',
  input_encoding: 'Tagged JSON as in canon/jcs: {"$f64": "<16 hex>"} is that IEEE 754 double; {"$utf16": [units]} is that exact UTF-16 string; {"$nest": {depth, container, leaf}} wraps leaf in depth containers. input_json_text is parsed strictly (duplicate member names rejected).',
  result_shape: '`expect` is {output, utf8_hex, sha256} or {reject: CODE}; `ward_sdk` is {output, utf8_hex, sha256} or {throws: message}.',
  codes: CODES,
  nfc_tables: {
    note: 'Derived here with String.prototype.normalize. Every code point in U+0000..U+00FF is NFC, and no two of them compose (checked pair by pair on every run), so a string of such code points is NFC. latin1_nfd_pairs lists every Latin-1 composite as (ASCII base, combining mark): a string holding base immediately followed by mark is NOT NFC. Anything else needs full Unicode data.',
    nfc_safe_range: [0, 255],
    latin1_nfd_pairs: latin1NfdPairs.map((p) => [p.base, p.mark, p.composed]),
  },
  vectors: canonVectors,
}

// ---------------------------------------------------------------------------
// chain/
// ---------------------------------------------------------------------------
const pemToRawB64u = (pem) => createPublicKey(pem).export({ format: 'der', type: 'spki' }).subarray(-32).toString('base64url')
const keysFile = JSON.parse(readFileSync(join(TRUST, 'keyset', 'test-keys.json'), 'utf8'))
const PKCS8_ED25519 = Buffer.from('302e020100300506032b657004220420', 'hex')
function testKey(name) {
  const k = keysFile.keys.find((x) => x.name === name)
  assert(k, `no test key ${name}`)
  const priv = createPrivateKey({ key: Buffer.concat([PKCS8_ED25519, Buffer.from(k.seed_hex, 'hex')]), format: 'der', type: 'pkcs8' })
  const pub = createPublicKey(priv)
  return { priv, pub, pem: pub.export({ format: 'pem', type: 'spki' }), keyId: k.key_id }
}
const signTip = (hash, priv) => edSign(null, Buffer.from(hash, 'utf8'), priv).toString('base64')

const chainVectors = []
function addCase(name, source, description, input, extra = {}) {
  const pub = input.public_key_pem ? createPublicKey(input.public_key_pem) : undefined
  const result = verifyChain(input.chain_id, input.entries, {
    tips: input.tips ?? undefined,
    publicKey: pub,
    expectedKeyId: input.expected_key_id ?? undefined,
    requireSignatures: input.require_signatures || undefined,
  })
  const res = JSON.parse(JSON.stringify(result))
  if (extra.want) {
    assert(res.status === extra.want.status, `${name}: TS status ${res.status}, ward-sdk manifest says ${extra.want.status}`)
    if (extra.want.reason) assert(res.reason === extra.want.reason, `${name}: TS reason ${res.reason}, manifest says ${extra.want.reason}`)
    if (extra.want.signatures_verified !== undefined) assert(res.signatures_verified === extra.want.signatures_verified, `${name}: signatures_verified`)
    if (extra.want.full) assert(JSON.stringify(res) === JSON.stringify(extra.want.full), `${name}: result differs from the published verification-result.json`)
  }
  chainVectors.push({
    name,
    source,
    description,
    input: {
      chain_id: input.chain_id,
      entries: input.entries,
      tips: input.tips ?? null,
      public_key_pem: input.public_key_pem ?? null,
      public_key: input.public_key_pem ? pemToRawB64u(input.public_key_pem) : null,
      expected_key_id: input.expected_key_id ?? null,
      require_signatures: !!input.require_signatures,
    },
    expected: res,
    ...(extra.fields || {}),
  })
}

// 1. ward-sdk conformance fixtures, as ward-sdk's own conformance test runs them.
const sdkManifest = vjson('conformance/fixtures/manifest.json')
const tipPem = vtext('conformance/fixtures/tip-pubkey.pem')
for (const fx of sdkManifest.fixtures) {
  const path = `conformance/fixtures/${fx.file}`
  const data = vjson(path)
  addCase(`sdk_${fx.file.replace(/\.json$/, '').replace(/-/g, '_')}`, { repo: REPO, path, blob: SOURCE_FILES[path] },
    `ward-sdk conformance fixture ${fx.file} (manifest: ${fx.expect_status}${fx.expect_reason ? ` ${fx.expect_reason}` : ''})`,
    { chain_id: data.chain_id, entries: data.entries, tips: data.tips, public_key_pem: fx.pubkey ? tipPem : undefined },
    { want: { status: fx.expect_status, reason: fx.expect_reason, signatures_verified: fx.expect_signatures_verified } })
}

// 2. spec v0.2 golden chains (ward examples via ward-sdk conformance/fixtures/spec-v0.2).
{
  const d = 'conformance/fixtures/spec-v0.2/single-chain/'
  const tip = vjson(`${d}tip.json`)
  addCase('spec_v0_2_single_chain', { repo: REPO, path: `${d}*.json`, blob: SOURCE_FILES[`${d}verification-result.json`] },
    'WARD examples/single-chain: three v0.2 entries and a signed tip with an opaque key_id bound out of band; result must equal the published verification-result.json',
    { chain_id: vjson(`${d}chain.json`).chain_id, entries: spec1, tips: [tip], public_key_pem: vtext('conformance/fixtures/spec-v0.2/ward-example-key-v0.2-pubkey.pem'), expected_key_id: tip.key_id },
    { want: { status: 'INTACT', full: vjson(`${d}verification-result.json`) } })
  const m = 'conformance/fixtures/spec-v0.2/meta-chain/'
  addCase('spec_v0_2_meta_chain', { repo: REPO, path: `${m}*.json`, blob: SOURCE_FILES[`${m}chain.json`] },
    'WARD examples/meta-chain: two v0.2 entries whose source_id uses the reserved "::" (allowed in source_id, not chain_id)',
    { chain_id: vjson(`${m}chain.json`).chain_id, entries: [vjson(`${m}entry-1.json`), vjson(`${m}entry-2.json`)] },
    { want: { status: 'INTACT' } })
}

// 3. Generated chains, written with the vendored hash functions.
const CID = 'ward:org/acme/env/production'
const ISSUER = 'quox-collector'
const PH = (n) => sha256Hex(`payload-${n}`)
function entry(prev, seq, version, over = {}) {
  const e = {
    ward_version: version, ward_entry_id: `01WARD-P9-E${String(seq).padStart(3, '0')}`, chain_id: CID, seq,
    witnessed_at: `2026-11-21T09:00:0${seq}.000Z`, source_kind: 'AEE', source_id: `aee-p9-${seq}`,
    payload_hash: PH(seq), prev_chain_hash: prev, issuer_id: ISSUER, ...over,
  }
  e.chain_hash = hashOf(e)
  return e
}
function hashOf(e) {
  if (e.ward_version === '0.1') {
    return chainHash({ prevChainHash: e.prev_chain_hash, chainId: e.chain_id, seq: e.seq, wardEntryId: e.ward_entry_id, timestamp: e.witnessed_at, sourceKind: e.source_kind, sourceId: e.source_id, payloadHash: e.payload_hash })
  }
  return chainHashV2({ wardVersion: e.ward_version, wardEntryId: e.ward_entry_id, chainId: e.chain_id, seq: e.seq, witnessedAt: e.witnessed_at, sourceKind: e.source_kind, sourceId: e.source_id, payloadHash: e.payload_hash, prevChainHash: e.prev_chain_hash, issuerId: e.issuer_id })
}
function build(versions, overs = {}) {
  const out = []
  let prev = genesisHash(CID)
  versions.forEach((v, i) => {
    const e = entry(prev, i + 1, v, overs[i + 1] || {})
    out.push(e)
    prev = e.chain_hash
  })
  return out
}
const GEN = { repo: 'ward', path: 'vectors/trust/tools/build-chain-vectors.mjs' }
const gen = (name, description, input) => addCase(name, GEN, description, { chain_id: CID, ...input })
const clone = (x) => JSON.parse(JSON.stringify(x))

gen('v0_2_chain_intact', 'three v0.2 entries', { entries: build(['0.2', '0.2', '0.2']) })
gen('mixed_v0_1_then_v0_2_intact', 'writer upgraded mid-chain (SPEC 16.1): each entry verifies under its own ward_version', { entries: build(['0.1', '0.1', '0.2', '0.2']) })
gen('version_downgrade', 'a v0.1 entry after a v0.2 entry', { entries: build(['0.1', '0.2', '0.1']) })
{
  const es = build(['0.2', '0.2'])
  es[1].ward_version = '0.3'
  gen('unknown_ward_version', 'ward_version 0.3 has no hash scheme', { entries: es })
}
{
  const es = build(['0.2', '0.2', '0.2'])
  es[1].issuer_id = 'quox-collector-2'
  gen('v0_2_issuer_id_tampered', 'issuer_id is in the v0.2 hash body', { entries: es })
}
{
  const es = build(['0.1', '0.1'])
  es[1].issuer_id = 'someone-else'
  gen('v0_1_issuer_id_not_committed', 'issuer_id is NOT in the v0.1 pipe preimage (SPEC Appendix A), so changing it goes unnoticed', { entries: es })
}
{
  const es = build(['0.2', '0.2'])
  es[0].seq = '1'
  gen('schema_seq_string', 'seq as a JSON string', { entries: es })
}
{
  const es = build(['0.2', '0.2'])
  es[1].seq = 1.5
  gen('schema_seq_fraction', 'seq not an integer', { entries: es })
}
{
  const es = build(['0.2', '0.2'])
  es[1].seq = 9007199254740992
  gen('schema_seq_over_range', 'seq above 2^53 - 1', { entries: es })
}
{
  const es = build(['0.2'])
  delete es[0].issuer_id
  gen('schema_missing_issuer_id', 'a required hash-body field absent', { entries: es })
}
{
  const es = build(['0.2'])
  es[0].issuer_id = null
  gen('schema_null_issuer_id', 'a hash-body member null', { entries: es })
}
{
  const es = build(['0.2'])
  es[0].source_id = ''
  gen('schema_empty_source_id', 'an empty hash-body string', { entries: es })
}
{
  const es = build(['0.2'])
  es[0].payload_hash = es[0].payload_hash.toUpperCase()
  gen('schema_uppercase_hex', 'payload_hash must be lowercase hex', { entries: es })
}
{
  const es = build(['0.2'])
  delete es[0].chain_hash
  gen('schema_missing_chain_hash', 'chain_hash absent', { entries: es })
}
{
  const es = build(['0.2'])
  es[0].source_kind = 'SYSLOG'
  gen('schema_unknown_source_kind', 'source_kind outside the SPEC 9 enum', { entries: es })
}
{
  const es = build(['0.2'])
  es[0].source_id = 'cafe\u0301'
  gen('schema_v0_2_nfd_source_id', 'v0.2 hash-body string not in NFC (e + U+0301); chain_hash kept from the NFC original because chainHashV2 refuses NFD', { entries: es })
}
{
  const es = build(['0.2', '0.2'], { 2: { source_id: 'caf\u00e9-\u00c5' } })
  gen('v0_2_latin1_nfc_intact', 'precomposed Latin-1 in a v0.2 source_id', { entries: es })
}
{
  const es = build(['0.2'], { 1: { source_id: '\u043f\u0440\u0438\u0432\u0435\u0442' } })
  gen('v0_2_cyrillic_nfc_intact', 'NFC Cyrillic in a v0.2 source_id: a verifier without Unicode tables cannot decide NFC here', { entries: es })
}
{
  const cid = 'ward:org/acme::x'
  let es = build(['0.2'])
  es = es.map((e) => { const x = { ...e, chain_id: cid, prev_chain_hash: genesisHash(cid) }; delete x.chain_hash; x.chain_hash = hashOf(x); return x })
  addCase('schema_chain_id_double_colon', GEN, 'chain_id containing the reserved "::" (SPEC 5.2)', { chain_id: cid, entries: es })
}
// SPEC Appendix A legacy scoping (finding FND_01M84HWMC22NNQB885BQC3PRAV): a v0.1 entry is NOT
// SCHEMA_INVALID for a non-NFC (or not well-formed) hash-body string or a chain_id containing "::";
// it verifies with a warning. The same data declared v0.2 (stored chain_hash kept) is SCHEMA_INVALID.
const asV02 = (es) => es.map((e) => ({ ...e, ward_version: '0.2' }))
{
  const es = build(['0.1', '0.1'], { 2: { source_id: 'cafe\u0301' } })
  gen('v0_1_nfd_source_id_intact_warning', 'v0.1 entry 2 with a non-NFC source_id (e + U+0301): INTACT with the Appendix A warning', { entries: es })
  gen('v0_1_nfd_source_id_as_v0_2_schema_invalid', 'the same entries declared v0.2 (stored chain_hash kept): Step 0 rejects the non-NFC source_id', { entries: asV02(es) })
}
{
  const es = build(['0.1'], { 1: { ward_entry_id: 'Zoe\u0308', source_id: 'A\u030angstr\u00f6m' } })
  gen('v0_1_nfd_two_fields_intact_warnings', 'v0.1 entry with two non-NFC fields: one warning per field, in hash-body field order', { entries: es })
}
{
  const es = build(['0.1'], { 1: { ward_entry_id: '01WARD-P9-\ud800' } })
  gen('v0_1_lone_surrogate_intact_warning', 'v0.1 entry whose ward_entry_id holds an unpaired surrogate: INTACT with the Appendix A warning (the v0.1 hash encodes it as U+FFFD)', { entries: es })
}
{
  const cid = 'ward:org/acme::legacy'
  let es = build(['0.1', '0.1'])
  es = es.reduce((out, e) => {
    const x = { ...e, chain_id: cid, prev_chain_hash: out.length ? out[out.length - 1].chain_hash : genesisHash(cid) }
    delete x.chain_hash
    x.chain_hash = chainHash({ prevChainHash: x.prev_chain_hash, chainId: cid, seq: x.seq, wardEntryId: x.ward_entry_id, timestamp: x.witnessed_at, sourceKind: x.source_kind, sourceId: x.source_id, payloadHash: x.payload_hash })
    out.push(x)
    return out
  }, [])
  addCase('v0_1_chain_id_double_colon_intact_warning', GEN, 'v0.1 chain whose chain_id contains "::": INTACT with one Appendix A warning per entry', { chain_id: cid, entries: es })
  addCase('v0_1_chain_id_double_colon_as_v0_2_schema_invalid', GEN, 'the same entries declared v0.2 (stored chain_hash kept): Step 0 rejects the "::" chain_id', { chain_id: cid, entries: asV02(es) })
}
{
  const es = build(['0.1', '0.1'], { 1: { source_id: 'cafe\u0301' } })
  es[1].source_kind = 'SYSLOG'
  gen('v0_1_nfd_warning_then_schema_fault', 'v0.1 entry 1 non-NFC (a warning) and entry 2 with a source_kind outside the enum: the hard Step 0 failure wins', { entries: es })
}
{
  const es = build(['0.2', '0.2', '0.2'])
  es.splice(1, 1)
  gen('seq_gap', 'entry 2 removed', { entries: es })
}
{
  const es = build(['0.2', '0.2'])
  es[1].source_id = es[0].source_id
  es[1].chain_hash = hashOf(es[1])
  gen('duplicate_source_v0_2', 'same (chain_id, source_kind, source_id) twice, hashes recomputed', { entries: es })
}
{
  const es = build(['0.2', '0.2'])
  es[1].prev_chain_hash = es[0].payload_hash
  es[1].chain_hash = hashOf(es[1])
  gen('broken_link_v0_2', 'entry 2 links to a wrong (but self-consistently hashed) predecessor', { entries: es })
}
{
  const es = build(['0.2'])
  es[0].prev_chain_hash = genesisHash('ward:org/acme/env/staging')
  es[0].chain_hash = hashOf(es[0])
  gen('genesis_of_other_chain', 'seq 1 links to another chain\'s genesis', { entries: es })
}
gen('empty_chain', 'no entries: INTACT with head = genesis (ward-sdk behaviour)', { entries: [] })

// The ward-pipe-v0.1 delimiter-injection tuples as the third entry of the captured 2-entry chain.
const pipe = JSON.parse(readFileSync(join(TRUST, 'canon', 'legacy', 'ward-pipe-v0.1.json'), 'utf8'))
const pipeChain = pipe.chain.entries.map((c) => ({
  ward_version: '0.1', ward_entry_id: c.input.wardEntryId, chain_id: c.input.chainId, seq: c.input.seq, witnessed_at: c.input.timestamp,
  source_kind: c.input.sourceKind, source_id: c.input.sourceId, payload_hash: c.input.payloadHash, prev_chain_hash: c.input.prevChainHash,
  chain_hash: c.chain_hash, issuer_id: ISSUER,
}))
assert(pipe.chain.chain_id === CID, 'ward-pipe-v0.1 chain id moved')
for (const pair of pipe.delimiter_injection) {
  for (const side of ['a', 'b']) {
    const t = pair[`tuple_${side}`]
    assert(t.prevChainHash === pipeChain[1].chain_hash && t.seq === 3, `${pair.name}: tuple does not extend the captured chain`)
    const e = {
      ward_version: '0.1', ward_entry_id: t.wardEntryId, chain_id: t.chainId, seq: t.seq, witnessed_at: t.timestamp, source_kind: t.sourceKind,
      source_id: t.sourceId, payload_hash: t.payloadHash, prev_chain_hash: t.prevChainHash, chain_hash: pair.v0_1[`chain_hash_${side}`], issuer_id: ISSUER,
    }
    assert(hashOf(e) === e.chain_hash, `${pair.name} ${side}: v0.1 hash`)
    gen(`pipe_${pair.name}_${side}_v0_1`, `ward-pipe-v0.1 delimiter_injection ${pair.name} tuple ${side.toUpperCase()} as entry 3 under v0.1 (A and B share one v0.1 chain_hash)`, { entries: [...clone(pipeChain), e] })
    const e2 = { ...e, ward_version: '0.2', chain_hash: pair.v0_2_ward_canon_1[`chain_hash_${side}`] }
    assert(hashOf(e2) === e2.chain_hash, `${pair.name} ${side}: v0.2 hash`)
    gen(`pipe_${pair.name}_${side}_v0_2`, `the same tuple ${side.toUpperCase()} declared v0.2 (ward-canon-1 hash body; A and B differ)`, { entries: [...clone(pipeChain), e2] })
  }
  // Row rewritten from A to B, keeping the stored chain_hash: v0.1 cannot tell; v0.2 can.
  const tb = pair.tuple_b
  const rewritten = (version) => ({
    ward_version: version, ward_entry_id: tb.wardEntryId, chain_id: tb.chainId, seq: tb.seq, witnessed_at: tb.timestamp, source_kind: tb.sourceKind,
    source_id: tb.sourceId, payload_hash: tb.payloadHash, prev_chain_hash: tb.prevChainHash, issuer_id: ISSUER,
    chain_hash: version === '0.1' ? pair.v0_1.chain_hash_a : pair.v0_2_ward_canon_1.chain_hash_a,
  })
  gen(`pipe_${pair.name}_rewrite_a_to_b_v0_1`, 'stored row rewritten from tuple A to tuple B keeping A\'s v0.1 chain_hash', { entries: [...clone(pipeChain), rewritten('0.1')] })
  gen(`pipe_${pair.name}_rewrite_a_to_b_v0_2`, 'the same rewrite under v0.2, keeping A\'s v0.2 chain_hash', { entries: [...clone(pipeChain), rewritten('0.2')] })
}

// Tips signed with the TEST key "active" (keyset/test-keys.json).
{
  const k = testKey('active')
  const other = testKey('facts2')
  const es = build(['0.2', '0.2', '0.2'])
  const tip = (seq, over = {}) => ({ tip_id: `tip-p9-${seq}`, chain_id: CID, tip_seq: seq, tip_chain_hash: es[seq - 1].chain_hash, entry_count: seq, created_at: '2026-11-21T09:10:00.000Z', ...over })
  const signed = (seq, key = k) => { const t = tip(seq, { key_id: key.keyId }); t.sig = signTip(t.tip_chain_hash, key.priv); return t }
  gen('tip_signed_intact', 'tips at seq 2 and 3 signed by the test key; key_id derived from the key', { entries: es, tips: [signed(2), signed(3)], public_key_pem: k.pem })
  gen('tip_unsigned_intact', 'an unsigned tip without key_id', { entries: es, tips: [tip(3)] })
  gen('tip_key_id_without_sig', 'a tip declaring key_id but carrying no sig (possible downgrade warning)', { entries: es, tips: [tip(3, { key_id: k.keyId })], public_key_pem: k.pem })
  gen('tip_sig_without_key', 'a signed tip and no public key supplied (warning, nothing verified)', { entries: es, tips: [signed(3)] })
  gen('tip_signed_by_other_key', 'signed by a different key that declares its own key_id', { entries: es, tips: [signed(3, other)], public_key_pem: k.pem })
  {
    const t = signed(3, other)
    t.key_id = k.keyId
    gen('tip_sig_other_key_claimed_id', 'signed by a different key but claiming the expected key_id', { entries: es, tips: [t], public_key_pem: k.pem })
  }
  {
    const t = signed(3)
    t.tip_chain_hash = es[1].chain_hash
    gen('tip_hash_mismatch', 'tip at seq 3 carrying seq 2\'s hash', { entries: es, tips: [t], public_key_pem: k.pem })
  }
  gen('tip_beyond_head', 'tip_seq 4 on a 3-entry chain', { entries: es, tips: [{ ...tip(3), tip_seq: 4 }] })
  gen('tip_require_signatures_unsigned', 'requireSignatures with an unsigned tip', { entries: es, tips: [tip(3)], public_key_pem: k.pem, require_signatures: true })
  gen('tip_require_signatures_ok', 'requireSignatures with a signed tip', { entries: es, tips: [signed(3)], public_key_pem: k.pem, require_signatures: true })
  gen('tip_expected_key_id_mismatch', 'expected_key_id bound out of band differs from the tip key_id', { entries: es, tips: [signed(3)], public_key_pem: k.pem, expected_key_id: 'ed25519:sha256:0000000000000000' })
}

// Exported windows (TRUST-LAYER-P9, rehearsal 2026-11-27): a valid chain exported from a seq above 1
// is a WINDOW, not a fault. Every verifier walks it from its first entry (links, seq continuity, chain
// hashes, in-window tips) and reports PARTIAL WINDOWED naming the unanchored start; a decided failure
// inside the window is BROKEN with that reason, in the usual rule order.
{
  const k = testKey('active')
  const es = build(['0.1', '0.1', '0.1', '0.1', '0.2', '0.2', '0.2'])
  const win = () => clone(es.slice(2))
  const tip = (seq) => { const t = { tip_id: `tip-p9-w${seq}`, chain_id: CID, tip_seq: seq, tip_chain_hash: es[seq - 1].chain_hash, entry_count: seq, created_at: '2026-11-21T09:10:00.000Z', key_id: k.keyId }; t.sig = signTip(t.tip_chain_hash, k.priv); return t }
  gen('window_valid_partial', 'entries 3..7 of a valid mixed v0.1/v0.2 chain (the 2026-11-27 rehearsal shape): PARTIAL WINDOWED, start unanchored', { entries: win() })
  gen('window_single_entry_partial', 'entry 6 alone: PARTIAL WINDOWED', { entries: clone(es.slice(5, 6)) })
  gen('window_tips_in_and_outside', 'window 3..7 with signed tips at 2 (before), 5 (inside) and 9 (beyond): the inside tip verifies, the others are listed, not failed', { entries: win(), tips: [tip(2), tip(5), { ...tip(7), tip_id: 'tip-p9-w9', tip_seq: 9 }], public_key_pem: k.pem })
  {
    const w = win()
    w[3].payload_hash = PH(99)
    gen('window_tamper_inside_broken', 'window 3..7 with the payload_hash of seq 6 (v0.2) changed: BROKEN CHAIN_HASH_MISMATCH', { entries: w })
  }
  {
    const w = win()
    w[1].payload_hash = PH(98)
    gen('window_tamper_v0_1_inside_broken', 'window 3..7 with the payload_hash of seq 4 (v0.1) changed: BROKEN CHAIN_HASH_MISMATCH', { entries: w })
  }
  {
    const w = win()
    w.splice(2, 1)
    gen('window_gap_broken', 'window 3..7 with seq 5 removed: BROKEN SEQ_INVALID', { entries: w })
  }
  {
    const w = win()
    w[2].prev_chain_hash = w[0].chain_hash
    w[2].chain_hash = hashOf(w[2])
    w[3].prev_chain_hash = w[2].chain_hash
    w[3].chain_hash = hashOf(w[3])
    w[4].prev_chain_hash = w[3].chain_hash
    w[4].chain_hash = hashOf(w[4])
    gen('window_broken_link_broken', 'window 3..7 where seq 5 links to seq 3 (hashes recomputed downstream): BROKEN CHAIN_LINK_BROKEN', { entries: w })
  }
  {
    const w = win()
    const t = tip(5)
    t.tip_chain_hash = es[3].chain_hash
    t.sig = signTip(t.tip_chain_hash, k.priv)
    gen('window_tip_mismatch_inside_broken', 'window 3..7 with a tip at seq 5 carrying seq 4\'s hash: BROKEN TIP_MISMATCH', { entries: w, tips: [t], public_key_pem: k.pem })
  }
  {
    const w = win()
    w[3].ward_version = '0.1'
    w[3].chain_hash = hashOf(w[3])
    w[4].prev_chain_hash = w[3].chain_hash
    w[4].chain_hash = hashOf(w[4])
    gen('window_version_downgrade_broken', 'window 3..7 where seq 6 declares v0.1 after seq 5 declared v0.2: BROKEN VERSION_DOWNGRADE', { entries: w })
  }
}

// NFC precedence, identical in every verifier (TRUST-LAYER-P9, CANON.md section 4):
//   1. any decided failure (link, seq, chain hash, tip, a schema reject not resting on an undecided
//      NFC answer) gives that BROKEN reason, in the usual rule order;
//   2. else any hash-body string whose NFC cannot be decided gives UNVERIFIABLE NFC_UNVERIFIABLE;
//   3. else the normal verdict.
// Generation runs on a Unicode where everything is decidable, so undecidability is modelled: the
// vector names code points (outside U+0000..U+00FF, assigned in every Unicode a verifier runs on) to
// treat as locally unassigned. TypeScript and Python inject that through their test hooks; Go needs
// nothing, since it cannot decide any code point above U+00FF. The expectation is computed here by
// running the vendored verifyChain with the hook set, and is the same for every verifier.
{
  const ZHE = 0x0436 // CYRILLIC SMALL LETTER ZHE, assigned since Unicode 1.1
  const sid = (seq) => `aee-p9-${seq}-${String.fromCodePoint(ZHE)}`
  const stripVolatile = (r) => {
    const out = clone(r)
    if (out.details) {
      delete out.details.message
      delete out.details.unicode_version
    }
    return out
  }
  const MODEL = NFC_MODEL
  const undecidable = (name, description, entries, want) => {
    setUnassignedPredicateForTests((cp) => cp === ZHE)
    let r
    try {
      r = JSON.parse(JSON.stringify(verifyChain(CID, entries, {})))
    } finally {
      setUnassignedPredicateForTests(undefined)
    }
    const full = JSON.parse(JSON.stringify(verifyChain(CID, entries, {})))
    assert(r.status === want.status && r.reason === want.reason, `${name}: with the string undecided TS says ${r.status} ${r.reason}, the precedence says ${want.status} ${want.reason}`)
    if (want.seq !== undefined) assert(r.details.seq === want.seq, `${name}: details.seq ${r.details.seq}, want ${want.seq}`)
    assert(full.status === want.full, `${name}: with full Unicode data TS says ${full.status}, want ${want.full}`)
    if (r.status === 'BROKEN') assert(JSON.stringify(r) === JSON.stringify(full), `${name}: a decided failure must not depend on the undecided string`)
    const exp = stripVolatile(r)
    addCase(name, GEN, description, { chain_id: CID, entries }, { fields: { nfc_undecidable: {
      code_points: [ZHE],
      note: 'Treat these code points as unassigned in the local Unicode data (NFC undecidable), as each verifier models it in `model`; the result must then equal `expected_by_verifier` for that verifier (details compared without message and unicode_version). `expected` is the result with full Unicode data.',
      model: MODEL,
      expected_by_verifier: { typescript: exp, python: exp, go: exp },
    } } })
  }
  {
    const es = build(['0.2', '0.2', '0.2'], { 1: { source_id: sid(1) } })
    es[2].prev_chain_hash = es[0].chain_hash
    es[2].chain_hash = hashOf(es[2])
    undecidable('nfc_undecidable_then_broken_link', 'v0.2 entry 1 holds an NFC-undecidable source_id and entry 3 links to the wrong predecessor: the decided CHAIN_LINK_BROKEN wins', es,
      { status: 'BROKEN', reason: 'CHAIN_LINK_BROKEN', seq: 3, full: 'BROKEN' })
  }
  {
    const es = build(['0.2', '0.2', '0.2'], { 2: { source_id: sid(2) } })
    undecidable('nfc_undecidable_otherwise_intact', 'v0.2 entry 2 holds an NFC-undecidable source_id and nothing else fails: UNVERIFIABLE NFC_UNVERIFIABLE (INTACT with full data)', es,
      { status: 'UNVERIFIABLE', reason: 'NFC_UNVERIFIABLE', seq: 2, full: 'INTACT' })
  }
  {
    const es = build(['0.2', '0.2', '0.2'], { 3: { source_id: sid(3) } })
    es[1].prev_chain_hash = es[0].payload_hash
    es[1].chain_hash = hashOf(es[1])
    es[2].prev_chain_hash = es[1].chain_hash
    es[2].chain_hash = hashOf(es[2])
    undecidable('nfc_undecidable_at_head_earlier_broken_link', 'the head (seq 3) holds an NFC-undecidable source_id and seq 2 links to the wrong predecessor: the earlier decided CHAIN_LINK_BROKEN wins', es,
      { status: 'BROKEN', reason: 'CHAIN_LINK_BROKEN', seq: 2, full: 'BROKEN' })
  }
  {
    // A non-NFC Latin-1 pair beside an undecidable code point: the whole string is undecidable.
    const hashNoNfc = (e) => chainHashV2({ wardVersion: e.ward_version, wardEntryId: e.ward_entry_id, chainId: e.chain_id, seq: e.seq, witnessedAt: e.witnessed_at, sourceKind: e.source_kind, sourceId: e.source_id, payloadHash: e.payload_hash, prevChainHash: e.prev_chain_hash, issuerId: e.issuer_id }, { checkNfc: false })
    const es = build(['0.2', '0.2', '0.2'])
    es[1].source_id = `cafe\u0301-${String.fromCodePoint(ZHE)}`
    es[1].chain_hash = hashNoNfc(es[1])
    es[2].prev_chain_hash = es[1].chain_hash
    es[2].chain_hash = hashOf(es[2])
    undecidable('nfc_undecidable_nfd_pair_otherwise_intact', 'v0.2 entry 2 source_id holds a non-NFC Latin-1 pair (e + U+0301) AND an undecidable code point, hashes consistent: the whole string is undecidable, so UNVERIFIABLE NFC_UNVERIFIABLE (SCHEMA_INVALID nfc-well-formed with full data)', es,
      { status: 'UNVERIFIABLE', reason: 'NFC_UNVERIFIABLE', seq: 2, full: 'BROKEN' })
  }
}

const chainFile = {
  profile_dispatch: 'per entry on ward_version: "0.1" is ward-pipe-v0.1 (SPEC Appendix A), "0.2" is the ward-canon-1 hash body (SPEC 4.4)',
  producer: 'ward-sdk src/verify.ts verifyChain',
  source: sourceInfo(['src/verify.ts', 'src/crypto.ts', 'src/nfc.ts', 'src/sign.ts', 'src/types.ts']),
  notes: 'Every `expected` is the JSON of what the pinned ward-sdk verifyChain returned for `input` (run as ward-sdk conformance runs it: verifyChain(chain_id, entries, {tips, publicKey, expectedKeyId, requireSignatures})). For the ward-sdk fixtures it is also asserted equal to the status and reason in ward-sdk conformance/fixtures/manifest.json, and for spec_v0_2_single_chain to the published verification-result.json. Tip keys of the generated cases are TEST ONLY (keyset/test-keys.json).',
  input_shape: '{chain_id, entries, tips | null, public_key_pem | null (SPKI), public_key | null (the same key, raw base64url), expected_key_id | null, require_signatures}',
  vectors: chainVectors,
}

// ---------------------------------------------------------------------------
// README section
// ---------------------------------------------------------------------------
const GO_NOTE = `Go and NFC: the Go standard library has no Unicode normalisation, so package \`wardcanon\` decides NFC
from \`nfc_tables\` only. A string inside U+0000..U+00FF is NFC; an ASCII base followed by a mark in
\`latin1_nfd_pairs\` is NON_NFC only when every other code point of the string is decidable too; one undecidable
code point makes the whole string \`NFC_UNVERIFIABLE\`, a refusal, never an accept.
The Go conformance test asserts that refusal and then SKIPS the vector with that reason (counted in
its log), so a vector it cannot decide is never reported as a pass. Before skipping an accept vector it still
asserts the exact bytes with the NFC rule switched off, so key order and escaping are checked there too. A chain whose v0.2 entries hold
such a string verifies to status \`UNVERIFIABLE\` (exit 2 in the CLI), not INTACT, unless a decided failure exists, which
is reported as BROKEN in its place (the precedence below, the same in every verifier).
`
const P9_MARKER = '<!-- P9 vectors: everything below this line is GENERATED by tools/build-chain-vectors.mjs -->'
const tally = (vs, f) => vs.reduce((m, v) => { const k = f(v); m[k] = (m[k] || 0) + 1; return m }, {})
const statusTally = tally(chainVectors, (v) => `${v.expected.status}${v.expected.reason ? ` ${v.expected.reason}` : ''}`)
const readmeSection = `${P9_MARKER}

## P9 vectors: ward-canon-1 and WARD chains

Built by \`tools/build-chain-vectors.mjs\` (deterministic; \`--check\` exits 1 on drift) from ward-sdk
\`${SRC.ref}\`, vendored under \`tools/chain-src/\` like the legacy sources. Every expectation is what the
vendored TypeScript reference returned when run, never a hand-written value.

| Group | File | Vectors |
|---|---|---|
| canon/ward-canon-1 | \`canon/ward-canon-1/cases.json\` | ${canonVectors.length} |
| chain | \`chain/cases.json\` | ${chainVectors.length} |

### canon/ward-canon-1

\`{profile, producer, source, notes, input_encoding, result_shape, codes, nfc_tables, vectors: [{name, group, note, input | input_json_text, ward_sdk, expect, outside_latin1}]}\`

- \`expect\` is what a verifier must do: \`{output, utf8_hex, sha256}\` or \`{reject: CODE}\`, codes ${CODES.map((c) => `\`${c}\``).join(', ')}.
- \`ward_sdk\` is what ward-sdk \`canonicalize\` did; \`expect\` is the same result with a throw named by its code. The generator refuses to write if the reference accepts a non-integer number (\`NON_INTEGER\`) or nesting deeper than 128 (\`DEPTH_EXCEEDED\`), so a reference and a conforming verifier never differ here.
- The three \`hash_body_spec_single_chain_*\` vectors hash (sha256) to the published chain_hash of WARD \`examples/single-chain\` (asserted).
- \`nfc_tables\` is for verifiers with no Unicode normaliser (the Go verifier): every code point in U+0000..U+00FF is NFC and no two of them compose (checked pair by pair here), and \`latin1_nfd_pairs\` (${latin1NfdPairs.length} pairs) names every (ASCII base, combining mark) pair that composes to a Latin-1 letter. Strings outside that range are marked \`outside_latin1\`.

### chain

\`{profile_dispatch, producer, source, notes, input_shape, vectors: [{name, source, description, input, expected}]}\`

- \`input\`: \`{chain_id, entries, tips | null, public_key_pem | null, public_key | null, expected_key_id | null, require_signatures}\`.
- \`expected\`: the ward-sdk \`verifyChain\` result as JSON (\`status\`, \`reason\`, \`details\`, and for INTACT the head, counts and \`warnings\`).
- Sources: the ${sdkManifest.fixtures.length} ward-sdk conformance fixtures (asserted against ward-sdk's own manifest), the two WARD \`examples\` chains (single-chain asserted equal to its published \`verification-result.json\`), and generated chains: mixed versions, downgrade, unknown version, schema faults, tips, and each ward-pipe-v0.1 delimiter-injection tuple as the third entry of the captured chain under both versions, plus the A-to-B row rewrite keeping A's stored hash. In both captured pairs tuple B already fails Step 0 (a \`|\` in \`payload_hash\`, or a \`source_kind\` outside the enum), so B and the rewrite are SCHEMA_INVALID under either version, and tuple A under v0.1 is INTACT with the delimiter-injection warning. The collision itself (same v0.1 hash, different v0.2 hash) is pinned at the hash level in \`canon/legacy/ward-pipe-v0.1.json\`.
- NFC precedence, identical in TypeScript, Python and Go: any decided failure (link, seq, chain hash, tip, a schema reject not resting on an undecided NFC answer) is BROKEN with that reason in the usual rule order; else any hash-body string whose NFC cannot be decided gives \`UNVERIFIABLE\` \`NFC_UNVERIFIABLE\`; else the normal verdict. The vectors carrying \`nfc_undecidable\` pin it: \`code_points\` are to be treated as locally unassigned (TypeScript and Python inject that through their test hooks; Go cannot decide them anyway), and the result must equal \`expected_by_verifier\` for that verifier, details compared without \`message\` and \`unicode_version\`. \`expected\` stays the full-data result.
- Exported windows (the \`window_*\` vectors): a chain whose first entry has seq above 1 is a window of a longer chain. Every verifier walks it from that entry: seq continuity from the first seq, every internal link, every chain hash, version monotonicity and duplicate sources inside it, and the tips whose \`tip_seq\` falls inside it (the others are listed in \`details.tips_outside_window\`, never failed). With no decided failure the result is \`PARTIAL\` \`WINDOWED\`, its details naming the unanchored start (\`unanchored_seq\`, \`unanchored_prev_chain_hash\`), never INTACT (nothing proves what precedes the window) and never BROKEN; a decided failure inside the window is BROKEN with that reason, in the usual rule order and with the NFC precedence above. A chain that starts at seq 1 is unchanged.
- Results: ${Object.entries(statusTally).sort().map(([k, n]) => `${k} ${n}`).join('; ')}.

Known ward-sdk behaviour recorded as is (a verifier matching these vectors matches it):

- Step 0 scopes the NFC / well-formed-Unicode rule and the \`::\` prohibition to v0.2 entries (SPEC Appendix A). A v0.1 entry breaking either verifies with a warning per failing field (\`::\` first, then hash-body field order), listed before any walk warning; the \`v0_1_*_intact_warning\` vectors pin the text, and their \`*_as_v0_2_schema_invalid\` twins pin the v0.2 rejection of the same data. Any other Step 0 failure still wins.
- The v0.1 hash uses the chain_id the walker was given, the v0.2 hash uses the entry's own \`chain_id\`; an entry's \`chain_id\` is never compared with the chain's.
- \`verifyChain\` takes parsed objects; the strict parse (duplicate member names) happens before it, so a duplicate member is a parse error, not a vector here.

### Profile coverage per verifier

| Verifier | jcs-rfc8785 | ward-canon-1 | ward-pipe-v0.1 | quox-sortkeys-v1 | chain walk |
|---|---|---|---|---|---|
| TypeScript (\`@quox/ward\`) | yes | yes (NFC decided when every code point is assigned in the local Unicode data; a locally unassigned one is \`NFC_UNVERIFIABLE\`) | yes | stub | yes (the reference) |
| Python (\`quoxproof\`) | yes | yes (NFC decided with \`unicodedata\` when every code point is assigned locally, else \`NFC_UNVERIFIABLE\`; no vector skipped on 15.0.0) | yes | stub | yes (\`quoxproof.chain.verify_ward_chain\`; all vectors, identical except free-text \`details.message\`) |
| Go (\`verifiers/go\`) | yes (plain JCS; no NFC producer rule) | yes, NFC decided only inside U+0000..U+00FF (see below) | yes | not yet | yes (\`chain\` package, \`ward-verify-go chain\`) |
| Rust | pending | pending | pending | pending | pending |

${GO_NOTE}`

// ---------------------------------------------------------------------------
// Write or check
// ---------------------------------------------------------------------------
const outputs = [
  [join(TRUST, 'canon', 'ward-canon-1', 'cases.json'), JSON.stringify(canonFile, null, 2) + '\n'],
  [join(TRUST, 'chain', 'cases.json'), JSON.stringify(chainFile, null, 2) + '\n'],
]
const readmePath = join(TRUST, 'README.md')
const curReadme = readFileSync(readmePath, 'utf8')
const pi = curReadme.indexOf(P9_MARKER)
const headPart = pi >= 0 ? curReadme.slice(0, pi) : curReadme.replace(/\n*$/, '\n\n')
outputs.push([readmePath, headPart + readmeSection])
let drift = 0
for (const [path, content] of outputs) {
  if (CHECK) {
    const cur = existsSync(path) ? readFileSync(path, 'utf8') : null
    if (cur !== content) { drift++; console.error(`DRIFT ${path.slice(REPO_ROOT.length + 1)}`) }
  } else {
    mkdirSync(dirname(path), { recursive: true })
    writeFileSync(path, content)
    console.log(`wrote ${path.slice(REPO_ROOT.length + 1)}`)
  }
}
console.log(`chain vectors: ward-canon-1 ${canonVectors.length}, chain ${chainVectors.length}; NFC pairs ${latin1NfdPairs.length}`)
if (CHECK) {
  if (drift) { console.error(`check FAILED: ${drift} file(s) differ`); process.exit(1) }
  console.log(`check OK: ${outputs.length} files match`)
}
