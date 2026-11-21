#!/usr/bin/env node
// Captures FROZEN LEGACY canonicalisation and chain-hash vectors from the
// production source of record, so "frozen" means "what main actually did",
// quirks included (TRUST-LAYER P1, draft sections 1, 6, 7).
//
//   node vectors/trust/tools/capture-legacy.mjs           # (re)write vectors + README
//   node vectors/trust/tools/capture-legacy.mjs --check   # exit 1 if any file would change
//
// Options:
//   --dashboard <dir>   quox-dashboard checkout (default: ../quox-dashboard beside this repo)
//   --ward-sdk <dir>    ward-sdk checkout       (default: ../ward-sdk)
//   --volt-sdk <dir>    volt-sdk checkout       (default: ../volt-sdk)
//
// Sources are read with `git show <pinned ref>:<path>` (refs pinned in
// legacy-sources.json), never from a working tree, so a dirty or moved
// checkout cannot change the vectors. TypeScript sources are transpiled with
// the typescript compiler from that repo's own node_modules. Nothing is
// written outside this repo except a temp dir under os.tmpdir().

import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { mkdtempSync, readFileSync, writeFileSync, rmSync, mkdirSync, existsSync } from 'node:fs'
import { createRequire } from 'node:module'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const TOOLS = dirname(fileURLToPath(import.meta.url))
const TRUST = resolve(TOOLS, '..')
const REPO_ROOT = resolve(TRUST, '..', '..')
const OUT = join(TRUST, 'canon', 'legacy')
const SOURCES = JSON.parse(readFileSync(join(TOOLS, 'legacy-sources.json'), 'utf8'))

const args = process.argv.slice(2)
const CHECK = args.includes('--check')
function opt(name, dflt) {
  const i = args.indexOf(name)
  return i >= 0 && args[i + 1] ? resolve(args[i + 1]) : dflt
}
const REPOS = {
  'quox-dashboard': opt('--dashboard', resolve(REPO_ROOT, '..', 'quox-dashboard')),
  'ward-sdk': opt('--ward-sdk', resolve(REPO_ROOT, '..', 'ward-sdk')),
  'volt-sdk': opt('--volt-sdk', resolve(REPO_ROOT, '..', 'volt-sdk')),
}

// ---------------------------------------------------------------------------
// Source loading
// ---------------------------------------------------------------------------
function gitShow(repo, ref, path) {
  return execFileSync('git', ['-C', REPOS[repo], 'show', `${ref}:${path}`], { encoding: 'utf8', maxBuffer: 1 << 26 })
}
function gitBlob(repo, ref, path) {
  return execFileSync('git', ['-C', REPOS[repo], 'rev-parse', `${ref}:${path}`], { encoding: 'utf8' }).trim()
}
function sourceInfo(repo, key) {
  const s = SOURCES[repo]
  const path = s.files[key]
  return { repo, remote: s.remote, commit: s.ref, path, blob: gitBlob(repo, s.ref, path) }
}

const TMP = mkdtempSync(join(tmpdir(), 'trust-legacy-'))
process.on('exit', () => rmSync(TMP, { recursive: true, force: true }))

function transpileTs(repo, code) {
  const req = createRequire(join(REPOS[repo], 'package.json'))
  const ts = req('typescript')
  return ts.transpileModule(code, {
    compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 },
  }).outputText
}

async function loadModule(repo, key, kind) {
  const s = SOURCES[repo]
  let code = gitShow(repo, s.ref, s.files[key])
  let file
  if (kind === 'cjs') {
    file = join(TMP, `${repo}-${key}.cjs`)
    writeFileSync(file, code)
    return createRequire(import.meta.url)(file)
  }
  if (kind === 'ts') code = transpileTs(repo, code)
  file = join(TMP, `${repo}-${key}.mjs`)
  writeFileSync(file, code)
  return import(pathToFileURL(file).href)
}

// ---------------------------------------------------------------------------
// Input set. JSON cannot carry undefined, NaN, +/-Infinity or -0, so inputs
// are stored in a tagged form: {"$js": "undefined" | "NaN" | "Infinity" |
// "-Infinity" | "-0"} stands for that JS value wherever it appears. No real
// input uses the key "$js". Strings are stored as JSON strings (the escapes
// in the file are the exact code units fed to the producer).
// ---------------------------------------------------------------------------
const J = (t) => ({ $js: t })
const CANON_INPUTS = [
  ['nested_object', { b: { d: 1, c: [3, 2, 1] }, a: 'x' }],
  ['array_order_kept', [3, 1, 2, { b: 1, a: 2 }]],
  ['keys_ascii_order', { b: 1, B: 2, a: 3, _: 4, aa: 5, '': 6 }],
  ['keys_integer_like', { 10: 'ten', 9: 'nine', a: 'a', '-1': 'neg' }],
  ['keys_supplementary_vs_bmp', { '': 'bmp-private-use', '\u{10000}': 'linear-b' }],
  ['keys_supplementary_vs_fffd', { '�': 'replacement', '\u{1F600}': 'emoji', z: 'ascii' }],
  ['keys_nfd_vs_nfc', { 'é': 'nfd-key', 'é': 'nfc-key' }],
  ['string_nfc', 'é'],
  ['string_nfd', 'é'],
  ['string_nfd_in_object', { name: 'Zoë' }],
  ['string_empty', ''],
  ['string_emoji', '\u{1F600}'],
  ['string_lone_surrogate', '\uD800'],
  ['escape_slash', 'a/b</script>'],
  ['escape_quote_backslash', '"\\'],
  ['escape_controls', '\u0000\u0001\b\t\n\f\r\u001F\u007F'],
  ['escape_line_separators', 'a b c'],
  ['int_zero', 0],
  ['int_negative', -42],
  ['int_max_safe', 9007199254740991],
  ['int_2_pow_53', 9007199254740992],
  ['int_1e20', 100000000000000000000],
  ['float_0_1', 0.1],
  ['float_0_1_plus_0_2', 0.1 + 0.2],
  ['float_1_5', 1.5],
  ['float_1e21', 1e21],
  ['float_1e-7', 1e-7],
  ['float_1e-6', 0.000001],
  ['neg_zero', J('-0')],
  ['neg_zero_in_object', { n: J('-0') }],
  ['nan', J('NaN')],
  ['nan_in_object', { n: J('NaN') }],
  ['infinity', J('Infinity')],
  ['neg_infinity_in_array', [J('-Infinity')]],
  ['undefined_top', J('undefined')],
  ['undefined_in_object', { a: 1, b: J('undefined'), c: 3 }],
  ['undefined_in_array', [1, J('undefined'), 2]],
  ['undefined_only_in_array', [J('undefined')]],
  ['null_top', null],
  ['null_in_object', { a: null }],
  ['true', true],
  ['false', false],
  ['empty_object', {}],
  ['empty_array', []],
  ['nested_empties', { a: {}, b: [], c: [{}, []] }],
  ['volt_bundle_message', {
    run_id: 'run_01K7XWYZJ7D9KMXW679F8MHS61',
    bundle_id: 'bnd_01K7XWZ0Q3T1M0R8VZ6C2E5A4P',
    hash_alg: 'sha256',
    first_event_hash: 'a3f1c9e2b7d4f6081e2c3b4a5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f80',
    last_event_hash: '0f9e8d7c6b5a49382716f5e4d3c2b1a0ffeeddccbbaa99887766554433221100',
    event_count: 42,
  }],
]

function decode(v) {
  if (Array.isArray(v)) return v.map(decode)
  if (v && typeof v === 'object') {
    const keys = Object.keys(v)
    if (keys.length === 1 && keys[0] === '$js') {
      return { undefined: undefined, NaN: NaN, Infinity: Infinity, '-Infinity': -Infinity, '-0': -0 }[v.$js]
    }
    const o = {}
    for (const k of keys) o[k] = decode(v[k])
    return o
  }
  return v
}

const sha256 = (s) => createHash('sha256').update(s, 'utf8').digest('hex')

function run(fn, input) {
  let out
  try {
    out = fn(decode(input))
  } catch (e) {
    return { throws: String(e && e.message) }
  }
  if (typeof out !== 'string') return { returns_non_string: out === undefined ? 'undefined' : typeof out }
  const r = { output: out, utf8_hex: Buffer.from(out, 'utf8').toString('hex'), sha256: sha256(out) }
  try { JSON.parse(out) } catch { r.emits_invalid_json = true }
  return r
}

function canonFile(profile, producer, source, fn, notes) {
  return {
    profile,
    producer,
    source,
    notes,
    input_encoding: 'Tagged JSON: {"$js": "undefined"|"NaN"|"Infinity"|"-Infinity"|"-0"} stands for that JS value. Strings are exact code units.',
    result_shape: 'output (string) + utf8_hex + sha256 [+ emits_invalid_json: true]; or throws: <message>; or returns_non_string: <type>',
    vectors: CANON_INPUTS.map(([name, input]) => ({ name, input, result: run(fn, input) })),
  }
}

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------
const bundleSigner = await loadModule('quox-dashboard', 'bundleSigner', 'cjs')
const wardCrypto = await loadModule('quox-dashboard', 'wardCrypto', 'esm')
const voltCanonical = await loadModule('quox-dashboard', 'voltCanonical', 'esm')
const wardSdk = await loadModule('ward-sdk', 'crypto', 'ts')
const voltSdk = await loadModule('volt-sdk', 'canonical', 'ts')

if (typeof bundleSigner.canonicalize !== 'function') throw new Error('bundleSigner.canonicalize not exported at pinned ref')

const files = {}

files['quox-sortkeys-v1.json'] = canonFile(
  'quox-sortkeys-v1',
  'quox-dashboard bundleSigner.canonicalize (VOLT bundle manifest signer; pdfManifest, kumaSla, cli bundleVerify carry copies)',
  sourceInfo('quox-dashboard', 'bundleSigner'),
  bundleSigner.canonicalize,
  'FROZEN, verify-only after cutover. Outputs are byte-exact as main produced them, including invalid JSON (undefined inside an array leaves an empty slot, "[1,,2]") and non-string returns (top-level undefined). Producers must refuse those inputs going forward.',
)

files['volt-canonical-src.json'] = canonFile(
  'volt-canonical-src (legacy, no profile id of its own; compare to quox-sortkeys-v1)',
  'quox-dashboard src/lib/volt/volt-canonical.js canonicalize (frontend VOLT verifier)',
  sourceInfo('quox-dashboard', 'voltCanonical'),
  voltCanonical.canonicalize,
  'Same input set as quox-sortkeys-v1.json so divergences sit side by side. NFC-repairs strings (not keys), maps undefined to null outside objects.',
)

files['volt-sdk-canonical.json'] = canonFile(
  'volt-sdk-canonical (legacy, no profile id of its own; compare to quox-sortkeys-v1)',
  'volt-sdk src/canonical.ts canonicalize',
  sourceInfo('volt-sdk', 'canonical'),
  voltSdk.canonicalize,
  'Same input set. Its comment claims byte-wise key order but it uses Array.prototype.sort (UTF-16 code units). Throws on undefined, non-finite and exponent-form numbers.',
)

// --- ward-pipe-v0.1 ----------------------------------------------------------
const W = wardCrypto
function v01Preimage(t) {
  return [t.prevChainHash, t.chainId, String(t.seq), t.wardEntryId, t.timestamp, t.sourceKind, t.sourceId, t.payloadHash].join('|')
}
function v01Entry(name, t, note) {
  const chain_hash = W.chainHash(t)
  const sdk = wardSdk.chainHash(t)
  if (sdk !== chain_hash) throw new Error(`ward-sdk v0.1 chainHash disagrees with dashboard on ${name}`)
  const pre = v01Preimage(t)
  if (sha256(pre) !== chain_hash) throw new Error(`preimage reconstruction wrong for ${name}`)
  return { name, note, input: t, preimage: pre, chain_hash, ward_sdk_v0_1_agrees: true }
}
function v02Hash(t, issuerId) {
  return wardSdk.chainHashV2({
    wardVersion: '0.2', wardEntryId: t.wardEntryId, chainId: t.chainId, seq: t.seq,
    witnessedAt: t.timestamp, sourceKind: t.sourceKind, sourceId: t.sourceId,
    payloadHash: t.payloadHash, prevChainHash: t.prevChainHash, issuerId,
  })
}

const CHAIN_ID = 'ward:org/acme/env/production'
const ISSUER = 'quox-collector'
const genesis = W.genesisHash(CHAIN_ID)
if (genesis !== wardSdk.genesisHash(CHAIN_ID)) throw new Error('genesis disagreement')

const payload1 = { id: 'aee_01K7XX0A1B2C3D4E5F6G7H8J9K', v: '1', ts: '2026-11-21T09:00:00.000Z', type: 'tool.call', from: 'agent:ops', to: 'host:web-01', intent: 'restart nginx', corr: null, reply_to: null, payload_commit: null, org_id: 'org_acme' }
const payload2 = { id: 'aee_01K7XX0B2C3D4E5F6G7H8J9K0M', v: '1', ts: '2026-11-21T09:00:05.000Z', type: 'tool.result', from: 'host:web-01', to: 'agent:ops', intent: 'restart nginx', corr: 'aee_01K7XX0A1B2C3D4E5F6G7H8J9K', reply_to: 'aee_01K7XX0A1B2C3D4E5F6G7H8J9K', payload_commit: null, org_id: 'org_acme' }
const ph1 = W.payloadHash(payload1)
const ph2 = W.payloadHash(payload2)

const e1in = { prevChainHash: genesis, chainId: CHAIN_ID, seq: 1, wardEntryId: '6f1c2a9e-3b4d-4e5f-8a7b-1c2d3e4f5a6b', timestamp: '2026-11-21T09:00:00.123Z', sourceKind: 'AEE', sourceId: payload1.id, payloadHash: ph1 }
const e1 = v01Entry('chain_entry_1', e1in, 'seq 1 links to the genesis hash')
const e2in = { prevChainHash: e1.chain_hash, chainId: CHAIN_ID, seq: 2, wardEntryId: '0d9e8f7a-6b5c-4d3e-9f2a-1b0c9d8e7f6a', timestamp: '2026-11-21T09:00:05.456Z', sourceKind: 'AEE', sourceId: payload2.id, payloadHash: ph2 }
const e2 = v01Entry('chain_entry_2', e2in, 'seq 2 links to entry 1')

const nfcIn = { ...e1in, sourceId: 'café' }
const nfdIn = { ...e1in, sourceId: 'café' }
const eNfc = v01Entry('source_id_nfc', nfcIn, 'pipe form does no normalisation: NFC source_id')
const eNfd = v01Entry('source_id_nfd', nfdIn, 'pipe form does no normalisation: NFD source_id hashes differently from the NFC one')
if (eNfc.chain_hash === eNfd.chain_hash) throw new Error('expected NFC/NFD to differ under v0.1')

// Delimiter-injection pairs: distinct field tuples, identical v0.1 preimage.
const base = { prevChainHash: e2.chain_hash, chainId: CHAIN_ID, seq: 3, wardEntryId: '9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d', timestamp: '2026-11-21T09:01:00.000Z' }
const H = W.payloadHash({ id: 'evt-77', kind: 'webhook' })
const pairs = [
  {
    name: 'source_id_payload_hash_shift',
    note: 'Both tuples pass witness() input checks on main (source_kind allowlisted, source_id and payload_hash unchecked). A stored row rewritten from A to B still verifies INTACT under v0.1.',
    a: { ...base, sourceKind: 'EXTERNAL', sourceId: 'evt-77|' + H, payloadHash: H },
    b: { ...base, sourceKind: 'EXTERNAL', sourceId: 'evt-77', payloadHash: H + '|' + H },
  },
  {
    name: 'source_kind_source_id_shift',
    note: 'Textbook form. witness() rejects source_kind "AEE|x" on write, but the v0.1 verifier recomputes from stored columns and does not check source_kind, so the collision holds at verification.',
    a: { ...base, sourceKind: 'AEE', sourceId: 'x|y', payloadHash: H },
    b: { ...base, sourceKind: 'AEE|x', sourceId: 'y', payloadHash: H },
  },
]
const injection = pairs.map((p) => {
  const ea = v01Entry(p.name + '_a', p.a)
  const eb = v01Entry(p.name + '_b', p.b)
  const distinct = JSON.stringify(p.a) !== JSON.stringify(p.b)
  const collides = ea.chain_hash === eb.chain_hash && ea.preimage === eb.preimage
  if (!distinct || !collides) throw new Error(`delimiter-injection pair ${p.name} does not collide under v0.1`)
  const va = v02Hash(p.a, ISSUER)
  const vb = v02Hash(p.b, ISSUER)
  if (va === vb) throw new Error(`delimiter-injection pair ${p.name} collides under ward-canon-1`)
  return {
    name: p.name, note: p.note,
    tuple_a: p.a, tuple_b: p.b,
    tuples_distinct: true,
    v0_1: { preimage: ea.preimage, chain_hash_a: ea.chain_hash, chain_hash_b: eb.chain_hash, collides: true },
    v0_2_ward_canon_1: {
      producer: 'ward-sdk chainHashV2',
      source: sourceInfo('ward-sdk', 'crypto'),
      extra_fields: { ward_version: '0.2', issuer_id: ISSUER, witnessed_at: 'same value as timestamp' },
      chain_hash_a: va, chain_hash_b: vb, differ: true,
    },
  }
})

files['ward-pipe-v0.1.json'] = {
  profile: 'ward-pipe-v0.1',
  producer: 'quox-dashboard services/ward/lib/crypto.js (genesisHash, chainHash, canonicalize, payloadHash)',
  source: sourceInfo('quox-dashboard', 'wardCrypto'),
  notes: 'FROZEN, verify-only after cutover. chain_hash = SHA-256 of the 8 fields joined with "|" (timestamp = witnessed_at). Every chain entry is cross-checked against ward-sdk chainHash (v0.1) at capture time.',
  genesis: [
    { chain_id: CHAIN_ID, preimage: `WARD-GENESIS|${CHAIN_ID}`, genesis_hash: genesis },
    { chain_id: 'ward:org/quox/env/production', preimage: 'WARD-GENESIS|ward:org/quox/env/production', genesis_hash: W.genesisHash('ward:org/quox/env/production') },
  ],
  payloads: [
    { name: 'aee_call', input: payload1, canonical: W.canonicalize(payload1), payload_hash: ph1 },
    { name: 'aee_result', input: payload2, canonical: W.canonicalize(payload2), payload_hash: ph2 },
    { name: 'webhook_event', input: { id: 'evt-77', kind: 'webhook' }, canonical: W.canonicalize({ id: 'evt-77', kind: 'webhook' }), payload_hash: H },
  ],
  chain: { chain_id: CHAIN_ID, genesis_hash: genesis, entries: [e1, e2] },
  entries: [eNfc, eNfd],
  delimiter_injection: injection,
  payload_canonicalize: {
    note: 'ward crypto.js canonicalize (the payloadHash preimage) over the shared canon input set. NFC-repairs strings, maps undefined to null (keeps the key), emits NaN/Infinity raw.',
    input_encoding: 'Tagged JSON: {"$js": "undefined"|"NaN"|"Infinity"|"-Infinity"|"-0"} stands for that JS value.',
    vectors: CANON_INPUTS.map(([name, input]) => ({ name, input, result: run(W.canonicalize, input) })),
  },
}

// --- README --------------------------------------------------------------------
const COLS = [
  ['quox-sortkeys-v1', files['quox-sortkeys-v1.json'].vectors],
  ['volt-canonical-src', files['volt-canonical-src.json'].vectors],
  ['volt-sdk', files['volt-sdk-canonical.json'].vectors],
  ['ward crypto.js (payload)', files['ward-pipe-v0.1.json'].payload_canonicalize.vectors],
]
function cls(r) {
  if (r.throws !== undefined) return 'THROWS'
  if (r.returns_non_string !== undefined) return 'NONSTRING'
  return 'H:' + r.utf8_hex
}
function cell(r) {
  if (r.throws !== undefined) return 'throws'
  if (r.returns_non_string !== undefined) return `returns ${r.returns_non_string}`
  let s = r.output.replace(/[^\x20-\x7e]/gu, (c) => '\\u{' + c.codePointAt(0).toString(16) + '}')
  if (s.length > 36) s = 'sha256 ' + r.sha256.slice(0, 12)
  s = '`' + s.replace(/\|/g, '\\|') + '`'
  return r.emits_invalid_json ? s + ' (invalid JSON)' : s
}
const rows = []
let agree = 0
let agree3 = 0
for (let i = 0; i < CANON_INPUTS.length; i++) {
  const rs = COLS.map(([, v]) => v[i].result)
  const classes = new Set(rs.map(cls))
  const classes3 = new Set(rs.slice(0, 3).map(cls))
  if (classes3.size === 1) agree3++
  if (classes.size === 1) { agree++; continue }
  rows.push(`| ${CANON_INPUTS[i][0]} | ${rs.map(cell).join(' | ')} |`)
}
const shaOf = (r) => SOURCES[r].ref
// Key order is NOT in the table because all four legacy producers agree on it
// (UTF-16 code-unit sort). Show where ward-canon-1 (UTF-8 byte order) differs.
const keyOrderNotes = ['keys_supplementary_vs_bmp', 'keys_supplementary_vs_fffd'].map((name) => {
  const i = CANON_INPUTS.findIndex(([n]) => n === name)
  const order = (r) => Object.keys(JSON.parse(r.output)).map((k) => 'U+' + k.codePointAt(0).toString(16).toUpperCase().padStart(4, '0')).join(', ')
  const legacy = COLS[0][1][i].result
  const canon1 = run(wardSdk.canonicalize, CANON_INPUTS[i][1])
  return `- \`${name}\`: legacy key order ${order(legacy)}; ward-canon-1 (ward-sdk canonicalize) key order ${order(canon1)}.`
}).join('\n')
const readme = `# Trust vectors

Shared test vectors for the TRUST-LAYER P1 canonical profiles, key set and
envelopes. One directory, consumed by every verifier (TS, Python, Go, Rust).
This commit adds the first group: FROZEN LEGACY vectors captured from
production source BEFORE any code change, so a legacy profile is pinned to
what main actually produced, quirks included.

This README (above the P1 marker) and everything under \`canon/legacy/\` are GENERATED by
\`tools/capture-legacy.mjs\`; the P1 section at the end and \`canon/jcs/\`, \`keyset/\`, \`envelope/\`
are GENERATED by \`tools/build-p1-vectors.mjs\`. Do not edit them by hand.

## Profile ids (TRUST-LAYER P1 draft, section 1)

| Profile id | Used by | Status |
|---|---|---|
| \`ward-pipe-v0.1\` | WARD entries with \`ward_version\` 0.1 (all live production entries) | FROZEN, verify-only after cutover |
| \`ward-canon-1\` | WARD v0.2 hash bodies (SPEC 3.2), ward-sdk, /facts | current for WARD |
| \`quox-sortkeys-v1\` | VOLT bundle messages, Wazuh/Kuma/PDF/artifact reports (bundleSigner.js and copies) | FROZEN, verify-only after cutover |
| \`jcs-rfc8785\` | every NEW signed JSON message after cutover | current for signatures |

## Captured from

| Repo | Remote | Commit (origin/main at capture) |
|---|---|---|
| quox-dashboard | ${SOURCES['quox-dashboard'].remote} | \`${shaOf('quox-dashboard')}\` |
| ward-sdk | ${SOURCES['ward-sdk'].remote} | \`${shaOf('ward-sdk')}\` |
| volt-sdk | ${SOURCES['volt-sdk'].remote} | \`${shaOf('volt-sdk')}\` |

Each vector file also records the source path and git blob id it ran.

## Files

- \`canon/legacy/quox-sortkeys-v1.json\`: dashboard \`services/collector/lib/bundleSigner.js\` canonicalize over the shared input set.
- \`canon/legacy/volt-canonical-src.json\`: dashboard \`src/lib/volt/volt-canonical.js\` canonicalize over the same inputs.
- \`canon/legacy/volt-sdk-canonical.json\`: volt-sdk \`src/canonical.ts\` canonicalize over the same inputs.
- \`canon/legacy/ward-pipe-v0.1.json\`: dashboard \`services/ward/lib/crypto.js\`: genesis hashes, payload hashes, a genesis plus 2-entry chain, NFC/NFD source_id entries, two delimiter-injection pairs (v0.1 collides, ward-canon-1 via ward-sdk \`chainHashV2\` differs), and crypto.js canonicalize over the shared inputs.

### Canon file format

\`{ profile, producer, source: {repo, remote, commit, path, blob}, notes, input_encoding, result_shape, vectors: [{name, input, result}] }\`

- \`input\` is tagged JSON: \`{"$js": "undefined"|"NaN"|"Infinity"|"-Infinity"|"-0"}\` stands for that JS value wherever it appears. Strings are the exact code units fed to the producer.
- \`result\` is one of:
  - \`{output, utf8_hex, sha256}\`: the producer returned this string; \`utf8_hex\` is the byte-exact expectation. \`emits_invalid_json: true\` is added when the output does not parse as JSON.
  - \`{throws: "<message>"}\`: the producer threw.
  - \`{returns_non_string: "<type>"}\`: the producer returned a non-string (e.g. top-level undefined).

### ward-pipe-v0.1 format

- \`genesis[]\`: \`{chain_id, preimage, genesis_hash}\`.
- \`payloads[]\`: \`{name, input, canonical, payload_hash}\`.
- \`chain\` and \`entries[]\`: each entry is \`{name, input, preimage, chain_hash}\` where input carries \`prevChainHash, chainId, seq, wardEntryId, timestamp, sourceKind, sourceId, payloadHash\` and \`chain_hash = sha256(preimage)\`.
- \`delimiter_injection[]\`: \`{tuple_a, tuple_b, v0_1: {preimage, chain_hash_a, chain_hash_b, collides}, v0_2_ward_canon_1: {chain_hash_a, chain_hash_b, differ}}\`. The generator refuses to write unless the tuples are distinct, collide under v0.1, and differ under ward-canon-1.
- \`payload_canonicalize\`: same shape as a canon file's vectors.

## Divergence table (generated)

${CANON_INPUTS.length} inputs. The three VOLT-side producers (first three columns) agree on ${agree3}; all four agree on ${agree}.
Rows below are the inputs where at least one producer differs (different bytes, or refuses where another emits).

| Input | quox-sortkeys-v1 | volt-canonical-src | volt-sdk | ward crypto.js (payload) |
|---|---|---|---|---|
${rows.join('\n')}

Key order: all four legacy producers sort keys by UTF-16 code unit, so they agree with each other (and
with JCS, which also sorts by UTF-16) and disagree with ward-canon-1 (UTF-8 byte order) on
supplementary-plane keys:

${keyOrderNotes}

## Regenerate / check

\`\`\`
node vectors/trust/tools/capture-legacy.mjs           # rewrite from the pinned refs
node vectors/trust/tools/capture-legacy.mjs --check   # exit 1 if any file differs
\`\`\`

Repo paths default to sibling checkouts (\`../quox-dashboard\`, \`../ward-sdk\`, \`../volt-sdk\`) and can be
overridden with \`--dashboard\`, \`--ward-sdk\`, \`--volt-sdk\`. Refs are pinned in \`tools/legacy-sources.json\`;
sources are read with \`git show <ref>:<path>\`, never from a working tree.
`

// --- write or check ------------------------------------------------------------
const outputs = Object.entries(files).map(([n, d]) => [join(OUT, n), JSON.stringify(d, null, 2) + '\n'])
// The README section below the P1 marker belongs to build-p1-vectors.mjs; keep it.
const P1_MARKER = '<!-- P1 vectors: everything below this line is GENERATED by tools/build-p1-vectors.mjs -->'
const readmePath = join(TRUST, 'README.md')
const curReadme = existsSync(readmePath) ? readFileSync(readmePath, 'utf8') : ''
const p1Tail = curReadme.includes(P1_MARKER) ? curReadme.slice(curReadme.indexOf(P1_MARKER)) : ''
outputs.push([readmePath, p1Tail ? readme + '\n' + p1Tail : readme])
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
if (CHECK) {
  if (drift) { console.error(`check FAILED: ${drift} file(s) differ`); process.exit(1) }
  console.log(`check OK: ${outputs.length} files match`)
}
