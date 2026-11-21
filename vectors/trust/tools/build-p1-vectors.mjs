#!/usr/bin/env node
// Builds the TRUST-LAYER P1 vectors that are NOT captured from production:
// canon/jcs (RFC 8785 plus our producer rules), keyset (key set document and
// the section 4 rule engine) and envelope (JSON form and COSE_Sign1).
// Design of record: TRUST-LAYER P1 draft sections 1 to 5 and 7.
//
//   node vectors/trust/tools/build-p1-vectors.mjs           # (re)write vectors + README section
//   node vectors/trust/tools/build-p1-vectors.mjs --check   # exit 1 if any file would change
//
// Independent cross-checks (all run on every invocation, write AND --check;
// any disagreement aborts before anything is written):
//   1. Every accepted canon/jcs vector is serialised by this file's own JCS
//      AND by the npm `canonicalize` package (Samuel Erdtman, RFC 8785
//      co-author), byte for byte.
//   2. Every RFC 8785 published example (Appendix B number table, the
//      section 3.2.2/3.2.3 sample with its section 3.2.4 UTF-8 hex, the
//      section 3.2.3 property sort sample) is asserted against the literal
//      text copied from the RFC below, not against any implementation.
//   3. Every COSE_Sign1 encoding made by this file's CBOR encoder is
//      byte-compared with `cbor-x` and decoded back with both `cbor-x` and
//      `cborg`, and the decoded structure is compared with the intent.
//   4. Ed25519 seed-to-public-key derivation is checked against RFC 8032
//      section 7.1 TEST 1 before any test key is derived.
// The cross-check libraries live in tools/xcheck (npm ci there first). They
// are tools only, never a runtime dependency of WARD or any SDK.
//
// Everything here is deterministic: fixed seeds, Ed25519 is deterministic,
// no clock reads. TEST KEYS ONLY, never production.

import { createHash, createPrivateKey, createPublicKey, sign as edSign, verify as edVerify } from 'node:crypto'
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const TOOLS = dirname(fileURLToPath(import.meta.url))
const TRUST = resolve(TOOLS, '..')
const REPO_ROOT = resolve(TRUST, '..', '..')
const CHECK = process.argv.slice(2).includes('--check')

// ---------------------------------------------------------------------------
// Cross-check libraries (tools/xcheck)
// ---------------------------------------------------------------------------
const XCHECK = join(TOOLS, 'xcheck')
if (!existsSync(join(XCHECK, 'node_modules'))) {
  console.error('missing cross-check libraries: run `npm ci` in vectors/trust/tools/xcheck first')
  process.exit(2)
}
const xver = (name) => JSON.parse(readFileSync(join(XCHECK, 'node_modules', name, 'package.json'), 'utf8')).version
const { canonicalize: canonicalizePkg, cborx, cborg } = await import(pathToFileURL(join(XCHECK, 'libs.mjs')).href)
const XLIBS = { canonicalize: xver('canonicalize'), 'cbor-x': xver('cbor-x'), cborg: xver('cborg') }

function assert(cond, msg) {
  if (!cond) { console.error(`CROSS-CHECK FAILED: ${msg}`); process.exit(1) }
}

// ---------------------------------------------------------------------------
// Reference JCS (RFC 8785) with the P1 producer rules (draft section 1)
// ---------------------------------------------------------------------------
class Reject extends Error {
  constructor(code, msg) { super(`${code}: ${msg}`); this.code = code }
}

function isWellFormedUtf16(s) {
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i)
    if (c >= 0xd800 && c <= 0xdbff) {
      const d = s.charCodeAt(i + 1)
      if (!(d >= 0xdc00 && d <= 0xdfff)) return false
      i++
    } else if (c >= 0xdc00 && c <= 0xdfff) return false
  }
  return true
}

function jcsString(s, producer) {
  if (!isWellFormedUtf16(s)) throw new Reject('LONE_SURROGATE', 'string has an unpaired surrogate')
  if (producer && s.normalize('NFC') !== s) throw new Reject('NON_NFC', 'string is not NFC')
  let out = '"'
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i)
    if (c === 0x22) out += '\\"'
    else if (c === 0x5c) out += '\\\\'
    else if (c === 0x08) out += '\\b'
    else if (c === 0x09) out += '\\t'
    else if (c === 0x0a) out += '\\n'
    else if (c === 0x0c) out += '\\f'
    else if (c === 0x0d) out += '\\r'
    else if (c < 0x20) out += '\\u' + c.toString(16).padStart(4, '0')
    else out += s[i]
  }
  return out + '"'
}

function utf16Compare(a, b) {
  const n = Math.min(a.length, b.length)
  for (let i = 0; i < n; i++) {
    const d = a.charCodeAt(i) - b.charCodeAt(i)
    if (d !== 0) return d
  }
  return a.length - b.length
}

/** RFC 8785. `producer: true` adds the P1 producer rules (NFC). */
function jcs(v, producer) {
  if (v === null) return 'null'
  if (v === true) return 'true'
  if (v === false) return 'false'
  if (typeof v === 'number') {
    if (!Number.isFinite(v)) throw new Reject('NON_FINITE', `number ${v}`)
    if (Object.is(v, -0)) return '0'
    return String(v) // ECMA-262 Number::toString, which RFC 8785 3.2.2.3 adopts
  }
  if (typeof v === 'string') return jcsString(v, producer)
  if (Array.isArray(v)) return '[' + v.map((e) => jcs(e, producer)).join(',') + ']'
  if (typeof v === 'object') {
    const keys = Object.keys(v)
    for (const k of keys) jcsString(k, producer)
    keys.sort(utf16Compare)
    return '{' + keys.map((k) => jcsString(k, producer) + ':' + jcs(v[k], producer)).join(',') + '}'
  }
  throw new Reject('UNSUPPORTED_TYPE', typeof v)
}

const hex = (s) => Buffer.from(s, 'utf8').toString('hex')

// Strict JSON text parser: RFC 8259 grammar, duplicate member names rejected
// (I-JSON, RFC 7493 2.3), lone surrogate escapes preserved so the serialiser
// can reject them. Objects are null-prototype so "__proto__" is an ordinary key.
function parseStrict(text) {
  let i = 0
  const fail = (m) => { throw new Error(`parse: ${m} at ${i}`) }
  const ws = () => { while (' \t\n\r'.includes(text[i]) && i < text.length) i++ }
  function value() {
    ws()
    const c = text[i]
    if (c === '{') {
      i++; const o = Object.create(null); const seen = new Set(); ws()
      if (text[i] === '}') { i++; return o }
      for (;;) {
        ws(); if (text[i] !== '"') fail('expected key')
        const k = str()
        if (seen.has(k)) throw new Reject('DUPLICATE_KEY', `duplicate member name ${JSON.stringify(k)}`)
        seen.add(k); ws(); if (text[i++] !== ':') fail('expected :')
        o[k] = value(); ws()
        if (text[i] === ',') { i++; continue }
        if (text[i] === '}') { i++; return o }
        fail('expected , or }')
      }
    }
    if (c === '[') {
      i++; const a = []; ws()
      if (text[i] === ']') { i++; return a }
      for (;;) {
        a.push(value()); ws()
        if (text[i] === ',') { i++; continue }
        if (text[i] === ']') { i++; return a }
        fail('expected , or ]')
      }
    }
    if (c === '"') return str()
    for (const [lit, val] of [['true', true], ['false', false], ['null', null]]) {
      if (text.startsWith(lit, i)) { i += lit.length; return val }
    }
    const m = /^-?(0|[1-9]\d*)(\.\d+)?([eE][+-]?\d+)?/.exec(text.slice(i))
    if (!m) fail('bad token')
    i += m[0].length
    return Number(m[0])
  }
  function str() {
    i++; let out = ''
    for (;;) {
      const c = text[i++]
      if (c === undefined) fail('unterminated string')
      if (c === '"') return out
      if (c === '\\') {
        const e = text[i++]
        const map = { '"': '"', '\\': '\\', '/': '/', b: '\b', f: '\f', n: '\n', r: '\r', t: '\t' }
        if (e in map) out += map[e]
        else if (e === 'u') { out += String.fromCharCode(parseInt(text.slice(i, i + 4), 16)); i += 4 }
        else fail('bad escape')
      } else if (c.charCodeAt(0) < 0x20) fail('control char in string')
      else out += c
    }
  }
  const v = value(); ws()
  if (i !== text.length) fail('trailing data')
  return v
}

// Tagged input decoding: {"$f64": "<16 hex, IEEE 754 big-endian>"} is that
// double; {"$utf16": [code units]} is that exact UTF-16 string (used where a
// value, e.g. a lone surrogate, cannot be carried faithfully as JSON).
function untag(v) {
  if (Array.isArray(v)) return v.map(untag)
  if (v && typeof v === 'object') {
    const ks = Object.keys(v)
    if (ks.length === 1 && ks[0] === '$f64') return Buffer.from(v.$f64, 'hex').readDoubleBE(0)
    if (ks.length === 1 && ks[0] === '$utf16') return String.fromCharCode(...v.$utf16)
    const o = Object.create(null)
    for (const k of ks) o[k] = untag(v[k])
    return o
  }
  return v
}
const f64 = (n) => { const b = Buffer.alloc(8); b.writeDoubleBE(n); return { $f64: b.toString('hex') } }
const u16 = (s) => ({ $utf16: [...s].flatMap((ch) => { const a = []; for (let k = 0; k < ch.length; k++) a.push(ch.charCodeAt(k)); return a }) })

// ---------------------------------------------------------------------------
// canon/jcs vectors
// ---------------------------------------------------------------------------
// RFC 8785 Appendix B, copied verbatim (IEEE 754 hex, JSON representation).
// null representation = the RFC says the value is not permitted (NaN, Infinity).
const RFC_APPENDIX_B = [
  ['0000000000000000', '0', 'Zero'],
  ['8000000000000000', '0', 'Minus zero'],
  ['0000000000000001', '5e-324', 'Min pos number'],
  ['8000000000000001', '-5e-324', 'Min neg number'],
  ['7fefffffffffffff', '1.7976931348623157e+308', 'Max pos number'],
  ['ffefffffffffffff', '-1.7976931348623157e+308', 'Max neg number'],
  ['4340000000000000', '9007199254740992', 'Max pos int (2^53)'],
  ['c340000000000000', '-9007199254740992', 'Max neg int (-2^53)'],
  ['4430000000000000', '295147905179352830000', '~2**68'],
  ['7fffffffffffffff', null, 'NaN'],
  ['7ff0000000000000', null, 'Infinity'],
  ['44b52d02c7e14af5', '9.999999999999997e+22', ''],
  ['44b52d02c7e14af6', '1e+23', ''],
  ['44b52d02c7e14af7', '1.0000000000000001e+23', ''],
  ['444b1ae4d6e2ef4e', '999999999999999700000', ''],
  ['444b1ae4d6e2ef4f', '999999999999999900000', ''],
  ['444b1ae4d6e2ef50', '1e+21', ''],
  ['3eb0c6f7a0b5ed8c', '9.999999999999997e-7', ''],
  ['3eb0c6f7a0b5ed8d', '0.000001', ''],
  ['41b3de4355555553', '333333333.3333332', ''],
  ['41b3de4355555554', '333333333.33333325', ''],
  ['41b3de4355555555', '333333333.3333333', ''],
  ['41b3de4355555556', '333333333.3333334', ''],
  ['41b3de4355555557', '333333333.33333343', ''],
  ['becbf647612f3696', '-0.0000033333333333333333', ''],
  ['43143ff3c1cb0959', '1424953923781206.2', 'Round to even'],
]

// RFC 8785 section 3.2.2 input, section 3.2.3 output, section 3.2.4 bytes.
const RFC_322_INPUT = `{
  "numbers": [333333333.33333329, 1E30, 4.50,
              2e-3, 0.000000000000000000000000001],
  "string": "\\u20ac$\\u000F\\u000aA'\\u0042\\u0022\\u005c\\\\\\"\\/",
  "literals": [null, true, false]
}`
const RFC_323_OUTPUT = '{"literals":[null,true,false],"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27],"string":"€$\\u000f\\nA\'B\\"\\\\\\\\\\"/"}'
const RFC_324_HEX = `
7b 22 6c 69 74 65 72 61 6c 73 22 3a 5b 6e 75 6c 6c 2c 74 72
75 65 2c 66 61 6c 73 65 5d 2c 22 6e 75 6d 62 65 72 73 22 3a
5b 33 33 33 33 33 33 33 33 33 2e 33 33 33 33 33 33 33 2c 31
65 2b 33 30 2c 34 2e 35 2c 30 2e 30 30 32 2c 31 65 2d 32 37
5d 2c 22 73 74 72 69 6e 67 22 3a 22 e2 82 ac 24 5c 75 30 30
30 66 5c 6e 41 27 42 5c 22 5c 5c 5c 5c 5c 22 2f 22 7d`.replace(/\s+/g, '')
// RFC 8785 section 3.2.3 sort sample and its published value order.
const RFC_SORT_INPUT = `{
  "\\u20ac": "Euro Sign",
  "\\r": "Carriage Return",
  "\\ufb33": "Hebrew Letter Dalet With Dagesh",
  "1": "One",
  "\\ud83d\\ude00": "Emoji: Grinning Face",
  "\\u0080": "Control",
  "\\u00f6": "Latin Small Letter O With Diaeresis"
}`
const RFC_SORT_ORDER = ['Carriage Return', 'One', 'Control', 'Latin Small Letter O With Diaeresis', 'Euro Sign', 'Emoji: Grinning Face', 'Hebrew Letter Dalet With Dagesh']

// Each case: {name, source, input | input_json_text, rfc_output?, rfc_utf8_hex?}
// Expectations are COMPUTED, then cross-checked; rfc_* literals are asserted.
const JCS_GROUPS = {
  numbers: [
    ...RFC_APPENDIX_B.map(([bits, out, note]) => ({
      name: `rfc8785_b_${bits}`,
      source: `RFC 8785 Appendix B${note ? ` (${note})` : ''}`,
      input: { $f64: bits },
      rfc_output: out,
    })),
    { name: 'num_1e21', source: 'draft section 7 (1e21)', input: f64(1e21), rfc_output: '1e+21' },
    { name: 'num_1e-7', source: 'draft section 7 (1e-7)', input: f64(1e-7) },
    { name: 'num_neg_zero', source: 'draft section 7 (-0)', input: f64(-0), rfc_output: '0' },
    { name: 'num_2pow53', source: 'draft section 7 (2^53)', input: f64(2 ** 53), rfc_output: '9007199254740992' },
    { name: 'num_2pow53_minus_1', source: 'largest safe integer', input: f64(2 ** 53 - 1) },
    { name: 'num_min_subnormal', source: 'draft task list (5e-324)', input: f64(5e-324), rfc_output: '5e-324' },
    { name: 'num_max_double', source: 'draft task list (1.7976931348623157e308)', input: f64(1.7976931348623157e308), rfc_output: '1.7976931348623157e+308' },
    { name: 'num_0.1_plus_0.2', source: 'draft section 7 (0.1+0.2 as the double)', input: f64(0.1 + 0.2) },
    { name: 'num_neg_infinity', source: 'non-finite', input: f64(-Infinity) },
    { name: 'num_in_array', source: 'numbers inside a container', input: [f64(1e21), f64(-0), f64(0.1 + 0.2), f64(1e-7), 1, -1] },
    { name: 'num_json_text_forms', source: 'numbers parsed from JSON text (exponent and trailing-zero forms)', input_json_text: '[1E2,1e-0,100.000,-0.0,0.00001,1e-6,1e-7,123456789012345678901234567890]' },
  ],
  unicode: [
    { name: 'rfc8785_323_sort_sample', source: 'RFC 8785 section 3.2.3 sort sample (contains U+FB33, which NFC maps to U+05D3 U+05BC, so the P1 producer rule rejects it)', input_json_text: RFC_SORT_INPUT, rfc_value_order: RFC_SORT_ORDER },
    { name: 'keys_supplementary_vs_bmp_private_use', source: 'UTF-16 order puts U+10000 (D800 DC00) before U+E000; UTF-8 order would not', input: { '': 'e000', '\u{10000}': '10000' } },
    { name: 'keys_emoji_vs_fffd', source: 'UTF-16 order: U+1F600 (D83D) before U+FFFD', input: { '�': 'fffd', '\u{1F600}': '1f600', z: 'z' } },
    { name: 'keys_prefix_and_case', source: 'RFC 8785 3.2.3: shorter prefix first, code unit order', input: { aa: 1, a: 2, '': 3, ab: 4, B: 5, b: 6 } },
    { name: 'values_non_ascii_as_is', source: 'non-ASCII emitted as raw UTF-8, never escaped', input: { s: 'café € \u{1F600}     \u007f' } },
    { name: 'nfc_string_ok', source: 'precomposed NFC string accepted by both', input: { name: 'Zoë' } },
    { name: 'nfd_string', source: 'draft section 1 producer rule: non-NFC rejected at input (JCS itself does not normalise)', input: { name: 'Zoë' } },
    { name: 'nfd_key', source: 'draft section 1 producer rule applies to member names too', input: { 'é': 1 } },
    { name: 'lone_high_surrogate_value', source: 'RFC 8785 3.2.2.2: lone surrogates MUST error', input: { s: u16('a\uD800b') } },
    { name: 'lone_low_surrogate_key', source: 'RFC 8785 3.2.2.2: lone surrogates MUST error (member name)', input_json_text: '{"\\udead":1}' },
  ],
  escapes: [
    { name: 'short_escapes', source: 'RFC 8785 3.2.2.2: \\b \\t \\n \\f \\r', input: { s: '\b\t\n\f\r' } },
    { name: 'control_lowercase_hex', source: 'RFC 8785 3.2.2.2: other C0 controls as lowercase \\u00hh', input: { s: '\u0000\u0001\u000b\u000e\u001f' } },
    { name: 'quote_backslash', source: 'only " and \\ escaped outside C0', input: { s: '"\\' } },
    { name: 'slash_not_escaped', source: '/ is emitted as is', input_json_text: '{"s":"a\\/b"}' },
    { name: 'del_not_escaped', source: 'U+007F is outside C0, emitted as is', input: { s: '\u007f' } },
    { name: 'escaped_key', source: 'escapes in member names, sorted on the raw form', input: { '\n': 1, '\t': 2, '"': 3 } },
  ],
  structure: [
    { name: 'rfc8785_322_sample', source: 'RFC 8785 sections 3.2.2 to 3.2.4 (input text, canonical text, UTF-8 hex)', input_json_text: RFC_322_INPUT, rfc_output: RFC_323_OUTPUT, rfc_utf8_hex: RFC_324_HEX },
    { name: 'rfc8785_appendix_c_address', source: 'RFC 8785 Appendix C record (properties reorder to address, city, name, state, zip)', input_json_text: '{"name":"John Doe","address":"2000 Sunset Boulevard","city":"Los Angeles","zip":"90001","state":"CA"}' },
    { name: 'nested_objects_sorted_at_every_level', source: 'RFC 8785 3.2.3: recursive sort', input: { z: { y: { b: 1, a: [{ d: 1, c: 2 }] } }, a: { c: null, b: true } } },
    { name: 'array_order_preserved', source: 'arrays are never sorted', input: [3, 1, 2, { b: 1, a: 2 }, [], {}] },
    { name: 'empty_containers', source: 'empty object and array', input: { a: {}, b: [], c: '' } },
    { name: 'literals', source: 'RFC 8785 3.2.2.1', input: [null, true, false] },
    { name: 'top_level_string', source: 'scalars are valid top-level values', input: 'x' },
    { name: 'whitespace_removed', source: 'RFC 8785 3.2.1', input_json_text: ' { "b" : [ 1 , 2 ] ,\n "a" : { } } ' },
    { name: 'proto_key_is_data', source: '"__proto__" is an ordinary member name', input_json_text: '{"__proto__":1,"a":2}' },
  ],
  reject: [
    { name: 'duplicate_key_top', source: 'I-JSON (RFC 7493 2.3, required by RFC 8785 3.1): duplicate member names rejected at parse', input_json_text: '{"a":1,"a":2}' },
    { name: 'duplicate_key_nested', source: 'duplicates rejected at every level', input_json_text: '{"x":[{"k":1,"k":1}]}' },
    { name: 'duplicate_key_after_unescape', source: 'duplicates compared after unescaping', input_json_text: '{"a":1,"\\u0061":2}' },
    { name: 'nan', source: 'RFC 8785 3.2.2.3: NaN MUST error', input: { n: f64(NaN) } },
    { name: 'infinity', source: 'RFC 8785 3.2.2.3: Infinity MUST error', input: [f64(Infinity)] },
    { name: 'lone_surrogate_in_array', source: 'RFC 8785 3.2.2.2', input: [u16('\uDC00')] },
    { name: 'nfd_nested', source: 'draft section 1 producer rule', input: { a: [{ b: 'Å' }] } },
  ],
}

function evalJcs(c) {
  let value
  try {
    value = c.input_json_text !== undefined ? parseStrict(c.input_json_text) : untag(c.input)
  } catch (e) {
    if (e instanceof Reject) return { value: undefined, jcs: { reject: e.code }, producer: { reject: e.code } }
    throw e
  }
  const run = (producer) => {
    try { const output = jcs(value, producer); return { output, utf8_hex: hex(output) } } catch (e) {
      if (e instanceof Reject) return { reject: e.code }
      throw e
    }
  }
  const pure = run(false)
  const prod = run(true)
  if (!pure.reject && !prod.reject) assert(pure.output === prod.output, `${c.name}: producer changed bytes`)
  return { value, jcs: pure, producer: prod.reject ? { reject: prod.reject } : { accept: true } }
}

const xcheckLog = { accepted_byte_identical: 0, rejected: [], rfc_literals_asserted: 0 }
const jcsFiles = {}
for (const [group, cases] of Object.entries(JCS_GROUPS)) {
  const vectors = []
  for (const c of cases) {
    const r = evalJcs(c)
    // (1) independent implementation
    if (!r.jcs.reject) {
      const theirs = canonicalizePkg(r.value)
      assert(theirs === r.jcs.output, `${group}/${c.name}: canonicalize package emits ${JSON.stringify(theirs)}, ours ${JSON.stringify(r.jcs.output)}`)
      xcheckLog.accepted_byte_identical++
    } else {
      let theirs
      if (r.value === undefined) theirs = 'n/a (parse-time rule; the package takes parsed values, which cannot hold a duplicate key)'
      else { try { theirs = `emits ${JSON.stringify(canonicalizePkg(r.value))}` } catch (e) { theirs = `throws: ${e.message}` } }
      xcheckLog.rejected.push({ name: `${group}/${c.name}`, ours: r.jcs.reject, canonicalize: theirs })
      if (r.value !== undefined) assert(theirs.startsWith('throws'), `${group}/${c.name}: we reject ${r.jcs.reject} under pure JCS but canonicalize ${theirs}`)
    }
    // (2) RFC literals
    if ('rfc_output' in c) {
      if (c.rfc_output === null) assert(r.jcs.reject === 'NON_FINITE', `${c.name}: RFC says not permitted`)
      else assert(r.jcs.output === c.rfc_output, `${c.name}: RFC ${c.rfc_output} vs ours ${r.jcs.output}`)
      xcheckLog.rfc_literals_asserted++
    }
    if (c.rfc_utf8_hex) { assert(r.jcs.utf8_hex === c.rfc_utf8_hex, `${c.name}: RFC 3.2.4 hex`); xcheckLog.rfc_literals_asserted++ }
    if (c.rfc_value_order) {
      // positions in the output text (JSON.parse would hoist the integer-like key "1")
      const pos = c.rfc_value_order.map((t) => r.jcs.output.indexOf(`"${t}"`))
      assert(pos.every((p, k) => p > 0 && (k === 0 || p > pos[k - 1])), `${c.name}: RFC sort order`)
      xcheckLog.rfc_literals_asserted++
    }
    const v = { name: c.name, source: c.source }
    if (c.input_json_text !== undefined) v.input_json_text = c.input_json_text
    else v.input = c.input
    v.jcs = r.jcs
    v.producer = r.producer
    vectors.push(v)
  }
  jcsFiles[`canon/jcs/${group}.json`] = {
    profile: 'jcs-rfc8785',
    group,
    generated_by: 'vectors/trust/tools/build-p1-vectors.mjs',
    spec: ['RFC 8785', 'TRUST-LAYER P1 draft section 1 (producer rules)'],
    independent_check: {
      package: `canonicalize@${XLIBS.canonicalize}`,
      rule: 'every vector whose jcs result is accepted was serialised byte-identically by the canonicalize package; every RFC-sourced vector is also asserted against the RFC text',
    },
    input_encoding: 'Exactly one of input (tagged JSON value) or input_json_text (JSON text to parse strictly, duplicate member names rejected). Tags: {"$f64": "<16 hex>"} is the IEEE 754 double with those big-endian bits; {"$utf16": [code units]} is that exact UTF-16 string.',
    result_shape: 'jcs: {output, utf8_hex} | {reject: CODE} is plain RFC 8785 (what a third-party verifier computes). producer: {accept: true} | {reject: CODE} adds the P1 producer rules; when it accepts, the bytes are jcs.utf8_hex unchanged. Codes: DUPLICATE_KEY, NON_FINITE, LONE_SURROGATE, NON_NFC.',
    vectors,
  }
}

// ---------------------------------------------------------------------------
// Ed25519 test keys (TEST ONLY)
// ---------------------------------------------------------------------------
const PKCS8_ED25519 = Buffer.from('302e020100300506032b657004220420', 'hex')
const privFromSeed = (seed) => createPrivateKey({ key: Buffer.concat([PKCS8_ED25519, seed]), format: 'der', type: 'pkcs8' })
const rawPub = (priv) => createPublicKey(priv).export({ format: 'der', type: 'spki' }).subarray(-32)
// (4) RFC 8032 7.1 TEST 1
{
  const p = privFromSeed(Buffer.from('9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60', 'hex'))
  assert(rawPub(p).toString('hex') === 'd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a', 'RFC 8032 TEST 1 public key')
  assert(edSign(null, Buffer.alloc(0), p).toString('hex') === 'e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b', 'RFC 8032 TEST 1 signature')
}
const b64u = (b) => Buffer.from(b).toString('base64url')
const SEED_LABEL = 'WARD TRUST-LAYER P1 TEST KEY (TEST ONLY, NEVER PRODUCTION): '
function testKey(name) {
  const seed = createHash('sha256').update(SEED_LABEL + name, 'utf8').digest()
  const priv = privFromSeed(seed)
  const pub = rawPub(priv)
  return { name, seed, priv, pub, key_id: pub.subarray(0, 8).toString('hex'), public_key: b64u(pub) }
}
const K = Object.fromEntries(['root', 'root-attacker', 'active', 'facts2', 'approval', 'retired', 'revoked', 'unlisted', 'tsa', 'tsa-untrusted', 'badid'].map((n) => [n, testKey(n)]))
const sign = (k, bytes) => b64u(edSign(null, Buffer.from(bytes), k.priv))

// ---------------------------------------------------------------------------
// Key set (draft section 3)
// ---------------------------------------------------------------------------
const ALL_PURPOSES = ['ward-tip', 'volt-bundle', 'report', 'facts', 'approval']
const keyEntry = (k, o) => ({
  key_id: o.key_id ?? k.key_id,
  alg: 'Ed25519',
  public_key: k.public_key,
  purposes: o.purposes,
  not_before: o.not_before,
  not_after: o.not_after ?? null,
  status: o.status ?? 'active',
  revoked_at: o.revoked_at ?? null,
  revocation_reason: o.revocation_reason ?? null,
})
const KEYS = [
  keyEntry(K.active, { purposes: ['ward-tip', 'volt-bundle', 'report', 'facts'], not_before: '2026-07-01T00:00:00Z' }),
  keyEntry(K.facts2, { purposes: ['report', 'facts'], not_before: '2026-07-01T00:00:00Z' }),
  keyEntry(K.approval, { purposes: ['approval'], not_before: '2026-07-01T00:00:00Z' }),
  keyEntry(K.retired, { purposes: ['ward-tip', 'volt-bundle', 'report'], not_before: '2026-01-01T00:00:00Z', not_after: '2026-07-01T00:00:00Z', status: 'retired', revocation_reason: null }),
  keyEntry(K.revoked, { purposes: ['ward-tip', 'volt-bundle', 'report'], not_before: '2026-01-01T00:00:00Z', not_after: '2026-09-01T00:00:00Z', status: 'revoked', revoked_at: '2026-09-01T00:00:00Z', revocation_reason: 'key_compromise' }),
]
function signedKeyset(body, signers) {
  const bytes = jcs(body, true)
  return { ...body, set_signatures: signers.map((k) => ({ key_id: k.key_id, alg: 'Ed25519', sig: sign(k, bytes) })) }
}
const KS_BODY = { type: 'quox-keyset', version: 1, issuer: 'quox:org/trust-vectors-test', seq: 7, issued_at: '2026-11-21T00:00:00Z', keys: KEYS }
const KEYSET = signedKeyset(KS_BODY, [K.root])
const KEYSET_TAMPERED = { ...KEYSET, seq: 9 } // signed as seq 7, served as seq 9
const KEYSET_ATTACKER = signedKeyset(KS_BODY, [K['root-attacker']])
const KEYSET_BADID = signedKeyset({ ...KS_BODY, seq: 8, keys: [...KEYS, keyEntry(K.badid, { key_id: K.unlisted.key_id, purposes: ['report'], not_before: '2026-07-01T00:00:00Z' })] }, [K.root])
const PINNED_ROOTS = [{ key_id: K.root.key_id, alg: 'Ed25519', public_key: K.root.public_key }]
const TRUSTED_TSA = [{ key_id: K.tsa.key_id, alg: 'Ed25519', public_key: K.tsa.public_key }]

// Test time proof (P1 stand-in for an RFC 3161 TSR; real TSR vectors arrive in P4).
function timeProof(tsa, signedBytes, time) {
  const statement = { digest_alg: 'sha-256', digest: createHash('sha256').update(signedBytes).digest('hex'), time }
  return { type: 'test-time-statement-v0', tsa_key_id: tsa.key_id, statement, sig: sign(tsa, jcs(statement, true)) }
}

const MESSAGE = { type: 'quox-report', report_id: 'rpt_trust_vectors_0001', issuer: 'quox:org/trust-vectors-test', issued_at: '2026-11-20T12:00:00Z', subject: { kind: 'wazuh-audit', findings: 3, score: 0.875 }, title: 'Trust vectors sample report' }
const MSG_BYTES = Buffer.from(jcs(MESSAGE, true), 'utf8')
const TIP = 'a3f1c2d4e5b6978877665544332211009988776655443322110099887766554a' // any 64-hex tip_chain_hash
const TIP_BYTES = Buffer.from(TIP, 'utf8')

function artifact({ key, signer, purpose, bytes, source, claimed_time, embedded, time_proof, tamper }) {
  const sig = sign(signer ?? key, bytes)
  const signed = tamper ? Buffer.from(tamper, 'utf8') : bytes
  const a = { alg: 'Ed25519', key_id: key.key_id, purpose, sig, signed_bytes_hex: signed.toString('hex'), signed_bytes_source: tamper ? { kind: 'raw', note: 'tampered after signing' } : source, claimed_time }
  if (embedded) a.embedded_public_key = embedded.public_key
  if (time_proof) a.time_proof = time_proof
  return a
}
const MSG_SRC = { kind: 'jcs-rfc8785', message: MESSAGE }
const TIP_SRC = { kind: 'ward-tip', tip_chain_hash: TIP, note: 'signed bytes are the UTF-8 of the tip_chain_hash hex string (ward-sdk signTipHash)' }
const base = (o) => ({ keyset: KEYSET, pinned_roots: PINNED_ROOTS, last_seen_seq: null, trusted_time_authorities: TRUSTED_TSA, ...o })
const rep = (o) => artifact({ purpose: 'report', bytes: MSG_BYTES, source: MSG_SRC, claimed_time: '2026-11-20T12:00:00Z', ...o })
const tip = (o) => artifact({ purpose: 'ward-tip', bytes: TIP_BYTES, source: TIP_SRC, ...o })

const KEYSET_CASES = [
  ['VALID', 'active key, purpose report, JCS message', base({ artifact: rep({ key: K.active }) }), 'VALID'],
  ['VALID_ACTIVE_TIP', 'active key signs a WARD tip', base({ artifact: tip({ key: K.active, claimed_time: '2026-11-20T12:00:00Z' }) }), 'VALID'],
  ['VALID_SEQ_EQUAL_LAST_SEEN', 'seq equal to the last seen seq is accepted (only lower is rollback)', base({ last_seen_seq: 7, artifact: rep({ key: K.active }) }), 'VALID'],
  ['UNKNOWN_KEY', 'key_id not in the set (signed by an unlisted key)', base({ artifact: rep({ key: K.unlisted }) }), 'UNKNOWN_KEY'],
  ['KEY_PURPOSE', 'approval-only key signs a WARD tip', base({ artifact: tip({ key: K.approval, claimed_time: '2026-11-20T12:00:00Z' }) }), 'KEY_PURPOSE'],
  ['EMBEDDED_KEY_MISMATCH', 'artifact claims the active key_id but embeds (and is signed by) another key', base({ artifact: rep({ key: K.active, signer: K.unlisted, embedded: K.unlisted }) }), 'EMBEDDED_KEY_MISMATCH'],
  ['VALID_EMBEDDED_EQUAL', 'embedded key byte-equal to the resolved key is fine', base({ artifact: rep({ key: K.active, embedded: K.active }) }), 'VALID'],
  ['INTEGRITY_ONLY', 'embedded key, no key set available: never VALID', base({ keyset: null, artifact: rep({ key: K.active, embedded: K.active }) }), 'INTEGRITY_ONLY'],
  ['INTEGRITY_ONLY_BAD_SIGNATURE', 'embedded key, no key set, signature does not verify', base({ keyset: null, artifact: rep({ key: K.active, embedded: K.active, tamper: jcs({ ...MESSAGE, title: 'tampered' }, true) }) }), 'SIGNATURE_INVALID'],
  ['NO_KEYSET_NO_EMBEDDED', 'no key set and no embedded key: nothing to verify with', base({ keyset: null, artifact: rep({ key: K.active }) }), 'UNKNOWN_KEY'],
  ['SIGNATURE_INVALID', 'message changed after signing', base({ artifact: rep({ key: K.active, tamper: jcs({ ...MESSAGE, title: 'tampered' }, true) }) }), 'SIGNATURE_INVALID'],
  ['KEY_OUTSIDE_WINDOW_BEFORE_NOT_BEFORE', 'active key, claimed time before not_before', base({ artifact: rep({ key: K.active, claimed_time: '2026-06-30T23:59:59Z' }) }), 'KEY_OUTSIDE_WINDOW'],
  ['KEY_REVOKED', 'revoked key; the artifact\'s own timestamp (before revocation) never counts', base({ artifact: rep({ key: K.revoked, claimed_time: '2026-08-01T00:00:00Z' }) }), 'KEY_REVOKED'],
  ['SIGNED_BEFORE_REVOCATION', 'revoked key with a trusted time proof before revoked_at', base({ artifact: rep({ key: K.revoked, claimed_time: '2026-08-01T00:00:00Z', time_proof: timeProof(K.tsa, MSG_BYTES, '2026-08-01T00:00:05Z') }) }), 'VALID', ['SIGNED_BEFORE_REVOCATION']],
  ['KEY_REVOKED_PROOF_AFTER_REVOCATION', 'revoked key, time proof after revoked_at', base({ artifact: rep({ key: K.revoked, claimed_time: '2026-08-01T00:00:00Z', time_proof: timeProof(K.tsa, MSG_BYTES, '2026-09-02T00:00:00Z') }) }), 'KEY_REVOKED'],
  ['KEY_REVOKED_UNTRUSTED_PROOF', 'revoked key, time proof from a TSA that is not trusted (ignored, warned)', base({ artifact: rep({ key: K.revoked, claimed_time: '2026-08-01T00:00:00Z', time_proof: timeProof(K['tsa-untrusted'], MSG_BYTES, '2026-08-01T00:00:05Z') }) }), 'KEY_REVOKED', [], ['TIME_PROOF_INVALID']],
  ['KEY_REVOKED_PROOF_WRONG_DIGEST', 'revoked key, trusted TSA but over other bytes (ignored, warned)', base({ artifact: rep({ key: K.revoked, claimed_time: '2026-08-01T00:00:00Z', time_proof: timeProof(K.tsa, TIP_BYTES, '2026-08-01T00:00:05Z') }) }), 'KEY_REVOKED', [], ['TIME_PROOF_INVALID']],
  ['TIME_UNCORROBORATED', 'retired key, claimed time inside the window, no time proof', base({ artifact: rep({ key: K.retired, claimed_time: '2026-03-01T00:00:00Z' }) }), 'VALID', [], ['TIME_UNCORROBORATED']],
  ['RETIRED_IN_WINDOW_CORROBORATED', 'retired key, trusted time proof inside the window', base({ artifact: rep({ key: K.retired, claimed_time: '2026-03-01T00:00:00Z', time_proof: timeProof(K.tsa, MSG_BYTES, '2026-03-01T00:00:03Z') }) }), 'VALID'],
  ['RETIRED_OUTSIDE_WINDOW', 'retired key, claimed time after not_after', base({ artifact: rep({ key: K.retired, claimed_time: '2026-08-01T00:00:00Z' }) }), 'KEY_OUTSIDE_WINDOW'],
  ['RETIRED_BACKDATED_PROOF_OUTSIDE_WINDOW', 'retired key, claimed time backdated into the window but the time proof says after not_after', base({ artifact: rep({ key: K.retired, claimed_time: '2026-03-01T00:00:00Z', time_proof: timeProof(K.tsa, MSG_BYTES, '2026-08-01T00:00:00Z') }) }), 'KEY_OUTSIDE_WINDOW'],
  ['KEYSET_SIGNATURE_INVALID_TAMPERED', 'key set seq changed after the root signed it', base({ keyset: KEYSET_TAMPERED, artifact: rep({ key: K.active }) }), 'KEYSET_SIGNATURE_INVALID'],
  ['KEYSET_SIGNATURE_INVALID_WRONG_ROOT', 'key set signed by a root that is not pinned', base({ keyset: KEYSET_ATTACKER, artifact: rep({ key: K.active }) }), 'KEYSET_SIGNATURE_INVALID'],
  ['KEYSET_ROLLBACK', 'key set seq 7 after the verifier has seen seq 8', base({ last_seen_seq: 8, artifact: rep({ key: K.active }) }), 'KEYSET_ROLLBACK'],
  ['KEY_ID_MISMATCH', 'root-signed set lists a key under a key_id its public key does not re-derive to', base({ keyset: KEYSET_BADID, artifact: rep({ key: { ...K.badid, key_id: K.unlisted.key_id }, signer: K.badid }) }), 'KEY_ID_MISMATCH'],
  ['RETIRED_KEY_TIP', 'NAMED EXIT VECTOR: a WARD tip signed by a key that has since been retired is still VALID after rotation', base({ artifact: tip({ key: K.retired, claimed_time: '2026-05-15T08:30:00Z' }) }), 'VALID', [], ['TIME_UNCORROBORATED']],
  ['RETIRED_KEY_TIP_CORROBORATED', 'the same retired-key tip with a trusted time proof: VALID with no warning', base({ artifact: tip({ key: K.retired, claimed_time: '2026-05-15T08:30:00Z', time_proof: timeProof(K.tsa, TIP_BYTES, '2026-05-15T08:30:02Z') }) }), 'VALID'],
]

// ---------------------------------------------------------------------------
// CBOR (RFC 8949) encoder for the fixed COSE shapes, deterministic encoding
// ---------------------------------------------------------------------------
class Tagged { constructor(tag, value) { this.tag = tag; this.value = value } }
function head(major, n) {
  if (n < 24) return Buffer.from([(major << 5) | n])
  if (n < 0x100) return Buffer.from([(major << 5) | 24, n])
  if (n < 0x10000) { const b = Buffer.alloc(3); b[0] = (major << 5) | 25; b.writeUInt16BE(n, 1); return b }
  const b = Buffer.alloc(5); b[0] = (major << 5) | 26; b.writeUInt32BE(n, 1); return b
}
function cbor(v) {
  if (typeof v === 'number') return v >= 0 ? head(0, v) : head(1, -1 - v)
  if (typeof v === 'string') { const b = Buffer.from(v, 'utf8'); return Buffer.concat([head(3, b.length), b]) }
  if (Buffer.isBuffer(v) || v instanceof Uint8Array) return Buffer.concat([head(2, v.length), Buffer.from(v)])
  if (Array.isArray(v)) return Buffer.concat([head(4, v.length), ...v.map(cbor)])
  if (v instanceof Map) {
    const pairs = [...v].map(([k, val]) => [cbor(k), cbor(val)]).sort((a, b) => Buffer.compare(a[0], b[0]))
    return Buffer.concat([head(5, v.size), ...pairs.flat()])
  }
  if (v instanceof Tagged) return Buffer.concat([head(6, v.tag), cbor(v.value)])
  throw new Error(`cbor: unsupported ${typeof v}`)
}
const xEncoder = new cborx.Encoder({ useRecords: false, mapsAsObjects: false, variableMapSize: true, useFloat32: 0, tagUint8Array: false })
function toX(v) { // our value model to cbor-x's
  if (v instanceof Tagged) return new cborx.Tag(toX(v.value), v.tag)
  if (Array.isArray(v)) return v.map(toX)
  if (v instanceof Map) return new Map([...v].map(([k, val]) => [k, toX(val)]).sort((a, b) => Buffer.compare(cbor(a[0]), cbor(b[0]))))
  return v
}
function norm(v) { // decoded value (either lib) to a comparable plain form
  if (v instanceof Uint8Array) return { bstr: Buffer.from(v).toString('hex') }
  if (v instanceof Tagged || v instanceof cborx.Tag) return { tag: v.tag, value: norm(v.value) }
  if (Array.isArray(v)) return v.map(norm)
  if (v instanceof Map) return { map: [...v].map(([k, val]) => [norm(k), norm(val)]) }
  return v
}
function crossCheckCbor(name, value, bytes) {
  // (3) byte-compare with cbor-x and decode with two libraries
  const x = Buffer.from(xEncoder.encode(toX(value)))
  assert(x.equals(bytes), `${name}: cbor-x encodes ${x.toString('hex')}, ours ${bytes.toString('hex')}`)
  const intent = JSON.stringify(norm(toX(value)))
  const dx = new cborx.Decoder({ mapsAsObjects: false, useRecords: false }).decode(bytes)
  assert(JSON.stringify(norm(dx)) === intent, `${name}: cbor-x decode differs`)
  const tags = []
  tags[18] = (inner) => new Tagged(18, inner)
  const dg = cborg.decode(bytes, { useMaps: true, tags, strict: true })
  assert(JSON.stringify(norm(dg)) === intent, `${name}: cborg decode differs`)
  return true
}
const cborLog = { encodings_cross_checked: 0 }

// ---------------------------------------------------------------------------
// Envelopes (draft section 5)
// ---------------------------------------------------------------------------
const CONTENT_TYPE = 'application/vnd.quox.report+json'
const protectedMap = ({ alg = -8, kid, withKid = true }) => {
  const m = new Map([[1, alg], [3, CONTENT_TYPE], ['canon', 'jcs-rfc8785']])
  if (withKid) m.set(4, Buffer.from(kid, 'hex'))
  return m
}
function coseSign1({ prot, unprot = new Map(), payload, signer, sigOverride }) {
  const protBytes = cbor(prot)
  cborLog.encodings_cross_checked += crossCheckCbor('protected', prot, protBytes)
  const sigStructure = ['Signature1', protBytes, Buffer.alloc(0), payload]
  const tbs = cbor(sigStructure)
  cborLog.encodings_cross_checked += crossCheckCbor('Sig_structure', sigStructure, tbs)
  const sig = sigOverride ?? edSign(null, tbs, signer.priv)
  const value = new Tagged(18, [protBytes, unprot, payload, sig])
  const bytes = cbor(value)
  cborLog.encodings_cross_checked += crossCheckCbor('COSE_Sign1', value, bytes)
  return { bytes, tbs, sig }
}
function diag(v) {
  if (v instanceof Tagged) return `${v.tag}(${diag(v.value)})`
  if (Buffer.isBuffer(v)) return `h'${v.toString('hex')}'`
  if (Array.isArray(v)) return `[${v.map(diag).join(', ')}]`
  if (v instanceof Map) return `{${[...v].map(([k, val]) => `${diag(k)}: ${diag(val)}`).join(', ')}}`
  return JSON.stringify(v)
}
const coseDiag = (prot, unprot, payload, sig) => `18([<< ${diag(prot)} >>, ${diag(unprot)}, h'${payload.toString('hex')}', h'${Buffer.from(sig).toString('hex')}'])`

const envCtx = { keyset: KEYSET, pinned_roots: PINNED_ROOTS, last_seen_seq: null, trusted_time_authorities: TRUSTED_TSA, purpose: 'report', claimed_time: MESSAGE.issued_at }
function coseCase(name, description, o, code) {
  const prot = o.prot ?? protectedMap({ kid: K.active.key_id })
  const unprot = o.unprot ?? new Map()
  const payload = o.payload ?? MSG_BYTES
  const { bytes, sig } = coseSign1({ prot, unprot, payload, signer: o.signer ?? K.active, sigOverride: o.sigFrom ? coseSign1({ prot: o.sigFrom, payload, signer: K.active }).sig : undefined })
  return { name, description, inputs: { ...envCtx, envelope: { form: 'cose_sign1', cose_hex: bytes.toString('hex'), diagnostic: coseDiag(prot, unprot, payload, sig) } }, expected_result_code: code, expected_notes: [], expected_warnings: [] }
}
function jsonCase(name, description, message, signature, code) {
  return { name, description, inputs: { ...envCtx, envelope: { form: 'json', json: { message, signature } } }, expected_result_code: code, expected_notes: [], expected_warnings: [] }
}
const jsonSig = (k) => ({ canon: 'jcs-rfc8785', alg: 'Ed25519', key_id: k.key_id, sig: sign(k, MSG_BYTES) })
const ENVELOPE_CASES = [
  jsonCase('JSON_VALID', 'JSON form: message plus signature {canon, alg, key_id, sig}; signed bytes are jcs(message)', MESSAGE, jsonSig(K.active), 'VALID'),
  coseCase('COSE_VALID', 'COSE_Sign1 of the same message: protected {1: -8, 3: content type, 4: kid, "canon": "jcs-rfc8785"}, payload = JCS bytes', {}, 'VALID'),
  jsonCase('JSON_TAMPERED_MESSAGE', 'JSON form, message changed after signing', { ...MESSAGE, title: 'tampered' }, jsonSig(K.active), 'SIGNATURE_INVALID'),
  jsonCase('JSON_CANON_UNKNOWN', 'JSON form naming a profile that is not jcs-rfc8785 for a new artifact', MESSAGE, { ...jsonSig(K.active), canon: 'x-unknown-profile' }, 'CANON_UNKNOWN'),
  coseCase('COSE_WRONG_KID_UNKNOWN', 'protected kid names a key that is not in the set', { prot: protectedMap({ kid: K.unlisted.key_id }) }, 'UNKNOWN_KEY'),
  coseCase('COSE_WRONG_KID_OTHER_KEY', 'protected kid names another listed key with the purpose; signature is by the active key', { prot: protectedMap({ kid: K.facts2.key_id }) }, 'SIGNATURE_INVALID'),
  coseCase('COSE_ALG_CONFUSION_TAMPERED', 'protected alg rewritten to -7 (ES256) after signing', { prot: protectedMap({ alg: -7, kid: K.active.key_id }), sigFrom: protectedMap({ kid: K.active.key_id }) }, 'UNSUPPORTED_ALG'),
  coseCase('COSE_ALG_CONFUSION_RESIGNED', 'protected alg -7 (ES256) but an Ed25519 signature that verifies over that header', { prot: protectedMap({ alg: -7, kid: K.active.key_id }) }, 'UNSUPPORTED_ALG'),
  coseCase('COSE_UNPROTECTED_KID_SUBSTITUTION', 'valid protected kid plus an unprotected kid (4) naming another key: kid and alg are only accepted protected', { unprot: new Map([[4, Buffer.from(K.facts2.key_id, 'hex')]]) }, 'COSE_HEADER_INVALID'),
  coseCase('COSE_KID_ONLY_UNPROTECTED', 'kid moved to the unprotected header (re-signed without a protected kid)', { prot: protectedMap({ withKid: false }), unprot: new Map([[4, Buffer.from(K.active.key_id, 'hex')]]) }, 'COSE_HEADER_INVALID'),
  coseCase('COSE_PAYLOAD_NOT_CANONICAL', 'validly signed payload that is not the JCS form of itself', { payload: Buffer.from(JSON.stringify(MESSAGE, null, 1), 'utf8') }, 'CANON_MISMATCH'),
]

// ---------------------------------------------------------------------------
// Assemble files
// ---------------------------------------------------------------------------
const files = { ...jcsFiles }
const KEY_ORDER = Object.keys(K)
files['keyset/test-keys.json'] = {
  warning: 'TEST KEYS ONLY. Derived from public fixed seeds; anyone can sign with them. NEVER use in production, never add to a production key set.',
  derivation: `seed = SHA-256(UTF-8("${SEED_LABEL}" + name)); Ed25519 private key = seed (RFC 8032); key_id = hex(public_key[0:8]) (draft section 2); public_key is base64url, no padding`,
  keys: KEY_ORDER.map((n) => ({ name: n, seed_hex: K[n].seed.toString('hex'), public_key: K[n].public_key, public_key_hex: K[n].pub.toString('hex'), key_id: K[n].key_id })),
}
files['keyset/keyset-valid.json'] = {
  description: 'A valid key set (draft section 3) signed by the test root. Set signature = Ed25519 over jcs-rfc8785(document minus set_signatures).',
  pinned_roots: PINNED_ROOTS,
  signed_bytes_hex: Buffer.from(jcs(KS_BODY, true), 'utf8').toString('hex'),
  keyset: KEYSET,
}
const caseObj = ([name, description, inputs, code, notes = [], warnings = []]) => ({ name, description, inputs, expected_result_code: code, expected_notes: notes, expected_warnings: warnings })
files['keyset/cases.json'] = {
  description: 'Draft section 4 rule engine over (key set, artifact). See README "Rule order" for the evaluation order every verifier must follow so that the first failing rule names the result.',
  time_proof_model: 'test-time-statement-v0: {type, tsa_key_id, statement: {digest_alg: "sha-256", digest: hex sha256(signed bytes), time}, sig: Ed25519 by the TSA key over jcs-rfc8785(statement)}. A P1 STAND-IN for RFC 3161; real TSR vectors come in P4.',
  vectors: KEYSET_CASES.map(caseObj),
}
files['envelope/cases.json'] = {
  description: 'Draft section 5: the same message as a JSON envelope and as COSE_Sign1 (RFC 9052, tag 18), verified with the same key set, rules and result codes. COSE signed bytes = Sig_structure ["Signature1", protected, h\'\', payload].',
  message: MESSAGE,
  message_jcs_hex: MSG_BYTES.toString('hex'),
  content_type: CONTENT_TYPE,
  independent_check: { encoder: 'this file (deterministic CBOR, RFC 8949 4.2.1 map key order)', byte_compare: `cbor-x@${XLIBS['cbor-x']}`, decoders: [`cbor-x@${XLIBS['cbor-x']}`, `cborg@${XLIBS.cborg} (strict)`] },
  vectors: ENVELOPE_CASES,
}

// Self-consistency: the signatures we claim verify must verify, and the
// signed_bytes_source must reproduce signed_bytes_hex.
for (const v of files['keyset/cases.json'].vectors) {
  const a = v.inputs.artifact
  if (a.signed_bytes_source.kind === 'jcs-rfc8785') assert(hex(jcs(a.signed_bytes_source.message, true)) === a.signed_bytes_hex, `${v.name}: signed bytes source`)
  if (a.signed_bytes_source.kind === 'ward-tip') assert(hex(a.signed_bytes_source.tip_chain_hash) === a.signed_bytes_hex, `${v.name}: tip bytes`)
}
for (const ks of [KEYSET, KEYSET_ATTACKER, KEYSET_BADID]) {
  const { set_signatures, ...body } = ks
  const signer = Object.values(K).find((k) => k.key_id === set_signatures[0].key_id)
  assert(edVerify(null, Buffer.from(jcs(body, true)), createPublicKey(signer.priv), Buffer.from(set_signatures[0].sig, 'base64url')), 'keyset self-signature')
}

// ---------------------------------------------------------------------------
// README section
// ---------------------------------------------------------------------------
const MARKER = '<!-- P1 vectors: everything below this line is GENERATED by tools/build-p1-vectors.mjs -->'
const count = (f) => files[f].vectors.length
const jcsCount = Object.keys(jcsFiles).reduce((n, f) => n + count(f), 0)
const allCodes = [...new Set([...files['keyset/cases.json'].vectors, ...ENVELOPE_CASES].map((v) => v.expected_result_code))].sort()
const readmeSection = `${MARKER}

## P1 vectors: canon/jcs, keyset, envelope

Built by \`tools/build-p1-vectors.mjs\` (deterministic; \`--check\` exits 1 on drift). Cross-check
libraries are tools only, pinned in \`tools/xcheck/package.json\` (\`npm ci\` there first).

| Group | File | Vectors |
|---|---|---|
${Object.keys(jcsFiles).map((f) => `| canon/jcs | \`${f}\` | ${count(f)} |`).join('\n')}
| keyset | \`keyset/cases.json\` | ${count('keyset/cases.json')} |
| envelope | \`envelope/cases.json\` | ${count('envelope/cases.json')} |

Also: \`keyset/test-keys.json\` (seeds, public keys, key_ids) and \`keyset/keyset-valid.json\` (the
signed key set plus its exact signed bytes).

### Independent cross-checks (run on every generate and --check)

- canon/jcs: ${xcheckLog.accepted_byte_identical} of ${jcsCount} vectors are accepted under plain RFC 8785; all ${xcheckLog.accepted_byte_identical} are byte-identical with \`canonicalize@${XLIBS.canonicalize}\` (Samuel Erdtman, RFC 8785 co-author). ${xcheckLog.rfc_literals_asserted} expectations are also asserted against literal text copied from RFC 8785 (Appendix B table, 3.2.3 output, 3.2.4 UTF-8 hex, 3.2.3 sort order). Rejected vectors and what the package does with them:
${xcheckLog.rejected.map((r) => `  - \`${r.name}\`: ours ${r.ours}; canonicalize ${r.canonicalize}`).join('\n')}
- envelope: ${cborLog.encodings_cross_checked} CBOR encodings (protected headers, Sig_structures, COSE_Sign1) are byte-identical with \`cbor-x@${XLIBS['cbor-x']}\` and decode to the intended structure with both \`cbor-x\` and \`cborg@${XLIBS.cborg}\` (strict mode).
- keys: Ed25519 seed derivation and signing are checked against RFC 8032 section 7.1 TEST 1 first.

### canon/jcs format

\`{ profile: "jcs-rfc8785", group, independent_check, input_encoding, result_shape, vectors: [{name, source, input | input_json_text, jcs, producer}] }\`

- \`input\` is tagged JSON: \`{"$f64": "<16 hex>"}\` is the IEEE 754 double with those big-endian bits; \`{"$utf16": [units]}\` is that exact UTF-16 string. \`input_json_text\` is parsed strictly (duplicate member names rejected).
- \`jcs\` is what plain RFC 8785 produces: \`{output, utf8_hex}\` or \`{reject: CODE}\`. A third-party JCS verifier must match it.
- \`producer\` adds the draft section 1 producer rules (reject non-NFC strings and member names): \`{accept: true}\` (bytes unchanged) or \`{reject: CODE}\`.
- Codes: \`DUPLICATE_KEY\`, \`NON_FINITE\`, \`LONE_SURROGATE\`, \`NON_NFC\`.
- Note: the RFC 8785 section 3.2.3 sort sample contains U+FB33, which is not NFC, so our producers refuse it even though plain JCS accepts it. Verifiers compute plain JCS; producers refuse.

### keyset and envelope format

Each vector is \`{name, description, inputs, expected_result_code, expected_notes, expected_warnings}\`.

- keyset \`inputs\`: \`{keyset | null, pinned_roots, last_seen_seq | null, trusted_time_authorities, artifact}\`; \`artifact\` is \`{alg, key_id, purpose, sig, signed_bytes_hex, signed_bytes_source, claimed_time, embedded_public_key?, time_proof?}\`. Keys and signatures are base64url without padding. Times are RFC 3339 UTC.
- envelope \`inputs\`: the same context plus \`purpose\`, \`claimed_time\` and \`envelope\`: \`{form: "json", json: {message, signature: {canon, alg, key_id, sig}}}\` or \`{form: "cose_sign1", cose_hex, diagnostic}\`.
- Time proofs here are \`test-time-statement-v0\` (a test TSA key signs jcs({digest_alg, digest: sha256(signed bytes), time})). This is a P1 STAND-IN: real RFC 3161 TSR vectors come in P4, and log inclusion proofs in P6.
- All keys are TEST ONLY (fixed public seeds, see \`keyset/test-keys.json\`). Never production.

### Rule order (the first failing rule names the result)

Key set path (draft section 4):

1. \`alg\` must be \`Ed25519\`, else \`UNSUPPORTED_ALG\`.
2. No key set: with an embedded key, verify with it: \`INTEGRITY_ONLY\` if it verifies, else \`SIGNATURE_INVALID\`. Without one: \`UNKNOWN_KEY\`.
3. Key set: a \`set_signatures\` entry by a pinned root must verify over jcs(set minus set_signatures), else \`KEYSET_SIGNATURE_INVALID\` (a malformed set is \`KEYSET_INVALID\`). \`seq < last_seen_seq\` is \`KEYSET_ROLLBACK\` (equal is fine).
4. Entries whose \`key_id\` equals the artifact's: none is \`UNKNOWN_KEY\`; if none of them re-derives to that key_id from its public key, \`KEY_ID_MISMATCH\`. Each re-deriving candidate is evaluated (steps 5 to 10); the first VALID wins, else the first candidate's result.
5. Purpose not listed: \`KEY_PURPOSE\`.
6. Embedded key not byte-equal to the resolved key: \`EMBEDDED_KEY_MISMATCH\`.
7. Signature over the signed bytes: \`SIGNATURE_INVALID\`.
8. Time proof, if present: trusted TSA, signature verifies, digest equals sha256(signed bytes). A proof that fails any of these is ignored with warning \`TIME_PROOF_INVALID\`. A good proof's time is the corroborated time.
9. Revoked key: VALID with note \`SIGNED_BEFORE_REVOCATION\` only if the corroborated time is before \`revoked_at\`; otherwise \`KEY_REVOKED\`. The claimed time never counts.
10. Window: T = corroborated time, else claimed time. \`T < not_before\` or \`T > not_after\` is \`KEY_OUTSIDE_WINDOW\`. A retired key with no corroborated time is VALID with warning \`TIME_UNCORROBORATED\`.

Envelope path, before the rules above:

- JSON: \`signature.canon\` must be \`jcs-rfc8785\` (else \`CANON_UNKNOWN\`); signed bytes = jcs(message).
- COSE_Sign1: must decode as tag 18 with four elements (else \`COSE_MALFORMED\`). Protected \`1\` must be \`-8\` (else \`UNSUPPORTED_ALG\`); protected \`4\` (kid, 8 bytes) is required and the unprotected map must not carry \`1\` or \`4\` (else \`COSE_HEADER_INVALID\`); protected \`"canon"\` must be \`jcs-rfc8785\` (else \`CANON_UNKNOWN\`); the payload must equal jcs(parse(payload)) (else \`CANON_MISMATCH\`). Signed bytes = the Sig_structure; key_id = hex(kid).

Result codes used by these vectors: ${allCodes.map((c) => `\`${c}\``).join(', ')}. \`KEY_OUTSIDE_WINDOW\`, \`KEYSET_SIGNATURE_INVALID\`, \`KEYSET_ROLLBACK\`, \`KEYSET_INVALID\`, \`KEY_ID_MISMATCH\`, \`SIGNATURE_INVALID\`, \`UNSUPPORTED_ALG\`, \`COSE_HEADER_INVALID\`, \`COSE_MALFORMED\`, \`CANON_UNKNOWN\` and \`CANON_MISMATCH\` are named here for rules the draft states without a code; they go into the spec text with these names.

### Verifiers

Every verifier must pass and fail every vector here identically (draft section 7 exit).

| Language | Implementation | Vectors read from | Run |
|---|---|---|---|
| TypeScript | ward-sdk (\`src/jcs.ts\`, \`keyset.ts\`, \`verify-artifact.ts\`, \`cose.ts\`) | copy in \`conformance/fixtures/trust/\` (\`node conformance/sync-trust-vectors.mjs --check\`) | \`npx vitest run conformance/trust-vectors.test.ts\` |
| Python | quoxproof (\`src/quoxproof/jcs.py\`, \`keyset.py\`, \`verify_artifact.py\`, \`cose.py\`) | copy in \`tests/fixtures/trust/\` (\`python scripts/sync_trust_vectors.py\`) | \`pytest tests/test_trust_vectors.py\` |
| Go | this repo, \`verifiers/go\` (packages \`jcs\`, \`keyset\`, \`verify\`, \`cose\`; CLI \`cmd/ward-verify-go\`), standard library only | in place (\`../../vectors/trust\`) | \`cd verifiers/go && make test\` |
| Rust | pending (TRUST-LAYER P9) | | |

The Go verifier computes plain RFC 8785 only: it does not implement the producer NON_NFC rule (no
Unicode normalisation in the Go standard library), so for the NON_NFC producer vectors it asserts the
plain \`jcs\` expectation. It implements neither legacy profile; for \`ward-pipe-v0.1\` it checks that the
recorded hashes are sha256 of the recorded preimages.

### Regenerate / check

\`\`\`
(cd vectors/trust/tools/xcheck && npm ci)
node vectors/trust/tools/build-p1-vectors.mjs           # rewrite
node vectors/trust/tools/build-p1-vectors.mjs --check   # exit 1 if any file differs
\`\`\`
`

// ---------------------------------------------------------------------------
// Write or check
// ---------------------------------------------------------------------------
const outputs = Object.entries(files).map(([n, d]) => [join(TRUST, n), JSON.stringify(d, null, 2) + '\n'])
const readmePath = join(TRUST, 'README.md')
const curReadme = readFileSync(readmePath, 'utf8')
const mi = curReadme.indexOf(MARKER)
const headPart = mi >= 0 ? curReadme.slice(0, mi) : curReadme.replace(/\n*$/, '\n\n')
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
console.log(`cross-check: jcs ${xcheckLog.accepted_byte_identical}/${jcsCount} accepted vectors byte-identical with canonicalize@${XLIBS.canonicalize}; ${xcheckLog.rfc_literals_asserted} RFC literals; ${xcheckLog.rejected.length} rejects; ${cborLog.encodings_cross_checked} CBOR encodings vs cbor-x + cborg`)
if (CHECK) {
  if (drift) { console.error(`check FAILED: ${drift} file(s) differ`); process.exit(1) }
  console.log(`check OK: ${outputs.length} files match`)
}
