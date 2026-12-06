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

// NFC expectations come from String.prototype.normalize, so they are pinned to one Unicode
// version (TRUST-LAYER-P9; ward-sdk src/nfc.ts NFC_TESTED_UNICODE, quoxproof.nfc pins Python's
// unicodedata the same way). A host on any other version refuses to generate or check.
const NFC_UNICODE = '17.0'
assert(process.versions.unicode === NFC_UNICODE, `NFC expectations are generated on Unicode ${NFC_UNICODE}; this Node reports ${process.versions.unicode}`)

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

// Draft Addendum 2 rule 3: nesting depth is at most MAX_DEPTH for parse and
// canonicalise. Depth = number of enclosing arrays/objects, the container
// itself included: a scalar is 0, [] is 1, [[]] is 2.
const MAX_DEPTH = 128

/** RFC 8785. `producer: true` adds the P1 producer rules (NFC). */
function jcs(v, producer, depth = 0) {
  if (v !== null && typeof v === 'object' && depth + 1 > MAX_DEPTH) throw new Reject('DEPTH_EXCEEDED', `nesting deeper than ${MAX_DEPTH}`)
  if (v === null) return 'null'
  if (v === true) return 'true'
  if (v === false) return 'false'
  if (typeof v === 'number') {
    if (!Number.isFinite(v)) throw new Reject('NON_FINITE', `number ${v}`)
    if (Object.is(v, -0)) return '0'
    return String(v) // ECMA-262 Number::toString, which RFC 8785 3.2.2.3 adopts
  }
  if (typeof v === 'string') return jcsString(v, producer)
  if (Array.isArray(v)) return '[' + v.map((e) => jcs(e, producer, depth + 1)).join(',') + ']'
  if (typeof v === 'object') {
    const keys = Object.keys(v)
    for (const k of keys) jcsString(k, producer)
    keys.sort(utf16Compare)
    return '{' + keys.map((k) => jcsString(k, producer) + ':' + jcs(v[k], producer, depth + 1)).join(',') + '}'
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
  function value(depth = 0) {
    ws()
    const c = text[i]
    if ((c === '{' || c === '[') && depth + 1 > MAX_DEPTH) throw new Reject('DEPTH_EXCEEDED', `nesting deeper than ${MAX_DEPTH}`)
    if (c === '{') {
      i++; const o = Object.create(null); const seen = new Set(); ws()
      if (text[i] === '}') { i++; return o }
      for (;;) {
        ws(); if (text[i] !== '"') fail('expected key')
        const k = str()
        if (seen.has(k)) throw new Reject('DUPLICATE_KEY', `duplicate member name ${JSON.stringify(k)}`)
        seen.add(k); ws(); if (text[i++] !== ':') fail('expected :')
        o[k] = value(depth + 1); ws()
        if (text[i] === ',') { i++; continue }
        if (text[i] === '}') { i++; return o }
        fail('expected , or }')
      }
    }
    if (c === '[') {
      i++; const a = []; ws()
      if (text[i] === ']') { i++; return a }
      for (;;) {
        a.push(value(depth + 1)); ws()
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
    if (ks.length === 1 && ks[0] === '$nest') return nestValue(v.$nest)
    const o = Object.create(null)
    for (const k of ks) o[k] = untag(v[k])
    return o
  }
  return v
}
// {"$nest": {"depth": D, "container": "array" | "object", "leaf": <tagged>}}
// is the leaf wrapped in D containers ([x] or {"a": x}). It keeps deep values
// out of the vector files' own nesting, so a strict loader with the same
// depth cap can still read them.
function nestValue(spec) {
  let v = untag(spec.leaf)
  for (let d = 0; d < spec.depth; d++) {
    if (spec.container === 'array') v = [v]
    else { const o = Object.create(null); o.a = v; v = o }
  }
  return v
}
const nest = (depth, container, leaf = 0) => ({ $nest: { depth, container, leaf } })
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
  depth: [
    { name: 'parse_array_128', source: 'draft Addendum 2 rule 3: depth 128 accepted (parse)', input_json_text: '['.repeat(128) + ']'.repeat(128) },
    { name: 'parse_array_129', source: 'draft Addendum 2 rule 3: depth 129 rejected (parse)', input_json_text: '['.repeat(129) + ']'.repeat(129) },
    { name: 'parse_object_128', source: 'draft Addendum 2 rule 3: objects count like arrays', input_json_text: '{"a":'.repeat(128) + '0' + '}'.repeat(128) },
    { name: 'parse_object_129', source: 'draft Addendum 2 rule 3', input_json_text: '{"a":'.repeat(129) + '0' + '}'.repeat(129) },
    { name: 'parse_mixed_128', source: 'draft Addendum 2 rule 3: alternating objects and arrays', input_json_text: '{"a":['.repeat(64) + '0' + ']}'.repeat(64) },
    { name: 'parse_mixed_129', source: 'draft Addendum 2 rule 3', input_json_text: '[' + '{"a":['.repeat(64) + '0' + ']}'.repeat(64) + ']' },
    { name: 'parse_129_in_second_member', source: 'draft Addendum 2 rule 3: every branch counts, not only the first', input_json_text: '[0,' + '['.repeat(128) + ']'.repeat(128) + ']' },
    { name: 'canon_array_128', source: 'draft Addendum 2 rule 3: depth 128 accepted (canonicalise an in-memory value)', input: nest(128, 'array') },
    { name: 'canon_array_129', source: 'draft Addendum 2 rule 3: depth 129 rejected (canonicalise)', input: nest(129, 'array') },
    { name: 'canon_object_128', source: 'draft Addendum 2 rule 3 (canonicalise)', input: nest(128, 'object') },
    { name: 'canon_object_129', source: 'draft Addendum 2 rule 3 (canonicalise)', input: nest(129, 'object') },
    { name: 'canon_empty_leaf_129', source: 'draft Addendum 2 rule 3: an empty container is a level (128 arrays around [])', input: nest(128, 'array', []) },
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
      if (r.value === undefined && r.jcs.reject === 'DUPLICATE_KEY') theirs = 'n/a (parse-time rule; the package takes parsed values, which cannot hold a duplicate key)'
      else if (r.value === undefined) theirs = 'n/a (parse-time rule; the depth limit is the draft\'s own, RFC 8785 sets none)'
      else { try { theirs = `emits ${JSON.stringify(canonicalizePkg(r.value))}` } catch (e) { theirs = `throws: ${e.message}` } }
      xcheckLog.rejected.push({ name: `${group}/${c.name}`, ours: r.jcs.reject, canonicalize: theirs })
      // DEPTH_EXCEEDED is the draft's own limit (Addendum 2 rule 3); RFC 8785 sets none, so the package emits.
      if (r.value !== undefined && r.jcs.reject === 'DEPTH_EXCEEDED') assert(theirs.startsWith('emits'), `${group}/${c.name}: canonicalize ${theirs}`)
      else if (r.value !== undefined) assert(theirs.startsWith('throws'), `${group}/${c.name}: we reject ${r.jcs.reject} under pure JCS but canonicalize ${theirs}`)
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
    input_encoding: 'Exactly one of input (tagged JSON value) or input_json_text (JSON text to parse strictly, duplicate member names rejected). Tags: {"$f64": "<16 hex>"} is the IEEE 754 double with those big-endian bits; {"$utf16": [code units]} is that exact UTF-16 string; {"$nest": {"depth": D, "container": "array"|"object", "leaf": <tagged>}} is the leaf wrapped in D containers ([x] or {"a": x}).',
    result_shape: 'jcs: {output, utf8_hex} | {reject: CODE} is plain RFC 8785 (what a third-party verifier computes) with the draft depth limit (Addendum 2 rule 3). producer: {accept: true} | {reject: CODE} adds the P1 producer rules; when it accepts, the bytes are jcs.utf8_hex unchanged. Codes: DUPLICATE_KEY, NON_FINITE, LONE_SURROGATE, NON_NFC, DEPTH_EXCEEDED.',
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
const K = Object.fromEntries(['root', 'root-attacker', 'active', 'facts2', 'approval', 'retired', 'revoked', 'unlisted', 'tsa', 'tsa-untrusted', 'badid', 'frac', 'root-next'].map((n) => [n, testKey(n)]))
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
// Root rotation (KEYSET.md section 3): the new set is signed by the old root AND the new root, and a
// verifier requires a valid set signature by EVERY root it pins; signatures by unpinned keys are ignored.
const pinOf = (k) => ({ key_id: k.key_id, alg: 'Ed25519', public_key: k.public_key })
const PINNED_ROTATION = [pinOf(K.root), pinOf(K['root-next'])]
const KEYSET_ROTATION = signedKeyset(KS_BODY, [K.root, K['root-next']])
const KEYSET_ROTATION_FORGED = { ...KEYSET_ROTATION, set_signatures: [KEYSET_ROTATION.set_signatures[0], { ...KEYSET_ROTATION.set_signatures[1], sig: KEYSET_ROTATION.set_signatures[0].sig }] }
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

// Root rotation: every pinned root must sign the set (FND_01M94FSW3660KZSME43G4ZJ9K4).
const ROOT_ROTATION_CASES = [
  ['KEYSET_ROTATION_BOTH_ROOTS_SIGNED', 'rotation set signed by the old and the new root, both pinned', base({ keyset: KEYSET_ROTATION, pinned_roots: PINNED_ROTATION, artifact: rep({ key: K.active }) }), 'VALID'],
  ['KEYSET_ROTATION_OLD_ROOT_PINNED_ONLY', 'rotation set signed by both roots, only the old root pinned: the unpinned signature is ignored', base({ keyset: KEYSET_ROTATION, artifact: rep({ key: K.active }) }), 'VALID'],
  ['KEYSET_ROTATION_NEW_ROOT_PINNED_ONLY', 'rotation set signed by both roots, only the new root pinned (after the old root is unpinned)', base({ keyset: KEYSET_ROTATION, pinned_roots: [pinOf(K['root-next'])], artifact: rep({ key: K.active }) }), 'VALID'],
  ['KEYSET_SIG_ONE_ROOT_STRIPPED', 'two pinned roots, the new root signature stripped (only the old root signed)', base({ pinned_roots: PINNED_ROTATION, artifact: rep({ key: K.active }) }), 'KEYSET_SIGNATURE_INVALID'],
  ['KEYSET_SIG_FIRST_ROOT_STRIPPED', 'two pinned roots, the old root signature stripped (only the new root signed)', base({ keyset: signedKeyset(KS_BODY, [K['root-next']]), pinned_roots: PINNED_ROTATION, artifact: rep({ key: K.active }) }), 'KEYSET_SIGNATURE_INVALID'],
  ['KEYSET_SIG_PINNED_ROOT_INVALID', 'two pinned roots, the new root entry is present but its signature does not verify', base({ keyset: KEYSET_ROTATION_FORGED, pinned_roots: PINNED_ROTATION, artifact: rep({ key: K.active }) }), 'KEYSET_SIGNATURE_INVALID'],
]

// ---------------------------------------------------------------------------
// Draft Addendum 2 rules 1 and 2: strict times, required-null key fields
// ---------------------------------------------------------------------------
// The strict profile: YYYY-MM-DDTHH:MM:SS[.f{1,9}]Z, ASCII digits, uppercase T
// and Z, no offset, real calendar days (no rollover), hour 0..23, second 0..59.
// Used here only to assert each vector's times are (or are not) in profile.
const STRICT_TIME = /^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(\.[0-9]{1,9})?Z$/
function strictTimeOk(s) {
  const m = typeof s === 'string' && STRICT_TIME.exec(s)
  if (!m) return false
  const [y, mo, d, h, mi, se] = m.slice(1, 7).map(Number)
  if (mo < 1 || mo > 12) return false
  const leap = y % 4 === 0 && (y % 100 !== 0 || y % 400 === 0)
  const dim = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][mo - 1]
  return d >= 1 && d <= dim && h <= 23 && mi <= 59 && se <= 59
}
const BAD_TIMES = new Set()
const bad = (t) => { assert(!strictTimeOk(t), `${t} should be outside the strict profile`); BAD_TIMES.add(t); return t }

// A key set whose times carry fractions: issued_at with 3 digits, the frac key's window with 9.
const FRAC_NB = '2026-07-01T00:00:00.000000001Z'
const FRAC_NA = '2026-12-31T23:59:59.999999998Z'
const KEYSET_FRAC = signedKeyset({ ...KS_BODY, seq: 8, issued_at: '2026-11-21T00:00:00.123Z', keys: [...KEYS, keyEntry(K.frac, { purposes: ['report'], not_before: FRAC_NB, not_after: FRAC_NA })] }, [K.root])
const fracRep = (claimed_time) => base({ keyset: KEYSET_FRAC, artifact: rep({ key: K.frac, claimed_time }) })

// A root-signed key set with one mutation (so the only fault is the mutation).
function mutatedKeyset(mutate) {
  const body = structuredClone(KS_BODY)
  mutate(body)
  return signedKeyset(body, [K.root])
}
const ksBad = (name, description, mutate) => [name, description, base({ keyset: mutatedKeyset(mutate), artifact: rep({ key: K.active }) }), 'KEYSET_INVALID']
const artBad = (name, description, claimed_time) => [name, description, base({ artifact: rep({ key: K.active, claimed_time: bad(claimed_time) }) }), 'ARTIFACT_INVALID']
const withAlg = (inputs, alg) => ({ ...inputs, artifact: { ...inputs.artifact, alg } })

const TIME_CASES = [
  // valid fractions: 0 digits is every case above; 1, 3 and 9 here, in artifacts and in key sets
  ['TIME_FRACTION_1_DIGIT', 'claimed time with 1 fraction digit is in profile', base({ artifact: rep({ key: K.active, claimed_time: '2026-11-20T12:00:00.5Z' }) }), 'VALID'],
  ['TIME_FRACTION_3_DIGITS', 'claimed time with 3 fraction digits is in profile', base({ artifact: rep({ key: K.active, claimed_time: '2026-11-20T12:00:00.123Z' }) }), 'VALID'],
  ['TIME_FRACTION_9_DIGITS', 'claimed time with 9 fraction digits is in profile', base({ artifact: rep({ key: K.active, claimed_time: '2026-11-20T12:00:00.123456789Z' }) }), 'VALID'],
  ['TIME_FRACTION_KEYSET', 'key set with issued_at at 3 fraction digits and a key window at 9 is valid', base({ keyset: KEYSET_FRAC, artifact: rep({ key: K.active }) }), 'VALID'],
  ['TIME_FRACTION_AT_NOT_BEFORE', 'claimed time equal to a 9-digit not_before is inside the window', fracRep(FRAC_NB), 'VALID'],
  ['TIME_FRACTION_SUB_MS_BEFORE_NOT_BEFORE', 'claimed time 1 ns before not_before: outside (millisecond truncation would wrongly say inside)', fracRep('2026-07-01T00:00:00Z'), 'KEY_OUTSIDE_WINDOW'],
  ['TIME_FRACTION_SUB_MS_AFTER_NOT_AFTER', 'claimed time 1 ns after not_after: outside (millisecond truncation would wrongly say inside)', fracRep('2026-12-31T23:59:59.999999999Z'), 'KEY_OUTSIDE_WINDOW'],
  ['TIME_FRACTION_MIXED_PRECISION_INSIDE', 'claimed time at 7 digits (.9999999) before a 9-digit not_after (.999999998): compared at full precision, inside', fracRep('2026-12-31T23:59:59.9999999Z'), 'VALID'],
  // bad times in a key set: KEYSET_INVALID
  ksBad('KEYSET_TIME_OFFSET', 'issued_at with a +01:00 offset (only Z is in profile)', (b) => { b.issued_at = bad('2026-11-21T01:00:00+01:00') }),
  ksBad('KEYSET_TIME_LOWERCASE_Z', 'not_before ending in lowercase z', (b) => { b.keys[0].not_before = bad('2026-07-01T00:00:00z') }),
  ksBad('KEYSET_TIME_LOWERCASE_T', 'not_before with a lowercase t separator', (b) => { b.keys[0].not_before = bad('2026-07-01t00:00:00Z') }),
  ksBad('KEYSET_TIME_DAY_PAST_MONTH_END', 'not_before 2026-02-30 (V8 Date.parse rolls over to 2026-03-02; the profile rejects)', (b) => { b.keys[3].not_before = bad('2026-02-30T00:00:00Z') }),
  ksBad('KEYSET_TIME_FEB_29_NON_LEAP', 'not_before 2026-02-29 (2026 is not a leap year)', (b) => { b.keys[1].not_before = bad('2026-02-29T00:00:00Z') }),
  ksBad('KEYSET_TIME_HOUR_24', 'not_after 24:00:00 (V8 Date.parse reads the next midnight; the profile rejects)', (b) => { b.keys[3].not_after = bad('2026-06-30T24:00:00Z') }),
  ksBad('KEYSET_TIME_LEAP_SECOND', 'revoked_at with second 60', (b) => { b.keys[4].revoked_at = bad('2026-08-31T23:59:60Z') }),
  ksBad('KEYSET_TIME_MISSING_SECONDS', 'issued_at without seconds', (b) => { b.issued_at = bad('2026-11-21T00:00Z') }),
  ksBad('KEYSET_TIME_TEN_FRACTION_DIGITS', 'not_before with 10 fraction digits (at most 9)', (b) => { b.keys[0].not_before = bad('2026-07-01T00:00:00.0000000001Z') }),
  ksBad('KEYSET_TIME_NON_ASCII_DIGIT', 'issued_at whose first digit is U+0662 ARABIC-INDIC DIGIT TWO (only ASCII digits are in profile)', (b) => { b.issued_at = bad('٢026-11-21T00:00:00Z') }),
  // rule 2: optional key fields must be present (null when unset)
  ksBad('KEYSET_FIELD_ABSENT_NOT_AFTER', 'active key entry with not_after absent (must be present, null when unset)', (b) => { delete b.keys[0].not_after }),
  ksBad('KEYSET_FIELD_ABSENT_REVOKED_AT', 'active key entry with revoked_at absent (must be present, null when unset)', (b) => { delete b.keys[0].revoked_at }),
  ksBad('KEYSET_FIELD_ABSENT_REVOCATION_REASON', 'retired key entry with revocation_reason absent (must be present, null when unset)', (b) => { delete b.keys[3].revocation_reason }),
  // bad times in an artifact: ARTIFACT_INVALID
  artBad('ARTIFACT_TIME_OFFSET', 'claimed time with a +01:00 offset (the same instant as an in-window Z time)', '2026-11-20T13:00:00+01:00'),
  artBad('ARTIFACT_TIME_LOWERCASE_Z', 'claimed time ending in lowercase z', '2026-11-20T12:00:00z'),
  artBad('ARTIFACT_TIME_LOWERCASE_T', 'claimed time with a lowercase t separator', '2026-11-20t12:00:00Z'),
  artBad('ARTIFACT_TIME_DAY_PAST_MONTH_END', 'claimed time 2026-11-31 (V8 Date.parse rolls over to 2026-12-01, inside the window; the profile rejects)', '2026-11-31T12:00:00Z'),
  artBad('ARTIFACT_TIME_HOUR_24', 'claimed time 24:00:00', '2026-11-20T24:00:00Z'),
  artBad('ARTIFACT_TIME_LEAP_SECOND', 'claimed time with second 60', '2026-11-20T23:59:60Z'),
  artBad('ARTIFACT_TIME_MISSING_SECONDS', 'claimed time without seconds', '2026-11-20T12:00Z'),
  artBad('ARTIFACT_TIME_TEN_FRACTION_DIGITS', 'claimed time with 10 fraction digits', '2026-11-20T12:00:00.1234567890Z'),
  artBad('ARTIFACT_TIME_NON_ASCII_DIGIT', 'claimed time whose first digit is U+0662 ARABIC-INDIC DIGIT TWO', '٢026-11-20T12:00:00Z'),
  // rule order around ARTIFACT_INVALID (step 2 in the README rule order)
  ['UNSUPPORTED_ALG_BEFORE_ARTIFACT_INVALID', 'alg is checked first: a non-Ed25519 alg with a bad claimed time is UNSUPPORTED_ALG', withAlg(base({ artifact: rep({ key: K.active, claimed_time: bad('2026-11-20T24:00:00Z') }) }), 'ES256'), 'UNSUPPORTED_ALG'],
  ['ARTIFACT_INVALID_NO_KEYSET', 'the claimed time is checked before the no-key-set path: embedded key, no key set, bad time', base({ keyset: null, artifact: rep({ key: K.active, embedded: K.active, claimed_time: bad('2026-11-20T24:00:00Z') }) }), 'ARTIFACT_INVALID'],
  ['ARTIFACT_INVALID_BEFORE_KEYSET', 'the claimed time is checked before the key set: tampered set and a bad time', base({ keyset: KEYSET_TAMPERED, artifact: rep({ key: K.active, claimed_time: bad('2026-11-20T12:00Z') }) }), 'ARTIFACT_INVALID'],
  ['ARTIFACT_INVALID_WITH_GOOD_TIME_PROOF', 'a good time proof does not excuse a bad claimed time', base({ artifact: rep({ key: K.retired, claimed_time: bad('2026-02-30T00:00:00Z'), time_proof: timeProof(K.tsa, MSG_BYTES, '2026-03-01T00:00:03Z') }) }), 'ARTIFACT_INVALID'],
  // a time proof whose time is out of profile is a bad proof: ignored with TIME_PROOF_INVALID
  ['TIME_PROOF_TIME_DAY_PAST_MONTH_END', 'retired key, trusted proof with time 2026-02-30 (V8 would corroborate 2026-03-02): proof ignored', base({ artifact: rep({ key: K.retired, claimed_time: '2026-03-01T00:00:00Z', time_proof: timeProof(K.tsa, MSG_BYTES, bad('2026-02-30T00:00:00Z')) }) }), 'VALID', [], ['TIME_PROOF_INVALID', 'TIME_UNCORROBORATED']],
  ['TIME_PROOF_TIME_HOUR_24', 'revoked key, trusted proof at 2026-08-01T24:00:00Z (V8 would read 2026-08-02, before revoked_at): proof ignored, so revoked', base({ artifact: rep({ key: K.revoked, claimed_time: '2026-08-01T00:00:00Z', time_proof: timeProof(K.tsa, MSG_BYTES, bad('2026-08-01T24:00:00Z')) }) }), 'KEY_REVOKED', [], ['TIME_PROOF_INVALID']],
]
KEYSET_CASES.push(...TIME_CASES)

// ---------------------------------------------------------------------------
// CBOR (RFC 8949) encoder for the fixed COSE shapes, deterministic encoding
// ---------------------------------------------------------------------------
class Tagged { constructor(tag, value) { this.tag = tag; this.value = value } }
// A CBOR text string (major 3) carrying these exact bytes, valid UTF-8 or not.
class RawText { constructor(bytes) { this.bytes = Buffer.from(bytes) } }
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
  if (v instanceof RawText) return Buffer.concat([head(3, v.bytes.length), v.bytes])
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
const rawTexts = (v) => v instanceof RawText ? [v] : v instanceof Tagged ? rawTexts(v.value) : Array.isArray(v) ? v.flatMap(rawTexts) : v instanceof Map ? [...v].flatMap(([k, val]) => [...rawTexts(k), ...rawTexts(val)]) : []
const fatalUtf8 = (b) => { try { new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(b); return true } catch { return false } }
function crossCheckCbor(name, value, bytes) {
  // Invalid UTF-8 text (draft Addendum 2 rule 4): neither library can encode it
  // and both decode it leniently, so assert exactly that, plus that a fatal
  // WHATWG decoder refuses each such string.
  const raws = rawTexts(value)
  if (raws.length) {
    for (const r of raws) assert(!fatalUtf8(r.bytes), `${name}: RawText ${r.bytes.toString('hex')} is valid UTF-8`)
    new cborx.Decoder({ mapsAsObjects: false, useRecords: false }).decode(bytes)
    const tg = []
    tg[18] = (inner) => new Tagged(18, inner)
    cborg.decode(bytes, { useMaps: true, tags: tg, strict: true })
    cborLog.invalid_utf8_lenient++
    return false
  }
  // (3) byte-compare with cbor-x and decode with two libraries
  const x = Buffer.from(xEncoder.encode(toX(value)))
  assert(x.equals(bytes), `${name}: cbor-x encodes ${x.toString('hex')}, ours ${bytes.toString('hex')}`)
  const intent = JSON.stringify(norm(toX(value)))
  const dx = new cborx.Decoder({ mapsAsObjects: false, useRecords: false }).decode(bytes)
  assert(JSON.stringify(norm(dx)) === intent, `${name}: cbor-x decode differs`)
  const tags = []
  tags[18] = (inner) => new Tagged(18, inner)
  const dg = cborg.decode(bytes, { useMaps: true, tags, strict: true })
  const dgs = JSON.stringify(norm(dg))
  if (dgs !== intent) {
    // cborg drops a leading U+FEFF from text strings; that is the fork draft
    // Addendum 2 rule 4 pins (KEEP it). Allow exactly that difference, count it.
    // A stripped label can collide with another; cborg then keeps the last value (Map.set).
    const stripBom = (v) => typeof v === 'string' ? v.replace(/^\uFEFF/, '') : Array.isArray(v) ? v.map(stripBom) : v instanceof Map ? new Map([...v].map(([k, val]) => [stripBom(k), stripBom(val)])) : v instanceof cborx.Tag ? new cborx.Tag(stripBom(v.value), v.tag) : v
    assert(intent.includes('"\uFEFF') && dgs === JSON.stringify(norm(stripBom(toX(value)))), `${name}: cborg decode differs`)
    cborLog.cborg_bom_stripped++
  }
  return true
}
const cborLog = { encodings_cross_checked: 0, cborg_bom_stripped: 0, invalid_utf8_lenient: 0 }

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
  if (v instanceof RawText) return `text(h'${v.bytes.toString('hex')}')`
  if (typeof v === 'string') return JSON.stringify(v).replace(/\uFEFF/g, '\\ufeff')
  if (Array.isArray(v)) return `[${v.map(diag).join(', ')}]`
  if (v instanceof Map) return `{${[...v].map(([k, val]) => `${diag(k)}: ${diag(val)}`).join(', ')}}`
  return JSON.stringify(v)
}
const coseDiag = (prot, unprot, payload, sig) => `18([<< ${diag(prot)} >>, ${diag(unprot)}, h'${payload.toString('hex')}', h'${Buffer.from(sig).toString('hex')}'])`

const envCtx = { keyset: KEYSET, pinned_roots: PINNED_ROOTS, last_seen_seq: null, trusted_time_authorities: TRUSTED_TSA, purpose: 'report', claimed_time: MESSAGE.issued_at }
// Protected header {1: -8, 3: content type, 4: active kid, "canon": "jcs-rfc8785"} with entries set or added.
function protWith(entries, withCanon = true) {
  const m = protectedMap({ kid: K.active.key_id })
  if (!withCanon) m.delete('canon')
  for (const [k, v] of entries) m.set(k, v)
  return m
}
function coseCase(name, description, o, code) {
  const prot = o.prot ?? protectedMap({ kid: K.active.key_id })
  const unprot = o.unprot ?? new Map()
  const payload = o.payload ?? MSG_BYTES
  const { bytes, sig } = coseSign1({ prot, unprot, payload, signer: o.signer ?? K.active, sigOverride: o.sigFrom ? coseSign1({ prot: o.sigFrom, payload, signer: K.active }).sig : undefined })
  const ctx = o.claimed_time ? { ...envCtx, claimed_time: o.claimed_time } : envCtx
  return { name, description, inputs: { ...ctx, envelope: { form: 'cose_sign1', cose_hex: bytes.toString('hex'), diagnostic: coseDiag(prot, unprot, payload, sig) } }, expected_result_code: code, expected_notes: [], expected_warnings: [] }
}
function jsonCase(name, description, message, signature, code, extra = {}) {
  return { name, description, inputs: { ...envCtx, ...extra, envelope: { form: 'json', json: { message, signature } } }, expected_result_code: code, expected_notes: [], expected_warnings: [] }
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
  // draft Addendum 2 rule 4: COSE text strings decode strictly; a leading U+FEFF is KEPT.
  // Each BOM case is built so a BOM-stripping decoder gets a different result.
  coseCase('COSE_BOM_CANON_VALUE', 'protected "canon" is U+FEFF + "jcs-rfc8785": kept, it is not the profile id (a BOM-stripping decoder would wrongly say VALID)', { prot: protWith([['canon', '\uFEFFjcs-rfc8785']]) }, 'CANON_UNKNOWN'),
  coseCase('COSE_BOM_CANON_LABEL', 'the only canon label is U+FEFF + "canon": kept, so "canon" is absent (a BOM-stripping decoder would wrongly say VALID)', { prot: protWith([['\uFEFFcanon', 'jcs-rfc8785']], false) }, 'CANON_UNKNOWN'),
  coseCase('COSE_BOM_LABEL_BESIDE_CANON', 'protected carries "canon": "jcs-rfc8785" and a distinct label U+FEFF + "canon": kept, two different labels, VALID (a BOM-stripping decoder sees a duplicate label)', { prot: protWith([['canon', 'jcs-rfc8785'], ['\uFEFFcanon', 'x-unknown-profile']]) }, 'VALID'),
  coseCase('COSE_TEXT_INVALID_UTF8_PROTECTED', 'protected content type (3) text ends in byte 0xff: invalid UTF-8 is COSE_MALFORMED (a lenient decoder would say VALID)', { prot: protWith([[3, new RawText(Buffer.concat([Buffer.from(CONTENT_TYPE, 'utf8'), Buffer.from([0xff])]))]]) }, 'COSE_MALFORMED'),
  coseCase('COSE_TEXT_OVERLONG_CANON', 'protected "canon" value carries the overlong encoding c0 af: invalid UTF-8 is COSE_MALFORMED (a lenient decoder would say CANON_UNKNOWN)', { prot: protWith([['canon', new RawText(Buffer.concat([Buffer.from('jcs-rfc8785', 'utf8'), Buffer.from([0xc0, 0xaf])]))]]) }, 'COSE_MALFORMED'),
  coseCase('COSE_TEXT_ENCODED_SURROGATE_UNPROTECTED', 'unprotected map label is a text string holding the encoded surrogate ed a0 80: invalid UTF-8 is COSE_MALFORMED (a lenient decoder would say VALID)', { unprot: new Map([[new RawText([0xed, 0xa0, 0x80]), 0]]) }, 'COSE_MALFORMED'),
  // draft Addendum 2 rule 3: payload nesting depth
  coseCase('COSE_PAYLOAD_DEPTH_128', 'payload nested 128 deep is its own JCS form: VALID', { payload: Buffer.from('['.repeat(128) + ']'.repeat(128), 'utf8') }, 'VALID'),
  coseCase('COSE_PAYLOAD_DEPTH_129', 'validly signed payload nested 129 deep: refused at parse, CANON_MISMATCH', { payload: Buffer.from('['.repeat(129) + ']'.repeat(129), 'utf8') }, 'CANON_MISMATCH'),
  // draft Addendum 2 rule 1: the claimed time is an artifact time
  jsonCase('JSON_CLAIMED_TIME_INVALID', 'JSON form, valid signature, claimed time 24:00:00', MESSAGE, jsonSig(K.active), 'ARTIFACT_INVALID', { claimed_time: bad('2026-11-20T24:00:00Z') }),
  coseCase('COSE_CLAIMED_TIME_INVALID', 'COSE_Sign1, valid signature, claimed time with a +00:00 offset', { claimed_time: bad('2026-11-20T12:00:00+00:00') }, 'ARTIFACT_INVALID'),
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
files['keyset/root-rotation-cases.json'] = {
  description: 'Root rotation (KEYSET.md section 3 and section 5 step 4): a set_signatures entry by EVERY pinned root must verify over jcs-rfc8785(set minus set_signatures), else KEYSET_SIGNATURE_INVALID; signatures by keys that are not pinned are ignored. Same vector shape and rule engine as keyset/cases.json.',
  vectors: ROOT_ROTATION_CASES.map(caseObj),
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
for (const v of [...files['keyset/cases.json'].vectors, ...files['keyset/root-rotation-cases.json'].vectors]) {
  const a = v.inputs.artifact
  if (a.signed_bytes_source.kind === 'jcs-rfc8785') assert(hex(jcs(a.signed_bytes_source.message, true)) === a.signed_bytes_hex, `${v.name}: signed bytes source`)
  if (a.signed_bytes_source.kind === 'ward-tip') assert(hex(a.signed_bytes_source.tip_chain_hash) === a.signed_bytes_hex, `${v.name}: tip bytes`)
}
// Every time in the keyset and envelope vectors is in the strict profile
// (draft Addendum 2 rule 1) unless it was deliberately made bad().
{
  const times = []
  const ksTimes = (ks) => { if (ks) { times.push(ks.issued_at); for (const k of ks.keys) times.push(k.not_before, k.not_after, k.revoked_at) } }
  for (const v of [...files['keyset/cases.json'].vectors, ...files['keyset/root-rotation-cases.json'].vectors]) {
    ksTimes(v.inputs.keyset)
    times.push(v.inputs.artifact.claimed_time, v.inputs.artifact.time_proof?.statement?.time)
  }
  for (const v of ENVELOPE_CASES) { ksTimes(v.inputs.keyset); times.push(v.inputs.claimed_time) }
  for (const t of times.filter((x) => x != null)) assert(strictTimeOk(t) || BAD_TIMES.has(t), `time ${t} is outside the strict profile but not marked bad`)
  // and the bad ones really are used
  for (const t of BAD_TIMES) assert(times.includes(t), `bad time ${t} unused`)
}
for (const ks of [KEYSET, KEYSET_ATTACKER, KEYSET_BADID, KEYSET_FRAC]) {
  const { set_signatures, ...body } = ks
  const signer = Object.values(K).find((k) => k.key_id === set_signatures[0].key_id)
  assert(edVerify(null, Buffer.from(jcs(body, true)), createPublicKey(signer.priv), Buffer.from(set_signatures[0].sig, 'base64url')), 'keyset self-signature')
}
{ // the rotation set really carries a valid signature by each root, and the forged entry really fails
  const { set_signatures, ...body } = KEYSET_ROTATION
  const bytes = Buffer.from(jcs(body, true))
  for (const [i, k] of [K.root, K['root-next']].entries()) {
    assert(set_signatures[i].key_id === k.key_id && edVerify(null, bytes, createPublicKey(k.priv), Buffer.from(set_signatures[i].sig, 'base64url')), `rotation set signature by ${k.name}`)
  }
  const forged = KEYSET_ROTATION_FORGED.set_signatures[1]
  assert(forged.key_id === K['root-next'].key_id && !edVerify(null, bytes, createPublicKey(K['root-next'].priv), Buffer.from(forged.sig, 'base64url')), 'forged rotation entry must not verify')
}

// ---------------------------------------------------------------------------
// README section
// ---------------------------------------------------------------------------
const MARKER = '<!-- P1 vectors: everything below this line is GENERATED by tools/build-p1-vectors.mjs -->'
const count = (f) => files[f].vectors.length
const jcsCount = Object.keys(jcsFiles).reduce((n, f) => n + count(f), 0)
const allCodes = [...new Set([...files['keyset/cases.json'].vectors, ...files['keyset/root-rotation-cases.json'].vectors, ...ENVELOPE_CASES].map((v) => v.expected_result_code))].sort()
const readmeSection = `${MARKER}

## P1 vectors: canon/jcs, keyset, envelope

Built by \`tools/build-p1-vectors.mjs\` (deterministic; \`--check\` exits 1 on drift). Cross-check
libraries are tools only, pinned in \`tools/xcheck/package.json\` (\`npm ci\` there first).

| Group | File | Vectors |
|---|---|---|
${Object.keys(jcsFiles).map((f) => `| canon/jcs | \`${f}\` | ${count(f)} |`).join('\n')}
| keyset | \`keyset/cases.json\` | ${count('keyset/cases.json')} |
| keyset | \`keyset/root-rotation-cases.json\` | ${count('keyset/root-rotation-cases.json')} |
| envelope | \`envelope/cases.json\` | ${count('envelope/cases.json')} |

Also: \`keyset/test-keys.json\` (seeds, public keys, key_ids) and \`keyset/keyset-valid.json\` (the
signed key set plus its exact signed bytes).

### Independent cross-checks (run on every generate and --check)

- canon/jcs: ${xcheckLog.accepted_byte_identical} of ${jcsCount} vectors are accepted under plain RFC 8785; all ${xcheckLog.accepted_byte_identical} are byte-identical with \`canonicalize@${XLIBS.canonicalize}\` (Samuel Erdtman, RFC 8785 co-author). ${xcheckLog.rfc_literals_asserted} expectations are also asserted against literal text copied from RFC 8785 (Appendix B table, 3.2.3 output, 3.2.4 UTF-8 hex, 3.2.3 sort order). Rejected vectors and what the package does with them:
${xcheckLog.rejected.map((r) => `  - \`${r.name}\`: ours ${r.ours}; canonicalize ${r.canonicalize}`).join('\n')}
- canon/jcs depth: the 128 limit is the draft's own (Addendum 2 rule 3); RFC 8785 sets none, so \`canonicalize\` emits the in-memory depth-129 values that we reject (asserted).
- envelope: ${cborLog.encodings_cross_checked} CBOR encodings (protected headers, Sig_structures, COSE_Sign1) are byte-identical with \`cbor-x@${XLIBS['cbor-x']}\` and decode to the intended structure with both \`cbor-x\` and \`cborg@${XLIBS.cborg}\` (strict mode). Two observed library behaviours are asserted, not hidden:
  - \`cborg\` drops a leading U+FEFF from text strings (\`cbor-x\` keeps it). Rule 4 pins KEEP; the ${cborLog.cborg_bom_stripped} encodings where \`cborg\` differs are asserted to differ by exactly that (a stripped label that collides keeps the last value).
  - Neither library rejects invalid UTF-8 in a text string (both substitute U+FFFD). The ${cborLog.invalid_utf8_lenient} encodings carrying one are asserted to decode leniently in both and to be refused by a fatal WHATWG \`TextDecoder\`; they are not byte-compared (neither library can encode them).
- keys: Ed25519 seed derivation and signing are checked against RFC 8032 section 7.1 TEST 1 first.

### canon/jcs format

\`{ profile: "jcs-rfc8785", group, independent_check, input_encoding, result_shape, vectors: [{name, source, input | input_json_text, jcs, producer}] }\`

- \`input\` is tagged JSON: \`{"$f64": "<16 hex>"}\` is the IEEE 754 double with those big-endian bits; \`{"$utf16": [units]}\` is that exact UTF-16 string; \`{"$nest": {"depth": D, "container": "array"|"object", "leaf": <tagged>}}\` is the leaf wrapped in D containers (\`[x]\` or \`{"a": x}\`), so a deep value does not deepen the vector file itself. \`input_json_text\` is parsed strictly (duplicate member names rejected).
- \`jcs\` is what plain RFC 8785 produces: \`{output, utf8_hex}\` or \`{reject: CODE}\`. A third-party JCS verifier must match it.
- \`producer\` adds the draft section 1 producer rules (reject non-NFC strings and member names): \`{accept: true}\` (bytes unchanged) or \`{reject: CODE}\`.
- Codes: \`DUPLICATE_KEY\`, \`NON_FINITE\`, \`LONE_SURROGATE\`, \`NON_NFC\`, \`DEPTH_EXCEEDED\`.
- Depth (draft Addendum 2 rule 3): parse and canonicalise both refuse nesting deeper than 128 with \`DEPTH_EXCEEDED\`, in plain JCS too. Depth counts enclosing arrays and objects, the container itself included: a scalar is 0, \`[]\` is 1, \`[[]]\` is 2.
- Note: the RFC 8785 section 3.2.3 sort sample contains U+FB33, which is not NFC, so our producers refuse it even though plain JCS accepts it. Verifiers compute plain JCS; producers refuse.

### keyset and envelope format

Each vector is \`{name, description, inputs, expected_result_code, expected_notes, expected_warnings}\`.

- keyset \`inputs\`: \`{keyset | null, pinned_roots, last_seen_seq | null, trusted_time_authorities, artifact}\`; \`artifact\` is \`{alg, key_id, purpose, sig, signed_bytes_hex, signed_bytes_source, claimed_time, embedded_public_key?, time_proof?}\`. Keys and signatures are base64url without padding. Times follow the strict profile below.
- envelope \`inputs\`: the same context plus \`purpose\`, \`claimed_time\` and \`envelope\`: \`{form: "json", json: {message, signature: {canon, alg, key_id, sig}}}\` or \`{form: "cose_sign1", cose_hex, diagnostic}\`.
- Time proofs here are \`test-time-statement-v0\` (a test TSA key signs jcs({digest_alg, digest: sha256(signed bytes), time})). This is a P1 STAND-IN: real RFC 3161 TSR vectors come in P4, and log inclusion proofs in P6.
- All keys are TEST ONLY (fixed public seeds, see \`keyset/test-keys.json\`). Never production.

### Pinned rules (draft Addendum 2)

- Times (\`issued_at\`, \`not_before\`, \`not_after\`, \`revoked_at\`, the artifact's claimed time, a time proof's time): exactly \`YYYY-MM-DDTHH:MM:SS[.f{1,9}]Z\`, ASCII digits, uppercase \`T\` and \`Z\`, no other offset, a real calendar day (no rollover; leap years per the Gregorian rule), hour 00 to 23, second 00 to 59. Times are compared at the full given precision (nanoseconds; never truncated to milliseconds). A bad time in a key set is \`KEYSET_INVALID\`; a bad claimed time is \`ARTIFACT_INVALID\`; a time proof whose time is out of profile is a bad proof (ignored, \`TIME_PROOF_INVALID\`).
- Key entry fields \`not_after\`, \`revoked_at\` and \`revocation_reason\` must be present, \`null\` when unset; absent is \`KEYSET_INVALID\`.
- JSON nesting depth at most 128 for parse and canonicalise (see canon/jcs format).
- CBOR text strings in COSE decode strictly: invalid UTF-8 (including overlong forms and encoded surrogates) is \`COSE_MALFORMED\`, wherever the string sits (protected or unprotected, label or value). A leading U+FEFF is an ordinary character, kept, never stripped (a WHATWG decoder needs \`fatal: true, ignoreBOM: true\`).
- NFC is a producer rule only (signing); verifiers follow plain JCS bytes.

### Rule order (the first failing rule names the result)

Key set path (draft section 4):

1. \`alg\` must be \`Ed25519\`, else \`UNSUPPORTED_ALG\`.
2. The claimed time must be in the strict time profile, else \`ARTIFACT_INVALID\` (before any key set work, with or without a key set or time proof).
3. No key set: with an embedded key, verify with it: \`INTEGRITY_ONLY\` if it verifies, else \`SIGNATURE_INVALID\`. Without one: \`UNKNOWN_KEY\`.
4. Key set (structure first, including every time and required-null field: \`KEYSET_INVALID\`): a \`set_signatures\` entry by EVERY pinned root must verify over jcs(set minus set_signatures) (the root re-derives to its key_id), else \`KEYSET_SIGNATURE_INVALID\`; signatures by keys that are not pinned are ignored, and no pinned root at all is \`KEYSET_SIGNATURE_INVALID\` (a malformed set is \`KEYSET_INVALID\`). \`seq < last_seen_seq\` is \`KEYSET_ROLLBACK\` (equal is fine).
5. Entries whose \`key_id\` equals the artifact's: none is \`UNKNOWN_KEY\`; if none of them re-derives to that key_id from its public key, \`KEY_ID_MISMATCH\`. Each re-deriving candidate is evaluated (steps 6 to 11); the first VALID wins, else the first candidate's result.
6. Purpose not listed: \`KEY_PURPOSE\`.
7. Embedded key not byte-equal to the resolved key: \`EMBEDDED_KEY_MISMATCH\`.
8. Signature over the signed bytes: \`SIGNATURE_INVALID\`.
9. Time proof, if present: trusted TSA, signature verifies, digest equals sha256(signed bytes). A proof that fails any of these is ignored with warning \`TIME_PROOF_INVALID\`. A good proof's time is the corroborated time.
10. Revoked key: VALID with note \`SIGNED_BEFORE_REVOCATION\` only if the corroborated time is before \`revoked_at\`; otherwise \`KEY_REVOKED\`. The claimed time never counts.
11. Window: T = corroborated time, else claimed time. \`T < not_before\` or \`T > not_after\` is \`KEY_OUTSIDE_WINDOW\`. A retired key with no corroborated time is VALID with warning \`TIME_UNCORROBORATED\`.

Envelope path, before the rules above:

- JSON: \`signature.canon\` must be \`jcs-rfc8785\` (else \`CANON_UNKNOWN\`); signed bytes = jcs(message).
- COSE_Sign1: must decode as tag 18 with four elements, every text string strict UTF-8 (else \`COSE_MALFORMED\`). Protected \`1\` must be \`-8\` (else \`UNSUPPORTED_ALG\`); protected \`4\` (kid, 8 bytes) is required and the unprotected map must not carry \`1\` or \`4\` (else \`COSE_HEADER_INVALID\`); protected \`"canon"\` must be \`jcs-rfc8785\` (else \`CANON_UNKNOWN\`); the payload must equal jcs(parse(payload)) (else \`CANON_MISMATCH\`). Signed bytes = the Sig_structure; key_id = hex(kid).

Result codes used by these vectors: ${allCodes.map((c) => `\`${c}\``).join(', ')}. \`KEY_OUTSIDE_WINDOW\`, \`KEYSET_SIGNATURE_INVALID\`, \`KEYSET_ROLLBACK\`, \`KEYSET_INVALID\`, \`KEY_ID_MISMATCH\`, \`SIGNATURE_INVALID\`, \`UNSUPPORTED_ALG\`, \`COSE_HEADER_INVALID\`, \`COSE_MALFORMED\`, \`CANON_UNKNOWN\` and \`CANON_MISMATCH\` are named here for rules the draft states without a code; they go into the spec text with these names.

### Verifiers

Every verifier must pass and fail every vector here identically (draft section 7 exit).

| Language | Implementation | Vectors read from | Run |
|---|---|---|---|
| TypeScript | ward-sdk (\`src/jcs.ts\`, \`keyset.ts\`, \`verify-artifact.ts\`, \`cose.ts\`) | copy in \`conformance/fixtures/trust/\` (\`node conformance/sync-trust-vectors.mjs --check\`) | \`npx vitest run conformance/trust-vectors.test.ts\` |
| Python | quoxproof (\`src/quoxproof/jcs.py\`, \`keyset.py\`, \`verify_artifact.py\`, \`cose.py\`, \`wardcanon.py\`, \`chain.py\`) | copy in \`tests/fixtures/trust/\` (\`python scripts/sync_trust_vectors.py\`) | \`pytest tests/test_trust_vectors.py\` |
| Go | this repo, \`verifiers/go\` (packages \`jcs\`, \`keyset\`, \`verify\`, \`cose\`, \`wardcanon\`, \`chain\`; CLI \`cmd/ward-verify-go\`, \`ward-verify-go chain\` for whole chains), standard library only | in place (\`../../vectors/trust\`) | \`cd verifiers/go && make test\` |
| Rust | pending (TRUST-LAYER P9) | | |

The Go verifier computes plain RFC 8785 only: it does not implement the producer NON_NFC rule (no
Unicode normalisation in the Go standard library), so for the NON_NFC producer vectors it asserts the
plain \`jcs\` expectation. It implements \`ward-pipe-v0.1\` and \`ward-canon-1\` (P9, below) and recomputes every
recorded legacy chain hash from its inputs; it does not implement \`quox-sortkeys-v1\`.

### Regenerate / check

\`sh vectors/trust/tools/check-all.sh\` runs this check, the legacy check and (where Go is installed) the
Go verifier tests in one go; see "Run every check" above. By hand:

\`\`\`
npm ci --prefix vectors/trust/tools/xcheck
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
// The section from the P9 marker on belongs to build-chain-vectors.mjs; keep it.
const P9_MARKER = '<!-- P9 vectors: everything below this line is GENERATED by tools/build-chain-vectors.mjs -->'
const p9Tail = curReadme.includes(P9_MARKER) ? '\n' + curReadme.slice(curReadme.indexOf(P9_MARKER)) : ''
outputs.push([readmePath, headPart + readmeSection + p9Tail])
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
