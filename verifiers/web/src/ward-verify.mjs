// WARD web verifier: the verification module (TRUST-LAYER P8).
//
// One ES module with no imports and no network access. The built HTML page
// (verifiers/web/ward-verify.html) inlines this file byte for byte, and the
// Node conformance runner (verifiers/web/test) imports this same file, so the
// code a reader runs in the browser is the code the vectors were run against.
//
// It is a port of the reference verifiers, not a new rule set:
//   - jcs-rfc8785 parse and canonicalise: verifiers/go/jcs
//   - ward-canon-1: ward-sdk src/crypto.ts with the NFC model of src/nfc.ts
//     (NFC decided with String.prototype.normalize when every code point is
//     assigned in this engine's Unicode data, else NFC_UNVERIFIABLE)
//   - chain walk: ward-sdk src/verify.ts verifyChain (as verifiers/go/chain),
//     plus the Go verifier's key set route for tip signatures
//   - key sets and the artifact rule engine: verifiers/go/keyset, verify (KEYSET.md)
//   - COSE_Sign1: verifiers/go/cose
// Result codes are exactly the ones in KEYSET.md section 7 and VERIFICATION.md.
//
// Crypto is WebCrypto only (crypto.subtle): SHA-256 and Ed25519. When the
// engine has no Ed25519, every signature check throws ED25519_UNAVAILABLE
// instead of answering, so a missing feature is never reported as a bad
// signature.

export const VERIFIER_ID = 'ward-web-verify/1';

// ---------------------------------------------------------------------------
// Errors and the JSON value model
// ---------------------------------------------------------------------------

export class WardError extends Error {
  constructor(code, message) {
    super(code + ': ' + message);
    this.code = code;
  }
}

function fail(code, message) {
  throw new WardError(code, message);
}

// Parsed objects are null-prototype objects (a "__proto__" member is data),
// with their member names in document order under a hidden symbol.
const KEYS = Symbol('ward.documentOrder');

export function newObject() {
  const o = Object.create(null);
  Object.defineProperty(o, KEYS, { value: [], enumerable: false });
  return o;
}

export function setMember(o, k, v) {
  Object.defineProperty(o, k, { value: v, enumerable: true, writable: true, configurable: true });
  o[KEYS].push(k);
}

export function isObject(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v) && !(v instanceof Uint8Array);
}

function has(o, k) {
  return isObject(o) && Object.prototype.hasOwnProperty.call(o, k);
}

function get(o, k) {
  return has(o, k) ? o[k] : undefined;
}

function keysOf(o) {
  return o[KEYS] ? o[KEYS].slice() : Object.keys(o);
}

function without(o, name) {
  const out = newObject();
  for (const k of keysOf(o)) if (k !== name) setMember(out, k, o[k]);
  return out;
}

function str(v) {
  return typeof v === 'string' ? v : '';
}

// ---------------------------------------------------------------------------
// Bytes, hex, base64
// ---------------------------------------------------------------------------

const enc = new TextEncoder();

export function utf8(s) {
  return enc.encode(s);
}

export function decodeUtf8Strict(bytes) {
  try {
    return { ok: true, text: new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes) };
  } catch {
    return { ok: false, text: '' };
  }
}

export function toHex(bytes) {
  let s = '';
  for (const b of bytes) s += b.toString(16).padStart(2, '0');
  return s;
}

export function fromHex(h) {
  if (typeof h !== 'string' || h.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(h)) return null;
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.slice(2 * i, 2 * i + 2), 16);
  return out;
}

function bytesEqual(a, b) {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

function compareBytes(a, b) {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) if (a[i] !== b[i]) return a[i] - b[i];
  return a.length - b.length;
}

const B64STD = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
const B64URL = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';

function b64encode(bytes, alphabet, pad) {
  let out = '';
  let i = 0;
  for (; i + 2 < bytes.length; i += 3) {
    const n = (bytes[i] << 16) | (bytes[i + 1] << 8) | bytes[i + 2];
    out += alphabet[n >> 18] + alphabet[(n >> 12) & 63] + alphabet[(n >> 6) & 63] + alphabet[n & 63];
  }
  const rest = bytes.length - i;
  if (rest === 1) {
    const n = bytes[i] << 16;
    out += alphabet[n >> 18] + alphabet[(n >> 12) & 63] + (pad ? '==' : '');
  } else if (rest === 2) {
    const n = (bytes[i] << 16) | (bytes[i + 1] << 8);
    out += alphabet[n >> 18] + alphabet[(n >> 12) & 63] + alphabet[(n >> 6) & 63] + (pad ? '=' : '');
  }
  return out;
}

export function b64urlEncode(bytes) {
  return b64encode(bytes, B64URL, false);
}

// Decodes unpadded base64 in `alphabet`; trailing bits must be zero (Go Strict()).
function b64decodeStrict(s, alphabet) {
  if (s.length % 4 === 1) return null;
  const out = [];
  let acc = 0;
  let bits = 0;
  for (let i = 0; i < s.length; i++) {
    const v = alphabet.indexOf(s[i]);
    if (v < 0) return null;
    acc = (acc << 6) | v;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out.push((acc >> bits) & 0xff);
      acc &= (1 << bits) - 1;
    }
  }
  if (acc !== 0) return null;
  return Uint8Array.from(out);
}

// Strict base64url without padding (Go keyset.DecodeBase64URL).
export function decodeBase64Url(s) {
  if (typeof s !== 'string' || !/^[A-Za-z0-9_-]*$/.test(s)) return null;
  return b64decodeStrict(s, B64URL);
}

// Strict standard base64 with padding (Go base64.StdEncoding.Strict()); CR and LF are ignored.
function decodeBase64StdStrict(s) {
  const t = s.replace(/[\r\n]/g, '');
  if (t.length % 4 !== 0) return null;
  const m = /^([A-Za-z0-9+/]*)(={0,2})$/.exec(t);
  if (!m) return null;
  const body = m[1];
  const padLen = m[2].length;
  if (padLen > 0 && (body.length + padLen) % 4 !== 0) return null;
  if (padLen === 0 && body.length % 4 !== 0) return null;
  if (padLen === 1 && body.length % 4 !== 3) return null;
  if (padLen === 2 && body.length % 4 !== 2) return null;
  return b64decodeStrict(body, B64STD);
}

// Node Buffer.from(s, 'base64'): both alphabets, other characters skipped,
// decoding stops at the first '=', trailing partial bits dropped (as ward-sdk
// decodes tip signatures; Go chain.nodeBase64).
function nodeBase64(s) {
  const out = [];
  let acc = 0;
  let bits = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    let v;
    if (c >= 65 && c <= 90) v = c - 65;
    else if (c >= 97 && c <= 122) v = c - 97 + 26;
    else if (c >= 48 && c <= 57) v = c - 48 + 52;
    else if (c === 43 || c === 45) v = 62;
    else if (c === 47 || c === 95) v = 63;
    else if (c === 61) break;
    else continue;
    acc = (acc << 6) | v;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out.push((acc >> bits) & 0xff);
      acc &= (1 << bits) - 1;
    }
  }
  return Uint8Array.from(out);
}

// ---------------------------------------------------------------------------
// WebCrypto: SHA-256 and Ed25519
// ---------------------------------------------------------------------------

function subtle() {
  const c = globalThis.crypto;
  if (!c || !c.subtle) fail('WEBCRYPTO_UNAVAILABLE', 'this environment has no WebCrypto (crypto.subtle); open the page from a local file or a secure origin');
  return c.subtle;
}

export async function sha256(bytes) {
  return new Uint8Array(await subtle().digest('SHA-256', bytes));
}

export async function sha256HexOfString(s) {
  return toHex(await sha256(utf8(s)));
}

// Ed25519 verify over raw 32-byte public key and 64-byte signature. Never
// answers false for a missing algorithm: that throws ED25519_UNAVAILABLE.
export async function ed25519Verify(raw, msg, sig) {
  if (!(raw instanceof Uint8Array) || !(sig instanceof Uint8Array) || raw.length !== 32 || sig.length !== 64) return false;
  let key;
  try {
    key = await subtle().importKey('raw', raw, { name: 'Ed25519' }, false, ['verify']);
  } catch (e) {
    if (e && e.name === 'NotSupportedError') fail('ED25519_UNAVAILABLE', 'this browser has no Ed25519 in WebCrypto');
    return false;
  }
  try {
    return await subtle().verify({ name: 'Ed25519' }, key, sig, msg);
  } catch (e) {
    if (e && e.name === 'NotSupportedError') fail('ED25519_UNAVAILABLE', 'this browser has no Ed25519 in WebCrypto');
    return false;
  }
}

// RFC 8032 section 7.1 TEST 1 (empty message): a self-test that tells a
// missing or broken Ed25519 apart from a bad signature.
const RFC8032_T1 = {
  pub: 'd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a',
  sig: 'e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b',
};

export async function ed25519SelfTest() {
  try {
    const pub = fromHex(RFC8032_T1.pub);
    const sig = fromHex(RFC8032_T1.sig);
    const good = await ed25519Verify(pub, new Uint8Array(0), sig);
    const bad = sig.slice();
    bad[0] ^= 1;
    const rejects = !(await ed25519Verify(pub, new Uint8Array(0), bad));
    if (good && rejects) return { ok: true, reason: 'Ed25519 available (RFC 8032 test 1 verifies, a flipped bit fails)' };
    return { ok: false, reason: 'Ed25519 is present but failed the RFC 8032 self-test, so its answers cannot be trusted' };
  } catch (e) {
    return { ok: false, reason: e && e.code ? 'This browser has no Ed25519 in WebCrypto (crypto.subtle), so signatures cannot be checked here' : 'WebCrypto is not available here' };
  }
}

// ---------------------------------------------------------------------------
// Strict JSON parser (verifiers/go/jcs/parse.go)
// ---------------------------------------------------------------------------

export const MAX_DEPTH = 128;

// Parses JSON text (a JS string of UTF-16 code units): RFC 8259 grammar,
// duplicate member names refused (DUPLICATE_KEY) at every level, escaped
// unpaired surrogates kept so canonicalisation can refuse them, nesting
// deeper than 128 refused (DEPTH_EXCEEDED). Anything else is PARSE_ERROR.
export function parseJson(text) {
  let i = 0;
  const n = text.length;
  const perr = (m) => fail('PARSE_ERROR', m + ' at offset ' + i);
  const ws = () => {
    while (i < n) {
      const c = text.charCodeAt(i);
      if (c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d) i++;
      else return;
    }
  };
  const literal = (word) => {
    if (text.startsWith(word, i)) {
      i += word.length;
      return true;
    }
    return false;
  };
  const isDigit = (c) => c >= 0x30 && c <= 0x39;
  const peek = () => (i < n ? text.charCodeAt(i) : -1);

  const string = () => {
    i++;
    let out = '';
    for (;;) {
      if (i >= n) perr('unterminated string');
      const c = text.charCodeAt(i);
      i++;
      if (c === 0x22) return out;
      if (c === 0x5c) {
        if (i >= n) perr('invalid escape');
        const e = text[i];
        i++;
        switch (e) {
          case '"': case '\\': case '/': out += e; break;
          case 'b': out += '\b'; break;
          case 'f': out += '\f'; break;
          case 'n': out += '\n'; break;
          case 'r': out += '\r'; break;
          case 't': out += '\t'; break;
          case 'u': {
            const h = text.slice(i, i + 4);
            if (!/^[0-9a-fA-F]{4}$/.test(h)) perr('invalid \\u escape');
            out += String.fromCharCode(parseInt(h, 16));
            i += 4;
            break;
          }
          default: perr('invalid escape');
        }
      } else if (c < 0x20) {
        perr('unescaped control character');
      } else {
        out += String.fromCharCode(c);
      }
    }
  };

  const number = () => {
    const start = i;
    if (peek() === 0x2d) i++;
    if (peek() === 0x30) i++;
    else if (isDigit(peek())) while (isDigit(peek())) i++;
    else {
      i = start;
      perr('unexpected token');
    }
    if (peek() === 0x2e && i + 1 < n && isDigit(text.charCodeAt(i + 1))) {
      i++;
      while (isDigit(peek())) i++;
    }
    if (peek() === 0x65 || peek() === 0x45) {
      const save = i;
      i++;
      if (peek() === 0x2b || peek() === 0x2d) i++;
      if (!isDigit(peek())) i = save;
      else while (isDigit(peek())) i++;
    }
    return Number(text.slice(start, i));
  };

  const value = (depth) => {
    ws();
    const c = peek();
    if ((c === 0x7b || c === 0x5b) && depth + 1 > MAX_DEPTH) {
      fail('DEPTH_EXCEEDED', 'nesting deeper than ' + MAX_DEPTH + ' at offset ' + i);
    }
    if (c === 0x7b) {
      i++;
      const o = newObject();
      const seen = new Set();
      ws();
      if (peek() === 0x7d) {
        i++;
        return o;
      }
      for (;;) {
        ws();
        if (peek() !== 0x22) perr('expected member name');
        const k = string();
        if (seen.has(k)) fail('DUPLICATE_KEY', 'duplicate member name ' + JSON.stringify(k));
        seen.add(k);
        ws();
        if (peek() !== 0x3a) perr('expected ":"');
        i++;
        const v = value(depth + 1);
        setMember(o, k, v);
        ws();
        if (peek() === 0x2c) {
          i++;
          continue;
        }
        if (peek() === 0x7d) {
          i++;
          return o;
        }
        perr('expected "," or "}"');
      }
    }
    if (c === 0x5b) {
      i++;
      const a = [];
      ws();
      if (peek() === 0x5d) {
        i++;
        return a;
      }
      for (;;) {
        a.push(value(depth + 1));
        ws();
        if (peek() === 0x2c) {
          i++;
          continue;
        }
        if (peek() === 0x5d) {
          i++;
          return a;
        }
        perr('expected "," or "]"');
      }
    }
    if (c === 0x22) return string();
    if (literal('true')) return true;
    if (literal('false')) return false;
    if (literal('null')) return null;
    return number();
  };

  const v = value(0);
  ws();
  if (i !== n) perr('trailing data');
  return v;
}

// Parses JSON given as UTF-8 bytes; invalid UTF-8 is PARSE_ERROR. A leading
// U+FEFF is kept (and so refused by the grammar), as the Go verifier does.
export function parseJsonBytes(bytes) {
  const d = decodeUtf8Strict(bytes);
  if (!d.ok) fail('PARSE_ERROR', 'invalid UTF-8');
  return parseJson(d.text);
}

// ---------------------------------------------------------------------------
// jcs-rfc8785 (plain RFC 8785, verifiers/go/jcs/jcs.go)
// ---------------------------------------------------------------------------

function wellFormed(s) {
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff) {
      const d = s.charCodeAt(i + 1);
      if (!(d >= 0xdc00 && d <= 0xdfff)) return false;
      i++;
    } else if (c >= 0xdc00 && c <= 0xdfff) {
      return false;
    }
  }
  return true;
}

function jcsString(s) {
  if (!wellFormed(s)) fail('LONE_SURROGATE', 'string contains an unpaired surrogate');
  // JSON.stringify of a well-formed string is exactly the RFC 8785 string form.
  return JSON.stringify(s);
}

function jcsSerialize(v, depth) {
  const container = Array.isArray(v) || isObject(v);
  if (container && depth + 1 > MAX_DEPTH) fail('DEPTH_EXCEEDED', 'nesting deeper than ' + MAX_DEPTH);
  if (v === null) return 'null';
  if (v === true) return 'true';
  if (v === false) return 'false';
  if (typeof v === 'number') {
    if (!Number.isFinite(v)) fail('NON_FINITE', 'number ' + String(v) + ' is not permitted');
    return String(v); // ECMAScript Number::toString, RFC 8785 3.2.2.3; -0 is "0"
  }
  if (typeof v === 'string') return jcsString(v);
  if (Array.isArray(v)) return '[' + v.map((e) => jcsSerialize(e, depth + 1)).join(',') + ']';
  if (isObject(v)) {
    const parts = keysOf(v).map((k) => ({ k, text: jcsString(k), val: v[k] }));
    parts.sort((a, b) => (a.k < b.k ? -1 : a.k > b.k ? 1 : 0)); // UTF-16 code units
    return '{' + parts.map((p) => p.text + ':' + jcsSerialize(p.val, depth + 1)).join(',') + '}';
  }
  fail('UNSUPPORTED_VALUE', 'value is not in the JSON model');
}

export function jcsCanonicalize(v) {
  return jcsSerialize(v, 0);
}

export function jcsBytes(v) {
  return utf8(jcsCanonicalize(v));
}

// ---------------------------------------------------------------------------
// NFC decisions (ward-sdk src/nfc.ts)
// ---------------------------------------------------------------------------

export const NFC_UNVERIFIABLE = 'NFC_UNVERIFIABLE';

let injectedUnassigned;

// Test hook (as ward-sdk setUnassignedPredicateForTests): treat code points for
// which fn is true as unassigned locally; undefined restores the real data.
export function setUnassignedPredicateForTests(fn) {
  injectedUnassigned = fn;
}

function isNoncharacter(cp) {
  return (cp >= 0xfdd0 && cp <= 0xfdef) || (cp & 0xfffe) === 0xfffe;
}

const CN = /^\p{Cn}$/u;

function isUnassigned(cp) {
  if (cp <= 0xff || isNoncharacter(cp)) return false;
  if (injectedUnassigned) return injectedUnassigned(cp);
  return CN.test(String.fromCodePoint(cp));
}

function firstUnassigned(s) {
  for (const ch of s) {
    const cp = ch.codePointAt(0);
    if (isUnassigned(cp)) return cp;
  }
  return undefined;
}

// 'IS_NFC' | 'NOT_NFC' | 'UNKNOWN'; an ill-formed string is NOT_NFC.
function nfcDecision(s) {
  if (!wellFormed(s)) return 'NOT_NFC';
  if (firstUnassigned(s) !== undefined) return 'UNKNOWN';
  return s.normalize('NFC') === s ? 'IS_NFC' : 'NOT_NFC';
}

function unverifiableMessage(s) {
  const cp = firstUnassigned(s) ?? 0;
  return 'U+' + cp.toString(16).toUpperCase().padStart(4, '0') + ' is unassigned in this engine\'s Unicode data; NFC cannot be decided, refused, not accepted';
}

// ---------------------------------------------------------------------------
// ward-canon-1 (SPEC 3.2, CANON.md section 3)
// ---------------------------------------------------------------------------

const MAX_SAFE = Number.MAX_SAFE_INTEGER;

function wardEncode(v, checkNfc) {
  const ctx = { undecided: undefined };
  const check = (s) => {
    if (!wellFormed(s)) fail('LONE_SURROGATE', 'string contains an unpaired surrogate (SPEC 3.2 rule 3)');
    if (!checkNfc) return;
    const d = nfcDecision(s);
    if (d === 'NOT_NFC') fail('NON_NFC', 'string is not in NFC (SPEC 3.2 rule 3 rejects, never repairs)');
    if (d === 'UNKNOWN' && ctx.undecided === undefined) ctx.undecided = s;
  };
  const walk = (x, depth) => {
    const container = Array.isArray(x) || isObject(x);
    if (container && depth + 1 > MAX_DEPTH) fail('DEPTH_EXCEEDED', 'nesting deeper than ' + MAX_DEPTH);
    if (x === null) return 'null';
    if (x === true) return 'true';
    if (x === false) return 'false';
    if (typeof x === 'number') {
      if (!Number.isFinite(x)) fail('NON_FINITE', 'non-finite number');
      if (x !== Math.trunc(x)) fail('NON_INTEGER', 'ward-canon-1 defines no serialisation for a non-integer (SPEC 3.2 rule 4)');
      if (Math.abs(x) > MAX_SAFE) fail('INTEGER_RANGE', 'integer outside +-(2^53 - 1) (SPEC 3.2 rule 4)');
      return String(x);
    }
    if (typeof x === 'string') {
      check(x);
      return JSON.stringify(x);
    }
    if (Array.isArray(x)) return '[' + x.map((e) => walk(e, depth + 1)).join(',') + ']';
    if (isObject(x)) {
      const keys = keysOf(x);
      for (const k of keys) check(k);
      const parts = keys.map((k) => ({ k, b: utf8(k) }));
      parts.sort((a, b) => compareBytes(a.b, b.b)); // UTF-8 byte order
      return '{' + parts.map((p) => JSON.stringify(p.k) + ':' + walk(x[p.k], depth + 1)).join(',') + '}';
    }
    fail('UNSUPPORTED_VALUE', 'value is not in the JSON model');
  };
  const out = walk(v, 0);
  if (ctx.undecided !== undefined) fail(NFC_UNVERIFIABLE, unverifiableMessage(ctx.undecided));
  return out;
}

export function wardCanonicalize(v) {
  return wardEncode(v, true);
}

// ---------------------------------------------------------------------------
// WARD chain hashes (SPEC 4.3, 4.4, Appendix A)
// ---------------------------------------------------------------------------

export async function genesisHash(chainId) {
  return sha256HexOfString('WARD-GENESIS|' + chainId);
}

// ward-pipe-v0.1 (frozen, verify only).
export async function chainHashV01(f) {
  return sha256HexOfString([f.prevChainHash, f.chainId, String(f.seq), f.wardEntryId, f.timestamp, f.sourceKind, f.sourceId, f.payloadHash].join('|'));
}

// ward-canon-1 hash body (SPEC 4.4).
export async function chainHashV02(f, checkNfc = true) {
  const body = newObject();
  setMember(body, 'chain_id', f.chainId);
  setMember(body, 'issuer_id', f.issuerId);
  setMember(body, 'payload_hash', f.payloadHash);
  setMember(body, 'prev_chain_hash', f.prevChainHash);
  setMember(body, 'seq', f.seq);
  setMember(body, 'source_id', f.sourceId);
  setMember(body, 'source_kind', f.sourceKind);
  setMember(body, 'ward_entry_id', f.wardEntryId);
  setMember(body, 'ward_version', f.wardVersion);
  setMember(body, 'witnessed_at', f.witnessedAt);
  return sha256HexOfString(wardEncode(body, checkNfc));
}

// ---------------------------------------------------------------------------
// Strict time profile (KEYSET.md section 4)
// ---------------------------------------------------------------------------

const RFC3339Z = /^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.([0-9]{1,9}))?Z$/;

function daysFromCivil(y, m, d) {
  if (m <= 2) y--;
  const era = Math.floor(y / 400);
  const yoe = y - era * 400;
  const mp = (m + 9) % 12;
  const doy = Math.floor((153 * mp + 2) / 5) + d - 1;
  const doe = yoe * 365 + Math.floor(yoe / 4) - Math.floor(yoe / 100) + doy;
  return era * 146097 + doe - 719468;
}

// Returns {sec, nsec} or null.
export function parseUtcTime(s) {
  if (typeof s !== 'string') return null;
  const m = RFC3339Z.exec(s);
  if (!m) return null;
  const [y, mo, d, hh, mi, ss] = m.slice(1, 7).map(Number);
  if (mo < 1 || mo > 12 || d < 1 || hh > 23 || mi > 59 || ss > 59) return null;
  let dim = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][mo - 1];
  if (mo === 2 && y % 4 === 0 && (y % 100 !== 0 || y % 400 === 0)) dim = 29;
  if (d > dim) return null;
  const nsec = m[7] ? Number((m[7] + '00000000').slice(0, 9)) : 0;
  return { sec: ((daysFromCivil(y, mo, d) * 24 + hh) * 60 + mi) * 60 + ss, nsec };
}

function timeBefore(a, b) {
  return a.sec < b.sec || (a.sec === b.sec && a.nsec < b.nsec);
}

// ---------------------------------------------------------------------------
// Key sets (KEYSET.md section 3, verifiers/go/keyset)
// ---------------------------------------------------------------------------

export function keyIdFromRaw(raw) {
  return toHex(raw.slice(0, 8));
}

async function verifyEd25519B64u(raw, msg, sigB64u) {
  const sig = decodeBase64Url(sigB64u);
  if (!sig || sig.length !== 64 || !raw || raw.length !== 32) return false;
  return ed25519Verify(raw, msg, sig);
}

// Reads an array of {key_id, alg, public_key}; a non-string member reads as "".
export function pinnedKeysFromValue(v) {
  if (!Array.isArray(v)) return [];
  return v.filter(isObject).map((o) => ({ key_id: str(get(o, 'key_id')), alg: str(get(o, 'alg')), public_key: str(get(o, 'public_key')) }));
}

const HEX16 = /^[0-9a-f]{16}$/;

function isTime(v) {
  return parseUtcTime(v) !== null;
}

function nullableTime(o, name) {
  return has(o, name) && (o[name] === null || isTime(o[name]));
}

function keysetInvalid(m) {
  fail('KEYSET_INVALID', m);
}

// Structural validation (KEYSET_INVALID); no signatures.
export function parseKeyset(doc) {
  if (!isObject(doc)) keysetInvalid('not an object');
  const g = (n) => get(doc, n);
  if (g('type') !== 'quox-keyset') keysetInvalid('type must be "quox-keyset"');
  if (g('version') !== 1) keysetInvalid('version must be 1');
  if (typeof g('issuer') !== 'string' || g('issuer').length === 0) keysetInvalid('issuer required');
  const seq = g('seq');
  if (typeof seq !== 'number' || seq !== Math.trunc(seq) || Math.abs(seq) > MAX_SAFE || seq < 0) keysetInvalid('seq must be a non-negative integer');
  if (!isTime(g('issued_at'))) keysetInvalid('issued_at must be RFC 3339 UTC');
  const keysV = g('keys');
  if (!Array.isArray(keysV)) keysetInvalid('keys must be an array');
  const keys = [];
  for (const e of keysV) {
    if (!isObject(e)) keysetInvalid('key entry must be an object');
    const eg = (n) => get(e, n);
    const keyId = eg('key_id');
    if (typeof keyId !== 'string' || !HEX16.test(keyId)) keysetInvalid('key_id must be 16 lowercase hex');
    if (eg('alg') !== 'Ed25519') keysetInvalid('unsupported key alg');
    const raw = decodeBase64Url(eg('public_key'));
    if (typeof eg('public_key') !== 'string' || !raw || raw.length !== 32) keysetInvalid('public_key must be base64url of 32 bytes');
    const pv = eg('purposes');
    if (!Array.isArray(pv) || pv.some((p) => typeof p !== 'string')) keysetInvalid('purposes must be strings');
    if (!isTime(eg('not_before'))) keysetInvalid('not_before must be RFC 3339 UTC');
    if (!nullableTime(e, 'not_after')) keysetInvalid('not_after must be RFC 3339 UTC or null');
    const status = eg('status');
    if (status !== 'active' && status !== 'retired' && status !== 'revoked') keysetInvalid('status must be active|retired|revoked');
    if (!nullableTime(e, 'revoked_at')) keysetInvalid('revoked_at must be RFC 3339 UTC or null');
    if (status === 'revoked' && eg('revoked_at') === null) keysetInvalid('revoked key needs revoked_at');
    if (!has(e, 'revocation_reason') || (eg('revocation_reason') !== null && typeof eg('revocation_reason') !== 'string')) {
      keysetInvalid('revocation_reason must be a string or null');
    }
    keys.push({
      key_id: keyId, raw, purposes: pv.slice(), not_before: eg('not_before'),
      not_after: typeof eg('not_after') === 'string' ? eg('not_after') : null,
      status, revoked_at: typeof eg('revoked_at') === 'string' ? eg('revoked_at') : null,
    });
  }
  const sigs = g('set_signatures');
  if (!Array.isArray(sigs) || sigs.length === 0) keysetInvalid('set_signatures required');
  for (const s of sigs) {
    if (!isObject(s) || typeof get(s, 'key_id') !== 'string' || get(s, 'alg') !== 'Ed25519' || typeof get(s, 'sig') !== 'string') {
      keysetInvalid('malformed set signature');
    }
  }
  return { doc, seq, keys };
}

export function keysetSignedBytes(doc) {
  return jcsBytes(without(doc, 'set_signatures'));
}

// Structure, a valid set signature by EVERY pinned root, then the rollback check.
export async function verifyKeyset(doc, roots, lastSeenSeq) {
  const ks = parseKeyset(doc);
  let bytes;
  try {
    bytes = keysetSignedBytes(ks.doc);
  } catch (e) {
    keysetInvalid('not canonicalisable: ' + e.message);
  }
  if (!roots || roots.length === 0) fail('KEYSET_SIGNATURE_INVALID', 'no set signature verifies against a pinned root');
  const sigs = get(ks.doc, 'set_signatures');
  for (const root of roots) {
    const raw = decodeBase64Url(root.public_key);
    const usable = root.alg === 'Ed25519' && root.key_id !== '' && raw && raw.length === 32 && keyIdFromRaw(raw) === root.key_id;
    let signed = false;
    if (usable) {
      for (const s of sigs) {
        if (get(s, 'key_id') === root.key_id && (await verifyEd25519B64u(raw, bytes, get(s, 'sig')))) {
          signed = true;
          break;
        }
      }
    }
    if (!signed) fail('KEYSET_SIGNATURE_INVALID', 'pinned root ' + root.key_id + ' has no valid set signature');
  }
  if (typeof lastSeenSeq === 'number' && ks.seq < lastSeenSeq) fail('KEYSET_ROLLBACK', 'seq ' + ks.seq + ' is lower than the last seen seq ' + lastSeenSeq);
  return ks;
}

// ---------------------------------------------------------------------------
// Artifact rule engine (KEYSET.md section 5, verifiers/go/verify)
// ---------------------------------------------------------------------------

function result(code, detail = '', extra = {}) {
  return { result: code, notes: extra.notes || [], warnings: extra.warnings || [], key_id: extra.key_id || '', detail };
}

async function checkTimeProof(proof, signed, tsas) {
  if (!isObject(proof)) return null;
  if (get(proof, 'type') !== 'test-time-statement-v0') return null;
  const st = get(proof, 'statement');
  if (!isObject(st)) return null;
  const tsaId = get(proof, 'tsa_key_id');
  const tsa = typeof tsaId === 'string' ? tsas.find((k) => k.alg === 'Ed25519' && k.key_id === tsaId) : undefined;
  if (!tsa) return null;
  const raw = decodeBase64Url(tsa.public_key);
  if (!raw || raw.length !== 32 || keyIdFromRaw(raw) !== tsa.key_id) return null;
  if (get(st, 'digest_alg') !== 'sha-256') return null;
  if (get(st, 'digest') !== toHex(await sha256(signed))) return null;
  const t = parseUtcTime(get(st, 'time'));
  if (!t) return null;
  let stBytes;
  try {
    stBytes = jcsBytes(st);
  } catch {
    return null;
  }
  const sig = get(proof, 'sig');
  if (typeof sig !== 'string') return null;
  if (!(await verifyEd25519B64u(raw, stBytes, sig))) return null;
  return t;
}

async function evaluateCandidate(key, a, tsas) {
  const r = (code, notes = [], warnings = []) => result(code, '', { notes, warnings, key_id: key.key_id });
  if (!key.purposes.includes(a.purpose)) return r('KEY_PURPOSE');
  if (a.embedded_public_key != null) {
    const emb = decodeBase64Url(a.embedded_public_key);
    if (!emb || !bytesEqual(emb, key.raw)) return r('EMBEDDED_KEY_MISMATCH');
  }
  if (!(await verifyEd25519B64u(key.raw, a.signed_bytes, a.sig))) return r('SIGNATURE_INVALID');
  const warnings = [];
  const notes = [];
  let proven = null;
  if (a.time_proof != null) {
    proven = await checkTimeProof(a.time_proof, a.signed_bytes, tsas);
    if (!proven) warnings.push('TIME_PROOF_INVALID');
  }
  if (key.status === 'revoked') {
    const revokedAt = key.revoked_at ? parseUtcTime(key.revoked_at) : null;
    if (!proven || !revokedAt || !timeBefore(proven, revokedAt)) return r('KEY_REVOKED', [], warnings);
    notes.push('SIGNED_BEFORE_REVOCATION');
  }
  const t = proven || parseUtcTime(a.claimed_time);
  const nb = parseUtcTime(key.not_before);
  let outside = !t || !nb || timeBefore(t, nb);
  if (key.not_after !== null) {
    const na = parseUtcTime(key.not_after);
    if (na && t && timeBefore(na, t)) outside = true;
  }
  if (outside) return r('KEY_OUTSIDE_WINDOW', notes, warnings);
  if (key.status === 'retired' && !proven) warnings.push('TIME_UNCORROBORATED');
  return r('VALID', notes, warnings);
}

// a: {alg, key_id, purpose, sig (base64url), signed_bytes (Uint8Array),
//     claimed_time, embedded_public_key?, time_proof?}
// ctx: {keyset (document or null), pinned_roots, last_seen_seq (number or null),
//       trusted_time_authorities}
export async function verifyArtifact(a, ctx) {
  if (a.alg !== 'Ed25519') return result('UNSUPPORTED_ALG', 'alg ' + String(a.alg));
  if (!parseUtcTime(a.claimed_time)) return result('ARTIFACT_INVALID', 'claimed time is not strict RFC 3339 UTC');
  if (ctx.keyset == null) {
    if (a.embedded_public_key == null) return result('UNKNOWN_KEY', 'no key set and no embedded key');
    const emb = decodeBase64Url(a.embedded_public_key);
    if (!emb || emb.length !== 32) return result('SIGNATURE_INVALID', 'malformed embedded key');
    if (await verifyEd25519B64u(emb, a.signed_bytes, a.sig)) return result('INTEGRITY_ONLY', 'embedded key only: integrity, not identity');
    return result('SIGNATURE_INVALID', '');
  }
  let ks;
  try {
    ks = await verifyKeyset(ctx.keyset, ctx.pinned_roots || [], ctx.last_seen_seq);
  } catch (e) {
    if (e instanceof WardError && e.code.startsWith('KEYSET_')) return result(e.code, e.message.slice(e.code.length + 2));
    throw e;
  }
  const listed = ks.keys.filter((k) => k.key_id === a.key_id);
  if (listed.length === 0) return result('UNKNOWN_KEY', 'key_id ' + a.key_id + ' is not in the key set');
  const candidates = listed.filter((k) => keyIdFromRaw(k.raw) === a.key_id);
  if (candidates.length === 0) return result('KEY_ID_MISMATCH', 'no listed key re-derives to key_id ' + a.key_id);
  let first = null;
  for (const c of candidates) {
    const res = await evaluateCandidate(c, a, ctx.trusted_time_authorities || []);
    if (res.result === 'VALID') return res;
    if (!first) first = res;
  }
  return first;
}

// JSON envelope {message, signature: {canon, alg, key_id, sig}} (KEYSET.md section 6).
// opts: ctx fields plus purpose, claimed_time, embedded_public_key?, time_proof?
export async function verifyJsonEnvelope(env, opts) {
  const sigV = isObject(env) ? get(env, 'signature') : undefined;
  let s;
  if (isObject(sigV)) s = sigV;
  else if (Array.isArray(sigV)) s = newObject();
  else return result('SIGNATURE_INVALID', 'no signature object');
  if (get(s, 'canon') !== 'jcs-rfc8785') return result('CANON_UNKNOWN', 'canon is not jcs-rfc8785');
  if (!has(env, 'message')) return result('CANON_MISMATCH', 'no message');
  let signed;
  try {
    signed = jcsBytes(get(env, 'message'));
  } catch (e) {
    return result('CANON_MISMATCH', e.message);
  }
  return verifyArtifact({
    alg: str(get(s, 'alg')), key_id: str(get(s, 'key_id')), purpose: opts.purpose, sig: str(get(s, 'sig')),
    signed_bytes: signed, claimed_time: opts.claimed_time,
    embedded_public_key: opts.embedded_public_key ?? null, time_proof: opts.time_proof ?? null,
  }, opts);
}

// ---------------------------------------------------------------------------
// CBOR and COSE_Sign1 (RFC 8949, RFC 9052; verifiers/go/cose)
// ---------------------------------------------------------------------------

// Items: {t:'int', v}, Uint8Array (bytes), {t:'text', v}, Array, {t:'map', e:[[k,v]]},
// {t:'tag', n, v}, true/false, null.
const CBOR_MAX_DEPTH = 16;

function cborKeyEq(a, b) {
  return isObject(a) && isObject(b) && a.t === b.t && a.v === b.v;
}

function mapGet(m, key) {
  if (!m) return { ok: false };
  for (const [k, v] of m.e) if (cborKeyEq(k, key)) return { ok: true, v };
  return { ok: false };
}

export function cborDecode(b) {
  let i = 0;
  const cerr = (m) => fail('CBOR', 'cbor: ' + m);
  const need = (n) => {
    if (b.length - i < n) cerr('truncated');
  };
  const arg = (info) => {
    if (info < 24) return info;
    if (info === 24) { need(1); return b[i++]; }
    if (info === 25) { need(2); const n = (b[i] << 8) | b[i + 1]; i += 2; return n; }
    if (info === 26) { need(4); const n = ((b[i] << 24) >>> 0) + (b[i + 1] << 16) + (b[i + 2] << 8) + b[i + 3]; i += 4; return n; }
    if (info === 27) {
      need(8);
      const hi = ((b[i] << 24) >>> 0) + (b[i + 1] << 16) + (b[i + 2] << 8) + b[i + 3];
      const lo = ((b[i + 4] << 24) >>> 0) + (b[i + 5] << 16) + (b[i + 6] << 8) + b[i + 7];
      i += 8;
      if (hi > 0x1fffff) cerr('integer too large');
      return hi * 0x100000000 + lo;
    }
    cerr('indefinite or reserved length');
  };
  const item = (depth) => {
    if (depth > CBOR_MAX_DEPTH) cerr('nesting too deep');
    need(1);
    const ib = b[i++];
    const major = ib >> 5;
    const info = ib & 0x1f;
    if (major === 7) {
      if (info === 20) return false;
      if (info === 21) return true;
      if (info === 22) return null;
      cerr('unsupported simple/float');
    }
    const n = arg(info);
    switch (major) {
      case 0: return { t: 'int', v: n };
      case 1: return { t: 'int', v: -1 - n };
      case 2:
      case 3: {
        need(n);
        const raw = b.slice(i, i + n);
        i += n;
        if (major === 2) return raw;
        const d = decodeUtf8Strict(raw);
        if (!d.ok) cerr('invalid UTF-8 text string');
        return { t: 'text', v: d.text };
      }
      case 4: {
        const a = [];
        for (let k = 0; k < n; k++) a.push(item(depth + 1));
        return a;
      }
      case 5: {
        const m = { t: 'map', e: [] };
        for (let k = 0; k < n; k++) {
          const key = item(depth + 1);
          if (!(isObject(key) && (key.t === 'int' || key.t === 'text'))) cerr('map key must be int or text');
          if (mapGet(m, key).ok) cerr('duplicate map key');
          m.e.push([key, item(depth + 1)]);
        }
        return m;
      }
      case 6: return { t: 'tag', n, v: item(depth + 1) };
    }
    cerr('unsupported major type');
  };
  const v = item(0);
  if (i !== b.length) cerr('trailing bytes');
  return v;
}

function cborHead(major, n) {
  if (n < 24) return [(major << 5) | n];
  if (n < 0x100) return [(major << 5) | 24, n];
  if (n < 0x10000) return [(major << 5) | 25, n >> 8, n & 0xff];
  if (n < 0x100000000) return [(major << 5) | 26, (n >>> 24) & 0xff, (n >> 16) & 0xff, (n >> 8) & 0xff, n & 0xff];
  const hi = Math.floor(n / 0x100000000);
  const lo = n >>> 0;
  return [(major << 5) | 27, (hi >>> 24) & 0xff, (hi >> 16) & 0xff, (hi >> 8) & 0xff, hi & 0xff, (lo >>> 24) & 0xff, (lo >> 16) & 0xff, (lo >> 8) & 0xff, lo & 0xff];
}

function concat(parts) {
  let len = 0;
  for (const p of parts) len += p.length;
  const out = new Uint8Array(len);
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

// Sig_structure ["Signature1", protected, h'', payload].
export function sigStructure(protectedBytes, payload) {
  const text = utf8('Signature1');
  return concat([
    Uint8Array.from(cborHead(4, 4)),
    Uint8Array.from(cborHead(3, text.length)), text,
    Uint8Array.from(cborHead(2, protectedBytes.length)), protectedBytes,
    Uint8Array.from(cborHead(2, 0)),
    Uint8Array.from(cborHead(2, payload.length)), payload,
  ]);
}

// Returns the attached payload of a structurally valid COSE_Sign1, unverified.
export function cosePayload(b) {
  try {
    const outer = cborDecode(b);
    if (!isObject(outer) || outer.t !== 'tag' || outer.n !== 18 || !Array.isArray(outer.v) || outer.v.length !== 4) return null;
    return outer.v[2] instanceof Uint8Array ? outer.v[2] : null;
  } catch {
    return null;
  }
}

export async function verifyCoseSign1(b, opts) {
  let outer;
  try {
    outer = cborDecode(b);
  } catch (e) {
    return result('COSE_MALFORMED', e.message);
  }
  const arr = isObject(outer) && outer.t === 'tag' ? outer.v : null;
  if (!isObject(outer) || outer.t !== 'tag' || outer.n !== 18 || !Array.isArray(arr) || arr.length !== 4) {
    return result('COSE_MALFORMED', 'not a tagged COSE_Sign1 array of four');
  }
  const [protBytes, unprot, payload, signature] = arr;
  if (!(protBytes instanceof Uint8Array) || !(isObject(unprot) && unprot.t === 'map') || !(payload instanceof Uint8Array) || !(signature instanceof Uint8Array)) {
    return result('COSE_MALFORMED', 'element types');
  }
  let prot = { t: 'map', e: [] };
  if (protBytes.length > 0) {
    let pv;
    try {
      pv = cborDecode(protBytes);
    } catch (e) {
      return result('COSE_MALFORMED', 'protected header: ' + e.message);
    }
    if (!(isObject(pv) && pv.t === 'map')) return result('COSE_MALFORMED', 'protected header is not a map');
    prot = pv;
  }
  const ALG = { t: 'int', v: 1 };
  const KID = { t: 'int', v: 4 };
  const alg = mapGet(prot, ALG);
  if (!(alg.ok && isObject(alg.v) && alg.v.t === 'int' && alg.v.v === -8)) return result('UNSUPPORTED_ALG', 'protected alg is not EdDSA (-8)');
  if (mapGet(unprot, ALG).ok || mapGet(unprot, KID).ok) return result('COSE_HEADER_INVALID', 'alg/kid in the unprotected header');
  const kid = mapGet(prot, KID);
  if (!(kid.ok && kid.v instanceof Uint8Array && kid.v.length === 8)) return result('COSE_HEADER_INVALID', 'protected kid (8 bytes) required');
  const canon = mapGet(prot, { t: 'text', v: 'canon' });
  if (!(canon.ok && isObject(canon.v) && canon.v.t === 'text' && canon.v.v === 'jcs-rfc8785')) return result('CANON_UNKNOWN', 'canon is not jcs-rfc8785');
  let canonical;
  try {
    canonical = jcsBytes(parseJsonBytes(payload));
  } catch (e) {
    return result('CANON_MISMATCH', e.message);
  }
  if (!bytesEqual(canonical, payload)) return result('CANON_MISMATCH', 'payload is not its own JCS form');
  return verifyArtifact({
    alg: 'Ed25519', key_id: toHex(kid.v), purpose: opts.purpose, sig: b64urlEncode(signature),
    signed_bytes: sigStructure(protBytes, payload), claimed_time: opts.claimed_time,
    embedded_public_key: opts.embedded_public_key ?? null, time_proof: opts.time_proof ?? null,
  }, opts);
}

// ---------------------------------------------------------------------------
// WARD chain walk (VERIFICATION.md section 3; ward-sdk src/verify.ts)
// ---------------------------------------------------------------------------

const WARD_VERSION = '0.2';
const LEGACY_WARD_VERSION = '0.1';
const SOURCE_KINDS = ['AEE', 'AOCL', 'VOLT', 'WARD', 'EXTERNAL'];
const HEX64 = /^[0-9a-f]{64}$/;
const HASH_BODY_STRING_FIELDS = ['ward_version', 'ward_entry_id', 'chain_id', 'witnessed_at', 'source_kind', 'source_id', 'payload_hash', 'prev_chain_hash', 'issuer_id'];
const HASH_FIELDS = ['payload_hash', 'prev_chain_hash', 'chain_hash'];

function validateEntry(entry, warnings, undecided) {
  for (const field of HASH_BODY_STRING_FIELDS) {
    const value = entry[field];
    if (value === null) return { field, rule: 'no-null-hash-body-member', message: field + ' is null' };
    if (typeof value !== 'string' || value.length === 0) return { field, rule: 'required-field', message: field + ' is missing or not a non-empty string' };
  }
  const seq = entry.seq;
  if (typeof seq !== 'number' || !Number.isInteger(seq) || seq < 1 || seq > MAX_SAFE) {
    return { field: 'seq', rule: 'seq-range', message: 'seq must be an integer in [1, 2^53 - 1], got ' + String(seq) };
  }
  for (const field of HASH_FIELDS) {
    const value = entry[field];
    if (typeof value !== 'string' || !HEX64.test(value)) return { field, rule: 'hex64', message: field + ' must be 64-char lowercase hex' };
  }
  if (!SOURCE_KINDS.includes(entry.source_kind)) return { field: 'source_kind', rule: 'enum', message: 'unrecognized source_kind: ' + String(entry.source_kind) };
  const legacy = entry.ward_version === LEGACY_WARD_VERSION;
  if (entry.chain_id.includes('::')) {
    if (!legacy) return { field: 'chain_id', rule: 'reserved-delimiter', message: 'chain_id MUST NOT contain "::" (SPEC §5.2)' };
    warnings.push(`entry seq ${entry.seq} is ward_version 0.1 and its chain_id contains the reserved "::"; accepted under the legacy hash scheme, where a v0.2 entry is SCHEMA_INVALID, and meta-chain references to this chain are ambiguous to parse (SPEC Appendix A)`);
  }
  for (const field of HASH_BODY_STRING_FIELDS) {
    const d = nfcDecision(entry[field]);
    if (d === 'UNKNOWN') {
      if (undecided.length === 0) undecided.push(field);
      continue;
    }
    if (d === 'NOT_NFC') {
      if (!legacy) return { field, rule: 'nfc-well-formed', message: field + ' is not well-formed Unicode in NFC (WARD-CANON-1 rule 3)' };
      warnings.push(`entry seq ${entry.seq} is ward_version 0.1 and its ${field} is not well-formed Unicode in NFC; accepted under the legacy hash scheme, where a v0.2 entry is SCHEMA_INVALID (SPEC Appendix A)`);
    }
  }
  return null;
}

function asRecord(v) {
  if (isObject(v)) return v;
  return Object.create(null); // a non-object entry or tip reads as one with every field missing
}

// opts: {tips (array or null), public_key (raw Uint8Array or null),
//        expected_key_id (string or null), require_signatures (bool),
//        keyset_context (artifact ctx: tip keys resolved through a key set, purpose "ward-tip")}
export async function verifyChain(chainId, entriesIn, opts = {}) {
  const undecided = [];
  const r = await walkChain(chainId, entriesIn.map(asRecord), opts, undecided);
  if (undecided.length > 0 && r.status !== 'BROKEN') {
    return { status: 'UNVERIFIABLE', chain_id: chainId, reason: NFC_UNVERIFIABLE, details: undecided[0] };
  }
  return r;
}

async function walkChain(chainId, entries, opts, undecided) {
  const expectedGenesis = await genesisHash(chainId);
  const broken = (reason, details) => ({ status: 'BROKEN', chain_id: chainId, reason, details });
  if (entries.length === 0) {
    return {
      status: 'INTACT', chain_id: chainId, ward_version: WARD_VERSION, entry_count: 0, head_seq: 0,
      head_chain_hash: expectedGenesis, genesis_verified: true, tips_verified: 0, signatures_verified: 0, warnings: [],
    };
  }

  // Step 0: every entry is well formed before any hash is recomputed.
  const legacyWarnings = [];
  for (const entry of entries) {
    const fieldUndecided = [];
    const f = validateEntry(entry, legacyWarnings, fieldUndecided);
    if (f) return broken('SCHEMA_INVALID', { seq: entry.seq, ward_entry_id: entry.ward_entry_id, ...f });
    if (fieldUndecided.length > 0 && undecided.length === 0) {
      const field = fieldUndecided[0];
      undecided.push({ seq: entry.seq, ward_entry_id: entry.ward_entry_id, field, message: field + ': ' + unverifiableMessage(entry[field]) });
    }
  }

  // Step 1: genesis. A first seq above 1 is an exported window (PARTIAL at best).
  const first = entries[0];
  const windowed = first.seq > 1;
  if (!windowed && first.prev_chain_hash !== expectedGenesis) {
    return broken('GENESIS_MISMATCH', { expected: expectedGenesis, found: first.prev_chain_hash });
  }

  // Steps 2 to 4.
  const seenSources = new Set();
  let prevHash = windowed ? first.prev_chain_hash : expectedGenesis;
  const warnings = [...legacyWarnings];
  let sawCurrentVersion = false;
  for (let i = 0; i < entries.length; i++) {
    const entry = entries[i];
    const expectedSeq = first.seq + i;
    if (entry.seq !== expectedSeq) {
      return broken('SEQ_INVALID', { expected_seq: expectedSeq, found_seq: entry.seq, ward_entry_id: entry.ward_entry_id });
    }
    if (entry.prev_chain_hash !== prevHash) {
      return broken('CHAIN_LINK_BROKEN', { seq: entry.seq, ward_entry_id: entry.ward_entry_id, expected_prev: prevHash, found_prev: entry.prev_chain_hash });
    }
    let computed;
    if (entry.ward_version === WARD_VERSION) {
      sawCurrentVersion = true;
      try {
        computed = await chainHashV02({
          wardVersion: entry.ward_version, wardEntryId: entry.ward_entry_id, chainId: entry.chain_id, seq: entry.seq,
          witnessedAt: entry.witnessed_at, sourceKind: entry.source_kind, sourceId: entry.source_id,
          payloadHash: entry.payload_hash, prevChainHash: entry.prev_chain_hash, issuerId: entry.issuer_id,
        }, false); // Step 0 already decided NFC
      } catch (e) {
        return broken('SCHEMA_INVALID', { seq: entry.seq, ward_entry_id: entry.ward_entry_id, message: e.message });
      }
    } else if (entry.ward_version === LEGACY_WARD_VERSION) {
      if (sawCurrentVersion) {
        return broken('VERSION_DOWNGRADE', {
          seq: entry.seq, ward_entry_id: entry.ward_entry_id,
          message: `entry declares ward_version "${LEGACY_WARD_VERSION}" after a "${WARD_VERSION}" entry earlier in the chain`,
        });
      }
      computed = await chainHashV01({
        prevChainHash: entry.prev_chain_hash, chainId, seq: entry.seq, wardEntryId: entry.ward_entry_id,
        timestamp: entry.witnessed_at, sourceKind: entry.source_kind, sourceId: entry.source_id, payloadHash: entry.payload_hash,
      });
      if (entry.ward_entry_id.includes('|') || entry.source_id.includes('|')) {
        warnings.push(`entry seq ${entry.seq} (${entry.ward_entry_id}) is ward_version 0.1 and its ward_entry_id or source_id contains "|", exposing it to delimiter-injection collision under the legacy hash scheme (SPEC Appendix A)`);
      }
    } else {
      return broken('CHAIN_HASH_MISMATCH', {
        seq: entry.seq, ward_entry_id: entry.ward_entry_id,
        message: 'unrecognized ward_version: ' + String(entry.ward_version), ward_version: entry.ward_version,
      });
    }
    if (computed !== entry.chain_hash) {
      return broken('CHAIN_HASH_MISMATCH', { seq: entry.seq, ward_entry_id: entry.ward_entry_id, expected_chain_hash: computed, found_chain_hash: entry.chain_hash });
    }
    const sourceKey = entry.source_kind + ':' + entry.source_id;
    if (seenSources.has(sourceKey)) {
      return broken('DUPLICATE_SOURCE', { seq: entry.seq, source_kind: entry.source_kind, source_id: entry.source_id });
    }
    seenSources.add(sourceKey);
    prevHash = entry.chain_hash;
  }
  const last = entries[entries.length - 1];

  // Step 5: tips.
  const tips = (Array.isArray(opts.tips) ? opts.tips : []).map(asRecord);
  let tipsVerified = 0;
  let signaturesVerified = 0;
  const publicKey = opts.public_key || null;
  const expectedKeyId = opts.expected_key_id ?? (publicKey ? keyIdFromRaw(publicKey) : undefined);
  const tipsOutsideWindow = [];
  for (const tip of tips) {
    const tipEntry = entries.find((e) => e.seq === tip.tip_seq);
    if (windowed && !tipEntry) {
      tipsOutsideWindow.push(tip.tip_seq === undefined ? null : tip.tip_seq);
      continue;
    }
    if (!tipEntry) {
      return { status: 'PARTIAL', chain_id: chainId, reason: 'INCOMPLETE_CHAIN', details: { verified_through_seq: entries.length, tip_references_seq: tip.tip_seq } };
    }
    if (tip.tip_chain_hash !== tipEntry.chain_hash) {
      return broken('TIP_MISMATCH', { tip_id: tip.tip_id, tip_seq: tip.tip_seq, expected: tipEntry.chain_hash, found: tip.tip_chain_hash });
    }
    tipsVerified++;
    if (tip.key_id !== undefined && expectedKeyId !== undefined && tip.key_id !== expectedKeyId) {
      return broken('KEY_ID_MISMATCH', { tip_id: tip.tip_id, tip_seq: tip.tip_seq, expected_key_id: expectedKeyId, found_key_id: tip.key_id });
    }
    if (opts.require_signatures && !tip.sig) {
      return broken('SIGNATURE_REQUIRED', { tip_id: tip.tip_id, tip_seq: tip.tip_seq });
    }
    if (tip.sig && publicKey) {
      const ok = typeof tip.sig === 'string' && (await ed25519Verify(publicKey, utf8(tipEntry.chain_hash), nodeBase64(tip.sig)));
      if (!ok) return broken('TIP_SIGNATURE_INVALID', { tip_id: tip.tip_id, tip_seq: tip.tip_seq, key_id: tip.key_id });
      signaturesVerified++;
    } else if (tip.sig && opts.keyset_context) {
      const res = await keysetTip(tip, tipEntry.chain_hash, opts.keyset_context);
      if (res.result !== 'VALID') {
        return broken('TIP_SIGNATURE_INVALID', { tip_id: tip.tip_id, tip_seq: tip.tip_seq, key_id: tip.key_id, key_result: res.result });
      }
      for (const w of [...res.notes, ...res.warnings]) warnings.push(`tip ${tip.tip_id} key ${res.key_id}: ${w}`);
      signaturesVerified++;
    } else if (tip.sig) {
      warnings.push(`tip ${tip.tip_id} has a signature but no public key was provided for verification`);
    } else if (tip.key_id !== undefined) {
      warnings.push(`tip ${tip.tip_id} declares key_id ${tip.key_id} but carries no signature (possible downgrade)`);
    }
  }
  if (opts.require_signatures && signaturesVerified === 0) {
    return broken('SIGNATURE_REQUIRED', { message: 'requireSignatures is set but no signature was verified' });
  }
  if (windowed) {
    return {
      status: 'PARTIAL', chain_id: chainId, reason: 'WINDOWED',
      details: {
        message: `window seq ${first.seq}..${last.seq}: every link, seq and chain hash inside it verified; its first entry is not anchored to genesis (its prev_chain_hash is not checked against any earlier entry)`,
        window_from: first.seq, window_to: last.seq, unanchored_seq: first.seq, unanchored_prev_chain_hash: first.prev_chain_hash,
        ward_version: last.ward_version, entry_count: entries.length, head_seq: last.seq, head_chain_hash: last.chain_hash,
        genesis_verified: false, tips_verified: tipsVerified, signatures_verified: signaturesVerified,
        tips_outside_window: tipsOutsideWindow, warnings,
      },
    };
  }
  return {
    status: 'INTACT', chain_id: chainId, ward_version: last.ward_version, entry_count: entries.length, head_seq: last.seq,
    head_chain_hash: last.chain_hash, genesis_verified: true, tips_verified: tipsVerified, signatures_verified: signaturesVerified, warnings,
  };
}

// The Go verifier's key set route for a tip: the artifact rules with purpose
// "ward-tip", signed bytes = the tip_chain_hash text, claimed time = created_at.
// A sig that is not strict standard base64 cannot verify.
async function keysetTip(tip, tipHash, ctx) {
  let sigB64u = '!';
  if (typeof tip.sig === 'string') {
    const raw = decodeBase64StdStrict(tip.sig);
    if (raw) sigB64u = b64urlEncode(raw);
  }
  return verifyArtifact({
    alg: 'Ed25519', key_id: str(tip.key_id), purpose: 'ward-tip', sig: sigB64u,
    signed_bytes: utf8(tipHash), claimed_time: str(tip.created_at), embedded_public_key: null, time_proof: null,
  }, ctx);
}

// ---------------------------------------------------------------------------
// Keys from user input
// ---------------------------------------------------------------------------

const SPKI_ED25519_PREFIX = '302a300506032b6570032100';

// A tip public key as PEM (SPKI Ed25519) or base64url of the 32 raw bytes.
export function parsePublicKey(text) {
  const t = String(text).trim();
  const pem = /^-----BEGIN PUBLIC KEY-----([\s\S]*?)-----END PUBLIC KEY-----$/.exec(t);
  if (pem) {
    const der = decodeBase64StdStrict(pem[1].replace(/\s+/g, ''));
    if (!der || der.length !== 44 || toHex(der.slice(0, 12)) !== SPKI_ED25519_PREFIX) fail('INPUT', 'the PEM is not an Ed25519 SPKI public key');
    return der.slice(12);
  }
  const raw = decodeBase64Url(t);
  if (!raw || raw.length !== 32) fail('INPUT', 'the public key is neither PEM (SPKI Ed25519) nor base64url of 32 raw bytes');
  return raw;
}

// Pinned keys (roots or time authorities): one {key_id, alg, public_key} or an array of them.
export function parsePinned(value, what) {
  const v = isObject(value) ? [value] : value;
  const keys = pinnedKeysFromValue(v);
  if (keys.length === 0) fail('INPUT', what + ': no pinned key ({key_id, alg, public_key})');
  for (const k of keys) {
    if (!k.key_id || !k.alg || !k.public_key) fail('INPUT', what + ': a pinned key needs string key_id, alg and public_key');
  }
  return keys;
}

// ---------------------------------------------------------------------------
// One entry point for the page: detect the input, verify, explain
// ---------------------------------------------------------------------------

function firstNonBlank(bytes) {
  for (const b of bytes) if (b !== 0x20 && b !== 0x09 && b !== 0x0a && b !== 0x0d) return b;
  return -1;
}

function parseInputJson(bytesOrText, what) {
  try {
    return typeof bytesOrText === 'string' ? parseJson(bytesOrText) : parseJsonBytes(bytesOrText);
  } catch (e) {
    fail('INPUT', what + ' is not valid JSON: ' + e.message);
  }
}

// input: {bundle: Uint8Array, keyset?: string, roots?: string, tsa?: string,
//         purpose?: string, claimed_time?: string, last_seen_seq?: string,
//         tip_public_key?: string, require_signatures?: boolean}
// Returns {kind, outcome, result, explanation}. Throws WardError 'INPUT' for
// input that is not a verifiable bundle (nothing was verified).
export async function verifyBundle(input) {
  const blank = (s) => s === undefined || s === null || String(s).trim() === '';
  let bundle = input.bundle;
  if (!(bundle instanceof Uint8Array) || bundle.length === 0) fail('INPUT', 'no bundle given');
  const text = decodeUtf8Strict(bundle);
  if (text.ok && /^[\s0-9a-fA-F]+$/.test(text.text) && firstNonBlank(bundle) !== 0x7b) {
    const h = fromHex(text.text.replace(/\s+/g, ''));
    if (h) bundle = h; // a COSE_Sign1 pasted as hex
  }

  const ctx = { keyset: null, pinned_roots: [], last_seen_seq: null, trusted_time_authorities: [] };
  if (!blank(input.keyset)) {
    ctx.keyset = parseInputJson(input.keyset, 'The key set');
    if (blank(input.roots)) fail('INPUT', 'a key set needs at least one pinned root key to check it against');
    ctx.pinned_roots = parsePinned(parseInputJson(input.roots, 'The pinned root'), 'pinned root');
  } else if (!blank(input.roots)) {
    fail('INPUT', 'a pinned root was given without a key set');
  }
  if (!blank(input.tsa)) ctx.trusted_time_authorities = parsePinned(parseInputJson(input.tsa, 'The time authority key'), 'time authority');
  if (!blank(input.last_seen_seq)) {
    const n = Number(String(input.last_seen_seq).trim());
    if (!Number.isFinite(n)) fail('INPUT', 'the last seen key set seq must be a number');
    ctx.last_seen_seq = n;
  }

  if (firstNonBlank(bundle) === 0x5b) fail('INPUT', 'the bundle is a JSON array; give a chain export object, a signed envelope object or a COSE_Sign1 file');
  if (firstNonBlank(bundle) === 0x7b) {
    let doc;
    try {
      doc = parseJsonBytes(bundle);
    } catch (e) {
      if (e.code === 'DUPLICATE_KEY') {
        // A duplicate member name is a Step 0 failure (VERIFICATION.md section 3, Step 0.1).
        const result = { status: 'BROKEN', chain_id: '', reason: 'SCHEMA_INVALID', details: { rule: 'duplicate-member-name', message: e.message } };
        return { kind: 'chain', outcome: 'fail', result, explanation: explainChain(result) };
      }
      fail('INPUT', 'the bundle is not valid JSON: ' + e.message);
    }
    if (has(doc, 'entries')) {
      if (typeof get(doc, 'chain_id') !== 'string') fail('INPUT', 'a chain export needs a string chain_id');
      if (!Array.isArray(get(doc, 'entries'))) fail('INPUT', 'a chain export needs an entries array');
      const tipsV = get(doc, 'tips');
      if (tipsV != null && !Array.isArray(tipsV)) fail('INPUT', 'tips must be an array');
      const opts = { tips: tipsV ?? null, require_signatures: !!input.require_signatures };
      if (!blank(input.tip_public_key)) {
        if (ctx.keyset) fail('INPUT', 'give either a tip public key or a key set, not both');
        opts.public_key = parsePublicKey(input.tip_public_key);
      }
      if (ctx.keyset) opts.keyset_context = ctx;
      const result = await verifyChain(get(doc, 'chain_id'), get(doc, 'entries'), opts);
      return { kind: 'chain', outcome: chainOutcome(result), result, explanation: explainChain(result) };
    }
    if (has(doc, 'message') || has(doc, 'signature')) {
      if (ctx.keyset && blank(input.purpose)) fail('INPUT', 'name the purpose the signing key must hold (for example report or ward-tip)');
      const msg = get(doc, 'message');
      const claimed = blank(input.claimed_time) ? str(get(msg, 'issued_at')) : String(input.claimed_time).trim();
      const result = await verifyJsonEnvelope(doc, { ...ctx, purpose: blank(input.purpose) ? '' : String(input.purpose).trim(), claimed_time: claimed });
      return { kind: 'json-envelope', outcome: artifactOutcome(result), result, explanation: explainArtifact(result, 'JSON envelope') };
    }
    fail('INPUT', 'the JSON is neither a WARD chain export ({chain_id, entries, tips?}) nor a signed envelope ({message, signature})');
  }

  if (ctx.keyset && blank(input.purpose)) fail('INPUT', 'name the purpose the signing key must hold (for example report or ward-tip)');
  let claimed = blank(input.claimed_time) ? '' : String(input.claimed_time).trim();
  if (!claimed) {
    const p = cosePayload(bundle);
    if (p) {
      try {
        claimed = str(get(parseJsonBytes(p), 'issued_at'));
      } catch {
        claimed = '';
      }
    }
  }
  const result = await verifyCoseSign1(bundle, { ...ctx, purpose: blank(input.purpose) ? '' : String(input.purpose).trim(), claimed_time: claimed });
  return { kind: 'cose-sign1', outcome: artifactOutcome(result), result, explanation: explainArtifact(result, 'COSE_Sign1 envelope') };
}

function chainOutcome(r) {
  if (r.status === 'INTACT') return 'pass';
  if (r.status === 'BROKEN') return 'fail';
  return 'partial';
}

function artifactOutcome(r) {
  if (r.result === 'VALID') return 'pass';
  if (r.result === 'INTEGRITY_ONLY') return 'partial';
  return 'fail';
}

// ---------------------------------------------------------------------------
// Plain-English explanations
// ---------------------------------------------------------------------------

function q(v) {
  if (v === undefined) return '(absent)';
  return typeof v === 'string' ? v : JSON.stringify(v);
}

function at(d) {
  const id = d.ward_entry_id !== undefined ? ' (' + q(d.ward_entry_id) + ')' : '';
  return 'Entry seq ' + q(d.seq) + id;
}

const SCHEMA_RULES = {
  'required-field': 'a required field is missing or is not a non-empty string',
  'no-null-hash-body-member': 'a hashed field is null',
  'seq-range': 'seq is not an integer between 1 and 2^53 - 1',
  hex64: 'a hash field is not 64 lowercase hex characters',
  enum: 'source_kind is not one of AEE, AOCL, VOLT, WARD, EXTERNAL',
  'reserved-delimiter': 'chain_id contains the reserved "::"',
  'nfc-well-formed': 'a hashed string is not well-formed Unicode in NFC',
  'duplicate-member-name': 'the file repeats a JSON member name, so one set of bytes could carry two different values',
};

export function explainChain(r) {
  const d = r.details || {};
  switch (r.status === 'INTACT' ? 'INTACT' : r.reason) {
    case 'INTACT': {
      const sig = r.signatures_verified > 0 ? ', ' + r.signatures_verified + ' tip signature(s) verified' : '';
      return 'INTACT: all ' + r.entry_count + ' entries recompute and link from genesis to seq ' + r.head_seq + sig + '. Nothing was changed, inserted, removed or reordered.' +
        (r.warnings.length ? ' Warnings: ' + r.warnings.length + '.' : '');
    }
    case 'SCHEMA_INVALID':
      if (d.rule === 'duplicate-member-name') return 'BROKEN (SCHEMA_INVALID): ' + SCHEMA_RULES[d.rule] + '.';
      return 'BROKEN (SCHEMA_INVALID): ' + at(d) + ' is malformed: ' + (SCHEMA_RULES[d.rule] || 'it fails the entry schema') + (d.field ? ' (field ' + d.field + ')' : '') + '. No hash was trusted.';
    case 'GENESIS_MISMATCH':
      return 'BROKEN (GENESIS_MISMATCH): the first entry does not start from this chain\'s genesis hash, so the chain was cut, re-rooted or belongs to another chain. Expected prev_chain_hash ' + q(d.expected) + ', found ' + q(d.found) + '.';
    case 'SEQ_INVALID':
      return 'BROKEN (SEQ_INVALID): expected seq ' + q(d.expected_seq) + ' but found seq ' + q(d.found_seq) + ' (' + q(d.ward_entry_id) + '), so an entry is missing, repeated or out of order.';
    case 'CHAIN_LINK_BROKEN':
      return 'BROKEN (CHAIN_LINK_BROKEN): ' + at(d) + ' does not link to the entry before it: its prev_chain_hash is ' + q(d.found_prev) + ' but the previous chain_hash is ' + q(d.expected_prev) + '. An entry before it was removed, inserted or changed.';
    case 'CHAIN_HASH_MISMATCH':
      if (d.expected_chain_hash === undefined) return 'BROKEN (CHAIN_HASH_MISMATCH): ' + at(d) + ' declares a ward_version this verifier does not know (' + q(d.ward_version) + '), so its hash cannot be recomputed.';
      return 'BROKEN (CHAIN_HASH_MISMATCH): ' + at(d) + ' was changed after it was witnessed: the chain hash recomputed from its own fields is ' + q(d.expected_chain_hash) + ' but the entry says ' + q(d.found_chain_hash) + '.';
    case 'VERSION_DOWNGRADE':
      return 'BROKEN (VERSION_DOWNGRADE): ' + at(d) + ' uses the old 0.1 hash scheme after a 0.2 entry, which a writer never does.';
    case 'DUPLICATE_SOURCE':
      return 'BROKEN (DUPLICATE_SOURCE): entry seq ' + q(d.seq) + ' witnesses ' + q(d.source_kind) + ' ' + q(d.source_id) + ' a second time.';
    case 'TIP_MISMATCH':
      return 'BROKEN (TIP_MISMATCH): tip ' + q(d.tip_id) + ' claims chain hash ' + q(d.found) + ' at seq ' + q(d.tip_seq) + ' but the entry there has ' + q(d.expected) + '.';
    case 'KEY_ID_MISMATCH':
      return 'BROKEN (KEY_ID_MISMATCH): tip ' + q(d.tip_id) + ' at seq ' + q(d.tip_seq) + ' names key ' + q(d.found_key_id) + ' but the key given is ' + q(d.expected_key_id) + '.';
    case 'TIP_SIGNATURE_INVALID':
      return 'BROKEN (TIP_SIGNATURE_INVALID): the signature on tip ' + q(d.tip_id) + ' at seq ' + q(d.tip_seq) + ' does not verify' + (d.key_result ? ' (key set result ' + d.key_result + ': ' + (ARTIFACT_TEXT[d.key_result] || '') + ')' : ' with the key given') + '.';
    case 'SIGNATURE_REQUIRED':
      return 'BROKEN (SIGNATURE_REQUIRED): signatures were required but ' + (d.tip_id !== undefined ? 'tip ' + q(d.tip_id) + ' at seq ' + q(d.tip_seq) + ' is unsigned' : 'no tip signature was verified') + '.';
    case 'INCOMPLETE_CHAIN':
      return 'PARTIAL (INCOMPLETE_CHAIN): a tip refers to seq ' + q(d.tip_references_seq) + ' but the export stops at seq ' + q(d.verified_through_seq) + '. Every entry present verified; the rest is missing.';
    case 'WINDOWED':
      return 'PARTIAL (WINDOWED): entries ' + q(d.window_from) + ' to ' + q(d.window_to) + ' all recompute and link, but the export starts at seq ' + q(d.unanchored_seq) + ', so nothing here proves what came before it.';
    case 'NFC_UNVERIFIABLE':
      return 'UNVERIFIABLE (NFC_UNVERIFIABLE): ' + at(d) + ' field ' + q(d.field) + ' holds a character this browser\'s Unicode data does not know, so its normal form cannot be decided. Not accepted; try a newer browser or another verifier.';
    default:
      return r.status + ' (' + r.reason + ')';
  }
}

const ARTIFACT_TEXT = {
  VALID: 'the signature verifies with a key the pinned root vouches for, for this purpose, inside its validity window',
  INTEGRITY_ONLY: 'the bytes are intact under the key the artifact carries itself, but nothing proves who holds that key',
  UNSUPPORTED_ALG: 'the signature algorithm is not Ed25519',
  ARTIFACT_INVALID: 'the claimed signing time is not a strict UTC time (YYYY-MM-DDTHH:MM:SS[.f]Z)',
  UNKNOWN_KEY: 'the signing key is not in the key set (or no key set was given)',
  KEY_ID_MISMATCH: 'the key listed under this key_id does not derive to that key_id',
  KEY_PURPOSE: 'the signing key is not allowed for this purpose',
  EMBEDDED_KEY_MISMATCH: 'the public key inside the artifact is not the key the key set lists',
  SIGNATURE_INVALID: 'the signature does not match the signed bytes, so the content or the signature was changed',
  KEY_REVOKED: 'the signing key is revoked and no independent time proof shows the signature predates the revocation',
  KEY_OUTSIDE_WINDOW: 'the signing time falls outside the key\'s validity window',
  KEYSET_INVALID: 'the key set document is malformed',
  KEYSET_SIGNATURE_INVALID: 'the key set is not signed by every pinned root key',
  KEYSET_ROLLBACK: 'the key set is older (lower seq) than one already seen',
  CANON_UNKNOWN: 'the envelope does not declare the jcs-rfc8785 canonical form',
  CANON_MISMATCH: 'the signed message is not in its own canonical form',
  COSE_MALFORMED: 'the COSE_Sign1 bytes are not a well-formed envelope',
  COSE_HEADER_INVALID: 'the COSE headers are wrong (alg or kid outside the protected header, or no 8-byte kid)',
  DEPTH_EXCEEDED: 'the JSON nests deeper than 128 levels',
};

export function explainArtifact(r, what = 'artifact') {
  const base = r.result + ': ' + (ARTIFACT_TEXT[r.result] || 'see KEYSET.md section 7') + '.';
  const extra = [];
  if (r.key_id) extra.push('Decided against key ' + r.key_id + '.');
  if (r.notes.includes('SIGNED_BEFORE_REVOCATION')) extra.push('Note SIGNED_BEFORE_REVOCATION: a trusted time proof shows it was signed before the key was revoked.');
  if (r.warnings.includes('TIME_UNCORROBORATED')) extra.push('Warning TIME_UNCORROBORATED: the key is retired and the signing time is only the artifact\'s own claim.');
  if (r.warnings.includes('TIME_PROOF_INVALID')) extra.push('Warning TIME_PROOF_INVALID: the time proof was ignored because it did not check out.');
  if (r.detail && r.result !== 'VALID') extra.push('Detail: ' + r.detail + '.');
  return 'The ' + what + ' is ' + base + (extra.length ? ' ' + extra.join(' ') : '');
}
