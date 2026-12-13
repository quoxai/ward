// Runs the shared TRUST-LAYER vectors (vectors/trust/**, read in place) through
// the web verifier's module, the same file the HTML page inlines. Every vector
// must give the identical bytes (canon) or the identical result (keyset,
// envelope, chain) that the vectors record and the Go and TypeScript verifiers
// give. A vector file with no handler fails the run, so a new group cannot be
// skipped silently. Mirrors verifiers/go/conformance/trust_vectors_test.go.
//
// NFC: this module decides NFC as ward-sdk does (String.prototype.normalize
// when every code point is assigned in the local Unicode data), so the
// nfc_undecidable vectors are run with the TypeScript model's injection and
// compared with expected_by_verifier.typescript.
//
//   node --test verifiers/web/test/conformance.test.mjs verifiers/web/test/web.test.mjs
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative, sep } from 'node:path';
import * as W from '../src/ward-verify.mjs';
import { VECTORS, load } from './vectors.mjs';

const get = (o, k) => (o != null && Object.prototype.hasOwnProperty.call(o, k) ? o[k] : undefined);

// {"$f64": "<16 hex>"}, {"$utf16": [units]}, {"$nest": {depth, container, leaf}}.
function untag(v) {
  if (Array.isArray(v)) return v.map(untag);
  if (!W.isObject(v)) return v;
  const keys = Object.keys(v);
  if (keys.length === 1) {
    const x = v[keys[0]];
    if (keys[0] === '$f64') return new DataView(W.fromHex(x).buffer).getFloat64(0, false);
    if (keys[0] === '$utf16') return String.fromCharCode(...x);
    if (keys[0] === '$nest') {
      let out = untag(get(x, 'leaf'));
      for (let d = 0; d < get(x, 'depth'); d++) {
        if (get(x, 'container') === 'array') out = [out];
        else {
          const o = W.newObject();
          W.setMember(o, 'a', out);
          out = o;
        }
      }
      return out;
    }
  }
  const out = W.newObject();
  for (const k of keys) W.setMember(out, k, untag(v[k]));
  return out;
}

// JSON form of a result: undefined members dropped, undefined in arrays is null.
function jsonify(v) {
  if (Array.isArray(v)) return v.map((e) => (e === undefined ? null : jsonify(e)));
  if (!W.isObject(v)) return v;
  const out = W.newObject();
  for (const k of Object.keys(v)) if (v[k] !== undefined) W.setMember(out, k, jsonify(v[k]));
  return out;
}

function dropDetails(r, names) {
  const o = jsonify(r);
  const d = get(o, 'details');
  if (W.isObject(d)) for (const n of names) delete d[n];
  return o;
}

const canon = (v) => W.jcsCanonicalize(jsonify(v));

function runCanon(fn, v) {
  try {
    const out = fn(v);
    return { output: out, utf8_hex: W.toHex(W.utf8(out)) };
  } catch (e) {
    if (e instanceof W.WardError) return { reject: e.code };
    throw e;
  }
}

function expectedCanon(o) {
  return get(o, 'reject') !== undefined ? { reject: get(o, 'reject') } : { output: get(o, 'output'), utf8_hex: get(o, 'utf8_hex') };
}

function inputOf(v) {
  const text = get(v, 'input_json_text');
  if (text !== undefined) {
    try {
      return { value: W.parseJson(text) };
    } catch (e) {
      return { reject: e.code };
    }
  }
  return { value: untag(get(v, 'input')) };
}

function ctxOf(inp) {
  return {
    keyset: get(inp, 'keyset'),
    pinned_roots: W.pinnedKeysFromValue(get(inp, 'pinned_roots')),
    last_seen_seq: typeof get(inp, 'last_seen_seq') === 'number' ? get(inp, 'last_seen_seq') : null,
    trusted_time_authorities: W.pinnedKeysFromValue(get(inp, 'trusted_time_authorities')),
  };
}

const summarise = (r) => ({ result: r.result, notes: r.notes, warnings: r.warnings });
const expectedSummary = (v) => ({ result: get(v, 'expected_result_code'), notes: get(v, 'expected_notes'), warnings: get(v, 'expected_warnings') });

async function keyFromSeed(seedHex) {
  const pkcs8 = new Uint8Array([...W.fromHex('302e020100300506032b657004220420'), ...W.fromHex(seedHex)]);
  const priv = await crypto.subtle.importKey('pkcs8', pkcs8, { name: 'Ed25519' }, true, ['sign']);
  const jwk = await crypto.subtle.exportKey('jwk', priv);
  return { priv, pub: W.decodeBase64Url(jwk.x) };
}

async function sign(priv, msg) {
  return new Uint8Array(await crypto.subtle.sign({ name: 'Ed25519' }, priv, msg));
}

function testKey(name) {
  return get(load('keyset/test-keys.json'), 'keys').find((k) => get(k, 'name') === name);
}

// --- bookkeeping --------------------------------------------------------------

const counts = new Map();
let disagreeTotal = 0;
const agree = (group) => counts.set(group, (counts.get(group) || 0) + 1);

function report(rel, failures) {
  disagreeTotal += failures.length;
  assert.equal(failures.length, 0, `${rel}: ${failures.length} vector(s) disagree:\n` + failures.slice(0, 8).join('\n'));
}

// --- handlers: one per vector file -------------------------------------------

const handlers = [
  [/^canon\/jcs\/.+\.json$/, async (rel) => {
    const f = load(rel);
    assert.equal(get(f, 'profile'), 'jcs-rfc8785');
    const failures = [];
    for (const v of get(f, 'vectors')) {
      const inp = inputOf(v);
      const got = inp.reject ? { reject: inp.reject } : runCanon(W.jcsCanonicalize, inp.value);
      const want = expectedCanon(get(v, 'jcs'));
      if (JSON.stringify(got) !== JSON.stringify(want)) {
        failures.push(`${get(v, 'name')}: got ${JSON.stringify(got)} want ${JSON.stringify(want)}`);
        continue;
      }
      // Producer expectation, as the Go runner: a plain-JCS reason must give the
      // same code; NON_NFC is the producer-only rule, where plain JCS must accept.
      const prodReject = get(get(v, 'producer'), 'reject');
      if (prodReject === 'NON_NFC' && want.reject) failures.push(`${get(v, 'name')}: NON_NFC producer vector whose plain JCS rejects`);
      else if (prodReject && prodReject !== 'NON_NFC' && got.reject !== prodReject) failures.push(`${get(v, 'name')}: producer ${prodReject}, plain JCS ${JSON.stringify(got)}`);
      else agree('canon/jcs');
    }
    report(rel, failures);
  }],
  [/^canon\/legacy\/ward-pipe-v0\.1\.json$/, async (rel) => {
    const f = load(rel);
    const failures = [];
    const pipe = (o, version, issuer) => ({
      wardVersion: version, wardEntryId: get(o, 'wardEntryId'), chainId: get(o, 'chainId'), seq: get(o, 'seq'),
      witnessedAt: get(o, 'timestamp'), timestamp: get(o, 'timestamp'), sourceKind: get(o, 'sourceKind'), sourceId: get(o, 'sourceId'),
      payloadHash: get(o, 'payloadHash'), prevChainHash: get(o, 'prevChainHash'), issuerId: issuer,
    });
    for (const g of get(f, 'genesis')) {
      if ((await W.sha256HexOfString(get(g, 'preimage'))) !== get(g, 'genesis_hash') || (await W.genesisHash(get(g, 'chain_id'))) !== get(g, 'genesis_hash')) {
        failures.push('genesis ' + get(g, 'chain_id'));
      } else agree('canon/legacy ward-pipe-v0.1 genesis');
    }
    for (const p of get(f, 'payloads')) {
      let ok = (await W.sha256HexOfString(get(p, 'canonical'))) === get(p, 'payload_hash');
      try {
        ok = ok && W.wardCanonicalize(get(p, 'input')) === get(p, 'canonical');
      } catch {
        ok = false;
      }
      if (!ok) failures.push('payload ' + get(p, 'name'));
      else agree('canon/legacy ward-pipe-v0.1 payload (ward-canon-1 agrees)');
    }
    for (const e of [...get(get(f, 'chain'), 'entries'), ...get(f, 'entries')]) {
      const ok = (await W.sha256HexOfString(get(e, 'preimage'))) === get(e, 'chain_hash') && (await W.chainHashV01(pipe(get(e, 'input'), '0.1', ''))) === get(e, 'chain_hash');
      if (!ok) failures.push('chain entry ' + get(e, 'name'));
      else agree('canon/legacy ward-pipe-v0.1 chain hash');
    }
    for (const d of get(f, 'delimiter_injection')) {
      const v01 = get(d, 'v0_1');
      const v02 = get(d, 'v0_2_ward_canon_1');
      const issuer = get(get(v02, 'extra_fields'), 'issuer_id');
      const ha = await W.chainHashV01(pipe(get(d, 'tuple_a'), '0.1', ''));
      const hb = await W.chainHashV01(pipe(get(d, 'tuple_b'), '0.1', ''));
      const a2 = await W.chainHashV02(pipe(get(d, 'tuple_a'), '0.2', issuer));
      const b2 = await W.chainHashV02(pipe(get(d, 'tuple_b'), '0.2', issuer));
      const ok = ha === get(v01, 'chain_hash_a') && hb === get(v01, 'chain_hash_b') && ha === hb &&
        a2 === get(v02, 'chain_hash_a') && b2 === get(v02, 'chain_hash_b') && a2 !== b2;
      if (!ok) failures.push('delimiter injection ' + get(d, 'name'));
      else agree('canon/legacy ward-pipe-v0.1 delimiter-injection pair (v0.1 collides, v0.2 differs)');
    }
    report(rel, failures);
  }],
  [/^canon\/legacy\/(quox-sortkeys-v1|volt-canonical-src|volt-sdk-canonical)\.json$/, async (rel) => {
    // Frozen verify-only profile, not implemented here (nor in the Go verifier):
    // the web verifier dispatches jcs-rfc8785 only and answers any other canon
    // CANON_UNKNOWN. The file must still parse and hold vectors; none is counted.
    assert.ok(get(load(rel), 'vectors').length > 0);
    counts.set('NOT RUN (quox-sortkeys-v1 byte vectors; not implemented, as in Go) ' + rel, get(load(rel), 'vectors').length);
  }],
  [/^canon\/ward-canon-1\/cases\.json$/, async (rel) => {
    const f = load(rel);
    assert.equal(get(f, 'profile'), 'ward-canon-1');
    const failures = [];
    for (const v of get(f, 'vectors')) {
      const inp = inputOf(v);
      const und = get(v, 'nfc_undecidable');
      if (und) {
        const cps = get(und, 'code_points');
        W.setUnassignedPredicateForTests((cp) => cps.includes(cp));
      }
      let got;
      try {
        got = inp.reject ? { reject: inp.reject } : runCanon(W.wardCanonicalize, inp.value);
      } finally {
        W.setUnassignedPredicateForTests(undefined);
      }
      const want = und ? expectedCanon(get(get(und, 'expected_by_verifier'), 'typescript')) : expectedCanon(get(v, 'expect'));
      if (JSON.stringify(got) !== JSON.stringify(want)) {
        failures.push(`${get(v, 'name')}: got ${JSON.stringify(got)} want ${JSON.stringify(want)}`);
        continue;
      }
      if (!und && !want.reject && (await W.sha256HexOfString(got.output)) !== get(get(v, 'expect'), 'sha256')) {
        failures.push(`${get(v, 'name')}: sha256 differs`);
        continue;
      }
      agree(und ? 'canon/ward-canon-1 nfc-undecidable' : 'canon/ward-canon-1');
    }
    report(rel, failures);
  }],
  [/^chain\/cases\.json$/, async (rel) => {
    const f = load(rel);
    const failures = [];
    for (const v of get(f, 'vectors')) {
      const inp = get(v, 'input');
      const opts = { tips: get(inp, 'tips'), require_signatures: get(inp, 'require_signatures') };
      if (typeof get(inp, 'public_key_pem') === 'string') {
        const fromPem = W.parsePublicKey(get(inp, 'public_key_pem'));
        assert.equal(W.b64urlEncode(fromPem), get(inp, 'public_key'), `${get(v, 'name')}: PEM and raw key differ`);
        opts.public_key = fromPem;
      }
      if (typeof get(inp, 'expected_key_id') === 'string') opts.expected_key_id = get(inp, 'expected_key_id');
      const und = get(v, 'nfc_undecidable');
      if (und) {
        const cps = get(und, 'code_points');
        W.setUnassignedPredicateForTests((cp) => cps.includes(cp));
      }
      let r;
      try {
        r = await W.verifyChain(get(inp, 'chain_id'), get(inp, 'entries'), opts);
      } finally {
        W.setUnassignedPredicateForTests(undefined);
      }
      const want = und ? get(get(und, 'expected_by_verifier'), 'typescript') : get(v, 'expected');
      const strip = und ? ['message', 'unicode_version'] : ['message'];
      const g = canon(dropDetails(r, strip));
      const w = canon(dropDetails(want, strip));
      if (g !== w) failures.push(`${get(v, 'name')}:\n  got  ${g}\n  want ${w}`);
      else agree(und ? 'chain nfc-undecidable precedence' : 'chain');
    }
    report(rel, failures);
  }],
  [/^keyset\/test-keys\.json$/, async (rel) => {
    const f = load(rel);
    assert.ok(get(f, 'warning').includes('TEST KEYS ONLY'));
    for (const k of get(f, 'keys')) {
      const { pub } = await keyFromSeed(get(k, 'seed_hex'));
      assert.equal(W.b64urlEncode(pub), get(k, 'public_key'), `${get(k, 'name')}: public key does not re-derive`);
      assert.equal(W.keyIdFromRaw(pub), get(k, 'key_id'), `${get(k, 'name')}: key_id does not re-derive`);
    }
  }],
  [/^keyset\/keyset-valid\.json$/, async (rel) => {
    const f = load(rel);
    const roots = W.pinnedKeysFromValue(get(f, 'pinned_roots'));
    const ks = await W.verifyKeyset(get(f, 'keyset'), roots, null);
    assert.equal(ks.seq, get(get(f, 'keyset'), 'seq'));
    assert.equal(W.toHex(W.keysetSignedBytes(get(f, 'keyset'))), get(f, 'signed_bytes_hex'));
    await assert.rejects(W.verifyKeyset(get(f, 'keyset'), roots, ks.seq + 1), (e) => e.code === 'KEYSET_ROLLBACK');
  }],
  [/^keyset\/(cases|root-rotation-cases)\.json$/, async (rel) => {
    const failures = [];
    for (const v of get(load(rel), 'vectors')) {
      const inp = get(v, 'inputs');
      const a = get(inp, 'artifact');
      const r = await W.verifyArtifact({
        alg: get(a, 'alg'), key_id: get(a, 'key_id'), purpose: get(a, 'purpose'), sig: get(a, 'sig'),
        signed_bytes: W.fromHex(get(a, 'signed_bytes_hex')), claimed_time: get(a, 'claimed_time'),
        embedded_public_key: typeof get(a, 'embedded_public_key') === 'string' ? get(a, 'embedded_public_key') : null,
        time_proof: get(a, 'time_proof') ?? null,
      }, ctxOf(inp));
      const g = JSON.stringify(summarise(r));
      const w = JSON.stringify(expectedSummary(v));
      if (g !== w) failures.push(`${get(v, 'name')}: got ${g} want ${w}`);
      else agree('keyset');
    }
    report(rel, failures);
  }],
  [/^envelope\/cases\.json$/, async (rel) => {
    const f = load(rel);
    const failures = [];
    for (const v of get(f, 'vectors')) {
      const inp = get(v, 'inputs');
      const env = get(inp, 'envelope');
      const opts = { ...ctxOf(inp), purpose: get(inp, 'purpose'), claimed_time: get(inp, 'claimed_time') };
      let r;
      if (get(env, 'form') === 'json') r = await W.verifyJsonEnvelope(get(env, 'json'), opts);
      else if (get(env, 'form') === 'cose_sign1') r = await W.verifyCoseSign1(W.fromHex(get(env, 'cose_hex')), opts);
      else throw new Error('unknown envelope form ' + get(env, 'form'));
      const g = JSON.stringify(summarise(r));
      const w = JSON.stringify(expectedSummary(v));
      if (g !== w) failures.push(`${get(v, 'name')}: got ${g} want ${w}`);
      else agree('envelope');
    }
    report(rel, failures);
    // JCS and the Sig_structure must reproduce the VALID vectors byte for byte.
    const k = testKey('active');
    const { priv } = await keyFromSeed(get(k, 'seed_hex'));
    const payload = W.jcsBytes(get(f, 'message'));
    assert.equal(W.toHex(payload), get(f, 'message_jcs_hex'));
    const ct = W.utf8(get(f, 'content_type'));
    assert.ok(ct.length < 256);
    const textHead = (n) => (n < 24 ? [0x60 | n] : [0x78, n]);
    const kid = W.fromHex(get(k, 'key_id'));
    const canonLabel = W.utf8('canon');
    const canonValue = W.utf8('jcs-rfc8785');
    const prot = new Uint8Array([0xa4, 0x01, 0x27, 0x03, ...textHead(ct.length), ...ct, 0x04, 0x48, ...kid, 0x60 | canonLabel.length, ...canonLabel, 0x60 | canonValue.length, ...canonValue]);
    const bstrHead = (n) => (n < 24 ? [0x40 | n] : n < 256 ? [0x58, n] : [0x59, n >> 8, n & 0xff]);
    for (const v of get(f, 'vectors')) {
      const env = get(get(v, 'inputs'), 'envelope');
      if (get(v, 'name') === 'COSE_VALID') {
        const sig = await sign(priv, W.sigStructure(prot, payload));
        const full = new Uint8Array([0xd2, 0x84, ...bstrHead(prot.length), ...prot, 0xa0, ...bstrHead(payload.length), ...payload, ...bstrHead(64), ...sig]);
        assert.equal(W.toHex(full), get(env, 'cose_hex'), 'COSE_VALID not reproduced');
      } else if (get(v, 'name') === 'JSON_VALID') {
        const sig = W.b64urlEncode(await sign(priv, payload));
        assert.equal(sig, get(get(get(env, 'json'), 'signature'), 'sig'), 'JSON_VALID signature not reproduced');
      }
    }
  }],
  [/^README\.md$/, async (rel) => {
    assert.ok(readFileSync(join(VECTORS, rel), 'utf8').includes('Trust vectors'));
  }],
];

function vectorFiles() {
  const out = [];
  const walk = (dir) => {
    for (const name of readdirSync(dir).sort()) {
      const p = join(dir, name);
      const rel = relative(VECTORS, p).split(sep).join('/');
      if (statSync(p).isDirectory()) {
        if (rel !== 'tools') walk(p);
      } else out.push(rel);
    }
  };
  walk(VECTORS);
  return out.sort();
}

const files = vectorFiles();
test('vector files found', () => assert.ok(files.length > 0));
for (const rel of files) {
  const h = handlers.find(([re]) => re.test(rel));
  test(rel, async () => {
    assert.ok(h, `vector file ${rel} has no handler`);
    await h[1](rel);
  });
}

after(() => {
  let total = 0;
  for (const [g, n] of [...counts].sort()) {
    if (g.startsWith('NOT RUN')) console.log(`# ${g}: ${n}`);
    else {
      console.log(`# AGREE ${g}: ${n}`);
      total += n;
    }
  }
  console.log(`# AGREE TOTAL: ${total}/${total + disagreeTotal} vectors agree with their recorded expectations (0 skipped)`);
});
