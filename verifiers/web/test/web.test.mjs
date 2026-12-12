// The web verifier beyond the shared vectors: tampered bundles fail with a
// plain-English reason naming what broke, the page's own entry point
// (verifyBundle) on each input kind, the key set route for tip signatures,
// the Ed25519 self-test, and the reproducible build (two builds are
// byte-identical, the committed page and SHA256SUMS match, the page inlines
// the tested module unchanged and can make no request).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import * as W from '../src/ward-verify.mjs';
import { assemble, WEB_DIR, OUTPUT } from '../build.mjs';
import { load } from './vectors.mjs';

const get = (o, k) => (o != null && Object.prototype.hasOwnProperty.call(o, k) ? o[k] : undefined);
const plain = (v) => JSON.parse(JSON.stringify(v));
const bytesOf = (v) => W.utf8(JSON.stringify(v));

function chainVector(name) {
  return plain(get(load('chain/cases.json'), 'vectors').find((v) => get(v, 'name') === name).input);
}

function envelopeVector(name) {
  return get(load('envelope/cases.json'), 'vectors').find((v) => get(v, 'name') === name);
}

async function keyFromSeed(seedHex) {
  const pkcs8 = new Uint8Array([...W.fromHex('302e020100300506032b657004220420'), ...W.fromHex(seedHex)]);
  return crypto.subtle.importKey('pkcs8', pkcs8, { name: 'Ed25519' }, false, ['sign']);
}

test('Ed25519 self-test passes (RFC 8032 test 1 verifies, a flipped bit fails)', async () => {
  const st = await W.ed25519SelfTest();
  assert.equal(st.ok, true, st.reason);
});

// --- tampered chain exports ---------------------------------------------------

test('intact chain export verifies INTACT through the page entry point', async () => {
  const inp = chainVector('v0_2_chain_intact');
  const out = await W.verifyBundle({ bundle: bytesOf({ chain_id: inp.chain_id, entries: inp.entries, tips: inp.tips }) });
  assert.equal(out.kind, 'chain');
  assert.equal(out.result.status, 'INTACT');
  assert.equal(out.outcome, 'pass');
  assert.match(out.explanation, /^INTACT: all \d+ entries recompute and link/);
});

test('tampered entry field: BROKEN CHAIN_HASH_MISMATCH naming the entry seq and the check', async () => {
  const inp = chainVector('v0_2_chain_intact');
  inp.entries[1].source_id = 'aee-p9-2-edited';
  const out = await W.verifyBundle({ bundle: bytesOf({ chain_id: inp.chain_id, entries: inp.entries }) });
  assert.equal(out.result.status, 'BROKEN');
  assert.equal(out.result.reason, 'CHAIN_HASH_MISMATCH');
  assert.equal(out.result.details.seq, 2);
  assert.equal(out.outcome, 'fail');
  assert.match(out.explanation, /^BROKEN \(CHAIN_HASH_MISMATCH\): Entry seq 2 \(01WARD-P9-E002\) was changed after it was witnessed: the chain hash recomputed from its own fields is [0-9a-f]{64} but the entry says [0-9a-f]{64}\.$/);
});

test('deleted entry: BROKEN SEQ_INVALID naming the missing seq', async () => {
  const inp = chainVector('v0_2_chain_intact');
  inp.entries.splice(1, 1);
  const out = await W.verifyBundle({ bundle: bytesOf({ chain_id: inp.chain_id, entries: inp.entries }) });
  assert.equal(out.result.reason, 'SEQ_INVALID');
  assert.match(out.explanation, /expected seq 2 but found seq 3 .*an entry is missing, repeated or out of order/);
});

test('re-linked entry: BROKEN CHAIN_LINK_BROKEN naming the entry', async () => {
  const inp = chainVector('v0_2_chain_intact');
  inp.entries[2].prev_chain_hash = 'f'.repeat(64);
  const out = await W.verifyBundle({ bundle: bytesOf({ chain_id: inp.chain_id, entries: inp.entries }) });
  assert.equal(out.result.reason, 'CHAIN_LINK_BROKEN');
  assert.match(out.explanation, /^BROKEN \(CHAIN_LINK_BROKEN\): Entry seq 3 .* does not link to the entry before it/);
});

test('forged tip signature: BROKEN TIP_SIGNATURE_INVALID naming the tip', async () => {
  const inp = chainVector('sdk_valid_chain_with_tip');
  const good = await W.verifyBundle({ bundle: bytesOf({ chain_id: inp.chain_id, entries: inp.entries, tips: inp.tips }), tip_public_key: inp.public_key_pem });
  assert.equal(good.result.status, 'INTACT');
  assert.equal(good.result.signatures_verified, 1);
  const sig = inp.tips[0].sig;
  inp.tips[0].sig = (sig[0] === 'A' ? 'B' : 'A') + sig.slice(1);
  const out = await W.verifyBundle({ bundle: bytesOf({ chain_id: inp.chain_id, entries: inp.entries, tips: inp.tips }), tip_public_key: inp.public_key });
  assert.equal(out.result.reason, 'TIP_SIGNATURE_INVALID');
  assert.match(out.explanation, /the signature on tip \S+ at seq \d+ does not verify with the key given/);
});

test('duplicate JSON member name in a chain export: BROKEN SCHEMA_INVALID with a plain reason', async () => {
  const inp = chainVector('v0_2_chain_intact');
  const text = JSON.stringify({ chain_id: inp.chain_id, entries: inp.entries }).replace('"source_id":"aee-p9-2"', '"source_id":"aee-p9-2","source_id":"other"');
  const out = await W.verifyBundle({ bundle: W.utf8(text) });
  assert.equal(out.result.reason, 'SCHEMA_INVALID');
  assert.match(out.explanation, /repeats a JSON member name/);
});

// --- key set route for tip signatures (the Go verifier's chain -keyset mode) ----

async function signedTipChain(signWhat) {
  const inp = chainVector('v0_2_chain_intact');
  const head = inp.entries[inp.entries.length - 1];
  const keys = get(load('keyset/test-keys.json'), 'keys');
  const active = keys.find((k) => get(k, 'name') === 'active');
  const priv = await keyFromSeed(get(active, 'seed_hex'));
  const sig = new Uint8Array(await crypto.subtle.sign({ name: 'Ed25519' }, priv, W.utf8(signWhat(head.chain_hash))));
  const tip = { tip_id: 'tip-p8-1', tip_seq: head.seq, tip_chain_hash: head.chain_hash, key_id: get(active, 'key_id'), sig: Buffer.from(sig).toString('base64'), created_at: '2026-11-21T10:00:00Z' };
  const ks = load('keyset/keyset-valid.json');
  return { bundle: bytesOf({ chain_id: inp.chain_id, entries: inp.entries, tips: [tip] }), keyset: JSON.stringify(plain(get(ks, 'keyset'))), roots: JSON.stringify(plain(get(ks, 'pinned_roots'))) };
}

test('tip signed by a key set key verifies INTACT through the key set', async () => {
  const out = await W.verifyBundle(await signedTipChain((h) => h));
  assert.equal(out.result.status, 'INTACT', JSON.stringify(out.result));
  assert.equal(out.result.signatures_verified, 1);
});

test('tip signature over other bytes fails through the key set with the rule engine code', async () => {
  const out = await W.verifyBundle(await signedTipChain((h) => h + 'x'));
  assert.equal(out.result.reason, 'TIP_SIGNATURE_INVALID');
  assert.equal(out.result.details.key_result, 'SIGNATURE_INVALID');
  assert.match(out.explanation, /key set result SIGNATURE_INVALID/);
});

// --- envelopes through the page entry point -----------------------------------

function envelopeInput(v, mutate) {
  const inp = get(v, 'inputs');
  const env = plain(get(get(inp, 'envelope'), 'json'));
  if (mutate) mutate(env);
  return {
    bundle: bytesOf(env), keyset: JSON.stringify(plain(get(inp, 'keyset'))), roots: JSON.stringify(plain(get(inp, 'pinned_roots'))),
    purpose: get(inp, 'purpose'), claimed_time: get(inp, 'claimed_time'),
  };
}

test('JSON envelope: VALID, then a tampered message fails SIGNATURE_INVALID with a plain reason', async () => {
  const v = envelopeVector('JSON_VALID');
  const ok = await W.verifyBundle(envelopeInput(v));
  assert.equal(ok.kind, 'json-envelope');
  assert.equal(ok.result.result, 'VALID');
  const bad = await W.verifyBundle(envelopeInput(v, (env) => {
    const k = Object.keys(env.message).find((x) => typeof env.message[x] === 'string');
    env.message[k] = env.message[k] + ' (edited)';
  }));
  assert.equal(bad.result.result, 'SIGNATURE_INVALID');
  assert.match(bad.explanation, /^The JSON envelope is SIGNATURE_INVALID: the signature does not match the signed bytes, so the content or the signature was changed\./);
});

test('COSE_Sign1: VALID as binary and as pasted hex, a flipped signature byte fails', async () => {
  const v = envelopeVector('COSE_VALID');
  const inp = get(v, 'inputs');
  const hex = get(get(inp, 'envelope'), 'cose_hex');
  const base = { keyset: JSON.stringify(plain(get(inp, 'keyset'))), roots: JSON.stringify(plain(get(inp, 'pinned_roots'))), purpose: get(inp, 'purpose'), claimed_time: get(inp, 'claimed_time') };
  const bin = await W.verifyBundle({ ...base, bundle: W.fromHex(hex) });
  assert.equal(bin.kind, 'cose-sign1');
  assert.equal(bin.result.result, 'VALID');
  const pasted = await W.verifyBundle({ ...base, bundle: W.utf8(hex + '\n') });
  assert.equal(pasted.result.result, 'VALID');
  const tampered = W.fromHex(hex);
  tampered[tampered.length - 1] ^= 0x01;
  const bad = await W.verifyBundle({ ...base, bundle: tampered });
  assert.equal(bad.result.result, 'SIGNATURE_INVALID');
  assert.match(bad.explanation, /^The COSE_Sign1 envelope is SIGNATURE_INVALID/);
});

test('input that is not a bundle is refused as INPUT, never given a verdict', async () => {
  await assert.rejects(W.verifyBundle({ bundle: W.utf8('[1,2]') }), (e) => e.code === 'INPUT');
  await assert.rejects(W.verifyBundle({ bundle: W.utf8('{"hello": 1}') }), (e) => e.code === 'INPUT');
  await assert.rejects(W.verifyBundle({ bundle: W.utf8('{"message": {}, "signature": {}}'), keyset: '{}' }), (e) => e.code === 'INPUT');
});

// --- reproducible build ---------------------------------------------------------

test('two builds are byte-identical and match the committed page, SHA256SUMS and SRI', () => {
  const a = assemble();
  const b = assemble();
  assert.ok(a.bytes.equals(b.bytes), 'two builds differ');
  for (const [name, bytes] of Object.entries(a.files)) {
    assert.ok(readFileSync(join(WEB_DIR, name)).equals(bytes), `${name} is stale: run node verifiers/web/build.mjs`);
  }
  const page = readFileSync(join(WEB_DIR, OUTPUT));
  const sha256 = createHash('sha256').update(page).digest('hex');
  assert.equal(readFileSync(join(WEB_DIR, 'SHA256SUMS'), 'utf8'), `${sha256}  ${OUTPUT}\n`);
  const sri = 'sha384-' + createHash('sha384').update(page).digest('base64');
  assert.equal(readFileSync(join(WEB_DIR, 'SRI'), 'utf8'), `${sri}  ${OUTPUT}\n`);
});

test('the page inlines the tested module unchanged and can make no request', () => {
  const html = readFileSync(join(WEB_DIR, OUTPUT), 'utf8');
  const open = '<script type="module">';
  const start = html.indexOf(open);
  assert.ok(start > 0);
  const script = html.slice(start + open.length, html.indexOf('</script>', start));
  const moduleSrc = readFileSync(join(WEB_DIR, 'src', 'ward-verify.mjs'), 'utf8');
  assert.ok(script.startsWith(moduleSrc), 'the inline script does not start with src/ward-verify.mjs byte for byte');
  assert.equal(html.split('<script').length - 1, 1, 'exactly one script element');
  assert.ok(!/\s(src|href|action)\s*=/i.test(html), 'no src, href or action attribute');
  assert.ok(!/https?:\/\//i.test(html), 'no http(s) URL anywhere in the page');
  const csp = /<meta http-equiv="Content-Security-Policy" content="([^"]+)">/.exec(html)[1];
  assert.match(csp, /^default-src 'none'; /);
  assert.match(csp, /connect-src 'none'/);
  const scriptHash = createHash('sha256').update(script, 'utf8').digest('base64');
  assert.ok(csp.includes(`script-src 'sha256-${scriptHash}'`), 'CSP does not pin the inline script hash');
});
