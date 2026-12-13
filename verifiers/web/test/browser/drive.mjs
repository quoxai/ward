// Real-browser run of ward-verify.html (TRUST-LAYER P8).
//
// Opens the committed page from file:// in Chromium and Firefox through
// Playwright and drives it as a person would: paste (or pick a file) into
// "What to verify", paste the tip public key, press Verify, then read the
// visible result. Each case comes from vectors/trust/chain/cases.json. The
// visible code must equal the vector's expected status (and reason), and the
// visible text must equal what the same module says under Node for the same
// input, so the browser and Node agree word for word.
//
// Playwright is NOT a dependency of anything that ships. Install it in a
// scratch directory and point PW_DIR at it (see verifiers/web/README.md,
// "Tested browsers"):
//
//   npm install --prefix "$PW_DIR" playwright@<version>
//   (cd "$PW_DIR" && npx playwright install --with-deps chromium firefox)
//   PW_DIR="$PW_DIR" node verifiers/web/test/browser/drive.mjs
//
// Exit 0 only when every case passes in every browser. SHOTS=1 also writes a
// screenshot of each result box to verifiers/web/test/browser/out/.
import { createRequire } from 'node:module';
import { mkdtempSync, mkdirSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import * as W from '../../src/ward-verify.mjs';
import { load } from '../vectors.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const PAGE = join(HERE, '..', '..', 'ward-verify.html');
const OUT = join(HERE, 'out');
if (!process.env.PW_DIR) {
  console.error('set PW_DIR to the directory playwright is installed in');
  process.exit(2);
}
const pw = createRequire(join(process.env.PW_DIR, 'node_modules', 'x.js'))('playwright');

const get = (o, k) => (o != null && Object.prototype.hasOwnProperty.call(o, k) ? o[k] : undefined);
const plain = (v) => JSON.parse(JSON.stringify(v));
const vectors = get(load('chain/cases.json'), 'vectors');
function vector(name) {
  const v = plain(vectors.find((x) => get(x, 'name') === name));
  const exp = v.expect || v.expected;
  return { input: v.input, code: exp.status + (exp.reason ? ' (' + exp.reason + ')' : '') };
}

// via: 'paste' fills the textarea, 'file' picks a file with the file input.
const CASES = [
  { id: 'pass-signed-tip-paste', vector: 'tip_signed_intact', key: 'public_key_pem', via: 'paste', outcome: 'pass' },
  { id: 'pass-signed-tip-file', vector: 'tip_signed_intact', key: 'public_key_pem', via: 'file', outcome: 'pass' },
  { id: 'tampered-entry-paste', vector: 'v0_2_issuer_id_tampered', key: null, via: 'paste', outcome: 'fail' },
  { id: 'tampered-tip-signature-file', vector: 'sdk_tampered_bad_signature', key: 'public_key_pem', via: 'file', outcome: 'fail' },
];

const scratch = mkdtempSync(join(tmpdir(), 'ward-browser-'));
const shots = process.env.SHOTS === '1';
if (shots) mkdirSync(OUT, { recursive: true });

async function runCase(page, c) {
  const { input, code } = vector(c.vector);
  const bundleText = JSON.stringify({ chain_id: input.chain_id, entries: input.entries, tips: input.tips ?? [] });
  const key = c.key ? input[c.key] : '';
  const node = await W.verifyBundle({ bundle: W.utf8(bundleText), tip_public_key: key });

  await page.goto(pathToFileURL(PAGE).href);
  await page.waitForFunction(() => !document.getElementById('cryptoStatus').classList.contains('pending'));
  const cryptoStatus = (await page.locator('#cryptoStatus').innerText()).trim();
  if (c.via === 'paste') {
    await page.locator('#bundleText').fill(bundleText);
  } else {
    const f = join(scratch, c.id + '.json');
    writeFileSync(f, bundleText);
    await page.locator('#bundlePick').setInputFiles(f);
    await page.waitForFunction(() => document.getElementById('bundleFile').textContent.startsWith('Loaded '));
  }
  if (key) await page.locator('#tipKeyText').fill(key);
  await page.locator('#verifyBtn').click();
  await page.locator('#result:not(.hidden)').waitFor({ state: 'visible' });
  const shownCode = (await page.locator('#resultCode').innerText()).trim();
  const shownText = (await page.locator('#resultText').innerText()).trim();
  const boxClass = await page.locator('#result').getAttribute('class');

  const problems = [];
  if (shownCode !== code) problems.push('code ' + JSON.stringify(shownCode) + ' != vector ' + JSON.stringify(code));
  if (shownText !== node.explanation) problems.push('text differs from Node: ' + JSON.stringify(node.explanation));
  if (!boxClass.split(' ').includes(c.outcome)) problems.push('result box class ' + JSON.stringify(boxClass) + ' lacks ' + c.outcome);
  if (c.outcome === 'fail' && !(shownText.startsWith(code + ': ') && shownText.length > code.length + 20)) problems.push('failure has no plain-English reason');
  if (c.outcome === 'pass' && !shownText.startsWith('INTACT: ')) problems.push('pass text does not start with INTACT');
  if (shots) await page.locator('#result').screenshot({ path: join(OUT, page.context().browser().browserType().name() + '-' + c.id + '.png') });
  return { id: c.id, vector: c.vector, via: c.via, cryptoStatus, shownCode, shownText, ok: problems.length === 0, problems };
}

let failed = 0;
const report = [];
for (const name of ['chromium', 'firefox']) {
  const browser = await pw[name].launch();
  const context = await browser.newContext({ offline: true });
  const page = await context.newPage();
  const requests = [];
  const errors = [];
  page.on('request', (r) => { if (!r.url().startsWith('file:')) requests.push(r.url()); });
  page.on('pageerror', (e) => errors.push(String(e)));
  page.on('console', (m) => { if (m.type() === 'error') errors.push(m.text()); });
  const ua = await page.evaluate(() => navigator.userAgent);
  const entry = { browser: name, version: browser.version(), userAgent: ua, cases: [] };
  for (const c of CASES) {
    const r = await runCase(page, c);
    entry.cases.push(r);
    if (!r.ok) failed++;
    console.log((r.ok ? 'PASS ' : 'FAIL ') + name + ' ' + browser.version() + ' ' + c.id + '\n  status: ' + r.cryptoStatus + '\n  code:   ' + r.shownCode + '\n  text:   ' + r.shownText + (r.problems.length ? '\n  PROBLEMS: ' + r.problems.join('; ') : ''));
  }
  entry.nonFileRequests = requests;
  entry.errors = errors;
  if (requests.length) { failed++; console.log('FAIL ' + name + ' made non-file requests: ' + requests.join(', ')); }
  if (errors.length) { failed++; console.log('FAIL ' + name + ' page errors: ' + errors.join(' | ')); }
  report.push(entry);
  await browser.close();
}
console.log('REPORT ' + JSON.stringify(report));
console.log(failed ? 'BROWSER RUN: ' + failed + ' FAILED' : 'BROWSER RUN: ALL PASS');
process.exit(failed ? 1 : 0);
