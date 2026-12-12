#!/usr/bin/env node
// Assembles verifiers/web/ward-verify.html from src/ deterministically
// (TRUST-LAYER P8). Same sources, same bytes: no timestamps, no environment
// input, no minifier, no dependencies (Node built-ins only).
//
//   node verifiers/web/build.mjs           write ward-verify.html, SHA256SUMS, SRI
//   node verifiers/web/build.mjs --check   exit 1 if any written file would change
//
// The page is src/template.html with:
//   @CSS@     the bytes of src/style.css
//   @SCRIPT@  the bytes of src/ward-verify.mjs, a newline, then src/ui.js
//             (one inline module script; the verification module is inlined
//             unchanged, so it is the file the conformance runner imports)
//   @CSP@     a Content-Security-Policy that allows exactly that script and
//             that style by their SHA-256 and nothing else (no connect, no
//             images, no fonts, no forms): the page cannot make a request.
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

export const WEB_DIR = dirname(fileURLToPath(import.meta.url));
export const OUTPUT = 'ward-verify.html';

const read = (rel) => readFileSync(join(WEB_DIR, rel), 'utf8');

function fill(template, marker, value) {
  const at = template.indexOf(marker);
  if (at < 0 || template.indexOf(marker, at + 1) >= 0) throw new Error(`template must hold ${marker} exactly once`);
  return template.slice(0, at) + value + template.slice(at + marker.length);
}

export function assemble() {
  const template = read('src/template.html');
  const css = read('src/style.css');
  const moduleSrc = read('src/ward-verify.mjs');
  const ui = read('src/ui.js');
  const script = moduleSrc + '\n' + ui;
  for (const [name, text] of [['script', script], ['style', css]]) {
    if (/<\/(script|style)/i.test(text) || /<!--/.test(text)) throw new Error(`${name} must not contain a closing tag or "<!--"`);
    if (text.includes('\r')) throw new Error(`${name} must use LF line endings`);
  }
  const b64sha256 = (s) => createHash('sha256').update(s, 'utf8').digest('base64');
  const csp = [
    "default-src 'none'",
    `script-src 'sha256-${b64sha256(script)}'`,
    `style-src 'sha256-${b64sha256(css)}'`,
    "connect-src 'none'",
    "img-src 'none'",
    "font-src 'none'",
    "form-action 'none'",
    "base-uri 'none'",
  ].join('; ');
  let html = fill(template, '@CSP@', csp);
  html = fill(html, '@CSS@', css);
  html = fill(html, '@SCRIPT@', script);
  const bytes = Buffer.from(html, 'utf8');
  const sha256 = createHash('sha256').update(bytes).digest('hex');
  const sri = 'sha384-' + createHash('sha384').update(bytes).digest('base64');
  return {
    bytes,
    sha256,
    sri,
    moduleSrc,
    files: {
      [OUTPUT]: bytes,
      SHA256SUMS: Buffer.from(`${sha256}  ${OUTPUT}\n`, 'utf8'),
      SRI: Buffer.from(`${sri}  ${OUTPUT}\n`, 'utf8'),
    },
  };
}

function main() {
  const check = process.argv.includes('--check');
  const out = assemble();
  let drift = 0;
  for (const [name, bytes] of Object.entries(out.files)) {
    const path = join(WEB_DIR, name);
    if (check) {
      let cur = null;
      try {
        cur = readFileSync(path);
      } catch {
        cur = null;
      }
      if (!cur || !cur.equals(bytes)) {
        console.error(`drift: ${name} differs from what build.mjs produces`);
        drift++;
      }
    } else {
      writeFileSync(path, bytes);
    }
  }
  console.log(`${OUTPUT} ${out.bytes.length} bytes`);
  console.log(`sha256 ${out.sha256}`);
  console.log(`${out.sri}`);
  if (check) {
    console.log(drift ? `check: FAIL (${drift} file(s) drifted)` : 'check: OK (byte-identical)');
    process.exit(drift ? 1 : 0);
  }
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) main();
