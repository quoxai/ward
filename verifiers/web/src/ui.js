// WARD web verifier: page wiring (TRUST-LAYER P8).
//
// build.mjs appends this file after ward-verify.mjs inside ONE inline module
// script, so it calls that module's functions directly (verifyBundle,
// ed25519SelfTest, decodeUtf8Strict, utf8). It only reads local files the
// user picks or drops, and writes with textContent, never innerHTML.

const uiEl = (id) => document.getElementById(id);
let uiBundleBytes = null;
let uiCryptoOk = false;

function uiShow(kind, code, text, full) {
  const box = uiEl('result');
  box.className = 'result ' + kind;
  uiEl('resultCode').textContent = code;
  uiEl('resultText').textContent = text;
  uiEl('resultJson').textContent = full;
}

async function uiReadFile(file) {
  return new Uint8Array(await file.arrayBuffer());
}

function uiWireTextDrop(textareaId) {
  const ta = uiEl(textareaId);
  ta.addEventListener('dragover', (e) => e.preventDefault());
  ta.addEventListener('drop', async (e) => {
    e.preventDefault();
    const f = e.dataTransfer && e.dataTransfer.files[0];
    if (!f) return;
    const d = decodeUtf8Strict(await uiReadFile(f));
    ta.value = d.ok ? d.text : '';
    if (!d.ok) uiShow('input', 'INPUT', f.name + ' is not UTF-8 text.', '');
  });
}

async function uiTakeBundleFile(f) {
  uiBundleBytes = await uiReadFile(f);
  uiEl('bundleText').value = '';
  uiEl('bundleFile').textContent = 'Loaded ' + f.name + ' (' + uiBundleBytes.length + ' bytes). Typing in the box replaces it.';
}

function uiWireBundle() {
  const drop = uiEl('bundleDrop');
  drop.addEventListener('dragover', (e) => {
    e.preventDefault();
    drop.classList.add('over');
  });
  drop.addEventListener('dragleave', () => drop.classList.remove('over'));
  drop.addEventListener('drop', async (e) => {
    e.preventDefault();
    drop.classList.remove('over');
    const f = e.dataTransfer && e.dataTransfer.files[0];
    if (f) await uiTakeBundleFile(f);
  });
  uiEl('bundlePick').addEventListener('change', async (e) => {
    const f = e.target.files && e.target.files[0];
    if (f) await uiTakeBundleFile(f);
  });
  uiEl('bundleText').addEventListener('input', () => {
    uiBundleBytes = null;
    uiEl('bundleFile').textContent = '';
  });
}

async function uiVerify() {
  if (!uiCryptoOk) {
    uiShow('input', 'NOT CHECKED', 'This browser cannot check Ed25519 signatures, so no verdict is given. Use a current Chrome, Edge, Firefox or Safari, or the Go verifier in verifiers/go.', '');
    return;
  }
  const typed = uiEl('bundleText').value;
  const bundle = uiBundleBytes || utf8(typed);
  try {
    const out = await verifyBundle({
      bundle,
      keyset: uiEl('keysetText').value,
      roots: uiEl('rootsText').value,
      tsa: uiEl('tsaText').value,
      tip_public_key: uiEl('tipKeyText').value,
      purpose: uiEl('purpose').value,
      claimed_time: uiEl('claimedTime').value,
      last_seen_seq: uiEl('lastSeenSeq').value,
      require_signatures: uiEl('requireSigs').checked,
    });
    const code = out.kind === 'chain' ? out.result.status + (out.result.reason ? ' (' + out.result.reason + ')' : '') : out.result.result;
    uiShow(out.outcome, code, out.explanation, JSON.stringify({ kind: out.kind, result: out.result }, null, 2));
  } catch (e) {
    if (e && e.code === 'INPUT') uiShow('input', 'NOT CHECKED', 'Nothing was verified: ' + e.message.replace(/^INPUT: /, '') + '.', '');
    else if (e && e.code === 'ED25519_UNAVAILABLE') uiShow('input', 'NOT CHECKED', 'This browser has no Ed25519 in WebCrypto, so no verdict is given.', '');
    else uiShow('input', 'NOT CHECKED', 'Nothing was verified: unexpected error: ' + String(e && e.message ? e.message : e), '');
  }
}

async function uiStart() {
  uiWireBundle();
  for (const id of ['keysetText', 'rootsText', 'tipKeyText', 'tsaText']) uiWireTextDrop(id);
  uiEl('verifyBtn').addEventListener('click', uiVerify);
  const st = await ed25519SelfTest();
  uiCryptoOk = st.ok;
  const s = uiEl('cryptoStatus');
  s.className = 'status ' + (st.ok ? 'ok' : 'bad');
  s.textContent = st.ok ? st.reason + '. ' + VERIFIER_ID : st.reason + '. No verdicts will be given in this browser.';
  uiEl('verifyBtn').disabled = !st.ok;
}

uiStart();
