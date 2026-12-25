'use strict';
const API = ['localhost', '127.0.0.1'].includes(location.hostname) ? 'http://localhost:8787' : 'https://voop-hold.voop-apps.workers.dev';
const $ = (id) => document.getElementById(id);
const KEY = 'voop-hold-session';

const store = {
  get() { try { return sessionStorage.getItem(KEY); } catch { return null; } },
  set(v) { try { v ? sessionStorage.setItem(KEY, v) : sessionStorage.removeItem(KEY); } catch { /* private mode: stays in memory */ } },
};
let token = store.get();
let gate = { salt: null, code: null };
let data = null, clockGap = 0, clipSaved = '';
let selecting = false;
const chosen = new Set();
let uploading = null; // { cancelled, xhr }

/* ---------- helpers ---------- */

const hex = (b) => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, '0')).join('');
const unhex = (s) => Uint8Array.from(s.match(/../g), (x) => parseInt(x, 16));
const newSalt = () => hex(crypto.getRandomValues(new Uint8Array(16)));

// The password never leaves the device. Only this slow-to-compute key does.
async function stretch(password, salt) {
  const k = await crypto.subtle.importKey('raw', new TextEncoder().encode(password.normalize('NFKC')), 'PBKDF2', false, ['deriveBits']);
  return hex(await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: unhex(salt), iterations: 600000 }, k, 256));
}

async function call(method, path, payload) {
  let res;
  const headers = {};
  if (token) headers.authorization = 'Bearer ' + token;
  if (payload) headers['content-type'] = 'application/json';
  try {
    res = await fetch(API + path, { method, headers, body: payload && JSON.stringify(payload) });
  } catch { throw new Error("Can't reach Voop Hold. Check your connection."); }
  const out = await res.json().catch(() => ({}));
  if (res.ok) return out;
  if (res.status === 401) showGate('This tab was locked.');
  throw Object.assign(new Error(out.error || 'Something went wrong. Try again.'), { status: res.status });
}

let toastTimer;
function toast(msg) {
  $('toast').textContent = msg;
  $('toast').hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { $('toast').hidden = true; }, 4000);
}

function size(n) {
  if (n < 1000) return n + ' B';
  if (n < 1e6) return (n / 1e3).toFixed(0) + ' KB';
  return (n / 1e6).toFixed(n < 1e8 ? 1 : 0) + ' MB';
}
const when = (t) => new Date(t).toLocaleString(undefined, { day: 'numeric', month: 'short', hour: 'numeric', minute: '2-digit' });
function left(t) {
  const min = Math.ceil((t - Date.now() - clockGap) / 60000);
  if (min <= 0) return 'expiring now';
  return min < 60 ? `${min} min left` : `${Math.floor(min / 60)} h ${min % 60} min left`;
}

// Runs a button's action: disables it while working and shows any error.
function on(id, fn) {
  $(id).addEventListener('click', () => act($(id), fn));
}
async function act(btn, fn) {
  if (btn.disabled) return;
  btn.disabled = true;
  try { await fn(); } catch (e) { if (e.status !== 401) toast(e.message); } finally { btn.disabled = false; }
}
document.addEventListener('pointerdown', (e) => {
  const b = e.target.closest('button');
  if (!b || b.disabled || b.id === 'drop') return;
  b.classList.add('lit');
  setTimeout(() => b.classList.remove('lit'), 180);
});

/* ---------- password screen ---------- */

function showGate(msg = '') {
  if (uploading) { uploading.cancelled = true; uploading.xhr?.abort(); }
  token = null; store.set(null);
  data = null; clipSaved = ''; $('clip').value = '';
  chosen.clear(); selecting = false;
  $('list').replaceChildren(); $('held').replaceChildren();
  if ($('dlg').open) $('dlg').close();
  $('vault').hidden = true; $('gate').hidden = false;
  $('gateErr').textContent = msg;
  prepareGate();
}

async function prepareGate() {
  const code = new URLSearchParams(location.hash.slice(1)).get('setup');
  try {
    const s = await call('GET', '/api/state');
    gate = { salt: s.salt, code: s.canSetup ? code : null };
    const setup = !!gate.code;
    $('pw2').hidden = !setup; $('pw2').required = setup;
    $('pw').autocomplete = setup ? 'new-password' : 'current-password';
    $('pw').placeholder = setup ? 'New password (8 or more characters)' : 'Password';
    $('unlock').textContent = setup ? 'Set password' : 'Unlock';
    $('gateNote').hidden = !setup && s.configured;
    $('gateNote').textContent = setup ? 'Choose the password for your vault.' : 'No password has been set yet. Open your setup link to choose one.';
  } catch (e) { $('gateErr').textContent = e.message; gate = { salt: null, code: null }; }
}

$('gateForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  const pw = $('pw').value, btn = $('unlock');
  if (btn.disabled) return;
  $('gateErr').textContent = '';
  btn.disabled = true;
  try {
    if (!gate.salt && !gate.code) await prepareGate();
    if (gate.code) {
      if (pw.length < 8) throw new Error('Use at least 8 characters.');
      if (pw !== $('pw2').value) throw new Error("The two passwords don't match.");
      const salt = newSalt();
      token = (await call('POST', '/api/setup', { code: gate.code, salt, key: await stretch(pw, salt) })).token;
      history.replaceState(null, '', location.pathname);
    } else {
      if (!gate.salt) return;
      // The salt changes when the password is changed on another device.
      const fresh = await call('GET', '/api/state');
      gate.salt = fresh.salt;
      token = (await call('POST', '/api/login', { key: await stretch(pw, gate.salt) })).token;
    }
    store.set(token);
    $('pw').value = $('pw2').value = '';
    await openVault();
  } catch (err) { $('gateErr').textContent = err.message; } finally { btn.disabled = false; }
});

/* ---------- vault ---------- */

async function openVault() {
  await load();
  $('gate').hidden = true; $('vault').hidden = false;
}

async function load() {
  const d = await call('GET', '/api/vault');
  if (!token) return;
  apply(d);
}

function apply(d) {
  data = d;
  clockGap = d.now - Date.now();
  const box = $('clip');
  // Never overwrite something typed here but not saved yet.
  if (box.value === clipSaved) box.value = d.clip;
  clipSaved = d.clip;
  for (const id of chosen) if (!d.files.some((f) => f.id === id)) chosen.delete(id);
  render();
}

function el(tag, props = {}, ...kids) {
  const n = Object.assign(document.createElement(tag), props);
  n.append(...kids);
  return n;
}

function item(f) {
  const info = el('div', {},
    el('div', { className: 'n', textContent: f.name }),
    el('div', { className: 'dim num', textContent: [size(f.size), when(f.created_at), f.held ? null : left(f.expires_at), f.once && !f.held ? 'deletes after download' : null].filter(Boolean).join(' · ') }));
  if (selecting) {
    const box = el('input', { type: 'checkbox', checked: chosen.has(f.id), id: 'c' + f.id });
    box.addEventListener('change', () => { box.checked ? chosen.add(f.id) : chosen.delete(f.id); renderBar(); });
    const li = el('li', { className: 'pick' }, box, info);
    box.setAttribute('aria-label', f.name);
    li.addEventListener('click', (e) => { if (e.target !== box) box.click(); });
    return li;
  }
  const button = (text, fn) => {
    const b = el('button', { textContent: text });
    b.setAttribute('aria-label', `${text} ${f.name}`);
    b.addEventListener('click', () => act(b, fn));
    return b;
  };
  return el('li', {}, info, el('div', { className: 'row' },
    button(f.held ? 'Un-hold' : 'Hold', async () => {
      await call('POST', '/api/hold', { id: f.id, held: !f.held });
      await load();
      toast(f.held ? 'Un-held. It now expires in 24 hours.' : 'Held. It stays until you delete it.');
    }),
    button('Download', () => download([f.id])),
    button('Delete', () => remove([f.id], `Delete "${f.name}"?`))));
}

function renderBar() {
  $('multi').textContent = selecting ? 'Done' : 'Select multiple';
  $('multi').hidden = !data.files.length;
  $('multiBar').hidden = !selecting;
  $('multiCount').textContent = `${chosen.size} selected`;
  $('dlAll').hidden = $('rmAll').hidden = !chosen.size;
}

// Rounded up, so it never looks emptier than it is.
const usedPct = () => Math.min(100, Math.ceil((data.used / data.safe) * 100));

function render() {
  if (!data) return;
  if (!data.files.length) selecting = false;
  const files = data.files.filter((f) => !f.held && f.expires_at > Date.now() + clockGap), held = data.files.filter((f) => f.held);
  const fill = (ul, rows, empty) => ul.replaceChildren(...(rows.length ? rows.map(item) : [el('p', { className: 'dim empty', textContent: empty })]));
  fill($('list'), files, 'No files yet. Uploads appear here.');
  fill($('held'), held, 'Nothing held. Press Hold on a file to keep it past 24 hours.');
  $('count').textContent = files.length === 1 ? '1 file' : `${files.length} files`;
  $('heldNote').textContent = `${size(data.heldUsed)} of ${size(data.heldCap)}`;
  const pct = usedPct();
  $('pct').textContent = pct + '%';
  $('ring').style.strokeDasharray = `${pct} 100`;
  $('usage').className = pct >= 100 ? 'full' : pct >= 80 ? 'warn' : '';
  $('usage').setAttribute('aria-label', `Storage ${pct}% used`);
  renderClip();
  renderBar();
}

function renderClip() {
  const dirty = $('clip').value !== clipSaved;
  $('clipNote').textContent = dirty ? 'Not saved' : data?.clipExpires ? `Saved · ${left(data.clipExpires)}` : '';
}

async function download(ids) {
  const { path } = await call('POST', '/api/ticket', { ids });
  const a = el('a', { href: API + path, rel: 'noreferrer' });
  a.setAttribute('download', '');
  document.body.append(a);
  a.click();
  a.remove();
}

async function remove(ids, question) {
  if (!confirm(question)) return;
  await call('POST', '/api/delete', { ids });
  ids.forEach((id) => chosen.delete(id));
  await load();
}

on('usage', () => toast(`${size(data.used)} used, ${usedPct()}% of the 500 MB safe limit.${usedPct() >= 100 ? ' Delete some files soon.' : ''}`));
on('refresh', async () => { await load(); toast('Up to date.'); });
on('lock', async () => {
  if (uploading && !confirm('An upload is still running. Lock and stop it?')) return;
  await call('POST', '/api/lock').catch(() => {});
  showGate();
});
on('lockAll', async () => { await call('POST', '/api/lockall'); showGate('All devices are locked.'); });

on('multi', () => { selecting = !selecting; chosen.clear(); render(); });
on('dlAll', () => download([...chosen]));
on('rmAll', async () => {
  await remove([...chosen], chosen.size === 1 ? 'Delete 1 file?' : `Delete ${chosen.size} files?`);
  if (!chosen.size) { selecting = false; render(); }
});

/* ---------- shared text ---------- */

$('clip').addEventListener('input', renderClip);
async function saveClip(text) {
  const d = await call('PUT', '/api/clip', { text });
  clipSaved = text;
  apply(d);
}
on('clipSave', async () => { await saveClip($('clip').value); toast('Text saved.'); });
on('clipCopy', async () => {
  const box = $('clip');
  if (!box.value) return toast('Nothing to copy.');
  try { await navigator.clipboard.writeText(box.value); } catch { box.select(); if (!document.execCommand('copy')) throw new Error("Couldn't copy. Select the text and copy it yourself."); }
  toast('Copied.');
});
on('clipClear', async () => {
  if (($('clip').value || clipSaved) && !confirm('Clear the shared text on every device?')) return;
  await saveClip('');
  $('clip').value = '';
  renderClip();
});

/* ---------- uploads ---------- */

const CRC = Uint32Array.from({ length: 256 }, (_, n) => { for (let k = 0; k < 8; k++) n = n & 1 ? 0xedb88320 ^ (n >>> 1) : n >>> 1; return n; });
function crc32(buf, crc) {
  const b = new Uint8Array(buf);
  for (let i = 0; i < b.length; i++) crc = CRC[(crc ^ b[i]) & 255] ^ (crc >>> 8);
  return crc;
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function sendPiece(path, buf, job, progress) {
  return new Promise((ok, no) => {
    const x = (job.xhr = new XMLHttpRequest());
    x.open('PUT', API + path);
    x.setRequestHeader('authorization', 'Bearer ' + token);
    x.setRequestHeader('content-type', 'application/octet-stream');
    x.timeout = 10 * 60e3;
    x.upload.onprogress = (e) => progress(e.loaded);
    x.onload = () => {
      if (x.status === 200) return ok();
      let msg; try { msg = JSON.parse(x.responseText).error; } catch { /* not JSON */ }
      no(Object.assign(new Error(msg || 'Upload failed.'), { status: x.status }));
    };
    x.onerror = x.ontimeout = x.onabort = () => no(new Error('The connection dropped.'));
    x.send(buf);
  });
}

// Retries one step on its own, so a dropped connection never restarts the whole file.
async function retry(job, step) {
  for (let tries = 0; ; tries++) {
    if (job.cancelled) throw new Error('cancelled');
    try { return await step(); } catch (e) {
      if (job.cancelled || (e.status && e.status < 500) || tries >= 8) throw e;
      $('upNote').textContent = 'Connection dropped. Trying again…';
      await sleep(Math.min(15000, 1000 * 2 ** tries));
      $('upNote').textContent = job.note;
    }
  }
}

async function uploadOne(file, job, once) {
  const show = (done) => {
    const pct = file.size ? Math.min(100, Math.floor((done / file.size) * 100)) : 100;
    $('upPct').textContent = pct + '%';
    $('upBar').firstElementChild.style.width = pct + '%';
    $('upBar').setAttribute('aria-valuenow', pct);
  };
  $('upName').textContent = file.name;
  show(0);
  if (file.size > data.maxFile) throw new Error(`${file.name} is over 200 MB.`);
  const { id, chunk } = await call('POST', '/api/files', { name: file.name, size: file.size, once });
  try {
    let crc = -1;
    for (let n = 0; n * chunk < file.size; n++) {
      const buf = await file.slice(n * chunk, (n + 1) * chunk).arrayBuffer();
      crc = crc32(buf, crc);
      await retry(job, () => sendPiece(`/api/files/${id}/${n}`, buf, job, (l) => show(n * chunk + l)));
    }
    if (job.cancelled) throw new Error('cancelled');
    await retry(job, () => call('POST', `/api/files/${id}/done`, { crc: (crc ^ -1) >>> 0 }));
    show(file.size);
  } catch (e) {
    if (token) call('POST', '/api/delete', { ids: [id] }).catch(() => {});
    throw e;
  }
}

const queue = [];
async function upload(files) {
  if (!files.length || !token) return;
  const once = $('once').checked;
  for (const f of files) queue.push([f, once]);
  if (uploading) { uploading.total += files.length; return; }
  const job = (uploading = { cancelled: false, xhr: null, note: '', total: files.length });
  $('upbox').hidden = false;
  const failed = [];
  let n = 0;
  while (queue.length && !job.cancelled) {
    const [f, o] = queue.shift();
    n++;
    job.note = job.total > 1 ? `File ${n} of ${job.total}` : 'Keep this page open until it finishes.';
    $('upNote').textContent = job.note;
    try { await uploadOne(f, job, o); } catch (e) { if (!job.cancelled) failed.push(e.message); }
    if (token) await load().catch(() => {});
  }
  queue.length = 0;
  uploading = null;
  $('upbox').hidden = true;
  if (!token) return;
  if (job.cancelled) toast('Upload cancelled.');
  else if (failed.length) toast(failed.length === 1 ? failed[0] : `${failed.length} files didn't upload. ${failed[0]}`);
  else { toast(n === 1 ? 'Uploaded.' : `${n} files uploaded.`); $('once').checked = false; }
}

$('drop').addEventListener('click', () => $('pick').click());
$('pick').addEventListener('change', () => { const f = [...$('pick').files]; $('pick').value = ''; upload(f); });
$('upCancel').addEventListener('click', () => { if (uploading) { uploading.cancelled = true; uploading.xhr?.abort(); } });
let over = 0;
const hasFiles = (e) => [...(e.dataTransfer?.types || [])].includes('Files');
addEventListener('dragenter', (e) => { if (hasFiles(e)) { over++; $('drop').classList.add('over'); } });
addEventListener('dragleave', (e) => { if (hasFiles(e) && --over <= 0) { over = 0; $('drop').classList.remove('over'); } });
addEventListener('dragover', (e) => { if (hasFiles(e)) e.preventDefault(); });
addEventListener('drop', (e) => {
  if (!hasFiles(e)) return;
  e.preventDefault(); over = 0; $('drop').classList.remove('over');
  if (!token) return;
  const files = [...e.dataTransfer.items].filter((i) => i.kind === 'file' && !i.webkitGetAsEntry?.()?.isDirectory).map((i) => i.getAsFile()).filter(Boolean);
  if (!files.length) return toast("Folders can't be uploaded. Zip it first, or drag the files inside.");
  upload(files);
});
addEventListener('beforeunload', (e) => { if (uploading) e.preventDefault(); });

/* ---------- change password ---------- */

$('change').addEventListener('click', () => { $('dlgForm').reset(); $('dlgErr').textContent = ''; $('dlg').showModal(); });
$('dlgNo').addEventListener('click', () => $('dlg').close());
$('dlgForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  const btn = $('dlgGo');
  if (btn.disabled) return;
  $('dlgErr').textContent = '';
  if ($('nw').value !== $('nw2').value) { $('dlgErr').textContent = "The two new passwords don't match."; return; }
  btn.disabled = true;
  try {
    const { salt } = await call('GET', '/api/state');
    const fresh = newSalt();
    await call('POST', '/api/password', { key: await stretch($('cur').value, salt), newSalt: fresh, newKey: await stretch($('nw').value, fresh) });
    $('dlgForm').reset();
    $('dlg').close();
    toast('Password changed. Other devices are locked.');
  } catch (err) { $('dlgErr').textContent = err.message; } finally { btn.disabled = false; }
});

/* ---------- stay in sync ---------- */

// Every 5 seconds while the tab is visible: notices a lock and changes from other devices.
let checking = false;
async function check() {
  if (!token || !data || checking || document.hidden) return;
  checking = true;
  try { const { rev } = await call('GET', '/api/ping'); if (data && rev !== data.rev) await load(); } catch { /* next check retries */ } finally { checking = false; }
}
setInterval(check, 5000);
document.addEventListener('visibilitychange', check);
setInterval(() => { if (data && !selecting && !document.activeElement?.closest?.('li')) render(); }, 30000);
addEventListener('hashchange', () => { if (!token) prepareGate(); });

if (token) openVault().catch((e) => { if (token) { $('gateErr').textContent = e.message; prepareGate(); } });
else prepareGate();
