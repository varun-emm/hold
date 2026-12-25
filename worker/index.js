// Voop Hold backend. Files live in KV as 10 MiB pieces; everything else is in D1.
const MB = 1e6;
const CHUNK = 10 * 1024 * 1024;
const MAX_FILE = 200 * MB;
const CAP = 950 * MB; // free KV stops at 1 GB
const SAFE = 500 * MB; // the usage circle shows 100% here, well before the real limit
const HOLD_CAP = 500 * MB;
const HOUR = 3600e3;
const DAY = 24 * HOUR;
const MAX_CLIP = 200_000;

class Fail extends Error {
  constructor(status, message) { super(message); this.status = status; }
}

const enc = new TextEncoder();
const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
const random = (n) => hex(crypto.getRandomValues(new Uint8Array(n)));
const sha = async (s) => hex(await crypto.subtle.digest('SHA-256', enc.encode(s)));
const same = (a, b) => a.length === b.length && crypto.subtle.timingSafeEqual(enc.encode(a), enc.encode(b));
const isHex = (s, len) => typeof s === 'string' && s.length === len && /^[0-9a-f]+$/.test(s);
const marks = (a) => a.map(() => '?').join(',');

const setting = (env, k) => env.DB.prepare('SELECT v FROM settings WHERE k=?').bind(k).first('v');
const put = (env, k, v) => env.DB.prepare('INSERT OR REPLACE INTO settings (k,v) VALUES (?,?)').bind(k, String(v));
const bump = (env) => env.DB.prepare("UPDATE settings SET v=CAST(v AS INTEGER)+1 WHERE k='rev'");

async function body(req) {
  if (Number(req.headers.get('content-length') || 0) > 1_000_000) throw new Fail(413, 'Too much data.');
  try { return (await req.json()) || {}; } catch { throw new Fail(400, 'Bad request.'); }
}

function idList(v) {
  if (!Array.isArray(v) || !v.length || v.length > 90 || !v.every((x) => isHex(x, 32))) throw new Fail(400, 'No files selected.');
  return [...new Set(v)];
}

async function newSession(env) {
  const token = random(32);
  await env.DB.prepare('INSERT INTO sessions (hash,expires_at) VALUES (?,?)').bind(await sha(token), Date.now() + DAY).run();
  return token;
}

async function requireSession(req, env) {
  const token = (req.headers.get('authorization') || '').replace(/^Bearer /, '');
  const hash = isHex(token, 64) ? await sha(token) : '';
  const ok = hash && (await env.DB.prepare('SELECT 1 AS x FROM sessions WHERE hash=? AND expires_at>?').bind(hash, Date.now()).first());
  if (!ok) throw new Fail(401, 'Locked.');
  return hash;
}

// Counts the attempt before checking it, so parallel guesses can't slip through.
async function limitGuesses(req, env) {
  const ip = await sha(req.headers.get('cf-connecting-ip') || 'local');
  const now = Date.now();
  const [, mine, all] = await env.DB.batch([
    env.DB.prepare('INSERT INTO attempts (ip,at) VALUES (?,?)').bind(ip, now),
    env.DB.prepare('SELECT COUNT(*) AS n FROM attempts WHERE ip=? AND at>?').bind(ip, now - 15 * 60e3),
    env.DB.prepare('SELECT COUNT(*) AS n FROM attempts WHERE at>?').bind(now - HOUR),
  ]);
  if (mine.results[0].n > 8 || all.results[0].n > 200) throw new Fail(429, 'Too many attempts. Try again in 15 minutes.');
  return () => env.DB.prepare('DELETE FROM attempts WHERE ip=?').bind(ip).run();
}

async function vault(env) {
  const now = Date.now();
  const [files, sums, set] = await env.DB.batch([
    env.DB.prepare("SELECT id,name,size,held,once,created_at,expires_at FROM files WHERE status='ready' AND (held=1 OR expires_at>?) ORDER BY created_at DESC").bind(now),
    env.DB.prepare('SELECT COALESCE(SUM(size),0) AS used, COALESCE(SUM(CASE WHEN held=1 THEN size ELSE 0 END),0) AS held FROM files'),
    env.DB.prepare("SELECT k,v FROM settings WHERE k IN ('rev','clip','clip_at')"),
  ]);
  const s = Object.fromEntries(set.results.map((r) => [r.k, r.v]));
  const fresh = Number(s.clip_at || 0) > now - DAY;
  return {
    now, rev: Number(s.rev), files: files.results,
    used: sums.results[0].used, safe: SAFE, heldUsed: sums.results[0].held, heldCap: HOLD_CAP, maxFile: MAX_FILE,
    clip: fresh ? s.clip : '', clipExpires: fresh && s.clip ? Number(s.clip_at) + DAY : 0,
  };
}

// Removes the pieces first and the record last, so a failed run is retried by the schedule.
async function purge(env, rows) {
  for (const f of rows) {
    for (let i = 0; i < f.chunks; i += 5) {
      await Promise.all(Array.from({ length: Math.min(5, f.chunks - i) }, (_, j) => env.FILES.delete(`${f.id}/${i + j}`)));
    }
    await env.DB.batch([
      env.DB.prepare('DELETE FROM parts WHERE file_id=?').bind(f.id),
      env.DB.prepare('DELETE FROM files WHERE id=?').bind(f.id),
    ]);
  }
}

async function cleanup(env) {
  const now = Date.now();
  await env.DB.batch([
    env.DB.prepare("UPDATE files SET status='deleting' WHERE (status='ready' AND held=0 AND expires_at<=?) OR (status='uploading' AND created_at<=?)").bind(now, now - 3 * HOUR),
    env.DB.prepare('DELETE FROM sessions WHERE expires_at<=?').bind(now),
    env.DB.prepare('DELETE FROM tickets WHERE expires_at<=?').bind(now),
    env.DB.prepare('DELETE FROM attempts WHERE at<=?').bind(now - DAY),
    env.DB.prepare("DELETE FROM settings WHERE k='clip' AND EXISTS (SELECT 1 FROM settings WHERE k='clip_at' AND CAST(v AS INTEGER)<=?)").bind(now - DAY),
  ]);
  const gone = await env.DB.prepare("SELECT id,chunks FROM files WHERE status='deleting' LIMIT 15").all();
  if (gone.results.length) { await purge(env, gone.results); await bump(env).run(); }
}

/* ---------- downloads ---------- */

const chunkKeys = (f) => Array.from({ length: f.chunks }, (_, i) => `${f.id}/${i}`);

function bytes(size, fill) {
  const b = new Uint8Array(size);
  fill(new DataView(b.buffer), b);
  return b;
}

// Uncompressed zip. The browser worked out each CRC during upload, so nothing is recalculated here.
function zipParts(files) {
  const out = [], central = [], used = new Set();
  let offset = 0;
  for (const f of files) {
    let name = f.name.replace(/[\\/]/g, '_');
    const dot = name.lastIndexOf('.') > 0 ? name.lastIndexOf('.') : name.length;
    for (let i = 2, base = name; used.has(name); i++) name = `${base.slice(0, dot)} (${i})${base.slice(dot)}`;
    used.add(name);
    const n = enc.encode(name);
    const d = new Date(f.created_at + 5.5 * HOUR); // zip has no time zone; use IST
    const time = (d.getUTCHours() << 11) | (d.getUTCMinutes() << 5) | (d.getUTCSeconds() >> 1);
    const date = ((d.getUTCFullYear() - 1980) << 9) | ((d.getUTCMonth() + 1) << 5) | d.getUTCDate();
    const common = (v, at) => {
      v.setUint16(at, 20, true); v.setUint16(at + 2, 0x0800, true); v.setUint16(at + 4, 0, true);
      v.setUint16(at + 6, time, true); v.setUint16(at + 8, date, true); v.setUint32(at + 10, f.crc, true);
      v.setUint32(at + 14, f.size, true); v.setUint32(at + 18, f.size, true); v.setUint16(at + 22, n.length, true);
    };
    out.push(bytes(30 + n.length, (v, b) => { v.setUint32(0, 0x04034b50, true); common(v, 4); b.set(n, 30); }), ...chunkKeys(f));
    const at = offset;
    central.push(bytes(46 + n.length, (v, b) => {
      v.setUint32(0, 0x02014b50, true); v.setUint16(4, 20, true); common(v, 6); v.setUint32(42, at, true); b.set(n, 46);
    }));
    offset += 30 + n.length + f.size;
  }
  const cdSize = central.reduce((a, c) => a + c.length, 0);
  const end = bytes(22, (v) => {
    v.setUint32(0, 0x06054b50, true); v.setUint16(8, files.length, true); v.setUint16(10, files.length, true);
    v.setUint32(12, cdSize, true); v.setUint32(16, offset, true);
  });
  return { parts: [...out, ...central, end], total: offset + cdSize + 22 };
}

async function download(req, env, ctx, ticket) {
  const now = Date.now();
  const t = isHex(ticket, 64) && (await env.DB.prepare('SELECT ids FROM tickets WHERE hash=? AND expires_at>?').bind(await sha(ticket), now).first());
  const plain = (msg, status) => new Response(msg, { status, headers: { 'content-type': 'text/plain; charset=utf-8' } });
  if (!t) return plain('This download link has expired. Go back to Voop Hold and press Download again.', 410);
  const ids = JSON.parse(t.ids);
  const { results: files } = await env.DB.prepare(`SELECT * FROM files WHERE id IN (${marks(ids)}) AND status='ready' AND (held=1 OR expires_at>?) ORDER BY created_at DESC`).bind(...ids, now).all();
  if (!files.length) return plain('That file is no longer here.', 404);

  const single = files.length === 1;
  const { parts, total } = single ? { parts: chunkKeys(files[0]), total: files[0].size } : zipParts(files);
  const name = single ? files[0].name : 'Voop Hold.zip';
  const headers = {
    'content-type': single ? 'application/octet-stream' : 'application/zip',
    'content-disposition': `attachment; filename="${name.replace(/[^\x20-\x7e]|["\\%]/g, '_')}"; filename*=UTF-8''${encodeURIComponent(name).replace(/['()*]/g, (c) => '%' + c.charCodeAt(0).toString(16))}`,
    'cache-control': 'no-store', 'x-content-type-options': 'nosniff', 'accept-ranges': 'none', 'referrer-policy': 'no-referrer',
  };
  if (req.method === 'HEAD') return new Response(null, { headers: { ...headers, 'content-length': String(total) } });

  const { readable, writable } = new FixedLengthStream(total);
  ctx.waitUntil((async () => {
    try {
      for (const p of parts) {
        if (typeof p === 'string') {
          const s = await env.FILES.get(p, 'stream');
          if (!s) throw new Error(`missing piece ${p}`);
          await s.pipeTo(writable, { preventClose: true });
        } else {
          const w = writable.getWriter();
          await w.write(p);
          w.releaseLock();
        }
      }
      await writable.close();
    } catch (e) {
      console.log(JSON.stringify({ event: 'download_stopped', message: String(e && e.message) }));
      await writable.abort(e).catch(() => {});
      return;
    }
    // "Delete after download" keeps a 10-minute grace period in case the save failed on the device.
    const once = files.filter((f) => f.once && !f.held).map((f) => f.id);
    if (once.length) {
      await env.DB.batch([
        env.DB.prepare(`UPDATE files SET expires_at=MIN(expires_at,?) WHERE held=0 AND id IN (${marks(once)})`).bind(Date.now() + 10 * 60e3, ...once),
        bump(env),
      ]);
    }
  })());
  return new Response(readable, { headers });
}

/* ---------- API ---------- */

async function api(req, env, ctx, path) {
  const route = `${req.method} ${path}`;

  if (route === 'GET /api/state') {
    const { results } = await env.DB.prepare("SELECT k,v FROM settings WHERE k IN ('salt','setup')").all();
    const s = Object.fromEntries(results.map((r) => [r.k, r.v]));
    return { configured: !!s.salt, salt: s.salt || null, canSetup: !!s.setup };
  }

  if (route === 'POST /api/setup') {
    const b = await body(req);
    const clear = await limitGuesses(req, env);
    const want = await setting(env, 'setup');
    if (!want || typeof b.code !== 'string' || !same(want, await sha(b.code))) throw new Fail(403, 'This setup link is not valid or was already used.');
    if (!isHex(b.salt, 32) || !isHex(b.key, 64)) throw new Fail(400, 'Bad request.');
    const used = await env.DB.prepare("DELETE FROM settings WHERE k='setup' AND v=?").bind(want).run();
    if (!used.meta.changes) throw new Fail(403, 'This setup link was already used.');
    await env.DB.batch([put(env, 'salt', b.salt), put(env, 'pass', await sha(b.key)), env.DB.prepare('DELETE FROM sessions')]);
    await clear();
    return { token: await newSession(env) };
  }

  if (route === 'POST /api/login') {
    const b = await body(req);
    const clear = await limitGuesses(req, env);
    const pass = await setting(env, 'pass');
    if (!pass || !isHex(b.key, 64) || !same(pass, await sha(b.key))) throw new Fail(403, 'Wrong password.');
    await clear();
    return { token: await newSession(env) };
  }

  const session = await requireSession(req, env);

  if (route === 'GET /api/ping') return { rev: Number(await setting(env, 'rev')) };
  if (route === 'GET /api/vault') return vault(env);

  if (route === 'POST /api/lock') {
    await env.DB.prepare('DELETE FROM sessions WHERE hash=?').bind(session).run();
    return {};
  }
  if (route === 'POST /api/lockall') {
    await env.DB.batch([env.DB.prepare('DELETE FROM sessions'), env.DB.prepare('DELETE FROM tickets')]);
    return {};
  }

  if (route === 'POST /api/password') {
    const b = await body(req);
    const clear = await limitGuesses(req, env);
    const pass = await setting(env, 'pass');
    if (!isHex(b.key, 64) || !same(pass, await sha(b.key))) throw new Fail(403, 'Current password is wrong.');
    if (!isHex(b.newSalt, 32) || !isHex(b.newKey, 64)) throw new Fail(400, 'Bad request.');
    await env.DB.batch([
      put(env, 'salt', b.newSalt), put(env, 'pass', await sha(b.newKey)),
      env.DB.prepare('DELETE FROM sessions WHERE hash<>?').bind(session),
    ]);
    await clear();
    return {};
  }

  if (route === 'PUT /api/clip') {
    const { text } = await body(req);
    if (typeof text !== 'string') throw new Fail(400, 'Bad request.');
    if (enc.encode(text).length > MAX_CLIP) throw new Fail(413, 'That text is too long. The limit is about 200,000 characters.');
    await env.DB.batch([put(env, 'clip', text), put(env, 'clip_at', Date.now()), bump(env)]);
    return vault(env);
  }

  if (route === 'POST /api/files') {
    const b = await body(req);
    const name = String(b.name || '').replace(/[\u0000-\u001f\u007f]/g, '').trim().slice(0, 200).toWellFormed() || 'file';
    const size = b.size;
    if (!Number.isSafeInteger(size) || size < 0) throw new Fail(400, 'Bad request.');
    if (size > MAX_FILE) throw new Fail(413, 'Files can be up to 200 MB.');
    const id = random(16), now = Date.now();
    // Space is reserved in one statement, so two devices can't both take the last of it.
    const r = await env.DB.prepare(
      `INSERT INTO files (id,name,size,chunks,status,once,created_at,expires_at)
       SELECT ?,?,?,?,'uploading',?,?,? WHERE (SELECT COALESCE(SUM(size),0) FROM files)+? <= ?`,
    ).bind(id, name, size, Math.ceil(size / CHUNK), b.once ? 1 : 0, now, now + DAY, size, CAP).run();
    if (!r.meta.changes) throw new Fail(507, 'Not enough space. Delete some files first.');
    return { id, chunk: CHUNK };
  }

  let m = path.match(/^\/api\/files\/([0-9a-f]{32})\/(\d{1,3})$/);
  if (m && req.method === 'PUT') {
    const [, id, n] = [m[0], m[1], Number(m[2])];
    const f = await env.DB.prepare("SELECT size,chunks FROM files WHERE id=? AND status='uploading'").bind(id).first();
    if (!f || n >= f.chunks) throw new Fail(404, 'That upload no longer exists.');
    const want = Math.min(CHUNK, f.size - n * CHUNK);
    if (Number(req.headers.get('content-length')) !== want || !req.body) throw new Fail(400, 'Incomplete piece.');
    await env.FILES.put(`${id}/${n}`, req.body);
    await env.DB.prepare('INSERT OR IGNORE INTO parts (file_id,n) VALUES (?,?)').bind(id, n).run();
    return {};
  }

  m = path.match(/^\/api\/files\/([0-9a-f]{32})\/done$/);
  if (m && req.method === 'POST') {
    const { crc } = await body(req);
    if (!Number.isInteger(crc) || crc < 0 || crc > 0xffffffff) throw new Fail(400, 'Bad request.');
    const now = Date.now();
    const [r] = await env.DB.batch([
      env.DB.prepare("UPDATE files SET status='ready',crc=?,created_at=?,expires_at=? WHERE id=? AND status='uploading' AND chunks=(SELECT COUNT(*) FROM parts WHERE file_id=?)").bind(crc, now, now + DAY, m[1], m[1]),
      bump(env),
    ]);
    if (!r.meta.changes) {
      // A retry after a lost reply is fine; anything else is a real failure.
      const done = await env.DB.prepare("SELECT 1 AS x FROM files WHERE id=? AND status='ready'").bind(m[1]).first();
      if (!done) throw new Fail(409, 'The upload is incomplete.');
    }
    return {};
  }

  if (route === 'POST /api/delete') {
    const ids = idList((await body(req)).ids);
    const { results } = await env.DB.prepare(`UPDATE files SET status='deleting' WHERE id IN (${marks(ids)}) RETURNING id,chunks`).bind(...ids).all();
    await bump(env).run();
    if (results.length <= 15) ctx.waitUntil(purge(env, results)); // larger batches are left to the schedule
    return {};
  }

  if (route === 'POST /api/hold') {
    const b = await body(req);
    const [id] = idList([b.id]);
    const now = Date.now();
    const q = b.held
      ? env.DB.prepare("UPDATE files SET held=1 WHERE id=? AND status='ready' AND expires_at>? AND (SELECT COALESCE(SUM(size),0) FROM files WHERE held=1 AND id<>?)+size<=?").bind(id, now, id, HOLD_CAP)
      : env.DB.prepare("UPDATE files SET held=0,expires_at=? WHERE id=? AND status='ready' AND held=1").bind(now + DAY, id);
    const [r] = await env.DB.batch([q, bump(env)]);
    if (!r.meta.changes) throw new Fail(409, b.held ? 'Could not hold it. Held files can use up to 500 MB in total.' : 'That file is no longer held.');
    return {};
  }

  if (route === 'POST /api/ticket') {
    const ids = idList((await body(req)).ids);
    const ticket = random(32);
    await env.DB.prepare('INSERT INTO tickets (hash,ids,expires_at) VALUES (?,?,?)').bind(await sha(ticket), JSON.stringify(ids), Date.now() + 60e3).run();
    return { path: `/d/${ticket}` };
  }

  throw new Fail(404, 'Not found.');
}

export default {
  async fetch(req, env, ctx) {
    const { pathname } = new URL(req.url);
    const cors = { 'access-control-allow-origin': env.ORIGIN, vary: 'Origin' };
    try {
      if (req.method === 'OPTIONS') {
        return new Response(null, { status: 204, headers: { ...cors, 'access-control-allow-methods': 'GET,POST,PUT', 'access-control-allow-headers': 'authorization,content-type', 'access-control-max-age': '86400' } });
      }
      if (pathname.startsWith('/d/') && (req.method === 'GET' || req.method === 'HEAD')) return await download(req, env, ctx, pathname.slice(3));
      return Response.json(await api(req, env, ctx, pathname), { headers: { ...cors, 'cache-control': 'no-store' } });
    } catch (e) {
      const known = e instanceof Fail;
      if (!known) console.error(JSON.stringify({ event: 'error', path: pathname.slice(0, 20), message: String(e && e.message) }));
      const limit = !known && /limit/i.test(String(e && e.message));
      const error = known ? e.message : limit ? "Today's free Cloudflare limit is used up. It resets at 5:30 am." : 'Something went wrong. Try again.';
      return Response.json({ error }, { status: known ? e.status : limit ? 429 : 500, headers: { ...cors, 'cache-control': 'no-store' } });
    }
  },
  async scheduled(_event, env) { await cleanup(env); },
};
