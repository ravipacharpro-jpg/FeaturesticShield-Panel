const express = require('express');
const cors = require('cors');
const crypto = require('crypto');
const path = require('path');
const fs = require('fs');
const bcrypt = require('bcryptjs');
const { sql, initDb } = require('./src/db');

const { Readable } = require('stream');
const app = express();
function requireEnv(name) {
  const v = process.env[name];
  if (!v) throw new Error(`Missing required environment variable: ${name}`);
  return v;
}
const SESSION_SECRET = requireEnv('SESSION_SECRET');
const CROSS_SECRET = requireEnv('RDX_CROSS_PANEL_SECRET');
const ALLOWED_ORIGINS = (process.env.ALLOWED_ORIGINS || '').split(',').map(s => s.trim()).filter(Boolean);

app.use(cors({ origin: ALLOWED_ORIGINS.length ? ALLOWED_ORIGINS : false }));
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'SAMEORIGIN');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  next();
});
app.use(express.json({ limit: '1mb' }));
app.use(express.static(path.join(__dirname, 'public')));

let _dbReady = null;
function ensureDb() {
  if (!_dbReady) _dbReady = initDb().catch(e => { _dbReady = null; throw e; });
  return _dbReady;
}
app.use(async (req, res, next) => {
  // .so vault and health must work even if the DB pool is exhausted.
  if (req.path.startsWith('/api') && req.path !== '/api/v2/stream/rdx-vault' && req.path !== '/api/health') {
    try { await ensureDb(); } catch (e) { return res.status(500).json({ error: 'Database unavailable: ' + e.message }); }
  }
  next();
});

const _limits = new Map();
function rateLimit(scope, max, windowMs) {
  return (req, res, next) => {
    const key = `${scope}:${req.ip || req.socket.remoteAddress || 'unknown'}`;
    const now = Date.now();
    const e = _limits.get(key);
    if (e && now - e.t < windowMs) {
      if (e.n >= max) return res.status(429).json({ error: 'Too many requests. Try again shortly.' });
      e.n++;
    } else _limits.set(key, { t: now, n: 1 });
    if (_limits.size > 10000) for (const [k, v] of _limits) if (now - v.t > windowMs) _limits.delete(k);
    next();
  };
}
function safeEqual(a, b) {
  const x = Buffer.from(String(a || '')), y = Buffer.from(String(b || ''));
  return x.length === y.length && crypto.timingSafeEqual(x, y);
}
function sign(payload, secret) {
  return crypto.createHmac('sha256', secret).update(payload).digest('base64url');
}
function ticket(obj, ttlMs, secret) {
  const body = Buffer.from(JSON.stringify({ ...obj, exp: Date.now() + ttlMs })).toString('base64url');
  return `${body}.${sign(body, secret)}`;
}
function readTicket(value, secret) {
  const [body, sig] = String(value || '').split('.');
  if (!body || !sig || !safeEqual(sig, sign(body, secret))) return null;
  try {
    const data = JSON.parse(Buffer.from(body, 'base64url').toString('utf8'));
    if (!data.exp || Date.now() > data.exp) return null;
    return data;
  } catch (_) { return null; }
}
function makeSession(user) {
  return ticket({ u: user, k: 'session' }, 12 * 3600 * 1000, SESSION_SECRET);
}
async function audit(actor, action, details, req) {
  try {
    await sql`INSERT INTO shield_audit (actor, action, details, ip) VALUES (${String(actor).slice(0,64)}, ${String(action).slice(0,64)}, ${String(details).slice(0,1000)}, ${String(req?.ip || '').slice(0,64)})`;
  } catch (e) { console.warn('[audit]', e.message); }
}
async function requireAuth(req, res, next) {
  const auth = req.headers.authorization || '';
  const tok = auth.startsWith('Bearer ') ? auth.slice(7) : '';
  const data = readTicket(tok, SESSION_SECRET);
  if (!data || data.k !== 'session') return res.status(401).json({ error: 'Unauthorized' });
  const admins = await sql`SELECT username, role FROM shield_admins WHERE username = ${data.u} LIMIT 1`;
  if (!admins.length) return res.status(401).json({ error: 'Unknown account' });
  req.admin = admins[0];
  next();
}
// Same scheme as Key Panel and Box Panel: hex HMAC over a scoped string.
function internalSig(scope) {
  return crypto.createHmac('sha256', CROSS_SECRET).update(scope).digest('hex');
}
function internalScope(scopeOf) {
  return (req, res, next) => {
    const sig = String(req.headers['x-internal-sig'] || '');
    if (!safeEqual(sig, internalSig(scopeOf(req)))) return res.status(401).json({ error: 'Invalid signature' });
    next();
  };
}

app.get('/api/health', async (_req, res) => {
  try { await sql`SELECT 1`; res.json({ status: 'ok', service: 'FeaturesticShield', uptime: process.uptime() }); }
  catch (e) { res.status(500).json({ status: 'error', error: e.message }); }
});

app.post('/api/login', rateLimit('login', 10, 15 * 60 * 1000), async (req, res) => {
  try {
    const username = String(req.body?.username || '').trim();
    const password = String(req.body?.password || '');
    const rows = await sql`SELECT * FROM shield_admins WHERE username = ${username} LIMIT 1`;
    const seedUser = process.env.SHIELD_ADMIN_USER;
    const seedPass = process.env.SHIELD_ADMIN_PASS;
    if (!rows.length && seedUser && seedPass && username === seedUser && password === seedPass) {
      const hash = await bcrypt.hash(seedPass, 12);
      const created = await sql`INSERT INTO shield_admins (username, password_hash) VALUES (${seedUser}, ${hash}) ON CONFLICT (username) DO NOTHING RETURNING username`;
      if (created.length) return res.json({ ok: true, token: makeSession(seedUser), user: { username: seedUser, role: 'admin' } });
    }
    if (!rows.length || !(await bcrypt.compare(password, rows[0].password_hash))) {
      return res.status(401).json({ error: 'Invalid credentials' });
    }
    await audit(username, 'LOGIN', 'Shield console login', req);
    res.json({ ok: true, token: makeSession(rows[0].username), user: { username: rows[0].username, role: rows[0].role } });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.get('/api/me', requireAuth, (req, res) => res.json({ user: req.admin }));

app.get('/api/state', requireAuth, async (_req, res) => {
  const [loaders, devices, stats] = await Promise.all([
    sql`SELECT * FROM shield_loaders ORDER BY slug`,
    sql`SELECT loader_slug, device_id, note, created_at FROM shield_debug_devices ORDER BY created_at DESC`,
    sql`SELECT ${_logBuffer.length}::int AS logs, (SELECT count(*) FROM shield_audit) AS audits`
  ]);
  res.json({ loaders, debugDevices: devices, stats: stats[0] });
});

app.post('/api/loaders', requireAuth, async (req, res) => {
  const b = req.body || {};
  const slug = String(b.slug || '').trim().toLowerCase().replace(/[^a-z0-9_-]/g, '');
  const pkg = String(b.packageName || '').trim();
  if (!slug || !pkg) return res.status(400).json({ error: 'slug and packageName required' });
  const normUrl = (v, allowWs = false) => {
    const s = String(v || '').trim();
    if (!s) return '';
    const ok = allowWs ? /^(https?|wss?|b2):\/\//i : /^(https?|b2):\/\//i;
    if (ok.test(s)) return s;
    if (/^(javascript|data|file):/i.test(s)) return null;
    if (/^[a-z0-9.-]+(:\d+)?(\/|$)/i.test(s)) return 'https://' + s;
    return null;
  };
  const existing = (await sql`SELECT so_url, so_url2, sock_url FROM shield_loaders WHERE slug = ${slug} LIMIT 1`)[0] || {};
  const loginUrl = normUrl(b.loginPanelUrl);
  const soUrl = b.soUrl !== undefined ? normUrl(b.soUrl) : (existing.so_url || '');
  const soUrl2 = b.soUrl2 !== undefined ? normUrl(b.soUrl2) : (existing.so_url2 || '');
  const sockUrl = b.sockUrl !== undefined ? normUrl(b.sockUrl, true) : (existing.sock_url || '');
  if ([loginUrl, soUrl, soUrl2, sockUrl].some(v => v === null)) {
    return res.status(400).json({ error: 'Invalid URL. Use http(s)://, ws(s):// for sock, b2://, or a plain domain.' });
  }
  if ([soUrl, soUrl2].some(u => /^https:\/\/(github\.com|raw\.githubusercontent\.com)\//i.test(String(u || '')))) {
    return res.status(400).json({ error: 'GitHub .so links are disabled. Upload .so via @FeaturesticInjectorbot (Private B2).' });
  }
  const ownerTg = String(b.ownerTelegramId || '').replace(/[^0-9,]/g, '').replace(/^,+|,+$/g, '').slice(0, 256);
  b.loginPanelUrl = loginUrl; b.soUrl = soUrl; b.soUrl2 = soUrl2; b.sockUrl = sockUrl;
  await sql`
    INSERT INTO shield_loaders (slug, name, package_name, login_panel_url, sdk_key, connect_secret, so_url, so_url2, sock_url, update_url, update_version, announcement, block_on_tamper, enable_watchdog, owner_telegram_id, updated_at)
    VALUES (${slug}, ${String(b.name || slug).slice(0,128)}, ${pkg}, ${String(b.loginPanelUrl || '').slice(0,500)}, ${String(b.sdkKey || '').slice(0,128)}, ${String(b.connectSecret || '').slice(0,128)}, ${String(b.soUrl || '').slice(0,500)}, ${String(b.soUrl2 || '').slice(0,500)}, ${String(b.sockUrl || '').slice(0,500)}, ${String(b.updateUrl || '').slice(0,500)}, ${String(b.updateVersion || '1.0.0').slice(0,32)}, ${String(b.announcement || '').slice(0,500)}, ${Boolean(b.blockOnTamper)}, ${Boolean(b.enableWatchdog)}, ${ownerTg}, NOW())
    ON CONFLICT (slug) DO UPDATE SET name=EXCLUDED.name, package_name=EXCLUDED.package_name, login_panel_url=EXCLUDED.login_panel_url, sdk_key=EXCLUDED.sdk_key, connect_secret=EXCLUDED.connect_secret, so_url=EXCLUDED.so_url, so_url2=EXCLUDED.so_url2, sock_url=EXCLUDED.sock_url, update_url=EXCLUDED.update_url, update_version=EXCLUDED.update_version, announcement=EXCLUDED.announcement, block_on_tamper=EXCLUDED.block_on_tamper, enable_watchdog=EXCLUDED.enable_watchdog, owner_telegram_id=EXCLUDED.owner_telegram_id, updated_at=NOW()
  `;
  invalidateLoaderCache();
  await audit(req.admin.username, 'LOADER_SAVED', slug, req);
  res.json({ ok: true });
});

app.delete('/api/loaders/:slug', requireAuth, async (req, res) => {
  await sql`DELETE FROM shield_loaders WHERE slug = ${req.params.slug}`;
  invalidateLoaderCache();
  await audit(req.admin.username, 'LOADER_DELETED', req.params.slug, req);
  res.json({ ok: true });
});

app.post('/api/debug-devices', requireAuth, async (req, res) => {
  const id = String(req.body?.deviceId || '').trim().slice(0, 256);
  const loaderSlug = String(req.body?.loaderSlug || 'rdx').trim().toLowerCase().replace(/[^a-z0-9_-]/g, '') || 'rdx';
  if (!id) return res.status(400).json({ error: 'deviceId required' });
  await sql`INSERT INTO shield_debug_devices (loader_slug, device_id, note) VALUES (${loaderSlug}, ${id}, ${String(req.body?.note || '').slice(0,200)}) ON CONFLICT (loader_slug, device_id) DO UPDATE SET note=EXCLUDED.note`;
  await audit(req.admin.username, 'DEBUG_DEVICE_ADDED', `${loaderSlug}:${id}`, req);
  res.json({ ok: true });
});

app.delete('/api/debug-devices/:id', requireAuth, async (req, res) => {
  const loaderSlug = String(req.query.loaderSlug || 'rdx').trim().toLowerCase() || 'rdx';
  await sql`DELETE FROM shield_debug_devices WHERE loader_slug = ${loaderSlug} AND device_id = ${req.params.id}`;
  await audit(req.admin.username, 'DEBUG_DEVICE_REMOVED', `${loaderSlug}:${req.params.id}`, req);
  res.json({ ok: true });
});

app.get('/api/debug-ticket/:deviceId', requireAuth, (req, res) => {
  const loaderSlug = String(req.query.loaderSlug || 'rdx').trim().toLowerCase() || 'rdx';
  res.json({ ticket: ticket({ d: req.params.deviceId, s: loaderSlug, k: 'debug' }, 15 * 60 * 1000, SESSION_SECRET) });
});

const _loaderCache = new Map();
function invalidateLoaderCache() { _loaderCache.clear(); }
async function getLoaderCached(slug, pkg) {
  const key = `${slug || ''}|${pkg || ''}`;
  const hit = _loaderCache.get(key);
  if (hit && Date.now() - hit.ts < 30000) return hit.row;
  const rows = await sql`SELECT * FROM shield_loaders WHERE (${slug} <> '' AND slug = ${slug}) OR (${pkg} <> '' AND package_name = ${pkg}) LIMIT 1`;
  const row = rows[0] || null;
  if (row) _loaderCache.set(key, { ts: Date.now(), row });
  return row;
}

// Public SDK config. Debug bypass requires BOTH a whitelisted device and a
// signed, short-lived ticket issued by an admin — not a self-asserted ID.
app.get('/api/config', async (req, res) => {
  try {
    const ua = String(req.headers['user-agent'] || '');
    const isNativeClient = /(dalvik|okhttp|java|android|featurestic)/i.test(ua) && !/(mozilla|chrome|safari|firefox|edge|opera|curl|wget|python|postman|insomnia)/i.test(ua);
    if (!isNativeClient) {
      return res.status(403).json({ error: 'Direct access blocked' });
    }
    const slug = String(req.query.slug || '').trim();
    const pkg = String(req.query.pkg || '').trim();
    const deviceId = String(req.query.device_id || '').trim();
    const l = await getLoaderCached(slug, pkg);
    if (!l) return res.status(404).json({ error: 'unknown loader' });
    const whitelisted = deviceId
      ? (await sql`SELECT 1 FROM shield_debug_devices WHERE device_id = ${deviceId} AND (loader_slug = ${l.slug} OR loader_slug = '') LIMIT 1`).length > 0
      : false;
    const t = readTicket(req.headers['x-debug-ticket'], SESSION_SECRET);
    const isDebug = whitelisted && t && t.k === 'debug' && t.d === deviceId && (!t.s || t.s === l.slug);
    const ban = deviceId
      ? (await sql`SELECT reason, expires_at FROM shield_bans WHERE device_id = ${deviceId} AND (loader_slug = ${l.slug} OR loader_slug = '') AND (expires_at IS NULL OR expires_at > NOW()) LIMIT 1`)[0]
      : null;
    if (ban) return res.json({ slug: l.slug, blocked: true, reason: ban.reason });
    const origin = `https://${req.get('host')}`;
    const soTicket = encodeURIComponent(ticket({ s: l.slug, k: 'so' }, 5 * 60 * 1000, SESSION_SECRET));
    const slugEnc = encodeURIComponent(l.slug);
    const wrapUrl = (raw, extra = '') => {
      const s = String(raw || '').trim();
      if (!s) return '';
      return `${origin}/api/so/${slugEnc}?${extra ? extra + '&' : ''}ticket=${soTicket}`;
    };
    res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
    const payloadObj = {
      slug: l.slug, packageName: l.package_name, loginPanelUrl: l.login_panel_url,
      sdkKey: l.sdk_key, connectSecret: l.connect_secret || '',
      soUrl: wrapUrl(l.so_url),
      soUrl2: wrapUrl(l.so_url2, 'slot=2'),
      sockUrl: /^b2:\/\//i.test(String(l.sock_url || '')) ? `${origin}/api/so/${slugEnc}?slot=sock&ticket=${soTicket}` : l.sock_url,
      updateUrl: l.update_url, updateVersion: l.update_version,
      announcement: l.announcement, blockOnTamper: isDebug ? false : l.block_on_tamper,
      enableWatchdog: isDebug ? false : l.enable_watchdog, debugUnlocked: Boolean(isDebug)
    };
    if (String(req.query.enc || '') === '1') {
      const nonce = String(req.headers['x-shield-nonce'] || '').trim() || 'default';
      const key = crypto.createHash('sha256').update(`${nonce}:${l.slug}:FeaturesticShield-AES-2026`).digest();
      const iv = crypto.randomBytes(12);
      const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
      const enc = Buffer.concat([cipher.update(JSON.stringify(payloadObj), 'utf8'), cipher.final()]);
      const tag = cipher.getAuthTag();
      return res.json({ enc: Buffer.concat([iv, enc, tag]).toString('base64') });
    }
    res.json(payloadObj);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

function cleanText(v, n = 8000) { return String(v ?? '').replace(/[\u0000-\u001f]/g, ' ').slice(0, n); }
function classifyTag(entry) {
  const t = String(entry?.tag || '').trim().toLowerCase();
  if (['cracking', 'so crash', 'sdk crash', 'loader crash', 'info'].includes(t)) return t;
  const text = `${entry?.message || ''} ${entry?.pkg || ''} ${entry?.source || ''}`;
  if (/security_tamper|tamper|xposed|lsposed|frida|canary|reqable|httptoolkit|mitm|proxy|tracer|debugger|crack|hook/i.test(text)) return 'cracking';
  if (/lib[a-z0-9_.-]*\.so|sigsegv|sigbus|native|fault.offset| crash/i.test(text)) return 'so crash';
  if (/sdk|aar|mundo|microg|gms/i.test(text)) return 'sdk crash';
  if (/loader|connect|login|session|auth/i.test(text)) return 'loader crash';
  return 'info';
}
let _b2Auth = null, _b2Upload = null;
async function ensureB2Auth() {
  const keyId = process.env.B2_KEY_ID, appKey = process.env.B2_APP_KEY;
  if (!keyId || !appKey) return null;
  if (!_b2Auth || Date.now() - _b2Auth.ts > 6 * 3600 * 1000) {
    const r = await fetch('https://api.backblazeb2.com/b2api/v2/b2_authorize_account', {
      headers: { Authorization: 'Basic ' + Buffer.from(`${keyId}:${appKey}`).toString('base64') },
      signal: AbortSignal.timeout(6000)
    });
    if (!r.ok) return null;
    const a = await r.json();
    _b2Auth = {
      ts: Date.now(),
      apiUrl: a.apiUrl,
      downloadUrl: a.downloadUrl,
      token: a.authorizationToken,
      bucketName: process.env.B2_BUCKET_NAME || a.allowed?.bucketName || 'FeaturesticBox'
    };
  }
  return _b2Auth;
}
async function uploadBufferToB2(fileName, buffer, contentType = 'application/octet-stream') {
  const bucketId = process.env.B2_BUCKET_ID;
  if (!bucketId) throw new Error('B2_BUCKET_ID missing');
  const auth = await ensureB2Auth();
  if (!auth) throw new Error('B2 authorization failed');
  const uRes = await fetch(`${auth.apiUrl}/b2api/v2/b2_get_upload_url`, {
    method: 'POST',
    headers: { Authorization: auth.token, 'Content-Type': 'application/json' },
    body: JSON.stringify({ bucketId }),
    signal: AbortSignal.timeout(8000)
  });
  if (!uRes.ok) throw new Error('b2_get_upload_url failed');
  const u = await uRes.json();
  const sha1 = crypto.createHash('sha1').update(buffer).digest('hex');
  const upRes = await fetch(u.uploadUrl, {
    method: 'POST',
    headers: {
      Authorization: u.authorizationToken,
      'X-Bz-File-Name': encodeURIComponent(fileName),
      'Content-Type': contentType,
      'X-Bz-Content-Sha1': sha1
    },
    body: buffer,
    signal: AbortSignal.timeout(25000)
  });
  if (!upRes.ok) throw new Error('B2 upload failed: ' + upRes.status);
  const uploaded = await upRes.json();
  // Auto-delete older versions of the same file path so B2 stays clean.
  await deleteB2Path(fileName, uploaded.fileId);
  return uploaded;
}

async function deleteB2Path(fileName, keepFileId = null) {
  const bucketId = process.env.B2_BUCKET_ID;
  if (!bucketId || !fileName) return 0;
  let removed = 0;
  try {
    const auth = await ensureB2Auth();
    if (!auth) return 0;
    const listRes = await fetch(`${auth.apiUrl}/b2api/v2/b2_list_file_versions`, {
      method: 'POST',
      headers: { Authorization: auth.token, 'Content-Type': 'application/json' },
      body: JSON.stringify({ bucketId, prefix: fileName, maxFileCount: 50 }),
      signal: AbortSignal.timeout(6000)
    });
    if (listRes.ok) {
      const listData = await listRes.json();
      for (const f of (listData.files || [])) {
        if (f.fileName === fileName && (!keepFileId || f.fileId !== keepFileId)) {
          const dr = await fetch(`${auth.apiUrl}/b2api/v2/b2_delete_file_version`, {
            method: 'POST',
            headers: { Authorization: auth.token, 'Content-Type': 'application/json' },
            body: JSON.stringify({ fileName: f.fileName, fileId: f.fileId }),
            signal: AbortSignal.timeout(6000)
          }).catch(() => null);
          if (dr && dr.ok) removed++;
        }
      }
    }
  } catch (_) {}
  return removed;
}

async function archiveLogToB2(entry) {
  const bucketId = process.env.B2_BUCKET_ID;
  if (!bucketId) return;
  try {
    const auth = await ensureB2Auth();
    if (!auth) return;
    if (!_b2Upload || Date.now() - _b2Upload.ts > 20 * 60 * 1000) {
      const r = await fetch(`${auth.apiUrl}/b2api/v2/b2_get_upload_url`, {
        method: 'POST',
        headers: { Authorization: auth.token, 'Content-Type': 'application/json' },
        body: JSON.stringify({ bucketId }), signal: AbortSignal.timeout(6000)
      });
      if (!r.ok) { _b2Auth = null; return; }
      const u = await r.json();
      _b2Upload = { ts: Date.now(), url: u.uploadUrl, token: u.authorizationToken };
    }
    const body = Buffer.from(JSON.stringify(entry));
    const slugDir = String(entry.loaderSlug || 'rdx').replace(/[^a-z0-9_-]/gi, '') || 'rdx';
    const tagDir = String(entry.tag || 'info').replace(/\s+/g, '-').toLowerCase();
    const fileName = `logs/${slugDir}/${tagDir}/${Date.now()}.json`;
    const r = await fetch(_b2Upload.url, {
      method: 'POST',
      headers: {
        Authorization: _b2Upload.token,
        'X-Bz-File-Name': encodeURIComponent(fileName),
        'Content-Type': 'application/json',
        'X-Bz-Content-Sha1': crypto.createHash('sha1').update(body).digest('hex')
      },
      body, signal: AbortSignal.timeout(6000)
    });
    if (!r.ok) _b2Upload = null;
  } catch (_) { _b2Upload = null; }
}
// Logs are kept in a small in-memory ring for the live UI and archived to B2.
// Nothing is written to the database anymore.
const _logBuffer = [];
let _logSeq = 0;
let _lastPruneTs = 0;
async function pruneOldLogs() {
  const now = Date.now();
  if (now - _lastPruneTs < 10 * 60 * 1000) return;
  _lastPruneTs = now;
  try { await sql`DELETE FROM shield_logs WHERE ts < NOW() - INTERVAL '2 days'`; } catch (_) {}
}
async function storeLog(entry) {
  const full = {
    id: ++_logSeq,
    ts: entry.ts || new Date().toISOString(),
    pkg: cleanText(entry.pkg, 128),
    device_id: cleanText(entry.deviceId || entry.device_id, 256),
    level: cleanText(entry.level || 'INFO', 24),
    message: cleanText(entry.message, 8000),
    source: cleanText(entry.source || 'sdk', 32),
    loaderSlug: cleanText(entry.loaderSlug || entry.slug || 'rdx', 64).toLowerCase(),
    tag: classifyTag(entry)
  };
  _logBuffer.unshift(full);
  if (_logBuffer.length > 200) _logBuffer.length = 200;
  try {
    await sql`
      INSERT INTO shield_logs (ts, pkg, device_id, level, message, source, tag, loader_slug)
      VALUES (${full.ts}, ${full.pkg}, ${full.device_id}, ${full.level}, ${full.message}, ${full.source}, ${full.tag}, ${full.loaderSlug})
    `;
    await pruneOldLogs();
  } catch (_) {}
  if (process.env.B2_LOGS_ENABLED !== 'false' && ['cracking', 'so crash', 'sdk crash', 'loader crash'].includes(full.tag)) {
    archiveLogToB2(full).catch(() => {});
  }
}
app.post('/api/logs', rateLimit('logs', 120, 60 * 1000), async (req, res) => {
  try {
    const b = req.body || {};
    if (!b.message && !b.stacktrace) return res.status(400).json({ error: 'empty log' });
    await storeLog({ ...b, message: b.message || b.stacktrace, source: String(b.source || 'sdk') });
    res.json({ ok: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.get('/api/logs', requireAuth, async (req, res) => {
  const pkg = String(req.query.pkg || '').slice(0,128);
  const level = String(req.query.level || '').slice(0,24);
  const tag = String(req.query.tag || '').slice(0,32);
  const loaderSlug = String(req.query.loaderSlug || '').slice(0,64).toLowerCase();
  const q = String(req.query.q || '').trim().slice(0,128);
  const limit = Math.min(parseInt(req.query.limit) || 100, 300);
  try {
    await pruneOldLogs();
    const rows = await sql`
      SELECT id, ts, pkg, device_id, level, message, source, tag, loader_slug AS "loaderSlug"
      FROM shield_logs
      WHERE ts >= NOW() - INTERVAL '2 days'
        AND (${pkg} = '' OR pkg = ${pkg})
        AND (${level} = '' OR level = ${level})
        AND (${tag} = '' OR tag = ${tag})
        AND (${loaderSlug} = '' OR LOWER(loader_slug) = ${loaderSlug})
        AND (${q} = '' OR message ILIKE ${'%' + q + '%'} OR pkg ILIKE ${'%' + q + '%'})
      ORDER BY id DESC
      LIMIT ${limit}
    `;
    return res.json({ logs: rows });
  } catch (_) {
    const rows = _logBuffer.filter(l =>
      (!pkg || l.pkg === pkg) && (!level || l.level === level) && (!tag || l.tag === tag)
        && (!loaderSlug || l.loaderSlug === loaderSlug)
        && (!q || l.message.toLowerCase().includes(q.toLowerCase()))
    ).slice(0, limit);
    return res.json({ logs: rows });
  }
});

app.delete('/api/logs', requireAuth, async (req, res) => {
  const cleared = _logBuffer.length;
  _logBuffer.length = 0;
  try { await sql`DELETE FROM shield_logs`; } catch (_) {}
  res.json({ ok: true, cleared });
});

app.get('/api/audit', requireAuth, async (req, res) => {
  const limit = Math.min(parseInt(req.query.limit) || 100, 300);
  const rows = await sql`SELECT * FROM shield_audit ORDER BY id DESC LIMIT ${limit}`;
  res.json({ audit: rows });
});

app.get('/api/so-ticket/:slug', requireAuth, (req, res) => {
  res.json({ ticket: ticket({ s: req.params.slug, k: 'so' }, 5 * 60 * 1000, SESSION_SECRET) });
});

// Only the exact configured upstream URL may be proxied (no SSRF via query).
app.get('/api/so/:slug', async (req, res) => {
  const t = readTicket(req.headers['x-so-ticket'], SESSION_SECRET);
  const ua = String(req.headers['user-agent'] || '');
  const isNativeClient = /(dalvik|okhttp|java|android|featurestic)/i.test(ua) && !/(mozilla|chrome|safari|firefox|edge|opera)/i.test(ua);
  if ((!t || t.k !== 'so' || t.s !== req.params.slug) && !isNativeClient) {
    return res.status(403).json({ error: 'Signed download ticket required' });
  }
  const rows = await sql`SELECT * FROM shield_loaders WHERE slug = ${req.params.slug} LIMIT 1`;
  const l = rows[0];
  const target = req.query.slot === '2' ? l?.so_url2 : (req.query.slot === 'sock' ? l?.sock_url : l?.so_url);
  if (!target) return res.status(404).json({ error: 'module not found' });
  try {
    let upstream;
    if (/^b2:\/\//i.test(target)) {
      const auth = await ensureB2Auth();
      if (!auth || !auth.downloadUrl) return res.status(502).json({ error: 'b2 auth failed' });
      const rawPath = target.replace(/^b2:\/\//i, '').replace(/^\/+/, '');
      const b2Path = rawPath.split('/').map(encodeURIComponent).join('/');
      const directUrl = `${auth.downloadUrl}/file/${encodeURIComponent(auth.bucketName)}/${b2Path}`;
      upstream = await fetch(directUrl, {
        cache: 'no-store',
        headers: { Authorization: auth.token },
        signal: AbortSignal.timeout(20000)
      });
      if (!upstream.ok) return res.status(502).json({ error: 'upstream error' });
      const len = Number(upstream.headers.get('content-length') || 0);
      if (len > 4000000 && process.env.B2_BUCKET_ID) {
        try { upstream.body?.cancel(); } catch (_) {}
        const daRes = await fetch(`${auth.apiUrl}/b2api/v2/b2_get_download_authorization`, {
          method: 'POST',
          headers: { Authorization: auth.token, 'Content-Type': 'application/json' },
          body: JSON.stringify({ bucketId: process.env.B2_BUCKET_ID, fileNamePrefix: rawPath, validDurationInSeconds: 60 }),
          signal: AbortSignal.timeout(6000)
        });
        if (daRes.ok) {
          const da = await daRes.json();
          return res.redirect(302, `${directUrl}?Authorization=${encodeURIComponent(da.authorizationToken)}`);
        }
      }
    } else if (/^https:\/\//i.test(target)) {
      upstream = await fetch(target, {
        cache: 'no-store',
        headers: { 'Cache-Control': 'no-cache', 'Pragma': 'no-cache' },
        signal: AbortSignal.timeout(15000)
      });
      if (!upstream.ok) return res.status(502).json({ error: 'upstream error' });
    } else {
      return res.status(404).json({ error: 'module not found' });
    }
    res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
    res.setHeader('Pragma', 'no-cache');
    res.setHeader('Expires', '0');
    res.setHeader('Content-Type', 'application/octet-stream');
    res.setHeader('Content-Disposition', `attachment; filename="${l.slug}.so"`);
    if (upstream.body) {
      return Readable.fromWeb(upstream.body).pipe(res);
    }
    res.send(Buffer.from(await upstream.arrayBuffer()));
  } catch (_) { res.status(502).json({ error: 'proxy fetch failed' }); }
});

// ---- Cross-panel internal contracts (shared RDX_CROSS_PANEL_SECRET) ----
app.post('/api/internal/logs', rateLimit('internal', 300, 60 * 1000),
  internalScope(req => 'shield-log:' + JSON.stringify(req.body || {})), async (req, res) => {
    await storeLog({ ...(req.body || {}), source: String(req.body?.source || 'key-panel') });
    res.json({ ok: true });
  });
app.post('/api/internal/audit', rateLimit('internal', 300, 60 * 1000),
  internalScope(req => 'shield-audit:' + JSON.stringify(req.body || {})), async (req, res) => {
    const b = req.body || {};
    await sql`INSERT INTO shield_audit (actor, action, details, ip) VALUES (${cleanText(b.actor,64)}, ${cleanText(b.action,64)}, ${cleanText(b.details,1000)}, ${cleanText(b.ip,64)})`;
    res.json({ ok: true });
  });
app.get('/api/internal/device-status', rateLimit('internal', 300, 60 * 1000),
  internalScope(req => 'device-status:' + String(req.query.device_id || '')), async (req, res) => {
    const id = String(req.query.device_id || '').slice(0,256);
    const row = (await sql`SELECT reason, expires_at FROM shield_bans WHERE device_id = ${id} AND (expires_at IS NULL OR expires_at > NOW()) LIMIT 1`)[0];
    res.json({ banned: Boolean(row), reason: row?.reason || '', source: 'shield' });
  });
app.post('/api/internal/device-ban', rateLimit('internal', 300, 60 * 1000),
  internalScope(req => 'device-ban:' + String(req.body?.device_id || '') + ':' + String(req.body?.reason || '')), async (req, res) => {
    const id = String(req.body?.device_id || '').slice(0,256);
    if (!id) return res.status(400).json({ error: 'device_id required' });
    const hours = Math.min(720, Math.max(1, parseInt(req.body.hours) || 24));
    await sql`INSERT INTO shield_bans (device_id, reason, source, expires_at, updated_at) VALUES (${id}, ${cleanText(req.body.reason,255)}, ${cleanText(req.body.source,32)}, NOW() + (${hours} || ' hours')::interval, NOW()) ON CONFLICT (device_id) DO UPDATE SET reason=EXCLUDED.reason, source=EXCLUDED.source, expires_at=EXCLUDED.expires_at, updated_at=NOW()`;
    res.json({ ok: true });
  });

// RDX .so delivery — now served from the Shield panel only.
// Auth: Key-Panel signed stream ticket (shared RDX_CROSS_PANEL_SECRET).
app.all('/api/v2/stream/rdx-vault', async (req, res) => {
  try {
    const raw = String(req.query.ticket || req.headers['x-stream-ticket'] || '').trim();
    const serial = String(req.query.serial || '').trim();
    const [body, sig] = raw.split('.');
    const expected = crypto.createHmac('sha256', CROSS_SECRET).update(body || '').digest('base64url');
    if (!body || !sig || !safeEqual(sig, expected)) return res.status(403).json({ error: 'Invalid stream ticket' });
    let data;
    try { data = JSON.parse(Buffer.from(body, 'base64url').toString('utf8')); }
    catch (_) { return res.status(403).json({ error: 'Invalid ticket payload' }); }
    if (!data.k || !data.exp || Date.now() > Number(data.exp)) return res.status(403).json({ error: 'Ticket expired' });
    if (serial && data.s && data.s !== serial) return res.status(403).json({ error: 'Device mismatch' });

    const headers = {
      'Content-Type': 'application/octet-stream',
      'Cache-Control': 'no-store, no-cache, must-revalidate, private',
      'Pragma': 'no-cache'
    };
    let slug = String(req.query.slug || req.query.plugin || 'rdx').trim().toLowerCase();
    if (slug === 'rdx' || slug.startsWith('rdx')) slug = 'rdx';

    // Panel-configured .so URL wins. Fetched fresh on every request so a
    // same-name replacement is picked up immediately (no CDN cache).
    let targetUrl = '';
    try {
      await ensureDb();
      const rows = await sql`SELECT so_url FROM shield_loaders WHERE LOWER(slug) = ${slug} LIMIT 1`;
      targetUrl = String(rows[0]?.so_url || '').trim();
    } catch (_) {}

    if (targetUrl && /^b2:\/\//i.test(targetUrl)) {
      try {
        const auth = await ensureB2Auth();
        if (!auth || !auth.downloadUrl) return res.status(502).json({ error: 'B2 auth failed' });
        const b2Path = targetUrl.replace(/^b2:\/\//i, '').replace(/^\/+/, '').split('/').map(encodeURIComponent).join('/');
        const up = await fetch(`${auth.downloadUrl}/file/${encodeURIComponent(auth.bucketName)}/${b2Path}`, {
          cache: 'no-store',
          headers: { Authorization: auth.token },
          signal: AbortSignal.timeout(20000)
        });
        if (!up.ok) return res.status(502).json({ error: 'B2 .so error: ' + up.status });
        const buf = Buffer.from(await up.arrayBuffer());
        res.writeHead(200, { ...headers, 'Content-Length': buf.length });
        return res.end(buf);
      } catch (e) { return res.status(502).json({ error: 'B2 .so fetch failed' }); }
    }
    if (targetUrl && /^https?:\/\//i.test(targetUrl)) {
      try {
        const fresh = new URL(targetUrl);
        fresh.searchParams.set('_fkc', String(Date.now()));
        const up = await fetch(fresh.toString(), { cache: 'no-store', signal: AbortSignal.timeout(15000) });
        if (!up.ok) return res.status(502).json({ error: 'Upstream .so error: ' + up.status });
        const buf = Buffer.from(await up.arrayBuffer());
        res.writeHead(200, { ...headers, 'Content-Length': buf.length });
        return res.end(buf);
      } catch (e) { return res.status(502).json({ error: 'Upstream .so fetch failed' }); }
    }

    // Fallback: bundled payload.
    const file = path.join(__dirname, 'plugins', 'libRDXLOADER01.so');
    if (!fs.existsSync(file)) return res.status(404).json({ error: 'RDX payload not found' });
    const stat = fs.statSync(file);
    res.writeHead(200, { ...headers, 'Content-Length': stat.size });
    return fs.createReadStream(file).pipe(res);
  } catch (e) { return res.status(500).json({ error: 'Stream error' }); }
});

// ---- Telegram Bot (@FeaturesticInjectorbot) + Private B2 50MB Upload ----
const TG_TOKEN = process.env.TELEGRAM_BOT_TOKEN || '';
const TG_SECRET = crypto.createHash('sha256').update(SESSION_SECRET + ':tg').digest('hex').slice(0, 32);
const TG_ADMIN_IDS = new Set((process.env.TELEGRAM_ADMIN_IDS || '').split(',').map(s => s.trim()).filter(Boolean));
const MAX_BOT_UPLOAD_BYTES = 50 * 1024 * 1024;
const SLOT_META = {
  '1': { label: 'First .so (Primary)', col: 'so_url', file: 'main.so' },
  '2': { label: 'Second .so (Offset)', col: 'so_url2', file: 'offset.so' },
  'sock': { label: 'Socket', col: 'sock_url', file: 'sock.bin' }
};

async function tgCall(method, body) {
  if (!TG_TOKEN) return null;
  const r = await fetch(`https://api.telegram.org/bot${TG_TOKEN}/${method}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(10000)
  });
  return r.json().catch(() => null);
}

async function getLoadersForTg(tgId) {
  const idStr = String(tgId || '').trim();
  if (!idStr) return [];
  if (TG_ADMIN_IDS.has(idStr)) {
    return sql`SELECT slug, name, package_name, owner_telegram_id FROM shield_loaders ORDER BY slug`;
  }
  return sql`
    SELECT slug, name, package_name, owner_telegram_id
    FROM shield_loaders
    WHERE (',' || REPLACE(COALESCE(owner_telegram_id, ''), ' ', '') || ',') LIKE ('%,' || ${idStr} || ',%')
    ORDER BY slug
  `;
}

function buildLoadersKeyboard(loaders, tgId) {
  const rows = loaders.map(l => [{
    text: `${l.name || l.slug} (${l.package_name})`,
    callback_data: `pick:${l.slug}`
  }]);
  if (loaders.length > 1) {
    rows.unshift([{ text: `ALL Loaders (${loaders.length})`, callback_data: 'pick:__ALL__' }]);
  }
  if (tgId) {
    rows.push([{ text: 'Copy Telegram ID', copy_text: { text: String(tgId) } }]);
  }
  return { inline_keyboard: rows };
}

function buildSlotsKeyboard(slug) {
  return {
    inline_keyboard: [
      [{ text: '1. First .so (Primary)', callback_data: `slot:${slug}:1` }],
      [{ text: '2. Second .so (Offset)', callback_data: `slot:${slug}:2` }],
      [{ text: '3. Socket', callback_data: `slot:${slug}:sock` }],
      [
        { text: 'Clear First .so', callback_data: `clr:${slug}:1` },
        { text: 'Clear Second .so', callback_data: `clr:${slug}:2` }
      ],
      [
        { text: 'Clear Socket', callback_data: `clr:${slug}:sock` },
        { text: 'Clear ALL (1+2+Socket)', callback_data: `clr:${slug}:all` }
      ],
      [{ text: 'Back to Loaders', callback_data: 'apps' }]
    ]
  };
}

async function applySlotValue(slug, slot, value) {
  const meta = SLOT_META[slot];
  if (!meta) return;
  if (slot === '1') {
    await sql`UPDATE shield_loaders SET so_url = ${value}, updated_at = NOW() WHERE slug = ${slug}`;
  } else if (slot === '2') {
    await sql`UPDATE shield_loaders SET so_url2 = ${value}, updated_at = NOW() WHERE slug = ${slug}`;
  } else if (slot === 'sock') {
    await sql`UPDATE shield_loaders SET sock_url = ${value}, updated_at = NOW() WHERE slug = ${slug}`;
  }
  invalidateLoaderCache();
}

app.post('/api/telegram-webhook', async (req, res) => {
  try {
    if (!TG_TOKEN) return res.status(503).json({ error: 'Bot not configured' });
    const hdrSecret = String(req.headers['x-telegram-bot-api-secret-token'] || '');
    if (!safeEqual(hdrSecret, TG_SECRET)) return res.status(403).json({ error: 'Forbidden' });
    const u = req.body || {};
    const origin = `https://${req.get('host')}`;

    if (u.callback_query) {
      const cq = u.callback_query;
      const tgId = String(cq.from?.id || '');
      const chatId = cq.message?.chat?.id;
      const msgId = cq.message?.message_id;
      const data = String(cq.data || '');
      await tgCall('answerCallbackQuery', { callback_query_id: cq.id });
      const loaders = await getLoadersForTg(tgId);

      if (data === 'apps') {
        if (!loaders.length) {
          await tgCall('editMessageText', {
            chat_id: chatId, message_id: msgId, parse_mode: 'HTML',
            text: `Welcome to <b>Featurestic Injector Bot</b>\n\nYour Telegram ID: <code>${tgId}</code>\n\nAbhi is ID se koi loader link nahi hai. Neeche button se ID copy karein ya seedha @FeaturesticOwner ko bhejein:`,
            reply_markup: {
              inline_keyboard: [
                [{ text: 'Copy Telegram ID', copy_text: { text: tgId } }],
                [{ text: 'Send ID to @FeaturesticOwner', url: `https://t.me/FeaturesticOwner?text=${encodeURIComponent('My Telegram ID: ' + tgId)}` }]
              ]
            }
          });
          return res.json({ ok: true });
        }
        await tgCall('editMessageText', {
          chat_id: chatId, message_id: msgId, parse_mode: 'HTML',
          text: `Welcome to <b>Featurestic Injector Bot</b>\nYour Telegram ID: <code>${tgId}</code>\n\nApna loader chunein:`,
          reply_markup: buildLoadersKeyboard(loaders, tgId)
        });
        return res.json({ ok: true });
      }

      if (data.startsWith('pick:')) {
        const slug = data.slice(5);
        if (slug !== '__ALL__' && !loaders.some(l => l.slug === slug)) {
          await tgCall('sendMessage', { chat_id: chatId, text: 'Access denied for this loader.' });
          return res.json({ ok: true });
        }
        const title = slug === '__ALL__' ? `ALL Loaders (${loaders.length})` : slug;
        await tgCall('editMessageText', {
          chat_id: chatId, message_id: msgId, parse_mode: 'HTML',
          text: `Loader: <b>${title}</b>\n\nKaunsa slot update karna hai?`,
          reply_markup: buildSlotsKeyboard(slug)
        });
        return res.json({ ok: true });
      }

      if (data.startsWith('clr:')) {
        const parts = data.split(':');
        const slug = parts[1];
        const what = parts[2];
        const targets = slug === '__ALL__' ? loaders : loaders.filter(l => l.slug === slug);
        if (!targets.length || !['1', '2', 'sock', 'all'].includes(what)) {
          await tgCall('sendMessage', { chat_id: chatId, text: 'Access denied or invalid clear request.' });
          return res.json({ ok: true });
        }
        const slotsToClear = what === 'all' ? ['1', '2', 'sock'] : [what];
        for (const l of targets) {
          for (const s of slotsToClear) {
            await deleteB2Path(`so/${l.slug}/${SLOT_META[s].file}`);
            await applySlotValue(l.slug, s, '');
          }
          await audit(`tg:${tgId}`, 'BOT_SLOT_CLEARED', `${l.slug}:${what}`, req);
        }
        const label = what === 'all' ? 'ALL (First .so + Second .so + Socket)' : SLOT_META[what].label;
        await tgCall('sendMessage', {
          chat_id: chatId, parse_mode: 'HTML',
          text: `Cleared <b>${label}</b> for <b>${targets.length}</b> loader(s). B2 se file aur panel se link dono hata diye gaye hain.`
        });
        return res.json({ ok: true });
      }

      if (data.startsWith('slot:')) {
        const parts = data.split(':');
        const slug = parts[1];
        const slot = parts[2];
        if (!SLOT_META[slot] || (slug !== '__ALL__' && !loaders.some(l => l.slug === slug))) {
          await tgCall('sendMessage', { chat_id: chatId, text: 'Invalid slot selection.' });
          return res.json({ ok: true });
        }
        await sql`
          INSERT INTO shield_bot_sessions (telegram_id, selected_slug, selected_slot, updated_at)
          VALUES (${tgId}, ${slug}, ${slot}, NOW())
          ON CONFLICT (telegram_id) DO UPDATE SET selected_slug=EXCLUDED.selected_slug, selected_slot=EXCLUDED.selected_slot, updated_at=NOW()
        `;
        const upTicket = ticket({ k: 'botup', tgId, slug, slot }, 15 * 60 * 1000, SESSION_SECRET);
        const upUrl = `${origin}/bot-upload?t=${encodeURIComponent(upTicket)}`;
        const extraSock = slot === 'sock' ? '\nYa seedha <code>https://</code> / <code>wss://</code> link bhej dein.' : '';
        await tgCall('sendMessage', {
          chat_id: chatId,
          parse_mode: 'HTML',
          text: `Selected: <b>${slug === '__ALL__' ? 'ALL Loaders' : slug}</b> -> <b>${SLOT_META[slot].label}</b>\n\n` +
                `1. 20 MB tak ki file seedha yahan Telegram me bhejein.\n` +
                `2. 20-50 MB ki badi file ke liye neeche <b>50MB Direct Upload</b> kholein:${extraSock}`,
          reply_markup: { inline_keyboard: [[{ text: '50MB Direct B2 Upload', url: upUrl }]] }
        });
        return res.json({ ok: true });
      }
      return res.json({ ok: true });
    }

    const msg = u.message;
    if (!msg || !msg.from) return res.json({ ok: true });
    const tgId = String(msg.from.id);
    const chatId = msg.chat.id;
    const text = String(msg.text || '').trim();
    const loaders = await getLoadersForTg(tgId);
    const persistentMenu = {
      keyboard: [[{ text: 'My Loaders' }, { text: 'Copy Telegram ID' }]],
      resize_keyboard: true,
      is_persistent: true
    };

    if (text === 'Copy Telegram ID' || text === '/id') {
      await tgCall('sendMessage', {
        chat_id: chatId, parse_mode: 'HTML',
        text: `Your Telegram ID: <code>${tgId}</code>`,
        reply_markup: { inline_keyboard: [[{ text: 'Copy Telegram ID', copy_text: { text: tgId } }]] }
      });
      return res.json({ ok: true });
    }

    if (text === '/start' || text === '/myapps' || text === 'My Loaders') {
      if (text === '/start') {
        await tgCall('sendMessage', {
          chat_id: chatId, parse_mode: 'HTML',
          text: `<b>Featurestic Injector Bot</b> ready.`,
          reply_markup: persistentMenu
        });
      }
      if (!loaders.length) {
        await tgCall('sendMessage', {
          chat_id: chatId, parse_mode: 'HTML',
          text: `Welcome to <b>Featurestic Injector Bot</b>\n\nYour Telegram ID: <code>${tgId}</code>\n\n` +
                `Abhi is ID se koi loader link nahi hai. Neeche button par tap karke ID copy karein ya seedha @FeaturesticOwner ko bhejein:`,
          reply_markup: {
            inline_keyboard: [
              [{ text: 'Copy Telegram ID', copy_text: { text: tgId } }],
              [{ text: 'Send ID to @FeaturesticOwner', url: `https://t.me/FeaturesticOwner?text=${encodeURIComponent('My Telegram ID: ' + tgId)}` }]
            ]
          }
        });
      } else {
        await tgCall('sendMessage', {
          chat_id: chatId, parse_mode: 'HTML',
          text: `Welcome to <b>Featurestic Injector Bot</b>\nYour Telegram ID: <code>${tgId}</code>\n\nApna loader chunein:`,
          reply_markup: buildLoadersKeyboard(loaders, tgId)
        });
      }
      return res.json({ ok: true });
    }

    const sessRows = await sql`SELECT selected_slug, selected_slot FROM shield_bot_sessions WHERE telegram_id = ${tgId} LIMIT 1`;
    const sess = sessRows[0];

    if (msg.document) {
      if (!sess || !sess.selected_slug || !SLOT_META[sess.selected_slot]) {
        await tgCall('sendMessage', { chat_id: chatId, text: 'Pehle /start dabakar apna loader aur slot chunein.' });
        return res.json({ ok: true });
      }
      const doc = msg.document;
      if (doc.file_size > MAX_BOT_UPLOAD_BYTES) {
        await tgCall('sendMessage', { chat_id: chatId, text: 'File 50 MB limit se badi hai. Max 50 MB allowed hai.' });
        return res.json({ ok: true });
      }
      if (doc.file_size > 20 * 1024 * 1024) {
        const upTicket = ticket({ k: 'botup', tgId, slug: sess.selected_slug, slot: sess.selected_slot }, 15 * 60 * 1000, SESSION_SECRET);
        const upUrl = `${origin}/bot-upload?t=${encodeURIComponent(upTicket)}`;
        await tgCall('sendMessage', {
          chat_id: chatId, parse_mode: 'HTML',
          text: `File ${(doc.file_size / (1024 * 1024)).toFixed(1)} MB ki hai (Telegram chat limit 20 MB hai).\nNeeche button se 50 MB Direct B2 Upload karein:`,
          reply_markup: { inline_keyboard: [[{ text: 'Upload (Max 50MB)', url: upUrl }]] }
        });
        return res.json({ ok: true });
      }

      const targets = sess.selected_slug === '__ALL__'
        ? loaders
        : loaders.filter(l => l.slug === sess.selected_slug);
      if (!targets.length) {
        await tgCall('sendMessage', { chat_id: chatId, text: 'Aapke paas is loader ka access nahi hai.' });
        return res.json({ ok: true });
      }

      const gf = await tgCall('getFile', { file_id: doc.file_id });
      const filePath = gf?.result?.file_path;
      if (!filePath) {
        await tgCall('sendMessage', { chat_id: chatId, text: 'Telegram se file fetch nahi ho saki.' });
        return res.json({ ok: true });
      }
      const dl = await fetch(`https://api.telegram.org/file/bot${TG_TOKEN}/${filePath}`, { signal: AbortSignal.timeout(25000) });
      if (!dl.ok) {
        await tgCall('sendMessage', { chat_id: chatId, text: 'File download failed.' });
        return res.json({ ok: true });
      }
      const buf = Buffer.from(await dl.arrayBuffer());
      const meta = SLOT_META[sess.selected_slot];

      for (const l of targets) {
        const b2Path = `so/${l.slug}/${meta.file}`;
        await uploadBufferToB2(b2Path, buf);
        await applySlotValue(l.slug, sess.selected_slot, `b2://${b2Path}`);
        await audit(`tg:${tgId}`, 'BOT_SO_UPDATED', `${l.slug}:${sess.selected_slot} (${buf.length}B)`, req);
      }
      await tgCall('sendMessage', {
        chat_id: chatId, parse_mode: 'HTML',
        text: `Updated <b>${targets.length}</b> loader(s) [<b>${meta.label}</b>] in Private B2 (${(buf.length / 1024).toFixed(1)} KB).\nPurani file auto-delete ho gayi hai.`
      });
      return res.json({ ok: true });
    }

    if (text && sess && sess.selected_slot === 'sock' && /^(https?|wss?):\/\//i.test(text)) {
      const targets = sess.selected_slug === '__ALL__'
        ? loaders
        : loaders.filter(l => l.slug === sess.selected_slug);
      if (!targets.length) {
        await tgCall('sendMessage', { chat_id: chatId, text: 'Access denied.' });
        return res.json({ ok: true });
      }
      for (const l of targets) {
        await applySlotValue(l.slug, 'sock', text.slice(0, 500));
        await audit(`tg:${tgId}`, 'BOT_SOCK_URL_UPDATED', `${l.slug}:sock`, req);
      }
      await tgCall('sendMessage', { chat_id: chatId, text: `Sock URL updated for ${targets.length} loader(s).` });
      return res.json({ ok: true });
    }

    return res.json({ ok: true });
  } catch (e) {
    console.error('[tg-webhook]', e);
    return res.json({ ok: true });
  }
});

app.get('/bot-upload', (req, res) => {
  const t = String(req.query.t || '');
  const data = readTicket(t, SESSION_SECRET);
  if (!data || data.k !== 'botup') return res.status(403).send('Upload link expired or invalid. Bot me /start dabayein.');
  const meta = SLOT_META[data.slot] || SLOT_META['1'];
  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  res.send(`<!doctype html><html><head><meta name="viewport" content="width=device-width,initial-scale=1"><title>Featurestic B2 Upload</title>
<style>body{font-family:system-ui,sans-serif;background:#0b1020;color:#eef2ff;padding:24px;max-width:480px;margin:auto}
.card{background:#151c33;border:1px solid #263156;border-radius:14px;padding:20px}
button{background:#4f46e5;color:#fff;border:0;border-radius:10px;padding:12px 18px;font-size:16px;width:100%;cursor:pointer;margin-top:12px}
input[type=file]{width:100%;margin:12px 0;color:#cbd5e1}
.st{margin-top:14px;font-size:14px;color:#93c5fd;word-break:break-word}</style></head>
<body><div class="card"><h2>Private B2 Upload (Max 50 MB)</h2>
<p>Loader: <b>${data.slug === '__ALL__' ? 'ALL Loaders' : data.slug}</b><br>Slot: <b>${meta.label}</b></p>
<input id="f" type="file" /><button id="btn">Upload to Private B2</button><div id="st" class="st"></div></div>
<script>
const ticket=${JSON.stringify(t)};
document.getElementById('btn').onclick=async()=>{
  const file=document.getElementById('f').files[0];
  const st=document.getElementById('st');
  if(!file){st.textContent='Pehle file select karein.';return;}
  if(file.size>52428800){st.textContent='Max 50 MB allowed hai.';return;}
  try{
    st.textContent='Preparing B2 upload...';
    const r1=await fetch('/api/bot-upload/init',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({ticket})});
    const d1=await r1.json();
    if(!r1.ok)throw new Error(d1.error||'Init failed');
    const buf=await file.arrayBuffer();
    const hashBuf=await crypto.subtle.digest('SHA-1',buf);
    const sha1=Array.from(new Uint8Array(hashBuf)).map(b=>b.toString(16).padStart(2,'0')).join('');
    const uploaded=[];
    for(let i=0;i<d1.targets.length;i++){
      const tgt=d1.targets[i];
      st.textContent='Uploading ('+(i+1)+'/'+d1.targets.length+'): '+tgt.slug+'...';
      const up=await fetch(tgt.uploadUrl,{method:'POST',headers:{'Authorization':tgt.uploadToken,'X-Bz-File-Name':encodeURIComponent(tgt.fileName),'Content-Type':'application/octet-stream','X-Bz-Content-Sha1':sha1},body:buf});
      if(!up.ok)throw new Error('B2 upload failed ('+up.status+')');
      const uJson=await up.json();
      uploaded.push({slug:tgt.slug,fileName:tgt.fileName,fileId:uJson.fileId});
    }
    st.textContent='Saving & cleaning old version...';
    const r2=await fetch('/api/bot-upload/confirm',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({ticket,uploaded,size:file.size})});
    const d2=await r2.json();
    if(!r2.ok)throw new Error(d2.error||'Confirm failed');
    st.textContent='Done! '+uploaded.length+' loader(s) updated in Private B2.';
  }catch(e){st.textContent='Error: '+e.message;}
};
</script></body></html>`);
});

app.post('/api/bot-upload/init', async (req, res) => {
  try {
    const data = readTicket(String(req.body?.ticket || ''), SESSION_SECRET);
    if (!data || data.k !== 'botup' || !SLOT_META[data.slot]) return res.status(403).json({ error: 'Invalid or expired ticket' });
    const loaders = await getLoadersForTg(data.tgId);
    const targets = data.slug === '__ALL__' ? loaders : loaders.filter(l => l.slug === data.slug);
    if (!targets.length) return res.status(403).json({ error: 'No loader access' });
    const bucketId = process.env.B2_BUCKET_ID;
    const auth = await ensureB2Auth();
    if (!bucketId || !auth) return res.status(502).json({ error: 'B2 auth failed' });
    const meta = SLOT_META[data.slot];
    const out = [];
    for (const l of targets) {
      const uRes = await fetch(`${auth.apiUrl}/b2api/v2/b2_get_upload_url`, {
        method: 'POST',
        headers: { Authorization: auth.token, 'Content-Type': 'application/json' },
        body: JSON.stringify({ bucketId }),
        signal: AbortSignal.timeout(8000)
      });
      if (!uRes.ok) return res.status(502).json({ error: 'B2 upload URL failed' });
      const u = await uRes.json();
      out.push({ slug: l.slug, fileName: `so/${l.slug}/${meta.file}`, uploadUrl: u.uploadUrl, uploadToken: u.authorizationToken });
    }
    res.json({ ok: true, targets: out });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/api/bot-upload/confirm', async (req, res) => {
  try {
    const data = readTicket(String(req.body?.ticket || ''), SESSION_SECRET);
    if (!data || data.k !== 'botup' || !SLOT_META[data.slot]) return res.status(403).json({ error: 'Invalid or expired ticket' });
    const uploaded = Array.isArray(req.body?.uploaded) ? req.body.uploaded : [];
    const loaders = await getLoadersForTg(data.tgId);
    const allowed = new Set(loaders.map(l => l.slug));
    const bucketId = process.env.B2_BUCKET_ID;
    const auth = await ensureB2Auth();
    const meta = SLOT_META[data.slot];
    for (const item of uploaded) {
      if (!allowed.has(item.slug)) continue;
      await applySlotValue(item.slug, data.slot, `b2://${item.fileName}`);
      await audit(`tg:${data.tgId}`, 'BOT_50MB_UPDATED', `${item.slug}:${data.slot}`, req);
      if (auth && bucketId) {
        const listRes = await fetch(`${auth.apiUrl}/b2api/v2/b2_list_file_versions`, {
          method: 'POST',
          headers: { Authorization: auth.token, 'Content-Type': 'application/json' },
          body: JSON.stringify({ bucketId, prefix: item.fileName, maxFileCount: 50 })
        }).catch(() => null);
        if (listRes && listRes.ok) {
          const ld = await listRes.json();
          for (const f of (ld.files || [])) {
            if (f.fileName === item.fileName && f.fileId !== item.fileId) {
              await fetch(`${auth.apiUrl}/b2api/v2/b2_delete_file_version`, {
                method: 'POST',
                headers: { Authorization: auth.token, 'Content-Type': 'application/json' },
                body: JSON.stringify({ fileName: f.fileName, fileId: f.fileId })
              }).catch(() => {});
            }
          }
        }
      }
    }
    await tgCall('sendMessage', {
      chat_id: Number(data.tgId), parse_mode: 'HTML',
      text: `50MB Direct Upload complete! Updated <b>${uploaded.length}</b> loader(s) [<b>${meta.label}</b>] in Private B2.`
    }).catch(() => {});
    res.json({ ok: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.get('*', (_req, res) => res.sendFile(path.join(__dirname, 'public', 'index.html')));

if (process.env.VERCEL !== '1' && require.main === module) {
  const port = process.env.PORT || 3000;
  app.listen(port, () => console.log(`FeaturesticShield on :${port}`));
}
module.exports = app;
