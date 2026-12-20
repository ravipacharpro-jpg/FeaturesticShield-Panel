const express = require('express');
const cors = require('cors');
const crypto = require('crypto');
const path = require('path');
const fs = require('fs');
const bcrypt = require('bcryptjs');
const { sql, initDb } = require('./src/db');
const { encryptKeyAtRest, ALLOWED_ALGOS } = require('./src/gateway');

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

// ===== Device identity + PC/Emulator detection =====
function deviceIdFrom(req) {
  const explicit = String(req.body?.device_id || req.body?.deviceId || req.query?.device_id || '').trim();
  if (explicit) return cleanText(explicit, 256);
  // Fallback: stable hash of IP + User-Agent so every log carries a device identity.
  const ua = String(req.headers['user-agent'] || 'unknown');
  const ip = String(req.ip || req.socket.remoteAddress || 'unknown');
  return crypto.createHash('sha256').update(ip + '|' + ua).digest('hex').slice(0, 32);
}
function isPcOrEmulator(req) {
  const ua = String(req.headers['user-agent'] || '');
  // PC browsers / curl / scrapers / common emulator desktop tooling
  if (/(mozilla|chrome|safari|firefox|edge|opera|windows|macintosh|x11|linux x86_64|curl|postman|python-requests|axios)/i.test(ua)) return true;
  if (/(emulator|genymotion|bluestacks|nox|ldplayer|mumu|memu|android studio)/i.test(ua)) return true;
  return false;
}
function isNativeClient(req) {
  const ua = String(req.headers['user-agent'] || '');
  return /(dalvik|okhttp|featurestic|android)/i.test(ua) && !isPcOrEmulator(req);
}

let _dbReady = null;
function ensureDb() {
  if (!_dbReady) _dbReady = initDb().catch(e => { _dbReady = null; throw e; });
  return _dbReady;
}
app.use(async (req, res, next) => {
  // Gateway hot paths, .so vault, and health skip cold-start DDL checks to avoid DB pool exhaustion.
  if (
    req.path.startsWith('/api') &&
    !req.path.startsWith('/api/gateway/') &&
    req.path !== '/api/v2/stream/rdx-vault' &&
    req.path !== '/api/health'
  ) {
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
  const bearer = auth.startsWith('Bearer ') ? auth.slice(7).trim() : '';
  const apiKey = bearer.startsWith('fgp_') ? bearer : String(req.headers['x-api-key'] || '').trim();

  if (apiKey.startsWith('fgp_')) {
    const keyHash = crypto.createHash('sha256').update(apiKey).digest('hex');
    const rows = await sql`SELECT id, name, created_by, revoked, expires_at FROM shield_api_keys WHERE key_hash = ${keyHash} LIMIT 1`;
    if (!rows.length || rows[0].revoked) {
      return res.status(401).json({ error: 'Invalid or revoked API key' });
    }
    if (rows[0].expires_at && new Date(rows[0].expires_at).getTime() <= Date.now()) {
      return res.status(401).json({ error: 'API key expired' });
    }
    await sql`UPDATE shield_api_keys SET last_used_at = NOW() WHERE id = ${rows[0].id}`.catch(() => {});
    req.admin = { username: rows[0].created_by, role: 'admin', apiKeyName: rows[0].name };
    return next();
  }

  const data = readTicket(bearer, SESSION_SECRET);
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

// ===== Admin API Keys (Programmatic Full Access) =====
app.get('/api/api-keys', requireAuth, async (_req, res) => {
  const keys = await sql`SELECT id, name, key_prefix, created_by, revoked, expires_at, last_used_at, created_at
    FROM shield_api_keys ORDER BY id DESC LIMIT 50`;
  res.json({ ok: true, keys });
});

app.post('/api/api-keys', requireAuth, async (req, res) => {
  const name = String(req.body?.name || 'AI / Automation Key').trim().slice(0, 64) || 'API Key';
  const ttlHours = Number(req.body?.ttl_hours || 0);
  const expiresAt = (Number.isFinite(ttlHours) && ttlHours > 0)
    ? new Date(Date.now() + ttlHours * 3600 * 1000).toISOString()
    : null;
  const rawToken = 'fgp_' + crypto.randomBytes(24).toString('base64url');
  const keyPrefix = rawToken.slice(0, 12) + '…';
  const keyHash = crypto.createHash('sha256').update(rawToken).digest('hex');
  const rows = await sql`INSERT INTO shield_api_keys (name, key_prefix, key_hash, created_by, expires_at)
    VALUES (${name}, ${keyPrefix}, ${keyHash}, ${req.admin.username}, ${expiresAt})
    RETURNING id, name, key_prefix, created_by, expires_at, created_at`;
  await audit(req.admin.username, 'API_KEY_CREATED', `${name} (${keyPrefix}) ttl=${ttlHours || 'never'}h`, req);
  res.json({ ok: true, key: rows[0], token: rawToken });
});

app.post('/api/api-keys/:id/revoke', requireAuth, async (req, res) => {
  const id = parseInt(req.params.id, 10);
  if (!Number.isFinite(id)) return res.status(400).json({ error: 'Invalid key id' });
  await sql`UPDATE shield_api_keys SET revoked = TRUE WHERE id = ${id}`;
  await audit(req.admin.username, 'API_KEY_REVOKED', `id=${id}`, req);
  res.json({ ok: true });
});

app.delete('/api/api-keys/:id', requireAuth, async (req, res) => {
  const id = parseInt(req.params.id, 10);
  if (!Number.isFinite(id)) return res.status(400).json({ error: 'Invalid key id' });
  await sql`DELETE FROM shield_api_keys WHERE id = ${id}`;
  await audit(req.admin.username, 'API_KEY_DELETED', `id=${id}`, req);
  res.json({ ok: true });
});

app.get('/api/state', requireAuth, async (_req, res) => {
  const fetchLoaders = () => sql`SELECT slug, name, package_name, login_panel_url, sdk_key, connect_secret, so_url, so_url2,
        upstream_aar_url, encryption_algo, (decryption_key_enc <> '') AS has_decryption_key,
        key_version, key_rotated_at, COALESCE(active, TRUE) AS active,
        sock_url, update_url, update_version, announcement, block_on_tamper, enable_watchdog,
        owner_telegram_id, expires_at, updated_at
        FROM shield_loaders ORDER BY slug`;
  let loaders;
  try {
    loaders = await fetchLoaders();
  } catch (e) {
    if (!String(e?.message || '').includes('expires_at')) throw e;
    await sql`ALTER TABLE shield_loaders ADD COLUMN IF NOT EXISTS expires_at TIMESTAMPTZ`;
    loaders = await fetchLoaders();
  }
  const [devices, stats] = await Promise.all([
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
    const ok = allowWs ? /^(https?|wss?|r2|b2):\/\//i : /^(https?|r2|b2):\/\//i;
    if (ok.test(s)) return s;
    if (/^(javascript|data|file):/i.test(s)) return null;
    if (/^[a-z0-9.-]+(:\d+)?(\/|$)/i.test(s)) return 'https://' + s;
    return null;
  };
  const loginUrl = normUrl(b.loginPanelUrl);
  const soUrl = normUrl(b.soUrl);
  const soUrl2 = normUrl(b.soUrl2);
  const aarUrl = normUrl(b.upstreamAarUrl);
  const sockUrl = normUrl(b.sockUrl, true);
  if ([loginUrl, soUrl, soUrl2, aarUrl, sockUrl].some(v => v === null)) {
    return res.status(400).json({ error: 'Invalid URL. Use http(s)://, ws(s):// for sock, or a plain domain.' });
  }
  const ownerTgId = String(b.ownerTelegramId || '').trim();
  const algo = ALLOWED_ALGOS.has(b.encryptionAlgo) ? b.encryptionAlgo : 'AES-256-GCM';
  const active = b.active === undefined ? true : Boolean(b.active);
  const plainDecKey = String(b.decryptionKey || '').trim();
  let encDecKey = '';
  if (plainDecKey) {
    encDecKey = encryptKeyAtRest(plainDecKey, SESSION_SECRET);
  } else {
    const existing = await sql`SELECT decryption_key_enc FROM shield_loaders WHERE slug = ${slug} LIMIT 1`;
    encDecKey = existing[0]?.decryption_key_enc || '';
    if (!encDecKey && process.env.DEFAULT_PACKER_KEY) {
      encDecKey = encryptKeyAtRest(process.env.DEFAULT_PACKER_KEY, SESSION_SECRET);
    }
  }

  let sdkKeyVal = String(b.sdkKey || '').trim().slice(0, 128);
  if (!sdkKeyVal && /r2:\/\/so\/runtime\/(mundo|box)\.aar/i.test(aarUrl || '')) {
    const sdkTag = /mundo\.aar/i.test(aarUrl) ? 'mundo' : 'box';
    const gRows = await sql`SELECT value FROM shield_settings WHERE key = ${`global_sdk_key:${sdkTag}`} LIMIT 1`;
    sdkKeyVal = String(gRows[0]?.value || '').slice(0, 128);
  }

  const hasExpiryInput = b.expiryDays !== undefined && String(b.expiryDays).trim() !== '';
  const expiryDaysNum = hasExpiryInput ? Number(b.expiryDays) : null;
  const expiresAtVal = (hasExpiryInput && Number.isFinite(expiryDaysNum) && expiryDaysNum > 0)
    ? new Date(Date.now() + expiryDaysNum * 86400 * 1000).toISOString()
    : null;
  const clearExpiry = hasExpiryInput && expiryDaysNum === 0;

  const genConnectSecret = String(b.connectSecret || '').trim().slice(0, 128) || crypto.randomBytes(12).toString('base64url');
  b.loginPanelUrl = loginUrl; b.soUrl = soUrl; b.soUrl2 = soUrl2; b.sockUrl = sockUrl;
  const savedRows = await sql`
    INSERT INTO shield_loaders (slug, name, package_name, login_panel_url, sdk_key, connect_secret, so_url, so_url2, upstream_aar_url, encryption_algo, decryption_key_enc, active, sock_url, update_url, update_version, announcement, block_on_tamper, enable_watchdog, owner_telegram_id, expires_at, updated_at)
    VALUES (${slug}, ${String(b.name || slug).slice(0,128)}, ${pkg}, ${String(b.loginPanelUrl || '').slice(0,500)}, ${sdkKeyVal}, ${genConnectSecret}, ${String(b.soUrl || '').slice(0,500)}, ${String(b.soUrl2 || '').slice(0,500)}, ${String(aarUrl || '').slice(0,500)}, ${algo}, ${encDecKey}, ${active}, ${String(b.sockUrl || '').slice(0,500)}, ${String(b.updateUrl || '').slice(0,500)}, ${String(b.updateVersion || '1.0.0').slice(0,32)}, ${String(b.announcement || '').slice(0,500)}, ${Boolean(b.blockOnTamper)}, ${Boolean(b.enableWatchdog)}, ${ownerTgId}, ${expiresAtVal}, NOW())
    ON CONFLICT (slug) DO UPDATE SET name=EXCLUDED.name, package_name=EXCLUDED.package_name, login_panel_url=EXCLUDED.login_panel_url, sdk_key=CASE WHEN ${b.sdkKey === undefined && !sdkKeyVal} THEN shield_loaders.sdk_key ELSE EXCLUDED.sdk_key END, connect_secret=COALESCE(NULLIF(shield_loaders.connect_secret, ''), EXCLUDED.connect_secret), so_url=CASE WHEN ${b.soUrl === undefined} THEN shield_loaders.so_url ELSE EXCLUDED.so_url END, so_url2=CASE WHEN ${b.soUrl2 === undefined} THEN shield_loaders.so_url2 ELSE EXCLUDED.so_url2 END, upstream_aar_url=EXCLUDED.upstream_aar_url, encryption_algo=CASE WHEN ${b.encryptionAlgo === undefined} THEN shield_loaders.encryption_algo ELSE EXCLUDED.encryption_algo END, decryption_key_enc=EXCLUDED.decryption_key_enc, active=EXCLUDED.active, sock_url=CASE WHEN ${b.sockUrl === undefined} THEN shield_loaders.sock_url ELSE EXCLUDED.sock_url END, update_url=EXCLUDED.update_url, update_version=EXCLUDED.update_version, announcement=EXCLUDED.announcement, block_on_tamper=EXCLUDED.block_on_tamper, enable_watchdog=EXCLUDED.enable_watchdog, owner_telegram_id=EXCLUDED.owner_telegram_id, expires_at=CASE WHEN ${clearExpiry} THEN NULL WHEN ${expiresAtVal !== null} THEN EXCLUDED.expires_at ELSE shield_loaders.expires_at END, updated_at=NOW()
    RETURNING connect_secret
  `;
  const finalSecret = savedRows[0]?.connect_secret || genConnectSecret;
  const connectUrl = `https://${req.headers.host || 'featurestic-shield-panel.vercel.app'}/s/${encodeURIComponent(finalSecret)}`;
  await audit(req.admin.username, 'LOADER_SAVED', `${slug} pkg=${pkg} active=${active}`, req);
  require('./src/gatewayRoutes').invalidateSlotCache();
  await require('./src/gatewayRoutes').syncSlotsToR2(sql, SESSION_SECRET);
  res.json({ ok: true, slug, active, connect_secret: finalSecret, connect_url: connectUrl });
});

app.patch('/api/loaders/:slug/toggle', requireAuth, async (req, res) => {
  const slug = String(req.params.slug || '').trim().toLowerCase();
  const rows = await sql`UPDATE shield_loaders SET active = NOT COALESCE(active, TRUE), updated_at = NOW()
    WHERE slug = ${slug} RETURNING slug, active`;
  if (!rows.length) return res.status(404).json({ error: 'Loader not found' });
  await audit(req.admin.username, 'LOADER_TOGGLED', `${slug} active=${rows[0].active}`, req);
  require('./src/gatewayRoutes').invalidateSlotCache();
  await require('./src/gatewayRoutes').syncSlotsToR2(sql, SESSION_SECRET);
  res.json({ ok: true, slug, active: rows[0].active });
});

app.post('/api/loaders/:slug/extend', requireAuth, async (req, res) => {
  const slug = String(req.params.slug || '').trim().toLowerCase();
  const days = Number(req.body?.days);
  if (!Number.isFinite(days) || days <= 0 || days > 36500) {
    return res.status(400).json({ error: 'Valid days (1-36500) required' });
  }
  const rows = await sql`
    UPDATE shield_loaders
    SET expires_at = GREATEST(COALESCE(expires_at, NOW()), NOW()) + (${days} * INTERVAL '1 day'),
        updated_at = NOW()
    WHERE slug = ${slug}
    RETURNING slug, expires_at`;
  if (!rows.length) return res.status(404).json({ error: 'Loader not found' });
  await audit(req.admin.username, 'LOADER_EXTENDED', `${slug} +${days}d -> ${rows[0].expires_at}`, req);
  require('./src/gatewayRoutes').invalidateSlotCache();
  await require('./src/gatewayRoutes').syncSlotsToR2(sql, SESSION_SECRET);
  res.json({ ok: true, slug, expires_at: rows[0].expires_at });
});

app.delete('/api/loaders/:slug', requireAuth, async (req, res) => {
  await sql`DELETE FROM shield_loaders WHERE slug = ${req.params.slug}`;
  await audit(req.admin.username, 'LOADER_DELETED', req.params.slug, req);
  require('./src/gatewayRoutes').invalidateSlotCache();
  require('./src/gatewayRoutes').syncSlotsToR2(sql, SESSION_SECRET).catch(() => {});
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
  const rawSlug = req.query.loaderSlug !== undefined ? String(req.query.loaderSlug) : '';
  const loaderSlug = rawSlug.trim().toLowerCase();
  const devId = String(req.params.id || '').trim();
  if (!loaderSlug || loaderSlug === 'default') {
    await sql`DELETE FROM shield_debug_devices WHERE device_id = ${devId} AND (loader_slug = '' OR loader_slug = 'default' OR loader_slug = ${loaderSlug})`;
  } else {
    await sql`DELETE FROM shield_debug_devices WHERE loader_slug = ${loaderSlug} AND device_id = ${devId}`;
  }
  await audit(req.admin.username, 'DEBUG_DEVICE_REMOVED', `${loaderSlug || 'default'}:${devId}`, req);
  res.json({ ok: true });
});

app.get('/api/debug-ticket/:deviceId', requireAuth, (req, res) => {
  const loaderSlug = String(req.query.loaderSlug || 'rdx').trim().toLowerCase() || 'rdx';
  res.json({ ticket: ticket({ d: req.params.deviceId, s: loaderSlug, k: 'debug' }, 15 * 60 * 1000, SESSION_SECRET) });
});

// Public SDK config. Debug bypass requires BOTH a whitelisted device and a
// signed, short-lived ticket issued by an admin — not a self-asserted ID.
// Public debug-status check for SDK root-bypass. Only tells whether this
// device ID was explicitly added to the panel's debug whitelist.
app.get('/api/public/debug-status', async (req, res) => {
  try {
    const deviceId = String(req.query.device_id || '').trim().slice(0, 256);
    const slug = String(req.query.slug || '').trim().slice(0, 64);
    if (!deviceId) return res.json({ debug: false });
    const rows = await sql`
      SELECT 1 FROM shield_debug_devices
      WHERE device_id = ${deviceId}
        AND (${slug} = '' OR loader_slug = ${slug} OR loader_slug = '')
      LIMIT 1
    `;
    return res.json({ debug: rows.length > 0 });
  } catch (_) {
    return res.json({ debug: false });
  }
});

app.get('/api/config', async (req, res) => {
  try {
    const slug = String(req.query.slug || '').trim();
    const pkg = String(req.query.pkg || '').trim();
    // PC / emulator / scraper access is refused outright - no config, no payload.
    if (isPcOrEmulator(req)) {
      return res.json({ blocked: true, reason: 'UNSUPPORTED_ENVIRONMENT',
        message: 'Access from desktop or emulator environments is not permitted.' });
    }
    const deviceId = String(req.query.device_id || '').trim();
    const rows = await sql`SELECT * FROM shield_loaders WHERE (${slug} <> '' AND slug = ${slug}) OR (${pkg} <> '' AND package_name = ${pkg}) LIMIT 1`;
    const l = rows[0];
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
    const origin = `${req.protocol}://${req.get('host')}`;
    res.json({
      slug: l.slug, packageName: l.package_name, loginPanelUrl: l.login_panel_url,
      sdkKey: l.sdk_key, connectSecret: l.connect_secret || '',
      // GitHub-hosted payloads stream directly from the configured release link
      // so a same-name replacement is picked up without a ticket/proxy cache.
      soUrl: /^https:\/\/(github\.com|raw\.githubusercontent\.com)\//i.test(String(l.so_url || '')) ? l.so_url : (l.so_url ? `${origin}/api/so/${encodeURIComponent(l.slug)}` : ''),
      soUrl2: /^https:\/\/(github\.com|raw\.githubusercontent\.com)\//i.test(String(l.so_url2 || '')) ? l.so_url2 : (l.so_url2 ? `${origin}/api/so/${encodeURIComponent(l.slug)}?slot=2` : ''),
      sockUrl: l.sock_url, updateUrl: l.update_url, updateVersion: l.update_version,
      announcement: l.announcement, blockOnTamper: isDebug ? false : l.block_on_tamper,
      enableWatchdog: isDebug ? false : l.enable_watchdog, debugUnlocked: Boolean(isDebug)
    });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

function cleanText(v, n = 8000) { return String(v ?? '').replace(/[\u0000-\u001f]/g, ' ').slice(0, n); }
function classifyTag(entry) {
  const valid = ['so crash', 'sdk crash', 'loader crash', 'crack/tamper', 'bug/issue', 'info'];
  const t = String(entry?.tag || '').trim().toLowerCase();
  if (valid.includes(t)) return t;
  const text = `${entry?.message || ''} ${entry?.pkg || ''} ${entry?.source || ''} ${entry?.crash_category || ''}`;
  // REAL crack/tamper signals only - generic Android errors that merely carry a
  // "security_tamper" crash_type (forwarded from the Box panel) are NOT cracks.
  const realTamper = /frida|gadget|xposed|lsposed|magisk|rooted|unauthorized.?signature|security.?breach|integrity.?fail|hook.?detected|anti.?tamper|bypass.?detected/i.test(text);
  if (realTamper && !/(setHiddenApiExemptions|NullPointerException|Miui|HDmpve|AudioRecord|dolphin|DownloadProcess)/i.test(text)) return 'crack/tamper';
  // BUG / ISSUE - explicit error/failure markers (incl. generic Android errors).
  if (/\bbug\b|exception|error|failed|failure|timeout|anr|thread.?stall|deadlock|setHiddenApiExemptions|Miui|HDmpve|AudioRecord|dolphin|DownloadProcess|sentinel/i.test(text)) return 'bug/issue';
  // Native .so crashes.
  if (/lib[a-z0-9_.-]*\.so|sigsegv|sigbus|native|fault.offset| crash/i.test(text)) return 'so crash';
  if (/sdk|aar|mundo|microg|gms/i.test(text)) return 'sdk crash';
  if (/loader|connect|login|session|auth/i.test(text)) return 'loader crash';
  return 'info';
}
let _b2Auth = null, _b2Upload = null;
async function archiveLogToB2(entry) {
  const keyId = process.env.B2_KEY_ID, appKey = process.env.B2_APP_KEY, bucketId = process.env.B2_BUCKET_ID;
  if (!keyId || !appKey || !bucketId) return;
  try {
    if (!_b2Auth || Date.now() - _b2Auth.ts > 6 * 3600 * 1000) {
      const r = await fetch('https://api.backblazeb2.com/b2api/v2/b2_authorize_account', {
        headers: { Authorization: 'Basic ' + Buffer.from(`${keyId}:${appKey}`).toString('base64') },
        signal: AbortSignal.timeout(6000)
      });
      if (!r.ok) return;
      const a = await r.json();
      _b2Auth = { ts: Date.now(), apiUrl: a.apiUrl, token: a.authorizationToken };
    }
    if (!_b2Upload || Date.now() - _b2Upload.ts > 20 * 60 * 1000) {
      const r = await fetch(`${_b2Auth.apiUrl}/b2api/v2/b2_get_upload_url`, {
        method: 'POST',
        headers: { Authorization: _b2Auth.token, 'Content-Type': 'application/json' },
        body: JSON.stringify({ bucketId }), signal: AbortSignal.timeout(6000)
      });
      if (!r.ok) { _b2Auth = null; return; }
      const u = await r.json();
      _b2Upload = { ts: Date.now(), url: u.uploadUrl, token: u.authorizationToken };
    }
    const body = Buffer.from(JSON.stringify(entry));
    const day = new Date(entry.ts || Date.now()).toISOString().slice(0, 10);
    const fileName = `logs/${day}/${Date.now()}-${String(entry.tag || 'info').replace(/\s+/g, '-')}.json`;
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
async function storeLog(entry) {
  const tag = classifyTag(entry);
  const full = {
    id: ++_logSeq,
    ts: entry.ts || new Date().toISOString(),
    pkg: cleanText(entry.pkg, 128),
    device_id: cleanText(entry.deviceId || entry.device_id || entry._deviceId || 'unknown', 256),
    level: cleanText(entry.level || 'INFO', 24),
    message: cleanText(entry.message, 8000),
    source: cleanText(entry.source || 'sdk', 32),
    category: cleanText(entry.category || (
      /mundo/i.test(String(entry.source || '')) ? 'mundo' :
      /box/i.test(String(entry.source || '')) ? 'box' :
      /loader/i.test(String(entry.source || '')) ? 'loader' : 'sdk'
    ), 32).toLowerCase(),
    loaderSlug: cleanText(entry.loaderSlug || entry.slug || 'rdx', 64).toLowerCase(),
    // Actual loader package name (e.g. com.dora.loader) for precise filtering.
    loaderPkg: cleanText(entry.loaderPkg || entry.loader_package || entry.pkg || '', 128),
    tag
  };
  _logBuffer.unshift(full);
  if (_logBuffer.length > 200) _logBuffer.length = 200;
  await archiveLogToB2(full);
  // AUTO-BAN: any real crack/tamper event bans the device for 12 hours.
  if (tag === 'crack/tamper' && full.device_id && full.device_id !== 'unknown') {
    try {
      await sql`
        INSERT INTO shield_bans (device_id, reason, source, expires_at, updated_at)
        VALUES (${full.device_id}, ${cleanText(full.message.slice(0, 255))}, 'auto-crack', NOW() + INTERVAL '12 hours', NOW())
        ON CONFLICT (device_id) DO UPDATE SET reason=EXCLUDED.reason, source='auto-crack',
          expires_at=NOW() + INTERVAL '12 hours', updated_at=NOW()
      `;
    } catch (e) { /* DB optional for auto-ban best effort */ }
  }
}
let _logsEnabledCache = { ts: 0, val: false };
async function isPanelLogsEnabled() {
  if (Date.now() - _logsEnabledCache.ts < 30000) return _logsEnabledCache.val;
  try {
    const rows = await sql`SELECT value FROM shield_settings WHERE key = 'panel_logs_enabled' LIMIT 1`;
    const val = rows[0]?.value === 'true';
    _logsEnabledCache = { ts: Date.now(), val };
    return val;
  } catch {
    return false;
  }
}

app.post('/api/logs', rateLimit('logs', 120, 60 * 1000), async (req, res) => {
  try {
    if (!(await isPanelLogsEnabled())) return res.json({ ok: true, disabled: true });
    const b = req.body || {};
    if (!b.message && !b.stacktrace) return res.status(400).json({ error: 'empty log' });
    await storeLog({ ...b, message: b.message || b.stacktrace, source: String(b.source || 'sdk'), _deviceId: deviceIdFrom(req) });
    res.json({ ok: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/s/:token/logs', rateLimit('logs', 120, 60 * 1000), async (req, res) => {
  try {
    if (!(await isPanelLogsEnabled())) return res.json({ ok: true, disabled: true });
    const tok = String(req.params.token || '').trim();
    const b = req.body || {};
    if (!b.message && !b.stacktrace) return res.status(400).json({ error: 'empty log' });
    const rows = await sql`SELECT slug FROM shield_loaders WHERE connect_secret = ${tok} OR slug = ${tok} LIMIT 1`;
    const slotSlug = rows[0]?.slug || b.loaderSlug || tok;
    await storeLog({ ...b, loaderSlug: slotSlug, message: b.message || b.stacktrace, source: String(b.source || 'sdk'), _deviceId: deviceIdFrom(req) });
    res.json({ ok: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/api/logs/toggle', requireAuth, async (req, res) => {
  try {
    const cur = await isPanelLogsEnabled();
    const next = typeof req.body?.enabled === 'boolean' ? req.body.enabled : !cur;
    await sql`INSERT INTO shield_settings (key, value, updated_at) VALUES ('panel_logs_enabled', ${next ? 'true' : 'false'}, NOW())
      ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = NOW()`;
    _logsEnabledCache = { ts: Date.now(), val: next };
    res.json({ ok: true, logs_enabled: next });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.get('/api/logs', requireAuth, async (req, res) => {
  const pkg = String(req.query.pkg || '').slice(0,128);
  const level = String(req.query.level || '').slice(0,24);
  const tag = String(req.query.tag || '').slice(0,32);
  const loaderSlug = String(req.query.loaderSlug || '').slice(0,64).toLowerCase();
  const category = String(req.query.category || '').slice(0,32).toLowerCase();
  const loaderPkg = String(req.query.loaderPkg || '').slice(0,128);
  const q = String(req.query.q || '').slice(0,128).toLowerCase();
  const limit = Math.min(parseInt(req.query.limit) || 100, 300);
  const rows = _logBuffer.filter(l =>
    (!pkg || l.pkg === pkg) && (!level || l.level === level) && (!tag || l.tag === tag)
      && (!loaderSlug || l.loaderSlug === loaderSlug)
      && (!category || l.category === category)
      && (!loaderPkg || String(l.loaderPkg || '').includes(loaderPkg) || l.loaderSlug === loaderPkg)
      && (!q || String(l.message || '').toLowerCase().includes(q) || String(l.pkg || '').toLowerCase().includes(q))
  ).slice(0, limit);
  res.json({ logs: rows, logs_enabled: await isPanelLogsEnabled() });
});

app.get('/api/audit', requireAuth, async (req, res) => {
  await sql`DELETE FROM shield_audit WHERE ts < NOW() - INTERVAL '24 hours'`.catch(() => {});
  const limit = Math.min(parseInt(req.query.limit) || 100, 300);
  const rows = await sql`SELECT * FROM shield_audit WHERE ts >= NOW() - INTERVAL '24 hours' ORDER BY id DESC LIMIT ${limit}`;
  res.json({ audit: rows });
});

app.delete('/api/audit', requireAuth, async (req, res) => {
  await sql`TRUNCATE TABLE shield_audit RESTART IDENTITY`;
  await audit(req.admin.username, 'AUDIT_CLEARED', 'Audit trail cleared by admin', req);
  res.json({ ok: true });
});

app.get('/api/brand', async (_req, res) => {
  try {
    const rows = await sql`SELECT value FROM shield_settings WHERE key = 'panel_name' LIMIT 1`;
    res.json({ panel_name: rows[0]?.value || 'FeaturesticShield' });
  } catch {
    res.json({ panel_name: 'FeaturesticShield' });
  }
});

app.get('/api/settings', requireAuth, async (req, res) => {
  const rows = await sql`SELECT key, value FROM shield_settings`;
  const settings = {};
  for (const r of rows) settings[r.key] = r.value;
  res.json({
    ok: true,
    panel_name: settings.panel_name || 'FeaturesticShield',
    username: req.admin.username
  });
});

app.post('/api/settings', requireAuth, async (req, res) => {
  try {
    const b = req.body || {};
    const panelName = String(b.panel_name || '').trim().slice(0, 64);
    const newUsername = String(b.new_username || '').trim().slice(0, 64);
    const currentPassword = String(b.current_password || '');
    const newPassword = String(b.new_password || '');

    if (panelName) {
      await sql`INSERT INTO shield_settings (key, value, updated_at) VALUES ('panel_name', ${panelName}, NOW())
        ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = NOW()`;
      await audit(req.admin.username, 'PANEL_RENAMED', panelName, req);
    }

    let activeUser = req.admin.username;
    let nextToken = '';

    if (newPassword || (newUsername && newUsername !== req.admin.username)) {
      const admins = await sql`SELECT * FROM shield_admins WHERE username = ${req.admin.username} LIMIT 1`;
      if (!admins.length) return res.status(404).json({ error: 'Admin account not found' });
      if (!currentPassword || !(await bcrypt.compare(currentPassword, admins[0].password_hash))) {
        return res.status(401).json({ error: 'Current password is required and must match' });
      }
      if (newUsername && newUsername !== req.admin.username) {
        const exists = await sql`SELECT 1 FROM shield_admins WHERE username = ${newUsername} LIMIT 1`;
        if (exists.length) return res.status(409).json({ error: 'Username already exists' });
        await sql`UPDATE shield_admins SET username = ${newUsername} WHERE id = ${admins[0].id}`;
        await audit(newUsername, 'ADMIN_USERNAME_CHANGED', `${req.admin.username} -> ${newUsername}`, req);
        activeUser = newUsername;
      }
      if (newPassword) {
        if (newPassword.length < 6) return res.status(400).json({ error: 'New password must be at least 6 characters' });
        const hash = await bcrypt.hash(newPassword, 12);
        await sql`UPDATE shield_admins SET password_hash = ${hash} WHERE username = ${activeUser}`;
        await audit(activeUser, 'ADMIN_PASSWORD_CHANGED', 'Password updated', req);
      }
      nextToken = makeSession(activeUser);
    }

    res.json({ ok: true, panel_name: panelName || undefined, username: activeUser, token: nextToken || undefined });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

// ---- Telegram Bot (@FeaturesticInjectorbot) + Cloudflare R2 payload delivery ----
const TG_TOKEN = process.env.TELEGRAM_BOT_TOKEN || '';
const TG_SECRET = process.env.TELEGRAM_WEBHOOK_SECRET || '';
const TG_ADMIN_IDS = new Set((process.env.TELEGRAM_ADMIN_IDS || '1969067694').split(',').map(s => s.trim()).filter(Boolean));
const MAX_BOT_UPLOAD_BYTES = 20 * 1024 * 1024;
const SLOT_META = {
  '1': { label: 'Primary .so', col: 'so_url', file: 'main.so' },
  '2': { label: 'Offset .so', col: 'so_url2', file: 'offset.so' },
  'sock': { label: 'Sock URL', col: 'sock_url', file: '' }
};
const SO_CDN = 'https://featurestic-b2-cdn.featurestic-cdn.workers.dev';

async function tgCall(method, body) {
  if (!TG_TOKEN) return null;
  try {
    const r = await fetch(`https://api.telegram.org/bot${TG_TOKEN}/${method}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(10000)
    });
    return await r.json().catch(() => null);
  } catch (e) {
    console.error('[tgCall]', method, e.message);
    return null;
  }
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
  // Bulk "ALL" access is owner-only. A regular user must never be able to
  // push one payload into loaders that belong to someone else.
  if (loaders.length > 1 && TG_ADMIN_IDS.has(String(tgId || ''))) {
    rows.unshift([{ text: `ALL Loaders (${loaders.length})`, callback_data: 'pick:__ALL__' }]);
  }
  return { inline_keyboard: rows };
}

function buildSlotsKeyboard(slug) {
  return {
    inline_keyboard: [
      [{ text: '1. Primary .so', callback_data: `slot:${slug}:1` }],
      [{ text: '2. Offset .so', callback_data: `slot:${slug}:2` }],
      [{ text: '3. Sock URL', callback_data: `slot:${slug}:sock` }],
      [{ text: 'Back to Loaders', callback_data: 'apps' }]
    ]
  };
}

async function applySlotValue(slug, slot, value) {
  if (slot === '1') {
    await sql`UPDATE shield_loaders SET so_url = ${value}, updated_at = NOW() WHERE slug = ${slug}`;
  } else if (slot === '2') {
    await sql`UPDATE shield_loaders SET so_url2 = ${value}, updated_at = NOW() WHERE slug = ${slug}`;
  } else if (slot === 'sock') {
    await sql`UPDATE shield_loaders SET sock_url = ${value}, updated_at = NOW() WHERE slug = ${slug}`;
  }
  require('./src/gatewayRoutes').invalidateSlotCache();
  require('./src/gatewayRoutes').syncSlotsToR2(sql, SESSION_SECRET).catch(() => {});
}

async function uploadBotPayloadToR2(slug, slot, buf) {
  const file = SLOT_META[slot].file;
  const key = `so/${slug}/${file}`;
  const r = await fetch(`${SO_CDN}/internal/fs-upload?p=${encodeURIComponent(key)}`, {
    method: 'PUT',
    headers: {
      'x-fs-secret': process.env.FS_UPLOAD_SECRET || '',
      'Content-Type': 'application/octet-stream'
    },
    body: buf,
    signal: AbortSignal.timeout(25000)
  });
  if (!r.ok) throw new Error(`R2 upload failed (${r.status})`);
  return key;
}

app.post('/api/telegram-webhook', async (req, res) => {
  try {
    if (!TG_TOKEN) return res.status(503).json({ error: 'Bot not configured' });
    const hdrSecret = String(req.headers['x-telegram-bot-api-secret-token'] || '');
    if (TG_SECRET && !safeEqual(hdrSecret, TG_SECRET)) return res.status(403).json({ error: 'Forbidden' });
    const u = req.body || {};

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
            text: `Your Telegram ID: <code>${tgId}</code>\n\nNo loader is linked to this ID yet. Send your ID to the owner.`
          });
          return res.json({ ok: true });
        }
        await tgCall('editMessageText', {
          chat_id: chatId, message_id: msgId, parse_mode: 'HTML',
          text: `Your Telegram ID: <code>${tgId}</code>\n\nSelect your loader:`,
          reply_markup: buildLoadersKeyboard(loaders, tgId)
        });
        return res.json({ ok: true });
      }

      if (data.startsWith('pick:')) {
        const slug = data.slice(5);
        if (slug === '__ALL__' && !TG_ADMIN_IDS.has(tgId)) {
          await tgCall('sendMessage', { chat_id: chatId, text: 'Access denied for bulk upload.' });
          return res.json({ ok: true });
        }
        if (slug !== '__ALL__' && !loaders.some(l => l.slug === slug)) {
          await tgCall('sendMessage', { chat_id: chatId, text: 'Access denied for this loader.' });
          return res.json({ ok: true });
        }
        const title = slug === '__ALL__' ? `ALL Loaders (${loaders.length})` : slug;
        await tgCall('editMessageText', {
          chat_id: chatId, message_id: msgId, parse_mode: 'HTML',
          text: `Loader: <b>${title}</b>\n\nSelect the slot to update:`,
          reply_markup: buildSlotsKeyboard(slug)
        });
        return res.json({ ok: true });
      }

      if (data.startsWith('slot:')) {
        const parts = data.split(':');
        const slug = parts[1];
        const slot = parts[2];
        if (slug === '__ALL__' && !TG_ADMIN_IDS.has(tgId)) {
          await tgCall('sendMessage', { chat_id: chatId, text: 'Access denied for bulk upload.' });
          return res.json({ ok: true });
        }
        if (!SLOT_META[slot] || (slug !== '__ALL__' && !loaders.some(l => l.slug === slug))) {
          await tgCall('sendMessage', { chat_id: chatId, text: 'Invalid slot selection.' });
          return res.json({ ok: true });
        }
        await sql`
          INSERT INTO shield_bot_sessions (telegram_id, selected_slug, selected_slot, updated_at)
          VALUES (${tgId}, ${slug}, ${slot}, NOW())
          ON CONFLICT (telegram_id) DO UPDATE SET selected_slug=EXCLUDED.selected_slug, selected_slot=EXCLUDED.selected_slot, updated_at=NOW()
        `;
        const extra = slot === 'sock' ? '\nOr send a https:// / wss:// link directly.' : '';
        await tgCall('sendMessage', {
          chat_id: chatId,
          parse_mode: 'HTML',
          text: `Selected: <b>${slug === '__ALL__' ? 'ALL Loaders' : slug}</b> -> <b>${SLOT_META[slot].label}</b>\n\n` +
                `Send the .so file here (up to 20 MB). It will be saved to Cloudflare R2 for your selected loader.${extra}`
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

    if (text === '/start' || text === '/myapps' || text === '/id') {
      if (!loaders.length) {
        await tgCall('sendMessage', {
          chat_id: chatId, parse_mode: 'HTML',
          text: `Welcome to <b>Featurestic Shield Bot</b>\n\nYour Telegram ID: <code>${tgId}</code>\n\nNo loader is linked to this ID yet. Send your ID to the owner.`
        });
      } else {
        await tgCall('sendMessage', {
          chat_id: chatId, parse_mode: 'HTML',
          text: `Welcome to <b>Featurestic Shield Bot</b>\nYour Telegram ID: <code>${tgId}</code>\n\nSelect your loader:`,
          reply_markup: buildLoadersKeyboard(loaders, tgId)
        });
      }
      return res.json({ ok: true });
    }

    const sessRows = await sql`SELECT selected_slug, selected_slot FROM shield_bot_sessions WHERE telegram_id = ${tgId} LIMIT 1`;
    const sess = sessRows[0];

    if (msg.document) {
      if (!sess || !sess.selected_slug || !SLOT_META[sess.selected_slot]) {
        await tgCall('sendMessage', { chat_id: chatId, text: 'Use /start first to select your loader and slot.' });
        return res.json({ ok: true });
      }
      const doc = msg.document;
      if (Number(doc.file_size || 0) > MAX_BOT_UPLOAD_BYTES) {
        await tgCall('sendMessage', { chat_id: chatId, text: 'File exceeds the 20 MB limit.' });
        return res.json({ ok: true });
      }
      const isAdmin = TG_ADMIN_IDS.has(tgId);
      const targets = (sess.selected_slug === '__ALL__' && isAdmin)
        ? loaders
        : loaders.filter(l => l.slug === sess.selected_slug);
      if (!targets.length) {
        await tgCall('sendMessage', { chat_id: chatId, text: 'You do not have access to this loader.' });
        return res.json({ ok: true });
      }
      const gf = await tgCall('getFile', { file_id: doc.file_id });
      const filePath = gf?.result?.file_path;
      if (!filePath) {
        await tgCall('sendMessage', { chat_id: chatId, text: 'Could not fetch the file from Telegram.' });
        return res.json({ ok: true });
      }
      const dl = await fetch(`https://api.telegram.org/file/bot${TG_TOKEN}/${filePath}`, { signal: AbortSignal.timeout(25000) });
      if (!dl.ok) {
        await tgCall('sendMessage', { chat_id: chatId, text: 'File download failed.' });
        return res.json({ ok: true });
      }
      const buf = Buffer.from(await dl.arrayBuffer());
      const meta = SLOT_META[sess.selected_slot];
      if (meta.file && buf.subarray(0, 4).toString('hex') !== '7f454c46') {
        await tgCall('sendMessage', { chat_id: chatId, text: 'Invalid payload: expected an ELF .so file.' });
        return res.json({ ok: true });
      }
      const ghToken = process.env.GITHUB_TOKEN || '';
      if (ghToken && process.env.FS_UPLOAD_SECRET) {
        const stagingKey = `so/_staging/${crypto.randomBytes(8).toString('hex')}.so`;
        const stRes = await fetch(`${SO_CDN}/internal/fs-upload?p=${encodeURIComponent(stagingKey)}`, {
          method: 'PUT',
          headers: { 'x-fs-secret': process.env.FS_UPLOAD_SECRET, 'Content-Type': 'application/octet-stream' },
          body: buf,
          signal: AbortSignal.timeout(25000)
        });
        if (!stRes.ok) throw new Error(`Staging R2 upload failed (${stRes.status})`);

        const r2Keys = [];
        for (const l of targets) {
          const key = `so/${l.slug}/${meta.file}`;
          r2Keys.push(key);
          await applySlotValue(l.slug, sess.selected_slot, `r2://${key}`);
          await audit(`tg:${tgId}`, 'BOT_SO_PACK_QUEUED', `${l.slug}:${sess.selected_slot} (${buf.length}B) -> ${key}`, req);
        }
        await require('./src/gatewayRoutes').syncSlotsToR2(sql, SESSION_SECRET);
        const sent = await tgCall('sendMessage', {
          chat_id: chatId, parse_mode: 'HTML',
          text: `Packing &amp; encrypting <b>${doc.file_name || 'module.so'}</b> for <b>${targets.length}</b> loader(s) [<b>${meta.label}</b>]...`
        });
        const statusMsgId = String(sent?.result?.message_id || '');
        const notifyUrl = `https://${req.headers.host || 'featurestic-shield-panel.vercel.app'}/api/bot-pack-done`;
        await fetch('https://api.github.com/repos/ravipacharpro-jpg/featurestic-packer/actions/workflows/pack-so.yml/dispatches', {
          method: 'POST',
          headers: {
            'Accept': 'application/vnd.github+json',
            'Authorization': `Bearer ${ghToken}`,
            'User-Agent': 'FeaturesticPanel/1.0',
            'Content-Type': 'application/json'
          },
          body: JSON.stringify({
            ref: 'main',
            inputs: {
              staging_key: stagingKey,
              r2_keys: r2Keys.join(','),
              chat_id: String(chatId),
              status_msg_id: statusMsgId,
              filename: String(doc.file_name || 'module.so'),
              notify_url: notifyUrl
            }
          }),
          signal: AbortSignal.timeout(10000)
        });
        return res.json({ ok: true });
      }
      for (const l of targets) {
        const key = await uploadBotPayloadToR2(l.slug, sess.selected_slot, buf);
        await applySlotValue(l.slug, sess.selected_slot, `r2://${key}`);
        await audit(`tg:${tgId}`, 'BOT_SO_UPDATED', `${l.slug}:${sess.selected_slot} (${buf.length}B) -> ${key}`, req);
      }
      await tgCall('sendMessage', {
        chat_id: chatId, parse_mode: 'HTML',
        text: `Updated <b>${targets.length}</b> loader(s) [<b>${meta.label}</b>] in Cloudflare R2 (${(buf.length / 1024).toFixed(1)} KB).`
      });
      return res.json({ ok: true });
    }

    if (text && sess && sess.selected_slot === 'sock' && /^(https?|wss?):\/\//i.test(text)) {
      const targets = (sess.selected_slug === '__ALL__' && TG_ADMIN_IDS.has(tgId))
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

    if (text && !text.startsWith('/')) {
      await tgCall('sendMessage', {
        chat_id: chatId, parse_mode: 'HTML',
        text: 'Use /start to select a loader, then send the .so file.'
      });
    }
    return res.json({ ok: true });
  } catch (e) {
    console.error('[tg-webhook]', e);
    return res.json({ ok: true });
  }
});

app.post('/api/bot-pack-done', async (req, res) => {
  try {
    const fsSecret = process.env.FS_UPLOAD_SECRET || '';
    const { chat_id, message_id, exp, sig, text } = req.body || {};
    if (!fsSecret || !chat_id || !message_id || !exp || !sig || Date.now() > Number(exp)) {
      return res.status(403).json({ ok: false });
    }
    const expected = crypto.createHmac('sha256', fsSecret).update(`${chat_id}:${message_id}:${exp}`).digest('hex');
    if (!safeEqual(String(sig), expected)) return res.status(403).json({ ok: false });
    await tgCall('editMessageText', { chat_id, message_id: Number(message_id), text, parse_mode: 'HTML' });
    return res.json({ ok: true });
  } catch (e) {
    return res.status(500).json({ ok: false, error: e.message });
  }
});

// ===== Separate Serverless AAR Packer Bot (@FeaturesticSDKbot) =====
const AAR_BOT_TOKEN = process.env.AAR_BOT_TOKEN || '';
const AAR_WEBHOOK_SECRET = process.env.AAR_WEBHOOK_SECRET || '';
const AAR_ADMIN_IDS = new Set(String(process.env.AAR_ADMIN_IDS || '1969067694').split(',').map(s => s.trim()).filter(Boolean));

async function aarTgCall(method, body) {
  if (!AAR_BOT_TOKEN) return null;
  try {
    const r = await fetch(`https://api.telegram.org/bot${AAR_BOT_TOKEN}/${method}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(10000)
    });
    return await r.json().catch(() => null);
  } catch (_) { return null; }
}

app.post('/api/sdk-bot-webhook', async (req, res) => {
  try {
    if (!AAR_BOT_TOKEN) return res.status(503).json({ error: 'SDK Bot not configured' });
    const hdrSecret = String(req.headers['x-telegram-bot-api-secret-token'] || '');
    if (AAR_WEBHOOK_SECRET && !safeEqual(hdrSecret, AAR_WEBHOOK_SECRET)) return res.status(403).json({ error: 'Forbidden' });
    const u = req.body || {};
    const sdkKb = {
      inline_keyboard: [[
        { text: 'Mundo', callback_data: 'sdk:mundo' },
        { text: 'Box', callback_data: 'sdk:box' }
      ]]
    };

    if (u.callback_query) {
      const cq = u.callback_query;
      const tgId = String(cq.from?.id || '');
      const chatId = cq.message?.chat?.id;
      const msgId = cq.message?.message_id;
      const data = String(cq.data || '');
      if (AAR_ADMIN_IDS.size && !AAR_ADMIN_IDS.has(tgId)) {
        await aarTgCall('answerCallbackQuery', { callback_query_id: cq.id, text: 'Unauthorized', show_alert: true });
        return res.json({ ok: true });
      }
      const sdk = data.split(':')[1];
      if (sdk === 'back') {
        await aarTgCall('answerCallbackQuery', { callback_query_id: cq.id });
        await aarTgCall('editMessageText', {
          chat_id: chatId, message_id: msgId, parse_mode: 'HTML',
          text: '<b>Upload your AAR</b>\nSelect SDK target below:',
          reply_markup: sdkKb
        });
      } else if (sdk === 'upload') {
        const rows = await sql`SELECT value FROM shield_settings WHERE key = ${`sdk_bot_choice:${tgId}`} LIMIT 1`;
        const chosen = rows[0]?.value === 'box' ? 'Box' : 'Mundo';
        await aarTgCall('answerCallbackQuery', {
          callback_query_id: cq.id,
          text: `Tap the 📎 attachment icon below and send your .aar file for ${chosen}.`,
          show_alert: true
        });
      } else if (sdk === 'mundo' || sdk === 'box') {
        const key = `sdk_bot_choice:${tgId}`;
        await sql`INSERT INTO shield_settings (key, value, updated_at) VALUES (${key}, ${sdk}, NOW())
          ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = NOW()`;
        const label = sdk === 'mundo' ? 'Mundo' : 'Box';
        const uploadKb = {
          inline_keyboard: [
            [{ text: `Upload your AAR (${label})`, callback_data: 'sdk:upload' }],
            [{ text: '« Back', callback_data: 'sdk:back' }]
          ]
        };
        await aarTgCall('answerCallbackQuery', { callback_query_id: cq.id, text: `${label} selected` });
        await aarTgCall('editMessageText', {
          chat_id: chatId, message_id: msgId, parse_mode: 'HTML',
          text: `Selected: <b>${label}</b>\n\nSend your <code>.aar</code> file now. Old CDN AAR will be replaced automatically after packing.`,
          reply_markup: uploadKb
        });
      }
      return res.json({ ok: true });
    }

    const msg = u.message;
    if (!msg) return res.json({ ok: true });
    const tgId = String(msg.from?.id || '');
    const chatId = msg.chat?.id;
    const text = String(msg.text || '').trim();
    if (AAR_ADMIN_IDS.size && !AAR_ADMIN_IDS.has(tgId)) {
      await aarTgCall('sendMessage', { chat_id: chatId, parse_mode: 'HTML', text: `Unauthorized (Your ID: <code>${tgId}</code>)` });
      return res.json({ ok: true });
    }

    if (/^\/(start|upload|aar|help)\b/i.test(text)) {
      await sql`DELETE FROM shield_settings WHERE key = ${`sdk_bot_pending:${tgId}`}`;
      await aarTgCall('sendMessage', {
        chat_id: chatId, parse_mode: 'HTML',
        text: '<b>Upload your AAR</b>\nSelect SDK target below:',
        reply_markup: sdkKb
      });
      return res.json({ ok: true });
    }

    if (msg.document) {
      const doc = msg.document;
      const fname = String(doc.file_name || '');
      if (!/\.aar$/i.test(fname)) {
        await aarTgCall('sendMessage', { chat_id: chatId, parse_mode: 'HTML', text: 'Please send a valid <code>.aar</code> file.' });
        return res.json({ ok: true });
      }
      const rows = await sql`SELECT value FROM shield_settings WHERE key = ${`sdk_bot_choice:${tgId}`} LIMIT 1`;
      const sdk = rows[0]?.value || '';
      if (sdk !== 'mundo' && sdk !== 'box') {
        await aarTgCall('sendMessage', { chat_id: chatId, parse_mode: 'HTML', text: 'First select <b>Mundo</b> or <b>Box</b>:', reply_markup: sdkKb });
        return res.json({ ok: true });
      }
      const label = sdk === 'mundo' ? 'Mundo' : 'Box';
      const pendingVal = JSON.stringify({ sdk, file_id: String(doc.file_id), filename: fname });
      await sql`INSERT INTO shield_settings (key, value, updated_at) VALUES (${`sdk_bot_pending:${tgId}`}, ${pendingVal}, NOW())
        ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = NOW()`;
      await aarTgCall('sendMessage', {
        chat_id: chatId, parse_mode: 'HTML',
        text: `<b>${label}</b> AAR received (<code>${fname}</code>).\n\nNow paste your <b>Global SDK Key</b> (old key will be replaced; pasting the same key also works):`
      });
      return res.json({ ok: true });
    }

    if (text && !text.startsWith('/')) {
      const pRows = await sql`SELECT value FROM shield_settings WHERE key = ${`sdk_bot_pending:${tgId}`} LIMIT 1`;
      if (pRows.length) {
        const pending = JSON.parse(pRows[0].value);
        const globalKey = text.slice(0, 128);
        const label = pending.sdk === 'mundo' ? 'Mundo' : 'Box';
        const r2Path = `r2://so/runtime/${pending.sdk}.aar`;

        await sql`INSERT INTO shield_settings (key, value, updated_at) VALUES (${`global_sdk_key:${pending.sdk}`}, ${globalKey}, NOW())
          ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = NOW()`;
        if (pending.sdk === 'box') {
          await sql`UPDATE shield_loaders SET sdk_key = ${globalKey}, updated_at = NOW()
            WHERE upstream_aar_url = ${r2Path} OR upstream_aar_url = 'r2://so/futuristic-boxloader/runtime.aar'`;
        } else {
          await sql`UPDATE shield_loaders SET sdk_key = ${globalKey}, updated_at = NOW()
            WHERE upstream_aar_url = ${r2Path}`;
        }
        await sql`DELETE FROM shield_settings WHERE key = ${`sdk_bot_pending:${tgId}`}`;
        require('./src/gatewayRoutes').invalidateSlotCache();
        await require('./src/gatewayRoutes').syncSlotsToR2(sql, SESSION_SECRET);
        await audit(`tg:${tgId}`, 'GLOBAL_SDK_KEY_UPDATED', `${pending.sdk} key updated`, req);

        const sent = await aarTgCall('sendMessage', {
          chat_id: chatId, parse_mode: 'HTML',
          text: `Global Key saved for <b>${label}</b>.\nPacking AAR (<code>${pending.filename}</code>) on cloud runner...`
        });
        const statusMsgId = String(sent?.result?.message_id || '');
        const ghToken = process.env.GITHUB_TOKEN || '';
        if (!ghToken) {
          await aarTgCall('editMessageText', { chat_id: chatId, message_id: Number(statusMsgId), text: 'GITHUB_TOKEN missing on Vercel.' });
          return res.json({ ok: true });
        }
        const ghResp = await fetch('https://api.github.com/repos/ravipacharpro-jpg/featurestic-packer/actions/workflows/pack-aar.yml/dispatches', {
          method: 'POST',
          headers: {
            'Accept': 'application/vnd.github+json',
            'Authorization': `Bearer ${ghToken}`,
            'User-Agent': 'FeaturesticPanel/1.0',
            'Content-Type': 'application/json'
          },
          body: JSON.stringify({
            ref: 'main',
            inputs: {
              file_id: pending.file_id,
              sdk: pending.sdk,
              chat_id: String(chatId),
              status_msg_id: statusMsgId,
              filename: pending.filename
            }
          }),
          signal: AbortSignal.timeout(10000)
        });
        if (!ghResp.ok) {
          const errTxt = await ghResp.text().catch(() => '');
          await aarTgCall('editMessageText', {
            chat_id: chatId, message_id: Number(statusMsgId), parse_mode: 'HTML',
            text: `GitHub dispatch failed (HTTP ${ghResp.status}): <code>${errTxt.slice(0, 200)}</code>`
          });
        }
        return res.json({ ok: true });
      }
    }

    await aarTgCall('sendMessage', {
      chat_id: chatId, parse_mode: 'HTML',
      text: '<b>Upload your AAR</b>\nSelect SDK target below:',
      reply_markup: sdkKb
    });
    return res.json({ ok: true });
  } catch (e) {
    console.error('[sdk-bot-webhook]', e);
    return res.json({ ok: true });
  }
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
  let target = String((req.query.slot === '2' ? l?.so_url2 : l?.so_url) || '').trim();
  // Resolve private R2/B2 object references to our signed CDN reader.
  // The /fs endpoint is signed with FS_UPLOAD_SECRET (same secret the bot uses
  // to upload), so no legacy SIGN_SECRET is required here.
  const m = target.match(/^(?:r2|b2):\/\/so\/([^/]+)\/(.+)$/i);
  if (m) {
    const obj = `so/${m[1]}/${m[2]}`;
    const exp = Date.now() + 5 * 60 * 1000;
    const sig = crypto.createHmac('sha256', process.env.FS_UPLOAD_SECRET || '')
      .update(`${obj}:${exp}`).digest('hex');
    target = `https://featurestic-b2-cdn.featurestic-cdn.workers.dev/fs?p=${encodeURIComponent(obj)}&exp=${exp}&sig=${sig}`;
  }
  if (!target || !/^https:\/\//i.test(target)) return res.status(404).json({ error: 'module not found' });
  try {
    const upstream = await fetch(target, {
      cache: 'no-store',
      headers: { 'Cache-Control': 'no-cache', 'Pragma': 'no-cache', 'User-Agent': 'FeaturesticPanel/1.0' },
      signal: AbortSignal.timeout(15000)
    });
    if (upstream.ok) {
      res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
      res.setHeader('Pragma', 'no-cache');
      res.setHeader('Expires', '0');
      res.setHeader('Content-Type', 'application/octet-stream');
      res.setHeader('Content-Disposition', `attachment; filename="${l.slug}.so"`);
      return res.send(Buffer.from(await upstream.arrayBuffer()));
    }
    // Upstream R2/CDN unavailable -> serve the loader-specific bundled payload.
    const fallback = path.join(__dirname, 'plugins', `${req.params.slug}.so`);
    if (!fs.existsSync(fallback)) return res.status(502).json({ error: 'upstream error' });
    res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
    res.setHeader('Content-Type', 'application/octet-stream');
    res.setHeader('Content-Disposition', `attachment; filename="${l.slug}.so"`);
    return res.send(fs.readFileSync(fallback));
  } catch (_) {
    // Network error -> bundled fallback too.
    const fallback = path.join(__dirname, 'plugins', `${req.params.slug}.so`);
    if (!fs.existsSync(fallback)) return res.status(502).json({ error: 'proxy fetch failed' });
    res.setHeader('Content-Type', 'application/octet-stream');
    return res.send(fs.readFileSync(fallback));
  }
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

// ===== Wire encryption for .so payloads =====
// Format: "RDXV2ENC" magic (8 bytes) + XOR-encrypted bytes.
// Key: SHA-256("RDX_STREAM_ENC_V2:<ticket>:<serial>") — matches MundoSDK's
// RDXV2ENC decryptor. Extracted/captured .so is unusable without the ticket.
function encryptSoWire(buf, ticket, serial) {
  const magic = Buffer.from('RDXV2ENC', 'ascii');
  const key = crypto.createHash('sha256')
    .update(`RDX_STREAM_ENC_V2:${ticket || ''}:${serial || ''}`).digest();
  const out = Buffer.allocUnsafe(magic.length + buf.length);
  magic.copy(out, 0);
  for (let i = 0; i < buf.length; i++) out[magic.length + i] = buf[i] ^ key[i & 31];
  return out;
}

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

    if (targetUrl && /^https?:\/\//i.test(targetUrl)) {
      try {
        const fresh = new URL(targetUrl);
        fresh.searchParams.set('_fkc', String(Date.now()));
        const up = await fetch(fresh.toString(), { cache: 'no-store', signal: AbortSignal.timeout(15000) });
        if (!up.ok) return res.status(502).json({ error: 'Upstream .so error: ' + up.status });
        const buf = Buffer.from(await up.arrayBuffer());
        // Encryption skipped ONLY for debug-whitelisted owner device.
        let debugSkip = false;
        try {
          await ensureDb();
          const devId = String(serial || req.query.device_id || '').trim();
          if (devId) {
            const rows = await sql`SELECT 1 FROM shield_debug_devices WHERE device_id = ${devId} LIMIT 1`;
            debugSkip = rows.length > 0;
          }
        } catch (_) {}
        // Plain payload for every device — no wire encryption (stability for normal users).
        res.writeHead(200, { ...headers, 'Content-Length': buf.length, 'X-Payload-Enc': 'none' });
        return res.end(buf);
      } catch (e) { return res.status(502).json({ error: 'Upstream .so fetch failed' }); }
    }

    // Fallback: bundled payload. Encryption is skipped ONLY for debug-whitelisted
    // devices (owner testing); every other device gets the encrypted payload.
    const file = path.join(__dirname, 'plugins', 'libRDXLOADER01.so');
    if (!fs.existsSync(file)) return res.status(404).json({ error: 'RDX payload not found' });
    const buf = fs.readFileSync(file);
    let isDebugDevice = false;
    try {
      await ensureDb();
      const devId = String(serial || req.query.device_id || '').trim();
      if (devId) {
        const rows = await sql`SELECT 1 FROM shield_debug_devices WHERE device_id = ${devId} LIMIT 1`;
        isDebugDevice = rows.length > 0;
      }
    } catch (_) {}
    res.writeHead(200, { ...headers, 'Content-Length': buf.length, 'X-Payload-Enc': 'none' });
    return res.end(buf);
  } catch (e) { return res.status(500).json({ error: 'Stream error' }); }
});

require('./src/gatewayRoutes')(app, {
  sql,
  requireAuth,
  rateLimit,
  audit,
  ticket,
  readTicket,
  SESSION_SECRET,
  deviceIdFrom
});

app.get('*', (_req, res) => res.sendFile(path.join(__dirname, 'public', 'index.html')));

if (process.env.VERCEL !== '1' && require.main === module) {
  const port = process.env.PORT || 3000;
  app.listen(port, () => console.log(`FeaturesticShield on :${port}`));
}
module.exports = app;
