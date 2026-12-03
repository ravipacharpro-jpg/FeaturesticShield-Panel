const express = require('express');
const crypto = require('crypto');
const path = require('path');

const app = express();
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

const ADMIN_USER = process.env.ADMIN_USER || 'admin';
const ADMIN_PASS = process.env.ADMIN_PASS || 'Featurestic@2026';
const SESSION_SECRET = process.env.SESSION_SECRET || 'fs_shield_panel_secret_2026';

const state = {
  loaders: [
    {
      slug: 'onecore',
      name: 'ONECORE Loader',
      packageName: 'com.onecore.loader',
      loginPanelUrl: 'https://featurestic-key-panel.vercel.app/connect',
      sdkKey: 'ONECORE01',
      soUrl: 'https://github.com/devment699-afk/ONCORE-LOADER/releases/download/ONECORELOADER/libONECORE01.so',
      soUrl2: '',
      sockUrl: '',
      updateUrl: '',
      updateVersion: '1.0.0',
      announcement: '',
      blockOnTamper: true,
      enableWatchdog: true
    }
  ],
  debugDevices: [],
  logs: []
};

function makeToken(user) {
  return crypto.createHmac('sha256', SESSION_SECRET).update(user).digest('hex');
}

function requireAuth(req, res, next) {
  const auth = req.headers.authorization || '';
  const token = auth.startsWith('Bearer ') ? auth.slice(7) : '';
  if (token !== makeToken(ADMIN_USER)) {
    return res.status(401).json({ error: 'Unauthorized' });
  }
  next();
}

app.post('/api/login', (req, res) => {
  const { username, password } = req.body || {};
  if (username === ADMIN_USER && password === ADMIN_PASS) {
    return res.json({ ok: true, token: makeToken(ADMIN_USER) });
  }
  res.status(401).json({ error: 'Invalid credentials' });
});

app.get('/api/state', requireAuth, (_req, res) => {
  res.json(state);
});

app.post('/api/loaders', requireAuth, (req, res) => {
  const { slug, name, packageName, loginPanelUrl, sdkKey, soUrl, soUrl2, sockUrl, updateUrl, updateVersion, announcement, blockOnTamper, enableWatchdog } = req.body || {};
  if (!slug || !packageName) return res.status(400).json({ error: 'slug and packageName required' });
  const existing = state.loaders.find((l) => l.slug === slug);
  const entry = {
    slug: String(slug).trim(),
    name: String(name || slug).trim(),
    packageName: String(packageName).trim(),
    loginPanelUrl: String(loginPanelUrl || '').trim(),
    sdkKey: String(sdkKey || '').trim(),
    soUrl: String(soUrl || '').trim(),
    soUrl2: String(soUrl2 || '').trim(),
    sockUrl: String(sockUrl || '').trim(),
    updateUrl: String(updateUrl || '').trim(),
    updateVersion: String(updateVersion || '1.0.0').trim(),
    announcement: String(announcement || '').trim(),
    blockOnTamper: Boolean(blockOnTamper),
    enableWatchdog: Boolean(enableWatchdog)
  };
  if (existing) {
    Object.assign(existing, entry);
  } else {
    state.loaders.push(entry);
  }
  res.json({ ok: true, loaders: state.loaders });
});

app.delete('/api/loaders/:slug', requireAuth, (req, res) => {
  state.loaders = state.loaders.filter((l) => l.slug !== req.params.slug);
  res.json({ ok: true, loaders: state.loaders });
});

app.post('/api/debug-devices', requireAuth, (req, res) => {
  const { deviceId } = req.body || {};
  if (!deviceId) return res.status(400).json({ error: 'deviceId required' });
  if (!state.debugDevices.includes(deviceId)) state.debugDevices.push(deviceId);
  res.json({ ok: true, debugDevices: state.debugDevices });
});

app.delete('/api/debug-devices/:id', requireAuth, (req, res) => {
  state.debugDevices = state.debugDevices.filter((d) => d !== req.params.id);
  res.json({ ok: true, debugDevices: state.debugDevices });
});

app.get('/api/config', (req, res) => {
  const slug = String(req.query.slug || '');
  const pkg = String(req.query.pkg || '');
  const deviceId = String(req.query.device_id || '');
  const loader = state.loaders.find((l) => (slug && l.slug === slug) || (pkg && l.packageName === pkg));
  if (!loader) return res.status(404).json({ error: 'unknown loader' });

  const isDebug = Boolean(deviceId && state.debugDevices.includes(deviceId));
  const proto = req.headers['x-forwarded-proto'] || 'https';
  const host = req.headers.host || 'panel-five-coral.vercel.app';
  const proxiedSoUrl = loader.soUrl ? `${proto}://${host}/api/so/${encodeURIComponent(loader.slug)}` : '';
  const proxiedSoUrl2 = loader.soUrl2 ? `${proto}://${host}/api/so/${encodeURIComponent(loader.slug)}?slot=2` : '';

  res.json({
    slug: loader.slug,
    packageName: loader.packageName,
    loginPanelUrl: loader.loginPanelUrl,
    sdkKey: loader.sdkKey,
    soUrl: proxiedSoUrl,
    soUrl2: proxiedSoUrl2,
    sockUrl: loader.sockUrl || '',
    updateUrl: loader.updateUrl || '',
    updateVersion: loader.updateVersion || '1.0.0',
    announcement: loader.announcement || '',
    blockOnTamper: isDebug ? false : loader.blockOnTamper,
    enableWatchdog: isDebug ? false : loader.enableWatchdog,
    debugUnlocked: isDebug
  });
});

async function uploadLogToB2(entry) {
  const keyId = process.env.B2_KEY_ID;
  const appKey = process.env.B2_APP_KEY;
  const bucketId = process.env.B2_BUCKET_ID;
  if (!keyId || !appKey || !bucketId) return;
  try {
    const authRes = await fetch('https://api.backblazeb2.com/b2api/v2/b2_authorize_account', {
      headers: { Authorization: 'Basic ' + Buffer.from(`${keyId}:${appKey}`).toString('base64') }
    });
    if (!authRes.ok) return;
    const auth = await authRes.json();
    const upRes = await fetch(`${auth.apiUrl}/b2api/v2/b2_get_upload_url`, {
      method: 'POST',
      headers: { Authorization: auth.authorizationToken, 'Content-Type': 'application/json' },
      body: JSON.stringify({ bucketId })
    });
    if (!upRes.ok) return;
    const up = await upRes.json();
    const body = Buffer.from(JSON.stringify(entry));
    const sha1 = crypto.createHash('sha1').update(body).digest('hex');
    const fileName = `logs/${entry.pkg || 'app'}/${Date.now()}.json`;
    await fetch(up.uploadUrl, {
      method: 'POST',
      headers: {
        Authorization: up.authorizationToken,
        'X-Bz-File-Name': encodeURIComponent(fileName),
        'Content-Type': 'application/json',
        'X-Bz-Content-Sha1': sha1
      },
      body
    });
  } catch (_e) {}
}

app.post('/api/logs', (req, res) => {
  const { pkg, deviceId, level, message } = req.body || {};
  const entry = {
    ts: new Date().toISOString(),
    pkg: String(pkg || ''),
    deviceId: String(deviceId || ''),
    level: String(level || 'INFO'),
    message: String(message || '')
  };
  state.logs.unshift(entry);
  if (state.logs.length > 200) state.logs.length = 200;
  uploadLogToB2(entry);
  res.json({ ok: true });
});

app.get('/api/logs', requireAuth, (req, res) => {
  const pkg = String(req.query.pkg || '');
  const level = String(req.query.level || '');
  const filtered = state.logs.filter((l) => (!pkg || l.pkg === pkg) && (!level || l.level === level));
  res.json({ logs: filtered });
});

app.get('/api/so/:slug', async (req, res) => {
  if (!req.headers['x-coreguard-sdk']) {
    return res.status(403).json({ error: 'Direct browser download blocked' });
  }
  const loader = state.loaders.find((l) => l.slug === req.params.slug);
  const targetUrl = req.query.slot === '2' ? loader?.soUrl2 : loader?.soUrl;
  if (!loader || !targetUrl) {
    return res.status(404).json({ error: 'module not found' });
  }
  try {
    const upstream = await fetch(targetUrl);
    if (!upstream.ok) return res.status(502).json({ error: 'upstream error' });
    res.setHeader('Content-Type', 'application/octet-stream');
    res.setHeader('Content-Disposition', `attachment; filename="${loader.slug}.so"`);
    const buf = Buffer.from(await upstream.arrayBuffer());
    res.send(buf);
  } catch (_e) {
    res.status(502).json({ error: 'proxy fetch failed' });
  }
});

const port = process.env.PORT || 3000;
app.listen(port, () => console.log(`FeaturesticShield Panel on :${port}`));
