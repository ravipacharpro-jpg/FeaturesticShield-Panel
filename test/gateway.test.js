const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const crypto = require('node:crypto');

const {
  encryptKeyAtRest,
  decryptKeyAtRest,
  validateHttpsUrl,
  normalizeVendorResponse
} = require('../src/gateway');
const registerGatewayRoutes = require('../src/gatewayRoutes');

test('encryptKeyAtRest & decryptKeyAtRest roundtrip and tamper detection', () => {
  const secret = 'super-session-secret-test-key';
  const plain = '00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff';
  const enc = encryptKeyAtRest(plain, secret);
  assert.ok(enc.startsWith('v1:'));
  assert.ok(!enc.includes(plain));
  assert.equal(decryptKeyAtRest(enc, secret), plain);
  assert.throws(() => decryptKeyAtRest(enc, 'wrong-secret'));
  const tampered = enc.slice(0, -2) + (enc.endsWith('AA') ? 'BB' : 'AA');
  assert.throws(() => decryptKeyAtRest(tampered, secret));
});

test('validateHttpsUrl blocks SSRF and non-HTTPS URLs', () => {
  assert.equal(validateHttpsUrl('https://github.com/org/repo/raw/main/lib.so'), 'https://github.com/org/repo/raw/main/lib.so');
  assert.throws(() => validateHttpsUrl('http://example.com/auth'));
  assert.throws(() => validateHttpsUrl('https://127.0.0.1/admin'));
  assert.throws(() => validateHttpsUrl('https://169.254.169.254/latest/meta-data'));
  assert.throws(() => validateHttpsUrl('https://192.168.1.10/login'));
  assert.throws(() => validateHttpsUrl('https://localhost:3000/api'));
});

test('normalizeVendorResponse standardizes heterogeneous vendor formats & fails closed on unmapped', () => {
  const okRes = normalizeVendorResponse(200, { ok: true, data: { plan: 'pro', token: 'secret-vendor-tok' } });
  assert.equal(okRes.approved, true);
  assert.equal(okRes.vendorMeta.vendor_token, undefined); // no raw vendor token leak
  assert.equal(normalizeVendorResponse(200, { status: 'success', expiry: '2027-01-01' }).vendorMeta.expiry, '2027-01-01');
  assert.equal(normalizeVendorResponse(200, { valid: 1 }).approved, true);
  assert.equal(normalizeVendorResponse(200, { authorized: false, message: 'Expired' }).approved, false);
  assert.equal(normalizeVendorResponse(403, { error: 'Banned key' }).approved, false);
  // Fail-closed on unmapped / non-JSON / weird responses
  assert.equal(normalizeVendorResponse(200, { unexpected_field: true }).approved, false);
  assert.equal(normalizeVendorResponse(200, '<html>502 Bad Gateway</html>').approved, false);
  assert.equal(normalizeVendorResponse(200, [1, 2, 3]).approved, false);
  assert.equal(normalizeVendorResponse(200, {}).approved, false);
});

test('Gateway reverse proxy end-to-end flow (slot CRUD, auth, payload, toggle)', async () => {
  const secret = 'test-session-secret';
  const slots = new Map();
  const gwLogs = [];

  // Minimal SQL tagged-template mock for gatewayRoutes
  async function sql(strings, ...values) {
    const q = strings.join('?').replace(/\s+/g, ' ').trim();
    if (q.startsWith('INSERT INTO shield_gateway_slots')) {
      const [slotId, ownerUser, loaderName, pkg, soUrl, aarUrl, algo, encKey, loginUrl, active] = values;
      slots.set(slotId, {
        slot_id: slotId, owner_user: ownerUser, loader_name: loaderName, package_name: pkg,
        upstream_so_url: soUrl, upstream_aar_url: aarUrl, encryption_algo: algo,
        decryption_key_enc: encKey, target_login_panel_url: loginUrl, active
      });
      return [];
    }
    if (q.includes('FROM shield_gateway_slots WHERE slot_id =')) {
      const s = slots.get(values[0]);
      return s ? [s] : [];
    }
    if (q.includes('FROM shield_gateway_slots WHERE package_name =')) {
      for (const s of slots.values()) {
        if (s.package_name === values[0]) return [s];
      }
      return [];
    }
    if (q.includes('FROM shield_gateway_slots ORDER BY')) {
      return [...slots.values()].map(s => ({ ...s, has_decryption_key: Boolean(s.decryption_key_enc) }));
    }
    if (q.startsWith('UPDATE shield_gateway_slots SET active = NOT active')) {
      const s = slots.get(values[0]);
      if (!s) return [];
      s.active = !s.active;
      return [{ slot_id: s.slot_id, active: s.active }];
    }
    if (q.startsWith('UPDATE shield_gateway_slots SET decryption_key_enc =')) {
      const s = slots.get(values[1]);
      if (!s) return [];
      s.decryption_key_enc = values[0];
      s.key_version = (s.key_version || 1) + 1;
      s.key_rotated_at = new Date().toISOString();
      return [{ slot_id: s.slot_id, key_version: s.key_version, key_rotated_at: s.key_rotated_at }];
    }
    if (q.startsWith('FROM shield_bans')) return [];
    if (q.startsWith('INSERT INTO shield_gateway_logs')) {
      gwLogs.push({ slot_id: values[0], stage: values[3], status: values[4], error_code: values[5] });
      return [];
    }
    if (q.includes('FROM shield_gateway_logs')) return gwLogs;
    return [];
  }

  // Minimal zero-dep Express-compatible router for offline testing
  const routes = [];
  const addRoute = (method, pattern, ...handlers) => routes.push({ method, pattern, handlers });
  const app = {
    get: (p, ...h) => addRoute('GET', p, ...h),
    post: (p, ...h) => addRoute('POST', p, ...h),
    patch: (p, ...h) => addRoute('PATCH', p, ...h),
    delete: (p, ...h) => addRoute('DELETE', p, ...h)
  };
  const handler = async (req, res) => {
    const u = new URL(req.url, 'http://127.0.0.1');
    req.path = u.pathname;
    req.query = Object.fromEntries(u.searchParams.entries());
    req.hostname = '127.0.0.1';
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const raw = Buffer.concat(chunks).toString('utf8');
    try { req.body = raw ? JSON.parse(raw) : {}; } catch { req.body = {}; }
    res.status = code => { res.statusCode = code; return res; };
    res.json = obj => { res.setHeader('Content-Type', 'application/json'); res.end(JSON.stringify(obj)); };
    res.send = buf => { res.end(buf); };

    for (const r of routes) {
      if (r.method !== req.method) continue;
      const rParts = r.pattern.split('/');
      const uParts = u.pathname.split('/');
      if (rParts.length !== uParts.length) continue;
      const params = {};
      let match = true;
      for (let i = 0; i < rParts.length; i++) {
        if (rParts[i].startsWith(':')) params[rParts[i].slice(1)] = decodeURIComponent(uParts[i]);
        else if (rParts[i] !== uParts[i]) { match = false; break; }
      }
      if (!match) continue;
      req.params = params;
      let idx = 0;
      const next = async () => { if (idx < r.handlers.length) await r.handlers[idx++](req, res, next); };
      await next();
      return;
    }
    res.statusCode = 404;
    res.end('Not Found');
  };
  const sign = (p, s) => crypto.createHmac('sha256', s).update(p).digest('base64url');
  const ticket = (obj, ttlMs, s) => {
    const body = Buffer.from(JSON.stringify({ ...obj, exp: Date.now() + ttlMs })).toString('base64url');
    return `${body}.${sign(body, s)}`;
  };
  const readTicket = (val, s) => {
    const [b, sig] = String(val || '').split('.');
    if (!b || !sig || sig !== sign(b, s)) return null;
    const d = JSON.parse(Buffer.from(b, 'base64url').toString('utf8'));
    return Date.now() <= d.exp ? d : null;
  };

  registerGatewayRoutes(app, {
    sql,
    requireAuth: (req, _res, next) => { req.admin = { username: 'admin' }; next(); },
    rateLimit: () => (_req, _res, next) => next(),
    audit: async () => {},
    ticket,
    readTicket,
    SESSION_SECRET: secret,
    deviceIdFrom: () => 'dev-123'
  });

  const srv = await new Promise(resolve => {
    const s = http.createServer(handler).listen(0, '127.0.0.1', () => resolve(s));
  });
  const baseUrl = `http://127.0.0.1:${srv.address().port}`;

  try {
    // 1. Create slot
    const createRes = await fetch(`${baseUrl}/api/gateway/slots`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        slot_id: 'alpha',
        owner_user: 'ravi',
        loader_name: 'AlphaLoader',
        package_name: 'com.alpha.loader',
        upstream_so_url: 'https://github.com/example/repo/raw/main/libalpha.so',
        encryption_algo: 'AES-256-GCM',
        decryption_key: 'deadbeefdeadbeefdeadbeefdeadbeef',
        target_login_panel_url: 'https://vendor.example.com/api/verify',
        active: true
      })
    });
    assert.equal(createRes.status, 200);

    // 2. List slots must NOT leak raw decryption key
    const listRes = await (await fetch(`${baseUrl}/api/gateway/slots`)).json();
    assert.equal(listRes.slots[0].has_decryption_key, true);
    assert.equal(listRes.slots[0].decryption_key, undefined);

    // 3. Package mismatch must return 403 GW_PACKAGE_MISMATCH
    const mismatchRes = await fetch(`${baseUrl}/api/gateway/auth`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ slot_id: 'alpha', key: 'USER-KEY-1', package_name: 'com.evil.clone' })
    });
    assert.equal(mismatchRes.status, 403);
    assert.equal((await mismatchRes.json()).code, 'GW_PACKAGE_MISMATCH');

    // 4. Toggle slot inactive -> must return 403 GW_SLOT_DISABLED
    await fetch(`${baseUrl}/api/gateway/slots/alpha/toggle`, { method: 'PATCH' });
    const disabledRes = await fetch(`${baseUrl}/api/gateway/auth`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ key: 'USER-KEY-1', package_name: 'com.alpha.loader' })
    });
    assert.equal(disabledRes.status, 403);
    assert.equal((await disabledRes.json()).code, 'GW_SLOT_DISABLED');

    // 5. Invalid ticket on payload endpoint -> 401 GW_INVALID_TICKET
    const badTicketRes = await fetch(`${baseUrl}/api/gateway/payload/alpha?type=so`, {
      headers: { Authorization: 'Bearer invalid.ticket' }
    });
    assert.equal(badTicketRes.status, 401);
    assert.equal((await badTicketRes.json()).code, 'GW_INVALID_TICKET');

    // 6. Key rotation -> increments key_version & updates encrypted key
    const rotRes = await fetch(`${baseUrl}/api/gateway/slots/alpha/rotate-key`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ decryption_key: 'cafebabecafebabecafebabecafebabe' })
    });
    assert.equal(rotRes.status, 200);
    assert.equal((await rotRes.json()).key_version, 2);
  } finally {
    srv.close();
  }
});
