const {
  ALLOWED_ALGOS,
  encryptKeyAtRest,
  decryptKeyAtRest,
  validateHttpsUrl,
  isTlsRequest,
  normalizeVendorResponse,
  logGateway
} = require('./gateway');

module.exports = function registerGatewayRoutes(app, deps) {
  const { sql, requireAuth, rateLimit, audit, ticket, readTicket, SESSION_SECRET, deviceIdFrom } = deps;

  // ===== Admin: Multi-Tenant Slot Management =====
  app.get('/api/gateway/slots', requireAuth, async (req, res) => {
    try {
      const owner = String(req.query.owner || '').trim();
      const rows = owner
        ? await sql`SELECT slot_id, owner_user, loader_name, package_name, upstream_so_url, upstream_aar_url,
                    encryption_algo, (decryption_key_enc <> '') AS has_decryption_key, key_version, key_rotated_at,
                    target_login_panel_url, active, created_at, updated_at
                    FROM shield_gateway_slots WHERE owner_user = ${owner} ORDER BY updated_at DESC`
        : await sql`SELECT slot_id, owner_user, loader_name, package_name, upstream_so_url, upstream_aar_url,
                    encryption_algo, (decryption_key_enc <> '') AS has_decryption_key, key_version, key_rotated_at,
                    target_login_panel_url, active, created_at, updated_at
                    FROM shield_gateway_slots ORDER BY updated_at DESC`;
      res.json({ ok: true, slots: rows });
    } catch (e) {
      res.status(500).json({ ok: false, error: e.message });
    }
  });

  app.post('/api/gateway/slots', requireAuth, async (req, res) => {
    try {
      const b = req.body || {};
      const slotId = String(b.slot_id || '').trim().toLowerCase().replace(/[^a-z0-9_-]/g, '');
      const ownerUser = String(b.owner_user || 'default').trim().slice(0, 64) || 'default';
      const loaderName = String(b.loader_name || '').trim().slice(0, 128);
      const packageName = String(b.package_name || '').trim().slice(0, 128);
      const algo = ALLOWED_ALGOS.has(b.encryption_algo) ? b.encryption_algo : 'AES-256-GCM';
      const active = b.active === undefined ? true : Boolean(b.active);

      if (!slotId || !loaderName || !packageName) {
        return res.status(400).json({ ok: false, error: 'slot_id, loader_name, and package_name are required' });
      }

      let targetLoginUrl, upstreamSoUrl, upstreamAarUrl;
      try {
        targetLoginUrl = validateHttpsUrl(b.target_login_panel_url, false);
        upstreamSoUrl = validateHttpsUrl(b.upstream_so_url, true);
        upstreamAarUrl = validateHttpsUrl(b.upstream_aar_url, true);
      } catch (urlErr) {
        return res.status(400).json({ ok: false, error: urlErr.message });
      }

      const plainKey = String(b.decryption_key || '').trim();
      let encKey = '';
      if (plainKey) {
        encKey = encryptKeyAtRest(plainKey, SESSION_SECRET);
      } else {
        const existing = await sql`SELECT decryption_key_enc FROM shield_gateway_slots WHERE slot_id = ${slotId} LIMIT 1`;
        encKey = existing[0]?.decryption_key_enc || '';
      }

      await sql`INSERT INTO shield_gateway_slots
        (slot_id, owner_user, loader_name, package_name, upstream_so_url, upstream_aar_url, encryption_algo, decryption_key_enc, target_login_panel_url, active, updated_at)
        VALUES (${slotId}, ${ownerUser}, ${loaderName}, ${packageName}, ${upstreamSoUrl}, ${upstreamAarUrl}, ${algo}, ${encKey}, ${targetLoginUrl}, ${active}, NOW())
        ON CONFLICT (slot_id) DO UPDATE SET
          owner_user = EXCLUDED.owner_user,
          loader_name = EXCLUDED.loader_name,
          package_name = EXCLUDED.package_name,
          upstream_so_url = EXCLUDED.upstream_so_url,
          upstream_aar_url = EXCLUDED.upstream_aar_url,
          encryption_algo = EXCLUDED.encryption_algo,
          decryption_key_enc = EXCLUDED.decryption_key_enc,
          target_login_panel_url = EXCLUDED.target_login_panel_url,
          active = EXCLUDED.active,
          updated_at = NOW()`;

      await audit(req.admin.username, 'GATEWAY_SLOT_UPSERT', `slot=${slotId} owner=${ownerUser} pkg=${packageName} active=${active}`, req);
      res.json({ ok: true, slot_id: slotId, active });
    } catch (e) {
      res.status(500).json({ ok: false, error: e.message });
    }
  });

  app.patch('/api/gateway/slots/:slotId/toggle', requireAuth, async (req, res) => {
    try {
      const slotId = String(req.params.slotId || '').trim().toLowerCase();
      const rows = await sql`UPDATE shield_gateway_slots SET active = NOT active, updated_at = NOW()
        WHERE slot_id = ${slotId} RETURNING slot_id, active`;
      if (!rows.length) return res.status(404).json({ ok: false, error: 'Slot not found' });
      await audit(req.admin.username, 'GATEWAY_SLOT_TOGGLE', `slot=${slotId} active=${rows[0].active}`, req);
      res.json({ ok: true, slot_id: rows[0].slot_id, active: rows[0].active });
    } catch (e) {
      res.status(500).json({ ok: false, error: e.message });
    }
  });

  app.post('/api/gateway/slots/:slotId/rotate-key', requireAuth, async (req, res) => {
    try {
      const slotId = String(req.params.slotId || '').trim().toLowerCase();
      const newKey = String(req.body?.decryption_key || '').trim();
      if (!newKey || newKey.length < 16) {
        return res.status(400).json({ ok: false, error: 'decryption_key (min 16 chars) is required for rotation' });
      }
      const encKey = encryptKeyAtRest(newKey, SESSION_SECRET);
      const rows = await sql`UPDATE shield_gateway_slots
        SET decryption_key_enc = ${encKey}, key_version = COALESCE(key_version, 1) + 1, key_rotated_at = NOW(), updated_at = NOW()
        WHERE slot_id = ${slotId} RETURNING slot_id, key_version, key_rotated_at`;
      if (!rows.length) return res.status(404).json({ ok: false, error: 'Slot not found' });
      await audit(req.admin.username, 'GATEWAY_KEY_ROTATE', `slot=${slotId} key_version=${rows[0].key_version}`, req);
      res.json({ ok: true, slot_id: rows[0].slot_id, key_version: rows[0].key_version, key_rotated_at: rows[0].key_rotated_at });
    } catch (e) {
      res.status(500).json({ ok: false, error: e.message });
    }
  });

  app.delete('/api/gateway/slots/:slotId', requireAuth, async (req, res) => {
    try {
      const slotId = String(req.params.slotId || '').trim().toLowerCase();
      await sql`DELETE FROM shield_gateway_slots WHERE slot_id = ${slotId}`;
      await audit(req.admin.username, 'GATEWAY_SLOT_DELETE', `slot=${slotId}`, req);
      res.json({ ok: true });
    } catch (e) {
      res.status(500).json({ ok: false, error: e.message });
    }
  });

  app.get('/api/gateway/logs', requireAuth, async (req, res) => {
    try {
      const limit = Math.min(200, Math.max(1, parseInt(req.query.limit || '100', 10)));
      const slotId = String(req.query.slot_id || '').trim().toLowerCase();
      const rows = slotId
        ? await sql`SELECT * FROM shield_gateway_logs WHERE slot_id = ${slotId} ORDER BY id DESC LIMIT ${limit}`
        : await sql`SELECT * FROM shield_gateway_logs ORDER BY id DESC LIMIT ${limit}`;
      res.json({ ok: true, logs: rows });
    } catch (e) {
      res.status(500).json({ ok: false, error: e.message });
    }
  });

  // ===== Loader Reverse Proxy: Step 1 (Auth & Key Release) =====
  app.post('/api/gateway/auth', rateLimit('gw-auth', 60, 60 * 1000), async (req, res) => {
    const ip = String(req.ip || req.socket?.remoteAddress || '');
    const b = req.body || {};
    const authKey = String(b.key || b.license_key || '').trim();
    const pkg = String(b.package_name || b.pkg || '').trim();
    const requestedSlot = String(b.slot_id || '').trim().toLowerCase();
    const devId = deviceIdFrom(req);

    if (!isTlsRequest(req)) {
      await logGateway(sql, { slotId: requestedSlot, packageName: pkg, deviceId: devId, stage: 'TLS_CHECK', status: 'ERROR', errorCode: 'GW_TLS_REQUIRED', message: 'HTTPS/TLS required', ip });
      return res.status(403).json({ ok: false, code: 'GW_TLS_REQUIRED', error: 'TLS (HTTPS) connection required' });
    }
    if (!authKey || !pkg) {
      await logGateway(sql, { slotId: requestedSlot, packageName: pkg, deviceId: devId, stage: 'INPUT_VALIDATE', status: 'ERROR', errorCode: 'GW_INVALID_REQUEST', message: 'Missing key or package_name', ip });
      return res.status(400).json({ ok: false, code: 'GW_INVALID_REQUEST', error: 'key and package_name are required' });
    }

    try {
      const slots = requestedSlot
        ? await sql`SELECT * FROM shield_gateway_slots WHERE slot_id = ${requestedSlot} LIMIT 1`
        : await sql`SELECT * FROM shield_gateway_slots WHERE package_name = ${pkg} ORDER BY active DESC, updated_at DESC LIMIT 1`;

      if (!slots.length) {
        await logGateway(sql, { slotId: requestedSlot, packageName: pkg, deviceId: devId, stage: 'SLOT_LOOKUP', status: 'ERROR', errorCode: 'GW_SLOT_NOT_FOUND', message: 'No slot configured for package/slot', ip });
        return res.status(404).json({ ok: false, code: 'GW_SLOT_NOT_FOUND', error: 'No gateway slot configured' });
      }
      const slot = slots[0];
      if (slot.package_name !== pkg) {
        await logGateway(sql, { slotId: slot.slot_id, packageName: pkg, deviceId: devId, stage: 'SLOT_LOOKUP', status: 'ERROR', errorCode: 'GW_PACKAGE_MISMATCH', message: `Expected ${slot.package_name}, got ${pkg}`, ip });
        return res.status(403).json({ ok: false, code: 'GW_PACKAGE_MISMATCH', error: 'Package binding mismatch' });
      }
      if (!slot.active) {
        await logGateway(sql, { slotId: slot.slot_id, packageName: pkg, deviceId: devId, stage: 'SLOT_LOOKUP', status: 'BLOCKED', errorCode: 'GW_SLOT_DISABLED', message: 'Slot is disabled by admin', ip });
        return res.status(403).json({ ok: false, code: 'GW_SLOT_DISABLED', error: 'Gateway slot is currently disabled' });
      }

      // Check device ban
      const bans = await sql`SELECT reason FROM shield_bans
        WHERE device_id = ${devId} AND (loader_slug = '' OR loader_slug = ${slot.slot_id})
        AND (expires_at IS NULL OR expires_at > NOW()) LIMIT 1`;
      if (bans.length) {
        await logGateway(sql, { slotId: slot.slot_id, packageName: pkg, deviceId: devId, stage: 'BAN_CHECK', status: 'BLOCKED', errorCode: 'GW_DEVICE_BANNED', message: bans[0].reason || 'Banned', ip });
        return res.status(403).json({ ok: false, code: 'GW_DEVICE_BANNED', error: 'Device is banned' });
      }

      // Proxy auth to vendor's target_login_panel_url
      let upstreamResp;
      try {
        validateHttpsUrl(slot.target_login_panel_url, false);
        upstreamResp = await fetch(slot.target_login_panel_url, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'Accept': 'application/json',
            'User-Agent': 'FeaturesticGateway/1.0'
          },
          body: JSON.stringify({
            key: authKey,
            package_name: pkg,
            device_id: devId,
            hwid: String(b.hwid || devId),
            loader_name: slot.loader_name
          }),
          signal: AbortSignal.timeout(10000)
        });
      } catch (netErr) {
        const isTimeout = netErr.name === 'TimeoutError' || netErr.name === 'AbortError';
        const errCode = isTimeout ? 'GW_UPSTREAM_TIMEOUT' : 'GW_UPSTREAM_ERROR';
        await logGateway(sql, { slotId: slot.slot_id, packageName: pkg, deviceId: devId, stage: 'VENDOR_AUTH', status: 'ERROR', errorCode: errCode, message: netErr.message, ip });
        return res.status(isTimeout ? 504 : 502).json({ ok: false, code: errCode, error: 'Upstream authentication panel unreachable' });
      }

      const rawText = await upstreamResp.text();
      const normalized = normalizeVendorResponse(upstreamResp.status, rawText);
      if (!normalized.approved) {
        await logGateway(sql, { slotId: slot.slot_id, packageName: pkg, deviceId: devId, stage: 'VENDOR_AUTH', status: 'DENIED', errorCode: 'GW_AUTH_REJECTED', message: normalized.message, ip });
        return res.status(401).json({
          ok: false,
          code: 'GW_AUTH_REJECTED',
          error: normalized.message,
          vendor_meta: normalized.vendorMeta
        });
      }

      let plainDecryptionKey = '';
      if (slot.decryption_key_enc) {
        plainDecryptionKey = decryptKeyAtRest(slot.decryption_key_enc, SESSION_SECRET);
      }

      const ttlMs = 5 * 60 * 1000;
      const sessionTicket = ticket({ k: 'gw', s: slot.slot_id, p: slot.package_name, d: devId }, ttlMs, SESSION_SECRET);
      await logGateway(sql, { slotId: slot.slot_id, packageName: pkg, deviceId: devId, stage: 'KEY_RELEASE', status: 'SUCCESS', errorCode: 'GW_AUTH_APPROVED', message: 'Vendor auth approved; standardized ticket issued', ip });

      return res.json({
        ok: true,
        code: 'GW_AUTH_APPROVED',
        slot_id: slot.slot_id,
        loader_name: slot.loader_name,
        package_name: slot.package_name,
        session_ticket: sessionTicket,
        expires_at: new Date(Date.now() + ttlMs).toISOString(),
        payloads: {
          so_url: slot.upstream_so_url ? `/api/gateway/payload/${slot.slot_id}?type=so` : null,
          aar_url: slot.upstream_aar_url ? `/api/gateway/payload/${slot.slot_id}?type=aar` : null,
          algorithm: slot.encryption_algo,
          key_version: slot.key_version || 1,
          decryption_key: plainDecryptionKey
        },
        vendor_meta: normalized.vendorMeta
      });
    } catch (e) {
      await logGateway(sql, { slotId: requestedSlot, packageName: pkg, deviceId: devId, stage: 'GATEWAY_INTERNAL', status: 'ERROR', errorCode: 'GW_INTERNAL_ERROR', message: e.message, ip });
      return res.status(500).json({ ok: false, code: 'GW_INTERNAL_ERROR', error: 'Internal gateway error' });
    }
  });

  // ===== Loader Reverse Proxy: Step 2 (Encrypted Payload Streaming) =====
  app.get('/api/gateway/payload/:slotId', rateLimit('gw-payload', 60, 60 * 1000), async (req, res) => {
    const ip = String(req.ip || req.socket?.remoteAddress || '');
    const slotId = String(req.params.slotId || '').trim().toLowerCase();
    const payloadType = String(req.query.type || 'so').toLowerCase() === 'aar' ? 'aar' : 'so';

    if (!isTlsRequest(req)) {
      return res.status(403).json({ ok: false, code: 'GW_TLS_REQUIRED', error: 'TLS (HTTPS) connection required' });
    }

    const authHeader = String(req.headers.authorization || '');
    const tok = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : String(req.headers['x-gateway-ticket'] || '').trim();
    const t = readTicket(tok, SESSION_SECRET);
    if (!t || t.k !== 'gw' || t.s !== slotId) {
      await logGateway(sql, { slotId, stage: 'PAYLOAD_PROXY', status: 'DENIED', errorCode: 'GW_INVALID_TICKET', message: 'Invalid or expired gateway session ticket', ip });
      return res.status(401).json({ ok: false, code: 'GW_INVALID_TICKET', error: 'Valid gateway session_ticket required' });
    }

    try {
      const slots = await sql`SELECT * FROM shield_gateway_slots WHERE slot_id = ${slotId} LIMIT 1`;
      if (!slots.length) {
        return res.status(404).json({ ok: false, code: 'GW_SLOT_NOT_FOUND', error: 'Slot not found' });
      }
      const slot = slots[0];
      if (!slot.active) {
        await logGateway(sql, { slotId, packageName: slot.package_name, deviceId: t.d, stage: 'PAYLOAD_PROXY', status: 'BLOCKED', errorCode: 'GW_SLOT_DISABLED', message: 'Slot disabled', ip });
        return res.status(403).json({ ok: false, code: 'GW_SLOT_DISABLED', error: 'Slot disabled' });
      }

      const rawUrl = payloadType === 'aar' ? slot.upstream_aar_url : slot.upstream_so_url;
      let targetUrl;
      try {
        targetUrl = validateHttpsUrl(rawUrl, false);
      } catch (uErr) {
        await logGateway(sql, { slotId, packageName: slot.package_name, deviceId: t.d, stage: 'PAYLOAD_PROXY', status: 'ERROR', errorCode: 'GW_UPSTREAM_MISSING', message: uErr.message, ip });
        return res.status(404).json({ ok: false, code: 'GW_UPSTREAM_MISSING', error: `No valid ${payloadType} upstream URL configured` });
      }

      const headers = { 'User-Agent': 'FeaturesticGateway/1.0', 'Cache-Control': 'no-cache' };
      const uObj = new URL(targetUrl);
      if (process.env.GITHUB_TOKEN && /(?:^|\.)(?:github\.com|githubusercontent\.com)$/i.test(uObj.hostname)) {
        headers.Authorization = `Bearer ${process.env.GITHUB_TOKEN}`;
      }

      const upstream = await fetch(targetUrl, { headers, cache: 'no-store', signal: AbortSignal.timeout(20000) });
      if (!upstream.ok) {
        await logGateway(sql, { slotId, packageName: slot.package_name, deviceId: t.d, stage: 'PAYLOAD_PROXY', status: 'ERROR', errorCode: 'GW_UPSTREAM_HTTP', message: `Upstream returned ${upstream.status}`, ip });
        return res.status(502).json({ ok: false, code: 'GW_UPSTREAM_HTTP', error: `Upstream returned HTTP ${upstream.status}` });
      }

      const buf = Buffer.from(await upstream.arrayBuffer());
      await logGateway(sql, { slotId, packageName: slot.package_name, deviceId: t.d, stage: 'PAYLOAD_PROXY', status: 'SUCCESS', errorCode: 'GW_PAYLOAD_SERVED', message: `Served ${payloadType} (${buf.length} bytes)`, ip });

      res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
      res.setHeader('Pragma', 'no-cache');
      res.setHeader('Content-Type', 'application/octet-stream');
      res.setHeader('X-Gateway-Algo', slot.encryption_algo);
      res.setHeader('Content-Disposition', `attachment; filename="${slot.slot_id}.${payloadType}"`);
      return res.send(buf);
    } catch (e) {
      await logGateway(sql, { slotId, packageName: t.p, deviceId: t.d, stage: 'PAYLOAD_PROXY', status: 'ERROR', errorCode: 'GW_PROXY_FAILED', message: e.message, ip });
      return res.status(502).json({ ok: false, code: 'GW_PROXY_FAILED', error: 'Failed to proxy encrypted payload' });
    }
  });
};
