const crypto = require('crypto');
const {
  ALLOWED_ALGOS,
  encryptKeyAtRest,
  decryptKeyAtRest,
  validateHttpsUrl,
  isTlsRequest,
  normalizeVendorResponse,
  logGateway
} = require('./gateway');

const consumedTickets = new Map();
const upstreamCache = new Map();

function markTicketConsumedLocal(key) {
  const now = Date.now();
  for (const [k, exp] of consumedTickets.entries()) {
    if (exp < now) consumedTickets.delete(k);
  }
  consumedTickets.set(key, now + 10 * 60 * 1000);
}

function repackFgpkElfWithOneTimeKey(buf, staticMasterKeyHex, oneTimeKeyHex) {
  const magic = Buffer.from('FGPK\x01\x00\x00\x00', 'latin1');
  const magicIdx = buf.lastIndexOf(magic);
  if (magicIdx < 0 || magicIdx + 12 > buf.length) return buf;
  const oldMetaLen = buf.readUInt32LE(magicIdx + 8);
  if (oldMetaLen <= 0 || magicIdx + 12 + oldMetaLen > buf.length) return buf;

  const meta = JSON.parse(buf.subarray(magicIdx + 12, magicIdx + 12 + oldMetaLen).toString('utf8'));
  const secs = Array.isArray(meta.sections) ? meta.sections : [];
  if (!secs.length) return buf;
  const sec = secs[0];
  const off = Number(sec.offset);
  const sz = Number(sec.size);
  if (!Number.isFinite(off) || !Number.isFinite(sz) || off < 0 || sz <= 0 || off + sz > magicIdx) return buf;

  const staticMaster = Buffer.from(staticMasterKeyHex, 'hex');
  const oldSalt = Buffer.from(meta.salt_hex, 'hex');
  const oldKey = Buffer.from(crypto.hkdfSync('sha512', staticMaster, oldSalt, Buffer.from('fgpack-elf-v1'), 32));
  const oldNonce = Buffer.from(sec.nonce_hex, 'hex');
  const oldTag = Buffer.from(sec.auth_tag_hex, 'hex');
  const aad = Buffer.from(String(sec.name), 'utf8');

  const decipher = crypto.createDecipheriv('aes-256-gcm', oldKey, oldNonce);
  decipher.setAAD(aad);
  decipher.setAuthTag(oldTag);
  const plainSec = Buffer.concat([decipher.update(buf.subarray(off, off + sz)), decipher.final()]);

  const oneTimeMaster = Buffer.from(oneTimeKeyHex, 'hex');
  const newSalt = crypto.randomBytes(32);
  const newNonce = crypto.randomBytes(12);
  const newKey = Buffer.from(crypto.hkdfSync('sha512', oneTimeMaster, newSalt, Buffer.from('fgpack-elf-v1'), 32));
  const cipher = crypto.createCipheriv('aes-256-gcm', newKey, newNonce);
  cipher.setAAD(aad);
  const newCt = Buffer.concat([cipher.update(plainSec), cipher.final()]);
  const newTag = cipher.getAuthTag();

  meta.salt_hex = newSalt.toString('hex');
  sec.nonce_hex = newNonce.toString('hex');
  sec.auth_tag_hex = newTag.toString('hex');
  const newMetaBuf = Buffer.from(JSON.stringify(meta), 'utf8');
  if (newMetaBuf.length > oldMetaLen) {
    throw new Error('Re-packed FGPK metadata exceeds original trailer size');
  }

  // Preserve full ELF length and trailing section header table (shdr)
  const out = Buffer.from(buf);
  newCt.copy(out, off);
  magic.copy(out, magicIdx);
  out.writeUInt32LE(newMetaBuf.length, magicIdx + 8);
  newMetaBuf.copy(out, magicIdx + 12);
  if (newMetaBuf.length < oldMetaLen) {
    out.fill(0, magicIdx + 12 + newMetaBuf.length, magicIdx + 12 + oldMetaLen);
  }

  staticMaster.fill(0);
  oldKey.fill(0);
  plainSec.fill(0);
  oneTimeMaster.fill(0);
  newKey.fill(0);
  return out;
}

module.exports = function registerGatewayRoutes(app, deps) {
  const { sql, requireAuth, rateLimit, audit, ticket, readTicket, SESSION_SECRET, deviceIdFrom } = deps;

  // Enforce HSTS on all gateway endpoints
  if (typeof app.use === 'function') {
    app.use('/api/gateway', (_req, res, next) => {
      res.setHeader('Strict-Transport-Security', 'max-age=63072000; includeSubDomains; preload');
      next();
    });
  }

  // Public SPKI SHA-256 pinset metadata for loader verification
  app.get('/api/gateway/tls-pins', (_req, res) => {
    res.json({
      ok: true,
      host: 'featurestic-shield-panel.vercel.app',
      pins_sha256: [
        'ED02jY6POswcMjticCshf50ywurppjVGa00Y+Oqf8ho=',
        'yDu9og255NN5GEf+Bwa9rTrqFQ0EydZ0r1FCh9TdAW4=',
        'hxqRlPTu1bMS/0DITB1SSu0vd4u/8l8TjPgfaAp63Gc='
      ]
    });
  });

  // ===== Unified Slot Management (backed by shield_loaders) =====
  app.get('/api/gateway/slots', requireAuth, async (req, res) => {
    try {
      const owner = String(req.query.owner || '').trim();
      const rows = owner
        ? await sql`SELECT slug AS slot_id, owner_telegram_id AS owner_user, name AS loader_name, package_name,
                    so_url AS upstream_so_url, upstream_aar_url, encryption_algo,
                    (decryption_key_enc <> '') AS has_decryption_key, key_version, key_rotated_at,
                    login_panel_url AS target_login_panel_url, COALESCE(active, TRUE) AS active,
                    block_on_tamper, enable_watchdog, sdk_key, updated_at
                    FROM shield_loaders WHERE owner_telegram_id = ${owner} ORDER BY updated_at DESC`
        : await sql`SELECT slug AS slot_id, owner_telegram_id AS owner_user, name AS loader_name, package_name,
                    so_url AS upstream_so_url, upstream_aar_url, encryption_algo,
                    (decryption_key_enc <> '') AS has_decryption_key, key_version, key_rotated_at,
                    login_panel_url AS target_login_panel_url, COALESCE(active, TRUE) AS active,
                    block_on_tamper, enable_watchdog, sdk_key, updated_at
                    FROM shield_loaders ORDER BY updated_at DESC`;
      res.json({ ok: true, slots: rows });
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
      const rows = await sql`UPDATE shield_loaders
        SET decryption_key_enc = ${encKey}, key_version = COALESCE(key_version, 1) + 1, key_rotated_at = NOW(), updated_at = NOW()
        WHERE slug = ${slotId} RETURNING slug AS slot_id, key_version, key_rotated_at`;
      if (!rows.length) return res.status(404).json({ ok: false, error: 'Loader slot not found' });
      await audit(req.admin.username, 'GATEWAY_KEY_ROTATE', `slot=${slotId} key_version=${rows[0].key_version}`, req);
      res.json({ ok: true, slot_id: rows[0].slot_id, key_version: rows[0].key_version, key_rotated_at: rows[0].key_rotated_at });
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
    const requestedSlot = String(b.slot_id || b.slug || '').trim().toLowerCase();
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
        ? await sql`SELECT * FROM shield_loaders WHERE slug = ${requestedSlot} LIMIT 1`
        : await sql`SELECT * FROM shield_loaders WHERE package_name = ${pkg} ORDER BY COALESCE(active, TRUE) DESC, updated_at DESC LIMIT 1`;

      if (!slots.length) {
        await logGateway(sql, { slotId: requestedSlot, packageName: pkg, deviceId: devId, stage: 'SLOT_LOOKUP', status: 'ERROR', errorCode: 'GW_SLOT_NOT_FOUND', message: 'No loader slot configured', ip });
        return res.status(404).json({ ok: false, code: 'GW_SLOT_NOT_FOUND', error: 'No gateway slot configured' });
      }
      const slot = slots[0];
      const isActive = slot.active === undefined ? true : Boolean(slot.active);
      if (slot.package_name !== pkg) {
        await logGateway(sql, { slotId: slot.slug, packageName: pkg, deviceId: devId, stage: 'SLOT_LOOKUP', status: 'ERROR', errorCode: 'GW_PACKAGE_MISMATCH', message: `Expected ${slot.package_name}, got ${pkg}`, ip });
        return res.status(403).json({ ok: false, code: 'GW_PACKAGE_MISMATCH', error: 'Package binding mismatch' });
      }
      if (!isActive) {
        await logGateway(sql, { slotId: slot.slug, packageName: pkg, deviceId: devId, stage: 'SLOT_LOOKUP', status: 'BLOCKED', errorCode: 'GW_SLOT_DISABLED', message: 'Loader slot is disabled', ip });
        return res.status(403).json({ ok: false, code: 'GW_SLOT_DISABLED', error: 'Loader slot is currently disabled' });
      }

      const bans = await sql`SELECT reason FROM shield_bans
        WHERE device_id = ${devId} AND (loader_slug = '' OR loader_slug = ${slot.slug})
        AND (expires_at IS NULL OR expires_at > NOW()) LIMIT 1`;
      if (bans.length) {
        await logGateway(sql, { slotId: slot.slug, packageName: pkg, deviceId: devId, stage: 'BAN_CHECK', status: 'BLOCKED', errorCode: 'GW_DEVICE_BANNED', message: bans[0].reason || 'Banned', ip });
        return res.status(403).json({ ok: false, code: 'GW_DEVICE_BANNED', error: 'Device is banned' });
      }

      let upstreamResp;
      try {
        validateHttpsUrl(slot.login_panel_url, false);
        const hwid = String(b.hwid || devId);
        const isFormConnect = /\/connect(?:$|\?)/i.test(slot.login_panel_url);
        const reqHeaders = {
          'Accept': 'application/json',
          'User-Agent': 'FeaturesticGateway/1.0'
        };
        const postToPanel = async (gameName) => {
          const reqBody = isFormConnect
            ? new URLSearchParams({
                game: gameName,
                user_key: authKey,
                serial: hwid,
                package_name: pkg
              }).toString()
            : JSON.stringify({
                key: authKey,
                package_name: pkg,
                device_id: devId,
                hwid,
                loader_name: slot.name || slot.slug
              });
          if (isFormConnect) {
            reqHeaders['Content-Type'] = 'application/x-www-form-urlencoded';
          } else {
            reqHeaders['Content-Type'] = 'application/json';
          }
          return fetch(slot.login_panel_url, {
            method: 'POST',
            headers: reqHeaders,
            body: reqBody,
            signal: AbortSignal.timeout(10000)
          });
        };

        const requestedGame = b.game ? String(b.game) : null;
        if (isFormConnect && !requestedGame) {
          const [bgmiRes, pubgRes] = await Promise.allSettled([postToPanel('BGMI'), postToPanel('PUBG')]);
          let picked = null;
          for (const entry of [bgmiRes, pubgRes]) {
            if (entry.status === 'fulfilled') {
              const txt = await entry.value.text();
              const norm = normalizeVendorResponse(entry.value.status, txt);
              if (norm.approved) {
                picked = { resp: entry.value, rawText: txt, normalized: norm };
                break;
              }
              if (!picked || /invalid game|not registered/i.test(picked.normalized.message || '')) {
                picked = { resp: entry.value, rawText: txt, normalized: norm };
              }
            }
          }
          if (!picked) throw new Error('Upstream authentication panel unreachable');
          upstreamResp = picked.resp;
          var rawText = picked.rawText;
          var normalized = picked.normalized;
        } else {
          upstreamResp = await postToPanel(requestedGame || 'BGMI');
          var rawText = await upstreamResp.text();
          var normalized = normalizeVendorResponse(upstreamResp.status, rawText);
        }
      } catch (netErr) {
        const isTimeout = netErr.name === 'TimeoutError' || netErr.name === 'AbortError';
        const errCode = isTimeout ? 'GW_UPSTREAM_TIMEOUT' : 'GW_UPSTREAM_ERROR';
        await logGateway(sql, { slotId: slot.slug, packageName: pkg, deviceId: devId, stage: 'VENDOR_AUTH', status: 'ERROR', errorCode: errCode, message: netErr.message, ip });
        return res.status(isTimeout ? 504 : 502).json({ ok: false, code: errCode, error: 'Upstream authentication panel unreachable' });
      }
      if (!normalized.approved) {
        await logGateway(sql, { slotId: slot.slug, packageName: pkg, deviceId: devId, stage: 'VENDOR_AUTH', status: 'DENIED', errorCode: 'GW_AUTH_REJECTED', message: normalized.message, ip });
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

      const ttlMs = 2 * 60 * 1000;
      const jti = crypto.randomBytes(12).toString('hex');
      const oneTimeKeyHex = crypto.randomBytes(32).toString('hex');
      const ek = encryptKeyAtRest(oneTimeKeyHex, SESSION_SECRET);
      const sessionTicket = ticket({ k: 'gw', jti, s: slot.slug, p: slot.package_name, d: devId, ek }, ttlMs, SESSION_SECRET);
      await logGateway(sql, { slotId: slot.slug, packageName: pkg, deviceId: devId, stage: 'KEY_RELEASE', status: 'SUCCESS', errorCode: 'GW_AUTH_APPROVED', message: `One-time ticket ${jti} issued`, ip });

      const payloadsObj = {
        so_url: slot.so_url ? `/api/gateway/payload/${slot.slug}?type=so` : null,
        aar_url: slot.upstream_aar_url ? `/api/gateway/payload/${slot.slug}?type=aar` : null,
        algorithm: slot.encryption_algo || 'AES-256-GCM',
        key_version: slot.key_version || 1
      };

      const clientPubHex = String(b.client_pubkey || '').trim();
      if (/^[0-9a-fA-F]{64}$/.test(clientPubHex)) {
        const spkiPrefix = Buffer.from('302a300506032b656e032100', 'hex');
        const clientPubDer = Buffer.concat([spkiPrefix, Buffer.from(clientPubHex, 'hex')]);
        const clientPubKey = crypto.createPublicKey({ key: clientPubDer, format: 'der', type: 'spki' });
        const { publicKey: srvPub, privateKey: srvPriv } = crypto.generateKeyPairSync('x25519');
        const shared = crypto.diffieHellman({ privateKey: srvPriv, publicKey: clientPubKey });
        const wrapKey = crypto.createHash('sha256')
          .update(shared)
          .update(Buffer.from('fgw-wrap-v1'))
          .update(Buffer.from(sessionTicket))
          .digest();
        const iv = crypto.randomBytes(12);
        const cipher = crypto.createCipheriv('aes-256-gcm', wrapKey, iv);
        cipher.setAAD(Buffer.from(sessionTicket));
        const ct = Buffer.concat([cipher.update(Buffer.from(oneTimeKeyHex, 'hex')), cipher.final()]);
        const tag = cipher.getAuthTag();
        const srvPubHex = srvPub.export({ format: 'der', type: 'spki' }).subarray(-32).toString('hex');
        payloadsObj.wrapped_key = {
          srv_pubkey: srvPubHex,
          iv_hex: iv.toString('hex'),
          ct_hex: ct.toString('hex'),
          tag_hex: tag.toString('hex')
        };
        shared.fill(0);
        wrapKey.fill(0);
      } else {
        payloadsObj.decryption_key = oneTimeKeyHex;
      }

      return res.json({
        ok: true,
        code: 'GW_AUTH_APPROVED',
        slot_id: slot.slug,
        loader_name: slot.name || slot.slug,
        package_name: slot.package_name,
        session_ticket: sessionTicket,
        expires_at: new Date(Date.now() + ttlMs).toISOString(),
        payloads: payloadsObj,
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
      const consumeKey = t.jti ? `${t.jti}:${payloadType}` : '';
      if (consumeKey) {
        if (consumedTickets.has(consumeKey)) {
          return res.status(403).json({ ok: false, code: 'GW_TICKET_CONSUMED', error: 'One-time session ticket already consumed' });
        }
        const usedRows = await sql`SELECT id FROM shield_gateway_logs WHERE stage = 'PAYLOAD_CONSUMED' AND error_code = ${consumeKey} LIMIT 1`;
        if (usedRows.length) {
          markTicketConsumedLocal(consumeKey);
          return res.status(403).json({ ok: false, code: 'GW_TICKET_CONSUMED', error: 'One-time session ticket already consumed' });
        }
      }

      const slots = await sql`SELECT * FROM shield_loaders WHERE slug = ${slotId} LIMIT 1`;
      if (!slots.length) {
        return res.status(404).json({ ok: false, code: 'GW_SLOT_NOT_FOUND', error: 'Loader slot not found' });
      }
      const slot = slots[0];
      if (slot.active === false) {
        await logGateway(sql, { slotId, packageName: slot.package_name, deviceId: t.d, stage: 'PAYLOAD_PROXY', status: 'BLOCKED', errorCode: 'GW_SLOT_DISABLED', message: 'Slot disabled', ip });
        return res.status(403).json({ ok: false, code: 'GW_SLOT_DISABLED', error: 'Loader slot disabled' });
      }

      const rawUrl = payloadType === 'aar' ? slot.upstream_aar_url : slot.so_url;
      let targetUrl;
      try {
        targetUrl = validateHttpsUrl(rawUrl, false);
      } catch (uErr) {
        await logGateway(sql, { slotId, packageName: slot.package_name, deviceId: t.d, stage: 'PAYLOAD_PROXY', status: 'ERROR', errorCode: 'GW_UPSTREAM_MISSING', message: uErr.message, ip });
        return res.status(404).json({ ok: false, code: 'GW_UPSTREAM_MISSING', error: `No valid ${payloadType} upstream URL configured` });
      }

      const cacheKey = `${slot.slug}:${payloadType}:${targetUrl}:${slot.updated_at || ''}`;
      const cached = upstreamCache.get(cacheKey);
      let buf;
      if (cached && cached.exp > Date.now()) {
        buf = cached.buf;
      } else {
        const headers = { 'User-Agent': 'FeaturesticGateway/1.0', 'Cache-Control': 'no-cache' };
        const uObj = new URL(targetUrl);
        let fetchUrl = targetUrl;
        const ghRel = targetUrl.match(/^https:\/\/github\.com\/([^/]+)\/([^/]+)\/releases\/download\/([^/]+)\/([^/?#]+)/i);
        if (process.env.GITHUB_TOKEN && ghRel) {
          const [, owner, repo, tag, assetName] = ghRel;
          const relResp = await fetch(
            `https://api.github.com/repos/${owner}/${repo}/releases/tags/${encodeURIComponent(tag)}`,
            {
              headers: {
                'User-Agent': 'FeaturesticGateway/1.0',
                'Accept': 'application/vnd.github+json',
                'Authorization': `Bearer ${process.env.GITHUB_TOKEN}`
              },
              cache: 'no-store',
              signal: AbortSignal.timeout(10000)
            }
          );
          if (relResp.ok) {
            const relData = await relResp.json();
            const decodedName = decodeURIComponent(assetName);
            const asset = Array.isArray(relData.assets)
              ? relData.assets.find((a) => a && a.name === decodedName)
              : null;
            if (asset && asset.url) {
              fetchUrl = asset.url;
              headers.Accept = 'application/octet-stream';
              headers.Authorization = `Bearer ${process.env.GITHUB_TOKEN}`;
            }
          }
        } else if (process.env.GITHUB_TOKEN && /(?:^|\.)(?:github\.com|githubusercontent\.com)$/i.test(uObj.hostname)) {
          headers.Authorization = `Bearer ${process.env.GITHUB_TOKEN}`;
        }

        const upstream = await fetch(fetchUrl, { headers, cache: 'no-store', signal: AbortSignal.timeout(20000) });
        if (!upstream.ok) {
          await logGateway(sql, { slotId, packageName: slot.package_name, deviceId: t.d, stage: 'PAYLOAD_PROXY', status: 'ERROR', errorCode: 'GW_UPSTREAM_HTTP', message: `Upstream returned ${upstream.status}`, ip });
          return res.status(502).json({ ok: false, code: 'GW_UPSTREAM_HTTP', error: `Upstream returned HTTP ${upstream.status}` });
        }

        buf = Buffer.from(await upstream.arrayBuffer());
        upstreamCache.set(cacheKey, { buf, exp: Date.now() + 5 * 60 * 1000 });
      }
      if (payloadType === 'so' && t.ek && slot.decryption_key_enc) {
        const staticMasterHex = decryptKeyAtRest(slot.decryption_key_enc, SESSION_SECRET);
        const oneTimeKeyHex = decryptKeyAtRest(t.ek, SESSION_SECRET);
        if (/^[0-9a-fA-F]{64}$/.test(staticMasterHex) && /^[0-9a-fA-F]{64}$/.test(oneTimeKeyHex)) {
          buf = repackFgpkElfWithOneTimeKey(buf, staticMasterHex, oneTimeKeyHex);
        }
      }

      if (t.jti) {
        const consumeKey = `${t.jti}:${payloadType}`;
        markTicketConsumedLocal(consumeKey);
        await logGateway(sql, { slotId, packageName: slot.package_name, deviceId: t.d, stage: 'PAYLOAD_CONSUMED', status: 'SUCCESS', errorCode: consumeKey, message: `Consumed one-time ${payloadType} (${buf.length} bytes)`, ip });
      }
      await logGateway(sql, { slotId, packageName: slot.package_name, deviceId: t.d, stage: 'PAYLOAD_PROXY', status: 'SUCCESS', errorCode: 'GW_PAYLOAD_SERVED', message: `Served ${payloadType} (${buf.length} bytes)`, ip });

      res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
      res.setHeader('Pragma', 'no-cache');
      res.setHeader('Content-Type', 'application/octet-stream');
      res.setHeader('X-Gateway-Algo', slot.encryption_algo || 'AES-256-GCM');
      res.setHeader('Content-Disposition', `attachment; filename="${slot.slug}.${payloadType}"`);
      return res.send(buf);
    } catch (e) {
      await logGateway(sql, { slotId, packageName: t.p, deviceId: t.d, stage: 'PAYLOAD_PROXY', status: 'ERROR', errorCode: 'GW_PROXY_FAILED', message: e.message, ip });
      return res.status(502).json({ ok: false, code: 'GW_PROXY_FAILED', error: 'Failed to proxy encrypted payload' });
    }
  });
};
