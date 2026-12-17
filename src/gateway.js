const crypto = require('crypto');

const ALLOWED_ALGOS = new Set(['AES-256-GCM', 'ChaCha20-Poly1305']);

function deriveWrapKey(secret) {
  return crypto.createHash('sha256').update('fg-gw-key-wrap-v1:').update(String(secret)).digest();
}

/**
 * Encrypts a slot's decryption key at rest using AES-256-GCM.
 */
function encryptKeyAtRest(plainKey, secret) {
  const trimmed = String(plainKey || '').trim();
  if (!trimmed) return '';
  const key = deriveWrapKey(secret);
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const enc = Buffer.concat([cipher.update(trimmed, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  key.fill(0);
  return `v1:${iv.toString('base64url')}:${tag.toString('base64url')}:${enc.toString('base64url')}`;
}

/**
 * Decrypts a slot's decryption key from DB storage.
 */
function decryptKeyAtRest(encBlob, secret) {
  const s = String(encBlob || '').trim();
  if (!s) return '';
  const parts = s.split(':');
  if (parts.length !== 4 || parts[0] !== 'v1') {
    throw new Error('Invalid encrypted key format');
  }
  const iv = Buffer.from(parts[1], 'base64url');
  const tag = Buffer.from(parts[2], 'base64url');
  const ct = Buffer.from(parts[3], 'base64url');
  const key = deriveWrapKey(secret);
  try {
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(ct), decipher.final()]).toString('utf8');
  } finally {
    key.fill(0);
  }
}

/**
 * Validates that a URL uses HTTPS and does not point to loopback/private/link-local SSRF targets.
 */
function validateHttpsUrl(rawUrl, allowEmpty = false) {
  const s = String(rawUrl || '').trim();
  if (!s) {
    if (allowEmpty) return '';
    throw new Error('URL is required');
  }
  let u;
  try {
    u = new URL(s);
  } catch {
    throw new Error(`Invalid URL: ${s}`);
  }
  if (u.protocol !== 'https:') {
    throw new Error(`Only HTTPS URLs are allowed (got ${u.protocol})`);
  }
  const host = u.hostname.toLowerCase();
  if (
    host === 'localhost' ||
    host === '::1' ||
    host === '[::1]' ||
    host.endsWith('.local') ||
    host.endsWith('.internal') ||
    /^127\./.test(host) ||
    /^10\./.test(host) ||
    /^192\.168\./.test(host) ||
    /^169\.254\./.test(host) ||
    /^172\.(1[6-9]|2\d|3[01])\./.test(host) ||
    /^0\./.test(host)
  ) {
    throw new Error(`SSRF blocked: private/loopback host not allowed (${host})`);
  }
  return u.toString();
}

function isTlsRequest(req) {
  if (req.secure) return true;
  const proto = String(req.headers['x-forwarded-proto'] || '').split(',')[0].trim().toLowerCase();
  if (proto === 'https') return true;
  const host = String(req.hostname || req.headers.host || '').toLowerCase();
  return host.startsWith('localhost') || host.startsWith('127.0.0.1');
}

/**
 * Normalizes heterogeneous vendor login panel responses into a single standard decision.
 * Strictly FAIL-CLOSED: any unmapped, non-JSON, or ambiguous response is rejected.
 */
function normalizeVendorResponse(httpStatus, rawBody) {
  if (httpStatus < 200 || httpStatus >= 300) {
    return {
      approved: false,
      message: `Vendor panel rejected (HTTP ${httpStatus})`,
      vendorMeta: { raw_status: httpStatus, expiry: null, plan: null }
    };
  }

  let data = rawBody;
  if (typeof rawBody === 'string') {
    try {
      data = JSON.parse(rawBody);
    } catch {
      return {
        approved: false,
        message: 'Unrecognized non-JSON vendor response',
        vendorMeta: { raw_status: httpStatus, expiry: null, plan: null }
      };
    }
  }
  if (!data || typeof data !== 'object' || Array.isArray(data)) {
    return {
      approved: false,
      message: 'Unmapped vendor response structure',
      vendorMeta: { raw_status: httpStatus, expiry: null, plan: null }
    };
  }

  const truthy = v => v === true || v === 1 || v === '1' || /^(true|ok|success|valid|approved)$/i.test(String(v).trim());
  const falsy = v => v === false || v === 0 || v === '0' || /^(false|error|invalid|denied|rejected|expired|banned)$/i.test(String(v).trim());

  let recognized = false;
  let approved = false;
  if ('ok' in data) { recognized = true; approved = truthy(data.ok) && !falsy(data.ok); }
  else if ('valid' in data) { recognized = true; approved = truthy(data.valid) && !falsy(data.valid); }
  else if ('success' in data) { recognized = true; approved = truthy(data.success) && !falsy(data.success); }
  else if ('authorized' in data) { recognized = true; approved = truthy(data.authorized) && !falsy(data.authorized); }
  else if ('status' in data) { recognized = true; approved = truthy(data.status) && !falsy(data.status); }

  if (!recognized || ('error' in data && data.error)) {
    approved = false;
  }

  const inner = (data.data && typeof data.data === 'object' && !Array.isArray(data.data)) ? data.data : data;
  const message = recognized
    ? String(data.message || data.msg || data.reason || (approved ? 'Authentication approved' : 'Authentication rejected')).slice(0, 200)
    : 'Unmapped vendor response format (fail-closed)';

  return {
    approved,
    message,
    vendorMeta: {
      raw_status: httpStatus,
      expiry: inner.expiry || inner.expires_at || inner.exp || data.expiry || null,
      plan: inner.plan || inner.tier || data.plan || null
    }
  };
}

async function logGateway(sql, { slotId = '', packageName = '', deviceId = '', stage, status, errorCode = '', message = '', ip = '' }) {
  try {
    await sql`INSERT INTO shield_gateway_logs (slot_id, package_name, device_id, stage, status, error_code, message, ip)
      VALUES (${String(slotId).slice(0, 64)}, ${String(packageName).slice(0, 128)}, ${String(deviceId).slice(0, 256)},
              ${String(stage).slice(0, 32)}, ${String(status).slice(0, 16)}, ${String(errorCode).slice(0, 48)},
              ${String(message).slice(0, 1000)}, ${String(ip).slice(0, 64)})`;
  } catch (e) {
    console.warn('[gateway-log]', e.message);
  }
}

module.exports = {
  ALLOWED_ALGOS,
  encryptKeyAtRest,
  decryptKeyAtRest,
  validateHttpsUrl,
  isTlsRequest,
  normalizeVendorResponse,
  logGateway
};
