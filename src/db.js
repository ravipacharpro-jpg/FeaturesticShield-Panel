const pg = require('pg');
const dotenv = require('dotenv');
dotenv.config();

const { Pool } = pg;
const rawUrl = process.env.SHIELD_DATABASE_URL || process.env.DATABASE_URL || '';
const pool = new Pool({
  connectionString: rawUrl.replace(/([?&])sslmode=[^&]*(&|$)/, (_, p1, p2) => (p2 === '&' ? p1 : '')).replace(/[?&]$/, ''),
  ssl: process.env.DB_SSL_REJECT_UNAUTHORIZED === 'false' ? { rejectUnauthorized: false } : { rejectUnauthorized: true },
  max: 1,
  idleTimeoutMillis: 3000,
  connectionTimeoutMillis: 5000
});

async function sql(strings, ...values) {
  let query = '';
  for (let i = 0; i < strings.length; i++) {
    query += strings[i];
    if (i < values.length) query += `$${i + 1}`;
  }
  for (let attempt = 0; attempt < 3; attempt++) {
    try {
      return (await pool.query(query, values)).rows;
    } catch (err) {
      const msg = String(err && err.message || '');
      if (attempt < 2 && /connection slots|too many clients|timeout|terminated/i.test(msg)) {
        await new Promise((r) => setTimeout(r, 120 * (attempt + 1)));
        continue;
      }
      throw err;
    }
  }
}

async function migrateLoaderIsolation() {
  await sql`ALTER TABLE shield_debug_devices ADD COLUMN IF NOT EXISTS loader_slug VARCHAR(64) DEFAULT ''`;
  await sql`ALTER TABLE shield_logs ADD COLUMN IF NOT EXISTS loader_slug VARCHAR(64) DEFAULT ''`;
  await sql`ALTER TABLE shield_bans ADD COLUMN IF NOT EXISTS loader_slug VARCHAR(64) DEFAULT ''`;
  await sql`CREATE INDEX IF NOT EXISTS idx_shield_logs_loader ON shield_logs(loader_slug, id DESC)`;
  // Old table had a single-column PK on device_id — rebuild with composite PK.
  const oldPk = await sql`SELECT conname FROM pg_constraint WHERE conrelid = 'public.shield_debug_devices'::regclass AND contype = 'p' AND array_length(conkey, 1) = 1`;
  if (oldPk.length) {
    await sql`CREATE TABLE shield_debug_devices_v2 (
      loader_slug VARCHAR(64) DEFAULT '', device_id VARCHAR(256) NOT NULL,
      note TEXT DEFAULT '', created_at TIMESTAMPTZ DEFAULT NOW(),
      PRIMARY KEY (loader_slug, device_id)
    )`;
    await sql`INSERT INTO shield_debug_devices_v2 (loader_slug, device_id, note, created_at)
      SELECT loader_slug, device_id, note, created_at FROM shield_debug_devices ON CONFLICT DO NOTHING`;
    await sql`DROP TABLE shield_debug_devices`;
    await sql`ALTER TABLE shield_debug_devices_v2 RENAME TO shield_debug_devices`;
  }
}

let _ready = null;
async function initDb() {
  if (_ready) return _ready;
  _ready = (async () => {
    // Fast path: schema already initialized — skip 24 DDL round-trips on every cold start.
    // Set RUN_MIGRATIONS=1 in env to force idempotent ALTER/CREATE checks after schema changes.
    const probe = await sql`SELECT to_regclass('public.shield_loaders') AS tbl`;
    if (probe[0]?.tbl) {
      if (process.env.RUN_MIGRATIONS === '1') {
        await sql`ALTER TABLE shield_loaders ADD COLUMN IF NOT EXISTS connect_secret TEXT DEFAULT ''`;
        await sql`ALTER TABLE shield_loaders ADD COLUMN IF NOT EXISTS owner_telegram_id TEXT DEFAULT ''`;
        await sql`ALTER TABLE shield_loaders ADD COLUMN IF NOT EXISTS upstream_aar_url TEXT DEFAULT ''`;
        await sql`ALTER TABLE shield_loaders ADD COLUMN IF NOT EXISTS encryption_algo VARCHAR(32) DEFAULT 'AES-256-GCM'`;
        await sql`ALTER TABLE shield_loaders ADD COLUMN IF NOT EXISTS decryption_key_enc TEXT DEFAULT ''`;
        await sql`ALTER TABLE shield_loaders ADD COLUMN IF NOT EXISTS key_version INT DEFAULT 1`;
        await sql`ALTER TABLE shield_loaders ADD COLUMN IF NOT EXISTS key_rotated_at TIMESTAMPTZ DEFAULT NOW()`;
        await sql`ALTER TABLE shield_loaders ADD COLUMN IF NOT EXISTS active BOOLEAN DEFAULT TRUE`;
        await sql`ALTER TABLE shield_loaders ADD COLUMN IF NOT EXISTS expires_at TIMESTAMPTZ`;
        await sql`CREATE TABLE IF NOT EXISTS shield_bot_sessions (
          telegram_id TEXT PRIMARY KEY,
          selected_slug TEXT DEFAULT '',
          selected_slot TEXT DEFAULT '1',
          updated_at TIMESTAMPTZ DEFAULT NOW()
        )`;
        await sql`ALTER TABLE shield_logs ADD COLUMN IF NOT EXISTS tag VARCHAR(32) DEFAULT 'info'`;
        await sql`CREATE INDEX IF NOT EXISTS idx_shield_logs_tag ON shield_logs(tag, id DESC)`;
        await migrateLoaderIsolation();
        await ensureGatewayTables();
      }
      return;
    }
    await sql`CREATE TABLE IF NOT EXISTS shield_admins (
      id SERIAL PRIMARY KEY,
      username VARCHAR(64) UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      role VARCHAR(24) DEFAULT 'admin',
      created_at TIMESTAMPTZ DEFAULT NOW()
    )`;
    await sql`CREATE TABLE IF NOT EXISTS shield_loaders (
      slug VARCHAR(64) PRIMARY KEY,
      name VARCHAR(128) DEFAULT '',
      package_name VARCHAR(128) NOT NULL,
      login_panel_url TEXT DEFAULT '',
      sdk_key VARCHAR(128) DEFAULT '',
      connect_secret TEXT DEFAULT '',
      so_url TEXT DEFAULT '',
      so_url2 TEXT DEFAULT '',
      upstream_aar_url TEXT DEFAULT '',
      encryption_algo VARCHAR(32) DEFAULT 'AES-256-GCM',
      decryption_key_enc TEXT DEFAULT '',
      key_version INT DEFAULT 1,
      key_rotated_at TIMESTAMPTZ DEFAULT NOW(),
      active BOOLEAN DEFAULT TRUE,
      sock_url TEXT DEFAULT '',
      update_url TEXT DEFAULT '',
      update_version VARCHAR(32) DEFAULT '1.0.0',
      announcement TEXT DEFAULT '',
      block_on_tamper BOOLEAN DEFAULT TRUE,
      enable_watchdog BOOLEAN DEFAULT TRUE,
      updated_at TIMESTAMPTZ DEFAULT NOW()
    )`;
    await sql`CREATE TABLE IF NOT EXISTS shield_debug_devices (
      device_id VARCHAR(256) PRIMARY KEY,
      note TEXT DEFAULT '',
      created_at TIMESTAMPTZ DEFAULT NOW()
    )`;
    await sql`CREATE TABLE IF NOT EXISTS shield_logs (
      id BIGSERIAL PRIMARY KEY,
      ts TIMESTAMPTZ DEFAULT NOW(),
      pkg VARCHAR(128) DEFAULT '',
      device_id VARCHAR(256) DEFAULT '',
      level VARCHAR(24) DEFAULT 'INFO',
      message TEXT DEFAULT '',
      source VARCHAR(32) DEFAULT 'sdk',
      tag VARCHAR(32) DEFAULT 'info'
    )`;
    await sql`ALTER TABLE shield_logs ADD COLUMN IF NOT EXISTS tag VARCHAR(32) DEFAULT 'info'`;
    await sql`CREATE INDEX IF NOT EXISTS idx_shield_logs_ts ON shield_logs(id DESC)`;
    await sql`CREATE INDEX IF NOT EXISTS idx_shield_logs_tag ON shield_logs(tag, id DESC)`;
    await sql`CREATE TABLE IF NOT EXISTS shield_audit (
      id BIGSERIAL PRIMARY KEY,
      ts TIMESTAMPTZ DEFAULT NOW(),
      actor VARCHAR(64) DEFAULT '',
      action VARCHAR(64) NOT NULL,
      details TEXT DEFAULT '',
      ip VARCHAR(64) DEFAULT ''
    )`;
    await sql`CREATE TABLE IF NOT EXISTS shield_bans (
      device_id VARCHAR(256) PRIMARY KEY,
      reason TEXT DEFAULT '',
      source VARCHAR(32) DEFAULT 'internal',
      expires_at TIMESTAMPTZ,
      updated_at TIMESTAMPTZ DEFAULT NOW()
    )`;
    await migrateLoaderIsolation();
    await ensureGatewayTables();
    console.log('[Shield DB] schema ready');
  })().catch(e => { _ready = null; throw e; });
  return _ready;
}

async function ensureGatewayTables() {
  await sql`CREATE TABLE IF NOT EXISTS shield_gateway_slots (
    slot_id VARCHAR(64) PRIMARY KEY,
    owner_user VARCHAR(64) NOT NULL DEFAULT 'default',
    loader_name VARCHAR(128) NOT NULL,
    package_name VARCHAR(128) NOT NULL,
    upstream_so_url TEXT DEFAULT '',
    upstream_aar_url TEXT DEFAULT '',
    encryption_algo VARCHAR(32) DEFAULT 'AES-256-GCM',
    decryption_key_enc TEXT DEFAULT '',
    key_version INT DEFAULT 1,
    key_rotated_at TIMESTAMPTZ DEFAULT NOW(),
    target_login_panel_url TEXT NOT NULL,
    active BOOLEAN DEFAULT TRUE,
    created_at TIMESTAMPTZ DEFAULT NOW(),
    updated_at TIMESTAMPTZ DEFAULT NOW()
  )`;
  await sql`ALTER TABLE shield_gateway_slots ADD COLUMN IF NOT EXISTS key_version INT DEFAULT 1`;
  await sql`ALTER TABLE shield_gateway_slots ADD COLUMN IF NOT EXISTS key_rotated_at TIMESTAMPTZ DEFAULT NOW()`;
  await sql`CREATE INDEX IF NOT EXISTS idx_gw_slots_pkg ON shield_gateway_slots(package_name, active)`;
  await sql`CREATE TABLE IF NOT EXISTS shield_gateway_logs (
    id BIGSERIAL PRIMARY KEY,
    ts TIMESTAMPTZ DEFAULT NOW(),
    slot_id VARCHAR(64) DEFAULT '',
    package_name VARCHAR(128) DEFAULT '',
    device_id VARCHAR(256) DEFAULT '',
    stage VARCHAR(32) NOT NULL,
    status VARCHAR(16) NOT NULL,
    error_code VARCHAR(48) DEFAULT '',
    message TEXT DEFAULT '',
    ip VARCHAR(64) DEFAULT ''
  )`;
  await sql`CREATE INDEX IF NOT EXISTS idx_gw_logs_ts ON shield_gateway_logs(id DESC)`;
  await sql`CREATE TABLE IF NOT EXISTS shield_api_keys (
    id SERIAL PRIMARY KEY,
    name VARCHAR(64) NOT NULL,
    key_prefix VARCHAR(24) NOT NULL,
    key_hash VARCHAR(64) UNIQUE NOT NULL,
    created_by VARCHAR(64) NOT NULL,
    revoked BOOLEAN DEFAULT FALSE,
    expires_at TIMESTAMPTZ,
    last_used_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ DEFAULT NOW()
  )`;
  await sql`ALTER TABLE shield_api_keys ADD COLUMN IF NOT EXISTS expires_at TIMESTAMPTZ`;
  await sql`CREATE TABLE IF NOT EXISTS shield_settings (
    key VARCHAR(64) PRIMARY KEY,
    value TEXT DEFAULT '',
    updated_at TIMESTAMPTZ DEFAULT NOW()
  )`;
}

module.exports = { sql, initDb, pool };
