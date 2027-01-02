CREATE TABLE IF NOT EXISTS license_keys (
  key_hash TEXT PRIMARY KEY,
  label TEXT DEFAULT '',
  device_hash TEXT,
  created_at INTEGER NOT NULL,
  activated_at INTEGER,
  expires_at INTEGER,
  revoked INTEGER NOT NULL DEFAULT 0
);

-- Hardening tables (also created lazily by the Worker, so redeploying the
-- Worker alone is enough; running this file is optional).
CREATE TABLE IF NOT EXISTS auth_attempts (
  bucket TEXT PRIMARY KEY,
  fails INTEGER NOT NULL DEFAULT 0,
  locked_until INTEGER NOT NULL DEFAULT 0,
  updated_at INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS auth_audit (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts INTEGER NOT NULL,
  event TEXT NOT NULL,
  ip_hash TEXT,
  key_prefix TEXT,
  detail TEXT
);

CREATE TABLE IF NOT EXISTS auth_nonces (
  nonce_hash TEXT PRIMARY KEY,
  device_hash TEXT,
  app TEXT,
  expires_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS device_pubkeys (
  key_hash TEXT NOT NULL,
  app TEXT NOT NULL,
  pubkey TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  PRIMARY KEY (key_hash, app)
);
