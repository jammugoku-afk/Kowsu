CREATE TABLE IF NOT EXISTS license_keys (
  key_hash TEXT PRIMARY KEY,
  label TEXT DEFAULT '',
  device_hash TEXT,
  created_at INTEGER NOT NULL,
  activated_at INTEGER,
  expires_at INTEGER,
  revoked INTEGER NOT NULL DEFAULT 0
);
