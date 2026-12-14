-- APKMASTER metadata and admin security tables.
-- Apply with: wrangler d1 execute apkmaster-db --remote --file=backend/schema.sql

CREATE TABLE IF NOT EXISTS apps (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  developer TEXT NOT NULL,
  category TEXT NOT NULL,
  version TEXT NOT NULL,
  size TEXT,
  updated TEXT,
  emoji TEXT DEFAULT '📱',
  description TEXT NOT NULL,
  permissions_note TEXT,
  download_url TEXT NOT NULL,
  package_name TEXT,
  sha256 TEXT,
  status TEXT NOT NULL DEFAULT 'published' CHECK (status IN ('draft','published','disabled')),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_apps_status_updated ON apps(status, updated_at DESC);
CREATE INDEX IF NOT EXISTS idx_apps_category ON apps(category);

CREATE TABLE IF NOT EXISTS admin_sessions (
  token_hash TEXT PRIMARY KEY,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_sessions_expiry ON admin_sessions(expires_at);

CREATE TABLE IF NOT EXISTS login_attempts (
  ip_hash TEXT PRIMARY KEY,
  attempts INTEGER NOT NULL DEFAULT 0,
  window_started INTEGER NOT NULL
);
