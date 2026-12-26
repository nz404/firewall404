CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY,
  username TEXT UNIQUE NOT NULL,
  pass_hash TEXT NOT NULL,
  totp_secret TEXT,
  totp_enabled INTEGER NOT NULL DEFAULT 0,
  totp_step INTEGER NOT NULL DEFAULT 0,
  role TEXT NOT NULL DEFAULT 'admin' CHECK(role IN ('admin','viewer')),
  lang TEXT NOT NULL DEFAULT 'id' CHECK(lang IN ('id','en')),
  theme TEXT NOT NULL DEFAULT 'light' CHECK(theme IN ('light','dark')),
  CHECK(totp_enabled IN (0,1) AND (totp_enabled=0 OR length(coalesce(totp_secret,''))>0))
);

CREATE TABLE IF NOT EXISTS recovery_codes (
  id INTEGER PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  code_hash TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS rules (
  id INTEGER PRIMARY KEY,
  type TEXT NOT NULL,
  proto TEXT NOT NULL,
  in_if TEXT,
  out_if TEXT,
  sources TEXT,
  dport TEXT,
  dest_ip TEXT,
  dest_port TEXT,
  to_source TEXT,
  name TEXT,
  grp TEXT,
  note TEXT,
  enabled INTEGER NOT NULL DEFAULT 1,
  family TEXT NOT NULL DEFAULT 'ipv4',
  sources6 TEXT NOT NULL DEFAULT '',
  dest_ip6 TEXT NOT NULL DEFAULT '',
  to_source6 TEXT NOT NULL DEFAULT '',
  chain TEXT NOT NULL DEFAULT '',
  action TEXT NOT NULL DEFAULT '',
  source_alias TEXT NOT NULL DEFAULT '',
  port_alias TEXT NOT NULL DEFAULT '',
  priority INTEGER NOT NULL DEFAULT 1000,
  starts INTEGER NOT NULL DEFAULT 0,
  expires INTEGER NOT NULL DEFAULT 0,
  rate INTEGER NOT NULL DEFAULT 0,
  connections INTEGER NOT NULL DEFAULT 0,
  logging INTEGER NOT NULL DEFAULT 0,
  CHECK(enabled IN (0,1) AND family IN ('ipv4','ipv6','both'))
);

CREATE TABLE IF NOT EXISTS audit_logs (
  id INTEGER PRIMARY KEY,
  at TEXT NOT NULL DEFAULT (datetime('now')),
  username TEXT,
  ip TEXT,
  action TEXT,
  detail TEXT
);

CREATE TABLE IF NOT EXISTS meta (
  key TEXT PRIMARY KEY,
  value TEXT
);

CREATE TABLE IF NOT EXISTS settings (
  id INTEGER PRIMARY KEY CHECK(id = 1),
  minutes INTEGER NOT NULL DEFAULT 480 CHECK(minutes BETWEEN 5 AND 10080),
  attempts INTEGER NOT NULL DEFAULT 5 CHECK(attempts BETWEEN 3 AND 20),
  retention INTEGER NOT NULL DEFAULT 0 CHECK(retention BETWEEN 0 AND 3650),
  backend TEXT NOT NULL DEFAULT 'auto' CHECK(backend IN ('auto', 'nftables', 'iptables'))
);

INSERT OR IGNORE INTO settings(id) VALUES(1);

CREATE TABLE IF NOT EXISTS sessions (
  id TEXT PRIMARY KEY,
  sid_hash TEXT NOT NULL UNIQUE,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  csrf TEXT NOT NULL,
  ip TEXT NOT NULL,
  agent TEXT NOT NULL,
  created INTEGER NOT NULL,
  expires INTEGER NOT NULL,
  pending TEXT,
  pending_until INTEGER
);

CREATE INDEX IF NOT EXISTS sessions_user ON sessions(user_id);

CREATE INDEX IF NOT EXISTS sessions_expiry ON sessions(expires);

CREATE TABLE IF NOT EXISTS login_limits (
  key TEXT PRIMARY KEY,
  count INTEGER NOT NULL,
  expires INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS audit_time ON audit_logs(at);

CREATE TABLE IF NOT EXISTS aliases (
  name TEXT PRIMARY KEY,
  sources TEXT NOT NULL,
  sources6 TEXT NOT NULL,
  ports TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS rules_order ON rules(priority,grp,id);
PRAGMA user_version=5;
