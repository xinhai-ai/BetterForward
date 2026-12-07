CREATE TABLE IF NOT EXISTS verifications (
  token TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL,
  bot_username TEXT,
  completed INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  completed_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_verifications_expires ON verifications(expires_at);

CREATE TABLE IF NOT EXISTS cap_challenges (
  challenge_token TEXT PRIMARY KEY,
  verify_token TEXT NOT NULL,
  c INTEGER NOT NULL,
  s INTEGER NOT NULL,
  d INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_cap_challenges_expires ON cap_challenges(expires_at);

CREATE TABLE IF NOT EXISTS cap_tokens (
  token_key TEXT PRIMARY KEY,
  verify_token TEXT NOT NULL,
  expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_cap_tokens_expires ON cap_tokens(expires_at);

CREATE TABLE IF NOT EXISTS ip_rate_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ip_hash TEXT NOT NULL,
  event_type TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ip_rate_lookup ON ip_rate_events(ip_hash, event_type, created_at);
