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

CREATE TABLE IF NOT EXISTS verification_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  token TEXT NOT NULL,
  user_id INTEGER,
  stage TEXT NOT NULL,
  outcome TEXT,
  ts INTEGER NOT NULL,
  elapsed_ms INTEGER,
  ip TEXT,
  country TEXT,
  asn INTEGER,
  as_org TEXT,
  colo TEXT,
  ua TEXT,
  accept_lang TEXT,
  sec_ch_ua TEXT,
  referer TEXT,
  is_tg_miniapp INTEGER,
  tg_platform TEXT,
  tg_version TEXT,
  init_data_valid INTEGER,
  is_timed_out INTEGER,
  meta_json TEXT
);
CREATE INDEX IF NOT EXISTS idx_vevents_token_ts ON verification_events(token, ts);
CREATE INDEX IF NOT EXISTS idx_vevents_user_ts ON verification_events(user_id, ts);
CREATE INDEX IF NOT EXISTS idx_vevents_ts ON verification_events(ts);
