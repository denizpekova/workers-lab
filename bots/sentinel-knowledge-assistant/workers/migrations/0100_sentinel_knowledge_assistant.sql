-- One row per /ask. The question text is never stored: only its SHA-256 hash and length.
CREATE TABLE IF NOT EXISTS ska_audit (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id    INTEGER NOT NULL,
  created_at INTEGER NOT NULL,
  q_hash     TEXT    NOT NULL,
  q_len      INTEGER NOT NULL,
  outcome    TEXT    NOT NULL CHECK (outcome IN ('answered', 'cached', 'fallback', 'no_source', 'blocked', 'capped')),
  source_ids TEXT    NOT NULL DEFAULT '',  -- comma-separated chunk ids
  feedback   INTEGER                       -- NULL = none yet, 1 = helpful, 0 = not helpful
);
CREATE INDEX IF NOT EXISTS ska_audit_user ON ska_audit (user_id, created_at);
CREATE INDEX IF NOT EXISTS ska_audit_time ON ska_audit (created_at);
