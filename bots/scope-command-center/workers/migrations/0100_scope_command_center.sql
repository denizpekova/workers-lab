-- scope-command-center (WPT-01): engagement, scope allow-list, RoE, milestones and audit log.
-- Actor ids of 0 mean "forgotten / anonymised" (see forget() in module.ts).

CREATE TABLE IF NOT EXISTS engagements (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  name       TEXT NOT NULL,
  status     TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'locked', 'closed')),
  created_by INTEGER NOT NULL,
  created_at INTEGER NOT NULL,
  locked_by  INTEGER,
  locked_at  INTEGER
);
-- At most one open (active or locked) engagement at a time.
CREATE UNIQUE INDEX IF NOT EXISTS engagements_one_open ON engagements ((1)) WHERE status IN ('active', 'locked');

CREATE TABLE IF NOT EXISTS scope_entries (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  engagement_id INTEGER NOT NULL REFERENCES engagements (id) ON DELETE CASCADE,
  kind          TEXT NOT NULL CHECK (kind IN ('domain', 'ip', 'cidr')),
  value         TEXT NOT NULL,
  wildcard      INTEGER NOT NULL DEFAULT 0,          -- 1: subdomains of a domain, not the apex
  mode          TEXT NOT NULL DEFAULT 'allow' CHECK (mode IN ('allow', 'deny')),
  label         TEXT NOT NULL DEFAULT 'public' CHECK (label IN ('public', 'lab')),
  added_by      INTEGER NOT NULL,
  created_at    INTEGER NOT NULL,
  UNIQUE (engagement_id, kind, value, wildcard, mode)
);

CREATE TABLE IF NOT EXISTS roe (
  engagement_id INTEGER NOT NULL REFERENCES engagements (id) ON DELETE CASCADE,
  section       TEXT NOT NULL CHECK (section IN ('in_scope', 'out_of_scope', 'reporting')),
  body          TEXT NOT NULL,
  updated_by    INTEGER NOT NULL,
  updated_at    INTEGER NOT NULL,
  PRIMARY KEY (engagement_id, section)
);

CREATE TABLE IF NOT EXISTS milestones (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  engagement_id INTEGER NOT NULL REFERENCES engagements (id) ON DELETE CASCADE,
  title         TEXT NOT NULL,
  due_at        INTEGER NOT NULL,                    -- unix seconds, end of the due day (UTC)
  status        TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'done')),
  done_at       INTEGER,
  created_by    INTEGER NOT NULL,
  created_at    INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS milestones_open ON milestones (engagement_id, status, due_at);

CREATE TABLE IF NOT EXISTS audit_log (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  actor_id   INTEGER NOT NULL,                       -- Telegram user id, -1 for the signed HTTP API, 0 after /forget
  action     TEXT NOT NULL,                          -- scope.add, scope.check, roe.lock, milestone.done ...
  target     TEXT,                                   -- the host / CIDR / id the action touched
  outcome    TEXT NOT NULL,                          -- ok | in-scope | out-of-scope | no-scope-configured | denied | invalid
  detail     TEXT,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS audit_log_time ON audit_log (created_at);
CREATE INDEX IF NOT EXISTS audit_log_actor ON audit_log (actor_id);
