/** D1 access for the scope command center. Every statement is parameterised; nothing here talks to a target. */
import { nowSec, UserError } from '@workers-lab/engine';
import { decide, type ScopeEntry, type Target, type Verdict } from './scope';

export const ROE_SECTIONS = ['in_scope', 'out_of_scope', 'reporting'] as const;
export type RoeSection = (typeof ROE_SECTIONS)[number];

export interface Engagement {
  id: number;
  name: string;
  status: 'active' | 'locked' | 'closed';
  created_at: number;
  locked_at: number | null;
}

export interface Milestone {
  id: number;
  title: string;
  due_at: number;
  status: 'open' | 'done';
}

const clip = (s: string | null | undefined, n: number) => (s == null ? null : s.slice(0, n));

/** Every target-touching action lands here: who, what, which target, when (MYO062 rule 5). */
export async function audit(
  db: D1Database, actor: number, action: string, target: string | null, outcome: string, detail?: string,
): Promise<void> {
  await db
    .prepare('INSERT INTO audit_log (actor_id, action, target, outcome, detail, created_at) VALUES (?, ?, ?, ?, ?, ?)')
    .bind(actor, action, clip(target, 300), outcome, clip(detail, 300), nowSec())
    .run();
}

/** What a refused input is logged as: the action and that it was refused, never the raw text (it may hold credentials). */
export const REDACTED = '[rejected input]';

export interface AuditSpec {
  actor: number;
  action: string;
  /** `null` writes `#<last inserted row id>`: for an INSERT that is the new row */
  target: string | null;
  /** the outcome when the change touched no row (`exists`, `missing`) */
  noop?: string;
}

/**
 * The audit row for the statement just before it in a `db.batch`. SQLite runs a batch as one transaction, so the
 * change and its audit row commit together or not at all, and `changes()` says what the change did. With an
 * `engagementId` a change that was refused because the engagement is not active is logged as `refused-locked`.
 */
function auditAfter(db: D1Database, a: AuditSpec, engagementId?: number) {
  const guard = engagementId === undefined ? '' : "WHEN NOT EXISTS (SELECT 1 FROM engagements WHERE id = ? AND status = 'active') THEN 'refused-locked' ";
  const binds: (string | number | null)[] = [a.actor, a.action];
  const target = a.target === null ? "'#' || last_insert_rowid()" : '?';
  if (a.target !== null) binds.push(clip(a.target, 300));
  if (engagementId !== undefined) binds.push(engagementId);
  binds.push(a.noop ?? 'noop', nowSec());
  return db
    .prepare(
      `INSERT INTO audit_log (actor_id, action, target, outcome, detail, created_at) VALUES (?, ?, ${target}, ` +
        `CASE WHEN changes() > 0 THEN 'ok' ${guard}ELSE ? END, NULL, ?)`,
    )
    .bind(...binds);
}

export type EditResult = 'ok' | 'noop' | 'locked';

/** Runs one change together with its audit row, atomically. Tells a refused (locked) change from a harmless no-op. */
async function change(db: D1Database, stmt: D1PreparedStatement, a: AuditSpec, engagementId?: number): Promise<{ result: EditResult; rowId: number }> {
  const [res] = await db.batch([stmt, auditAfter(db, a, engagementId)]);
  const meta = (res as { meta?: { changes?: number; last_row_id?: number } }).meta;
  if ((meta?.changes ?? 0) > 0) return { result: 'ok', rowId: Number(meta?.last_row_id ?? 0) };
  if (engagementId !== undefined) {
    const e = await db.prepare('SELECT status FROM engagements WHERE id = ?').bind(engagementId).first<{ status: string }>();
    if (e?.status !== 'active') return { result: 'locked', rowId: 0 };
  }
  return { result: 'noop', rowId: 0 };
}

const LOCKED = () => new UserError('The engagement is locked. Use /engagement unlock first.', { code: 'LOCKED' });

export const openEngagement = (db: D1Database) =>
  db.prepare("SELECT id, name, status, created_at, locked_at FROM engagements WHERE status IN ('active', 'locked')").first<Engagement>();

/** The engagement a change applies to; throws when there is none or when it is locked. */
export async function editableEngagement(db: D1Database): Promise<Engagement> {
  const e = await openEngagement(db);
  if (!e) throw new UserError('No open engagement. Start one with /engagement new <name>.', { code: 'NO_ENGAGEMENT' });
  if (e.status === 'locked') throw LOCKED();
  return e;
}

/** The unique index allows one open engagement; two concurrent starts cannot both succeed. */
export async function createEngagement(db: D1Database, actor: number, name: string): Promise<number> {
  try {
    const stmt = db.prepare('INSERT INTO engagements (name, status, created_by, created_at) VALUES (?, ?, ?, ?)').bind(name, 'active', actor, nowSec());
    const { rowId } = await change(db, stmt, { actor, action: 'engagement.new', target: name });
    return rowId;
  } catch (e) {
    if (await openEngagement(db)) throw new UserError('An engagement is already open. Close it first with /engagement close.');
    throw e;
  }
}

/**
 * Moves an engagement to `status`, audited as `action`. Locking only works from `active` and only for the engagement
 * that was asked about, so an old confirmation button cannot lock a newer engagement.
 */
export async function setEngagementStatus(
  db: D1Database, e: Pick<Engagement, 'id' | 'name'>, status: Engagement['status'], actor: number, action: string,
): Promise<boolean> {
  const locking = status === 'locked';
  const from = locking ? "('active')" : "('active', 'locked')";
  const stmt = db
    .prepare(`UPDATE engagements SET status = ?, locked_by = ?, locked_at = ? WHERE id = ? AND status IN ${from}`)
    .bind(status, locking ? actor : null, locking ? nowSec() : null, e.id);
  return (await change(db, stmt, { actor, action, target: e.name, noop: 'stale' })).result === 'ok';
}

export async function listEntries(db: D1Database, engagementId: number): Promise<(ScopeEntry & { id: number })[]> {
  const { results } = await db
    .prepare('SELECT id, kind, value, wildcard, mode, label FROM scope_entries WHERE engagement_id = ? ORDER BY id')
    .bind(engagementId)
    .all<{ id: number; kind: ScopeEntry['kind']; value: string; wildcard: number; mode: ScopeEntry['mode']; label: ScopeEntry['label'] }>();
  return results.map((r) => ({ ...r, wildcard: r.wildcard === 1 }));
}

const ACTIVE = "EXISTS (SELECT 1 FROM engagements WHERE id = ? AND status = 'active')";

export async function addEntry(
  db: D1Database, engagementId: number, t: Target, mode: ScopeEntry['mode'], label: ScopeEntry['label'], actor: number, action: string,
): Promise<EditResult> {
  const stmt = db
    .prepare(
      'INSERT OR IGNORE INTO scope_entries (engagement_id, kind, value, wildcard, mode, label, added_by, created_at) ' +
        `SELECT ?, ?, ?, ?, ?, ?, ?, ? WHERE ${ACTIVE}`,
    )
    .bind(engagementId, t.kind, t.value, t.wildcard ? 1 : 0, mode, label, actor, nowSec(), engagementId);
  return (await change(db, stmt, { actor, action, target: formatTarget(t), noop: 'exists' }, engagementId)).result;
}

const formatTarget = (t: Target) => (t.wildcard ? `*.${t.value}` : t.value);

/** Removes the allow and the deny form of a target in one statement. */
export async function removeEntry(db: D1Database, engagementId: number, t: Target, actor: number): Promise<EditResult> {
  const stmt = db
    .prepare(`DELETE FROM scope_entries WHERE engagement_id = ? AND kind = ? AND value = ? AND wildcard = ? AND ${ACTIVE}`)
    .bind(engagementId, t.kind, t.value, t.wildcard ? 1 : 0, engagementId);
  return (await change(db, stmt, { actor, action: 'scope.remove', target: formatTarget(t), noop: 'missing' }, engagementId)).result;
}

/**
 * The scope verdict for a target. No open engagement (or a closed one) means no entries, and no entries
 * means `no-scope-configured`: the check fails closed.
 */
export async function checkTarget(db: D1Database, target: Target): Promise<Verdict> {
  const e = await openEngagement(db);
  const entries = e ? await listEntries(db, e.id) : [];
  return decide(entries, target);
}

export async function getRoe(db: D1Database, engagementId: number): Promise<Record<RoeSection, string>> {
  const { results } = await db
    .prepare('SELECT section, body FROM roe WHERE engagement_id = ?')
    .bind(engagementId)
    .all<{ section: RoeSection; body: string }>();
  const out = { in_scope: '', out_of_scope: '', reporting: '' } as Record<RoeSection, string>;
  for (const r of results) out[r.section] = r.body;
  return out;
}

export async function setRoe(db: D1Database, engagementId: number, section: RoeSection, body: string, actor: number): Promise<EditResult> {
  const stmt = db
    .prepare(
      'INSERT INTO roe (engagement_id, section, body, updated_by, updated_at) ' +
        `SELECT ?, ?, ?, ?, ? WHERE ${ACTIVE} ` +
        'ON CONFLICT (engagement_id, section) DO UPDATE SET body = excluded.body, updated_by = excluded.updated_by, updated_at = excluded.updated_at',
    )
    .bind(engagementId, section, body, actor, nowSec(), engagementId);
  return (await change(db, stmt, { actor, action: 'roe.set', target: section }, engagementId)).result;
}

export async function addMilestone(db: D1Database, engagementId: number, title: string, dueAt: number, actor: number): Promise<number> {
  const stmt = db
    .prepare(`INSERT INTO milestones (engagement_id, title, due_at, created_by, created_at) SELECT ?, ?, ?, ?, ? WHERE ${ACTIVE}`)
    .bind(engagementId, title, dueAt, actor, nowSec(), engagementId);
  const { result, rowId } = await change(db, stmt, { actor, action: 'milestone.add', target: null }, engagementId);
  if (result === 'locked') throw LOCKED();
  return rowId;
}

export const MILESTONE_PAGE = 20;

/** One page of milestones, open ones first. `total` is the whole count, so nothing past the page is invisible. */
export async function listMilestones(db: D1Database, engagementId: number, page = 1): Promise<{ items: Milestone[]; total: number }> {
  const offset = (Math.max(1, page) - 1) * MILESTONE_PAGE;
  const { results } = await db
    .prepare('SELECT id, title, due_at, status FROM milestones WHERE engagement_id = ? ORDER BY status DESC, due_at, id LIMIT ? OFFSET ?')
    .bind(engagementId, MILESTONE_PAGE, offset)
    .all<Milestone>();
  const n = await db.prepare('SELECT COUNT(*) AS n FROM milestones WHERE engagement_id = ?').bind(engagementId).first<{ n: number }>();
  return { items: results, total: n?.n ?? 0 };
}

export async function markMilestoneDone(db: D1Database, engagementId: number, id: number, actor: number): Promise<boolean> {
  const stmt = db
    .prepare("UPDATE milestones SET status = 'done', done_at = ? WHERE id = ? AND engagement_id = ? AND status = 'open'")
    .bind(nowSec(), id, engagementId);
  return (await change(db, stmt, { actor, action: 'milestone.done', target: `#${id}`, noop: 'missing' })).result === 'ok';
}

export interface DigestData {
  engagement: Engagement | null;
  /** the first few open milestones, for the list; the counts below cover all of them */
  open: Milestone[];
  openCount: number;
  overdueCount: number;
  scopeChanges: number;
  checks: { 'in-scope': number; 'out-of-scope': number; 'no-scope-configured': number };
}

export async function digestData(db: D1Database, now = nowSec()): Promise<DigestData> {
  const engagement = (await openEngagement(db)) ?? null;
  const since = now - 86_400;
  const open = engagement
    ? (await db.prepare("SELECT id, title, due_at, status FROM milestones WHERE engagement_id = ? AND status = 'open' ORDER BY due_at, id LIMIT 20").bind(engagement.id).all<Milestone>()).results
    : [];
  const counts = engagement
    ? await db
        .prepare("SELECT COUNT(*) AS open, COALESCE(SUM(due_at < ?), 0) AS overdue FROM milestones WHERE engagement_id = ? AND status = 'open'")
        .bind(now, engagement.id)
        .first<{ open: number; overdue: number }>()
    : null;
  const { results } = await db
    .prepare('SELECT action, outcome, COUNT(*) AS n FROM audit_log WHERE created_at >= ? GROUP BY action, outcome')
    .bind(since)
    .all<{ action: string; outcome: string; n: number }>();
  const checks = { 'in-scope': 0, 'out-of-scope': 0, 'no-scope-configured': 0 };
  let scopeChanges = 0;
  for (const r of results) {
    if (r.action === 'scope.check' && r.outcome in checks) checks[r.outcome as keyof typeof checks] += r.n;
    else if (/^(scope|roe|engagement)\./.test(r.action) && r.outcome === 'ok') scopeChanges += r.n;
  }
  return { engagement, open, openCount: counts?.open ?? 0, overdueCount: counts?.overdue ?? 0, scopeChanges, checks };
}

/** Retention: audit entries older than this many days are deleted by the nightly cleanup. */
export const AUDIT_RETENTION_DAYS = 180;

/** Forget: the person disappears from every record; the engagement data itself stays for the team. */
export async function anonymise(db: D1Database, userId: number): Promise<void> {
  // one batch = one transaction: either every table is anonymised or none is, and a retry starts clean
  await db.batch([
    db.prepare('UPDATE audit_log SET actor_id = 0 WHERE actor_id = ?').bind(userId),
    db.prepare('UPDATE scope_entries SET added_by = 0 WHERE added_by = ?').bind(userId),
    db.prepare('UPDATE roe SET updated_by = 0 WHERE updated_by = ?').bind(userId),
    db.prepare('UPDATE milestones SET created_by = 0 WHERE created_by = ?').bind(userId),
    db.prepare('UPDATE engagements SET created_by = 0 WHERE created_by = ?').bind(userId),
    db.prepare('UPDATE engagements SET locked_by = 0 WHERE locked_by = ?').bind(userId),
    db.prepare('DELETE FROM counters WHERE key = ?').bind(`scope:u:${userId}`),
  ]);
}
