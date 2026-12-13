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

export const openEngagement = (db: D1Database) =>
  db.prepare("SELECT id, name, status, created_at, locked_at FROM engagements WHERE status IN ('active', 'locked')").first<Engagement>();

/** The engagement a change applies to; throws when there is none or when it is locked. */
export async function editableEngagement(db: D1Database): Promise<Engagement> {
  const e = await openEngagement(db);
  if (!e) throw new UserError('No open engagement. Start one with /engagement new <name>.', { code: 'NO_ENGAGEMENT' });
  if (e.status === 'locked') throw new UserError('The engagement is locked. Use /engagement unlock first.', { code: 'LOCKED' });
  return e;
}

export async function createEngagement(db: D1Database, actor: number, name: string): Promise<number> {
  if (await openEngagement(db)) throw new UserError('An engagement is already open. Close it first with /engagement close.');
  const row = await db
    .prepare('INSERT INTO engagements (name, status, created_by, created_at) VALUES (?, ?, ?, ?) RETURNING id')
    .bind(name, 'active', actor, nowSec())
    .first<{ id: number }>();
  return row!.id;
}

export async function setEngagementStatus(db: D1Database, id: number, status: Engagement['status'], actor: number): Promise<void> {
  const locking = status === 'locked';
  await db
    .prepare('UPDATE engagements SET status = ?, locked_by = ?, locked_at = ? WHERE id = ?')
    .bind(status, locking ? actor : null, locking ? nowSec() : null, id)
    .run();
}

export async function listEntries(db: D1Database, engagementId: number): Promise<(ScopeEntry & { id: number })[]> {
  const { results } = await db
    .prepare('SELECT id, kind, value, wildcard, mode, label FROM scope_entries WHERE engagement_id = ? ORDER BY id')
    .bind(engagementId)
    .all<{ id: number; kind: ScopeEntry['kind']; value: string; wildcard: number; mode: ScopeEntry['mode']; label: ScopeEntry['label'] }>();
  return results.map((r) => ({ ...r, wildcard: r.wildcard === 1 }));
}

export async function addEntry(
  db: D1Database, engagementId: number, t: Target, mode: ScopeEntry['mode'], label: ScopeEntry['label'], actor: number,
): Promise<boolean> {
  const res = await db
    .prepare(
      'INSERT OR IGNORE INTO scope_entries (engagement_id, kind, value, wildcard, mode, label, added_by, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
    )
    .bind(engagementId, t.kind, t.value, t.wildcard ? 1 : 0, mode, label, actor, nowSec())
    .run();
  return (res.meta?.changes ?? 0) > 0;
}

export async function removeEntry(db: D1Database, engagementId: number, t: Target): Promise<number> {
  const res = await db
    .prepare('DELETE FROM scope_entries WHERE engagement_id = ? AND kind = ? AND value = ? AND wildcard = ?')
    .bind(engagementId, t.kind, t.value, t.wildcard ? 1 : 0)
    .run();
  return res.meta?.changes ?? 0;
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

export async function setRoe(db: D1Database, engagementId: number, section: RoeSection, body: string, actor: number): Promise<void> {
  await db
    .prepare(
      'INSERT INTO roe (engagement_id, section, body, updated_by, updated_at) VALUES (?, ?, ?, ?, ?) ' +
      'ON CONFLICT (engagement_id, section) DO UPDATE SET body = excluded.body, updated_by = excluded.updated_by, updated_at = excluded.updated_at',
    )
    .bind(engagementId, section, body, actor, nowSec())
    .run();
}

export async function addMilestone(db: D1Database, engagementId: number, title: string, dueAt: number, actor: number): Promise<number> {
  const row = await db
    .prepare('INSERT INTO milestones (engagement_id, title, due_at, created_by, created_at) VALUES (?, ?, ?, ?, ?) RETURNING id')
    .bind(engagementId, title, dueAt, actor, nowSec())
    .first<{ id: number }>();
  return row!.id;
}

export async function listMilestones(db: D1Database, engagementId: number, limit = 20): Promise<Milestone[]> {
  const { results } = await db
    .prepare('SELECT id, title, due_at, status FROM milestones WHERE engagement_id = ? ORDER BY status DESC, due_at LIMIT ?')
    .bind(engagementId, limit)
    .all<Milestone>();
  return results;
}

export async function markMilestoneDone(db: D1Database, engagementId: number, id: number): Promise<boolean> {
  const res = await db
    .prepare("UPDATE milestones SET status = 'done', done_at = ? WHERE id = ? AND engagement_id = ? AND status = 'open'")
    .bind(nowSec(), id, engagementId)
    .run();
  return (res.meta?.changes ?? 0) > 0;
}

export interface DigestData {
  engagement: Engagement | null;
  open: Milestone[];
  overdue: Milestone[];
  scopeChanges: number;
  checks: { 'in-scope': number; 'out-of-scope': number; 'no-scope-configured': number };
}

export async function digestData(db: D1Database, now = nowSec()): Promise<DigestData> {
  const engagement = (await openEngagement(db)) ?? null;
  const since = now - 86_400;
  const open = engagement
    ? (await db.prepare("SELECT id, title, due_at, status FROM milestones WHERE engagement_id = ? AND status = 'open' ORDER BY due_at LIMIT 20").bind(engagement.id).all<Milestone>()).results
    : [];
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
  return { engagement, open, overdue: open.filter((m) => m.due_at < now), scopeChanges, checks };
}

/** Retention: audit entries older than this many days are deleted by the nightly cleanup. */
export const AUDIT_RETENTION_DAYS = 180;

/** Forget: the person disappears from every record; the engagement data itself stays for the team. */
export async function anonymise(db: D1Database, userId: number): Promise<void> {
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
