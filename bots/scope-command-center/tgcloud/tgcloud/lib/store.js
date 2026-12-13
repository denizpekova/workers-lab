/**
 * Storage for the scope command center on Telegram Serverless. Every function takes plain values and
 * touches only this bot's tables; nothing here talks to a target.
 * Queries stay within `select / insert + onConflictDoUpdate / delete` with one `where`, so they run
 * unchanged on the real SDK and on the repository's in-memory fakes.
 */
import { db, kv } from 'sdk';
import { eq, gt, lt } from 'sdk/db';
import { auditLog, engagements, milestones, roe, scopeEntries } from '../schema.js';
import { UserError } from './engine/validate.js';
import { decide } from './scope.js';

export const ROE_SECTIONS = ['in_scope', 'out_of_scope', 'reporting'];
/** Audit entries older than this many days are deleted by the nightly cleanup. */
export const AUDIT_RETENTION_DAYS = 180;

export const now = () => Math.floor(Date.now() / 1000);
const clip = (s, n) => (s == null ? null : String(s).slice(0, n));
const nextId = (name) => kv.incr(`seq:${name}`, 1);

/** Every target-touching action lands here: who, what, which target, when (MYO062 rule 5). */
export async function audit(actorId, action, target, outcome, detail) {
  await db
    .insert(auditLog)
    .values({ id: await nextId('audit'), actorId, action, target: clip(target, 300), outcome, detail: clip(detail, 300), createdAt: now() })
    .run();
}

// ---- engagement ---------------------------------------------------------------------------------------

export async function openEngagement() {
  const active = await db.select().from(engagements).where(eq(engagements.status, 'active')).get();
  return active ?? (await db.select().from(engagements).where(eq(engagements.status, 'locked')).get());
}

/** The engagement a change applies to; throws when there is none or when it is locked. */
export async function editableEngagement() {
  const e = await openEngagement();
  if (!e) throw new UserError('No open engagement. Start one with /engagement new <name>.');
  if (e.status === 'locked') throw new UserError('The engagement is locked. Use /engagement unlock first.');
  return e;
}

export async function createEngagement(actorId, name) {
  if (await openEngagement()) throw new UserError('An engagement is already open. Close it first with /engagement close.');
  const id = await nextId('engagement');
  await db.insert(engagements).values({ id, name, status: 'active', createdBy: actorId, createdAt: now() }).run();
  return id;
}

export async function setEngagementStatus(e, status, actorId) {
  const locking = status === 'locked';
  const set = { status, lockedBy: locking ? actorId : null, lockedAt: locking ? now() : null };
  await db.insert(engagements).values({ ...e, ...set }).onConflictDoUpdate({ target: engagements.id, set }).run();
}

// ---- scope ----------------------------------------------------------------------------------------------

const entryKey = (engId, mode, t) => `${engId}|${mode}|${t.kind}|${t.wildcard ? '*.' : ''}${t.value}`;

export async function listEntries(engagementId) {
  const rows = await db.select().from(scopeEntries).where(eq(scopeEntries.engagementId, engagementId)).all();
  return rows.map((r) => ({ ...r, wildcard: r.wildcard === 1 })).sort((a, b) => a.createdAt - b.createdAt || (a.key < b.key ? -1 : 1));
}

export async function addEntry(engagementId, t, mode, label, actorId) {
  const key = entryKey(engagementId, mode, t);
  if (await db.select().from(scopeEntries).where(eq(scopeEntries.key, key)).get()) return false;
  await db
    .insert(scopeEntries)
    .values({ key, engagementId, kind: t.kind, value: t.value, wildcard: t.wildcard ? 1 : 0, mode, label, addedBy: actorId, createdAt: now() })
    .run();
  return true;
}

/** Removes the allow and the deny form of a target; returns how many entries were deleted. */
export async function removeEntry(engagementId, t) {
  let n = 0;
  for (const mode of ['allow', 'deny']) {
    const key = entryKey(engagementId, mode, t);
    if (await db.select().from(scopeEntries).where(eq(scopeEntries.key, key)).get()) {
      await db.delete(scopeEntries).where(eq(scopeEntries.key, key)).run();
      n++;
    }
  }
  return n;
}

/**
 * The scope verdict for a target. No open engagement (or a closed one) means no entries, and no entries
 * means `no-scope-configured`: the check fails closed.
 */
export async function checkTarget(target) {
  const e = await openEngagement();
  return decide(e ? await listEntries(e.id) : [], target);
}

// ---- RoE ------------------------------------------------------------------------------------------------

export async function getRoe(engagementId) {
  const rows = await db.select().from(roe).where(eq(roe.engagementId, engagementId)).all();
  const out = { in_scope: '', out_of_scope: '', reporting: '' };
  for (const r of rows) out[r.section] = r.body;
  return out;
}

export async function setRoe(engagementId, section, body, actorId) {
  const key = `${engagementId}:${section}`;
  const set = { body, updatedBy: actorId, updatedAt: now() };
  await db.insert(roe).values({ key, engagementId, section, ...set }).onConflictDoUpdate({ target: roe.key, set }).run();
}

// ---- milestones -----------------------------------------------------------------------------------------

export async function addMilestone(engagementId, title, dueAt, actorId) {
  const id = await nextId('milestone');
  await db.insert(milestones).values({ id, engagementId, title, dueAt, status: 'open', createdBy: actorId, createdAt: now() }).run();
  return id;
}

export async function listMilestones(engagementId) {
  const rows = await db.select().from(milestones).where(eq(milestones.engagementId, engagementId)).all();
  return rows.sort((a, b) => (a.status === b.status ? a.dueAt - b.dueAt : a.status === 'open' ? -1 : 1));
}

export async function markMilestoneDone(engagementId, id) {
  const m = await db.select().from(milestones).where(eq(milestones.id, id)).get();
  if (!m || m.engagementId !== engagementId || m.status !== 'open') return false;
  const set = { status: 'done', doneAt: now() };
  await db.insert(milestones).values({ ...m, ...set }).onConflictDoUpdate({ target: milestones.id, set }).run();
  return true;
}

// ---- digest, retention, forget -------------------------------------------------------------------------

export async function digestData(at = now()) {
  const engagement = (await openEngagement()) ?? null;
  const open = engagement ? (await listMilestones(engagement.id)).filter((m) => m.status === 'open') : [];
  const rows = await db.select().from(auditLog).where(gt(auditLog.createdAt, at - 86_400)).all();
  const checks = { 'in-scope': 0, 'out-of-scope': 0, 'no-scope-configured': 0 };
  let scopeChanges = 0;
  for (const r of rows) {
    if (r.action === 'scope.check' && r.outcome in checks) checks[r.outcome]++;
    else if (/^(scope|roe|engagement)\./.test(r.action) && r.outcome === 'ok') scopeChanges++;
  }
  return { engagement, open: open.slice(0, 20), overdue: open.filter((m) => m.dueAt < at), scopeChanges, checks };
}

export async function purgeOldAudit(at = now()) {
  const cutoff = at - AUDIT_RETENTION_DAYS * 86_400;
  const old = await db.select().from(auditLog).where(lt(auditLog.createdAt, cutoff)).all();
  await db.delete(auditLog).where(lt(auditLog.createdAt, cutoff)).run();
  return old.length;
}

/** Re-writes every row that names this user with id 0, so the person is gone and the team's data stays. */
async function anonymiseTable(t, prop, idProp, userId) {
  const rows = await db.select().from(t).where(eq(t[prop], userId)).all();
  for (const r of rows) {
    await db.insert(t).values({ ...r, [prop]: 0 }).onConflictDoUpdate({ target: t[idProp], set: { [prop]: 0 } }).run();
  }
}

export async function anonymise(userId) {
  await anonymiseTable(auditLog, 'actorId', 'id', userId);
  await anonymiseTable(scopeEntries, 'addedBy', 'key', userId);
  await anonymiseTable(roe, 'updatedBy', 'key', userId);
  await anonymiseTable(milestones, 'createdBy', 'id', userId);
  await anonymiseTable(engagements, 'createdBy', 'id', userId);
  await anonymiseTable(engagements, 'lockedBy', 'id', userId);
}
