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

/**
 * Audit ids are time-ordered numbers made locally, not a `kv.incr` counter: every audited action used to cost a KV
 * write, which a busy team could spend as its Serverless KV allowance. ms * 1000 stays below 2^53; the counter
 * starts at a random point so two instances in the same millisecond rarely collide.
 */
let auditSeq = Math.floor(Math.random() * 1000);
const auditId = () => Date.now() * 1000 + (auditSeq++ % 1000);

/** What a refused input is logged as: that it was refused, never the raw text (it may hold credentials). */
export const REDACTED = '[rejected input]';

/** Every target-touching action lands here: who, what, which target, when (MYO062 rule 5). One retry, then the error is raised. */
export async function audit(actorId, action, target, outcome, detail) {
  const row = { actorId, action, target: clip(target, 300), outcome, detail: clip(detail, 300), createdAt: now() };
  try {
    await db.insert(auditLog).values({ id: auditId(), ...row }).run();
  } catch {
    await db.insert(auditLog).values({ id: auditId(), ...row }).run();
  }
}

// ---- engagement ---------------------------------------------------------------------------------------

async function openEngagements() {
  const rows = [
    ...(await db.select().from(engagements).where(eq(engagements.status, 'active')).all()),
    ...(await db.select().from(engagements).where(eq(engagements.status, 'locked')).all()),
  ];
  return rows.sort((a, b) => a.id - b.id);
}

/** The one open engagement. If a race ever left two, the oldest wins, always the same one. */
export async function openEngagement() {
  return (await openEngagements())[0];
}

/** The engagement a change applies to; throws when there is none or when it is locked. */
export async function editableEngagement() {
  const e = await openEngagement();
  if (!e) throw new UserError('No open engagement. Start one with /engagement new <name>.');
  if (e.status === 'locked') throw new UserError('The engagement is locked. Use /engagement unlock first.');
  return e;
}

/**
 * Starts an engagement. Serverless tables have no unique-where index, so the "one open engagement" rule is enforced
 * by checking again after the insert: when two starts raced, only the oldest survives and the other one is withdrawn.
 */
export async function createEngagement(actorId, name) {
  const already = () => new UserError('An engagement is already open. Close it first with /engagement close.');
  if (await openEngagement()) throw already();
  const id = await nextId('engagement');
  await db.insert(engagements).values({ id, name, status: 'active', createdBy: actorId, createdAt: now() }).run();
  const open = await openEngagements();
  if (open[0].id !== id) {
    await db.delete(engagements).where(eq(engagements.id, id)).run();
    throw already();
  }
  return id;
}

/** Re-reads the engagement right before a write: a lock that landed since the caller's read still stops the change. */
async function assertActive(engagementId) {
  const e = await db.select().from(engagements).where(eq(engagements.id, engagementId)).get();
  if (!e || e.status !== 'active') throw new UserError('The engagement is locked. Use /engagement unlock first.');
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
  await assertActive(engagementId);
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
  await assertActive(engagementId);
  let n = 0;
  let failure;
  for (const mode of ['allow', 'deny']) {
    const key = entryKey(engagementId, mode, t);
    try {
      if (await db.select().from(scopeEntries).where(eq(scopeEntries.key, key)).get()) {
        await db.delete(scopeEntries).where(eq(scopeEntries.key, key)).run();
        n++;
      }
    } catch (e) {
      failure = e; // try the other form too, so a retry of the same command finishes the job
    }
  }
  if (failure) throw new UserError('The entry could only be partly removed. Send the same /scope remove command again.');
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
  await assertActive(engagementId);
  const key = `${engagementId}:${section}`;
  const set = { body, updatedBy: actorId, updatedAt: now() };
  await db.insert(roe).values({ key, engagementId, section, ...set }).onConflictDoUpdate({ target: roe.key, set }).run();
}

// ---- milestones -----------------------------------------------------------------------------------------

export async function addMilestone(engagementId, title, dueAt, actorId) {
  await assertActive(engagementId);
  const id = await nextId('milestone');
  await db.insert(milestones).values({ id, engagementId, title, dueAt, status: 'open', createdBy: actorId, createdAt: now() }).run();
  return id;
}

export const MILESTONE_PAGE = 20;

export async function listMilestones(engagementId) {
  const rows = await db.select().from(milestones).where(eq(milestones.engagementId, engagementId)).all();
  return rows.sort((a, b) => (a.status === b.status ? a.dueAt - b.dueAt || a.id - b.id : a.status === 'open' ? -1 : 1));
}

/** One page of the sorted milestones plus the whole count, so nothing past the page is invisible. */
export async function milestonePage(engagementId, page = 1) {
  const all = await listMilestones(engagementId);
  const from = (Math.max(1, page) - 1) * MILESTONE_PAGE;
  return { items: all.slice(from, from + MILESTONE_PAGE), total: all.length };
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
  return { engagement, open: open.slice(0, 20), openCount: open.length, overdueCount: open.filter((m) => m.dueAt < at).length, scopeChanges, checks };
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

/**
 * Serverless has no multi-table transaction, so this is made to be finished by a retry: every table is attempted even
 * if one fails, the work is idempotent (rows already at 0 no longer match), and a failure is raised at the end so
 * /forget does not claim success while an id is left behind.
 */
export async function anonymise(userId) {
  const steps = [
    [auditLog, 'actorId', 'id'],
    [scopeEntries, 'addedBy', 'key'],
    [roe, 'updatedBy', 'key'],
    [milestones, 'createdBy', 'id'],
    [engagements, 'createdBy', 'id'],
    [engagements, 'lockedBy', 'id'],
  ];
  let failed = 0;
  for (const [t, prop, idProp] of steps) {
    try {
      await anonymiseTable(t, prop, idProp, userId);
    } catch {
      failed++;
    }
  }
  if (failed) throw new UserError('Some of your data could not be erased yet. Send /forget again to finish.');
}
