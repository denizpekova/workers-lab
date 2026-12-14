import { db } from 'sdk';
import { lt } from 'sdk/db';
import { audit, feedback } from '../schema.js';

const KEEP_SEC = 30 * 86_400;

// Scheduled daily by tgcloud.jsonc: the audit trail and the votes are kept for 30 days.
export default async function () {
  const cutoff = Math.floor(Date.now() / 1000) - KEEP_SEC;
  await db.delete(feedback).where(lt(feedback.createdAt, cutoff)).run();
  await db.delete(audit).where(lt(audit.createdAt, cutoff)).run();
}
