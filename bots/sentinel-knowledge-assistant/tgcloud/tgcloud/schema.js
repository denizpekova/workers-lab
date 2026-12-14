import { table, integer, text } from 'sdk/db';

// One row per /ask. The question text is never stored: only a short non-cryptographic hash and its length.
export const audit = table('ska_audit', {
  id: text('id').primaryKey(),
  userId: integer('user_id').notNull(),
  createdAt: integer('created_at').notNull(),
  qHash: text('q_hash').notNull(),
  qLen: integer('q_len').notNull(),
  outcome: text('outcome').notNull(), // answered | no_source | blocked
  sourceIds: text('source_ids').notNull(),
});

// A 👍/👎 on one answer; the audit id is the key, so one answer gets one vote.
export const feedback = table('ska_feedback', {
  auditId: text('audit_id').primaryKey(),
  userId: integer('user_id').notNull(),
  vote: integer('vote').notNull(), // 1 = helpful, 0 = not helpful
  createdAt: integer('created_at').notNull(),
});
