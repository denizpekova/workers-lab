import { table, integer, text } from 'sdk/db';

// Telegram Serverless has no foreign keys, so rows point at an engagement by id only.
// Ids come from `kv.incr` and composite text keys, which behave the same on the real SDK and the test fakes.

export const engagements = table('engagements', {
  id: integer('id').primaryKey(),
  name: text('name').notNull(),
  status: text('status').notNull(), // active | locked | closed
  createdBy: integer('created_by').notNull(),
  createdAt: integer('created_at').notNull(),
  lockedBy: integer('locked_by'),
  lockedAt: integer('locked_at'),
});

export const scopeEntries = table('scope_entries', {
  key: text('key').primaryKey(), // <engagement>|<mode>|<kind>|<*.>value
  engagementId: integer('engagement_id').notNull(),
  kind: text('kind').notNull(), // domain | ip | cidr
  value: text('value').notNull(),
  wildcard: integer('wildcard').notNull(),
  mode: text('mode').notNull(), // allow | deny
  label: text('label').notNull(), // public | lab
  addedBy: integer('added_by').notNull(),
  createdAt: integer('created_at').notNull(),
});

export const roe = table('roe', {
  key: text('key').primaryKey(), // <engagement>:<section>
  engagementId: integer('engagement_id').notNull(),
  section: text('section').notNull(), // in_scope | out_of_scope | reporting
  body: text('body').notNull(),
  updatedBy: integer('updated_by').notNull(),
  updatedAt: integer('updated_at').notNull(),
});

export const milestones = table('milestones', {
  id: integer('id').primaryKey(),
  engagementId: integer('engagement_id').notNull(),
  title: text('title').notNull(),
  dueAt: integer('due_at').notNull(), // end of the due day, UTC
  status: text('status').notNull(), // open | done
  doneAt: integer('done_at'),
  createdBy: integer('created_by').notNull(),
  createdAt: integer('created_at').notNull(),
});

export const auditLog = table('audit_log', {
  id: integer('id').primaryKey(),
  actorId: integer('actor_id').notNull(), // Telegram user id; 0 after /forget
  action: text('action').notNull(),
  target: text('target'),
  outcome: text('outcome').notNull(),
  detail: text('detail'),
  createdAt: integer('created_at').notNull(),
});
