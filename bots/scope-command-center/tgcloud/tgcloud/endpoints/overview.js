import { requireAdminCaller } from '../lib/caller.js';
import { formatEntry } from '../lib/scope.js';
import { digestData, listEntries, listMilestones, openEngagement } from '../lib/store.js';

// Mini App: engagement, scope, milestones and the last 24 hours in one call. Admins only.
export default async function (input, ctx) {
  await requireAdminCaller(ctx);
  const e = await openEngagement();
  const digest = await digestData();
  return {
    engagement: e ? { name: e.name, status: e.status } : null,
    scope: e ? (await listEntries(e.id)).map((x) => ({ mode: x.mode, kind: x.kind, label: x.label, value: formatEntry(x) })) : [],
    milestones: e ? (await listMilestones(e.id)).slice(0, 20).map((m) => ({ id: m.id, title: m.title, dueAt: m.dueAt, status: m.status })) : [],
    last24h: { checks: digest.checks, scopeChanges: digest.scopeChanges, overdue: digest.overdue.length },
  };
}
