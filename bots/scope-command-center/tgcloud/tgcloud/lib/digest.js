import { escapeHtml } from './engine/format.js';

export const day = (sec) => new Date(sec * 1000).toISOString().slice(0, 10);

/** The daily team summary, as Telegram HTML. */
export function buildDigest(d, at = Math.floor(Date.now() / 1000)) {
  if (!d.engagement) return '<b>Daily summary</b>\nNo open engagement; the scope is empty and every target is refused.';
  const lines = [
    `<b>Daily summary — ${escapeHtml(d.engagement.name)}</b> (${d.engagement.status})`,
    `Open milestones: ${d.open.length}, overdue: ${d.overdue.length}`,
  ];
  for (const m of d.open.slice(0, 10)) {
    lines.push(`• #${m.id} ${escapeHtml(m.title)} — ${day(m.dueAt)}${m.dueAt < at ? ' (OVERDUE)' : ''}`);
  }
  lines.push(`Scope/RoE changes in the last 24 hours: ${d.scopeChanges}`);
  lines.push(`Scope checks: ${d.checks['in-scope']} in-scope, ${d.checks['out-of-scope']} out-of-scope, ${d.checks['no-scope-configured']} no-scope`);
  return lines.join('\n');
}
