import { cache } from 'sdk';
import { escapeHtml } from './engine/format.js';
import { requireAdmin } from './engine/admin.js';
import { createBot } from './engine/bot.js';
import { inlineKeyboard } from './engine/keyboard.js';
import { UserError } from './engine/validate.js';
import { formatEntry, parseTarget, validateEntry } from './scope.js';
import {
  addEntry, addMilestone, anonymise, audit, createEngagement, digestData, editableEngagement, getRoe, listEntries, milestonePage,
  markMilestoneDone, MILESTONE_PAGE, now, openEngagement, REDACTED, removeEntry, ROE_SECTIONS, setEngagementStatus, setRoe, checkTarget,
} from './store.js';
import { day } from './digest.js';

/** `2026-12-20` -> unix seconds at the end of that UTC day; a UserError for anything that is not a real date. */
export function parseDue(text) {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(text ?? '');
  const [y, mo, d] = [Number(m?.[1]), Number(m?.[2]), Number(m?.[3])];
  const ms = Date.UTC(y, mo - 1, d, 23, 59, 59);
  const back = new Date(ms);
  if (!m || back.getUTCFullYear() !== y || back.getUTCMonth() !== mo - 1 || back.getUTCDate() !== d) {
    throw new UserError('Date must be a real day written YYYY-MM-DD.');
  }
  return Math.floor(ms / 1000);
}

/** One verdict, one audit row. The row is written whatever the verdict is, including refusals. */
export async function runCheck(actorId, raw) {
  let target;
  try {
    target = parseTarget(raw);
  } catch (e) {
    // the rejected text may hold credentials (`https://user:pass@host`): log that it was refused, not what it said
    await audit(actorId, 'scope.check', REDACTED, 'invalid');
    throw e;
  }
  const verdict = await checkTarget(target);
  await audit(actorId, 'scope.check', target.value, verdict.decision);
  return { verdict, value: target.value };
}

const words = (s) => String(s ?? '').split(/\s+/).filter(Boolean);

/** Scope, RoE and evidence are for ADMIN ids only (kv `admin:ids`, set by tasks/setup) and only in a private chat. */
async function gate(userId, chatType) {
  await requireAdmin(userId);
  if (chatType !== 'private') throw new UserError('This command only works in a private chat.');
}
const adminOnly = (fn) => async (ctx) => {
  await gate(ctx.userId, ctx.message.chat.type);
  return fn(ctx);
};

async function engagement({ userId, args, reply }) {
  const [sub = '', ...rest] = words(args);
  if (sub === 'new') {
    const name = rest.join(' ').trim();
    if (!name || name.length > 80) return reply('Usage: /engagement new &lt;name&gt;');
    await createEngagement(userId, name);
    await audit(userId, 'engagement.new', name, 'ok');
    return reply(`Engagement started: <b>${escapeHtml(name)}</b>. The scope is empty; an empty scope refuses every target.`);
  }
  const e = await openEngagement();
  if (!e) return reply('No open engagement. Start one with /engagement new &lt;name&gt;.');
  if (sub === 'status') {
    const entries = (await listEntries(e.id)).length;
    const open = (await digestData()).openCount;
    return reply(`<b>${escapeHtml(e.name)}</b> — status: ${e.status}, scope entries: ${entries}, open milestones: ${open}`);
  }
  if (sub === 'unlock') {
    await setEngagementStatus(e, 'active', userId);
    await audit(userId, 'engagement.unlock', e.name, 'ok');
    return reply('Unlocked.');
  }
  if (sub === 'close') {
    await setEngagementStatus(e, 'closed', userId);
    await audit(userId, 'engagement.close', e.name, 'ok');
    return reply('Engagement closed; the scope now counts as empty.');
  }
  return reply('Usage: /engagement new &lt;name&gt; | status | unlock | close');
}

async function scope({ userId, args, reply }) {
  const [sub = '', ...rest] = words(args);
  if (sub === 'list') {
    const e = await openEngagement();
    const entries = e ? await listEntries(e.id) : [];
    if (!entries.some((x) => x.mode === 'allow')) return reply('The scope is empty. No target passes the check.');
    const lines = entries.map((x) => `${x.mode === 'allow' ? '＋' : '－'} <code>${escapeHtml(formatEntry(x))}</code> (${x.kind}${x.label === 'lab' ? ', lab' : ''})`);
    return reply(`<b>Scope</b>\n${lines.join('\n')}`);
  }
  if (sub === 'add' || sub === 'exclude' || sub === 'remove') {
    const lab = rest[0]?.toLowerCase() === 'lab' && sub !== 'remove';
    const raw = (lab ? rest.slice(1) : rest).join(' ');
    if (!raw) return reply('Usage: /scope add [lab] &lt;target&gt; | exclude [lab] &lt;target&gt; | remove &lt;target&gt; | list');
    let target;
    try {
      target = parseTarget(raw, { allowWildcard: true });
      if (sub !== 'remove') validateEntry(target, lab ? 'lab' : 'public');
    } catch (err) {
      await audit(userId, `scope.${sub}`, REDACTED, 'invalid');
      throw err;
    }
    const e = await editableEngagement();
    const shown = escapeHtml(formatEntry(target));
    if (sub === 'remove') {
      const n = await removeEntry(e.id, target);
      await audit(userId, 'scope.remove', formatEntry(target), n ? 'ok' : 'missing');
      return reply(n ? `Removed: <code>${shown}</code>` : 'No such entry.');
    }
    const mode = sub === 'add' ? 'allow' : 'deny';
    const added = await addEntry(e.id, target, mode, lab ? 'lab' : 'public', userId);
    await audit(userId, `scope.${sub}`, formatEntry(target), added ? 'ok' : 'exists');
    return reply(added ? `Added to scope (${mode}): <code>${shown}</code>` : 'That entry already exists.');
  }
  return reply('Usage: /scope add [lab] &lt;target&gt; | exclude [lab] &lt;target&gt; | remove &lt;target&gt; | list');
}

async function check({ userId, args, reply }) {
  if (!args) return reply('Usage: /check &lt;domain | IP | CIDR | URL&gt;');
  const { verdict, value } = await runCheck(userId, args);
  const v = escapeHtml(value);
  if (verdict.decision === 'in-scope') return reply(`✅ <b>in-scope</b>: <code>${v}</code>`);
  if (verdict.decision === 'no-scope-configured') return reply(`⛔ <b>no-scope-configured</b>: <code>${v}</code>\nNo scope is configured; everything is refused.`);
  return reply(`⛔ <b>out-of-scope</b>: <code>${v}</code>\n${escapeHtml(verdict.reason)}`);
}

async function roeShow({ reply }) {
  const e = await openEngagement();
  if (!e) return reply('No open engagement. Start one with /engagement new &lt;name&gt;.');
  const roe = await getRoe(e.id);
  // one message per section: all three together can pass Telegram's 4096-character limit
  await reply(`<b>Rules of engagement (RoE)</b> — ${escapeHtml(e.name)} (${e.status})`);
  for (const s of ROE_SECTIONS) await reply(`<b>${s}</b>\n${roe[s] ? escapeHtml(roe[s]) : '(empty)'}`);
}

async function roeAdmin({ userId, args, reply }) {
  const [sub = '', section = ''] = words(args);
  if (sub === 'lock') {
    const e = await editableEngagement(); // refuses when there is nothing to lock or it is already locked
    // the button names the engagement it was asked about, so a stale one cannot lock a newer engagement
    return reply('Lock the engagement? While locked, scope and RoE cannot change.', {
      reply_markup: inlineKeyboard([[{ text: 'Yes, lock', data: `roe:lock:${e.id}` }, { text: 'Cancel', data: 'roe:cancel' }]]),
    });
  }
  if (sub === 'set' && ROE_SECTIONS.includes(section)) {
    const body = String(args).replace(/^\s*set\s+\S+\s*/i, '').trim();
    if (!body || body.length > 1500) return reply('Usage: /roe set &lt;in_scope|out_of_scope|reporting&gt; &lt;text&gt;');
    const e = await editableEngagement();
    await setRoe(e.id, section, body, userId);
    await audit(userId, 'roe.set', section, 'ok');
    return reply(`RoE section updated: ${section}`);
  }
  return reply('Usage: /roe | /roe set &lt;in_scope|out_of_scope|reporting&gt; &lt;text&gt; | /roe lock');
}

async function milestone({ userId, args, reply }) {
  const [sub = '', first = '', ...rest] = words(args);
  if (sub === 'add') {
    const title = rest.join(' ').trim();
    if (!title || title.length > 120) return reply('Usage: /milestone add &lt;YYYY-MM-DD&gt; &lt;title&gt; | done &lt;id&gt; | list');
    const dueAt = parseDue(first);
    const e = await editableEngagement();
    const id = await addMilestone(e.id, title, dueAt, userId);
    await audit(userId, 'milestone.add', `#${id}`, 'ok');
    return reply(`Milestone #${id} added.`);
  }
  const e = await openEngagement();
  if (!e) return reply('No open engagement. Start one with /engagement new &lt;name&gt;.');
  if (sub === 'done') {
    const id = Number(first);
    if (!Number.isInteger(id) || id < 1) return reply('Usage: /milestone add &lt;YYYY-MM-DD&gt; &lt;title&gt; | done &lt;id&gt; | list');
    const ok = await markMilestoneDone(e.id, id);
    await audit(userId, 'milestone.done', `#${id}`, ok ? 'ok' : 'missing');
    return reply(ok ? `Milestone #${id} done.` : 'No such open milestone.');
  }
  if (sub === 'list') {
    const page = first ? Number(first) : 1;
    if (!Number.isInteger(page) || page < 1) return reply('Usage: /milestone add &lt;YYYY-MM-DD&gt; &lt;title&gt; | done &lt;id&gt; | list [page]');
    const { items, total } = await milestonePage(e.id, page);
    if (!items.length) return reply(total ? 'No milestones on this page.' : 'No milestones.');
    const at = now();
    const pages = Math.ceil(total / MILESTONE_PAGE);
    const more = pages > 1 ? `\nPage ${page}/${pages}, ${total} in total. Use /milestone list &lt;page&gt; for another page.` : '';
    const lines = items.map((m) => `${m.status === 'done' ? '✔' : m.dueAt < at ? '❗' : '•'} #${m.id} ${escapeHtml(m.title)} — ${day(m.dueAt)}`);
    const rows = items.filter((m) => m.status === 'open').slice(0, 8).map((m) => [{ text: `Done #${m.id}`, data: `ms:done:${m.id}` }]);
    return reply(`<b>Milestones</b>\n${lines.join('\n')}${more}`, rows.length ? { reply_markup: inlineKeyboard(rows) } : {});
  }
  return reply('Usage: /milestone add &lt;YYYY-MM-DD&gt; &lt;title&gt; | done &lt;id&gt; | list');
}

export const commands = {
  engagement: { description: 'Open, close or unlock the engagement (admin)', run: adminOnly(engagement) },
  scope: { description: 'Manage the scope allow-list (admin)', run: adminOnly(scope) },
  check: { description: 'Is this target in scope? (admin)', run: adminOnly(check) },
  roe: {
    description: 'Rules of engagement',
    run: (ctx) => (ctx.args ? adminOnly(roeAdmin)(ctx) : roeShow(ctx)),
  },
  milestone: { description: 'Milestones (admin)', run: adminOnly(milestone) },
};

/** Buttons are not commands: each one re-checks the admin list and the private chat itself. */
const guardedCallback = (fn) => async (ctx) => {
  try {
    await gate(ctx.userId, ctx.query.message?.chat.type);
    await fn(ctx);
  } catch (e) {
    if (!(e instanceof UserError)) throw e;
    await ctx.reply(escapeHtml(e.message));
  }
};

export const callbacks = {
  'roe:': guardedCallback(async ({ userId, rest, reply }) => {
    const [verb = '', idText = ''] = String(rest).split(':');
    if (verb !== 'lock') return reply('Cancelled.');
    const e = await openEngagement();
    // only the engagement the button was made for, and only while it is still active
    if (!e || String(e.id) !== idText || e.status !== 'active') {
      return reply('This confirmation is out of date: the engagement changed or is already locked. Send /roe lock again to lock it.');
    }
    await setEngagementStatus(e, 'locked', userId);
    await audit(userId, 'roe.lock', e.name, 'ok');
    return reply('Engagement locked.');
  }),
  'ms:done:': guardedCallback(async ({ userId, rest, reply }) => {
    const id = Number(rest);
    const e = await openEngagement();
    const ok = !!e && Number.isInteger(id) && (await markMilestoneDone(e.id, id));
    await audit(userId, 'milestone.done', `#${id}`, ok ? 'ok' : 'missing');
    return reply(ok ? `Milestone #${id} done.` : 'No such open milestone.');
  }),
};

export const bot = createBot({
  title: 'Scope Command Center',
  commands,
  callbacks,
  privacyLines: [
    'Scope entries, RoE text, milestones and an audit log (who, what, which target, when) for the team engagement.',
    'Audit entries are deleted after 180 days; /forget replaces your id with 0 in every record.',
  ],
  forgetHooks: [
    (userId) => anonymise(userId),
    // the engine's request counters are keyed by the user id; a forgotten id must not linger in them until they expire
    async (userId) => {
      for (const key of [`rl:msg:${userId}`, `rl:cb:${userId}`, `rl:ep:${userId}`]) await cache.delete(key);
    },
  ],
});
