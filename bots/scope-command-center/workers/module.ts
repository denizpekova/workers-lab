import {
  defineModule, escapeHtml, guarded, hex, hmacSha256, isGlobalAdmin, json, list, log, nowSec,
  ownerOnly, problem, rateLimit, safeEqual, UserError,
  type AppContext, type BotContext, type CommandHandler, type Env, type ModuleRoute,
} from '@workers-lab/engine';
import { en, tr } from './locales';
import { formatEntry, parseTarget, validateEntry, type Verdict } from './scope';
import {
  addEntry, addMilestone, anonymise, audit, AUDIT_RETENTION_DAYS, checkTarget, createEngagement, digestData, editableEngagement,
  getRoe, listEntries, listMilestones, markMilestoneDone, openEngagement, removeEntry, ROE_SECTIONS, setEngagementStatus, setRoe,
  type DigestData, type RoeSection,
} from './store';

type ScopeEnv = Env & { SCOPE_CHECK_SECRET?: string };

const CHECK_WINDOW_SEC = 300;
const MAX_BODY = 2048;

/** `2026-12-20` -> unix seconds at the end of that UTC day; throws on anything that is not a real date. */
export function parseDue(text: string): number {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(text);
  const [y, mo, d] = [Number(m?.[1]), Number(m?.[2]), Number(m?.[3])];
  const ms = Date.UTC(y, mo - 1, d, 23, 59, 59);
  const back = new Date(ms);
  if (!m || back.getUTCFullYear() !== y || back.getUTCMonth() !== mo - 1 || back.getUTCDate() !== d) {
    throw new UserError('Date must be a real day written YYYY-MM-DD.');
  }
  return Math.floor(ms / 1000);
}

const day = (sec: number) => new Date(sec * 1000).toISOString().slice(0, 10);

/** One verdict, one audit row. The audit row is written whatever the verdict is, including refusals. */
export async function runCheck(db: D1Database, actor: number, raw: string): Promise<{ verdict: Verdict; value: string }> {
  let target;
  try {
    target = parseTarget(raw);
  } catch (e) {
    await audit(db, actor, 'scope.check', raw, 'invalid');
    throw e;
  }
  const verdict = await checkTarget(db, target);
  await audit(db, actor, 'scope.check', target.value, verdict.decision);
  return { verdict, value: target.value };
}

/** Signed API: POST /m/scope-command-center/check, HMAC-SHA256 over `<timestamp>.<body>`. No secret set = closed. */
export const checkRoute: ModuleRoute = {
  method: 'POST',
  path: '/check',
  async handler(req, env) {
    const secret = (env as ScopeEnv).SCOPE_CHECK_SECRET;
    if (!secret) return problem(401, 'The scope-check API is closed', 'Set the SCOPE_CHECK_SECRET secret to open it.');

    const ip = req.headers.get('cf-connecting-ip') ?? 'unknown';
    if (!(await rateLimit(env.DB, `scope:ip:${ip}`, 60, 60))) return problem(429, 'Too many requests', undefined, { 'retry-after': '60' });

    const ts = Number(req.headers.get('x-scope-timestamp'));
    const sig = req.headers.get('x-scope-signature') ?? '';
    const declared = Number(req.headers.get('content-length') ?? '0');
    if (declared > MAX_BODY) return problem(413, 'Body too large');
    const body = await req.text();
    if (body.length > MAX_BODY) return problem(413, 'Body too large');

    const fresh = Number.isFinite(ts) && Math.abs(nowSec() - ts) <= CHECK_WINDOW_SEC;
    const expected = hex(await hmacSha256(secret, `${ts}.${body}`));
    if (!fresh || !safeEqual(sig, expected)) {
      log('warn', 'scope-check rejected: bad signature', { ip });
      return problem(401, 'Bad signature');
    }

    let target: unknown;
    try {
      target = (JSON.parse(body) as { target?: unknown }).target;
    } catch {
      return problem(400, 'Body is not valid JSON');
    }
    if (typeof target !== 'string') return problem(400, 'target must be a string');
    try {
      const { verdict, value } = await runCheck(env.DB, -1, target);
      return json({ decision: verdict.decision, target: value });
    } catch (e) {
      if (e instanceof UserError) return problem(400, e.userMessage);
      throw e;
    }
  },
};

export function buildDigest(d: DigestData, now = nowSec()): string {
  if (!d.engagement) return '<b>Günlük özet</b>\nAçık angajman yok; kapsam boş, her hedef reddedilir.';
  const lines = [
    `<b>Günlük özet — ${escapeHtml(d.engagement.name)}</b> (${d.engagement.status})`,
    `Açık kilometre taşı: ${d.open.length}, geciken: ${d.overdue.length}`,
  ];
  for (const m of d.open.slice(0, 10)) {
    lines.push(`• #${m.id} ${escapeHtml(m.title)} — ${day(m.due_at)}${m.due_at < now ? ' (GECİKTİ)' : ''}`);
  }
  lines.push(`Son 24 saatte kapsam/RoE değişikliği: ${d.scopeChanges}`);
  lines.push(
    `Kapsam kontrolleri: ${d.checks['in-scope']} in-scope, ${d.checks['out-of-scope']} out-of-scope, ${d.checks['no-scope-configured']} no-scope`,
  );
  return lines.join('\n');
}

/** Daily team summary to every id in ADMIN_CHAT_IDS. Cron only; no short polling and no KV writes. */
export async function sendDigest(c: BotContext): Promise<void> {
  const text = buildDigest(await digestData(c.env.DB));
  for (const id of list(c.env.ADMIN_CHAT_IDS)) {
    try {
      await c.api.sendMessage({ chat_id: Number(id), text, parse_mode: 'HTML' });
    } catch (e) {
      log('warn', 'scope digest not delivered', { error: String(e) });
    }
  }
}

/** An admin command: ADMIN_CHAT_IDS only, private chat only, and a per-user rate limit. */
const admin = (fn: CommandHandler): CommandHandler =>
  guarded(ownerOnly(), async (c, cmd) => {
    if (!c.isPrivate) return void (await c.reply(c.t('private_only')));
    if (!(await rateLimit(c.env.DB, `scope:u:${c.userId}`, 30, 60))) return void (await c.reply(c.t('rate_limited')));
    await fn(c, cmd);
  });

const words = (s: string) => s.split(/\s+/).filter(Boolean);
const actorOf = (c: AppContext) => c.userId ?? 0;

async function engagementCmd(c: AppContext, args: string) {
  const db = c.env.DB;
  const [sub = '', ...rest] = words(args);
  const actor = actorOf(c);
  if (sub === 'new') {
    const name = rest.join(' ').trim();
    if (!name || name.length > 80) return c.reply(c.t('usage_engagement'));
    await createEngagement(db, actor, name);
    await audit(db, actor, 'engagement.new', name, 'ok');
    return c.reply(c.t('eng_created', { name: escapeHtml(name) }));
  }
  const e = await openEngagement(db);
  if (!e) return c.reply(c.t('eng_none'));
  if (sub === 'status') {
    const entries = (await listEntries(db, e.id)).length;
    const open = (await listMilestones(db, e.id, 100)).filter((m) => m.status === 'open').length;
    return c.reply(c.t('eng_status', { name: escapeHtml(e.name), status: e.status, entries, open }));
  }
  if (sub === 'unlock') {
    await setEngagementStatus(db, e.id, 'active', actor);
    await audit(db, actor, 'engagement.unlock', e.name, 'ok');
    return c.reply(c.t('eng_unlocked'));
  }
  if (sub === 'close') {
    await setEngagementStatus(db, e.id, 'closed', actor);
    await audit(db, actor, 'engagement.close', e.name, 'ok');
    return c.reply(c.t('eng_closed'));
  }
  return c.reply(c.t('usage_engagement'));
}

async function scopeCmd(c: AppContext, args: string) {
  const db = c.env.DB;
  const actor = actorOf(c);
  const [sub = '', ...rest] = words(args);
  if (sub === 'list') {
    const e = await openEngagement(db);
    const entries = e ? await listEntries(db, e.id) : [];
    if (!entries.some((x) => x.mode === 'allow')) return c.reply(c.t('scope_empty'));
    const lines = entries.map((x) => `${x.mode === 'allow' ? '＋' : '－'} <code>${escapeHtml(formatEntry(x))}</code> (${x.kind}${x.label === 'lab' ? ', lab' : ''})`);
    return c.reply(`${c.t('scope_title')}\n${lines.join('\n')}`);
  }
  if (sub === 'add' || sub === 'exclude' || sub === 'remove') {
    const lab = rest[0]?.toLowerCase() === 'lab' && sub !== 'remove';
    const raw = (lab ? rest.slice(1) : rest).join(' ');
    if (!raw) return c.reply(c.t('usage_scope'));
    let target;
    try {
      target = parseTarget(raw, { allowWildcard: true });
      if (sub !== 'remove') validateEntry(target, lab ? 'lab' : 'public');
    } catch (err) {
      await audit(db, actor, `scope.${sub}`, raw, 'invalid');
      throw err;
    }
    const e = await editableEngagement(db);
    if (sub === 'remove') {
      const n = await removeEntry(db, e.id, target);
      await audit(db, actor, 'scope.remove', formatEntry(target), n ? 'ok' : 'missing');
      return c.reply(c.t(n ? 'scope_removed' : 'scope_missing', { value: escapeHtml(formatEntry(target)) }));
    }
    const mode = sub === 'add' ? 'allow' : 'deny';
    const added = await addEntry(db, e.id, target, mode, lab ? 'lab' : 'public', actor);
    await audit(db, actor, `scope.${sub}`, formatEntry(target), added ? 'ok' : 'exists');
    return c.reply(c.t(added ? 'scope_added' : 'scope_exists', { mode, value: escapeHtml(formatEntry(target)) }));
  }
  return c.reply(c.t('usage_scope'));
}

async function checkCmd(c: AppContext, args: string) {
  if (!args) return c.reply(c.t('usage_check'));
  const { verdict, value } = await runCheck(c.env.DB, actorOf(c), args);
  const v = escapeHtml(value);
  if (verdict.decision === 'in-scope') return c.reply(c.t('check_in', { value: v }));
  if (verdict.decision === 'no-scope-configured') return c.reply(c.t('check_none', { value: v }));
  return c.reply(c.t('check_out', { value: v, reason: escapeHtml(verdict.reason) }));
}

async function roeShow(c: AppContext) {
  const e = await openEngagement(c.env.DB);
  if (!e) return c.reply(c.t('eng_none'));
  const roe = await getRoe(c.env.DB, e.id);
  const parts = ROE_SECTIONS.map((s) => `<b>${s}</b>\n${roe[s] ? escapeHtml(roe[s]) : c.t('roe_empty')}`);
  return c.reply(`${c.t('roe_title')} — ${escapeHtml(e.name)} (${e.status})\n\n${parts.join('\n\n')}`);
}

async function roeAdmin(c: AppContext, args: string) {
  const db = c.env.DB;
  const actor = actorOf(c);
  const [sub = '', section = ''] = words(args);
  if (sub === 'lock') {
    await editableEngagement(db); // refuses when there is nothing to lock or it is already locked
    return c.replyWithKeyboard(c.t('roe_confirm'), [[
      { text: c.t('btn_yes'), data: 'roe:lock' }, { text: c.t('btn_no'), data: 'roe:cancel' },
    ]]);
  }
  if (sub === 'set' && (ROE_SECTIONS as readonly string[]).includes(section)) {
    const body = args.replace(/^\s*set\s+\S+\s*/i, '').trim();
    if (!body || body.length > 1500) return c.reply(c.t('usage_roe'));
    const e = await editableEngagement(db);
    await setRoe(db, e.id, section as RoeSection, body, actor);
    await audit(db, actor, 'roe.set', section, 'ok');
    return c.reply(c.t('roe_set', { section }));
  }
  return c.reply(c.t('usage_roe'));
}

async function milestoneCmd(c: AppContext, args: string) {
  const db = c.env.DB;
  const actor = actorOf(c);
  const [sub = '', first = '', ...rest] = words(args);
  if (sub === 'add') {
    const title = rest.join(' ').trim();
    if (!title || title.length > 120) return c.reply(c.t('usage_milestone'));
    const dueAt = parseDue(first);
    const e = await editableEngagement(db);
    const id = await addMilestone(db, e.id, title, dueAt, actor);
    await audit(db, actor, 'milestone.add', `#${id}`, 'ok');
    return c.reply(c.t('ms_added', { id }));
  }
  const e = await openEngagement(db);
  if (!e) return c.reply(c.t('eng_none'));
  if (sub === 'done') {
    const id = Number(first);
    if (!Number.isInteger(id) || id < 1) return c.reply(c.t('usage_milestone'));
    const ok = await markMilestoneDone(db, e.id, id);
    await audit(db, actor, 'milestone.done', `#${id}`, ok ? 'ok' : 'missing');
    return c.reply(c.t(ok ? 'ms_done' : 'ms_missing', { id }));
  }
  if (sub === 'list') {
    const items = await listMilestones(db, e.id);
    if (!items.length) return c.reply(c.t('ms_empty'));
    const now = nowSec();
    const lines = items.map((m) =>
      `${m.status === 'done' ? '✔' : m.due_at < now ? '❗' : '•'} #${m.id} ${escapeHtml(m.title)} — ${day(m.due_at)}`);
    const rows = items.filter((m) => m.status === 'open').slice(0, 8).map((m) => [{ text: c.t('btn_done', { id: m.id }), data: `ms:done:${m.id}` }]);
    return c.replyWithKeyboard(`${c.t('ms_title')}\n${lines.join('\n')}`, rows);
  }
  return c.reply(c.t('usage_milestone'));
}

export default defineModule({
  name: 'scope-command-center',
  commands: [
    { command: 'engagement', description: { tr: 'Angajmanı aç/kapat/kilitle', en: 'Open, close or unlock the engagement' }, admin: true },
    { command: 'scope', description: { tr: 'Kapsamı yönet', en: 'Manage the scope allow-list' }, admin: true },
    { command: 'check', description: { tr: 'Hedef kapsamda mı?', en: 'Is this target in scope?' }, admin: true },
    { command: 'roe', description: { tr: 'Angajman kuralları', en: 'Rules of engagement' } },
    { command: 'milestone', description: { tr: 'Kilometre taşları', en: 'Milestones' }, admin: true },
  ],
  locales: { tr, en },
  register(r) {
    r.onCommand('engagement', admin((c, cmd) => engagementCmd(c, cmd.args)));
    r.onCommand('scope', admin((c, cmd) => scopeCmd(c, cmd.args)));
    r.onCommand('check', admin((c, cmd) => checkCmd(c, cmd.args)));
    r.onCommand('milestone', admin((c, cmd) => milestoneCmd(c, cmd.args)));
    r.onCommand('roe', async (c, cmd) => {
      if (!cmd.args) return roeShow(c);
      return admin((cc, cm) => roeAdmin(cc, cm.args))(c, cmd);
    });

    // Buttons are not commands, so each one re-checks ADMIN_CHAT_IDS and the private chat itself.
    r.onCallbackPrefix('roe:', async (c, { rest }) => {
      if (!isGlobalAdmin(c) || !c.isPrivate) return c.answer(c.t('admins_only'), { show_alert: true });
      if (rest !== 'lock') {
        await c.answer();
        return c.edit(c.t('roe_cancelled'));
      }
      const e = await editableEngagement(c.env.DB);
      await setEngagementStatus(c.env.DB, e.id, 'locked', actorOf(c));
      await audit(c.env.DB, actorOf(c), 'roe.lock', e.name, 'ok');
      await c.answer();
      return c.edit(c.t('roe_locked'));
    });
    r.onCallbackPrefix('ms:done:', async (c, { rest }) => {
      if (!isGlobalAdmin(c) || !c.isPrivate) return c.answer(c.t('admins_only'), { show_alert: true });
      const id = Number(rest);
      const e = await openEngagement(c.env.DB);
      const ok = !!e && Number.isInteger(id) && (await markMilestoneDone(c.env.DB, e.id, id));
      await audit(c.env.DB, actorOf(c), 'milestone.done', `#${id}`, ok ? 'ok' : 'missing');
      return c.answer(c.t(ok ? 'ms_done' : 'ms_missing', { id }), { show_alert: !ok });
    });
  },
  routes: [checkRoute],
  schedules: {
    '0 6 * * *': sendDigest,
  },
  privacy: {
    tr: 'scope-command-center kapsam girdilerini, RoE metnini, kilometre taşlarını ve bir denetim kaydını (kim, ne, hangi hedef, ne zaman) saklar; denetim kaydı 180 gün sonra silinir. /forget kimliğinizi tüm kayıtlardan siler (kayıtlar anonimleşir).',
    en: 'scope-command-center stores scope entries, RoE text, milestones and an audit log (who, what, which target, when); audit entries are deleted after 180 days. /forget removes your id from every record (the records become anonymous).',
  },
  async forget(db, userId) {
    await anonymise(db, userId);
  },
  async cleanup(c) {
    const cutoff = nowSec() - AUDIT_RETENTION_DAYS * 86_400;
    const res = await c.env.DB.prepare('DELETE FROM audit_log WHERE created_at < ?').bind(cutoff).run();
    return { audit_log: res.meta?.changes ?? 0 };
  },
});
