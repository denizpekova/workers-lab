import {
  acquireLock, defineModule, escapeHtml, guarded, hex, hmacSha256, isGlobalAdmin, json, list, log, nowSec,
  ownerOnly, problem, rateLimit, releaseLock, safeEqual, UserError,
  type AppContext, type BotContext, type CommandHandler, type Env, type ModuleRoute,
} from '@workers-lab/engine';
import { en, tr } from './locales';
import { formatEntry, parseTarget, validateEntry, type Verdict } from './scope';
import {
  addEntry, addMilestone, anonymise, audit, AUDIT_RETENTION_DAYS, checkTarget, createEngagement, digestData, editableEngagement,
  getRoe, listEntries, listMilestones, markMilestoneDone, MILESTONE_PAGE, openEngagement, REDACTED, removeEntry, ROE_SECTIONS,
  setEngagementStatus, setRoe,
  type DigestData, type RoeSection,
} from './store';

type ScopeEnv = Env & { SCOPE_CHECK_SECRET?: string };

const CHECK_WINDOW_SEC = 300;
const MAX_BODY = 2048;
/** Each verified call costs about four D1 writes (limiter, budget, replay lock, audit), so these keep one day under the free quota. */
const API_PER_IP_PER_MIN = 10;
const API_DAILY_BUDGET = 2000;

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
    // the rejected text may hold credentials (`https://user:pass@host`): log that it was refused, not what it said
    await audit(db, actor, 'scope.check', REDACTED, 'invalid');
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
    const ts = Number(req.headers.get('x-scope-timestamp'));
    const sig = req.headers.get('x-scope-signature') ?? '';
    const declared = Number(req.headers.get('content-length') ?? '0');
    if (declared > MAX_BODY) return problem(413, 'Body too large');
    const body = await req.text();
    if (body.length > MAX_BODY) return problem(413, 'Body too large');

    // Authenticate first: requests that fail here touch no D1 row, so they cannot burn the write quota or an IP's allowance.
    const fresh = Number.isFinite(ts) && Math.abs(nowSec() - ts) <= CHECK_WINDOW_SEC;
    const expected = hex(await hmacSha256(secret, `${ts}.${body}`));
    if (!fresh || !safeEqual(sig, expected)) {
      log('warn', 'scope-check rejected: bad signature', { ip });
      return problem(401, 'Bad signature');
    }

    if (!(await rateLimit(env.DB, `scope:ip:${ip}`, API_PER_IP_PER_MIN, 60))) return problem(429, 'Too many requests', undefined, { 'retry-after': '60' });
    if (!(await rateLimit(env.DB, 'scope:api:day', API_DAILY_BUDGET, 86_400))) return problem(429, 'Daily scope-check budget used up', undefined, { 'retry-after': '3600' });
    // A signature is single-use: the same signed request inside the freshness window is refused (409), not answered again.
    if (!(await acquireLock(env.DB, `scope:sig:${sig}`, CHECK_WINDOW_SEC * 2))) return problem(409, 'Request already used');

    let target: unknown;
    try {
      target = (JSON.parse(body) as { target?: unknown }).target;
    } catch {
      await audit(env.DB, -1, 'scope.check', REDACTED, 'invalid');
      return problem(400, 'Body is not valid JSON');
    }
    if (typeof target !== 'string') {
      await audit(env.DB, -1, 'scope.check', REDACTED, 'invalid');
      return problem(400, 'target must be a string');
    }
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
    `Açık kilometre taşı: ${d.openCount}, geciken: ${d.overdueCount}`,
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

/** A permanent refusal (the admin blocked the bot, a bad chat id) is not worth retrying; a timeout or a 5xx is. */
const PERMANENT = /\b(400|401|403|404)\b|blocked|chat not found|deactivated|forbidden/i;
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/** Daily team summary to every id in ADMIN_CHAT_IDS. Cron only; a transient failure is retried a few times, with a short wait. */
export async function sendDigest(c: BotContext, retryDelayMs = 1000): Promise<void> {
  const text = buildDigest(await digestData(c.env.DB));
  for (const id of list(c.env.ADMIN_CHAT_IDS)) {
    for (let attempt = 1; ; attempt++) {
      try {
        await c.api.sendMessage({ chat_id: Number(id), text, parse_mode: 'HTML' });
        break;
      } catch (e) {
        if (attempt >= 3 || PERMANENT.test(String(e))) {
          log('warn', 'scope digest not delivered', { error: String(e), attempt });
          break;
        }
        await sleep(retryDelayMs * attempt);
      }
    }
  }
}

/** An admin command: ADMIN_CHAT_IDS only, private chat only, and a per-user rate limit. */
const admin = (fn: CommandHandler): CommandHandler =>
  guarded(ownerOnly(), async (c, cmd) => {
    if (!c.isPrivate) return void (await c.reply(c.t('private_only')));
    if (!(await rateLimit(c.env.DB, `scope:u:${c.userId}`, 30, 60))) return void (await c.reply(c.t('rate_limited')));
    await withUserLock(c.env.DB, c.userId, () => fn(c, cmd), () => c.reply(c.t('rate_limited')));
  });

/** One admin action per user at a time, so `/forget` can wait for it instead of racing it. */
const userLock = (userId: number | null | undefined) => `scope:run:${userId ?? 0}`;
async function withUserLock(db: D1Database, userId: number | null | undefined, run: () => Promise<unknown>, busy: () => Promise<unknown>) {
  if (!(await acquireLock(db, userLock(userId), 25))) return void (await busy());
  try {
    await run();
  } finally {
    await releaseLock(db, userLock(userId));
  }
}

const lockedError = () => new UserError('The engagement is locked. Use /engagement unlock first.', { code: 'LOCKED' });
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
    return c.reply(c.t('eng_created', { name: escapeHtml(name) }));
  }
  const e = await openEngagement(db);
  if (!e) return c.reply(c.t('eng_none'));
  if (sub === 'status') {
    const entries = (await listEntries(db, e.id)).length;
    const open = (await digestData(db)).openCount;
    return c.reply(c.t('eng_status', { name: escapeHtml(e.name), status: e.status, entries, open }));
  }
  if (sub === 'unlock') {
    await setEngagementStatus(db, e, 'active', actor, 'engagement.unlock');
    return c.reply(c.t('eng_unlocked'));
  }
  if (sub === 'close') {
    await setEngagementStatus(db, e, 'closed', actor, 'engagement.close');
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
      await audit(db, actor, `scope.${sub}`, REDACTED, 'invalid');
      throw err;
    }
    const e = await editableEngagement(db);
    if (sub === 'remove') {
      const res = await removeEntry(db, e.id, target, actor);
      if (res === 'locked') throw lockedError();
      return c.reply(c.t(res === 'ok' ? 'scope_removed' : 'scope_missing', { value: escapeHtml(formatEntry(target)) }));
    }
    const mode = sub === 'add' ? 'allow' : 'deny';
    const res = await addEntry(db, e.id, target, mode, lab ? 'lab' : 'public', actor, `scope.${sub}`);
    if (res === 'locked') throw lockedError();
    return c.reply(c.t(res === 'ok' ? 'scope_added' : 'scope_exists', { mode, value: escapeHtml(formatEntry(target)) }));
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
  // one message per section: all three together can pass Telegram's 4096-character limit
  await c.reply(`${c.t('roe_title')} — ${escapeHtml(e.name)} (${e.status})`);
  for (const s of ROE_SECTIONS) await c.reply(`<b>${s}</b>\n${roe[s] ? escapeHtml(roe[s]) : c.t('roe_empty')}`);
}

async function roeAdmin(c: AppContext, args: string) {
  const db = c.env.DB;
  const actor = actorOf(c);
  const [sub = '', section = ''] = words(args);
  if (sub === 'lock') {
    const e = await editableEngagement(db);
    // the button names the engagement it was asked about, so a stale one cannot lock a newer engagement
    return c.replyWithKeyboard(c.t('roe_confirm'), [[
      { text: c.t('btn_yes'), data: `roe:lock:${e.id}` }, { text: c.t('btn_no'), data: 'roe:cancel' },
    ]]);
  }
  if (sub === 'set' && (ROE_SECTIONS as readonly string[]).includes(section)) {
    const body = args.replace(/^\s*set\s+\S+\s*/i, '').trim();
    if (!body || body.length > 1500) return c.reply(c.t('usage_roe'));
    const e = await editableEngagement(db);
    if ((await setRoe(db, e.id, section as RoeSection, body, actor)) === 'locked') throw lockedError();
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
    return c.reply(c.t('ms_added', { id }));
  }
  const e = await openEngagement(db);
  if (!e) return c.reply(c.t('eng_none'));
  if (sub === 'done') {
    const id = Number(first);
    if (!Number.isInteger(id) || id < 1) return c.reply(c.t('usage_milestone'));
    const ok = await markMilestoneDone(db, e.id, id, actor);
    return c.reply(c.t(ok ? 'ms_done' : 'ms_missing', { id }));
  }
  if (sub === 'list') {
    const page = first ? Number(first) : 1;
    if (!Number.isInteger(page) || page < 1) return c.reply(c.t('usage_milestone'));
    const { items, total } = await listMilestones(db, e.id, page);
    if (!items.length) return c.reply(c.t(total ? 'ms_no_page' : 'ms_empty'));
    const now = nowSec();
    const lines = items.map((m) =>
      `${m.status === 'done' ? '✔' : m.due_at < now ? '❗' : '•'} #${m.id} ${escapeHtml(m.title)} — ${day(m.due_at)}`);
    const rows = items.filter((m) => m.status === 'open').slice(0, 8).map((m) => [{ text: c.t('btn_done', { id: m.id }), data: `ms:done:${m.id}` }]);
    const pages = Math.ceil(total / MILESTONE_PAGE);
    const more = pages > 1 ? `\n${c.t('ms_page', { page, pages, total })}` : '';
    return c.replyWithKeyboard(`${c.t('ms_title')}\n${lines.join('\n')}${more}`, rows);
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
      const [verb = '', idText = ''] = rest.split(':');
      if (verb !== 'lock') {
        await c.answer();
        return c.edit(c.t('roe_cancelled'));
      }
      await withUserLock(c.env.DB, c.userId, async () => {
        const e = await openEngagement(c.env.DB);
        // only the engagement the button was made for, and only while it is still active
        const locked = !!e && String(e.id) === idText && (await setEngagementStatus(c.env.DB, e, 'locked', actorOf(c), 'roe.lock'));
        await c.answer();
        await c.edit(c.t(locked ? 'roe_locked' : 'roe_stale'));
      }, () => c.answer(c.t('rate_limited'), { show_alert: true }));
    });
    r.onCallbackPrefix('ms:done:', async (c, { rest }) => {
      if (!isGlobalAdmin(c) || !c.isPrivate) return c.answer(c.t('admins_only'), { show_alert: true });
      const id = Number(rest);
      await withUserLock(c.env.DB, c.userId, async () => {
        const e = await openEngagement(c.env.DB);
        const ok = !!e && Number.isInteger(id) && (await markMilestoneDone(c.env.DB, e.id, id, actorOf(c)));
        await c.answer(c.t(ok ? 'ms_done' : 'ms_missing', { id }), { show_alert: !ok });
      }, () => c.answer(c.t('rate_limited'), { show_alert: true }));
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
    // wait out an admin action of this user that is still running, so it cannot write the id back after the wipe
    if (!(await acquireLock(db, userLock(userId), 25))) throw new UserError('A command of yours is still running. Send /forget again in a moment.');
    try {
      await anonymise(db, userId);
    } finally {
      await releaseLock(db, userLock(userId));
    }
  },
  async cleanup(c) {
    const cutoff = nowSec() - AUDIT_RETENTION_DAYS * 86_400;
    const res = await c.env.DB.prepare('DELETE FROM audit_log WHERE created_at < ?').bind(cutoff).run();
    // The engine sweep drops counters by a day cutoff; these use 60-second windows, so they are swept here, in their own unit.
    const minute = Math.floor(nowSec() / 60) - 120;
    const counters = await c.env.DB
      .prepare("DELETE FROM counters WHERE win < ? AND (key LIKE 'scope:ip:%' OR key LIKE 'scope:u:%')")
      .bind(minute)
      .run();
    return { audit_log: res.meta?.changes ?? 0, scope_counters: counters.meta?.changes ?? 0 };
  },
});
