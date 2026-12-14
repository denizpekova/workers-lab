import {
  adminOnly, defineModule, envOf, escapeHtml, guarded, log, nowSec, rateLimit, sha256Hex, UserError,
  type BotContext,
} from '@workers-lab/engine';
import {
  buildMessages, cleanAnswer, citedIndexes, detectInjection, MAX_QUESTION, MIN_QUESTION, normalizeInput,
} from './guard';
import { KB_CHUNKS, type KbChunk } from './kb-data';
import { en, tr } from './locales';
import { search } from './search';

/** Free Workers AI plan: 10,000 Neurons a day for the whole account, so this bot keeps its own ceiling. */
/** Models get retired (the first one used here was). `AI_MODEL` in wrangler.jsonc overrides this without a code change. */
export const DEFAULT_MODEL = '@cf/ibm-granite/granite-4.0-h-micro';
export const DEFAULT_AI_DAILY_CAP = 150;
export const USER_PER_MINUTE = 4;
export const USER_PER_DAY = 25;
const CACHE_TTL_SEC = 86_400;
const CACHE_PREFIX = 'ska:a:';
const RETENTION_SEC = 30 * 86_400;

type Outcome = 'answered' | 'cached' | 'fallback' | 'no_source' | 'blocked' | 'capped';
type SkaEnv = { AI_DAILY_CAP?: string; AI_MODEL?: string };

const byId = new Map(KB_CHUNKS.map((c) => [c.id, c]));
const dayWin = () => Math.floor(nowSec() / 86_400);

export function aiDailyCap(c: BotContext): number {
  const n = Number(envOf<SkaEnv>(c).AI_DAILY_CAP);
  return Number.isInteger(n) && n > 0 && n <= 5000 ? n : DEFAULT_AI_DAILY_CAP;
}

export function aiModel(c: BotContext): string {
  const m = envOf<SkaEnv>(c).AI_MODEL;
  return typeof m === 'string' && /^@cf\/[a-z0-9._-]+\/[a-z0-9._-]+$/i.test(m) ? m : DEFAULT_MODEL;
}

/** Text generation answers { response: string }; some models use the OpenAI shape instead. */
export function modelText(out: unknown): unknown {
  const o = out as { response?: unknown; choices?: { message?: { content?: unknown } }[] } | null;
  return o?.response ?? o?.choices?.[0]?.message?.content;
}

export function parseQuestion(raw: string): string {
  const q = normalizeInput(raw);
  if (!q) throw new UserError('usage', { code: 'USAGE' });
  if (q.length < MIN_QUESTION || q.length > MAX_QUESTION) throw new UserError('length', { code: 'LENGTH' });
  return q;
}

async function audit(
  c: BotContext, userId: number, qHash: string, qLen: number, outcome: Outcome, sourceIds: string[],
): Promise<number | null> {
  const row = await c.env.DB.prepare(
    'INSERT INTO ska_audit (user_id, created_at, q_hash, q_len, outcome, source_ids) VALUES (?, ?, ?, ?, ?, ?) RETURNING id',
  ).bind(userId, nowSec(), qHash, qLen, outcome, sourceIds.join(',')).first<{ id: number }>();
  return row?.id ?? null;
}

/** KV allows 1,000 writes a day for the whole account: a refused cache write is logged, the answer still goes out. */
async function cachePut(c: BotContext, key: string, value: unknown): Promise<void> {
  try {
    await c.env.CACHE.put(key, JSON.stringify(value), { expirationTtl: CACHE_TTL_SEC });
  } catch (e) {
    log('warn', 'sentinel cache write failed', { error: String(e) });
  }
}

async function cacheGet(c: BotContext, key: string): Promise<{ answer: string; ids: string[] } | null> {
  try {
    const raw = await c.env.CACHE.get(key);
    if (!raw) return null;
    const v = JSON.parse(raw) as { answer?: unknown; ids?: unknown };
    if (typeof v.answer !== 'string' || !Array.isArray(v.ids) || !v.ids.every((x) => typeof x === 'string')) return null;
    return { answer: v.answer, ids: v.ids as string[] };
  } catch {
    return null;
  }
}

async function askModel(c: BotContext, question: string, chunks: KbChunk[]): Promise<string | null> {
  if (!c.env.AI) return null;
  try {
    const out = await (c.env.AI as unknown as { run(m: string, o: object): Promise<unknown> }).run(aiModel(c), {
      messages: buildMessages(question, chunks), max_tokens: 350, temperature: 0.1,
    });
    const answer = cleanAnswer(modelText(out), chunks.length);
    if (!answer) log('warn', 'sentinel model answer rejected', { shape: typeof modelText(out) });
    return answer;
  } catch (e) {
    log('warn', 'sentinel AI call failed', { error: String(e) });
    return null;
  }
}

function sourceList(c: { t: (k: string) => string }, chunks: KbChunk[], idx: number[]): string {
  const lines = idx.map((i) => `[${i + 1}] ${escapeHtml(chunks[i]!.page)} › ${escapeHtml(chunks[i]!.heading)}`);
  return `<b>${c.t('answer_sources')}</b>\n${lines.join('\n')}`;
}

function feedbackRows(id: number | null) {
  return id === null ? [] : [[{ text: '👍', data: `fb:${id}:1` }, { text: '👎', data: `fb:${id}:0` }]];
}

export async function ask(
  c: BotContext, ctx: { userId: number; t: (k: string, p?: Record<string, unknown>) => string; reply: (text: string, extra?: object) => Promise<unknown>; replyWithKeyboard: (text: string, rows: { text: string; data: string }[][]) => Promise<unknown> },
  raw: string,
): Promise<void> {
  const { userId, t } = ctx;
  let question: string;
  try {
    question = parseQuestion(raw);
  } catch (e) {
    if (e instanceof UserError) return void (await ctx.reply(t(e.code === 'USAGE' ? 'ask_usage' : 'ask_too_short')));
    throw e;
  }
  const qHash = await sha256Hex(question.toLocaleLowerCase('tr'));

  // 1. rate limits first, so an attacker cannot probe the filters for free
  if (!(await rateLimit(c.env.DB, `ska:min:${userId}`, USER_PER_MINUTE, 60))) return void (await ctx.reply(t('ask_slow')));
  if (!(await rateLimit(c.env.DB, `ska:day:${userId}`, USER_PER_DAY, 86_400))) return void (await ctx.reply(t('ask_daily')));

  // 2. prompt-injection screen: the model is never called for these
  const rule = detectInjection(question);
  if (rule) {
    log('warn', 'sentinel blocked question', { rule });
    await audit(c, userId, qHash, question.length, 'blocked', []);
    return void (await ctx.reply(t('ask_blocked')));
  }

  const hits = search(question, 3);
  if (!hits.length) {
    await audit(c, userId, qHash, question.length, 'no_source', []);
    return void (await ctx.reply(t('ask_no_source')));
  }
  const chunks = hits.map((h) => h.chunk);
  const ids = chunks.map((x) => x.id);

  const cacheKey = `${CACHE_PREFIX}${qHash}`;
  const cached = await cacheGet(c, cacheKey);
  let answer: string | null = null;
  let outcome: Outcome = 'answered';
  let shown = chunks;
  if (cached) {
    const found = cached.ids.map((id) => byId.get(id)).filter((x): x is KbChunk => !!x);
    if (found.length === cached.ids.length && found.length > 0) {
      answer = cached.answer;
      outcome = 'cached';
      shown = found;
    }
  }
  if (!answer) {
    if (c.env.AI) {
      if (!(await rateLimit(c.env.DB, 'ska:ai:global', aiDailyCap(c), 86_400))) {
        await audit(c, userId, qHash, question.length, 'capped', ids);
        return void (await ctx.reply(t('ask_capped')));
      }
      answer = await askModel(c, question, chunks);
      if (answer) await cachePut(c, cacheKey, { answer, ids });
    }
    if (!answer) {
      outcome = 'fallback';
      const best = chunks[0]!;
      answer = `${t('answer_fallback')}\n${best.text.length > 600 ? `${best.text.slice(0, 600).trimEnd()}…` : best.text}`;
      shown = [best];
    }
  }

  const id = await audit(c, userId, qHash, question.length, outcome, shown.map((x) => x.id));
  const cited = outcome === 'answered' || outcome === 'cached' ? citedIndexes(answer, shown.length) : [0];
  const body = `${escapeHtml(answer)}\n\n${sourceList({ t }, shown, cited)}`;
  const rows = feedbackRows(id);
  await (rows.length ? ctx.replyWithKeyboard(body, rows) : ctx.reply(body));
}

async function statsText(c: BotContext, t: (k: string, p?: Record<string, unknown>) => string): Promise<string> {
  const since = nowSec() - RETENTION_SEC;
  const { results } = await c.env.DB.prepare(
    'SELECT outcome, COUNT(*) AS n, SUM(feedback = 1) AS up, SUM(feedback = 0) AS down FROM ska_audit WHERE created_at >= ? GROUP BY outcome',
  ).bind(since).all<{ outcome: string; n: number; up: number | null; down: number | null }>();
  const by = (o: string) => results.find((r) => r.outcome === o)?.n ?? 0;
  const aiToday = await c.env.DB.prepare('SELECT hits FROM counters WHERE key = ? AND win = ?').bind('ska:ai:global', dayWin()).first<{ hits: number }>();
  return `${t('stats_title')}\n${t('stats_line', {
    total: results.reduce((s, r) => s + r.n, 0),
    answered: by('answered'), cached: by('cached'), fallback: by('fallback'), no_source: by('no_source'),
    blocked: by('blocked'), capped: by('capped'),
    up: results.reduce((s, r) => s + (r.up ?? 0), 0), down: results.reduce((s, r) => s + (r.down ?? 0), 0),
    ai_today: Math.min(aiToday?.hits ?? 0, aiDailyCap(c)), cap: aiDailyCap(c),
  })}`;
}

export default defineModule({
  name: 'sentinel-knowledge-assistant',
  commands: [
    { command: 'ask', description: { tr: 'Güvenlik mimarisi sorusu sor', en: 'Ask a security-architecture question' } },
    { command: 'sources', description: { tr: 'Cevapların dayandığı kaynaklar', en: 'The pages answers are based on' } },
    { command: 'stats', description: { tr: 'Kullanım istatistikleri', en: 'Usage statistics' }, admin: true },
  ],
  locales: { tr, en },
  register(r) {
    r.onCommand('ask', async (c, cmd) => {
      if (c.userId == null) throw new UserError('User required.');
      return ask(c.core, { userId: c.userId, t: c.t, reply: (x, e) => c.reply(x, e), replyWithKeyboard: (x, rows) => c.replyWithKeyboard(x, rows) }, cmd.args);
    });

    r.onCommand('sources', async (c) => {
      const pages = new Map<string, { heading: string; n: number }>();
      for (const k of KB_CHUNKS) {
        const p = pages.get(k.page);
        if (p) p.n++;
        else pages.set(k.page, { heading: k.heading, n: 1 });
      }
      const lines = [...pages].map(([page, p]) => `• <code>${escapeHtml(page)}</code> — ${escapeHtml(p.heading)} (${p.n})`);
      return c.reply(`${c.t('sources_title')}\n\n${lines.join('\n')}`);
    });

    r.onCommand('stats', guarded(adminOnly(), async (c) => c.reply(await statsText(c.core, c.t))));

    r.onCallbackPrefix('fb:', async (c, { rest }) => {
      const m = /^(\d{1,12}):([01])$/.exec(rest);
      if (!m || c.userId == null) return c.answer(c.t('fb_bad'), { show_alert: true });
      // only the asker can rate their own answer, and only once
      const res = await c.env.DB.prepare('UPDATE ska_audit SET feedback = ? WHERE id = ? AND user_id = ? AND feedback IS NULL')
        .bind(Number(m[2]), Number(m[1]), c.userId).run();
      if (!res.meta.changes) return c.answer(c.t('fb_done'));
      await c.answer(c.t('fb_thanks'));
      if (c.chatId != null && c.messageId != null) {
        try {
          await c.api.call('editMessageReplyMarkup', { chat_id: c.chatId, message_id: c.messageId, reply_markup: { inline_keyboard: [] } });
        } catch (e) {
          log('warn', 'sentinel keyboard removal failed', { error: String(e) });
        }
      }
    });
  },
  privacy: {
    tr: 'Sentinel her /ask için yalnızca Telegram kimliğinizi, zamanı, sorunun SHA-256 özetini ve uzunluğunu, kullanılan kaynak kimliklerini ve verdiyseniz 👍/👎 geri bildirimini saklar (30 gün). Soru metni saklanmaz. Cevaplar kullanıcıdan bağımsız olarak 24 saat önbelleğe alınır.',
    en: 'For each /ask Sentinel stores only your Telegram id, the time, a SHA-256 hash and length of the question, the source ids used, and your 👍/👎 if you gave one (30 days). The question text is not stored. Answers are cached for 24 hours without any user identifier.',
  },
  async forget(db, userId) {
    await db.prepare('DELETE FROM ska_audit WHERE user_id = ?').bind(userId).run();
    await db.prepare('DELETE FROM counters WHERE key IN (?, ?)').bind(`ska:min:${userId}`, `ska:day:${userId}`).run();
  },
  async cleanup(c) {
    const res = await c.env.DB.prepare('DELETE FROM ska_audit WHERE created_at < ?').bind(nowSec() - RETENTION_SEC).run();
    return { audit: res.meta.changes };
  },
});
