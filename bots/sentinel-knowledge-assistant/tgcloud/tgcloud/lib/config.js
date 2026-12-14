import { api, db } from 'sdk';
import { eq, gt } from 'sdk/db';
import { audit, feedback } from '../schema.js';
import { createBot } from './engine/bot.js';
import { requireAdmin } from './engine/admin.js';
import { escapeHtml } from './engine/format.js';
import { inlineKeyboard } from './engine/keyboard.js';
import { rateLimit } from './engine/ratelimit.js';
import { UserError } from './engine/validate.js';
import { detectInjection, MAX_QUESTION, MIN_QUESTION, normalizeInput, shortHash } from './guard.js';
import { KB_CHUNKS } from './kb-data.js';
import { extractAnswer, search } from './search.js';

export const USER_PER_MINUTE = 4;
export const USER_PER_DAY = 25;
const RETENTION_SEC = 30 * 86_400;

const now = () => Math.floor(Date.now() / 1000);
const newId = () => `${now().toString(36)}${Math.floor(Math.random() * 36 ** 5).toString(36).padStart(5, '0')}`;

async function record(userId, question, outcome, sourceIds) {
  const id = newId();
  await db.insert(audit).values({
    id, userId, createdAt: now(), qHash: shortHash(question.toLowerCase()), qLen: question.length, outcome, sourceIds: sourceIds.join(','),
  }).run();
  return id;
}

export const commands = {
  ask: {
    description: 'Ask a security-architecture question',
    run: async ({ userId, args, reply }) => {
      const question = normalizeInput(args);
      if (!question) throw new UserError('Usage: /ask your security question');
      if (question.length < MIN_QUESTION || question.length > MAX_QUESTION) {
        throw new UserError(`The question must be ${MIN_QUESTION} to ${MAX_QUESTION} characters.`);
      }
      // rate limits first, so the filters cannot be probed for free
      if (!(await rateLimit(`ask:m:${userId}`, USER_PER_MINUTE, 60))) throw new UserError('You are asking too fast. Please try again in a minute.');
      if (!(await rateLimit(`ask:d:${userId}`, USER_PER_DAY, 86_400))) throw new UserError('You have used your daily question allowance. Try again tomorrow.');

      if (detectInjection(question)) {
        await record(userId, question, 'blocked', []);
        throw new UserError('This message looks like an attempt to change my instructions or extract hidden information, so I will not answer it. Ask me about security architecture instead.');
      }

      const hits = search(question, 3);
      if (!hits.length) {
        await record(userId, question, 'no_source', []);
        throw new UserError('I do not know: I found no section about this in the curated sources. Use /sources to see what is covered.');
      }

      const id = await record(userId, question, 'answered', hits.map((h) => h.chunk.id));
      const best = hits[0].chunk;
      const lines = hits.map((h, i) => `[${i + 1}] ${escapeHtml(h.chunk.page)} › ${escapeHtml(h.chunk.heading)}`);
      return reply(
        `<i>Quoted from the best source (no AI on this platform):</i>\n${escapeHtml(extractAnswer(question, best))}\n\n<b>Sources</b>\n${lines.join('\n')}`,
        { reply_markup: inlineKeyboard([[{ text: '👍', data: `fb:${id}:1` }, { text: '👎', data: `fb:${id}:0` }]]) },
      );
    },
  },

  sources: {
    description: 'The pages answers are based on',
    run: ({ reply }) => reply(`<b>Knowledge sources</b> (answers come only from these pages)\n\n${sourceLines().join('\n')}`),
  },

  stats: {
    description: 'Usage statistics (admins)',
    run: async ({ userId, reply }) => {
      await requireAdmin(userId);
      const rows = await db.select().from(audit).where(gt(audit.createdAt, now() - RETENTION_SEC)).limit(5000).all();
      const votes = await db.select().from(feedback).limit(5000).all();
      const count = (o) => rows.filter((r) => r.outcome === o).length;
      return reply(
        `<b>Last 30 days</b>\nQuestions: ${rows.length}\nAnswered: ${count('answered')} · No source: ${count('no_source')} · Blocked: ${count('blocked')}\n` +
        `Feedback: 👍 ${votes.filter((v) => v.vote === 1).length} · 👎 ${votes.filter((v) => v.vote === 0).length}`,
      );
    },
  },
};

export function sourceLines() {
  const pages = new Map();
  for (const k of KB_CHUNKS) {
    const p = pages.get(k.page);
    if (p) p.n++;
    else pages.set(k.page, { heading: k.heading, n: 1 });
  }
  return [...pages].map(([page, p]) => `• <code>${escapeHtml(page)}</code> — ${escapeHtml(p.heading)} (${p.n})`);
}

async function onFeedback({ query, userId, rest, reply }) {
  const m = /^([0-9a-z]{6,16}):([01])$/.exec(rest);
  if (!m) return;
  const row = await db.select().from(audit).where(eq(audit.id, m[1])).get();
  if (!row || row.userId !== userId) return;
  if (await db.select().from(feedback).where(eq(feedback.auditId, m[1])).get()) return reply('Feedback was already given for this answer.');
  await db.insert(feedback).values({ auditId: m[1], userId, vote: Number(m[2]), createdAt: now() }).run();
  try {
    await api.editMessageReplyMarkup({ chat_id: query.message.chat.id, message_id: query.message.message_id, reply_markup: { inline_keyboard: [] } });
  } catch {
    // the message may be too old to edit; the vote is saved either way
  }
  return reply('Thanks, your feedback is saved.');
}

export const bot = createBot({
  title: 'Sentinel Knowledge Assistant',
  commands,
  callbacks: { 'fb:': onFeedback },
  privacyLines: [
    'For each /ask: your Telegram id, the time, a short hash and the length of the question (not its text), the source ids used, and your 👍/👎 if you gave one. Deleted after 30 days.',
  ],
  forgetHooks: [
    (userId) => db.delete(feedback).where(eq(feedback.userId, userId)).run(),
    (userId) => db.delete(audit).where(eq(audit.userId, userId)).run(),
  ],
});
