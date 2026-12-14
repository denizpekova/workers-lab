import { rateLimit } from '../lib/engine/ratelimit.js';
import { detectInjection, MAX_QUESTION, MIN_QUESTION, normalizeInput } from '../lib/guard.js';
import { extractAnswer, search } from '../lib/search.js';

// The platform verifies the Mini App's init data before this runs: ctx.initData.user is the caller.
// The reply is plain data for the page, which shows it with textContent, never as HTML.
export default async function (input, ctx) {
  const q = normalizeInput(input?.q);
  if (q.length < MIN_QUESTION || q.length > MAX_QUESTION) return { error: 'length' };
  if (!(await rateLimit(`app:${ctx.initData.user.id}`, 10, 60))) return { error: 'rate_limited' };
  if (detectInjection(q)) return { error: 'blocked' };
  const hits = search(q, 3);
  return {
    results: hits.map((h) => ({ source: `${h.chunk.page} › ${h.chunk.heading}`, text: extractAnswer(q, h.chunk, 300) })),
  };
}
