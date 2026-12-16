import { api, kv } from 'sdk';
import { ADMIN_KEY, normalizeIds } from '../lib/engine/admin.js';
import { buildDigest } from '../lib/digest.js';
import { digestData } from '../lib/store.js';

/** A permanent refusal (the admin blocked the bot, a bad chat id) is not worth retrying; a timeout or a 5xx is. */
const PERMANENT = /\b(400|401|403|404)\b|blocked|chat not found|deactivated|forbidden/i;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// Scheduled daily (tgcloud.jsonc, 06:00 UTC): the team summary goes to every admin id. No polling.
// A transient failure is retried a few times with a short wait, because the summary only runs once a day.
export default async function (_input, retryDelayMs = 1000, send = (params) => api.sendMessage(params)) {
  const text = buildDigest(await digestData());
  for (const id of normalizeIds(await kv.get(ADMIN_KEY))) {
    for (let attempt = 1; ; attempt++) {
      try {
        await send({ chat_id: id, text, parse_mode: 'HTML', link_preview_options: { is_disabled: true } });
        break;
      } catch (e) {
        if (attempt >= 3 || PERMANENT.test(`${e?.code ?? ''} ${e?.message ?? e}`)) {
          console.warn('digest not delivered', e?.code); // e.g. the admin blocked the bot
          break;
        }
        await sleep(retryDelayMs * attempt);
      }
    }
  }
}
