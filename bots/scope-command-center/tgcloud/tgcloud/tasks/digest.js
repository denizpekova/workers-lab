import { api, kv } from 'sdk';
import { ADMIN_KEY, normalizeIds } from '../lib/engine/admin.js';
import { buildDigest } from '../lib/digest.js';
import { digestData } from '../lib/store.js';

// Scheduled daily (tgcloud.jsonc, 06:00 UTC): the team summary goes to every admin id. No polling.
export default async function () {
  const text = buildDigest(await digestData());
  for (const id of normalizeIds(await kv.get(ADMIN_KEY))) {
    try {
      await api.sendMessage({ chat_id: id, text, parse_mode: 'HTML', link_preview_options: { is_disabled: true } });
    } catch (e) {
      console.warn('digest not delivered', e.code); // e.g. the admin blocked the bot
    }
  }
}
