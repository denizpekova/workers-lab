import { purgeOldAudit } from '../lib/store.js';

// Retention: audit entries older than 180 days are deleted every night.
export default async function () {
  const deleted = await purgeOldAudit();
  console.log('cleanup done', { audit_log: deleted });
}
