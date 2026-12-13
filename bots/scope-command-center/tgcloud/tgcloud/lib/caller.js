import { EndpointError } from 'sdk';
import { isAdmin } from './engine/admin.js';
import { rateLimit } from './engine/ratelimit.js';

/**
 * The caller of a Mini App endpoint. The platform has already verified the init data, so `ctx.initData.user`
 * is who they say they are; this only decides whether that person may see scope data (admins only).
 */
export async function requireAdminCaller(ctx) {
  const user = ctx?.initData?.user;
  if (!user || !Number.isSafeInteger(user.id)) throw new EndpointError('Sign-in required.', { code: 'UNAUTHORIZED' });
  if (!(await isAdmin(user.id))) throw new EndpointError('Admins only.', { code: 'FORBIDDEN' });
  if (!(await rateLimit(`ep:${user.id}`, 30, 60))) throw new EndpointError('Too many requests.', { code: 'RATE_LIMITED' });
  return user;
}
