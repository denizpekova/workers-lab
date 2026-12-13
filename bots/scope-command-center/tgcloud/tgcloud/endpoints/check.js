import { EndpointError } from 'sdk';
import { requireAdminCaller } from '../lib/caller.js';
import { runCheck } from '../lib/config.js';
import { UserError } from '../lib/engine/validate.js';

// Mini App: is this target in scope? Answers `in-scope | out-of-scope | no-scope-configured`, and audits the call.
export default async function (input, ctx) {
  const user = await requireAdminCaller(ctx);
  if (typeof input?.target !== 'string') throw new EndpointError('target must be a string.', { code: 'BAD_INPUT' });
  try {
    const { verdict, value } = await runCheck(user.id, input.target);
    return { decision: verdict.decision, reason: verdict.reason, target: value };
  } catch (e) {
    if (e instanceof UserError) throw new EndpointError(e.message, { code: 'BAD_TARGET' });
    throw e;
  }
}
