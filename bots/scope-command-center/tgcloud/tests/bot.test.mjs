import { beforeEach, test } from 'node:test';
import assert from 'node:assert/strict';
import { calls, db, kv, queued, reset, sent } from '../../../../workers-engine-tgcloud/testing/register.mjs';

const { bot } = await import('../tgcloud/lib/config.js');
const { parseDue } = await import('../tgcloud/lib/config.js');
const { auditLog, engagements, milestones, roe, scopeEntries } = await import('../tgcloud/schema.js');
const { default: check } = await import('../tgcloud/endpoints/check.js');
const { default: overview } = await import('../tgcloud/endpoints/overview.js');
const { default: digest } = await import('../tgcloud/tasks/digest.js');
const { default: cleanup } = await import('../tgcloud/tasks/cleanup.js');
const { buildDigest } = await import('../tgcloud/lib/digest.js');
const { anonymise, createEngagement, digestData, openEngagement } = await import('../tgcloud/lib/store.js');
const { cache } = await import('sdk');

const ADMIN = 42;
const OUTSIDER = 7;

beforeEach(async () => {
  reset();
  await kv.set('admin:ids', [ADMIN]);
});

const msg = (text, from = ADMIN, type = 'private') => ({ text, from: { id: from, first_name: 'Ada' }, chat: { id: type === 'private' ? from : -100, type } });
const say = async (text, from, type) => {
  const before = sent().length;
  await bot.message(msg(text, from, type));
  return sent().slice(before).map((p) => String(p.text)).join('\n');
};
const press = (data, from = ADMIN, type = 'private') =>
  bot.callbackQuery({ id: 'q', data, from: { id: from }, message: { message_id: 1, chat: { id: from, type } } });
const actions = async () => (await db.select().from(auditLog).all()).sort((a, b) => a.id - b.id);

test('empty scope: /check refuses and the refusal is audited', async () => {
  assert.match(await say('/check example.com'), /no-scope-configured/);
  await say('/engagement new Acme Q4');
  assert.match(await say('/check example.com'), /no-scope-configured/); // engagement open, scope still empty
  const log = (await actions()).filter((r) => r.action === 'scope.check');
  assert.equal(log.length, 2);
  assert.ok(log.every((r) => r.outcome === 'no-scope-configured' && r.actorId === ADMIN));
});

test('in-scope, out-of-scope and excluded targets are decided and audited', async () => {
  await say('/engagement new Acme Q4');
  assert.match(await say('/scope add *.acme.test'), /Added/);
  await say('/scope add 203.0.113.0/24');
  await say('/scope exclude vpn.acme.test');
  assert.match(await say('/check app.acme.test'), /in-scope/);
  assert.match(await say('/check https://app.acme.test/login'), /in-scope/);
  assert.match(await say('/check 203.0.113.20'), /in-scope/);
  assert.match(await say('/check other.test'), /out-of-scope/);
  assert.match(await say('/check vpn.acme.test'), /out-of-scope/);
  assert.match(await say('/check 198.51.100.1'), /out-of-scope/);
  assert.match(await say('/check not a target'), /Invalid/);
  const outcomes = (await actions()).filter((r) => r.action === 'scope.check').map((r) => r.outcome);
  assert.deepEqual(outcomes, ['in-scope', 'in-scope', 'in-scope', 'out-of-scope', 'out-of-scope', 'out-of-scope', 'invalid']);
});

test('closing the engagement empties the scope again', async () => {
  await say('/engagement new Acme');
  await say('/scope add acme.test');
  assert.match(await say('/check acme.test'), /in-scope/);
  await say('/engagement close');
  assert.match(await say('/check acme.test'), /no-scope-configured/);
});

test('with no admin list stored the bot is closed to everyone (fail closed)', async () => {
  await kv.delete('admin:ids');
  assert.match(await say('/engagement new Acme'), /Admins only/);
  assert.equal(await db.$count(engagements), 0);
});

test('an unauthorised user can change nothing and read nothing', async () => {
  await say('/engagement new Acme');
  await say('/scope add acme.test');
  const before = (await actions()).length;
  for (const cmd of ['/scope add evil.test', '/scope list', '/check acme.test', '/engagement close', '/milestone add 2026-12-30 x', '/roe set reporting hi', '/roe lock']) {
    assert.match(await say(cmd, OUTSIDER), /Admins only/, cmd);
  }
  assert.equal(await db.$count(scopeEntries), 1);
  assert.equal((await actions()).length, before);
  await press('roe:lock', OUTSIDER);
  assert.equal((await db.select().from(engagements).all())[0].status, 'active');
});

test('admin commands refuse group chats', async () => {
  assert.match(await say('/scope list', ADMIN, 'supergroup'), /private chat/);
  assert.equal(await db.$count(engagements), 0);
});

test('invalid, private and over-broad entries are rejected; lab needs the explicit label', async () => {
  await say('/engagement new Acme');
  for (const cmd of ['/scope add 10.0.0.0/8', '/scope add 0.0.0.0/0', '/scope add 192.168.1.0/24', '/scope add 127.0.0.1', '/scope add host.local', '/scope add 0x7f.1', '/scope add a_b.test', '/scope add http://u:p@x.test']) {
    await say(cmd);
    assert.equal(await db.$count(scopeEntries), 0, cmd);
  }
  await say('/scope add lab 192.168.56.0/24');
  assert.equal(await db.$count(scopeEntries), 1);
  await say('/scope add lab 203.0.113.1'); // the lab label is not a loophole for public hosts
  assert.equal(await db.$count(scopeEntries), 1);
  assert.equal((await actions()).filter((r) => r.outcome === 'invalid').length, 9);
});

test('locking freezes scope and RoE until unlocked, and every step is audited', async () => {
  await say('/engagement new Acme');
  await say('/scope add acme.test');
  await say('/roe set in_scope acme.test only');
  assert.match(await say('/roe', OUTSIDER), /acme\.test only/); // the RoE text is readable by everyone
  const ask = await say('/roe lock');
  assert.match(ask, /Lock the engagement/);
  assert.equal((await db.select().from(engagements).all())[0].status, 'active'); // nothing locked before the button
  await press(`roe:lock:${(await db.select().from(engagements).all())[0].id}`);
  assert.equal((await db.select().from(engagements).all())[0].status, 'locked');
  await say('/scope add second.test');
  await say('/roe set reporting changed');
  assert.equal(await db.$count(scopeEntries), 1);
  assert.equal(await db.$count(roe), 1);
  assert.match(await say('/check acme.test'), /in-scope/); // checks keep working while locked
  await say('/engagement unlock');
  await say('/scope add second.test');
  assert.equal(await db.$count(scopeEntries), 2);
  const names = (await actions()).map((r) => r.action);
  for (const a of ['engagement.new', 'scope.add', 'roe.set', 'roe.lock', 'engagement.unlock']) assert.ok(names.includes(a), a);
});

test('milestones: add, list with buttons, done by command and by button', async () => {
  await say('/engagement new Acme');
  await say('/milestone add 2099-01-31 Kickoff');
  await say('/milestone add 2020-01-01 Old report');
  assert.match(await say('/milestone add 2026-02-30 bad'), /real day/);
  assert.equal(await db.$count(milestones), 2);
  const list = await say('/milestone list');
  assert.match(list, /Kickoff/);
  assert.match(list, /❗ #2 Old report/);
  assert.ok(JSON.stringify(sent().at(-1).reply_markup).includes('ms:done:2'));
  await say('/milestone done 1');
  await press('ms:done:2');
  const rows = await db.select().from(milestones).all();
  assert.deepEqual(rows.map((m) => m.status), ['done', 'done']);
});

test('parseDue accepts real days only', () => {
  assert.equal(parseDue('2026-12-17'), Date.UTC(2026, 11, 17, 23, 59, 59) / 1000);
  for (const bad of ['2026-02-30', '2026-13-01', '17.12.2026', '', '2026-1-1']) assert.throws(() => parseDue(bad), /real day/);
});

test('Mini App endpoints: anonymous and non-admin callers are refused, admins are audited', async () => {
  await say('/engagement new Acme');
  await say('/scope add *.acme.test');
  await assert.rejects(() => check({ target: 'a.acme.test' }, {}), (e) => e.parameters.code === 'UNAUTHORIZED');
  await assert.rejects(() => overview({}, { initData: { user: { id: OUTSIDER } } }), (e) => e.parameters.code === 'FORBIDDEN');
  await assert.rejects(() => check({ target: 'a.acme.test' }, { initData: { user: { id: OUTSIDER } } }), (e) => e.parameters.code === 'FORBIDDEN');
  assert.equal((await actions()).filter((r) => r.actorId === OUTSIDER).length, 0);

  const admin = { initData: { user: { id: ADMIN } } };
  assert.deepEqual(await check({ target: 'app.acme.test' }, admin), { decision: 'in-scope', reason: 'Target is covered by the scope.', target: 'app.acme.test' });
  assert.equal((await check({ target: 'other.test' }, admin)).decision, 'out-of-scope');
  await assert.rejects(() => check({ target: '10.0.0.0/8' }, admin), (e) => e.parameters.code === 'BAD_TARGET');
  await assert.rejects(() => check({ target: 5 }, admin), (e) => e.parameters.code === 'BAD_INPUT');
  const o = await overview({}, admin);
  assert.equal(o.engagement.name, 'Acme');
  assert.deepEqual(o.scope, [{ mode: 'allow', kind: 'domain', label: 'public', value: '*.acme.test' }]);
  assert.deepEqual(o.last24h.checks, { 'in-scope': 1, 'out-of-scope': 1, 'no-scope-configured': 0 });
});

test('Mini App endpoint with an empty scope answers no-scope-configured', async () => {
  assert.equal((await check({ target: 'acme.test' }, { initData: { user: { id: ADMIN } } })).decision, 'no-scope-configured');
});

test('Mini App endpoint is rate limited per user', async () => {
  const admin = { initData: { user: { id: ADMIN } } };
  let last;
  for (let i = 0; i < 31; i++) last = await check({ target: 'acme.test' }, admin).catch((e) => e);
  assert.equal(last.parameters.code, 'RATE_LIMITED');
});

test('/forget removes the user from every record and keeps the engagement', async () => {
  await say('/engagement new Acme');
  await say('/scope add acme.test');
  await say('/roe set reporting by email');
  await say('/milestone add 2099-01-01 Kickoff');
  await say('/check acme.test');
  await say('/forget');
  await press('forget:confirm');
  for (const [t, col] of [[auditLog, 'actorId'], [scopeEntries, 'addedBy'], [roe, 'updatedBy'], [milestones, 'createdBy'], [engagements, 'createdBy']]) {
    const rows = await db.select().from(t).all();
    assert.ok(rows.length > 0 && rows.every((r) => r[col] !== ADMIN), `${t._name} is anonymised`);
  }
  assert.equal(await db.$count(scopeEntries), 1); // the team's scope stays
  assert.match(await say('/privacy'), /audit log/i);
});

test('nightly cleanup deletes audit entries older than 180 days', async () => {
  const at = Math.floor(Date.now() / 1000);
  await db.insert(auditLog).values([
    { id: 1, actorId: 1, action: 'scope.check', outcome: 'ok', createdAt: at - 181 * 86_400 },
    { id: 2, actorId: 1, action: 'scope.check', outcome: 'ok', createdAt: at },
  ]).run();
  await cleanup();
  assert.deepEqual((await db.select().from(auditLog).all()).map((r) => r.id), [2]);
});

test('daily digest: counts, overdue milestones, and delivery to the admin ids only', async () => {
  await kv.set('admin:ids', [ADMIN, 43]);
  await say('/engagement new Acme');
  await say('/scope add acme.test');
  await say('/milestone add 2020-01-01 Old report');
  await say('/check acme.test');
  await say('/check nope.test');
  const before = sent().length;
  await digest();
  const out = sent().slice(before);
  assert.deepEqual(out.map((p) => p.chat_id), [ADMIN, 43]);
  assert.match(out[0].text, /OVERDUE/);
  assert.match(out[0].text, /1 in-scope, 1 out-of-scope/);
  assert.match(buildDigest({ engagement: null, open: [], overdue: [], scopeChanges: 0, checks: {} }), /refused/);
  assert.equal(queued.length, 0);
  assert.ok(calls.length > 0);
});

test('a stale lock button cannot lock a newer engagement', async () => {
  await say('/engagement new First');
  const oldId = (await db.select().from(engagements).all())[0].id;
  await say('/engagement close');
  await say('/engagement new Second');
  await press(`roe:lock:${oldId}`);
  const second = (await db.select().from(engagements).all()).find((e) => e.name === 'Second');
  assert.equal(second.status, 'active');
});

test('a rejected target is logged as refused, never with its credentials', async () => {
  await say('/engagement new Acme');
  await say('/check https://admin:hunter2@acme.test/');
  await say('/scope add https://admin:hunter2@acme.test/');
  const log = await actions();
  assert.ok(log.some((r) => r.outcome === 'invalid'));
  assert.ok(log.every((r) => !/hunter2|admin:/.test(String(r.target))));
});

test('audit ids come from the clock, not from a KV counter, so routine audits cost no KV write', async () => {
  await say('/engagement new Acme');
  const before = await kv.get('seq:audit');
  await say('/check example.com');
  await say('/check example.org');
  assert.equal(await kv.get('seq:audit'), before);
  const ids = (await actions()).map((r) => r.id);
  assert.deepEqual(ids, [...ids].sort((a, b) => a - b));
  assert.equal(new Set(ids).size, ids.length);
});

test('two engagement starts that race leave exactly one open engagement', async () => {
  const results = await Promise.allSettled([createEngagement(ADMIN, 'A'), createEngagement(ADMIN, 'B')]);
  assert.ok(results.some((r) => r.status === 'fulfilled'));
  const open = (await db.select().from(engagements).all()).filter((e) => e.status === 'active');
  assert.equal(open.length, 1);
  assert.equal((await openEngagement()).id, open[0].id);
});

test('long RoE text is sent as several messages, each under the Telegram limit', async () => {
  await say('/engagement new Acme');
  for (const s of ['in_scope', 'out_of_scope', 'reporting']) await say(`/roe set ${s} ${'x'.repeat(1400)}`);
  const before = sent().length;
  await bot.message(msg('/roe'));
  const parts = sent().slice(before);
  assert.ok(parts.length >= 3);
  assert.ok(parts.every((p) => String(p.text).length < 4096));
});

test('milestones past the first page stay reachable, and the digest counts all of them', async () => {
  await say('/engagement new Acme');
  const e = await openEngagement();
  for (let i = 1; i <= 25; i++) {
    await db.insert(milestones).values({ id: 100 + i, engagementId: e.id, title: `Task ${i}`, dueAt: 4_000_000_000 + i, status: 'open', createdBy: ADMIN, createdAt: 1 }).run();
  }
  assert.match(await say('/milestone list'), /Page 1\/2/);
  assert.match(await say('/milestone list 2'), /Task 25/);
  const data = await digestData();
  assert.equal(data.openCount, 25);
  assert.equal(data.open.length, 20);
  const o = await overview({}, { initData: { user: { id: ADMIN } } });
  assert.equal(o.milestonesTotal, 25);
  assert.equal(o.milestones.length, 20);
});

test('/forget also clears the user-keyed request counters in the cache', async () => {
  await cache.incr(`rl:msg:${ADMIN}`, 1, { ttl: 60 });
  await cache.incr(`rl:cb:${ADMIN}`, 1, { ttl: 60 });
  await say('/forget');
  await press('forget:confirm');
  assert.equal(await cache.get(`rl:msg:${ADMIN}`), null);
  assert.equal(await cache.get(`rl:cb:${ADMIN}`), null);
});

test('forget is finished by a retry: a failing table does not stop the others, and the failure is reported', async () => {
  await say('/engagement new Acme');
  await say('/scope add acme.test');
  await say('/check acme.test');
  const realInsert = db.insert.bind(db);
  let broke = true;
  db.insert = (t) => (broke && t === scopeEntries ? { values: () => ({ onConflictDoUpdate: () => ({ run: async () => { throw new Error('down'); } }) }) } : realInsert(t));
  await assert.rejects(() => anonymise(ADMIN), /again/);
  assert.equal((await actions()).filter((r) => r.actorId === ADMIN).length, 0); // the audit table was still done
  broke = false;
  db.insert = realInsert;
  await anonymise(ADMIN); // the retry finishes the rest
  assert.equal((await db.select().from(scopeEntries).all()).filter((r) => r.addedBy === ADMIN).length, 0);
});

test('a digest send is retried after a transient failure but not after a permanent one', async () => {
  await say('/engagement new Acme');
  let n = 0;
  await digest({}, 1, async () => { if (++n < 3) throw new Error('502 Bad Gateway'); });
  assert.equal(n, 3);
  n = 0;
  await digest({}, 1, async () => { n++; throw Object.assign(new Error('Forbidden: bot was blocked by the user'), { code: 403 }); });
  assert.equal(n, 1);
});
