import { test } from 'node:test';
import assert from 'node:assert/strict';
import { basics, createBot, handleCallbackQuery, handleMessage, hex, hmacSha256, nowSec, type BotContext, type Env } from '@workers-lab/engine';
import { fakeCallback, fakeCore, fakeMessage, fakeUser } from '../../../../workers-engine/tests/fixtures/telegram';
import module, { buildDigest, checkRoute, parseDue, sendDigest } from '../module';
import { digestData } from '../store';
import { sqliteD1 } from './d1';

const ADMIN = 42;
const OUTSIDER = 7;
const SECRET = 'test-secret-not-real';

function setup() {
  const db = sqliteD1();
  const bot = createBot([basics, module]);
  const { core, api } = fakeCore({ ADMIN_CHAT_IDS: String(ADMIN) });
  const ctx: BotContext = { ...core, bot, env: { ...core.env, DB: db, SCOPE_CHECK_SECRET: SECRET } as Env };
  const as = (id: number, chat: 'private' | 'group' = 'private') => ({
    from: fakeUser({ id }), chat: { id: chat === 'private' ? id : -100, type: chat },
  });
  const say = async (text: string, id = ADMIN, chat: 'private' | 'group' = 'private') => {
    const before = api.sent().length;
    await handleMessage(bot.registry, fakeMessage(text, as(id, chat)), ctx);
    return api.sent().slice(before).map((p) => String(p.text)).join('\n');
  };
  const rows = <T>(sql: string, ...b: unknown[]) => db.sqlite.prepare(sql).all(...(b as never[])) as T[];
  return { db, bot, ctx, api, say, rows };
}

const signed = async (body: string, over: { ts?: number; sig?: string; secret?: string } = {}) => {
  const ts = over.ts ?? nowSec();
  const sig = over.sig ?? hex(await hmacSha256(over.secret ?? SECRET, `${ts}.${body}`));
  return new Request('https://bot.example/m/scope-command-center/check', {
    method: 'POST', body, headers: { 'x-scope-timestamp': String(ts), 'x-scope-signature': sig, 'cf-connecting-ip': '198.51.100.9' },
  });
};
const callCheck = async (t: ReturnType<typeof setup>, req: Request) =>
  checkRoute.handler(req, t.ctx.env, { waitUntil() {}, passThroughOnException() {} } as unknown as ExecutionContext, {});

test('empty scope: /check refuses and the refusal is audited', async () => {
  const t = setup();
  assert.match(await t.say('/check example.com'), /no-scope-configured/);
  await t.say('/engagement new Acme Q4');
  assert.match(await t.say('/check example.com'), /no-scope-configured/); // engagement open, scope still empty
  const log = t.rows<{ action: string; outcome: string; actor_id: number }>("SELECT action, outcome, actor_id FROM audit_log WHERE action = 'scope.check'");
  assert.equal(log.length, 2);
  assert.ok(log.every((r) => r.outcome === 'no-scope-configured' && r.actor_id === ADMIN));
});

test('in-scope, out-of-scope and excluded targets', async () => {
  const t = setup();
  await t.say('/engagement new Acme Q4');
  assert.match(await t.say('/scope add *.acme.test'), /Added|eklendi/i);
  await t.say('/scope add 203.0.113.0/24');
  await t.say('/scope exclude vpn.acme.test');
  assert.match(await t.say('/check app.acme.test'), /in-scope/);
  assert.match(await t.say('/check https://app.acme.test/login'), /in-scope/);
  assert.match(await t.say('/check 203.0.113.20'), /in-scope/);
  assert.match(await t.say('/check other.test'), /out-of-scope/);
  assert.match(await t.say('/check vpn.acme.test'), /out-of-scope/);
  assert.match(await t.say('/check 198.51.100.1'), /out-of-scope/);
  assert.match(await t.say('/check not a target'), /./); // invalid input is refused, not crashed
  const outcomes = t.rows<{ outcome: string }>("SELECT outcome FROM audit_log WHERE action = 'scope.check' ORDER BY id").map((r) => r.outcome);
  assert.deepEqual(outcomes, ['in-scope', 'in-scope', 'in-scope', 'out-of-scope', 'out-of-scope', 'out-of-scope', 'invalid']);
});

test('closing the engagement empties the scope again', async () => {
  const t = setup();
  await t.say('/engagement new Acme');
  await t.say('/scope add acme.test');
  assert.match(await t.say('/check acme.test'), /in-scope/);
  await t.say('/engagement close');
  assert.match(await t.say('/check acme.test'), /no-scope-configured/);
});

test('an unauthorised user can change nothing and read nothing', async () => {
  const t = setup();
  await t.say('/engagement new Acme');
  await t.say('/scope add acme.test');
  for (const cmd of ['/scope add evil.test', '/scope list', '/check acme.test', '/engagement close', '/milestone add 2026-12-30 x', '/roe set reporting hi', '/roe lock']) {
    assert.match(await t.say(cmd, OUTSIDER), /admins/i, cmd);
  }
  assert.equal(t.rows("SELECT 1 FROM scope_entries WHERE value = 'evil.test'").length, 0);
  assert.equal(t.rows("SELECT 1 FROM audit_log WHERE actor_id = ?", OUTSIDER).length, 0);
  const cb = fakeCallback('roe:lock', { from: fakeUser({ id: OUTSIDER }), message: fakeMessage('x', { chat: { id: OUTSIDER, type: 'private' } }) });
  await handleCallbackQuery(t.bot.registry, cb, t.ctx);
  assert.equal(t.rows<{ status: string }>('SELECT status FROM engagements')[0]?.status, 'active');
});

test('admin commands refuse group chats', async () => {
  const t = setup();
  assert.match(await t.say('/scope list', ADMIN, 'group'), /özel sohbet|private chat/i);
  assert.equal(t.rows('SELECT 1 FROM engagements').length, 0);
});

test('invalid, private and over-broad entries are rejected with 4xx-style user errors', async () => {
  const t = setup();
  await t.say('/engagement new Acme');
  for (const cmd of ['/scope add 10.0.0.0/8', '/scope add 0.0.0.0/0', '/scope add 192.168.1.0/24', '/scope add 127.0.0.1', '/scope add host.local', '/scope add 0x7f.1', '/scope add a_b.test', '/scope add http://u:p@x.test']) {
    await t.say(cmd);
    assert.equal(t.rows('SELECT 1 FROM scope_entries').length, 0, cmd);
  }
  await t.say('/scope add lab 192.168.56.0/24'); // own os-lab VMs: allowed with the explicit label
  assert.equal(t.rows("SELECT 1 FROM scope_entries WHERE label = 'lab'").length, 1);
  await t.say('/scope add lab 203.0.113.1'); // the lab label is not a loophole for public hosts
  assert.equal(t.rows('SELECT 1 FROM scope_entries').length, 1);
});

test('locking freezes scope and RoE until unlocked, and every step is audited', async () => {
  const t = setup();
  await t.say('/engagement new Acme');
  await t.say('/scope add acme.test');
  await t.say('/roe set in_scope acme.test only');
  assert.match(await t.say('/roe'), /acme\.test only/);
  await t.say('/roe lock');
  const lockCb = fakeCallback('roe:lock', { from: fakeUser({ id: ADMIN }), message: fakeMessage('x', { chat: { id: ADMIN, type: 'private' } }) });
  await handleCallbackQuery(t.bot.registry, lockCb, t.ctx);
  assert.equal(t.rows<{ status: string }>('SELECT status FROM engagements')[0]?.status, 'locked');
  await t.say('/scope add second.test');
  await t.say('/roe set reporting changed');
  assert.equal(t.rows('SELECT 1 FROM scope_entries').length, 1);
  assert.equal(t.rows("SELECT 1 FROM roe WHERE section = 'reporting'").length, 0);
  assert.match(await t.say('/check acme.test'), /in-scope/); // checks keep working while locked
  await t.say('/engagement unlock');
  await t.say('/scope add second.test');
  assert.equal(t.rows('SELECT 1 FROM scope_entries').length, 2);
  const actions = t.rows<{ action: string }>('SELECT action FROM audit_log ORDER BY id').map((r) => r.action);
  for (const a of ['engagement.new', 'scope.add', 'roe.set', 'roe.lock', 'engagement.unlock']) assert.ok(actions.includes(a), a);
});

test('milestones: add, list with buttons, done by command and by button', async () => {
  const t = setup();
  await t.say('/engagement new Acme');
  await t.say('/milestone add 2099-01-31 Kickoff');
  await t.say('/milestone add 2020-01-01 Old report');
  assert.match(await t.say('/milestone add 2026-02-30 bad'), /./);
  assert.equal(t.rows('SELECT 1 FROM milestones').length, 2);
  const list = await t.say('/milestone list');
  assert.match(list, /Kickoff/);
  assert.match(list, /❗.*Old report/);
  await t.say('/milestone done 1');
  const cb = fakeCallback('ms:done:2', { from: fakeUser({ id: ADMIN }), message: fakeMessage('x', { chat: { id: ADMIN, type: 'private' } }) });
  await handleCallbackQuery(t.bot.registry, cb, t.ctx);
  assert.deepEqual(t.rows<{ status: string }>('SELECT status FROM milestones ORDER BY id').map((r) => r.status), ['done', 'done']);
});

test('parseDue accepts real days only', () => {
  assert.equal(parseDue('2026-12-17'), Date.UTC(2026, 11, 17, 23, 59, 59) / 1000);
  for (const bad of ['2026-02-30', '2026-13-01', '17.12.2026', '', '2026-1-1']) assert.throws(() => parseDue(bad), /real day/);
});

test('signed API: closed without a secret, rejects bad or stale signatures, audits every verdict', async () => {
  const t = setup();
  await t.say('/engagement new Acme');
  await t.say('/scope add *.acme.test');
  const body = JSON.stringify({ target: 'app.acme.test' });

  const noSecret = { ...t, ctx: { ...t.ctx, env: { ...t.ctx.env, SCOPE_CHECK_SECRET: undefined } as Env } };
  assert.equal((await callCheck(noSecret, await signed(body))).status, 401);
  assert.equal((await callCheck(t, await signed(body, { sig: 'deadbeef' }))).status, 401);
  assert.equal((await callCheck(t, await signed(body, { secret: 'another-secret' }))).status, 401);
  assert.equal((await callCheck(t, await signed(body, { ts: nowSec() - 3600 }))).status, 401); // replay of an old request
  assert.equal(t.rows("SELECT 1 FROM audit_log WHERE actor_id = -1").length, 0); // unauthenticated calls write no audit rows

  const ok = await callCheck(t, await signed(body));
  assert.equal(ok.status, 200);
  assert.deepEqual(await ok.json(), { decision: 'in-scope', target: 'app.acme.test' });
  const out = await callCheck(t, await signed(JSON.stringify({ target: 'other.test' })));
  assert.equal(((await out.json()) as { decision: string }).decision, 'out-of-scope');

  for (const bad of ['{"target": 5}', '{"target": "10.0.0.0/8"}', '{"target": "bad host"}', 'not json']) {
    assert.equal((await callCheck(t, await signed(bad))).status, 400, bad);
  }
  const rows = t.rows<{ outcome: string }>("SELECT outcome FROM audit_log WHERE actor_id = -1 ORDER BY id").map((r) => r.outcome);
  assert.deepEqual(rows, ['in-scope', 'out-of-scope', 'invalid', 'invalid']); // 'not json' and a non-string target never reach the audit step
});

test('signed API with an empty scope answers no-scope-configured', async () => {
  const t = setup();
  const res = await callCheck(t, await signed(JSON.stringify({ target: 'acme.test' })));
  assert.equal(res.status, 200);
  assert.equal(((await res.json()) as { decision: string }).decision, 'no-scope-configured');
});

test('signed API is rate limited per source address', async () => {
  const t = setup();
  const body = JSON.stringify({ target: 'acme.test' });
  let last = 200;
  for (let i = 0; i < 62; i++) last = (await callCheck(t, await signed(body))).status;
  assert.equal(last, 429);
});

test('forget removes the user from every record and keeps the engagement', async () => {
  const t = setup();
  await t.say('/engagement new Acme');
  await t.say('/scope add acme.test');
  await t.say('/roe set reporting by email');
  await t.say('/milestone add 2099-01-01 Kickoff');
  await t.say('/check acme.test');
  await module.forget?.(t.db, ADMIN);
  for (const [tbl, col] of [['audit_log', 'actor_id'], ['scope_entries', 'added_by'], ['roe', 'updated_by'], ['milestones', 'created_by'], ['engagements', 'created_by']]) {
    assert.equal(t.rows(`SELECT 1 FROM ${tbl} WHERE ${col} = ?`, ADMIN).length, 0, tbl);
  }
  assert.equal(t.rows("SELECT 1 FROM counters WHERE key = ?", `scope:u:${ADMIN}`).length, 0);
  assert.equal(t.rows('SELECT 1 FROM scope_entries').length, 1);
  await module.forget?.(t.db, 999); // a user with no data must not throw
});

test('nightly cleanup deletes audit entries older than the retention window', async () => {
  const t = setup();
  const old = nowSec() - 181 * 86_400;
  t.db.sqlite.prepare("INSERT INTO audit_log (actor_id, action, outcome, created_at) VALUES (1, 'scope.check', 'ok', ?), (1, 'scope.check', 'ok', ?)").run(old, nowSec());
  const res = await module.cleanup?.(t.ctx);
  assert.deepEqual(res, { audit_log: 1 });
  assert.equal(t.rows('SELECT 1 FROM audit_log').length, 1);
});

test('daily digest: counts, overdue milestones, and delivery to ADMIN_CHAT_IDS only', async () => {
  const t = setup();
  await t.say('/engagement new Acme');
  await t.say('/scope add acme.test');
  await t.say('/milestone add 2020-01-01 Old report');
  await t.say('/check acme.test');
  await t.say('/check nope.test');
  const data = await digestData(t.db);
  assert.equal(data.overdue.length, 1);
  assert.deepEqual(data.checks, { 'in-scope': 1, 'out-of-scope': 1, 'no-scope-configured': 0 });
  assert.match(buildDigest(data), /GECİKTİ/);
  const before = t.api.sent().length;
  await sendDigest(t.ctx);
  const sent = t.api.sent().slice(before);
  assert.equal(sent.length, 1);
  assert.equal(sent[0]?.chat_id, ADMIN);
  assert.match(buildDigest({ engagement: null, open: [], overdue: [], scopeChanges: 0, checks: { 'in-scope': 0, 'out-of-scope': 0, 'no-scope-configured': 0 } }), /reddedilir/);
});
