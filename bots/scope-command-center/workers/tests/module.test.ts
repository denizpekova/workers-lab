import { test } from 'node:test';
import assert from 'node:assert/strict';
import { basics, createBot, handleCallbackQuery, handleMessage, hex, hmacSha256, nowSec, type BotContext, type Env } from '@workers-lab/engine';
import { fakeCallback, fakeCore, fakeMessage, fakeUser } from '../../../../workers-engine/tests/fixtures/telegram';
import module, { buildDigest, checkRoute, parseDue, sendDigest } from '../module';
import { addEntry, digestData, setRoe } from '../store';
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
  const eid = t.rows<{ id: number }>('SELECT id FROM engagements')[0]!.id;
  const lockCb = fakeCallback(`roe:lock:${eid}`, { from: fakeUser({ id: ADMIN }), message: fakeMessage('x', { chat: { id: ADMIN, type: 'private' } }) });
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
  assert.deepEqual(rows, ['in-scope', 'out-of-scope', 'invalid', 'invalid', 'invalid', 'invalid']); // a verified call is audited even when its body is refused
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

test('signed API: a rejected signature writes no D1 row, so it cannot burn the limiter or the write quota', async () => {
  const t = setup();
  const body = JSON.stringify({ target: 'acme.test' });
  for (let i = 0; i < 30; i++) await callCheck(t, await signed(body, { sig: 'deadbeef' }));
  assert.equal(t.rows('SELECT 1 FROM counters').length, 0);
  assert.equal(t.rows('SELECT 1 FROM locks').length, 0);
});

test('signed API: a signed request cannot be replayed inside the freshness window', async () => {
  const t = setup();
  const body = JSON.stringify({ target: 'acme.test' });
  const ts = nowSec();
  assert.equal((await callCheck(t, await signed(body, { ts }))).status, 200);
  assert.equal((await callCheck(t, await signed(body, { ts }))).status, 409); // byte-for-byte the same signed request
  assert.equal(t.rows("SELECT 1 FROM audit_log WHERE actor_id = -1").length, 1); // the replay was not audited as a second check
});

test('a rejected target is logged as refused, never with its credentials', async () => {
  const t = setup();
  await t.say('/engagement new Acme');
  await t.say('/check https://admin:hunter2@acme.test/');
  await t.say('/scope add https://admin:hunter2@acme.test/');
  const log = t.rows<{ target: string; outcome: string }>('SELECT target, outcome FROM audit_log ORDER BY id');
  assert.ok(log.some((r) => r.outcome === 'invalid'));
  assert.ok(log.every((r) => !/hunter2|admin:/.test(String(r.target))));
});

test('a stale lock button cannot lock a newer engagement', async () => {
  const t = setup();
  await t.say('/engagement new First');
  const oldId = t.rows<{ id: number }>('SELECT id FROM engagements')[0]!.id;
  await t.say('/engagement close');
  await t.say('/engagement new Second');
  const press = (data: string) => handleCallbackQuery(t.bot.registry, fakeCallback(data, { from: fakeUser({ id: ADMIN }), message: fakeMessage('x', { chat: { id: ADMIN, type: 'private' } }) }), t.ctx);
  await press(`roe:lock:${oldId}`);
  assert.equal(t.rows<{ status: string }>("SELECT status FROM engagements WHERE name = 'Second'")[0]?.status, 'active');
});

test('a change refused because the engagement is locked leaves no change and is audited as refused', async () => {
  const t = setup();
  await t.say('/engagement new Acme');
  const id = t.rows<{ id: number }>('SELECT id FROM engagements')[0]!.id;
  t.db.sqlite.prepare("UPDATE engagements SET status = 'locked' WHERE id = ?").run(id);
  // the store re-checks inside the write, even when the caller's earlier read still saw it active
  assert.equal(await addEntry(t.db, id, { kind: 'domain', value: 'late.test', wildcard: false }, 'allow', 'public', ADMIN, 'scope.add'), 'locked');
  assert.equal(await setRoe(t.db, id, 'reporting', 'late', ADMIN), 'locked');
  assert.equal(t.rows('SELECT 1 FROM scope_entries').length, 0);
  assert.equal(t.rows('SELECT 1 FROM roe').length, 0);
  const outcomes = t.rows<{ outcome: string }>("SELECT outcome FROM audit_log WHERE action IN ('scope.add', 'roe.set')").map((r) => r.outcome);
  assert.deepEqual(outcomes, ['refused-locked', 'refused-locked']);
});

test('a mutation and its audit row commit together: if the audit insert fails, the change is rolled back', async () => {
  const t = setup();
  await t.say('/engagement new Acme');
  t.db.sqlite.exec("CREATE TRIGGER no_audit BEFORE INSERT ON audit_log WHEN NEW.action = 'scope.add' BEGIN SELECT RAISE(ABORT, 'audit down'); END");
  await t.say('/scope add acme.test').catch(() => undefined);
  assert.equal(t.rows('SELECT 1 FROM scope_entries').length, 0);
});

test('milestones past the first page stay reachable, and the digest counts all of them', async () => {
  const t = setup();
  await t.say('/engagement new Acme');
  const eid = t.rows<{ id: number }>('SELECT id FROM engagements')[0]!.id;
  const ins = t.db.sqlite.prepare("INSERT INTO milestones (engagement_id, title, due_at, created_by, created_at) VALUES (?, ?, ?, 1, 1)");
  for (let i = 1; i <= 25; i++) ins.run(eid, `Task ${i}`, 4_000_000_000 + i);
  assert.match(await t.say('/milestone list'), /1\/2/);
  assert.match(await t.say('/milestone list 2'), /Task 25/);
  const data = await digestData(t.db);
  assert.equal(data.openCount, 25);
  assert.equal(data.open.length, 20);
});

test('long RoE text is sent as several messages, each under the Telegram limit', async () => {
  const t = setup();
  await t.say('/engagement new Acme');
  for (const s of ['in_scope', 'out_of_scope', 'reporting']) await t.say(`/roe set ${s} ${'x'.repeat(1400)}`);
  const before = t.api.sent().length;
  await t.say('/roe');
  const parts = t.api.sent().slice(before);
  assert.ok(parts.length >= 3);
  assert.ok(parts.every((p) => String(p.text).length < 4096));
});

test('a digest send is retried after a transient failure but not after a permanent one', async () => {
  const t = setup();
  let calls = 0;
  const flaky = { ...t.ctx, api: { ...t.ctx.api, sendMessage: async () => { if (++calls < 3) throw new Error('502 Bad Gateway'); return {}; } } } as unknown as typeof t.ctx;
  await sendDigest(flaky, 1);
  assert.equal(calls, 3);
  calls = 0;
  const blocked = { ...t.ctx, api: { ...t.ctx.api, sendMessage: async () => { calls++; throw new Error('403 Forbidden: bot was blocked by the user'); } } } as unknown as typeof t.ctx;
  await sendDigest(blocked, 1);
  assert.equal(calls, 1);
});

test('/forget waits for a running command of the same user instead of racing it', async () => {
  const t = setup();
  await t.say('/engagement new Acme');
  t.db.sqlite.prepare("INSERT INTO locks (key, until) VALUES (?, ?)").run(`scope:run:${ADMIN}`, nowSec() + 20);
  await assert.rejects(() => module.forget!(t.db, ADMIN), /still running/);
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
  assert.deepEqual(res, { audit_log: 1, scope_counters: 0 });
  assert.equal(t.rows('SELECT 1 FROM audit_log').length, 1);
});

test('nightly cleanup sweeps the 60-second limiter counters in their own unit, and keeps the daily budget', async () => {
  const t = setup();
  const minute = Math.floor(nowSec() / 60);
  t.db.sqlite.prepare("INSERT INTO counters (key, win, hits) VALUES ('scope:ip:1.2.3.4', ?, 5), ('scope:u:9', ?, 5), ('scope:u:9', ?, 5), ('scope:api:day', ?, 5)")
    .run(minute - 500, minute - 400, minute, Math.floor(nowSec() / 86_400));
  const res = await module.cleanup?.(t.ctx);
  assert.deepEqual(res, { audit_log: 0, scope_counters: 2 });
  assert.equal(t.rows('SELECT 1 FROM counters').length, 2);
});

test('daily digest: counts, overdue milestones, and delivery to ADMIN_CHAT_IDS only', async () => {
  const t = setup();
  await t.say('/engagement new Acme');
  await t.say('/scope add acme.test');
  await t.say('/milestone add 2020-01-01 Old report');
  await t.say('/check acme.test');
  await t.say('/check nope.test');
  const data = await digestData(t.db);
  assert.equal(data.overdueCount, 1);
  assert.equal(data.openCount, 1);
  assert.deepEqual(data.checks, { 'in-scope': 1, 'out-of-scope': 1, 'no-scope-configured': 0 });
  assert.match(buildDigest(data), /GECİKTİ/);
  const before = t.api.sent().length;
  await sendDigest(t.ctx);
  const sent = t.api.sent().slice(before);
  assert.equal(sent.length, 1);
  assert.equal(sent[0]?.chat_id, ADMIN);
  assert.match(buildDigest({ engagement: null, open: [], openCount: 0, overdueCount: 0, scopeChanges: 0, checks: { 'in-scope': 0, 'out-of-scope': 0, 'no-scope-configured': 0 } }), /reddedilir/);
});
