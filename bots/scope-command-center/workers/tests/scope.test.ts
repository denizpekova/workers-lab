import { test } from 'node:test';
import assert from 'node:assert/strict';
import { decide, isPrivateTarget, parseTarget, validateEntry, type ScopeEntry } from '../scope';

const entry = (value: string, over: Partial<ScopeEntry> = {}): ScopeEntry => {
  const t = parseTarget(value, { allowWildcard: true });
  return { ...t, mode: 'allow', label: 'public', ...over };
};
const verdict = (entries: ScopeEntry[], raw: string) => decide(entries, parseTarget(raw)).decision;

test('empty scope refuses every target (fail closed)', () => {
  assert.equal(verdict([], 'example.com'), 'no-scope-configured');
  assert.equal(verdict([], '203.0.113.7'), 'no-scope-configured');
  // a deny entry alone does not open the scope
  assert.equal(verdict([entry('example.com', { mode: 'deny' })], 'other.org'), 'no-scope-configured');
});

test('domain entries: exact host, wildcard subdomains, nothing else', () => {
  const scope = [entry('example.com'), entry('*.apps.example.org')];
  assert.equal(verdict(scope, 'example.com'), 'in-scope');
  assert.equal(verdict(scope, 'https://Example.com:8443/login?x=1'), 'in-scope');
  assert.equal(verdict(scope, 'www.example.com'), 'out-of-scope'); // exact entry does not cover subdomains
  assert.equal(verdict(scope, 'a.b.apps.example.org'), 'in-scope');
  assert.equal(verdict(scope, 'apps.example.org'), 'out-of-scope'); // wildcard does not cover the apex
  assert.equal(verdict(scope, 'evilexample.com'), 'out-of-scope');
  assert.equal(verdict(scope, 'example.com.evil.net'), 'out-of-scope');
});

test('CIDR entries: contained IPs and sub-ranges only', () => {
  const scope = [entry('203.0.113.0/24')];
  assert.equal(verdict(scope, '203.0.113.200'), 'in-scope');
  assert.equal(verdict(scope, '203.0.113.64/26'), 'in-scope');
  assert.equal(verdict(scope, '203.0.112.255'), 'out-of-scope');
  assert.equal(verdict(scope, '203.0.113.0/23'), 'out-of-scope'); // wider than the entry
  assert.equal(verdict(scope, 'example.com'), 'out-of-scope'); // no DNS: a name never matches an address
});

test('a deny entry beats an allow entry', () => {
  const scope = [entry('203.0.113.0/24'), entry('203.0.113.10', { mode: 'deny' }), entry('*.example.com'), entry('vpn.example.com', { mode: 'deny' })];
  assert.equal(verdict(scope, '203.0.113.10'), 'out-of-scope');
  assert.equal(verdict(scope, '203.0.113.11'), 'in-scope');
  assert.equal(verdict(scope, 'vpn.example.com'), 'out-of-scope');
  assert.equal(verdict(scope, 'app.example.com'), 'in-scope');
});

test('parseTarget rejects ambiguous or hostile input', () => {
  for (const bad of [
    '', '   ', 'localhost', 'singlelabel', '3221225985', '0x7f.0.0.1', '010.0.0.1', '1.2.3', '256.1.1.1',
    'ftp://example.com', 'http://user:pw@example.com', 'exa mple.com', 'example..com', '-a.example.com',
    '<script>.example.com', "a.example.com'; DROP TABLE x;--", 'example.com/16/1', '10.0.0.0/33', 'a'.repeat(400) + '.com',
  ]) {
    assert.throws(() => parseTarget(bad), /./, `should reject ${JSON.stringify(bad)}`);
  }
  assert.throws(() => parseTarget('*.example.com'), /Wildcards/); // only scope entries may be wildcards
});

test('parseTarget refuses CIDRs too broad to be an engagement scope', () => {
  assert.throws(() => parseTarget('10.0.0.0/8'), /too broad/);
  assert.throws(() => parseTarget('0.0.0.0/0'), /too broad/);
  assert.throws(() => parseTarget('2001:db8::/32'), /too broad/);
  assert.equal(parseTarget('203.0.113.77/24').value, '203.0.113.0/24'); // canonical network address
});

test('private and lab space needs the explicit lab label, and only that', () => {
  for (const raw of ['127.0.0.1', '10.1.2.3', '192.168.56.0/24', '172.16.5.5', '169.254.1.1', 'host.local', 'db.internal', '::1']) {
    const t = parseTarget(raw);
    assert.equal(isPrivateTarget(t), true, raw);
    assert.throws(() => validateEntry(t, 'public'), /lab/);
    validateEntry(t, 'lab'); // must not throw
  }
  const pub = parseTarget('203.0.113.9');
  assert.equal(isPrivateTarget(pub), false);
  assert.throws(() => validateEntry(pub, 'lab'), /private/);
  validateEntry(pub, 'public'); // must not throw
});

test('an IPv6 address that wraps a private IPv4 one is judged as that IPv4 address', () => {
  for (const wrapped of ['::ffff:10.0.0.1', '::ffff:a00:1', '::10.0.0.1', '64:ff9b::192.168.1.1']) {
    const t = parseTarget(wrapped);
    assert.equal(t.kind, 'ip', wrapped);
    assert.ok(!t.value.includes(':'), wrapped);
    assert.equal(isPrivateTarget(t), true, wrapped);
    assert.throws(() => validateEntry(t, 'public'), /lab/, wrapped);
  }
  assert.equal(parseTarget('::ffff:203.0.113.7').value, '203.0.113.7');
  assert.equal(parseTarget('::ffff:10.0.0.0/120').value, '10.0.0.0/24');
  assert.throws(() => parseTarget('::ffff:0:0/96'), /too broad/);
});

test('a URL with a port above 65535 is not a target', () => {
  for (const bad of ['https://app.example.com:99999', 'http://app.example.com:65536/x']) assert.throws(() => parseTarget(bad), /Invalid URL/, bad);
});
