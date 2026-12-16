import { test } from 'node:test';
import assert from 'node:assert/strict';
import '../../../../workers-engine-tgcloud/testing/register.mjs';

const { decide, isPrivateTarget, parseTarget, validateEntry } = await import('../tgcloud/lib/scope.js');

const entry = (value, over = {}) => ({ ...parseTarget(value, { allowWildcard: true }), mode: 'allow', label: 'public', ...over });
const verdict = (entries, raw) => decide(entries, parseTarget(raw)).decision;

test('empty scope refuses every target (fail closed)', () => {
  assert.equal(verdict([], 'example.com'), 'no-scope-configured');
  assert.equal(verdict([], '203.0.113.7'), 'no-scope-configured');
  assert.equal(verdict([entry('example.com', { mode: 'deny' })], 'other.org'), 'no-scope-configured');
});

test('domain entries: exact host, wildcard subdomains, nothing else', () => {
  const scope = [entry('example.com'), entry('*.apps.example.org')];
  assert.equal(verdict(scope, 'example.com'), 'in-scope');
  assert.equal(verdict(scope, 'https://Example.com:8443/login?x=1'), 'in-scope');
  assert.equal(verdict(scope, 'www.example.com'), 'out-of-scope');
  assert.equal(verdict(scope, 'a.b.apps.example.org'), 'in-scope');
  assert.equal(verdict(scope, 'apps.example.org'), 'out-of-scope');
  assert.equal(verdict(scope, 'evilexample.com'), 'out-of-scope');
  assert.equal(verdict(scope, 'example.com.evil.net'), 'out-of-scope');
});

test('CIDR entries and deny precedence', () => {
  const scope = [entry('203.0.113.0/24'), entry('203.0.113.10', { mode: 'deny' })];
  assert.equal(verdict(scope, '203.0.113.200'), 'in-scope');
  assert.equal(verdict(scope, '203.0.113.64/26'), 'in-scope');
  assert.equal(verdict(scope, '203.0.113.0/23'), 'out-of-scope');
  assert.equal(verdict(scope, '203.0.113.10'), 'out-of-scope');
  assert.equal(verdict(scope, 'example.com'), 'out-of-scope'); // no DNS: a name never matches an address
});

test('parseTarget rejects ambiguous or hostile input', () => {
  for (const bad of [
    '', '   ', 'localhost', 'singlelabel', '3221225985', '0x7f.0.0.1', '010.0.0.1', '1.2.3', '256.1.1.1',
    'ftp://example.com', 'http://user:pw@example.com', 'http://example.com:99x', 'exa mple.com', 'example..com',
    '-a.example.com', '<script>.example.com', "a.example.com'; DROP TABLE x;--", '10.0.0.0/33', 'a'.repeat(400) + '.com',
  ]) {
    assert.throws(() => parseTarget(bad), undefined, `should reject ${JSON.stringify(bad)}`);
  }
  assert.throws(() => parseTarget('*.example.com'), /Wildcards/);
});

test('parseTarget refuses CIDRs too broad and canonicalises the rest', () => {
  assert.throws(() => parseTarget('10.0.0.0/8'), /too broad/);
  assert.throws(() => parseTarget('0.0.0.0/0'), /too broad/);
  assert.throws(() => parseTarget('2001:db8::/32'), /too broad/);
  assert.equal(parseTarget('203.0.113.77/24').value, '203.0.113.0/24');
  assert.equal(parseTarget('http://[2001:db8::1]:8080/x').value, '2001:db8:0:0:0:0:0:1');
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
    assert.doesNotMatch(t.value, /:/, wrapped); // canonical IPv4, not an IPv6 spelling
    assert.equal(isPrivateTarget(t), true, wrapped);
    assert.throws(() => validateEntry(t, 'public'), /lab/, wrapped);
  }
  assert.equal(parseTarget('::ffff:203.0.113.7').value, '203.0.113.7'); // a public one becomes the plain IPv4 address
  assert.equal(parseTarget('::ffff:10.0.0.0/120').value, '10.0.0.0/24');
  assert.throws(() => parseTarget('::ffff:0:0/96'), /too broad/);
  assert.equal(isPrivateTarget(parseTarget('::ffff:10.0.0.0/120')), true);
});

test('a URL with a port above 65535 is not a target', () => {
  for (const bad of ['https://app.example.com:99999', 'http://app.example.com:65536/x', 'https://[2001:db8::1]:70000/']) assert.throws(() => parseTarget(bad), /Invalid URL/, bad);
  assert.equal(parseTarget('https://app.example.com:65535/x').value, 'app.example.com');
  assert.equal(parseTarget('https://app.example.com:8443').value, 'app.example.com');
});
