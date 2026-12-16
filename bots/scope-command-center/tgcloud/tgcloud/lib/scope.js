/**
 * Pure scope logic, the twin of workers/scope.ts: parse a target, decide whether it is in scope.
 * No network, no DNS, no database: this bot only gives a verdict, it never touches a target.
 * Written without `URL` and `TextEncoder` (Telegram Serverless documents neither).
 */
import { UserError } from './engine/validate.js';

const MAX_INPUT = 300;
/** too broad to be a real engagement scope: a /8 would silently authorise a whole provider */
const MIN_V4_PREFIX = 16;
const MIN_V6_PREFIX = 48;

const LABEL = '[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?';
const DOMAIN_RE = new RegExp(`^(?=.{1,253}$)${LABEL}(?:\\.${LABEL})+$`);
const STRICT_QUAD = /^(?:0|[1-9]\d{0,2})(?:\.(?:0|[1-9]\d{0,2})){3}$/;

const PRIVATE_CIDRS = [
  '0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16', '172.16.0.0/12',
  '192.168.0.0/16', '::/128', '::1/128', 'fc00::/7', 'fe80::/10',
];

const bad = (msg) => new UserError(msg);

// ---- IP parsing (BigInt, no dependencies) ---------------------------------------------------------

function v4(ip) {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  let n = 0n;
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p) || Number(p) > 255) return null;
    n = (n << 8n) | BigInt(Number(p));
  }
  return n;
}

function v6(ip) {
  let s = ip.toLowerCase();
  if (s.includes('.')) {
    const at = s.lastIndexOf(':');
    const tail = v4(s.slice(at + 1));
    if (tail === null) return null;
    s = `${s.slice(0, at + 1)}${(tail >> 16n).toString(16)}:${(tail & 0xffffn).toString(16)}`;
  }
  const halves = s.split('::');
  if (halves.length > 2) return null;
  const groups = (x) => (x ? x.split(':') : []);
  const head = groups(halves[0]);
  const tail = halves.length === 2 ? groups(halves[1]) : [];
  const missing = 8 - head.length - tail.length;
  if (halves.length === 1 ? head.length !== 8 : missing < 1) return null;
  const all = [...head, ...Array(halves.length === 2 ? missing : 0).fill('0'), ...tail];
  let n = 0n;
  for (const g of all) {
    if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
    n = (n << 16n) | BigInt(`0x${g}`);
  }
  return n;
}

export function parseIp(ip) {
  const a = v4(ip);
  if (a !== null) return { v: 4, n: a };
  const b = v6(ip.replace(/^\[|\]$/g, ''));
  return b === null ? null : { v: 6, n: b };
}

function cidrRange(base, v, len) {
  const bits = v === 4 ? 32 : 128;
  const host = BigInt(bits - len);
  const start = (base >> host) << host;
  return { v, start, end: start | ((1n << host) - 1n) };
}

function ipToString(n, v) {
  if (v === 4) return [24n, 16n, 8n, 0n].map((s) => String((n >> s) & 255n)).join('.');
  const groups = [];
  for (let i = 7n; i >= 0n; i--) groups.push(((n >> (i * 16n)) & 0xffffn).toString(16));
  return groups.join(':');
}

const NAT64 = 0x0064ff9bn << 64n;

/**
 * An IPv6 address that only wraps an IPv4 one (`::ffff:a.b.c.d`, the deprecated `::a.b.c.d`, NAT64 `64:ff9b::a.b.c.d`)
 * is judged as that IPv4 address, so `::ffff:10.0.0.1` can never pass as public space.
 */
function embeddedV4(n) {
  const high = n >> 32n;
  const low = n & 0xffffffffn;
  if (high === 0xffffn || high === NAT64 || (high === 0n && n > 1n)) return low;
  return null;
}

function splitCidr(text) {
  const [base = '', lenText = '', ...rest] = text.split('/');
  if (rest.length || !/^\d{1,3}$/.test(lenText)) throw bad('Invalid CIDR.');
  if (/^[\d.]+$/.test(base) && !STRICT_QUAD.test(base)) throw bad('Invalid IPv4 address.');
  const ip = parseIp(base);
  const len = Number(lenText);
  if (!ip || len > (ip.v === 4 ? 32 : 128)) throw bad('Invalid CIDR.');
  if (ip.v === 6) {
    const low = embeddedV4(ip.n);
    if (low !== null) {
      if (len < 96 + MIN_V4_PREFIX) throw bad('CIDR too broad (IPv4-mapped).');
      return { ip: { v: 4, n: low }, len: len - 96 };
    }
  }
  return { ip, len };
}

function rangeOf(t) {
  if (t.kind === 'domain') return null;
  if (t.kind === 'ip') {
    const ip = parseIp(t.value);
    return ip ? { v: ip.v, start: ip.n, end: ip.n } : null;
  }
  const { ip, len } = splitCidr(t.value);
  return cidrRange(ip.n, ip.v, len);
}

// ---- URL -> host, without the URL class ------------------------------------------------------------

/** An empty port is fine; a number must be 0-65535, like the Workers `URL` parser enforces. */
const validPort = (p) => p === '' || Number(p) <= 65535;

function hostOfUrl(text) {
  const m = /^([a-z][a-z0-9+.-]*):\/\/([^/?#]*)/i.exec(text);
  if (!m) throw bad('Invalid URL.');
  const scheme = m[1].toLowerCase();
  const authority = m[2];
  if ((scheme !== 'http' && scheme !== 'https') || !authority || authority.includes('@')) throw bad('Invalid URL.');
  if (authority.startsWith('[')) {
    const end = authority.indexOf(']');
    if (end < 0 || !/^(:\d{1,5})?$/.test(authority.slice(end + 1)) || !validPort(authority.slice(end + 2))) throw bad('Invalid URL.');
    return authority.slice(1, end);
  }
  const colon = authority.lastIndexOf(':');
  if (colon >= 0) {
    if (!/^\d{1,5}$/.test(authority.slice(colon + 1)) || !validPort(authority.slice(colon + 1))) throw bad('Invalid URL.');
    return authority.slice(0, colon);
  }
  return authority;
}

/**
 * User input (a host, an IP, a CIDR or an http(s) URL) -> one canonical `{ kind, value, wildcard }`, or a UserError.
 * Rejects anything ambiguous: octal/hex/decimal IP spellings, credentials in URLs, other schemes, single labels.
 */
export function parseTarget(raw, { allowWildcard = false } = {}) {
  let text = String(raw ?? '').trim();
  if (!text || text.length > MAX_INPUT || /[\s\u0000-\u001f<>"'`\\]/.test(text)) throw bad('Invalid target.');

  if (text.includes('://')) text = hostOfUrl(text);
  text = text.toLowerCase().replace(/\.$/, '');

  if (text.includes('/')) {
    const { ip, len } = splitCidr(text);
    const min = ip.v === 4 ? MIN_V4_PREFIX : MIN_V6_PREFIX;
    if (len < min) throw bad(`CIDR too broad (minimum /${min}).`);
    const r = cidrRange(ip.n, ip.v, len);
    return { kind: 'cidr', value: `${ipToString(r.start, ip.v)}/${len}`, wildcard: false };
  }
  if (/^[\d.]+$/.test(text)) {
    if (!STRICT_QUAD.test(text)) throw bad('Invalid IPv4 address.');
    const ip = parseIp(text);
    if (!ip) throw bad('Invalid IPv4 address.');
    return { kind: 'ip', value: ipToString(ip.n, 4), wildcard: false };
  }
  if (text.includes(':')) {
    const ip = parseIp(text);
    if (!ip || ip.v !== 6) throw bad('Invalid IPv6 address.');
    const low = embeddedV4(ip.n);
    if (low !== null) return { kind: 'ip', value: ipToString(low, 4), wildcard: false };
    return { kind: 'ip', value: ipToString(ip.n, 6), wildcard: false };
  }

  let wildcard = false;
  if (text.startsWith('*.')) {
    if (!allowWildcard) throw bad('Wildcards are only allowed in scope entries.');
    wildcard = true;
    text = text.slice(2);
  }
  if (!DOMAIN_RE.test(text) || /^\d+$/.test(text.split('.').pop() ?? '')) throw bad('Invalid domain.');
  return { kind: 'domain', value: text, wildcard };
}

// ---- private space and the lab label ---------------------------------------------------------------

/** True for loopback / private / link-local / CGNAT space and for names that never leave a private network. */
export function isPrivateTarget(t) {
  if (t.kind === 'domain') {
    return t.value === 'localhost' || /\.(localhost|local|internal|lan|home|corp)$/.test(t.value) || !t.value.includes('.');
  }
  const r = rangeOf(t);
  if (!r) return true;
  // a range that overlaps private space at all counts as private
  return PRIVATE_CIDRS.some((p) => {
    const [base, l] = p.split('/');
    const ip = parseIp(base);
    if (!ip || ip.v !== r.v) return false;
    const pr = cidrRange(ip.n, ip.v, Number(l));
    return pr.start <= r.end && pr.end >= r.start;
  });
}

/** Private / lab space needs the explicit `lab` label (own os-lab VMs only); `lab` is refused for public hosts. */
export function validateEntry(t, label) {
  const priv = isPrivateTarget(t);
  if (priv && label !== 'lab') throw bad('Private or local targets need the explicit "lab" label.');
  if (!priv && label === 'lab') throw bad('The "lab" label is only for private lab ranges.');
}

// ---- the decision ------------------------------------------------------------------------------------

function matches(entry, t) {
  if (entry.kind === 'domain') {
    if (t.kind !== 'domain') return false;
    if (t.wildcard) return entry.wildcard && entry.value === t.value;
    if (entry.wildcard) return t.value.endsWith(`.${entry.value}`);
    return t.value === entry.value;
  }
  if (t.kind === 'domain') return false; // no DNS here: a name is never matched to an address
  const er = rangeOf(entry);
  const tr = rangeOf(t);
  return !!er && !!tr && er.v === tr.v && tr.start >= er.start && tr.end <= er.end;
}

/**
 * The verdict for one target. Fail closed:
 * - no allow entry at all -> `no-scope-configured` (everything is refused)
 * - a covering deny entry wins over any allow entry
 * - only a covering allow entry gives `in-scope`; anything else is `out-of-scope`
 */
export function decide(entries, target) {
  if (!entries.some((e) => e.mode === 'allow')) {
    return { decision: 'no-scope-configured', reason: 'No scope is configured; every target is refused.' };
  }
  if (entries.some((e) => e.mode === 'deny' && matches(e, target))) {
    return { decision: 'out-of-scope', reason: 'Target is explicitly excluded.' };
  }
  if (entries.some((e) => e.mode === 'allow' && matches(e, target))) {
    return { decision: 'in-scope', reason: 'Target is covered by the scope.' };
  }
  return { decision: 'out-of-scope', reason: 'Target is not covered by the scope.' };
}

export const formatEntry = (e) => (e.wildcard ? `*.${e.value}` : e.value);
