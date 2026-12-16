/**
 * Pure scope logic: parsing a target and deciding whether it is in scope. No network, no DNS, no database:
 * this bot only gives a verdict, it never touches a target (MYO062 rule 2).
 */
import { inAnyCidr, isPublicTarget, parseIp, PRIVATE_CIDRS, UserError } from '@workers-lab/engine';

export type TargetKind = 'domain' | 'ip' | 'cidr';
export type Decision = 'in-scope' | 'out-of-scope' | 'no-scope-configured';

export interface Target {
  kind: TargetKind;
  /** lower-case host, canonical IP, or `base/len` */
  value: string;
  /** a `*.example.com` style entry */
  wildcard: boolean;
}

export interface ScopeEntry extends Target {
  mode: 'allow' | 'deny';
  label: 'public' | 'lab';
}

export interface Verdict {
  decision: Decision;
  reason: string;
  /** the entry that decided, if any */
  matched?: ScopeEntry;
}

const MAX_INPUT = 300;
/** too broad to be a real engagement scope: a /8 would silently authorise a whole provider */
const MIN_V4_PREFIX = 16;
const MIN_V6_PREFIX = 48;

const LABEL = '[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?';
const DOMAIN_RE = new RegExp(`^(?=.{1,253}$)${LABEL}(?:\\.${LABEL})+$`);
const STRICT_QUAD = /^(?:0|[1-9]\d{0,2})(?:\.(?:0|[1-9]\d{0,2})){3}$/;

const bad = (msg: string) => new UserError(msg, { code: 'BAD_TARGET' });

interface Range { v: 4 | 6; start: bigint; end: bigint }

function cidrRange(base: bigint, v: 4 | 6, len: number): Range {
  const bits = v === 4 ? 32 : 128;
  const host = BigInt(bits - len);
  const start = (base >> host) << host;
  return { v, start, end: start | ((1n << host) - 1n) };
}

const NAT64 = 0x0064ff9bn << 64n;

/**
 * An IPv6 address that only wraps an IPv4 one (`::ffff:a.b.c.d`, the deprecated `::a.b.c.d`, NAT64 `64:ff9b::a.b.c.d`)
 * is judged as that IPv4 address, so `::ffff:10.0.0.1` can never pass as public space.
 */
function embeddedV4(n: bigint): bigint | null {
  const high = n >> 32n;
  const low = n & 0xffffffffn;
  if (high === 0xffffn || high === NAT64 || (high === 0n && n > 1n)) return low;
  return null;
}

function splitCidr(text: string): { ip: NonNullable<ReturnType<typeof parseIp>>; len: number } {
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
      return { ip: { v: 4, n: low } as typeof ip, len: len - 96 };
    }
  }
  return { ip, len };
}

const rangeOfTarget = (t: Target): Range | null => {
  if (t.kind === 'domain') return null;
  if (t.kind === 'ip') {
    const ip = parseIp(t.value);
    return ip ? { v: ip.v, start: ip.n, end: ip.n } : null;
  }
  const { ip, len } = splitCidr(t.value);
  return cidrRange(ip.n, ip.v, len);
};

/**
 * Turns user input (a host, an IP, a CIDR or an http(s) URL) into one canonical target, or throws a UserError.
 * Rejects anything ambiguous: octal/hex/decimal IP spellings, credentials in URLs, other schemes, single labels.
 */
export function parseTarget(raw: string, opts: { allowWildcard?: boolean } = {}): Target {
  let text = String(raw ?? '').trim();
  if (!text || text.length > MAX_INPUT || /[\s\u0000-\u001f<>"'`\\]/.test(text)) throw bad('Invalid target.');

  if (text.includes('://')) {
    let u: URL;
    try { u = new URL(text); } catch { throw bad('Invalid URL.'); }
    if ((u.protocol !== 'http:' && u.protocol !== 'https:') || u.username || u.password) throw bad('Invalid URL.');
    text = u.hostname.replace(/^\[|\]$/g, '');
  }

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
    if (!opts.allowWildcard) throw bad('Wildcards are only allowed in scope entries.');
    wildcard = true;
    text = text.slice(2);
  }
  if (!DOMAIN_RE.test(text) || /^\d+$/.test(text.split('.').pop() ?? '')) throw bad('Invalid domain.');
  return { kind: 'domain', value: text, wildcard };
}

function ipToString(n: bigint, v: 4 | 6): string {
  if (v === 4) return [24n, 16n, 8n, 0n].map((s) => String((n >> s) & 255n)).join('.');
  const groups: string[] = [];
  for (let i = 7n; i >= 0n; i--) groups.push(((n >> (i * 16n)) & 0xffffn).toString(16));
  return groups.join(':');
}

/** True for loopback / private / link-local / CGNAT space and for names Workers must never resolve (`.local`, `.internal`, ...). */
export function isPrivateTarget(t: Target): boolean {
  if (t.kind === 'domain') return !isPublicTarget(`https://${t.value}`);
  const r = rangeOfTarget(t);
  if (!r) return true;
  // a CIDR that overlaps private space at all is treated as private
  const first = ipToString(r.start, r.v);
  const last = ipToString(r.end, r.v);
  if (inAnyCidr(first, PRIVATE_CIDRS) || inAnyCidr(last, PRIVATE_CIDRS)) return true;
  return PRIVATE_CIDRS.some((p) => {
    const [base = '', l = ''] = p.split('/');
    const ip = parseIp(base);
    if (!ip || ip.v !== r.v) return false;
    const pr = cidrRange(ip.n, ip.v, Number(l));
    return pr.start >= r.start && pr.start <= r.end;
  });
}

/**
 * Validates a new scope entry. Private / lab space needs the explicit `lab` label (own os-lab VMs only);
 * a public-labelled entry may never be private space.
 */
export function validateEntry(t: Target, label: 'public' | 'lab'): void {
  const priv = isPrivateTarget(t);
  if (priv && label !== 'lab') throw bad('Private or local targets need the explicit "lab" label.');
  if (!priv && label === 'lab') throw bad('The "lab" label is only for private lab ranges.');
}

function matches(entry: ScopeEntry, t: Target): boolean {
  if (entry.kind === 'domain') {
    if (t.kind !== 'domain') return false;
    if (t.wildcard) return entry.wildcard && entry.value === t.value; // a wildcard is only covered by the same wildcard
    if (entry.wildcard) return t.value.endsWith(`.${entry.value}`);
    return t.value === entry.value;
  }
  if (t.kind === 'domain') return false; // no DNS here: a name is never matched to an address
  const er = rangeOfTarget(entry);
  const tr = rangeOfTarget(t);
  return !!er && !!tr && er.v === tr.v && tr.start >= er.start && tr.end <= er.end;
}

/**
 * The verdict for one target. Fail closed:
 * - no allow entry at all -> `no-scope-configured` (everything is refused)
 * - a deny entry that covers the target wins over any allow entry
 * - only a covering allow entry gives `in-scope`; anything else is `out-of-scope`
 */
export function decide(entries: readonly ScopeEntry[], target: Target): Verdict {
  if (!entries.some((e) => e.mode === 'allow')) {
    return { decision: 'no-scope-configured', reason: 'No scope is configured; every target is refused.' };
  }
  const deny = entries.find((e) => e.mode === 'deny' && matches(e, target));
  if (deny) return { decision: 'out-of-scope', reason: 'Target is explicitly excluded.', matched: deny };
  const allow = entries.find((e) => e.mode === 'allow' && matches(e, target));
  if (allow) return { decision: 'in-scope', reason: 'Target is covered by the scope.', matched: allow };
  return { decision: 'out-of-scope', reason: 'Target is not covered by the scope.' };
}

export const formatEntry = (e: Pick<Target, 'value' | 'wildcard'>) => (e.wildcard ? `*.${e.value}` : e.value);
