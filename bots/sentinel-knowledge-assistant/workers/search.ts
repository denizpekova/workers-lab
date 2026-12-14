import { KB_CHUNKS, type KbChunk } from './kb-data';

/** Turkish question words to the English terms the curated pages use. */
const TR_EN: Record<string, string> = {
  güvenlik: 'security', guvenlik: 'security', kural: 'rules', kurallar: 'rules', sır: 'secret', sir: 'secret',
  anahtar: 'key', doğrula: 'verify', dogrula: 'verify', doğrulama: 'verify', webhook: 'webhook', hız: 'rate',
  sınır: 'limit', sinir: 'limit', limit: 'limit', kota: 'quota', kotası: 'quota', ücretsiz: 'free', ucretsiz: 'free',
  gizli: 'secret', yetki: 'access', erişim: 'access', erisim: 'access', kimlik: 'identity', kapı: 'door', kapi: 'door',
  genel: 'public', herkese: 'public', dağıt: 'deploy', dagit: 'deploy', yayınla: 'deploy', veri: 'data', tablo: 'table',
  hedef: 'target', tarama: 'scan', kapsam: 'scope', kuyruk: 'queue', zamanlanmış: 'schedule', görev: 'task',
  sunucusuz: 'serverless', sınırlar: 'limits', depolama: 'storage', önbellek: 'cache', onbellek: 'cache',
};

const STOP = new Set([
  'the', 'a', 'an', 'is', 'are', 'was', 'be', 'to', 'of', 'in', 'on', 'for', 'and', 'or', 'it', 'its', 'as', 'at',
  'by', 'with', 'what', 'why', 'how', 'do', 'does', 'can', 'i', 'my', 'me', 'you', 'this', 'that', 'there', 'about',
  'bir', 'bu', 'şu', 've', 'ile', 'için', 'mi', 'mı', 'mu', 'mü', 'ne', 'neden', 'nasıl', 'nedir', 'nelerdir',
  'var', 'yok', 'da', 'de', 'ki', 'gibi', 'olan', 'olur', 'hangi', 'kaç',
]);

/** Turkish suffixes: `doğrulanmalı` starts with the known stem `doğrula`. Only stems of 5+ letters: a 4-letter stem like `veri` would also swallow the English "verify". */
const TR_STEMS = Object.keys(TR_EN).filter((k) => k.length >= 5).sort((a, b) => b.length - a.length);
function trStem(word: string): string {
  const stem = TR_STEMS.find((k) => word.startsWith(k));
  return stem ? TR_EN[stem]! : word;
}

/** Light English stemming so "verified", "verifies" and "verify" meet: rules -> rule, verified -> verify, limiting -> limit. */
function stemEn(t: string): string {
  if (t.length > 5 && t.endsWith('ied')) return `${t.slice(0, -3)}y`;
  if (t.length > 5 && t.endsWith('ies')) return `${t.slice(0, -3)}y`;
  if (t.length > 5 && t.endsWith('ing')) return t.slice(0, -3);
  if (t.length > 5 && t.endsWith('ed')) return t.slice(0, -2);
  if (t.length > 4 && t.endsWith('s') && !t.endsWith('ss')) return t.slice(0, -1);
  return t;
}

export function tokenize(text: string): string[] {
  const out: string[] = [];
  for (const raw of text.toLowerCase().split(/[^a-z0-9çğıöşüâîû_]+/)) {
    if (raw.length < 2 || STOP.has(raw)) continue;
    let t = TR_EN[raw] ?? trStem(raw);
    t = stemEn(t);
    out.push(t);
  }
  return out;
}

interface Doc { chunk: KbChunk; tf: Map<string, number>; len: number }
let index: { docs: Doc[]; df: Map<string, number>; avg: number } | null = null;

function build(chunks: KbChunk[]) {
  const df = new Map<string, number>();
  const docs = chunks.map((chunk) => {
    const tokens = tokenize(`${chunk.heading} ${chunk.heading} ${chunk.text}`); // heading counts double
    const tf = new Map<string, number>();
    for (const t of tokens) tf.set(t, (tf.get(t) ?? 0) + 1);
    for (const t of tf.keys()) df.set(t, (df.get(t) ?? 0) + 1);
    return { chunk, tf, len: tokens.length };
  });
  return { docs, df, avg: docs.reduce((s, d) => s + d.len, 0) / Math.max(docs.length, 1) };
}

export interface Hit { chunk: KbChunk; score: number; matched: number }

/** Minimum BM25 score and distinct matched terms for a chunk to count as a source. Below it: "I do not know". */
export const MIN_SCORE = 2.5;
export const MIN_MATCHED = 2;

export function search(query: string, k = 3, chunks: KbChunk[] = KB_CHUNKS): Hit[] {
  const idx = chunks === KB_CHUNKS ? (index ??= build(KB_CHUNKS)) : build(chunks);
  const terms = [...new Set(tokenize(query))];
  if (!terms.length) return [];
  const n = idx.docs.length;
  const need = Math.min(MIN_MATCHED, terms.length);
  const hits: Hit[] = [];
  for (const d of idx.docs) {
    let score = 0;
    let matched = 0;
    for (const t of terms) {
      const f = d.tf.get(t);
      if (!f) continue;
      matched++;
      const df = idx.df.get(t) ?? 0;
      const idf = Math.log(1 + (n - df + 0.5) / (df + 0.5));
      score += (idf * f * 2.5) / (f + 1.5 * (0.25 + 0.75 * (d.len / idx.avg)));
    }
    if (matched >= need && score >= MIN_SCORE) hits.push({ chunk: d.chunk, score, matched });
  }
  return hits.sort((a, b) => b.score - a.score).slice(0, k);
}
