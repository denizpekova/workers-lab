import { KB_CHUNKS } from './kb-data.js';

// Port of workers/search.ts: same tokenizer, same BM25, same thresholds, so both halves find the same sources.
const TR_EN = {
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

const TR_STEMS = Object.keys(TR_EN).filter((k) => k.length >= 5).sort((a, b) => b.length - a.length);
function trStem(word) {
  const stem = TR_STEMS.find((k) => word.startsWith(k));
  return stem ? TR_EN[stem] : word;
}

function stemEn(t) {
  if (t.length > 5 && t.endsWith('ied')) return `${t.slice(0, -3)}y`;
  if (t.length > 5 && t.endsWith('ies')) return `${t.slice(0, -3)}y`;
  if (t.length > 5 && t.endsWith('ing')) return t.slice(0, -3);
  if (t.length > 5 && t.endsWith('ed')) return t.slice(0, -2);
  if (t.length > 4 && t.endsWith('s') && !t.endsWith('ss')) return t.slice(0, -1);
  return t;
}

export function tokenize(text) {
  const out = [];
  for (const raw of String(text).toLowerCase().split(/[^a-z0-9çğıöşüâîû_]+/)) {
    if (raw.length < 2 || STOP.has(raw)) continue;
    out.push(stemEn(TR_EN[raw] ?? trStem(raw)));
  }
  return out;
}

let index = null;
function build() {
  const df = new Map();
  const docs = KB_CHUNKS.map((chunk) => {
    const tokens = tokenize(`${chunk.heading} ${chunk.heading} ${chunk.text}`);
    const tf = new Map();
    for (const t of tokens) tf.set(t, (tf.get(t) ?? 0) + 1);
    for (const t of tf.keys()) df.set(t, (df.get(t) ?? 0) + 1);
    return { chunk, tf, len: tokens.length };
  });
  return { docs, df, avg: docs.reduce((s, d) => s + d.len, 0) / Math.max(docs.length, 1) };
}

export const MIN_SCORE = 2.5;
export const MIN_MATCHED = 2;

export function search(query, k = 3) {
  const idx = (index ??= build());
  const terms = [...new Set(tokenize(query))];
  if (!terms.length) return [];
  const n = idx.docs.length;
  const need = Math.min(MIN_MATCHED, terms.length);
  const hits = [];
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

/**
 * No model on Telegram Serverless: the "answer" is the sentences of the best chunk that share the most terms with
 * the question, in their original order, at most `max` characters.
 */
export function extractAnswer(question, chunk, max = 500) {
  const terms = new Set(tokenize(question));
  const sentences = chunk.text.split(/\n|(?<=[.!?])\s+/).map((s) => s.trim()).filter(Boolean);
  const scored = sentences.map((s, i) => ({ s, i, n: tokenize(s).filter((t) => terms.has(t)).length }));
  const picked = scored.filter((x) => x.n > 0).sort((a, b) => b.n - a.n || a.i - b.i).slice(0, 2).sort((a, b) => a.i - b.i);
  const text = (picked.length ? picked : scored.slice(0, 2)).map((x) => x.s).join(' ');
  return text.length > max ? `${text.slice(0, max - 1).trimEnd()}…` : text;
}
