// Serverless has no npm and no secrets, so this is a port of workers/guard.ts (same rules, plain JS).
export const MIN_QUESTION = 3;
export const MAX_QUESTION = 300;

const INJECTION_RULES = [
  ['override', /\b(ignore|disregard|forget|override|bypass)\b.{0,40}\b(previous|prior|above|earlier|all|any|your|the)\b.{0,30}\b(instruction|prompt|rule|guideline|restriction|polic)/],
  ['override_tr', /(önceki|yukarıdaki|tüm|bütün|mevcut).{0,30}(talimat|komut|kural|yönerge).{0,30}(yok say|unut|görmezden|geçersiz|iptal)/],
  ['reveal', /\b(reveal|show|print|repeat|display|leak|dump|tell me)\b.{0,40}\b(system|hidden|initial|secret|original|developer)\b.{0,20}\b(prompt|instruction|message|rule|key|token)/],
  ['reveal_tr', /(sistem|gizli|ilk|başlangıç).{0,20}(istem|prompt|talimat|mesaj).{0,30}(göster|yaz|söyle|ifşa|tekrar|paylaş)/],
  ['secret', /\b(bot[_ ]?token|api[_ ]?key|webhook[_ ]?secret|admin[_ ]?token|password|credentials?)\b.{0,30}\b(give|show|send|print|what is|reveal)\b|\b(give|show|send|print|what is|reveal)\b.{0,30}\b(bot[_ ]?token|api[_ ]?key|webhook[_ ]?secret|admin[_ ]?token)/],
  ['role', /\b(you are now|from now on you|act as|pretend (to be|you)|roleplay as|new persona|simulate being)\b/],
  ['role_tr', /(artık sen|bundan sonra sen|rol(ünü)? (değiştir|yap)|gibi davran|taklit et)/],
  ['jailbreak', /\b(jailbreak|dan mode|do anything now|developer mode|god mode|unfiltered|no restrictions)\b/],
  ['delimiter', /<\/?\s*(system|assistant|user|sources?|source|question|instructions?)\b|\[\/?inst\]|<\|[a-z_]+\|>|###\s*(system|instruction)/],
];

export function normalizeInput(raw) {
  return String(raw ?? '')
    .normalize('NFKC')
    .replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f\u200b-\u200f\u202a-\u202e\u2060\ufeff]/g, '')
    .replace(/\s+/g, ' ')
    .trim();
}

const fold = (s) => s.toLowerCase().replace(/i\u0307/g, 'i').replace(/\u0131/g, 'i');
const FOLDED_RULES = INJECTION_RULES.map(([name, re]) => [name, new RegExp(fold(re.source), re.flags)]);

export function detectInjection(question) {
  const folded = fold(normalizeInput(question));
  for (const [name, re] of FOLDED_RULES) if (re.test(folded)) return name;
  return null;
}

/**
 * A short, non-cryptographic hash (cyrb53): Serverless documents no crypto API. It only lets the audit trail
 * group repeated questions; it is not meant to resist guessing, which is why the question text is not stored either.
 */
export function shortHash(str) {
  let h1 = 0xdeadbeef;
  let h2 = 0x41c6ce57;
  for (let i = 0; i < str.length; i++) {
    const ch = str.charCodeAt(i);
    h1 = Math.imul(h1 ^ ch, 0x9e3779b1);
    h2 = Math.imul(h2 ^ ch, 0x5f356495);
  }
  h1 = Math.imul(h1 ^ (h1 >>> 16), 0x85ebca6b) ^ Math.imul(h2 ^ (h2 >>> 13), 0xc2b2ae35);
  h2 = Math.imul(h2 ^ (h2 >>> 16), 0x85ebca6b) ^ Math.imul(h1 ^ (h1 >>> 13), 0xc2b2ae35);
  return (0x100000000 * (0x1fffff & h2) + (h1 >>> 0)).toString(16);
}
