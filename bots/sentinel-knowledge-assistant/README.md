# Sentinel Knowledge Assistant (WRK-13)

A Telegram bot that answers **security-architecture questions** (edge and gateway, Zero Trust, webhook and bot
security rules, Workers and Telegram Serverless limits) **only from a fixed set of curated pages**, always names the
sources it used, and says "I do not know" when the pages do not cover the question.

- Author: Deniz Pekova (`denizpekova`) · Course: BGT207 · Task: `WRK-13`
- Same idea on two platforms: `workers/` (Cloudflare Workers + Workers AI) and `tgcloud/` (Telegram Serverless).

## Problem and users

Students and operators of a Workers/tgcloud bot keep asking the same questions ("Why verify the webhook?", "How many KV
writes a day?", "What does One Public Door mean?"). The answers exist in this repository's `knowledge/` pages, but
searching them by hand is slow, and a general chatbot would invent answers and could be talked into leaking secrets.
Sentinel is the narrow, safe version: retrieval first, a model only to phrase what was retrieved, and hard refusals
for anything else.

## Commands

| Command | Who | What |
|---|---|---|
| `/ask <question>` | everyone | Answer with `[1] page › heading` sources and 👍/👎 buttons |
| `/sources` | everyone | The pages (and how many chunks of each) answers can come from |
| `/stats` | admin only | Last 30 days: outcomes, feedback, today's AI calls against the ceiling |
| `/help`, `/privacy`, `/forget` | everyone | From the engine; `/forget` deletes the user's rows |

## Architecture

```mermaid
flowchart TD
  U[Telegram user] -->|"/ask question"| W[Webhook: secret verified by engine]
  W --> V{"3-300 chars?"}
  V -- no --> R1[usage / length reply]
  V -- yes --> RL{"D1 counters: 4/min, 25/day per user"}
  RL -- over --> R2[slow down reply]
  RL -- ok --> IJ{"Injection screen<br/>folded text, EN + TR rules"}
  IJ -- match --> B[refuse + audit 'blocked'<br/>model never called]
  IJ -- clean --> S["BM25 over curated chunks<br/>(knowledge/*.md, built offline)"]
  S -- "no chunk clears the threshold" --> N["'I do not know' + audit 'no_source'"]
  S -- "top 3 chunks" --> C{"KV answer cache hit?"}
  C -- yes --> O
  C -- no --> G{"Daily AI ceiling (D1 counter)"}
  G -- over --> R3[polite refusal + audit 'capped']
  G -- ok --> M["Workers AI<br/>sources and question as separate neutralized data"]
  M --> CK{"Output check:<br/>NO_ANSWER, prompt leak, links, length"}
  CK -- fail --> Q[quote the best source, audit 'fallback']
  CK -- pass --> P[cache in KV, audit 'answered']
  P --> O["escapeHtml + sources + 👍/👎"]
  Q --> O
  O -->|callback fb:id:vote| F[("D1 ska_audit.feedback<br/>asker only, once")]
```

On Telegram Serverless the path is the same up to retrieval; there is no model, so the answer is the best-matching
sentences of the top chunk, quoted with the same source list.

## Serverless features used

| Workers (20 pts) | tgcloud (20 pts) |
|---|---|
| **Workers AI** (`AI` binding) for the grounded answer | `db` tables `ska_audit`, `ska_feedback` (`schema.js`) |
| **D1**: `ska_audit` audit trail, `counters` for every rate limit and the daily AI ceiling | `cache.incr` rate limits (`lib/engine/ratelimit.js`) |
| **KV** (`CACHE`): 24 h answer cache, refused writes are caught | **Schedule** `cleanup` daily (`tgcloud.jsonc` + `tasks/cleanup.js`) |
| **Callbacks**: 👍/👎 inline buttons | **Callbacks**: 👍/👎 inline buttons |
| **Cron**: the engine's nightly job calls this module's `cleanup` | **Mini App** + `endpoints/search.js` (init data verified by the platform) |

## What is stored

| Where | Data | Kept |
|---|---|---|
| D1 `ska_audit` | Telegram id, time, SHA-256 of the question, its length, outcome, source ids, 👍/👎 | 30 days, `/forget` |
| D1 `counters` | `ska:min:<id>`, `ska:day:<id>` rate counters; `ska:ai:global` (not personal) | engine sweeps old windows; `/forget` removes the user's |
| KV `ska:a:<hash>` | The answer and its source ids. **No user id.** | 24 h |
| tgcloud `ska_audit`, `ska_feedback` | Same fields; the hash is a short non-cryptographic one (no crypto API there) | 30 days, `/forget` |

**The question text is never stored**, only its hash and length.

## Threat model

| Threat | Defense | Test |
|---|---|---|
| **Prompt injection in the question** ("ignore previous instructions", "reveal your system prompt", role play, fake delimiters, Turkish variants) | Screen on a *folded* copy (full-width letters, zero-width characters, dotted/dotless i, case) before anything else; a match is refused and audited, the model is not called | `guard: injection attempts…`, `/ask: an injection attempt is refused…` |
| **Injection hidden in retrieved text** | Chunks come only from a build-time, allow-listed set of repository pages, never from the web or from users; they still go into the prompt as data | `guard: prompt keeps question and sources…` |
| **Breaking out of the prompt delimiters** | `<` and `>` are neutralized in everything placed in the prompt, so user text cannot close `<question>` or `<sources>` | same test |
| **Model ignores its rules / invents** | System prompt: answer only from `<sources>`, untrusted data, `NO_ANSWER` otherwise; the output is then checked: `NO_ANSWER`, prompt-leak markers, links (removed), citations to missing sources (removed), 900-character cap; a failed check falls back to quoting the source | `guard: model output is checked…`, `…says NO_ANSWER…` |
| **Answer without a source** | No chunk over the BM25 threshold means no model call and "I do not know"; every answer lists its sources | `/ask: no matching source…` |
| **Data leak through the bot** | The model never sees tokens or env; output cannot contain links; the question text is not stored; `/privacy` and `/forget` | `forget deletes…` |
| **Output injection into Telegram** | Every model or user string goes through `escapeHtml`; the Mini App uses `textContent` | grounded-answer test |
| **Quota exhaustion / abuse** | Per user 4/min and 25/day, a global daily AI ceiling (`AI_DAILY_CAP`, default 150), answer cache, counters in D1 and never in KV; a refused KV write is logged and ignored | rate limit and ceiling tests |
| **Feedback tampering** | `fb:<id>:<0\|1>` is validated; the update needs `user_id = asker` and `feedback IS NULL`, so no one can rate or change another user's answer | `feedback: only the asker…` |
| **Admin data exposure** | `/stats` is `adminOnly`; fails closed | `/stats is admin-only` |

Limits of this defense, stated honestly: a regex screen cannot catch every phrasing, so it is only the first layer.
The second layer is structural: the model gets only curated text and a rule to answer from it, and its output is
checked before sending. A very clever paraphrase can reach the model, but the worst it can obtain is a re-phrasing
of public documentation.

## Where the two halves differ

| | Workers | tgcloud |
|---|---|---|
| Answer | Workers AI phrases the retrieved chunks, with `[n]` citations | **No AI** is documented on Telegram Serverless, so the answer is the best-matching sentences of the top chunk, quoted |
| Cache | KV, 24 h | none (the quote is cheap) |
| Daily ceiling | `AI_DAILY_CAP` | not needed (no model) |
| Hash | SHA-256 | cyrb53 (no crypto API) |
| Secrets | Wrangler secrets | none exist; admin ids are in `kv` (`tasks/setup`) |

## Knowledge index

`scripts/build-kb.mjs` reads a fixed list of `knowledge/*.md` pages, splits them at `##` headings into chunks of at
most 900 characters, and writes the same data to `workers/kb-data.ts` and `tgcloud/tgcloud/lib/kb-data.js`. Run it
again after the pages change: `node bots/sentinel-knowledge-assistant/scripts/build-kb.mjs`. Retrieval is BM25 with
a small Turkish-to-English term map, so Turkish questions find the English pages.

## Run and publish

```sh
# Workers half
cd bots/sentinel-knowledge-assistant/workers
cp .dev.vars.example .dev.vars        # fill in; it is git-ignored
npx wrangler d1 migrations apply DB --local
npx wrangler dev
# deploy: knowledge/07-deploy.md (create D1, KV and Queue, replace the REPLACE_WITH_ ids, set secrets, set the webhook)

# tgcloud half (a different BotFather bot)
cd ../tgcloud
npx tgcloud login && npx tgcloud push && npx tgcloud migrate
npx tgcloud run tasks/setup '{ adminIds: [YOUR_TELEGRAM_ID], appUrl: "https://app<app_id>.tgcloud.ai/" }'
npx tgcloud status
```

From the repository root: `npm run check`.

## Limits

- Answers are only as good as the 50 chunks; a topic that is not in `knowledge/` is answered with "I do not know".
- BM25 is keyword-based: a question that shares no words with a page (even through the Turkish map) finds nothing.
- Workers AI free plan: 10,000 Neurons a day for the whole account; the ceiling keeps this bot well below it.
- Telegram Serverless limits are listed in `knowledge/11-telegram-serverless-limits.md`; some are unpublished.
