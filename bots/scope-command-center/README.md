# Scope Command Center (`WPT-01`)

- **Course:** MYO062 (Advanced Penetration Testing) · **Author:** Deniz Pekova (`denizpekova`)
- **Platforms:** Cloudflare Workers (`workers/`) + Telegram Serverless (`tgcloud/`)
- **Two bots, one idea:** each platform has its own BotFather bot and its own database; they share no token and no data.

## Problem

A pentest team loses track of two things: *what it is allowed to touch* and *when things are due*. A target typed
into a tool by mistake, a scope list that quietly grew, or a report deadline nobody owned are all real findings
against the engagement itself. This bot is the team's single source of truth for an engagement:

- the **scope allow-list** (domains, IPs, CIDRs) and an explicit **exclude list**,
- the **rules of engagement (RoE)** with a confirmation-gated **lock**,
- **milestones** with inline buttons,
- a **scope-check API** other tools can call before they act (`in-scope | out-of-scope | no-scope-configured`),
- a **daily digest** and a full **audit log**.

The bot only gives a verdict and keeps records. It never sends a request to a target.

## Architecture

```mermaid
flowchart LR
  Admin[Team admin in Telegram] -->|/scope /roe /milestone /check| W[Worker: commands + callbacks]
  Tool[Lab tooling] -->|"POST /m/scope-command-center/check (HMAC)"| W
  W --> S{{scope.ts: parse + decide}}
  S --> DB[(D1: engagements, scope_entries, roe, milestones, audit_log)]
  W -->|every verdict and change| DB
  Cron[Cron 06:00 UTC] --> W -->|daily digest| Admin
  Cron2[Cron 03:00 UTC] -->|retention cleanup| DB
```

The Telegram Serverless twin (`tgcloud/`) is the same product on Telegram's own runtime:

```mermaid
flowchart LR
  Admin[Team admin in Telegram] -->|commands + buttons| H[handlers/message.js, callback_query.js]
  App[Mini App] -->|"Serverless.call check / overview"| E[endpoints/ - init data verified by the platform]
  H --> L[lib/scope.js: parse + decide]
  E --> L
  L --> T[(schema.js tables: engagements, scope_entries, roe, milestones, audit_log)]
  S1[schedule digest 06:00 UTC] --> D[tasks/digest.js] -->|daily summary| Admin
  S2[schedule cleanup 03:15 UTC] --> C[tasks/cleanup.js] -->|retention| T
  KV[(kv: admin ids, id counters)] --> H
```

Decision order for a target (`workers/scope.ts`, pure and unit-tested):

1. No open engagement, or no allow entry → **`no-scope-configured`** (everything is refused).
2. A covering **deny** entry → `out-of-scope` (deny always wins).
3. A covering **allow** entry → `in-scope`.
4. Anything else → `out-of-scope`.

Matching is deliberately strict: `example.com` covers only that host; `*.example.com` covers subdomains but not the apex;
a CIDR entry covers an IP or sub-range inside it; a hostname is never matched to an address (no DNS from the cloud).

## Commands (admin = `ADMIN_CHAT_IDS`, private chat only)

| Command | Who | What |
|---|---|---|
| `/engagement new <name> \| status \| unlock \| close` | admin | one open engagement at a time; closing empties the scope again |
| `/scope add [lab] <target>` · `exclude [lab] <target>` · `remove <target>` · `list` | admin | manage the allow/deny list |
| `/check <domain \| IP \| CIDR \| URL>` | admin | verdict, written to the audit log |
| `/roe` | everyone | show the RoE of the open engagement |
| `/roe set <in_scope\|out_of_scope\|reporting> <text>` · `/roe lock` | admin | edit RoE; lock asks for a button confirmation |
| `/milestone add <YYYY-MM-DD> <title>` · `done <id>` · `list` | admin | list shows a "Done #n" button per open item |
| `/privacy` · `/forget` | everyone | engine-provided; see *Data stored* |

While an engagement is **locked**, scope and RoE changes are refused until `/engagement unlock` (itself audited).
Checks keep working while locked.

## Telegram Serverless half (`tgcloud/`)

Same commands, same decision rules (`tgcloud/lib/scope.js` is a dependency-free port of `workers/scope.ts`, with its own tests),
plus what the platform offers instead of Workers features:

- **Tables** in `schema.js` (`engagements`, `scope_entries`, `roe`, `milestones`, `audit_log`); ids come from `kv.incr`, so there is no foreign key and no auto-increment.
- **Schedules** in `tgcloud.jsonc`: `digest` (06:00 UTC, daily summary to the admin ids) and `cleanup` (03:15 UTC, audit retention).
- **Mini App + endpoints**: `endpoints/check.js` is the scope-check call and `endpoints/overview.js` fills the page. The platform verifies the
  init data, and both endpoints then require the caller to be an admin id, rate limit them (`cache.incr`) and audit every check.
  Serverless has no public HTTP route, so the signed API exists only on the Workers half.
- **Admins**: no secrets exist on Serverless, so admin ids live in `kv` (`admin:ids`), written only by `tasks/setup` which only the CLI-token owner can run. No list stored = closed to everyone.

## Scope-check API (Workers half)

`POST /m/scope-command-center/check` with body `{"target": "app.example.com"}`.

- Headers: `x-scope-timestamp` (unix seconds, ±5 min) and `x-scope-signature` = hex `HMAC-SHA256(SCOPE_CHECK_SECRET, "<timestamp>.<body>")`.
- No `SCOPE_CHECK_SECRET` configured → the endpoint is **closed** (401). Bad or stale signature → 401 and no database write: the signature is checked before anything touches D1, so forged traffic cannot burn the limiter or the write quota.
- **Single use**: a signed request is accepted once. The same signed bytes again within the window get `409` (the signature is held in the D1 `locks` table for twice the window). Two identical calls in the same second therefore need different bodies or timestamps.
- Limits for verified calls: 10 per minute per source address and 2000 per day for the whole API (D1 `counters`, no KV). A verified call costs about four D1 writes (limiter, daily budget, replay lock, audit row), so 2000 calls stay far below the free daily write quota.
- Response: `200 {"decision": "in-scope" | "out-of-scope" | "no-scope-configured", "target": "<canonical>"}`;
  `400` for an invalid target, `409` for a replayed request, `429` when a limit is used up. A caller must treat **anything other than `in-scope` as a refusal**.
- Every verified call is audited (`actor_id = -1`), also when its body is refused (`invalid`). A refused target is logged as `[rejected input]`, never with its text: a pasted URL such as `https://user:pass@host` must not stay in the log.

## Rules of Engagement (of this bot and of the engagements it manages)

**In scope**
- Only targets in the open engagement's allow-list, entered by an admin listed in `ADMIN_CHAT_IDS`.
- Own lab VMs (`os-lab`) on private ranges, and only with the explicit `lab` label (e.g. `/scope add lab 192.168.56.0/24`).

**Never touched**
- Anything not in the allow-list, anything on the deny list, and everything while the scope is empty.
- Loopback, private, link-local and CGNAT space without the `lab` label; CIDRs broader than /16 (IPv4) or /48 (IPv6).
- The bot itself performs **no** port scan, brute force, exploit, crawl, DNS lookup or traffic flood. It makes no outbound
  request to a target; it answers "is this allowed?" and writes a record.

**Findings: storage, protection, reporting**
- The bot stores no raw findings or credentials. Reporting rules live in the `reporting` RoE section; milestones track the report deadline.
- Everything is readable only by ids in `ADMIN_CHAT_IDS` and only in a private chat (checked again on every button press). The RoE text alone is public via `/roe`.
- Evidence kept here is minimal: target string, verdict, actor, time. `/forget` anonymises the user in every record, and audit rows are deleted after 180 days.

## Data stored

| Table | Contents | `/forget` |
|---|---|---|
| `engagements` | name, status, who created/locked | ids set to 0 |
| `scope_entries` | kind, value, mode, label, who added | `added_by` set to 0 |
| `roe` | section text, who updated | `updated_by` set to 0 |
| `milestones` | title, due date, status, who created | `created_by` set to 0 |
| `audit_log` | actor, action, target, outcome, time | `actor_id` set to 0; deleted after 180 days |
| `counters` (engine) | rate-limit hits `scope:u:<id>` / `scope:ip:<ip>` | the user's row deleted |

The tgcloud twin stores the same five tables in its own database (`schema.js`), `seq:*` counters and `admin:ids` in `kv`, and short-lived rate-limit counters in `cache` (one minute). `/forget` rewrites the user's id to 0 in every table there too.

Engagement data is the team's, so `/forget` anonymises the person rather than deleting shared scope. The Workers half makes no KV writes; the tgcloud half writes KV only for admin ids and for the rare engagement or milestone id (audit ids are made from the clock, so routine audits cost no KV write).

## Threat model

| Threat | Mitigation |
|---|---|
| Wrong target acted on by mistake | fail-closed verdicts; empty scope refuses everything; deny list wins; audit of every check |
| Unauthorised admin | `ownerOnly()` (ADMIN_CHAT_IDS) + private chat + re-check inside every callback |
| Scope list manipulation | admin-only edits, input validation, lock with confirmation, every change audited |
| Smuggled targets (`0x7f.1`, `010.0.0.1`, `3221225985`, URLs with credentials, other schemes) | strict parser rejects ambiguous spellings |
| Over-broad scope (`0.0.0.0/0`, `10.0.0.0/8`) | minimum prefix /16 (v4) and /48 (v6) |
| Private space slipped in as "public" | private ranges need the `lab` label; `lab` is refused for public hosts |
| Forged or replayed API calls | HMAC over timestamp + body, constant-time compare, 5-minute window, single-use signatures (409 on replay), closed without a secret |
| Brute force / flooding of the API | signature checked first (forged calls write nothing), then a per-IP limit and a daily budget in D1 |
| Bot used as an attack platform | no outbound requests to targets, by design |
| Secrets in the repo | token, webhook secret and `SCOPE_CHECK_SECRET` live only in Worker secrets / `.dev.vars` |

## Run & deploy

### Workers

```bash
cd bots/scope-command-center/workers
cp .dev.vars.example .dev.vars          # TELEGRAM_BOT_TOKEN, TELEGRAM_WEBHOOK_SECRET, SCOPE_CHECK_SECRET (never committed)
npm run dev
# production: set ADMIN_CHAT_IDS in wrangler.jsonc vars, then
npx wrangler secret put SCOPE_CHECK_SECRET
```

Crons: `0 3 * * *` (engine retention + this bot's audit cleanup) and `0 6 * * *` (daily digest).

### Telegram Serverless (a second, separate BotFather bot with Serverless turned on)

```bash
cd bots/scope-command-center/tgcloud
npx tgcloud login                      # the CLI access token, not the bot token
npx tgcloud push
npx tgcloud migrate
npx tgcloud run tasks/setup '{ adminIds: [YOUR_TELEGRAM_ID], appUrl: "https://app<app_id>.tgcloud.ai/" }'
npx tgcloud status
```

## Limits

- One open engagement at a time; scope entries are per engagement.
- Domain matching has no public-suffix list: `*.co.uk` would be accepted, so review wildcard entries.
- IP/CIDR matching is literal; hostnames are never resolved, so a name and its address must both be listed.
- Serverless endpoints are callable only from the Mini App; the HMAC-signed API for other tools is a Workers feature.
- Milestone lists show 20 per page; `/milestone list <page>` reaches the rest, and the digest and status counts cover all of them.
- `/roe` is sent as one message per section, so long rules stay under Telegram's 4096-character limit.
- The daily digest retries a transient send failure up to three times (a short wait between tries); a blocked bot or a bad chat id is not retried.
- **Workers**: every change and its audit row are one `db.batch` (one transaction), and the lock check is part of the write statement, so a change cannot commit without its audit row or land on an engagement that was locked a moment before. The lock button carries the engagement id, so an old confirmation cannot lock a newer engagement. `/forget` waits for the same user's running command (a short D1 lock) before it anonymises.
- **tgcloud**: Telegram Serverless has no transactions and no conditional writes, so these guarantees are narrower there: the lock state is re-read right before each write (a lock landing in that gap can still lose), the audit row is written after the change with one retry, `/forget` finishes by retry (every table is attempted and a failure is reported), and the "one open engagement" rule is enforced by a re-check after the insert (the oldest start wins). It is built for one admin team, not for concurrent writers.
- Free-plan limits: one daily cron for the digest, CPU well under 10 ms per update, no per-request KV write.
