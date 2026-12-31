# 13 · Client Monitoring Profiles — proactive leak discovery for a client's watchlist

> Status: **built + unit-proven (55 hermetic tests: discovery, alerts,
> scheduled runs, audit) + live-proven against the real GitHub API.** Engine
> `src/scanner/profile_discovery.py`, API `src/dashboard/profile_api.py`,
> scheduler in `src/dashboard/app.py`, pilot runner
> `scripts/run_client_pilot.py`, schema in `sql/schema.sql`. Companion to
> [12 · Customer-data visibility](12-customer-data-visibility.md).

## What this is

A **monitoring profile** is a client company's *authorized watchlist* for leak
discovery over **public GitHub**. The client tells GitShield which identifiers
belong to it — email addresses / domains, usernames, names, keywords, internal
acronyms, repo names, file paths, and SHA-256 hashes of known sensitive files —
and optionally supplies a roster of its own users. GitShield then hunts public
GitHub for anything matching those identifiers and records what it finds, so
the client learns about an exposure **before its own users do**.

This is the "real time, before the client gets leak information" capability,
built on public data only.

## The scope boundary (deliberate)

This feature detects **leaked client/company data**. It does **not** build a
pipeline that answers "does human X have a GitHub account?" for an arbitrary
population. Two reasons:

1. **It is unreliable.** GitHub exposes no public "email → account" resolver.
   Usernames are not real names; commit emails vary and are often masked. Any
   such mapping would be guesswork presented as fact — which this platform
   never does.
2. **It would be individual profiling**, which GitShield does not do. The
   platform's standing rule (see the anonymous Usage & Leak Tracking work) is
   that identities are never exposed or invented.

**Attribution is reactive instead:** when a leak *is* found, the public
commit/repo metadata (author email, GitHub login, repo, file) is recorded —
that is public information about the leak itself — and the client matches the
leaked data against **its own roster** (the step below). The 10k+ users are
confirmed against data the client supplied, not by resolving strangers.

## Data model (4 additive tables)

| Table | Purpose |
|---|---|
| `monitoring_profiles` | one row per client (profile_key, client_name, status, approval) |
| `profile_identifiers` | the authorized watchlist: `(id_type, value, normalized_value, confidence_weight)` |
| `profile_user_roster` | the client's own users for matching: `(company_user_id, full_name, email, department)` |
| `profile_discoveries` | what the hunt found: source repo/commit/file, author email/login, redacted+hashed evidence, confidence, triage status, matched roster user |

All four are `CREATE TABLE IF NOT EXISTS` and also ensured at runtime
(`ensure_profile_tables`), so already-deployed databases pick them up without a
migration step.

## Identifier types & how each is discovered

| `id_type` | Method | Base confidence |
|---|---|---|
| `email` | GitHub **commit search** `author-email:<addr>` — the account actually committed publicly with that address | **0.90 (high)** |
| `email_domain` | code search for the `@domain` string (configs, dumps, docs) | 0.62 (medium) |
| `username` | GitHub user search; the account's public repos become candidate sources | 0.60 (medium) |
| `name` | user search by display name | 0.40 (low — names collide) |
| `keyword` / `acronym` | code search + repo search | 0.55 / 0.48 (medium) |
| `repo_name` | repo search | 0.60 (medium) |
| `file_path` | code search scoped to the path | 0.55 (medium) |
| `file_hash` | **SHA-256 content comparison** of candidate files against known sensitive-file hashes | **0.97 (high)** |
| `data_pattern` | stored, honestly reported **deferred** (belongs to the regex rules engine over scanned repos — phase 2) | — |

### The true-positive anchor: file-hash verification

The strongest signal is an **exact content match**. The engine fetches the
content of candidate files (surfaced by the profile's keyword/path/repo
identifiers) and compares SHA-256 against the profile's `file_hash` entries. A
match is recorded as `verification_method = hash_verified`, `high` confidence —
"this exact file is public," not "a word appeared somewhere."

> **Limitation (honest):** hash verification needs a *candidate source*. A
> profile with only a `file_hash` and no keyword/repo/path identifier has
> nothing to search for, so it yields no verification. Pair file hashes with at
> least one searchable identifier, or (phase 2) point the profile at specific
> repos to audit directly.

## Confirming against the 10k+ users (roster matching)

The client imports its roster (`company_user_id, full_name, email, department`)
— via JSON or CSV, up to 20k rows per import. During discovery, each finding's
author email / name is matched against the roster
(`attribute_to_roster`); a match sets `matched_roster_user_id`, so the output is
"**user u-101's data appeared in repo X via commit Y**" — derived entirely from
the client's own list plus public leak metadata.

This is the legitimate form of "confirm with the 10k+ users' details": matching
happens **here, on data the client supplied**, never by resolving arbitrary
people to GitHub accounts.

## First live run (2026-12-30, real GitHub API)

Smoke-tested end-to-end against live GitHub (throwaway DB; the operator's own
public data only): one email identifier (the public noreply commit address),
one repo-name and one username identifier → **62 real discoveries** (50 high /
12 medium) in 3 search queries. The email identifier alone found **50 real
public commits** across the operator's repositories via `author-email:` commit
search — each recorded with redacted+hashed evidence. For a real engagement,
swap the operator's email for a client employee's and those 50 commits are the
client's exposed code, found before the client knows.

## Live go-live (2026-12-30, production server)

The first live end-to-end run on the production instance, through the real
API:

1. `POST /api/profiles` → 201 (profile `bkd-demo`; the first attempt caught a
   real INSERT column/value bug — HTTP 500 — fixed in `3fbc0d2` with a
   12-test hermetic API regression suite, because engine-level tests cannot
   see API statements).
2. Watchlist identifier added → `POST .../discover` → 2 real discoveries from
   one live GitHub query. GitHub's search also returned a *similar* handle
   (`bhabex00`); the system recorded exactly what the search returned at
   medium confidence instead of exaggerating it.
3. Triage: exact match **confirmed** → the alert pipeline fired for real —
   **email SENT** to the operator's address, Teams honestly logged as failed
   (webhook not configured); the fuzzy match marked **false_positive** (no
   alert). Delivery log shows both attempts with timestamps.

That is the complete engagement loop, live: *watchlist → discovery → triage →
real notification → audited delivery log.*

## API (prefix `/api/profiles`)

| Method & path | Auth | What |
|---|---|---|
| `GET /api/profiles` | viewer | list profiles + counts |
| `POST /api/profiles` | admin | create profile |
| `GET /api/profiles/{key}` / `.../summary` | viewer | detail / counts |
| `POST /api/profiles/{key}/identifiers` | admin | add watchlist identifier |
| `GET /api/profiles/{key}/identifiers` | viewer | list identifiers |
| `DELETE /api/profiles/{key}/identifiers/{id}` | admin | soft-remove identifier |
| `POST /api/profiles/{key}/roster/import` | admin | import roster (JSON or CSV) |
| `GET /api/profiles/{key}/roster` | **admin** | list roster (contains personal data) |
| `POST /api/profiles/{key}/discover` | analyst+ | run discovery (audited; auto-alerts verified true positives; includes the audit pass) |
| `GET /api/profiles/{key}/discoveries` | viewer | list discoveries (filter by status/confidence) |
| `POST /api/profiles/{key}/discoveries/{id}/triage` | analyst+ | confirm / false_positive / ignore (audited; confirm fires the alert) |
| `GET /api/profiles/{key}/alerts` | viewer | alert-delivery log for this profile's discoveries |
| `POST /api/profiles/{key}/settings` | admin | toggle `auto_alert_verified` |
| `GET /api/profiles/{key}/audit-repos` | viewer | list client-pointed audit repos |
| `POST /api/profiles/{key}/audit-repos` | admin | add audit repos (`owner/name`, audited) |
| `DELETE /api/profiles/{key}/audit-repos/{id}` | admin | soft-remove an audit repo |

## Honesty contract

* **No `GITHUB_TOKEN` → honest no-op.** Discovery reports `skipped_no_token`;
  nothing is fetched, nothing is simulated.
* **Per-identifier-type errors** are reported per-type (`by_type[type].status`),
  and a failing identifier never aborts the run.
* **Evidence is always stored redacted + hashed** (`evidence_redacted`,
  `evidence_sha256`) — never raw.
* **Empty results are an honest empty state** ("no active identifiers — nothing
  to hunt for").
* **Triage status is never downgraded by a re-run**; `last_seen_at` refreshes.

## Scaling to 10k+ identifiers (the real engineering work)

GitHub's search endpoints are rate limited (30 req/min authenticated). The
current engine bounds each run with a query budget (`max_queries`, default 40)
and a politeness sleep. To scale to a full 10k-identifier watchlist:

1. **Batch + prioritize** — hunt high-value identifiers (exact emails, file
   hashes) first; spread the rest across scheduled runs.
2. **Distributed workers** — shard identifiers across worker processes, each
   with its own budget (phase 2).
3. **Near-real-time** — poll the public events API / GitHub streaming for new
   commits by watchlist emails rather than full re-sweeps (phase 2).
4. **CSV roster at scale** — the import already accepts CSV; a file-upload path
   removes the JSON-size ceiling.

## Phase 2 — alerting (BUILT 2026-12-30)

Confirmed discoveries now flow through the **same multi-channel Notifier the
main scan pipeline uses** (email / Slack / Teams / webhook — the operator's
existing `alerting` config, no parallel alert system):

* **Manual path:** triaging a discovery `confirmed` fires its alert.
* **Automatic path:** discoveries verified by **exact SHA-256 content match**
  (`hash_verified`, high confidence — the strongest true-positive signal)
  alert automatically at the end of a discovery run, without waiting for
  human triage, when the profile's `auto_alert_verified` flag is on (default
  on). Severity mapping: hash-verified → `critical`; otherwise the confidence
  band (unknown/missing band → conservative `medium`, never silently
  under-alerts).
* **Alert once, ever:** delivery is logged in `profile_discovery_alerts`
  (additive table; the findings-scoped `alerts` table is never abused). A
  discovery with a `sent` alert is never re-alerted on re-runs or re-triage.
  Failed/disabled attempts are logged honestly and stay retryable.
* **Honest statuses:** `skipped_disabled` (alerting not configured — recorded,
  nothing sent), `skipped_already_alerted` (dedupe), per-channel `sent` /
  `failed` with errors. Alert failures never lose the triage or fail the
  discovery run.
* **Roster attribution in the alert:** when a discovery matched a roster user,
  the alert carries their `company_user_id` — "whose data leaked" is in the
  notification itself.

## Phase 2.5 — always-on + direct audit (BUILT 2026-12-31)

**Scheduled delta discovery** — a background loop (daemon thread, same
pattern as the threat-feed sync) runs discovery for every ACTIVE profile with
a watchlist or audit repos every `PROFILE_DISCOVERY_INTERVAL_HOURS` (default
6). Each run tracks its delta on the profile (`last_discovery_at`,
`last_discovery_new`, `last_discovery_status`) and auto-alerts hash-verified
true positives through the same shared path as manual runs
(`auto_alert_verified` — one code path, identical behaviour). Honest no-op
without a token (`skipped_no_token` recorded per profile); kill switch
`PROFILE_DISCOVERY_DISABLED=1`.

**Direct-repo audit** — the client points a profile at specific repositories
(`POST /{key}/audit-repos`, admin). Every discovery run fetches each audit
repo's default-branch tree and SHA-256-compares file contents against the
profile's `file_hash` identifiers — the strongest true-positive path, with
**no keyword candidate source needed**. Boundaries and honesty:

* blobs are **content-address-deduped** (same git blob sha = same content;
  fetched once per run) but **every repo still gets its own discovery
  record** — a file leaked in two repos is two findings;
* oversize files (`PROFILE_AUDIT_MAX_FILE_KB`, default 1024) are skipped and
  counted; runs are capped (`PROFILE_AUDIT_MAX_BLOBS`, default 1500) and a
  capped run is reported **partial**, never silently complete;
* GitHub-truncated trees (>100k entries) are reported per repo;
* binary/unreadable blobs are skipped and counted (comparison is over
  UTF-8-decoded content);
* per-repo errors don't stop the loop (honest `error` status per repo).

**Client pilot runner** — `scripts/run_client_pilot.py` provisions a client's
profile through the public API (identifiers CSV/JSON + roster CSV + audit
repos), runs discovery, and writes a client-ready markdown report built only
from real API responses. See the script's `--help`; the report includes the
honest-limitations section by design.

## Phase 3 — 10k+ identifier scale (BUILT 2026-12-31)

The original requirement: *"secure more than 10k+ client users' data."* A
single-run query budget (default 40) cannot cover a 10k-identifier watchlist,
so discovery now processes **tiered pools with persisted cursor rotation**:

* **Tier 1** (`email`, `username` — high-precision signals: exact-email
  commit attribution, account existence): scanned **every run**, up to half
  the query budget.
* **Tier 2** (`email_domain`, `keyword`, `acronym`, `repo_name`, `name`,
  `file_path`): **rotated via a persisted cursor** (`discovery_cursor_b`)
  with the remaining budget — a large watchlist gets full coverage over
  successive runs instead of the same head-of-list identifiers starving the
  tail forever. (`discovery_cursor_a` rotates tier 1 when it exceeds the
  half-share.)
* **`file_hash`** rides the verification + audit passes (not the search
  pools); **`data_pattern`** stays deferred to the rules engine.
* **Small watchlists (< budget) are fully scanned every run** — the pools
  only bite at scale; existing behavior is locked by regression tests.
* **Coverage visibility**: every run summary carries a `coverage` block
  (pool sizes, scanned-this-run, cursor positions, budget); `GET
  /api/profiles/{key}/summary` exposes `watchlist_tiers` (pool sizes) and
  the profile row exposes the cursors.

Example: 30 tier-1 + 10 tier-2 identifiers with budget 20 → tier 1 takes its
10-share, tier 2 gets the remaining 10 (dynamic split — unused tier-1 share
is never wasted). 50 tier-2 identifiers with budget 20 → runs cover
kw[0:20], kw[20:40], kw[40:50]+wrap — full coverage in 3 runs.

Honest boundary: rotation is **coverage**, not **priority-by-value** within
tier 2 (all tier-2 types are equal); if a client needs keyword-priority
tiers, that is a config conversation, not a code change.

Remaining roadmap (not yet built):

* **`data_pattern` via the rules engine** over scanned repos.
* **Distributed workers** (sharding profiles/identifiers across worker
  processes) — cursor rotation makes single-worker scale viable; sharding
  is the next step if many large profiles run concurrently.

## Quick start (operator)

```bash
# 1. create a profile (admin)
curl -X POST http://127.0.0.1:8080/api/profiles \
  -H "Authorization: Bearer <admin-token>" -H "Content-Type: application/json" \
  -d '{"profile_key":"acme","client_name":"Acme Corp"}'

# 2. add watchlist identifiers (admin)
curl -X POST .../api/profiles/acme/identifiers -d '{"id_type":"email","value":"dev@acme.com"}'
curl -X POST .../api/profiles/acme/identifiers -d '{"id_type":"keyword","value":"acme-customer-export"}'

# 3. import the roster (admin)  -> company_user_id,full_name,email,department
# 4. run discovery (analyst+)
curl -X POST .../api/profiles/acme/discover -H "Authorization: Bearer <analyst-token>"

# 5. review + triage
curl .../api/profiles/acme/discoveries
```
