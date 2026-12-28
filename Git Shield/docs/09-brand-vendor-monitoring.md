# 09 - Brand & Vendor Monitoring

Closes the last flagged feature gap from the QA round. Status: the
**on-demand exposure checker is BUILT**; continuous scheduled sweeps are
**specified below** (they need GitHub search-quota planning before they can
run responsibly).

## 1. What is built (live now)

### Brand tokens (your assets to watch)
```
# Git Shield/.env
BRAND_TOKENS=acmecorp,acme payments,acme-payments.io
```
Comma-separated: brand names, product names, domains, vendor names,
employee-name patterns, etc. (max 20 stored).

### API (role-gated, audited)
| Endpoint | Role | What it does |
|---|---|---|
| `GET /api/brand/tokens` | Viewer | Lists configured tokens + config source |
| `GET /api/brand/exposure?terms=a,b,c` | Analyst | **Real GitHub search API** check for up to 5 terms per call: repo name/description matches, total counts, top-5 hits (repo, stars, last push). Per-term honest status (`ok` / `rate_limited` / `error`) — rate-limited terms are reported, never retried with invented data. Every check is audit-logged (`brand_exposure_check`). |

Requires `GITHUB_TOKEN` (real API results only — no token means an honest
400, never a fabricated scan).

### How to use it
1. Set `BRAND_TOKENS` in `.env`, restart
2. `GET /api/brand/exposure` (uses configured tokens) — or targeted:
   `?terms=acmecorp-keys,acme%20payments`
3. Triage hits like findings: legitimate (your orgs) vs. exposure
   (typosquats, leaked-credential repos, impersonation accounts)
4. Impersonation/exposure hits → takedown workflow:
   `POST /api/remediation/takedown-draft` (registrar_hosting / github_repo
   templates cover brand impersonation)

## 2. Spec: continuous brand monitoring (next iteration)

Designed but NOT built (honest status) — here is the agreed shape:

### Scheduler integration
- New scan type `brand_sweep` in the existing schedule system (scan
  schedules UI + `/api/scan/trigger`), daily by default
- Each sweep: for every brand token → GitHub repository search
  (`in:name,description`) + optional user/org search
  (`/search/users`, `search_users_and_orgs` already exists in the client)
- Results persist to a new `brand_exposures` table:
  `(id, term, repo_full_name, html_url, stars, pushed_at, first_seen,
  last_seen, disposition)` with SHA-256 dedup on (term, repo) — the same
  fingerprint discipline as findings

### Disposition workflow
- New hit → `brand_exposure_alerts` (mirrors dark_web_alerts shape)
- IRM alerting channels fire at configured severity (default: medium;
  high when stars > threshold or the repo contains your domains)
- Analyst dispositions: `ours` / `ignored` / `takedown` (→ draft workflow)
  / `false_positive` (allowlist per term+repo)

### Quota reality (why this is scheduled, not live)
- Authenticated search: **30 requests/min**, and searches cost quota
  differently than core API — a 20-token sweep with retries fits comfortably
  in a daily job with backoff (the client already implements it)
- Hourly sweeps are possible for ≤10 tokens; the scheduler must respect
  `X-RateLimit-Remaining` and pause (pattern exists in the scan pipeline)

### Vendor monitoring extension
- `VENDOR_DOMAINS` env: vendor/customer domains to watch in repo contents
  (the existing scanners already flag internal domains in findings — the
  vendor list plugs into the same DLP context rules, no new engine needed)
- Vendor *security-posture* monitoring (their CVEs/KEVs): the CISA KEV feed
  already lands in the threat map — a `vendor` filter on KEV items (match
  vendor names against VENDOR_DOMAINS/VENDORS list) is a small extension

## 3. Honesty rules (unchanged)
- Every hit shown is a REAL GitHub API result with its URL — clickable proof
- Rate limits/unconfigured tokens → honest status, never simulated sweeps
- Brand tokens are operator-supplied; the platform never invents targets