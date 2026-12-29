# GitShield Security & Secrets Handling

## Secrets policy (read this before configuring anything)

**Real credentials NEVER go into git.** All secrets live in the local,
gitignored `.env` file (created from `.env.example`), which is read at
server runtime and never committed:

| File | In git? | Contents |
|---|---|---|
| `.env` | **NO — gitignored** (`*.env` rule, `Git Shield/.gitignore`) | REAL secrets: GITHUB_TOKEN, SMTP_PASSWORD, webhook URLs, tokens |
| `.env.example` | Yes | PLACEHOLDERS ONLY (`your-app-password`, `your_github_personal_access_token_here`) — safe to publish |
| `data/gitshield.db` | **NO — gitignored** (`data/` rule) | Live database (findings, users, audit trail) |

Verified 2026-12-28: `.env` has never appeared in any commit on any branch
(`git log --all -- "**/.env"` is empty); only `.env.example` templates are
tracked.

## IP access control (allow/blocklist) — added 2026-12-28

Super Admin managed IP rules close the platform's former gap (rate
limiting only). Enforcement middleware runs after the rate limiter and
before routing:

- **Blocklist mode (default, safe):** deny-listed IPs receive 403; every
  blocked attempt is recorded in the tamper-evident audit ledger
  (`ip_blocked` events, viewable in Super Admin → Governance → IP Access
  Control)
- **Allowlist mode (explicit opt-in, confirm dialog in UI):** only
  allow-listed IPs pass
- **Loopback (127.0.0.0/8, ::1) is ALWAYS allowed** — emergency lockout
  safety; console/SSH recovery is never locked out
- **Emergency kill-switch:** `GITSHIELD_IP_ACCESS_DISABLED=true` bypasses
  enforcement entirely
- **Trusted proxies:** `X-Forwarded-For` is honoured ONLY when the direct
  peer is listed in `GITSHIELD_TRUSTED_PROXIES` (CIDRs) — direct clients
  cannot spoof their address via the header
- **Failure policy:** blocklist mode fails open on internal store errors
  (availability); allowlist mode fails closed when the rule store is
  completely unavailable (loopback remains reachable for recovery)
- Rules: single IPs or CIDRs (`203.0.113.7`, `198.51.100.0/24`), allow or
  deny, optional reason, creator + timestamp, all changes audited
  (`ip_rule_added` / `ip_rule_removed` / `ip_mode_changed`)
- API (Super Admin only): `GET/POST /api/security/ip-rules`,
  `DELETE /api/security/ip-rules/{id}`, `POST /api/security/ip-mode`,
  `GET /api/security/ip-blocks`

## Response workflows (added 2026-12-28)

- **Rotation cases from findings:** `POST /api/rotation/cases/from-finding/{id}`
  opens a pre-filled, SLA-dated case (provider inferred from the finding);
  analysts drive status/notes via `/api/rotation/cases/*`. Deliberately
  analyst-confirmed — auto-revoking cloud keys can break production.
- **Takedown guidance:** `/api/remediation/takedown-templates` (GitHub,
  cloud providers, paste sites, registrar/hosting, legal) and
  `POST /api/remediation/takedown-draft` produce evidence-referenced
  request DRAFTS. Drafts are never auto-sent; a human files them.
- **Brand/vendor exposure:** `GET /api/brand/exposure` (real GitHub search
  API, `BRAND_TOKENS` config, honest rate-limit reporting, audited).
  Continuous-sweep spec: `docs/09-brand-vendor-monitoring.md`.

## Infrastructure layer: reverse proxy / WAF

Platform IP rules guard the app; a proxy/WAF filters before it. Setup guide:
`docs/07-reverse-proxy-waf.md` (Nginx + fail2ban, Caddy, Cloudflare, origin
firewall). **Trusted-proxy wiring is mandatory:** `GITSHIELD_TRUSTED_PROXIES`
must list your proxy so the platform sees real client IPs (and ignores
spoofed headers from everyone else). HA/replication path:
`docs/08-ha-replication.md`.

## Defense layers (already active)

1. **`.gitignore`** — `*.env`, `data/`, `.venv/`, caches (verified: no `.env`
   ever committed — full git-history scan clean, 2026-12-29)
2. **Pre-commit secret scanning** — `.pre-commit-config.yaml` (secret hooks run before every commit)
3. **CI secret gate** — GitHub Actions runs **Gitleaks** on every push/PR (`.github/workflows/ci.yml`, `secret-scan` job)
4. **GitHub push protection** — enabled on the repository; secret-shaped pushes are blocked server-side
5. **Data minimisation** — leaked-secret findings store redacted evidence + SHA-256 digests, never raw secrets
6. **Two-tier rate limiting** — strict bucket on credential endpoints (brute-force defense), generous bucket for dashboard polling (2026-12-29)
7. **Alert suppression** — fingerprint dedup, severity floor, per-window rate limit, circuit breaker, quiet hours (inbox-flood defense)
8. **Deployment checker** — `scripts/deploy_check.py` verifies any machine before/after deploys (secrets presence by NAME only — values are never printed)

## Self-update security (zip uploads, added 2026-12-30)

The Settings → Updates engine is a privileged surface by nature (it writes
code). Hardening, all enforced in `src/dashboard/update_api.py` + 13 tests:

- **Super Admin only** on every endpoint; every action audited
  (`system_update_uploaded/_applied/_rolled_back/_deps/_restart`)
- **Protected paths never touched**: `.env*`, `src/config.yaml`, `data/**`,
  `git-shield/**`, `AGENTS.md` — an update can never overwrite secrets,
  instance config or state
- **Deletions are report-only** — an update never removes files
- **Zip defenses**: size caps (upload 200 MB / extract 500 MB / 20k files),
  path-escape (zip-slip) rejection, symlink members skipped, non-GitShield
  zips refused (marker check), ambiguous roots refused
- **Automatic backups before apply**: database (sqlite backup API) + every
  overwritten file; rollback restores them
- **Dependency installs are a separate explicit action** (pip executes
  code — never bundled into apply)
- **Restart refuses dead states**: validated executable/cwd before the
  helper kills the process; `GITSHIELD_UPDATE_RESTART_DISABLED=1` opts out
- **Line-ending-aware diffs** — CRLF/LF noise never masks a real change

## If a secret IS ever exposed (emergency procedure)

Assume it is compromised — act in this order:

1. **Revoke/rotate the secret FIRST** (renders the leak useless):
   - Outlook/Microsoft app password: account.live.com → Security → more security options → App passwords → remove it; generate a new one
   - GitHub token: github.com → Settings → Developer settings → Personal access tokens → revoke + reissue
   - Slack/Teams webhook: delete the webhook in the app and recreate
2. **Purge it from git history** if it was ever committed:
   `git filter-repo --path "Git Shield/.env" --invert-paths` (or BFG), then force-push and ask collaborators to re-clone
3. **Rotate anything adjacent** (same password reused elsewhere? DB credentials? API tokens in the same file?)
4. **Check the blast radius**: GitHub → repo → Security → secret scanning alerts; server audit log (`/api/audit`) for unauthorized access
5. **Restart the dashboard** after updating `.env` (env is read at startup)

## Configuring alerts safely (email/SMTP)

```
# Git Shield/.env  (LOCAL ONLY - never commit, never share)
IRM_EMAIL_TO=you@your-mailbox
SMTP_HOST=smtp-mail.outlook.com     # or your provider
SMTP_PORT=587
SMTP_USER=you@your-mailbox
SMTP_PASSWORD=<app password>        # NOT your account password
SMTP_FROM=you@your-mailbox
```

Notes:
- Microsoft/Outlook rejects plain account passwords for SMTP — an **app
  password** (requires 2FA) is needed; if your mailbox cannot create one,
  use a different provider or an SMTP relay.
- Recipients set via `IRM_EMAIL_TO` take precedence over config-file lists;
  placeholder addresses (`*.example`, `example.com`) are filtered out and
  never receive alerts.
- Test after configuring: dashboard → Integrations → test notification (or
  `POST /api/integrations/test-notification`). Results are reported
  honestly — a failed send is never reported as sent.

## Reporting vulnerabilities

Open a private security advisory on the repository, or contact the
maintainer. Do not file public issues containing exploit details or
leaked credentials.