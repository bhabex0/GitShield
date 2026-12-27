# git-shield-audit — GitHub webhook alert & anomaly pipeline

Lightweight, single-file Python service (stdlib only — no Flask/FastAPI/requests)
that receives GitHub repository webhooks, validates the HMAC signature, runs
configurable anomaly rules, and routes alerts to Slack, Microsoft Teams, Email,
and SMS (Twilio).

## ⚠️ Platform limitation — read first

GitHub/GitLab **webhooks do not include** end-user IP, OS, browser, device
fingerprint, screen size, timezone, ISP name, lat/long, or the IP used for
`clone`/`download`/`push`. Those require a **client-side agent** installed on
every developer's machine.

This webhook-only service:
- extracts only what GitHub actually sends (actor, repo, ref, commit SHA, timestamp),
- logs `device_fp`, `os`, `browser`, `geo`, `isp` as `null` with a clear marker,
- **never fabricates** client-side fingerprinting or geolocation,
- does **not** collect PII beyond what the platform exposes.

If you need true clone-source IP / device fingerprinting, build a small client
agent that phones home on `git clone`/`push` and POSTs to this same `/` endpoint
with those extra fields — `evaluate()` will pick them up automatically.

## Supported trigger events

| Event | What GitHub sends | Notes |
|---|---|---|
| `push` | actor, repo, ref, before/after, `forced` | force-push detectable via `forced == true` |
| `pull_request` | actor, repo, ref, head.sha, `files_changed` | large-PR detection |
| `create` | actor, repo, ref | branch/tag creation |
| `delete` | actor, repo, ref | branch/tag deletion |
| `release` | actor, repo, tag_name | release published |
| `fork` | actor, repo | repo forked |
| `member` | actor, target | membership change |
| `public` | actor, repo | repo visibility changed to public |
| `repository` | actor, repo | repository config changed |

Not available as webhook events: `clone`, `download`, `modify`, `rename`,
`upload files`, `branch_protection_bypass` (standalone), `upload in dark web`.
These map to the closest available event (e.g. force-push → `push` with
`forced == true`; public exposure → `public`).

## Files

| File | Purpose |
|---|---|
| `git_shield_audit.py` | Webhook receiver + rule engine + notifier (< 200 lines) |
| `rules.yaml` | Anomaly rules + thresholds (editable, no code change) |
| `.env.example` | Copy to `.env` and fill secrets |
| `README.md` | This file |

## 1. Install

```bash
cd git_shield_audit
cp .env.example .env
# edit .env with your secrets (see below)
python -m venv .venv
.venv\Scripts\activate   # Windows: .venv\Scripts\activate
python git_shield_audit.py
```

No `pip install` required (stdlib only).

## 2. Configure `.env`

Copy `.env.example` to `.env` and set:

| Variable | Purpose |
|---|---|
| `GITHUB_WEBHOOK_SECRET` | HMAC secret; must match GitHub webhook secret exactly |
| `SLACK_WEBHOOK_URL` | Incoming webhook URL for Slack |
| `TEAMS_WEBHOOK_URL` | Incoming webhook URL for Microsoft Teams |
| `SMTP_HOST` / `SMTP_PORT` / `SMTP_USER` / `SMTP_PASS` | Outbound email |
| `ALERT_EMAIL_TO` | Email recipient for HIGH/CRIT |
| `TWILIO_ACCOUNT_SID` / `TWILIO_AUTH_TOKEN` | SMS for CRIT only |
| `TWILIO_FROM` / `TWILIO_TO` | Twilio from/to phone numbers |
| `PORT` | HTTP listen port (default 8080) |
| `QUIET_HOURS_START/END` | IST window to suppress non-CRIT (default 0–7) |
| `ALLOWLIST_LOGINS` | Comma-separated logins that never alert (bots) |

## 3. Configure GitHub webhook

1. In GitHub: **Settings → Webhooks → Add webhook**
2. **Payload URL:** `http://<your-host>:<PORT>/` (must be publicly reachable by GitHub; use ngrok for local dev)
3. **Secret:** paste the value from `GITHUB_WEBHOOK_SECRET`
4. **Content type:** `application/json`
5. **Events:** select `push`, `pull_request`, `create`, `delete`, `release`, `fork`, `member`, `public`, `repository`
6. Click **Add webhook**. GitHub sends a `ping` — you should see a `200` in the service logs.

## 4. Run

```bash
python git_shield_audit.py
# service listens on http://0.0.0.0:8080/
```

## 5. Test with `curl`

Use your `GITHUB_WEBHOOK_SECRET` to compute the HMAC:

```bash
SECRET="changeme_webhook_secret_32chars"
PAYLOAD='{"ref":"refs/heads/main","forced":true,"after":"a1b2c3d","repository":{"full_name":"company/git-shield"},"sender":{"login":"alice","id":12345}}'
SIG=$(printf '%s' "$PAYLOAD" | openssl dgst -sha256 -hmac "$SECRET" | sed 's/^.* //')
curl -X POST http://localhost:8080/ \
  -H "Content-Type: application/json" \
  -H "X-Hub-Signature-256: sha256=$SIG" \
  -d "$PAYLOAD"
```

You should see the alert printed to stdout (LOW/MED without Slack configured) or
delivered to Slack/Teams/Email depending on severity.

Test a missing-fields (tampering) case:
```bash
curl -X POST http://localhost:8080/ \
  -H "Content-Type: application/json" \
  -H "X-Hub-Signature-256: sha256=deadbeef" \
  -d '{}'
# -> 401 Unauthorized
```

## Anomaly rules (`rules.yaml`)

Edit thresholds without touching code. Current rules:

| Rule | Event | Condition | Severity | Route |
|---|---|---|---|---|
| force-push to protected branch | push | `forced == true` | HIGH | Slack + Teams + Email |
| PR > 100 files changed | pull_request | `files_changed > 100` | MED | Slack |
| new account (< 7 days) pushing | push | `new_account` | HIGH | Slack + Teams + Email |
| repository made public | public | `missing_fields` | CRIT | Slack + Teams + Email + SMS |
| branch protection bypass | push | `forced == true` | CRIT | Slack + Teams + Email + SMS |
| webhook payload missing fields | push | `missing_fields` | MED | Slack |

Supported condition tokens: `forced == true`, `files_changed > 100`,
`new_account`, `missing_fields`.

## Notification routing

| Severity | Destination |
|---|---|
| LOW | log only (stdout) |
| MED | Slack `#security` |
| HIGH | Slack + Teams + Email to security lead |
| CRIT | Slack + Teams + Email + SMS (Twilio) to all leads |

Quiet hours (IST, default 00:00–07:00) suppress everything except CRIT.

## Message format (Slack / Teams)

```
🔔 [HIGH] git-shield-alert
─────────────────────────────
Actor: @alice (id: 12345)
Action: push
Repo: company/git-shield
Branch: refs/heads/main
Commit: a1b2c3d
Time: 2026-12-16T14:32:01Z
IP: 203.0.113.42
Rule: force-push to protected branch
─────────────────────────────
```

## Event → log → alert → destination map

| GitHub webhook event | Fields logged | Alert rule that fires | Severity | Destination |
|---|---|---|---|---|
| `push` | actor.login/id/email, repo.full_name, ref, commit SHA, ts, IP | force-push to protected branch | HIGH | Slack + Teams + Email |
| `push` (forced) | same | branch protection bypass | CRIT | Slack + Teams + Email + SMS |
| `pull_request` | actor, repo, ref, head SHA, files_changed | PR > 100 files changed | MED | Slack |
| `create` | actor, repo, ref, ts | new account (< 7 days) | HIGH | Slack + Teams + Email |
| `delete` | actor, repo, ref, ts | — | MED | Slack |
| `release` | actor, repo, tag, ts | — | MED | Slack |
| `public` | actor, repo, ts | repository made public | CRIT | Slack + Teams + Email + SMS |
| `fork` | actor, repo, ts | fork + large push | MED | Slack |
| `member` | actor, target, ts | — | LOW | log only |

## What is NOT collected (by design)

- Clone/download IP — GitHub does not send it in webhooks
- OS, browser, device fingerprint, screen size, timezone — client-side only
- ISP name, lat/long — requires geolocation enrichment of an IP we don't receive
- PII beyond GitHub's exposed fields

Add a client-side agent to capture those and POST them to this same endpoint;
the rule engine will include them in the alert payload.

## Security notes

- Rotate `GITHUB_WEBHOOK_SECRET` regularly.
- Run behind TLS in production (HTTPS deferred until you provide a localhost cert).
- Restrict `ALLOWLIST_LOGINS` to trusted automation accounts only.
- Never commit real `.env` values to version control.
