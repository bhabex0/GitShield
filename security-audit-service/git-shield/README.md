# git-shield

Lightweight GitHub webhook audit & alerting pipeline. Single Python file, no framework dependencies.

## Features

- **Event capture**: GitHub webhooks (push, fork, PR, create, delete, release, member, public, force-push, branch protection bypass)
- **Anomaly detection**: 12 configurable rules with thresholds in `rules.yaml`
- **Multi-channel notifications**: Slack, Teams, Email, SMS (Twilio)
- **Severity routing**: LOW (log) → MED (Slack) → HIGH (Slack+Teams+Email) → CRIT (all + SMS)
- **IP enrichment**: Geolocation via ipinfo.io (optional)
- **Allowlist**: Trusted bots/accounts never trigger alerts
- **Quiet hours**: Suppress non-CRIT alerts during configured window

## Quick Start

### 1. Install dependencies

```bash
pip install pyyaml requests twilio
```

### 2. Configure

```bash
cp .env.example .env
# Edit .env with your credentials
```

### 3. Run

```bash
python git_shield.py
# Listens on port 8080
```

### 4. Expose publicly (for GitHub webhook delivery)

```bash
# Using ngrok (dev)
ngrok http 8080

# Or deploy to Cloud Run, Fly.io, Render, etc.
```

### 5. Configure GitHub webhook

1. Go to **Repo Settings → Webhooks → Add webhook**
2. **Payload URL**: `https://your-domain.com/webhook`
3. **Content type**: `application/json`
4. **Secret**: Paste your `WEBHOOK_SECRET` from `.env`
5. **Events**: Select "Let me select individual events" and check:
   - Pushes
   - Pull requests
   - Forks
   - Releases
   - Create (tags/branches)
   - Delete (branches/tags)
   - Member
   - Public
   - Branch or tag creation
   - Branch protection rule
   - Push (force push detected via `forced` field)
6. **Active**: ✓

### 6. Test with curl

```bash
curl -X POST http://localhost:8080/webhook \
  -H "Content-Type: application/json" \
  -H "X-Hub-Signature-256: sha256=$(echo -n '{}' | openssl dgst -sha256 -hmac "your_secret" | cut -d' ' -f2)" \
  -d '{"action":"push","actor":{"login":"testuser","id":12345},"repo":{"full_name":"company/repo"},"ref":"refs/heads/main","forced":true}'
```

## Configuration

### `.env` variables

| Variable | Required | Description |
|----------|----------|-------------|
| `WEBHOOK_SECRET` | Yes | GitHub webhook secret for signature verification |
| `SLACK_WEBHOOK` | No | Slack incoming webhook URL |
| `TEAMS_WEBHOOK` | No | Teams incoming webhook URL |
| `EMAIL_SMTP` | No | SMTP server (e.g., smtp.gmail.com) |
| `EMAIL_PORT` | No | SMTP port (default 587) |
| `EMAIL_USER` | No | SMTP username |
| `EMAIL_PASS` | No | SMTP password/app password |
| `EMAIL_TO` | No | Comma-separated recipients |
| `TWILIO_SID` | No | Twilio Account SID |
| `TWILIO_TOKEN` | No | Twilio Auth Token |
| `TWILIO_FROM` | No | Twilio verified sender number |
| `TWILIO_TO` | No | Comma-separated destination numbers |
| `IPINFO_TOKEN` | No | ipinfo.io token for IP geolocation |
| `ALLOWLIST` | No | Comma-separated trusted GitHub logins/IDs |
| `QUIET_START` | No | Quiet hours start (UTC, default 0) |
| `QUIET_END` | No | Quiet hours end (UTC, default 7) |

### `rules.yaml`

Each rule has:
- `name`: Unique identifier
- `condition`: Rule type (see below)
- `threshold`: Numeric threshold
- `window_seconds`: Time window for rate-based rules
- `severity`: LOW, MED, HIGH, CRIT

**Conditions:**
- `clone_rate` - Clones per account per window
- `force_push_protected` - Force-push to protected branch
- `fork_then_mass_push` - Fork + push with >N files
- `new_account` - Account age < N days
- `auth_failures` - Failed auth per IP per window
- `webhook_tampering` - Missing required fields
- `public_repo` - Repo visibility changed to public
- `branch_protection_bypass` - Protection rules bypassed

## Event Mapping Table

| GitHub Event | Webhook `action` | Logged Fields | Rules Triggered | Notification Channels |
|--------------|------------------|---------------|-----------------|----------------------|
| `push` (normal) | `push` | actor, repo, ref, commit_sha, forced=false | clone_rate* | LOW (log) |
| `push` (force) | `push` | actor, repo, ref, commit_sha, forced=true | force_push_protected | CRIT |
| `fork` | `fork` | actor, repo | fork_then_mass_push, new_account | MED |
| `pull_request` | `opened`/`closed`/`merged` | actor, repo, ref, pr_number | new_account | LOW |
| `create` (tag) | `create` | actor, repo, ref, ref_type=tag | tag_release | LOW |
| `create` (branch) | `create` | actor, repo, ref, ref_type=branch | delete_branch | LOW |
| `delete` (branch) | `delete` | actor, repo, ref | delete_branch | MED |
| `delete` (tag) | `delete` | actor, repo, ref | tag_release | LOW |
| `release` | `published` | actor, repo, tag | tag_release | LOW |
| `member` | `added`/`removed` | actor, repo, member | member_added | MED |
| `public` | `public` | actor, repo | public_repo | CRIT |
| `branch_protection_rule` | `created`/`edited`/`deleted` | actor, repo, rule | branch_protection_bypass | CRIT |
| `workflow_run` | `completed` | actor, repo, conclusion | secret_exposure* | HIGH |

*Requires additional processing (not in base webhook payload)

## Severity Routing

| Severity | Slack | Teams | Email | SMS |
|----------|-------|-------|-------|-----|
| LOW | - | - | - | - |
| MED | ✓ | - | - | - |
| HIGH | ✓ | ✓ | ✓ | - |
| CRIT | ✓ | ✓ | ✓ | ✓* |

*Outside quiet hours only

## Example Alert

```
🔔 [CRIT] git-shield-alert
─────────────────────────────
Actor: @johndev (id: 1234567)
Action: push
Repo: company/git-shield
Branch: main
Commit: a1b2c3d
Time: 2026-12-16T14:32:01Z
IP: 203.0.113.42 (San Francisco, CA, US)
Rule: Force-push to protected branch
─────────────────────────────
```

## Notes on Data Collection

This system **only uses data provided by GitHub webhooks**:
- Actor info (login, ID, public email)
- Repository metadata
- Commit/branch/tag references
- IP address (from webhook delivery, not client-side)
- Timestamps

**No client-side tracking**: No browser fingerprinting, device info, screen size, geolocation beyond IP, or PII beyond what GitHub exposes via API/IP enrichment.

## Deployment

### Docker

```dockerfile
FROM python:3.11-slim
WORKDIR /app
COPY git_shield.py rules.yaml .env ./
RUN pip install pyyaml requests twilio
CMD ["python", "git_shield.py"]
```

### Cloud Run / Fly.io / Render

- Set environment variables from `.env`
- Expose port 8080
- Ensure public HTTPS URL for GitHub webhook

## License

MIT