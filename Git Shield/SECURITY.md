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

## Defense layers (already active)

1. **`.gitignore`** — `*.env`, `data/`, `.venv/`, caches
2. **Pre-commit secret scanning** — `.pre-commit-config.yaml` (secret hooks run before every commit)
3. **CI secret gate** — GitHub Actions runs **Gitleaks** on every push/PR (`.github/workflows/ci.yml`, `secret-scan` job)
4. **GitHub push protection** — enabled on the repository; secret-shaped pushes are blocked server-side
5. **Data minimisation** — leaked-secret findings store redacted evidence + SHA-256 digests, never raw secrets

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