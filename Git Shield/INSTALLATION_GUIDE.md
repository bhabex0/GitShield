# GitShield Installation Guide

This guide covers local, Docker, and production-style installation for GitShield.

## 1. Prerequisites

- **Python 3.11+** (recommended)
- **pip** and virtual environment support
- **Git**
- A **GitHub Personal Access Token** (fine-grained, read access to repos you monitor) for real scans
- Optional: **Docker / Docker Compose** for container deployment
- Optional: **PostgreSQL** for production (SQLite works for local/dev)

## 2. Quick Local Install (Windows / Linux / macOS)

### 2.1 Clone and enter project
```bash
git clone https://github.com/bhabex0/GitShield.git
cd GitShield
```

### 2.2 Create and activate virtual environment

**Windows (PowerShell):**
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

**Linux/macOS:**
```bash
python -m venv .venv
source .venv/bin/activate
```

### 2.3 Install dependencies
```bash
pip install -r requirements.txt
```

### 2.4 Configure environment
```bash
# Windows PowerShell
Copy-Item .env.example .env

# Linux/macOS
cp .env.example .env
```

Edit `.env` and set at minimum:
- `GITHUB_TOKEN=` your GitHub token (for real GitHub scans)
- `DEMO_MODE=true` (optional, for local demo without real integrations)
- `GITSHIELD_ALLOW_DEMO=true` (required acknowledgement when `DEMO_MODE=true` and you start via `start_server.py`)
- `DASHBOARD_HOST=127.0.0.1`
- `DASHBOARD_PORT=8080`

> Never commit `.env` or real tokens. Demo mode is a development convenience
> only — it is rejected by `start_server.py` unless explicitly acknowledged,
> and the hardcoded demo tokens stop working when `DEMO_MODE=false`.

## 3. Initialize Database

```bash
# Recommended
make init

# Or direct
python -m src.main --init-db --config src/config.example.yaml
```

For default local setup, GitShield uses SQLite (`data/gitshield.db`) unless configured otherwise.

## 4. Run GitShield

### 4.1 Start dashboard/server

**Option A — `run_dashboard.py`** (defaults: `127.0.0.1:8080`, SQLite; watchdog auto-reload is opt-in via `DASHBOARD_RELOAD`):
```bash
python run_dashboard.py
```

**Option B — `start_server.py`** (demo mode requires an explicit acknowledgement):
```bash
# Linux/macOS
GITSHIELD_ALLOW_DEMO=true DEMO_MODE=true python start_server.py

# Windows PowerShell
$env:GITSHIELD_ALLOW_DEMO='true'; $env:DEMO_MODE='true'; python start_server.py
```
Without `GITSHIELD_ALLOW_DEMO=true`, demo mode refuses to start (this is intentional).

Open:
- Homepage: `http://localhost:8080/`
- Login: `http://localhost:8080/login`
- IRM Dashboard: `http://localhost:8080/IRM-dashboard`
- Analyst Dashboard: `http://localhost:8080/Analyst-dashboard`
- Viewer Dashboard: `http://localhost:8080/viewer-dashboard`
- Super Admin Dashboard: `http://localhost:8080/super-admin-dashboard`
- Monitor Dashboard: `http://localhost:8080/monitor`
- User Guide: `http://localhost:8080/guide`

### 4.2 Demo login tokens (only while `DEMO_MODE=true`)
- `irm-super-admin-token` (Super Admin — users, features, gateway, everything)
- `irm-admin-token` (Admin — settings, registry)
- `irm-analyst-token` (Analyst — triage, scans, audit)
- `irm-viewer-token` (Viewer — read-only)
- `api-service-token` (API — machine identity, read-only)

With no token at all, anonymous requests receive the demo Viewer role.
These tokens are **rejected entirely when `DEMO_MODE=false`**; production
installations issue real RBAC tokens from Super Admin → Users & Roles
(tokens are shown once at creation, stored as SHA-256 digests, and expire
after 30 days by default — `TOKEN_EXPIRY_SECONDS`).

## 5. Run a Scan

### Demo scan (no GitHub token required)
```bash
python -m src.main --demo --config src/config.example.yaml
```

### Real scan
```bash
python -m src.main --scan --config src/config.example.yaml
```

## 6. Docker Installation

### 6.1 Docker Compose (recommended)
```bash
# Copy env first
cp .env.example .env
# Edit .env

# Start
docker compose up -d --build
```

Check logs:
```bash
docker compose logs -f
```

Stop:
```bash
docker compose down
```

### 6.2 Docker only
```bash
docker build -t gitshield .
docker run --env-file .env -p 8080:8080 gitshield
```

## 7. Production Notes

- Set strong secrets (tokens, DB credentials) via environment/secret manager.
- Use PostgreSQL for production.
- Run behind HTTPS (reverse proxy / ingress).
- Set `DEMO_MODE=false` in production — the hardcoded demo tokens then stop
  working; create RBAC users in Super Admin → Users & Roles instead.
- Do NOT set `GITSHIELD_ALLOW_DEMO` in production.
- Token expiry is enforced (`TOKEN_EXPIRY_SECONDS`, default 30 days) — plan
  rotations; rate limiting is on by default (`RATE_LIMIT_MAX`/`RATE_LIMIT_WINDOW`).
- Restrict CORS/origins and dashboard exposure.
- Configure SMTP/Slack/Teams/webhook credentials only via environment/secret manager.
- Enable backups for DB and audit logs.

## 8. Kubernetes / Helm (Optional)

Project includes `k8s/` and `helm/` assets.

Typical flow:
```bash
# Review values/config first
# then deploy with your cluster tooling
kubectl apply -f k8s/
# or
helm install gitshield ./helm
```

Adjust image, secrets, ingress, and storage for your environment before deploying.

## 9. Troubleshooting

### Port already in use
- Change `DASHBOARD_PORT` in `.env`, or stop the process using port 8080.

### `ModuleNotFoundError`
- Ensure venv is activated and run `pip install -r requirements.txt`.

### GitHub API rate limit / auth errors
- Verify `GITHUB_TOKEN` is valid and has required read permissions.
- Wait for rate limit reset or use a token with adequate quota.

### DB errors on startup
- Run DB init/migrations as needed.
- For local reset (dev only), back up and recreate `data/gitshield.db`.

### Dashboard loads but APIs fail
- Check server console logs.
- Confirm `.env` is loaded and server started from project root.
- Verify token/auth header for protected endpoints.
- Sensitive endpoints (audit, exports, notifications, access logs) require
  Analyst-or-higher roles — a Viewer token gets `403` by design.

### `start_server.py` refuses to start in demo mode
- Demo mode needs BOTH `DEMO_MODE=true` and `GITSHIELD_ALLOW_DEMO=true`
  (explicit acknowledgement — prevents accidentally exposed demo instances).

### Demo tokens rejected (401)
- They only exist while `DEMO_MODE=true`. For production use RBAC-issued
  tokens (Super Admin → Users & Roles).

## 10. Useful Commands

```bash
# Start server (demo mode needs GITSHIELD_ALLOW_DEMO=true; or use run_dashboard.py)
GITSHIELD_ALLOW_DEMO=true DEMO_MODE=true python start_server.py

# Initialize DB
python -m src.main --init-db --config src/config.example.yaml

# Demo scan
python -m src.main --demo --config src/config.example.yaml

# Real scan
python -m src.main --scan --config src/config.example.yaml
```

## 11. Security Reminder

- Do not store real secrets in git (`.env`, `*.env`, vault keys are git-ignored).
- Use demo tokens only in local/dev — they are rejected when `DEMO_MODE=false`.
- Rotate tokens/credentials regularly (RBAC tokens expire after 30 days by default).
- Keep `GITSHIELD_ALLOW_DEMO` unset outside development machines.
