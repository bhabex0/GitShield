# git-shield: GitHub Security Audit & Alerting Platform

> **Real-time security monitoring for GitHub repositories** — Detect anomalies, receive instant alerts, and maintain compliance with a beautiful, responsive dashboard.

---

## 🎯 Overview

git-shield is a comprehensive security audit and alerting platform for GitHub repositories. It captures webhook events in real-time, applies intelligent anomaly detection rules, and routes alerts through multiple notification channels (Slack, Microsoft Teams, Email, SMS) based on severity.

---

## Running locally (live backend + dashboard)

Requirements: Python 3.11+ and Node 18+.

**1. Start the API** (FastAPI + SQLite; seeds demo data on first run):

```bash
cd git-shield
pip install -r backend/requirements.txt
python -m uvicorn backend.main:app --host 127.0.0.1 --port 8080
```

- SQLite database: `git-shield/data/git_shield.db` (override with `GIT_SHIELD_DB`; skip demo seeding with `GIT_SHIELD_SEED=0`).
- REST API under `/api`; live WebSocket stream at `/ws`.
- GitHub webhooks: `POST /api/webhook/github` (HMAC-SHA256 verified when `webhook_secret` is set). Generic events: `POST /api/ingest`.
- Backend tests: `python -m pytest` from the `git-shield` directory.

**2. Start the dashboard** (Vite proxies `/api` and `/ws` to port 8080):

```bash
cd git-shield/frontend
npm install
npm run dev
```

Open http://localhost:3000.

### Key Capabilities

| Category | Features |
|----------|----------|
| **Event Capture** | GitHub webhooks (push, fork, PR, create, delete, release, member, public, branch protection) |
| **Anomaly Detection** | 12 configurable rules (clone rate, force-push, fork+push, new accounts, auth failures, etc.) |
| **Multi-channel Alerts** | Slack, Microsoft Teams, Email (SMTP), SMS (Twilio) with severity-based routing |
| **Real-time Dashboard** | React/TypeScript dashboard with live updates via WebSocket |
| **RBAC & Access Control** | Role-based permissions, session management, allowlists |
| **Privacy & Compliance** | IP enrichment (optional), data minimization, GDPR-ready |
| **Audit Trail** | Complete event log with search, filter, and CSV export |

---

## 🏗 Architecture

```
┌─────────────────┐     ┌──────────────────┐     ┌─────────────────┐
│   GitHub/GitLab │────▶│   git-shield     │────▶│  Notifications  │
│   Webhooks      │     │   Pipeline       │     │  Slack/Teams/   │
└─────────────────┘     └────────┬─────────┘     │  Email/SMS      │
                                 │               └─────────────────┘
                    ┌────────────▼────────┐
                    │  Anomaly Detection  │
                    │  (12 Rules Engine)  │
                    └────────┬────────────┘
                             │
                    ┌────────▼────────┐
                    │  WebSocket Push │◀──▶ React Dashboard
                    └─────────────────┘
```

---

## 🚀 Quick Start

### Prerequisites

- Python 3.11+
- Node.js 18+
- PostgreSQL 14+ (or use Docker Compose)
- GitHub App or Webhook secret

### 1. Clone & Configure

```bash
git clone https://github.com/your-org/git-shield
cd git-shield

# Backend
cd security-audit-service
cp .env.example .env
# Edit .env with your credentials

# Frontend
cd ../git-shield/frontend
npm install
```

### 2. Configure GitHub Webhook

1. Go to **Repository Settings → Webhooks → Add webhook**
2. **Payload URL**: `https://your-domain.com/webhook`
3. **Content type**: `application/json`
3. **Secret**: Paste your `WEBHOOK_SECRET` from `.env`
4. **Events**: Select individual events → check:
   - ✅ Pushes
   - ✅ Pull requests
   - ✅ Forks
   - ✅ Releases
   - ✅ Create (tags/branches)
   - ✅ Delete (branches/tags)
   - ✅ Member
   - ✅ Public
   - ✅ Branch protection rule
   - ✅ Workflow run (for secret scanning)

### 3. Run with Docker (Recommended)

```bash
cd security-audit-service
docker-compose up -d
```

This starts:
- PostgreSQL + TimescaleDB
- Redis (caching/sessions)
- Backend API (port 8080)
- Frontend (port 3000)
- Prometheus + Grafana (monitoring)

### 4. Access Dashboard

Open http://localhost:3000 — you'll see the git-shield dashboard with real-time events.

---

## 📖 User Guide

### For Security Analysts

#### Dashboard Overview

The dashboard provides a real-time security posture view:

1. **Stat Cards** — Events, alerts, unique actors, IPs (24h/7d/30d)
2. **Events Timeline** — Hourly activity bar chart
3. **Recent Events Table** — Latest 15 events with actor, repo, IP, forced push indicator
4. **Alerts by Severity** — Visual breakdown (CRIT/HIGH/MED/LOW)
5. **Top Actions** — Most frequent actions (push, fork, PR, etc.)
6. **Top Actors** — Most active users

#### Investigating Events

1. Click any row in **Recent Events** to see:
   - Full event payload (JSON, copyable)
   - Timeline with IP enrichment (city, region, ISP)
   - Actor details (account age, email if public)
   - Commit/ref details with GitHub link

#### Managing Alerts

1. Go to **Alerts** page
2. Filter by severity, acknowledgment status, date range
3. Click alert to see:
   - Full alert message
   - Timeline (created → acknowledged)
   - Deduplication key
   - Raw alert data
4. Click **Acknowledge** to mark as handled

#### Configuring Detection Rules

1. Go to **Rules** page
2. Click **Add Rule** or edit existing
3. Configure:
   - **Name** — Unique identifier
   - **Description** — What it detects
   - **Condition** — Rule type (clone_rate, force_push_protected, etc.)
   - **Threshold** — Numeric threshold
   - **Window** — Time window in seconds (0 = instant)
   - **Severity** — LOW/MED/HIGH/CRIT
4. Save — rules apply immediately

#### Configuring Notifications

1. Go to **Settings** page
2. Configure channels:
   - **Slack** — Incoming webhook URL
   - **Teams** — Incoming webhook URL
   - **Email** — SMTP host, port, credentials, recipients
   - **SMS (Twilio)** — Account SID, token, from/to numbers
2. Set **Allowlist** — Trusted bots/users (comma-separated)
3. Set **Quiet Hours** — UTC hours to suppress non-CRIT alerts
4. Test each channel with the **Test** button

---

### For Administrators

#### RBAC Configuration

1. Go to **Settings → RBAC** (or configure via `rules.yaml`)
2. Default roles:
   - **admin** — Full access
   - **analyst** — Read alerts, events, create rules
   - **viewer** — Read-only dashboard
   - **webhook_processor** — Ingest only
3. Create custom roles with granular permissions

#### Privacy Settings

- **IP Enrichment** — Enable ipinfo.io token for geo lookup
- **Allowlist** — Add trusted bots (github-actions[bot], dependabot[bot])
- **Quiet Hours** — Suppress MED/LOW alerts during off-hours (default 00:00-07:00 UTC)
- **Data Retention** — Configure in `config.yaml` (default 30 days)

---

## 🔧 Configuration Reference

### Environment Variables (`.env`)

```bash
# GitHub Webhook
WEBHOOK_SECRET=your_github_webhook_secret

# Slack
SLACK_WEBHOOK=https://hooks.slack.com/services/XXX/XXX/XXX

# Microsoft Teams
TEAMS_WEBHOOK=https://outlook.office.com/webhook/XXX

# Email (SMTP)
EMAIL_SMTP=smtp.gmail.com
EMAIL_PORT=587
EMAIL_USER=security@company.com
EMAIL_PASS=app_password
EMAIL_TO=security@company.com,cto@company.com

# Twilio SMS
TWILIO_SID=ACXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX
TWILIO_TOKEN=your_auth_token
TWILIO_FROM=+15551234567
TWILIO_TO=+15559876543,+15559876544

# IP Enrichment
IPINFO_TOKEN=your_ipinfo_token

# Access Control
ALLOWLIST=github-actions[bot],dependabot[bot],renovate[bot]

# Quiet Hours (UTC)
QUIET_START=0
QUIET_END=7
```

### Detection Rules (`rules.yaml`)

```yaml
- name: "clone_rate"
  condition: "clone_rate"
  threshold: 5
  window_seconds: 600
  severity: "HIGH"

- name: "force_push_protected"
  condition: "force_push_protected"
  threshold: 1
  window_seconds: 0
  severity: "CRIT"

- name: "fork_then_mass_push"
  condition: "fork_then_mass_push"
  threshold: 100
  window_seconds: 300
  severity: "HIGH"

- name: "new_account"
  condition: "new_account"
  threshold: 7
  window_seconds: 0
  severity: "MED"

- name: "auth_failures"
  condition: "auth_failures"
  threshold: 3
  window_seconds: 900
  severity: "HIGH"

- name: "public_repo"
  condition: "public_repo"
  threshold: 1
  window_seconds: 0
  severity: "CRIT"
```

---

## 🔌 API Reference

### Webhook Endpoint

```
POST /webhook
Headers:
  X-Hub-Signature-256: sha256=...
Content-Type: application/json
```

### REST API

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/events` | GET | List events (paginated, filterable) |
| `/api/events/{id}` | GET | Get event details |
| `/api/alerts` | GET | List alerts (paginated, filterable) |
| `/api/alerts/{id}` | GET | Get alert details |
| `/api/alerts/{id}/acknowledge` | POST | Acknowledge alert |
| `/api/rules` | GET | List detection rules |
| `/api/rules` | POST | Create rule |
| `/api/rules/{name}` | PATCH | Update rule |
| `/api/rules/{name}` | DELETE | Delete rule |
| `/api/config` | GET | Get configuration |
| `/api/config` | PATCH | Update configuration |
| `/api/stats` | GET | Dashboard statistics |
| `/api/health` | GET | Health check |

### WebSocket

```
WS /ws
Messages:
  { "type": "alert", "payload": Alert }
  { "type": "event", "payload": WebhookEvent }
  { "type": "stats", "payload": DashboardStats }
  { "type": "config", "payload": Config }
```

---

## 🛡 Security Features

### Data Protection
- **Field-level encryption** — AES-256-GCM for sensitive fields
- **TLS 1.3** — Enforced for all connections
- **Webhook verification** — HMAC-SHA256 signature verification
- **IP hashing** — Rotating salt hash or truncation for privacy

### Access Control
- JWT-based authentication
- Role-based permissions (RBAC)
- Session management with idle timeout
- Concurrent session limits

### Privacy
- **No client-side tracking** — No fingerprinting, cookies, or analytics
- **IP enrichment opt-in** — Only with ipinfo.io token
- **Data minimization** — Only stores what GitHub provides
- **GDPR-ready** — Data subject rights, retention policies

---

## 📦 Deployment

### Docker Compose (Production)

```yaml
# docker-compose.yml includes:
services:
  postgres: timescaledb/timescaledb:latest-pg14
  redis: redis:7-alpine
  backend: git-shield-backend
  frontend: git-shield-frontend
  prometheus: prom/prometheus
  grafana: grafana/grafana
  alertmanager: prom/alertmanager
```

### Kubernetes

```bash
kubectl apply -f k8s/
# Includes: Deployment, Service, Ingress, ConfigMap, Secret
```

### Environment-Specific Configs

```bash
# Development
cp .env.example .env.development

# Staging
cp .env.example .env.staging

# Production
cp .env.example .env.production
```

---

## 🧪 Testing

### Backend Tests

```bash
cd security-audit-service
pytest src/security_audit/tests/ -v --cov=src/security_audit --cov-fail-under=80
```

### Frontend Tests

```bash
cd git-shield/frontend
npm run test
npm run lint
```

### Integration Tests

```bash
# Start services
docker-compose -f docker-compose.test.yml up -d

# Run integration tests
pytest src/security_audit/tests/test_integration.py -v
```

---

## 📊 Monitoring & Observability

### Metrics (Prometheus)

| Metric | Description |
|--------|-------------|
| `git_shield_events_total` | Total webhook events received |
| `git_shield_alerts_total` | Alerts generated by severity |
| `git_shield_detection_latency_seconds` | Detection engine latency |
| `git_shield_webhook_verification_failures` | Invalid signatures |

### Grafana Dashboards

Pre-built dashboards included:
- **Security Overview** — Events, alerts, trends
- **Detection Engine** — Rule performance, latency
- **Webhook Health** — Delivery rates, errors
- **System Resources** — CPU, memory, DB connections

---

## 🤝 Contributing

1. Fork the repository
2. Create feature branch (`git checkout -b feature/amazing-feature`)
3. Commit changes (`git commit -m 'Add amazing feature'`)
4. Push to branch (`git push origin feature/amazing-feature`)
5. Open Pull Request

### Code Standards

- Python: Black, Ruff, mypy
- TypeScript: ESLint, Prettier, strict mode
- Tests required for new features
- Coverage ≥ 80%

---

## 📄 License

MIT License — see [LICENSE](LICENSE) for details.

---

## 🆘 Support

- **Documentation** — [docs.git-shield.io](https://docs.git-shield.io)
- **Issues** — [GitHub Issues](https://github.com/your-org/git-shield/issues)
- **Discussions** — [GitHub Discussions](https://github.com/your-org/git-shield/discussions)
- **Security** — Email security@git-shield.io

---

## 🙏 Acknowledgments

- [GitHub Webhook Events](https://docs.github.com/en/developers/webhooks-and-events/webhooks/webhook-events-and-payloads)
- [ipinfo.io](https://ipinfo.io) for IP enrichment
- [Lucide Icons](https://lucide.dev) for beautiful icons
- [Recharts](https://recharts.org) for charts
- [date-fns](https://date-fns.org) for date formatting

---

**Built with ❤️ for security teams everywhere**