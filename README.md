# GitShield - GitHub Data Leakage Monitor

Enterprise-grade, full-stack GitHub user data-leakage monitoring tool built from scratch in Python.

## Overview

GitShield monitors public GitHub usernames for data leakage, detecting customer data, company confidential data, and secrets (AWS keys, GitHub tokens, private keys). It provides hash tracking and change detection, IRM alerting, dark web monitoring, compliance reporting, and a FastAPI dashboard with RBAC.

## Features (GitShield)

### Core gap GitShield fills
- **Personal GitHub account monitoring (key differentiator)**: monitors approved company employees' personal/public GitHub accounts (not only org-owned repos) to catch leaks before they become incidents.
- **Public-repo monitoring** for approved users; supports multiple-user monitoring and employee offboarding tracking/reactivation.
- **Data-leakage focus**: detects secrets plus customer data, confidential/internal data, and PII (not secrets-only).

### Detection & analysis
- **Regex detection** with custom detection rules (create/test via API/UI) and built-in pattern coverage.
- **Entropy analysis** for high-randomness secrets.
- **ML-powered detection** (TF-IDF + Random Forest) for secrets/patterns regex may miss.
- **Credential verification** support (e.g., AWS/GitHub/Slack-style verification workflows).
- **False-positive tuning**: allowlist rules (rule/path/evidence match, expiry support), persisted allowlist management via API/UI, and one-click “Mark False Positive + Allowlist” from findings.
- **Risk scoring (0-100)** and severity-based triage.

### Tracking, response & IRM workflows
- **SHA-256 hash tracking & change detection** (new/unchanged/modified; detects changed/renamed/re-uploaded sensitive content).
- **Real-time IRM alerting** via Email/SMTP, Slack, Microsoft Teams, and webhooks; configurable thresholds.
- **Incident campaigns**, assignment, and workflow status tracking.
- **SLA tracking (MTTD/MTTR)** and on-call/escalation workflows.
- **Post-incident review** support.
- **Automated remediation** via webhook/API workflows and remediation action tracking.
- **Security campaigns** for coordinated response.

### Threat intel, governance & compliance
- **Dark web monitoring/correlation** using approved/open-source threat intel inputs (MISP/CSV/STIX) and hash correlation.
- **NHI (Non-Human Identity) governance** for machine credentials (API keys/tokens/service accounts) with ownership/rotation context.
- **Compliance reporting**: GDPR, SOC2 Type II, HIPAA report generation/evidence packages.
- **Audit logging** (append-only audit trail for actions/events).
- **RBAC dashboard** (Viewer/Analyst/Admin roles) with token-based auth; demo mode supported.

### Integrations & exports
- **SIEM integration** (generic webhook/SIEM endpoint).
- **Ticketing/integrations**: Jira and ServiceNow (native API ticket creation when configured, webhook/test flows) plus Slack/Teams/email/webhooks.
- **Webhook support** for inbound/outbound workflows.
- **Exports**: JSON, CSV, and SARIF.
- **CI/CD integration** support; pre-commit/push protection workflow support for preventing leaks before publish.

### Platform, deployment & access
- **Dashboard UI** (FastAPI + web dashboard) for monitoring, triage, rules, users, integrations, and operations.
- **Self-hosted / open source (MIT)**, zero licensing cost.
- **Deployment**: Docker, Docker Compose, Kubernetes/Helm.
- **Storage**: SQLite (MVP) / PostgreSQL (production option).
- **Mobile app** (React Native) for IRM/on-the-go visibility (`mobile/`).
- **Browser extension** (Chrome/Firefox/Edge) for quick access (`browser-extension/`).

### Operational onboarding/management (implemented)
- Add/approve/reactivate monitored personal GitHub accounts from dashboard/API (`POST /api/monitored-users`).
- Bulk CSV import for approved monitored accounts (`POST /api/monitored-users/import-csv`).
- GitHub handle verification/profile preview for onboarding (`GET /api/github/profile/{username}`).
- Scanner merges active DB-monitored users with config/CSV users (DB-approved accounts are included in scans).
- GitHub API rate-limit/secondary-limit handling with retry/backoff and quota-aware pausing.

## Tech Stack

- Python 3.11+
- GitHub REST API
- SQLite (MVP) / PostgreSQL (production)
- FastAPI dashboard
- Docker / Docker Compose / Kubernetes / Helm deployment
- React Native (mobile) + browser extension (Chrome/Firefox/Edge)

## Feature Coverage (from GitShield vs Competitors comparison)

GitShield includes the comparison-listed capabilities: personal/public GitHub account monitoring (approved employee accounts), hash-based change tracking (SHA-256), real-time IRM alerting, risk scoring (0-100), credential verification, dark web correlation (MISP/CSV/STIX), NHI governance, automated remediation, security campaigns, compliance reports (GDPR/SOC2/HIPAA), audit logging, custom regex rules, entropy analysis, ML-powered detection, push protection, webhooks, Kubernetes deployment, CI/CD integration, dashboard UI, RBAC, SARIF/JSON/CSV export, false-positive allowlist, multiple-user monitoring, employee offboarding tracking, data-leakage/customer-data/internal-domain detection, mobile app, browser extension, SLA tracking (MTTD/MTTR), and post-incident review.

## Quick Start

```bash
# Clone the repository
git clone https://github.com/bhabex0/GitShield.git
cd GitShield

# Install dependencies
pip install -r requirements.txt

# Copy environment config
cp .env.example .env
# Edit .env with your GitHub token and other settings

# Initialize database
make init

# Run a scan
make scan

# Generate a report
make report

# Start the dashboard
python -m uvicorn gitshield.dashboard.app:app --host 0.0.0.0 --port 8080
```

## Docker

```bash
# Build
make docker-build

# Run with Docker Compose
make docker-run
```

## CLI Commands

```bash
gitshield init          # Initialize database
gitshield scan          # Run a scan
gitshield report        # Generate report (JSON/CSV/HTML)
gitshield alert         # Test alerting
gitshield doctor        # System health check
gitshield history       # View scan history
```

## Dashboard

Start the dashboard:
```bash
python -m uvicorn gitshield.dashboard.app:app --host 0.0.0.0 --port 8080
```

Open http://127.0.0.1:8080 in your browser.

Demo credentials:
- `irm-analyst-token` - Analyst (can triage)
- `irm-viewer-token` - Viewer (read-only)
- `api-service-token` - API (read-only)

## Architecture

GitShield follows a multi-layer pipeline:

1. **Ingestion**: GitHub REST API client fetches repo data
2. **Analysis**: Regex + entropy detection engines find secrets
3. **Action**: Alerting bus sends notifications via email/webhook/console

All data is stored in SQLite (MVP) or PostgreSQL (production) with SHA-256 hash tracking for change detection.

## Compliance

- Public repos only
- Authorized accounts only
- Data minimization and redaction
- Audit logs for all actions
- Retention limits
- GitHub ToS compliance

## License

MIT License