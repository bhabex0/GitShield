# GitShield - GitHub Data Leakage Monitor

Enterprise-grade, full-stack GitHub user data-leakage monitoring tool built from scratch in Python.

## Overview

GitShield monitors public GitHub usernames for data leakage, detecting customer data, company confidential data, and secrets (AWS keys, GitHub tokens, private keys). It provides hash tracking and change detection, IRM alerting, dark web monitoring, compliance reporting, and a FastAPI dashboard with RBAC.

## Features

- **Accounts to Monitor**: Track approved company users' public GitHub accounts
- **Data Leak Patterns**: Regex + entropy detection for secrets, customer data, PII, confidential data
- **Hash Tracking & Change Detection**: SHA-256 file hashes with new/unchanged/modified status
- **IRM Alerting**: Email, Slack, Teams, webhook notifications with configurable thresholds
- **Dark Web Monitoring**: MISP/CSV/STIX import from approved providers only
- **Compliance Reports**: GDPR, SOC2 Type II, HIPAA reports
- **RBAC Dashboard**: Viewer/Analyst/Admin roles with token-based auth
- **SIEM/Ticketing**: Jira/ServiceNow integration, automated remediation
- **Dark Web Correlation**: Hash correlation with threat intel feeds

## Tech Stack

- Python 3.11+
- GitHub REST API
- SQLite (MVP) / PostgreSQL (production)
- FastAPI dashboard
- Docker/Kubernetes/Helm deployment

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