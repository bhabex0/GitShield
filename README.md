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
- **False-positive tuning**: allowlist rules (rule/path/evidence match, expiry support), persisted allowlist management via API/UI, and one-click "Mark False Positive + Allowlist" from findings.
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

### Prerequisites
- Python 3.11+
- GitHub Personal Access Token (fine-grained, repo read access)
- (Optional) Docker / Kubernetes for production deployment

### Installation

```bash
# Clone the repository
git clone https://github.com/bhabex0/GitShield.git
cd GitShield

# Create virtual environment
python -m venv .venv
source .venv/bin/activate  # Linux/macOS
# .venv\Scripts\Activate.ps1  # Windows PowerShell

# Install dependencies
pip install -r requirements.txt

# Copy environment config
cp .env.example .env
# Edit .env with your GitHub token and other settings
```

### Initialize Database

```bash
# Using make (recommended)
make init

# Or directly with CLI
python -m src.main --init-db --config src/config.example.yaml
```

### Run a Scan

```bash
# Full scan with config file
python -m src.main --scan --config src/config.example.yaml

# Demo scan (uses sample data, no GitHub token required)
python -m src.main --demo --config src/config.example.yaml
```

### Generate Reports

```bash
# JSON export
python -m src.main --export-json findings.json --config src/config.example.yaml

# CSV export
python -m src.main --export-csv findings.csv --config src/config.example.yaml

# SARIF export (for code scanning tools)
python -m src.main --export-sarif findings.sarif --config src/config.example.yaml

# Compliance reports
python -m src.main --compliance-report gdpr --config src/config.example.yaml
python -m src.main --compliance-report soc2 --config src/config.example.yaml
python -m src.main --compliance-report hipaa --config src/config.example.yaml
```

### Start the Dashboard

```bash
# Using run script (with auto-reload for development)
python run_dashboard.py

# Or directly with uvicorn
python -m uvicorn src.dashboard.app:app --host 0.0.0.0 --port 8080
```

Open http://127.0.0.1:8080 in your browser.

**Demo credentials** (when DEMO_MODE=false):
- `irm-analyst-token` - Analyst (can triage)
- `irm-viewer-token` - Viewer (read-only)
- `api-service-token` - API (read-only)

**Demo mode** (DEMO_MODE=true): No login required, full read access.

## Docker

```bash
# Build
make docker-build

# Run with Docker Compose
make docker-run

# Or manually
docker build -t gitshield:latest .
docker run -p 8080:8080 -v $(pwd)/data:/app/data -v $(pwd)/.env:/app/.env gitshield:latest
```

## Kubernetes / Helm

```bash
# Deploy with Helm
helm install gitshield ./helm --namespace gitshield --create-namespace

# Or apply raw manifests
kubectl apply -f k8s/
```

### Required Secrets (K8s)
```yaml
apiVersion: v1
kind: Secret
metadata:
  name: gitshield-secrets
  namespace: gitshield
type: Opaque
stringData:
  GITHUB_TOKEN: "ghp_..."
  SMTP_PASSWORD: "..."
  SLACK_WEBHOOK_URL: "https://hooks.slack.com/..."
  TEAMS_WEBHOOK_URL: "https://..."
  JIRA_API_TOKEN: "..."
  SERVICENOW_API_TOKEN: "..."
```

## CLI Commands

```bash
# Initialize database
python -m src.main --init-db --config src/config.example.yaml

# Run scan
python -m src.main --scan --config src/config.example.yaml

# Demo scan (no GitHub token needed)
python -m src.main --demo --config src/config.example.yaml

# Import threat intelligence
python -m src.main --import-misp misp_event.json --config src/config.example.yaml
python -m src.main --import-custom-ti indicators.csv --config src/config.example.yaml
python -m src.main --import-custom-ti indicators.json --config src/config.example.yaml

# Correlate findings with threat intel
python -m src.main --correlate-dark-web --config src/config.example.yaml

# Export findings
python -m src.main --export-json findings.json --config src/config.example.yaml
python -m src.main --export-csv findings.csv --config src/config.example.yaml
python -m src.main --export-sarif findings.sarif --config src/config.example.yaml

# Generate compliance reports
python -m src.main --compliance-report gdpr --config src/config.example.yaml
python -m src.main --compliance-report soc2 --config src/config.example.yaml
python -m src.main --compliance-report hipaa --config src/config.example.yaml

# Verify credentials
python -m src.main --verify-credentials --config src/config.example.yaml

# NHI governance summary
python -m src.main --nhi-summary --config src/config.example.yaml

# Risk scoring for all findings
python -m src.main --risk-score --config src/config.example.yaml

# Security campaign tracking
python -m src.main --campaign-summary --config src/config.example.yaml

# SIEM dispatch
python -m src.main --siem-dispatch --config src/config.example.yaml

# System health check
python -m src.main --doctor --config src/config.example.yaml

# View scan history
python -m src.main --history --config src/config.example.yaml
```

## Dashboard Features

The FastAPI dashboard provides:

1. **Findings Table** - Filter by severity, user, rule, status; triage findings
2. **User Management** - Add/approve/offboard monitored GitHub accounts
3. **Dark Web Correlation** - Import MISP/CSV/STIX, view correlations
4. **Alert Settings** - Configure email/Slack/Teams/webhook thresholds
5. **Audit Log** - Append-only trail of all scan/alert/analyst events
6. **Allowlist** - Manage false-positive suppression rules
7. **Scan Schedules** - Configure recurring scans
8. **Compliance Reports** - Generate/download GDPR/SOC2/HIPAA reports
9. **SIEM Integration** - Test/configure webhook endpoints
10. **Push Protection** - Test pre-commit scan gate
11. **SLA/MTTD/MTTR** - View breach reports
12. **NHI Governance** - Inventory and rotation tracking
13. **Security Campaigns** - Track coordinated response efforts
14. **Post-Incident Reviews** - Document lessons learned

## Architecture

```
┌─────────────────────────────────────────────────────────────────────┐
│                         GitShield Architecture                       │
├─────────────────────────────────────────────────────────────────────┤
│                                                                      │
│  ┌─────────────┐     ┌─────────────┐     ┌─────────────────────┐   │
│  │  GitHub API │────▶│  Ingestion  │────▶│  Detection Engine   │   │
│  │  (REST)     │     │  (github_   │     │  ┌───────────────┐  │   │
│  └─────────────┘     │   client)   │     │  │ Regex Detector│  │   │
│                      └─────────────┘     │  │ Entropy       │  │   │
│                            │             │  │ ML (TF-IDF+RF)│  │   │
│                            ▼             │  └───────────────┘  │   │
│                     ┌─────────────┐     └─────────────────────┘   │
│                     │  Scanner    │              │                │
│                     │  Pipeline   │──────────────┼──────────────┐ │
│                     └─────────────┘              │              │ │
│                            │                    ▼              ▼ │
│                     ┌─────────────┐     ┌─────────────┐ ┌───────┐│
│                     │  Database   │     │  Alerting   │ │ Dark  ││
│                     │  (SQLite/   │     │  (Email/    │ │ Web   ││
│                     │   Postgres) │     │   Slack/    │ │ Corr. ││
│                     └─────────────┘     │   Teams/    │ │       ││
│                            │            │   Webhook)  │ └───────┘│
│                            ▼            └─────────────┘          │
│                     ┌─────────────┐              │              │
│                     │  Dashboard  │◀─────────────┘              │
│                     │  (FastAPI)  │                             │
│                     └─────────────┘                             │
│                            │                                    │
│                     ┌─────────────┐                             │
│                     │  Extensions │                             │
│                     │  (Mobile/   │                             │
│                     │   Browser)  │                             │
│                     └─────────────┘                             │
│                                                                      │
└─────────────────────────────────────────────────────────────────────┘
```

### Data Flow

1. **Ingestion**: GitHub REST API client fetches repo data with rate-limit backoff
2. **Analysis**: Regex + entropy + ML detection engines scan file contents
3. **Deduplication**: SHA-256 file hashes + finding fingerprints prevent duplicates
4. **Snapshot Comparison**: Detects new/modified/renamed/deleted files
5. **Alerting**: SMTP/Slack/Teams/Webhook notifications with severity thresholds
6. **Dark Web Correlation**: MISP/CSV/STIX indicators matched against findings
7. **Storage**: All data in SQLite (MVP) or PostgreSQL with full audit trail
8. **Export**: JSON/CSV/SARIF for integration with SIEM/code-scanning tools

## Configuration

### Environment Variables (.env)

```env
# GitHub (required for production)
GITHUB_TOKEN=ghp_xxxxxxxxxxxx
GITHUB_API_URL=https://api.github.com

# Database
DATABASE_URL=sqlite:///./data/gitshield.db
# DATABASE_URL=postgresql://user:pass@host:5432/gitshield

# Dashboard
DEMO_MODE=true  # false for production with Bearer token auth
DASHBOARD_HOST=127.0.0.1
DASHBOARD_PORT=8080
LOG_LEVEL=INFO

# SMTP Alerts
SMTP_HOST=smtp.gmail.com
SMTP_PORT=587
SMTP_USER=alerts@company.com
SMTP_PASSWORD=app_password
SMTP_FROM=GitShield <alerts@company.com>
IRM_EMAIL_TO=security-team@company.com

# Slack
SLACK_WEBHOOK_URL=https://hooks.slack.com/services/...

# Microsoft Teams
TEAMS_WEBHOOK_URL=https://...

# Generic Webhook / SIEM
SIEM_ENDPOINT=https://siem.company.com/events
SIEM_TYPE=generic  # or splunk, sentinel, elastic

# Jira
JIRA_URL=https://company.atlassian.net
JIRA_EMAIL=jira-bot@company.com
JIRA_API_TOKEN=...

# ServiceNow
SERVICENOW_URL=https://company.service-now.com
SERVICENOW_USER=...
SERVICENOW_PASSWORD=...

# Threat Intelligence
THREAT_INTEL_DB=./data/threat_intel.db

# Credential Verification
AWS_VERIFICATION_ENABLED=false
GITHUB_VERIFICATION_ENABLED=false
SLACK_VERIFICATION_ENABLED=false

# ML Model (optional)
ML_MODEL_PATH=./models/secret_detector.joblib
ML_MIN_CONFIDENCE=0.7
```

### Config File (src/config.example.yaml)

```yaml
monitored_users:
  - github_username: "employee-name"
    company_user_id: "EMP-001"
    email: "employee@company.com"
    department: "Engineering"
    status: "active"
    approved_by: "security-manager"
    approved_at: "2024-01-15"

detection:
  entropy_threshold: 4.5
  min_secret_length: 20
  ml_enabled: true
  ml_min_confidence: 0.7

alerting:
  email:
    enabled: true
    severity_threshold: "medium"
  slack:
    enabled: true
    severity_threshold: "high"
  teams:
    enabled: false
    severity_threshold: "high"
  webhook:
    enabled: true
    severity_threshold: "critical"

scan:
  max_files_per_repo: 1000
  max_file_size_mb: 10
  include_extensions: [".py", ".js", ".ts", ".json", ".yaml", ".env", ".pem", ".key", ".crt", ".csv", ".sql"]
  exclude_paths: ["node_modules", ".git", "vendor", "dist", "build"]

dark_web:
  auto_correlate: true
  correlation_on_scan: true
```

## CI/CD Pipeline

The GitHub Actions workflow (`.github/workflows/ci.yml`) runs on every push/PR:

1. **Lint & Test** - flake8 (line length 180) + pytest (143 tests)
2. **Secret Scan** - Gitleaks + TruffleHog (on push to main)
3. **Build & Push Docker** - Multi-arch image to ghcr.io (on push to main)
4. **Deploy K8s** - kubectl apply to cluster (on push to main)

### Local CI Commands

```bash
# Run tests
make test
# or
pytest -q

# Run linting
make lint
# or
flake8 src/ --max-line-length=180 --ignore=E203,W503,E704,F811,F841,E741

# Run secret scan
gitleaks detect --source .
trufflehog filesystem . --only-verified --fail
```

## Testing

```bash
# All tests
pytest -q

# With coverage
pytest --cov=src --cov-report=term-missing

# Specific test modules
pytest tests/unit/test_detector.py -v
pytest tests/integration/test_scan.py -v

# Stress test (100 users, 50 repos each)
pytest tests/unit/test_stress.py -v
```

## Security & Compliance

### Legal/Privacy Disclaimer
- **Authorized use only**: Only monitor GitHub accounts you have explicit written approval for
- **Public repos only**: GitShield only scans public repositories
- **Data minimization**: Only stores SHA-256 hashes and redacted evidence snippets
- **Audit logs**: All actions logged for compliance (GDPR Art. 30, SOC2 CC7.2)
- **Retention**: Configure retention policies per your data governance requirements
- **GitHub ToS**: Compliant with GitHub Terms of Service and API usage policies

### Security Features
- **Fail-closed webhook verification** (HMAC-SHA256)
- **Bearer token auth with role hierarchy** (Viewer=0, Analyst=1, Admin=2)
- **No plaintext secrets stored** - only hashes and redacted evidence
- **Rate-limit aware GitHub API client** with exponential backoff
- **Replay protection** for webhook deliveries
- **Approved-scope enforcement** - only scans authorized public accounts

## Directory Structure

```
github-leak-monitor/
├── .github/workflows/ci.yml      # CI/CD pipeline
├── k8s/                          # Kubernetes manifests
├── helm/                         # Helm chart
├── sql/schema.sql                # Database schema
├── src/
│   ├── main.py                   # CLI entry point
│   ├── cli.py                    # Click CLI commands
│   ├── dashboard/
│   │   ├── app.py                # FastAPI dashboard
│   │   ├── auth.py               # Bearer token RBAC
│   │   └── operations.py         # API endpoints
│   └── scanner/
│       ├── detector.py           # Regex + entropy detection
│       ├── ml_detector.py        # TF-IDF + Random Forest
│       ├── github_client.py      # GitHub API with backoff
│       ├── hasher.py             # SHA-256 + fingerprints
│       ├── snapshot.py           # Change detection
│       ├── db.py                 # Database operations
│       ├── threat_intel.py       # MISP/CSV/STIX import
│       ├── dark_web_monitor.py   # Dark web correlation
│       ├── sarif.py              # SARIF export
│       ├── compliance.py         # GDPR/SOC2/HIPAA reports
│       ├── alert_notifier.py     # Email/Slack/Teams alerts
│       ├── audit.py              # Append-only audit log
│       ├── rules.py              # Detection rules
│       ├── config_validation.py  # Config validation
│       ├── webhook_handler.py    # GitHub webhook receiver
│       ├── webhook_server.py     # Webhook server
│       ├── nhi_governance.py     # Non-human identity mgmt
│       ├── risk_scorer.py        # 0-100 risk scoring
│       ├── sla_tracker.py        # MTTD/MTTR tracking
│       ├── remediation_engine.py # Auto-remediation
│       ├── push_protection.py    # Pre-commit gate
│       └── ... (30+ modules)
├── tests/
│   ├── unit/                     # 100+ unit tests
│   └── integration/              # 10+ integration tests
├── demo/                         # CEO demo assets
├── mobile/                       # React Native app
├── browser-extension/            # Chrome/Firefox/Edge extension
├── requirements.txt
├── .env.example
├── Makefile
├── run_dashboard.py
├── pytest.ini
├── Dockerfile
├── docker-compose.yml
└── README.md
```

## License

MIT License - see LICENSE file for details.

## Contributing

1. Fork the repository
2. Create a feature branch
3. Make your changes with tests
4. Run `make test` and `make lint`
5. Submit a PR

## Support

- Issues: https://github.com/bhabex0/GitShield/issues
- Discussions: https://github.com/bhabex0/GitShield/discussions

---

**GitShield** - Built from scratch, 100% open source, zero licensing cost. Monitor your team's public GitHub accounts for data leaks before they become incidents.