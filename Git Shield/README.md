# GitShield - GitHub Data Leakage Monitor

Enterprise-grade, full-stack GitHub user data-leakage monitoring tool built from scratch in Python.

## Overview

GitShield monitors public GitHub usernames for data leakage, detecting customer data, company confidential data, and secrets (AWS keys, GitHub tokens, private keys). It provides hash tracking and change detection, IRM alerting, dark web monitoring, compliance reporting, and a FastAPI dashboard with RBAC — including **gsAI**, a built-in assistant that answers platform questions instantly from a curated knowledge base and live security data from your database.

## Features (GitShield)

### Core gap GitShield fills
- **Personal GitHub account monitoring (key differentiator)**: monitors approved company employees' personal/public GitHub accounts (not only org-owned repos) to catch leaks before they become incidents.
- **Public-repo monitoring** for approved users; supports multiple-user monitoring and employee offboarding tracking/reactivation.
- **Data-leakage focus**: detects secrets plus customer data, confidential/internal data, and PII (not secrets-only).
- **Client monitoring profiles (proactive leak discovery)**: a client authorizes a watchlist of its *own* identifiers — emails/domains, usernames, names, keywords, internal acronyms, repo names, file paths, and SHA-256 hashes of known sensitive files — and GitShield hunts **public GitHub** for matches so exposures surface *before* the client's users report them. Exact file-hash content matches are the true-positive anchor; findings are matched against the client's own roster (`/api/profiles`, engine `docs/13-client-monitoring-profiles.md`). Scope: detecting leaked client/company data with reactive attribution from public leak sources — **never individual profiling**; no token ⇒ honest no-op.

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
- **Global Threat Map** (`/threat-map`, also `monitor.localhost:8080`): real-intelligence-only operations center. **Zoom/pan** world map (wheel + drag + buttons) plotting: real tracked-actor origins (click → full dossier), **16,000+ synced threat indicators** at **city-level precision** (C2 servers pulse red, malicious IPs amber, netblocks blue — click → full record with source/malware/tags/geo/ASN + finding correlations), and monitored-account pins (self-declared GitHub profile location, geocoded — click → that account's findings). Live Attack & Incident Feed streams CISA KEV + Feodo C2 + real internal events. **Nothing is ever simulated**; absent data shows honest empty states.
- **Threat-feed auto-sync** (daemon, startup + every 6h): Spamhaus DROP (malicious CIDRs), blocklist.de (attack IPs), abuse.ch Feodo C2, **ThreatFox + URLhaus** (free `ABUSE_CH_API_KEY` → IPs, domains, URLs, hashes + malware families) → unified `iocs` store with dedup, source tags, and honest per-feed status. User MISP/STIX/CSV imports dual-write into the same store.
- **City-level geolocation, no key required**: self-hosted GeoLite2 DB (`geo_own_db`, built from local CSVs — 3.6M IPv4 + 2M IPv6 blocks) + GeoLite2-ASN enrichment; MaxMind .mmdb supported too. Coordinates are never estimated.
- **SocRadar console** (Super Admin/Settings + monitor): Attack Surface Management (domains/assets/discovery), Digital Risk Protection (brands/typosquat detection), Vulnerability Intel (CISA KEV sync + NVD enrichment), Threat Hunting (rules + runs over your findings).
- **⌕ Hunt pivots** (indicators + findings + actors + campaigns in one query), **⛨ indicator browser**, **⚑ findings browser**, **⇩ exports** — all on the map.
- **Dark web monitoring/correlation** using approved/open-source threat intel inputs (MISP/CSV/STIX) and hash correlation.
- **NHI (Non-Human Identity) governance** for machine credentials (API keys/tokens/service accounts) with ownership/rotation context.
- **Compliance reporting**: GDPR, SOC2 Type II, HIPAA report generation/evidence packages.
- **Audit logging** (append-only audit trail + hash-chained evidence ledger).
- **RBAC dashboard** (Viewer/Analyst/Admin/Super Admin + API roles) with token-based auth; development demo mode supported.
- **gsAI assistant** (every dashboard): instant platform-knowledge answers (built-in knowledge base — architecture, code, detection, integrations, config, deployment, feeds, updates) plus live-data Q&A against your real database. `Ctrl+Shift+A` toggle.

### Integrations & exports
- **SIEM integration** (Splunk HEC / Sentinel CEF / Elastic ECS / generic webhook via `SIEM_ENDPOINT`+`SIEM_TYPE`).
- **Threat-intel integration layer**: exports in **MISP event JSON, STIX 2.1, round-trip CSV, JSON, Elasticsearch `_bulk` NDJSON**; **SIEM/SOAR webhook push** (`SIEM_WEBHOOK_URL`/`SOAR_WEBHOOK_URL`, audited); enrichment + hunt APIs for SOAR playbooks.
- **Ticketing/integrations**: Jira and ServiceNow (native API ticket creation when configured) plus Slack/Teams/email/webhooks.
- **Webhook support** for inbound/outbound workflows.
- **Exports**: JSON, CSV, SARIF (+ the intel exports above).
- **CI/CD integration** support; pre-commit/push protection workflow support.

### Platform, deployment & access
- **Dashboard UI** (FastAPI + web dashboard) for monitoring, triage, rules, users, integrations, and operations.
- **Self-hosted / open source (MIT)**, zero licensing cost.
- **Automation daemons**: scan scheduler (honors `scan_interval_hours`, default 6h) + feed sync — both liveness-guarded and phantom-safe; scans self-heal after crashes.
- **Anonymous Usage & Leak Tracking**: GitHub Traffic API integration — aggregate clone/view counts, unique (anonymized) actors, referrers and popular paths per repo (identities are never exposed by GitHub and never invented), canary-hit forensics (honeytoken downloads with IP/UA), and a "where our content appeared" timeline (findings + dark-web + DRP). Dashboard **Usage & Leaks** panel + monitor-map 📊 Usage. Incremental scans skip unchanged repos (HEAD-sha guard) — quiet inventories scan in minutes, not hours.
- **Zip-upload self-update** (Super Admin → Settings → Updates): upload a GitHub repo zip → staged **file-by-file diff** preview → apply with **automatic backups** → **rollback** anytime. Your `.env`, `config.yaml` and `data/` are never touched; upstream deletions are reported, never applied.
- **Deployment checker**: `python scripts/deploy_check.py` — honest READY/NOT-READY report for any machine (code, deps, secrets presence, config, DB integrity/drift, geo assets, live health). See `docs/11-deployment-and-upgrades.md`.
- **Deployment**: Docker, Docker Compose, Kubernetes/Helm.
- **Storage**: SQLite (MVP) / PostgreSQL (production option); additive-only schema migrations across upgrades.
- **Mobile app** (React Native) for IRM/on-the-go visibility (`mobile/`).
- **Browser extension** (Chrome/Firefox/Edge) for quick access (`browser-extension/`).

### Operational onboarding/management (implemented)
- Add/approve/reactivate monitored personal GitHub accounts from dashboard/API (`POST /api/monitored-users`).
- Bulk CSV import for approved monitored accounts (`POST /api/monitored-users/import-csv`).
- GitHub handle verification/profile preview for onboarding (`GET /api/github/profile/{username}`).
- Scanner merges active DB-monitored users with config/CSV users (DB-approved accounts are included in scans).
- GitHub API rate-limit/secondary-limit handling with retry/backoff and quota-aware pausing.

## Tech Stack

- Python 3.12+
- GitHub REST API
- SQLite (MVP) / PostgreSQL (production)
- FastAPI dashboard
- Docker / Docker Compose / Kubernetes / Helm deployment
- React Native (mobile) + browser extension (Chrome/Firefox/Edge)

## Feature Coverage (from GitShield vs Competitors comparison)

GitShield includes the comparison-listed capabilities: personal/public GitHub account monitoring (approved employee accounts), hash-based change tracking (SHA-256), real-time IRM alerting, risk scoring (0-100), credential verification, dark web correlation (MISP/CSV/STIX), NHI governance, automated remediation, security campaigns, compliance reports (GDPR/SOC2/HIPAA), audit logging, custom regex rules, entropy analysis, ML-powered detection, push protection, webhooks, Kubernetes deployment, CI/CD integration, dashboard UI, RBAC, SARIF/JSON/CSV export, false-positive allowlist, multiple-user monitoring, employee offboarding tracking, data-leakage/customer-data/internal-domain detection, mobile app, browser extension, SLA tracking (MTTD/MTTR), and post-incident review.

## Quick Start

### Prerequisites
- Python 3.12+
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
# Using the run script (watchdog auto-reload is OPT-IN via DASHBOARD_RELOAD)
python run_dashboard.py

# Or directly with uvicorn (loopback default - keep the dashboard off public
# interfaces unless you terminate TLS and set real RBAC tokens)
python -m uvicorn src.dashboard.app:app --host 127.0.0.1 --port 8080
```

Open http://127.0.0.1:8080 in your browser.

**Demo mode** (`DEMO_MODE=true`, development only): anonymous requests get the
demo Viewer role and hardcoded demo tokens are accepted:

- `irm-super-admin-token` — Super Admin (users, features, gateway, everything)
- `irm-admin-token` — Admin (settings, registry)
- `irm-analyst-token` — Analyst (triage, scans, audit)
- `irm-viewer-token` — Viewer (read-only)
- `api-service-token` — API (machine identity, read-only)

> `start_server.py` additionally requires an explicit acknowledgement:
> `GITSHIELD_ALLOW_DEMO=true python start_server.py`.
> Demo tokens are **rejected when `DEMO_MODE=false`** — production uses
> RBAC-issued tokens (Super Admin → Users & Roles → Create user; tokens are
> shown once at creation, SHA-256-hashed at rest, 30-day expiry by default).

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
15. **gsAI Assistant** - Instant platform-knowledge answers + live-data Q&A (floating widget, `Ctrl+Shift+A`)
16. **Super Admin Control Plane** - Users/roles/feature grants, service registry, gateway URLs, workspace hub (`/super-admin-dashboard`)
17. **Threat Popups** - Live finding/attack notifications on every dashboard (IRM/Analyst/Viewer, Super Admin, Monitor, React app): transparent green terminal-style toasts, severity-framed (`[!!] ATTACK DETECTED` for critical), 5-second auto-dismiss
18. **Live Operations / Global Threat Map** (`/threat-map`) - Real-intelligence-only operations center: world map with real actor origins (hover for full actor dossiers), a **GitShield telemetry panel** (severity distribution, average risk-score gauge, latest-scan card + sparkline, monitoring footprint, live online-C2 list from Feodo), and the **Live Attack & Incident Feed** (CISA KEV exploited-CVE catalog, abuse.ch Feodo C2 blocklist, internal findings/scans/dark-web/incidents, all source-tagged). Live clock + data-freshness indicator, 30s internal polling. Honest `ok/stale/unavailable` feed health; no simulated data, ever
19. **Full Tutorial Guide** (`/tutorial`) - Complete platform explanation for non-technical AND technical readers: how GitShield works, setup step-by-step, the life of a finding, severity/risk scoring, the four lines of defense, dashboards, architecture, glossary and FAQ. One-page audience toggle (Simple view hides technical detail); printable PDF companion at `/static/gitshield_tutorial.pdf` (regenerate: `scripts/generate_tutorial_pdf.py`)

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
GITSHIELD_ALLOW_DEMO=true  # start_server.py refuses demo mode without this acknowledgement
DASHBOARD_HOST=127.0.0.1
DASHBOARD_PORT=8080
LOG_LEVEL=INFO

# Security hardening (2026-12 audit)
TOKEN_EXPIRY_SECONDS=2592000        # RBAC token lifetime (default 30 days)
RATE_LIMIT_MAX=100                  # requests per window per client
RATE_LIMIT_WINDOW=60                # window seconds
GITSHIELD_SCAN_ROOT=                # filesystem confinement for file endpoints
GITSHIELD_VERIFICATION_HOSTS=       # SSRF allowlist for credential verification (https-only)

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
monitoring:
  org_name: "Example Company"
  scan_interval_hours: 6
  max_file_size_kb: 512
  ignore_extensions: [".png", ".jpg", ".pdf", ".zip", ".exe"]
  ignore_paths: ["node_modules/", "vendor/", "dist/", "build/", ".git/"]
  users:                      # approved monitored accounts (placeholder values)
    - company_user_id: "EMP-001"
      github_username: "example-user"
      email: "example-user@company.example"
      department: "Engineering"
      approved_by: "security-manager"
      approved_at: "2026-01-15"
  # users_csv: data/users.example.csv   # optional CSV source

detection:
  enable_entropy: true
  entropy_threshold: 3.5      # bits/char (3.0-4.5 typical)
  verify_credentials: false   # live provider checks (see *_VERIFICATION_ENABLED)
  external_scanners:          # gitleaks/trufflehog/etc. - off by default
    gitleaks: { enabled: false }

alerting:
  enabled: true
  min_severity: "low"
  channels:
    email: { enabled: true, to: ["security-team@company.example"] }
    slack: { enabled: false, webhook_env: "SLACK_WEBHOOK_URL" }
    teams: { enabled: true,  webhook_env: "TEAMS_WEBHOOK_URL" }

dark_web:
  enabled: false
  provider: ""                # approved threat-intel providers only
```

DB-approved users (dashboard/API) merge with this file at scan time.

## CI/CD Pipeline

The GitHub Actions workflow (`.github/workflows/ci.yml`) runs on every push/PR:

1. **Lint & Test** - flake8 (line length 180) + pytest (194 tests)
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
- **Fail-closed webhook verification** (HMAC-SHA256; unsigned payloads rejected)
- **Bearer token auth with role hierarchy** (Viewer/API=0, Analyst=1, Admin=2, Super Admin=3); tokens stored as SHA-256 digests, shown once, rotatable, expiry-checked (`TOKEN_EXPIRY_SECONDS`, default 30 days)
- **No plaintext secrets stored** - only hashes and redacted evidence; hash-chained tamper-evident evidence ledger
- **Rate-limit aware GitHub API client** with exponential backoff
- **Replay protection** for webhook deliveries
- **Approved-scope enforcement** - only scans authorized public accounts
- **API rate limiting + CSRF middleware** registered on the dashboard
- **Filesystem confinement** (`GITSHIELD_SCAN_ROOT`) for all file-serving endpoints; path-traversal-safe rule ids
- **SSRF-guarded credential verification** (https-only, host allowlist, private ranges refused)
- **ReDoS-isolated custom-rule testing** (nested-quantifier pre-screen + child-process hard timeout)

## Directory Structure

```
git-shield/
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
├── tests/                        # 194 tests (unit + integration)
├── demo/                         # CEO demo assets
├── frontend/                     # React dashboard (Vite + TypeScript, /app)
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