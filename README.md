# GitShield - A-Z Build-from-Scratch Package (Open Source Only)

> **Purpose**: Monitor company users' **public GitHub accounts/repositories** for potential customer data exposure, company data leakage, and sensitive information. Alert the IRM team with evidence, hashes, metadata, and audit logs.

> **Important**: This package is a starter blueprint/MVP. Before deployment, obtain legal, HR, privacy, and security approval. Monitor only accounts covered by company policy/consent and only public data you are authorized to process.

> **100% Open Source** - No commercial tools. All detection, alerting, SIEM, ticketing, and dashboard components built from scratch using Python, SQLite, and open standards.

## What This Package Includes

| Deliverable | Path | Description |
|---|---|---|
| A-Z implementation guide | `README.md` + `docs/` | Step-by-step build and operating model |
| Requirements & policy | `docs/01-requirements-and-policy.md` | Step 1 & 7: scope, patterns, compliance |
| Architecture | `docs/02-architecture.md` | Components, tech choices, deployment |
| Data flow diagram | `docs/03-data-flow.md` | Mermaid DFD and data lifecycle |
| Roadmap | `docs/04-roadmap.md` | Phased delivery plan |
| Threat intelligence (open source) | `docs/05-dark-web-monitoring.md` | MISP, custom CSV/STIX imports, hash-based correlation |
| Operations runbook | `docs/06-operations-runbook.md` | Alert handling, tuning, audit |
| Architecture deck (PPTX) | `slides/architecture-deck.pptx` | Generated PowerPoint deck |
| Architecture deck (Markdown) | `slides/architecture-deck.md` | PPT-ready slide content |
| Pre-commit guide | `PRE_COMMIT.md` | Secret scanning before commit |
| CI/CD pipeline | `.github/workflows/ci.yml` | GitHub Actions: lint, test, secret scan, build, deploy |
| Kubernetes manifests | `k8s/` | Namespace, deployment, service, cronjob, configmap, secret |
| Helm chart | `helm/` | Full K8s Helm chart |
| Threat intel integration | `docs/siem-ticketing-integration.md` | Open-source SIEM formats, custom ticketing webhook |
| DB schema | `sql/schema.sql` | Metadata, findings, hashes, audit, threat intel |
| Config/templates | `.env.example`, `src/config.example.yaml`, `data/users.example.csv` | Secrets, scan rules, monitored users |
| MVP scanner code | `src/` | Python implementation |
| Tests | `tests/` | Unit + integration tests |
| To-Do list | `TODO.md` | Build tracking |

## Tech Stack (All Open Source)

| Layer | Technology |
|---|---|
| Language | Python 3.11+ |
| GitHub API | REST API (fine-grained PAT or GitHub App JWT) |
| Scanner | Custom regex + entropy detection (built from scratch) |
| Hash tracking | SHA-256 + finding fingerprints (built from scratch) |
| DB | SQLite (open-source, file-based) |
| Schedule | cron / Windows Task Scheduler / Kubernetes CronJob |
| Dashboard | FastAPI + vanilla HTML/JS (no commercial BI) |
| Alerts | SMTP email / console / custom webhook |
| Secrets | `.env` / Kubernetes Secrets |
| Threat Intel | MISP import / custom CSV / STIX 2.1 import |
| SIEM Export | JSON / CEF / LEEF / STIX 2.1 (open formats) |
| Ticketing | Built-in case management / custom webhook |
| Compliance | GDPR / SOC2 / HIPAA report generators |
| Container | Docker / Kubernetes / Helm (all open source) |

## 1-7 Step-by-Step (Build from Scratch)

### Step 1 - Accounts to Monitor (Scope & Inventory)
Define exactly whose public GitHub presence is in scope. Store in `monitored_users` table with `company_user_id`, `github_username`, `status`, `approved_by`, `approved_at`. Only monitor users covered by acceptable-use/security policy.

### Step 2 - Data Leak Patterns (Detection Rules)
Define what counts as customer-related data, company data, secrets, or leakage:
- **Secrets**: API keys, tokens, private keys, passwords (regex + entropy analysis)
- **Customer PII**: emails, phone numbers, customer IDs, account numbers
- **Company confidential**: internal domains, project codenames, architecture docs
- **Sensitive files**: `.env`, `.pem`, DB dumps, CSV exports

All detection is done with custom-built Python regex and entropy analysis - no external scanner binaries required.

### Step 3 - Alerting Channel (IRM Notification)
Notify IRM when a potential leak is found. Channels: Email (SMTP), console, custom webhook. Alert payload includes finding ID, severity, identified company user, GitHub user, repo, file path, commit SHA, match type, redacted snippet, file hash, timestamps, recommended action.

### Step 4 - Hash Tracking & Change Detection
Track data/file identity and detect changes, renames, or reintroductions:
- SHA-256 file hash per file
- Finding fingerprint for deduplication
- Snapshot states: `new`, `unchanged`, `modified`, `deleted`, `renamed`
- Append-only `audit_log` for scan/finding/alert/analyst events

### Step 5 - Tech Preferences & Stack
See the table above. All components are open-source or built from scratch.

### Step 6 - Threat Intelligence (Open Source Only)
Import threat indicators from:
- **MISP** (open-source threat sharing platform) via JSON export
- **Custom CSV** imports from security teams
- **STIX 2.1** from open-source TI platforms

Correlate findings against imported indicators using file hash, domain, and email matching. No commercial dark web crawling - only approved, legal sources.

### Step 7 - Compliance, Legal, and Governance
Written policy, employee notice/consent, jurisdiction review, data minimization, redaction, encryption at rest/in transit, RBAC, audit logs, retention limits, GitHub ToS compliance.

## Quick Start - Test with Your Personal GitHub Account

### Step 1: Create a GitHub Personal Access Token

1. Go to **GitHub.com → Settings → Developer settings → Personal access tokens → Fine-grained tokens**
2. Click **Generate new token**
3. Set **Repository access** to "Only select repositories" or "All repositories"
4. Grant these **read-only permissions**:
   - Contents: Read
   - Metadata: Read
5. Copy the token (starts with `github_pat_`)

### Step 2: Configure the Project

```powershell
cd gitshield
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env
```

Edit `.env`:
```ini
GITHUB_TOKEN=github_pat_your_token_here
```

Edit `src/config.example.yaml` - replace the example user with your GitHub username:
```yaml
monitoring:
  users:
    - company_user_id: "YOUR_NAME"
      github_username: "your-github-username"
      email: "your-email@company.example"
      department: "Your Department"
      approved_by: "you"
      approved_at: "2026-11-27"
```

### Step 3: Initialize & Run

```powershell
# Initialize database
.\.venv\Scripts\python -m src.main --init-db --config src/config.example.yaml

# Run real scan against your personal GitHub account
.\.venv\Scripts\python -m src.main --config src/config.example.yaml

# View results in dashboard
.\.venv\Scripts\python run_dashboard.py
# Open http://127.0.0.1:8080 in your browser
```

### Step 4: Export Findings

```powershell
.\.venv\Scripts\python -m src.main --export-json data/my_findings.json --export-csv data/my_findings.csv --export-sarif data/my_findings.sarif --sarif-repo your-username/repo-name
```

### Expected Output

A successful scan produces:
- Findings with severity (Critical/High/Medium), rule matched, file path, commit SHA, SHA-256 hash
- Alerts sent to configured IRM channel (email/console/webhook)
- Audit log entries for every scan event
- SARIF file for open-source tool import

### Demo Mode (No GitHub Token Needed)

To test without a GitHub account:
```powershell
.\.venv\Scripts\python -m src.main --demo --config src/config.example.yaml
```
This runs against sample data and verifies all 7 steps work end-to-end.

### Login Credentials

| User | Bearer Token | Role | Can Triate Findings |
|------|-------------|------|---------------------|
| IRM Analyst | `irm-analyst-token` | Analyst | Yes |
| IRM Viewer | `irm-viewer-token` | Viewer | No (read-only) |
| API Service | `api-service-token` | API | No (read-only) |

**Demo access (no login needed):**
```powershell
$env:DEMO_MODE='true'
$env:DATABASE_URL='sqlite:///./demo/data/ceo_demo.db'
.\.venv\Scripts\python -m uvicorn src.dashboard.app:app --port 8080
# Open: http://127.0.0.1:8080
```

**Production access (login required):**
```powershell
$env:DEMO_MODE='false'
$env:DATABASE_URL='sqlite:///./demo/data/ceo_demo.db'
.\.venv\Scripts\python -m uvicorn src.dashboard.app:app --port 8080
# Use Authorization header: Bearer irm-analyst-token
```

**cURL example (login as analyst):**
```powershell
$headers = @{Authorization = "Bearer irm-analyst-token"}
Invoke-RestMethod -Uri "http://127.0.0.1:8080/api/findings" -Headers $headers
```

### CEO Demo (Pre-loaded Demo Data)

For executive presentations, use the pre-loaded demo database:

```powershell
# Generate demo database with realistic findings
.\.venv\Scripts\python demo/generate_demo_data.py

# Validate demo data integrity
.\.venv\Scripts\python demo/validate_demo.py

# Start dashboard with demo access (no login needed)
$env:DATABASE_URL='sqlite:///./demo/data/ceo_demo.db'
$env:DEMO_MODE='true'
.\.venv\Scripts\python -m uvicorn src.dashboard.app:app --host 127.0.0.1 --port 8080

# View executive dashboard
# Open: demo/ceo_dashboard.html  (static HTML for screenshots/video)
# Or: http://127.0.0.1:8080 (live FastAPI dashboard)
```

See `demo/CEO_DEMO_SCRIPT.md` for a minute-by-minute CEO presentation script.

---

### Useful Commands

```powershell
# Run tests
.\.venv\Scripts\python -m pytest -q

# Export findings (JSON/CSV/SARIF)
.\.venv\Scripts\python -m src.main --export-json data/findings.json --export-csv data/findings.csv --export-sarif data/findings.sarif --sarif-repo company/repo

# Start dashboard
.\.venv\Scripts\python -m uvicorn src.dashboard.app:app --host 127.0.0.1 --port 8080

# Import MISP threat intelligence (open-source)
.\.venv\Scripts\python -m src.main --import-misp misp_event.json

# Import custom TI (CSV format)
.\.venv\Scripts\python -m src.main --import-custom-ti indicators.csv --ti-source-type csv

# Import custom TI (STIX 2.1 format)
.\.venv\Scripts\python -m src.main --import-custom-ti indicators.json --ti-source-type stix

# Correlate findings against threat indicators
.\.venv\Scripts\python -m src.main --correlate-dark-web

# Risk score all findings
.\.venv\Scripts\python -m src.main --risk-score

# NHI governance summary
.\.venv\Scripts\python -m src.main --nhi-summary

# Security campaign summary
.\.venv\Scripts\python -m src.main --campaign-summary

# Compliance report (GDPR/SOC2/HIPAA)
.\.venv\Scripts\python -m src.main --compliance-report gdpr --compliance-period-start 2026-01-01 --compliance-period-end 2026-12-31 --compliance-output report.json

# Regenerate PPTX
.\.venv\Scripts\python slides/generate_ppt.py

# Deploy to Kubernetes
kubectl apply -f k8s/
# Or with Helm
helm install gitshield ./helm
```

## MVP Scan Flow

1. Load approved monitored users (config/CSV/DB).
2. Authenticate to GitHub (PAT or GitHub App JWT).
3. Fetch public repos and file contents (respect rate limits).
4. Run custom regex + entropy detection (built from scratch).
5. Optionally run advanced detection engine with contextual analysis.
6. Compute SHA-256 hashes and finding fingerprints.
7. Compare with previous snapshots; detect changes.
8. Store metadata, findings, audit events in SQLite DB.
9. Send IRM notification (email/console/webhook).
10. Optionally correlate with imported threat indicators.
11. Expose results via dashboard API + SARIF export.

## CI/CD Pipeline (GitHub Actions)

`.github/workflows/ci.yml` provides:

1. **Lint & Test** - flake8 + pytest on every push/PR
2. **Secret Scanning** - Built-in regex detector on push (fail on findings)
3. **Build & Push** - Docker image build and push to registry on main
4. **Deploy** - Kubernetes rollout via `kubectl apply -f k8s/`

### Required GitHub Secrets

| Secret | Description |
|---|---|
| `REGISTRY` | Docker registry URL |
| `REGISTRY_USERNAME` | Registry username |
| `REGISTRY_PASSWORD` | Registry password/token |
| `KUBECONFIG` | Kubernetes cluster kubeconfig |

## Repository Layout

```text
gitshield/
  README.md
  TODO.md
  PRE_COMMIT.md
  .env.example
  .gitignore
  requirements.txt
  docs/
  slides/
  k8s/
  helm/
  sql/
  src/
  tests/
  data/
  demo/
```

## Next Build Steps

- Integrate with Wazuh (open-source SIEM)
- Integrate with osTicket/Zammad (open-source ticketing)
- Add custom dark web scraper stub (for legal, authorized monitoring only)
- Add more detector rules for company-specific secrets

## Important Guardrails

- **Authorized use only**: monitor only users covered by company policy/consent and applicable law; public repos only unless explicitly authorized.
- **Threat intel**: use open-source sharing platforms (MISP) or custom imports only - no commercial dark web crawling.
- **Secrets/PII safety**: alerts/logs store redacted evidence; keep tokens in `.env`/Kubernetes Secrets; restrict dashboard/DB access.
- **Before production**: add GitHub App auth/rate-limit backoff, stronger DLP rules, RBAC/SSO, encryption, SIEM webhook, tests, and legal/privacy sign-off.