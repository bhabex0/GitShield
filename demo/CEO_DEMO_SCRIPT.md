# GitShield - CEO Demo Script

**Total demo time:** 8-10 minutes  
**Presenter:** Security/IRM Lead  
**Audience:** CEO / Executive Leadership  
**Goal:** Show value - detect data leaks, alert IRM, track hashes, correlate dark web

---

## Pre-Demo Setup (5 minutes, do before the meeting)

```powershell
cd gitshield
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt  # if not already installed

# Generate pre-populated demo database
.\.venv\Scripts\python demo/generate_demo_data.py

# Start dashboard (DEMO_MODE=true = no login needed)
$env:DATABASE_URL='sqlite:///./demo/data/ceo_demo.db'
$env:DEMO_MODE='true'
.\.venv\Scripts\python -m uvicorn src.dashboard.app:app --host 127.0.0.1 --port 8080

# Open browser: http://127.0.0.1:8080
```

### Login Credentials (for production/demo mode with DEMO_MODE=false)

| User | Bearer Token | Role | Can Triate |
|------|-------------|------|------------|
| IRM Analyst | `irm-analyst-token` | Analyst | Yes |
| IRM Viewer | `irm-viewer-token` | Viewer | Read-only |
| API Service | `api-service-token` | API | Read-only |

**Demo access:** Set `$env:DEMO_MODE='true'` — no login needed, full viewer access.

**Browser tabs to have open:**
1. Dashboard: http://127.0.0.1:8080
2. API metrics: http://127.0.0.1:8080/api/metrics
3. Findings list: http://127.0.0.1:8080/api/findings
4. Dark web alerts: http://127.0.0.1:8080/api/dark-web-alerts
5. SARIF export: http://127.0.0.1:8080/api/export/sarif?repo=demo/repo

---

## Demo Script (Minute-by-Minute)

### Minute 0-1: The Problem (Slide 1-2 of PPTX)

**Say:**  
"Our employees use public GitHub repositories for personal projects, learning, and side work. Sometimes they accidentally commit customer data, company secrets, or credentials. Once it's on GitHub, it's public forever — copied, cached, and indexed. We had no visibility into this risk."

**Show:** PPTX slide "Problem Statement"

---

### Minute 1-3: The Solution Dashboard

**Say:**  
"We built the GitShield. It continuously scans approved employees' public GitHub accounts, detects sensitive data, and alerts the IRM team automatically."

**Show:** Dashboard at http://127.0.0.1:8080

**Click through:**
- Point to the findings table
- Show severity color coding (Critical = red, High = orange, Medium = yellow)
- Point out: "6 findings detected across 3 employees, 4 repositories, 47 files scanned"

**Say:**  
"Each row is a potential data leak with: who posted it, what repository, what file, what rule matched, and a SHA-256 hash so we can track if the file changes or reappears."

---

### Minute 3-5: Walk Through a Critical Finding

**Click on the first finding (Critical - AWS Access Key):**

**Say:**  
"Here's a critical finding: Sarah in Engineering accidentally posted an AWS access key in a production environment file. Look at the evidence — it's redacted for security, but we captured the SHA-256 hash of the entire file."

**Show the finding details:**
- Company user: sarah-dev (EMP-1001, Engineering)
- Repository: sarah-dev/infrastructure-scripts
- File: config/prod.env
- Rule: AWS Access Key
- Severity: Critical
- File hash: `a1b2c3d4...`
- First seen: timestamp

**Say:**  
"Because we have the file hash, if someone edits the file or re-uploads it, we'll detect the change immediately. The IRM team was alerted by email within seconds of the scan."

---

### Minute 5-6: Dark Web Correlation

**Say:**  
"This is where it gets serious. We also monitor approved dark web threat intelligence providers. In this case, ZeroFox detected that the same AWS key hash appeared on a dark web marketplace."

**Show:** http://127.0.0.1:8080/api/dark-web-alerts

**Say:**  
"The system automatically correlated the dark web alert with our GitHub finding using the file hash. This means: a credential our employee posted publicly is now being sold on the dark web. IRM can rotate that key immediately before any damage occurs."

---

### Minute 6-8: IRM Workflow & Triage

**Say:**  
"The IRM team doesn't just get an email — they can triage every finding in the dashboard."

**Demo triage:** Click on finding #3 (GitHub Token - High severity)

**Say:**  
"Mike in Operations posted a GitHub token. The IRM analyst triaged it, marked it as 'triaged', and the status changed from 'new' to 'triaged' with an audit log entry showing who did it and when."

**Show:** PATCH /api/findings/3/status → status: triaged

**Say:**  
"Every action is audited — who scanned, who alerted, who triaged, who remediated. This is critical for compliance and regulatory reporting."

---

### Minute 8-9: Metrics & Reporting

**Show:** http://127.0.0.1:8080/api/metrics

**Say:**  
"Leadership gets a metrics dashboard: scans completed, findings by severity (1 critical, 2 high, 2 medium), findings by status, audit trail count. We can export SARIF for GitHub Advanced Security, CSV/JSON for executive reports."

**Show export:** http://127.0.0.1:8080/api/export/sarif?repo=demo/repo

---

### Minute 9-10: The Value Proposition

**Show:** PPTX slide "Compliance & Governance" and "Roadmap"

**Say:**  
"Three key outcomes:
1. **Visibility** — We now know what our employees are exposing publicly
2. **Speed** — IRM is alerted within minutes, not weeks
3. **Accountability** — Full audit trail from detection to remediation

**Next phase:** Automated credential revocation (AWS IAM, GitHub tokens), SIEM integration (Splunk/Sentinel/Elastic), and ticketing (Jira/ServiceNow)."

---

## Demo Video Recording Guide

**Recommended tools (free):**
- OBS Studio (obsproject.com) - screen recording
- Loom (loom.com) - browser-based recording
- Microsoft Teams / Zoom - record meeting with screen share

**OBS Settings for clean recording:**
- Resolution: 1920x1080
- FPS: 30
- Bitrate: 2500-3500 kbps
- Record desktop + microphone

**Recording flow:**
1. Open PPTX → Problem/Slides (30 sec)
2. Switch to browser → Dashboard (2 min)
3. Click through findings (2 min)
4. Show dark web alerts API (1 min)
5. Show triage action (1 min)
6. Show metrics + export (1 min)
7. Back to PPTX → Value/Next steps (1 min)

**Total:** ~8 minutes

---

## Demo Data Summary (Pre-loaded)

| Finding | User | Severity | Rule | Status |
|---------|------|----------|------|--------|
| AWS Access Key | sarah-dev (Engineering) | Critical | SEC-001 | New |
| Customer ID Pattern | sarah-dev (Engineering) | High | CUS-001 | New |
| GitHub Token | mike-ops (DevOps) | High | SEC-003 | Triaged |
| Email Address | jen-analytics (Data Analytics) | Medium | CUS-002 | Notified |
| Private Key | mike-ops (DevOps) | Critical | SEC-002 | New |
| Internal Domain | jen-analytics (Data Analytics) | Medium | COMP-001 | False Positive |

**Dark Web Correlations:**
- ZeroFox alert ZF-2026-00123 → matched AWS key hash (Sarah)
- SpyCloud alert SC-2026-00456 → matched private key hash (Mike)

---

## Troubleshooting

**Dashboard won't start:** Make sure `.env` exists and `DATABASE_URL` points to the demo DB:
```
DATABASE_URL=sqlite:///./demo/data/ceo_demo.db
```

**No findings showing:** Run `python demo/generate_demo_data.py` first to populate the DB.

**Port 8080 in use:** Change `DASHBOARD_PORT` in `.env` or use `--port 8081` with uvicorn.