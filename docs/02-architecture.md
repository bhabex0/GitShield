# 02 - Architecture (Open Source Only)

## High-Level Architecture

```mermaid
flowchart LR
    subgraph Sources
        GH[Public GitHub Repos]
        TI[Open Source Threat Intel (MISP/CSV/STIX)]
        INV[Approved User Inventory]
    end

    subgraph MonitorPlatform[GitShield Platform]
        SCH[Scheduler / Worker]
        CONN[GitHub Connector]
        SCAN[Scanner & DLP Engine (Built-in)]
        HASH[Hash & Change Tracker]
        CORR[Correlation Engine]
        DB[(SQLite Metadata DB)]
        AUDIT[(Append-Only Audit Log)]
        ALERT[Notification Service (Email/Webhook)]
        API[FastAPI Dashboard]
    end

    subgraph Consumers
        IRM[IRM Team]
        SEC[Security/SOC]
        LEGAL[Legal/Privacy]
    end

    INV --> SCH
    SCH --> CONN
    GH --> CONN
    CONN --> SCAN
    SCAN --> HASH
    HASH --> DB
    SCAN --> DB
    DB --> CORR
    TI --> CORR
    CORR --> ALERT
    CORR --> AUDIT
    DB --> API
    AUDIT --> API
    ALERT --> IRM
    ALERT --> SEC
    API --> IRM
    API --> LEGAL
```

## Components (All Open Source or Built-From-Scratch)

| Component | Responsibility | Implementation |
|---|---|---|
| Inventory service | Approved monitored users and ownership | YAML/CSV/SQLite table |
| Scheduler | Periodic scans | cron / Windows Task Scheduler / Kubernetes CronJob |
| GitHub connector | List repos, fetch file metadata/content, handle rate limits | GitHub REST API + PAT or GitHub App JWT |
| Scanner/DLP engine | Regex/rule detection, entropy analysis, contextual analysis | Custom Python detector (built from scratch) |
| Hash tracker | SHA-256 file hashes, finding fingerprints, change detection | Python `hashlib` + SQLite |
| Metadata DB | Users, repos, scans, findings, snapshots, alerts | SQLite (file-based, open-source) |
| Audit log | Append-only event trail | SQLite table + JSON logs |
| Threat Intel DB | Imported indicators from MISP/CSV/STIX | SQLite table |
| Correlation engine | Match findings against threat indicators | Custom Python (built from scratch) |
| Notification service | IRM alerts via email/webhook | SMTP + custom webhook |
| Dashboard/API | Search findings, status, triage | FastAPI + vanilla HTML/JS |
| Remediation engine | Credential revocation, rotation, ticketing | Custom Python + provider APIs (AWS IAM, GitHub API, Slack API) |
| Risk scorer | Risk score (0-100) per finding | Custom Python (built from scratch) |
| Compliance reporter | GDPR/SOC2/HIPAA reports | Custom Python (built from scratch) |
| SIEM exporter | JSON/CEF/LEEF/STIX 2.1 export | Custom Python (built from scratch) |

## Data Model (Core Entities)

- `monitored_users`: company identity <-> GitHub username
- `repositories`: repo metadata per user
- `scans`: scan execution, status, timing
- `file_snapshots`: file path, blob/commit SHA, content hash, size, last seen
- `findings`: rule match, severity, evidence, status, risk score
- `alerts`: notification delivery and acknowledgement
- `audit_log`: immutable event records
- `threat_indicators`: imported indicators from MISP/CSV/STIX (hash-based)
- `indicator_matches`: links between threat indicators and findings
- `dark_web_alerts`: imported threat alerts
- `dark_web_correlations`: links between threat alerts and GitHub findings

## Tech Stack (All Open Source)

| Layer | Technology | License |
|---|---|---|
| Language | Python 3.11+ | PSF |
| GitHub API | REST API | GitHub Terms |
| Scanner | Custom Python regex + entropy | MIT |
| Hash tracking | SHA-256 + fingerprints | MIT |
| DB | SQLite | Public Domain |
| Scheduler | cron / Task Scheduler / CronJob | Various OSS |
| Dashboard | FastAPI + vanilla JS | MIT |
| Alerts | SMTP email / webhook | Various OSS |
| Threat Intel | MISP / CSV / STIX 2.1 | GPLv3 / Various OSS |
| SIEM Export | JSON / CEF / LEEF / STIX 2.1 | Open standards |
| Ticketing | Built-in case management | MIT |
| Compliance | GDPR/SOC2/HIPAA reports | MIT |
| Container | Docker / Kubernetes / Helm | Apache 2.0 |

## Security Controls

- Secrets in `.env` / Kubernetes Secrets, never hardcoded
- Least-privilege GitHub token
- Redact sensitive evidence in notifications/logs
- Encrypt DB/backups at rest; TLS in transit
- RBAC for dashboard (viewer/analyst/admin)
- MFA for admins
- Rate limiting and backoff for GitHub API
- All detection logic built in-house - no external scanner binaries

## Deployment Options

### MVP (Single Machine)
- Python app + SQLite + cron/Task Scheduler
- `.env` for secrets, local logs
- Suitable for pilot with small user set

### Production
- Containerized workers + API
- SQLite + object storage for evidence exports
- Centralized logging
- SSO/RBAC, secrets management, HA scheduler
- Network egress controls and monitoring
- Kubernetes CronJob or Helm chart for deployment