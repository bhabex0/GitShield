# 02 - Architecture (Open Source Only)

## High-Level Architecture

```mermaid
flowchart LR
    subgraph Sources
        GH[Public GitHub Repos]
        TI[Threat Feeds: abuse.ch ThreatFox/URLhaus/Feodo, Spamhaus DROP, blocklist.de, CISA KEV]
        TIU[User Intel Imports MISP/STIX/CSV]
        INV[Approved User Inventory]
    end

    subgraph MonitorPlatform[GitShield Platform]
        SCH[Automation Daemons: scan scheduler 6h + feed sync 6h]
        CONN[GitHub Connector]
        SCAN[Scanner & DLP Engine (Built-in)]
        HASH[Hash & Change Tracker]
        FEEDSYNC[Feed Sync Engine (parsers, dedup-upsert)]
        GEO[Geo Enrichment: self-hosted DB / GeoLite2 + ASN]
        CORR[Correlation Engine]
        DB[(SQLite: findings, iocs, scans, audit)]
        AUDIT[(Append-Only Audit Log)]
        ALERT[Alerting (email/webhook + suppression/dedup/rate-limit)]
        API[FastAPI Dashboard + Monitor Map + SocRadar + Updates]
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
    TI --> FEEDSYNC
    TIU --> FEEDSYNC
    FEEDSYNC --> GEO
    GEO --> DB
    DB --> CORR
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
| **Automation daemons** | Periodic scans (honors `monitoring.scan_interval_hours`) + threat-feed sync (every `THREAT_FEED_SYNC_HOURS`); both liveness-guarded, phantom-safe | In-process server threads (2026-12-29/30) |
| GitHub connector | List repos, fetch file metadata/content, handle rate limits | GitHub REST API + PAT or GitHub App JWT |
| Scanner/DLP engine | Regex/rule detection, entropy analysis, contextual analysis | Custom Python detector (built from scratch) |
| Hash tracker | SHA-256 file hashes, finding fingerprints, change detection | Python `hashlib` + SQLite |
| **Feed sync engine** | 5 real threat feeds (Spamhaus DROP, blocklist.de, Feodo C2, ThreatFox, URLhaus) → dedup-upsert into the unified `iocs` store; honest per-feed registry (`threat_feed_syncs`) | `src/scanner/threat_feed_sync.py` (2026-12-29) |
| **Geo enrichment** | City/country/lat-lon + ASN for IP indicators — self-hosted DB built from GeoLite2 CSVs (no key) or GeoLite2-City/ASN .mmdb; never estimated | `src/scanner/geo_own_db.py` + `geoip.py` (2026-12-29/30) |
| Metadata DB | Users, repos, scans, findings, snapshots, alerts, indicators | SQLite (file-based, open-source) |
| Audit log | Append-only event trail + hash-chained evidence ledger | SQLite table + JSON logs |
| Threat Intel store | Unified indicator store (`iocs`: IPs, CIDRs, domains, URLs, hashes) from feeds + user imports (MISP/STIX/CSV dual-write) | SQLite (2026-12-29) |
| Correlation engine | Match findings against threat indicators | Custom Python (built from scratch) |
| Notification service | IRM alerts via email/webhook with suppression (dedup, severity floor, rate limit, circuit breaker) | SMTP(S)/Slack/Teams/webhook + `alert_suppressor.py` |
| Dashboard/API | Findings, triage, monitor map (zoom/pan, real pins, click-through), browsers, SocRadar console | FastAPI + vanilla HTML/JS |
| **SocRadar modules** | Attack Surface Mgmt, Digital Risk Protection, Vulnerability Intel (CISA KEV/NVD), Threat Hunting (rules/runs) | `attack_surface.py`, `digital_risk.py`, `vuln_intel.py`, `threat_hunt.py` (2026-12-29) |
| **Integration layer** | MISP/STIX/CSV/JSON/Elastic exports, SIEM/SOAR webhook push, enrichment, hunt pivots | `intel_exports.py` + `threat_intel_api.py` (2026-12-29) |
| **Self-update engine** | Zip-upload updates: staged diff, protected paths, automatic backups, rollback (Super Admin) | `update_api.py` (2026-12-30) |
| Remediation engine | Credential revocation, rotation, ticketing | Custom Python + provider APIs (AWS IAM, GitHub API, Slack API) |
| Risk scorer | Risk score (0-100) per finding | Custom Python (built from scratch) |
| Compliance reporter | GDPR/SOC2/HIPAA reports | Custom Python (built from scratch) |
| SIEM exporter | JSON/CEF/LEEF/STIX 2.1 + Elastic bulk NDJSON export | Custom Python (built from scratch) |
| **Deployment checker** | One-command machine readiness (code, deps, secrets presence, config, DB integrity/drift, geo, health) | `scripts/deploy_check.py` (2026-12-30) |

## Data Model (Core Entities)

- `monitored_users`: company identity <-> GitHub username
- `repositories`: repo metadata per user
- `scans`: scan execution, status, timing, `worker_pid` (liveness anchor for
  the duplicate-scan guard / phantom self-heal)
- `file_snapshots`: file path, blob/commit SHA, content hash, size, last seen
- `findings`: rule match, severity, evidence, status, risk score
- `alerts`: notification delivery and acknowledgement
- `audit_log`: immutable event records (+ hash-chained `evidence_ledger`)
- `iocs`: **unified indicator store** — type/value/source/confidence/tags/
  first_seen/last_seen + `value_hash` dedup + geo columns (`geo_country`,
  `geo_city`, `geo_lat/lon`, `geo_asn`, `geo_asn_org`, `geo_source`); filled
  by the feed sync engine AND mirrored user imports (MISP/STIX/CSV)
- `threat_feed_syncs`: per-feed registry (last status ok/error/skipped_no_key,
  items seen/new/updated, sync counts) — the honest feed-status source
- `profile_geo_cache`: monitored-account profile locations (GitHub) +
  OpenStreetMap geocodes for the monitor map's findings layer
- `threat_intel_feeds`: imported feed-style indicators (legacy import path)
- `threat_actors` / `actor_iocs` / `campaigns` / `actor_infrastructure`:
  imported actor dossier data
- `dark_web_alerts` / `dark_web_correlations`: dark-web alerts + links to findings
- `vuln_intel`, `asm_monitored_domain`, `asm_assets`, `drp_monitored_brand`,
  `drp_alerts`, `hunt_rules`, `hunt_results`, `threat_hunting_queries`:
  SocRadar module stores (self-created on first use)

All schema evolution is **additive-only** (`ADD COLUMN` /
`CREATE TABLE IF NOT EXISTS`) — old data survives every upgrade; see
`docs/11-deployment-and-upgrades.md`.

## Tech Stack (All Open Source)

| Layer | Technology | License |
|---|---|---|
| Language | Python 3.12+ (PEP 701 f-strings; production runs 3.15) | PSF |
| GitHub API | REST API | GitHub Terms |
| Scanner | Custom Python regex + entropy | MIT |
| Hash tracking | SHA-256 + fingerprints | MIT |
| DB | SQLite | Public Domain |
| Scheduling | Built-in server daemons (scan + feed sync); cron/Task Scheduler/CronJob still supported | MIT / Various OSS |
| Dashboard | FastAPI + vanilla JS | MIT |
| Alerts | SMTP(S) email / webhook + suppression | Various OSS |
| Threat Intel feeds | abuse.ch (ThreatFox/URLhaus/Feodo — free API key), Spamhaus DROP, blocklist.de, CISA KEV; MISP/STIX/CSV imports | Public feeds / Various OSS |
| Geolocation | maxminddb + geoip2 (GeoLite2 — self-hosted DB from CSVs or .mmdb; ASN) | MaxMind EULA (free) / Apache 2.0 |
| SIEM Export | JSON / CEF / LEEF / STIX 2.1 / Elastic bulk NDJSON / SIEM-SOAR webhook push | Open standards |
| Ticketing | Built-in case management | MIT |
| Compliance | GDPR/SOC2/HIPAA reports | MIT |
| Container | Docker / Kubernetes / Helm | Apache 2.0 |

## Security Controls

- Secrets in `.env` / Kubernetes Secrets, never hardcoded (gitignored;
  verified absent from full git history)
- Least-privilege GitHub token
- Redact sensitive evidence in notifications/logs
- Encrypt DB/backups at rest; TLS in transit (SMTPS/465 supported)
- RBAC for dashboard (viewer/analyst/admin/super_admin) + feature grants
- Two-tier rate limiting: strict bucket on login (brute-force), generous
  bucket for dashboard polling (2026-12-29 lockout fix)
- Alert suppression: fingerprint dedup, severity floor, per-window rate
  limit, circuit breaker, quiet hours
- Zip-update safety (2026-12-30): Super Admin only, zip-slip/symlink/size
  defenses, protected paths never touched (`.env*`, `src/config.yaml`,
  `data/**`), deletions report-only, automatic DB+code backups before
  apply, rollback, separate explicit dependency-install step, audited
- All detection logic built in-house - no external scanner binaries
- Real-data-only contract: no simulated attacks/events anywhere; absent
  data shows honest empty states (user directive, enforced in code+tests)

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