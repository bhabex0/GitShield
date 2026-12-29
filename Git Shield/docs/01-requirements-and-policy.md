# 01 - Requirements, Scope, and Policy

## Objective
Build a system to monitor approved company users' **public GitHub accounts** for customer data, company confidential data, secrets, and potential data leakage. Detect findings, track hashes/metadata/changes, and notify the IRM team.

## Step 1 - Accounts to Monitor
- Maintain an approved inventory of monitored identities.
- Required fields: company user ID, name, email, department, GitHub username, approval status, approver, approval date, review date.
- Sources: HR system, manager attestation, security onboarding/offboarding process.
- Rules:
  - Monitor only public GitHub repositories/content unless explicitly authorized otherwise.
  - Obtain required legal/HR/privacy approvals before enabling monitoring.
  - Remove users promptly on offboarding or scope change.

## Step 2 - Data Leak Patterns
Define detection rules with owners and severity.

| Category | Examples | Severity | Action |
|---|---|---|---|
| Secrets | AWS keys, GitHub tokens, private keys, passwords | Critical/High | Immediate IRM alert, rotate/revoke |
| Customer PII | Customer email, phone, customer ID, account number | High | IRM alert, privacy review |
| Company confidential | Internal domains, project codenames, architecture docs | Medium/High | IRM alert, owner review |
| Sensitive files | `.env`, `.pem`, DB dumps, CSV exports | High | IRM alert, takedown request process |
| Indicators | Internal hostnames, bucket names | Medium | Review/tune |

Rule governance:
- Version-control rules.
- Maintain allowlist/false-positive suppressions with expiration.
- Test rules against synthetic data before production.
- Redact matched secrets/PII in alerts and logs.

## Step 3 - Alerting Channel
- Primary: IRM mailbox/ticketing system.
- Secondary: Slack/Teams for high severity.
- Escalation: Critical within 15 min; High within 1 hour; Medium same business day; Low weekly digest.
- Alert payload: finding ID, timestamp, company user, GitHub user, repo, file, URL, commit/blob SHA, rule, severity, confidence, redacted evidence, file hash, status, recommended action.
- Include both identified company user and referenced/affected user/entity when known.

## Step 4 - Hash Tracking & Change Detection
- **SHA-256 file hash**: identifies exact file content.
- **Finding fingerprint**: stable hash of rule + location + normalized evidence for dedupe.
- **Snapshot metadata**: repo, default branch, commit SHA, scan ID, scanned at.
- **Change states**: new, unchanged, modified, deleted, renamed/moved.
- **Audit log**: append-only record of scans, findings, alerts, analyst actions, rule changes.
- **Integrity**: store logs in tamper-resistant storage/SIEM; optionally sign daily exports.

## Step 5 - Tech Preferences
MVP defaults (configurable):
- Python scanner, SQLite, SMTP/Slack webhook, FastAPI dashboard.
- **Scheduling (implemented 2026-12-29):** built-in server daemons honor
  `monitoring.scan_interval_hours` (scan scheduler) and
  `THREAT_FEED_SYNC_HOURS` (threat-feed sync); cron/Task Scheduler/CronJob
  remain supported alternatives.
- **Self-update (implemented 2026-12-30):** Super Admin can upload a repo
  zip in Settings → Updates — staged file-by-file diff, protected paths
  never touched, automatic backups, rollback. See docs/11.
- Production: PostgreSQL, queue/worker, GitHub App, Vault, SSO/RBAC, SIEM/SOAR.

## Step 6 - Dark Web Monitoring
- Use approved threat-intelligence providers; do not perform unauthorized access to illicit services.
- **Implemented (2026-12-29):** public, legal, no-scraping feeds sync
  automatically — abuse.ch ThreatFox/URLhaus/Feodo (free API key),
  Spamhaus DROP, blocklist.de, CISA KEV — into the unified indicator
  store (`iocs`) with per-feed honest status. User MISP/STIX/CSV imports
  dual-write into the same store. Details: docs/10-threat-intel-feeds.md.
- Correlate provider alerts with internal findings using approved indicators/hashes.
- Legal/compliance review required before enabling.
- Deprecated sources are rejected (e.g. abuse.ch SSL Blacklist — frozen
  since 2025-01: stale data presented as "live" would violate policy).

## Step 7 - Compliance & Legal
- Data minimization: collect only what is needed for security investigation.
- Retention: define retention for findings, evidence, and logs.
- Access control: IRM/security only, RBAC, MFA, audit.
- Transparency: follow local employment/privacy laws and internal policies.
- Incident handling: validate, contain, notify affected parties as required, remediate, document.

## Acceptance Criteria
- Approved user inventory loaded.
- Rules versioned and tested.
- Scan produces findings with hashes/metadata.
- IRM receives alert for test finding.
- Audit log captures scan and alert events.
- Legal/privacy sign-off documented.