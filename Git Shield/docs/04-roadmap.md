# 04 - Roadmap

> **Status (2026-12-30):** Phases 0-5 are implemented and running in
> production on this instance. Shipped since the original plan:
> built-in automation daemons (scan scheduler + threat-feed sync, 6h),
> unified indicator store (`iocs`) fed by 5 real public feeds + user
> MISP/STIX/CSV imports (dual-write), city-level geolocation (self-hosted
> GeoLite2 DB + ASN, no key required), Global Threat Map with zoom/pan +
> real pins + click-through dossiers/findings/indicators, SocRadar suite
> (Attack Surface Mgmt, Digital Risk Protection, Vulnerability Intel,
> Threat Hunting), integration layer (MISP/STIX/CSV/JSON/Elastic exports,
> SIEM/SOAR webhook push, enrichment, hunt pivots), IP access control,
> response extras (rotation cases, takedown drafts, brand exposure),
> alert suppression pipeline, two-tier rate limiting, phantom-safe scan
> liveness, zip-upload self-update with backups/rollback, deployment
> checker (`scripts/deploy_check.py`), 300+ tests.

## Phase 0 - Discovery & Governance (Week 1-2)
- Confirm legal/HR/privacy approval and monitoring policy.
- Identify in-scope users and GitHub username mapping.
- Define data classification and leak patterns.
- Select alert channels and IRM escalation matrix.
- **Exit criteria**: approved scope, rule catalog v1, notification path.

## Phase 1 - MVP Build (Week 2-4)
- Implement inventory loader, GitHub connector, regex detector, SHA-256 hashing.
- Create SQLite schema and audit logging.
- Implement email/webhook notifications.
- Run manual scan against pilot user set.
- **Exit criteria**: end-to-end scan finds synthetic test leak and alerts IRM.

## Phase 2 - Pilot & Tuning (Week 4-6)
- Onboard 5-20 pilot users.
- Tune rules, add allowlists, reduce false positives.
- Add change detection (new/modified/deleted/renamed).
- Build basic dashboard for findings and triage status.
- **Exit criteria**: stable scan cadence, acceptable false-positive rate, IRM runbook tested.

## Phase 3 - Production Hardening (Week 6-10)
- Move to PostgreSQL and managed secrets.
- Add RBAC, SSO, encryption, backup/retention.
- Add queue/worker for scale and rate-limit handling.
- Integrate ticketing/SIEM/SOAR.
- **Exit criteria**: security review passed, production deployment.

## Phase 4 - Advanced Detection (Week 10-14)
- Integrate Gitleaks/TruffleHog and custom DLP classifiers.
- Add commit-history scanning and fork/gist coverage as policy allows.
- Add canary tokens/fingerprints for company data.
- **Exit criteria**: improved detection coverage and measurable MTTR.

## Phase 5 - Dark Web Correlation (Week 14+)
- Select approved threat-intel/dark-web provider.
- Ingest alerts via API; normalize indicators.
- Correlate with GitHub findings and user inventory.
- **Exit criteria**: correlated external exposure cases routed to IRM.

## Backlog / A-Z Enhancements
- GitHub App installation for enterprise coverage.
- ~~Automated takedown/remediation workflow.~~ (takedown templates +
  drafts shipped 2026-12-28; execution stays human-confirmed by design)
- ~~Evidence package export for investigations.~~ (shipped: evidence
  ledger + compliance/JSON/CSV/SARIF exports)
- ~~Metrics: findings by severity, MTTD, MTTR, false-positive rate.~~
  (shipped: SLA dashboard, compliance reports, analytics endpoints)
- Periodic rule review and red-team test data.
- Repo-level alert allowlisting ("intentional repos" like CTF/pentest
  collections) — proposed 2026-12-29; user decision pending (emails
  currently keep flowing by owner choice).