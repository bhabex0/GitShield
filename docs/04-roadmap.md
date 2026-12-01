# 04 - Roadmap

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
- Automated takedown/remediation workflow.
- Evidence package export for investigations.
- Metrics: findings by severity, MTTD, MTTR, false-positive rate.
- Periodic rule review and red-team test data.