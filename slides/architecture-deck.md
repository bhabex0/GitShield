# GitShield - Architecture Deck

> Format: Markdown slide deck. Convert to PPTX with Pandoc/Marp if needed.
> Example: `pandoc slides/architecture-deck.md -o slides/architecture-deck.pptx`

---

## Slide 1 - Problem & Objective

**Problem**
- Company users may publish public GitHub repositories containing customer data, company confidential information, or secrets.
- Leaks can persist, be copied, renamed, or reappear.

**Objective**
- Monitor approved public GitHub accounts.
- Detect potential data leakage.
- Track hashes, metadata, and changes.
- Alert IRM with identified/referenced user context.

---

## Slide 2 - Scope (Step 1)

**In Scope**
- Approved company users' public GitHub usernames.
- Public repositories, files, metadata.
- Detection rules for customer/company/sensitive data.

**Out of Scope (MVP)**
- Private repos without explicit authorization.
- Unauthorized dark web crawling.
- Automated takedown without human review.

**Controls**
- Legal/HR/privacy approval, inventory, audit logging.

---

## Slide 3 - High-Level Architecture

**Components**
- Inventory & Scheduler
- GitHub Connector
- Scanner/DLP Engine
- Hash & Change Tracker
- Metadata DB + Audit Log
- Notification Service (IRM)
- Dashboard/API
- Optional Threat Intel/Dark Web Adapter

**Flow**
Inventory -> GitHub -> Scan/Hash -> DB -> Correlate -> Alert IRM -> Dashboard/Audit

---

## Slide 4 - Data Flow (Step 3-4)

1. Load approved monitored users.
2. Fetch public repos and file contents.
3. Run detection rules.
4. Compute SHA-256 file hash and finding fingerprint.
5. Compare against previous snapshot.
6. Store metadata, finding, audit event.
7. Send IRM alert for new/high-severity findings.

**Change states**: new, unchanged, modified, deleted, renamed.

---

## Slide 5 - Detection Rules (Step 2)

| Category | Examples | Severity |
|---|---|---|
| Secrets | API keys, tokens, private keys | Critical/High |
| Customer data | Customer IDs, emails, account refs | High |
| Company confidential | Internal domains, project codenames | Medium/High |
| Sensitive files | `.env`, dumps, backups | High |

**Methods**: Regex, entropy, file-type filters, hash tracking, optional Gitleaks/TruffleHog.

---

## Slide 6 - Alerting & IRM Workflow (Step 3)

**Alert Payload**
- Finding ID, severity, rule
- Company user + GitHub user
- Repo/file/URL/commit SHA
- Redacted evidence
- File hash, first/last seen
- Recommended action

**Triage**
Validate -> Classify -> Contain -> Assess Impact -> Remediate -> Close

---

## Slide 7 - Dark Web Monitoring (Step 6)

**Safe approach**
- Use approved threat-intelligence provider APIs.
- No unauthorized illicit crawling.
- Correlate provider alerts with GitHub findings.

**Indicators**
- Approved domains, canary tokens, hash fingerprints.
- Store metadata/redacted indicators only.

---

## Slide 8 - Compliance & Security (Step 7)

- Legal/HR/privacy approval before monitoring.
- Data minimization and redaction.
- Encryption at rest/in transit.
- RBAC, MFA, least-privilege tokens.
- Audit logs and retention policy.
- GitHub API ToS and rate-limit compliance.

---

## Slide 9 - Roadmap

- **Phase 0**: Governance, scope, rules.
- **Phase 1**: MVP scanner + DB + alerts.
- **Phase 2**: Pilot tuning, dashboard.
- **Phase 3**: Production hardening, SIEM/SOAR.
- **Phase 4**: Advanced DLP/Gitleaks/history.
- **Phase 5**: Approved dark web correlation.

---

## Slide 10 - MVP Deliverables & Next Actions

**Delivered in this package**
- A-Z docs, architecture, DFD, roadmap, runbook.
- SQLite schema, config templates.
- Python MVP scanner scaffold.

**Next actions**
1. Approve policy and monitored user list.
2. Configure GitHub token and IRM webhook/email.
3. Add company-specific rules/allowlists.
4. Run pilot scan and tune false positives.