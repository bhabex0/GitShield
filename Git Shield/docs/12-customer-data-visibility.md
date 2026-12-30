# 12 - Customer Data Loss Visibility (BKD engagement)

## The requirement

> Visibility into customer code/data exposure on GitHub: scan public GitHub
> repositories to **proactively identify potential customer data exposure
> before the client reports the issue.** CT Users data + associated client
> data details are provided to BKD to establish that visibility.

## Verdict: feasible — and already implemented on this platform

| Requirement | GitShield capability | Evidence (this instance) |
|---|---|---|
| Monitor approved users' public repos | Monitored-user inventory + approval workflow (status/approved_by/approved_at) + GitHub connector | 81 public repos under active scan |
| Detect customer data exposure | 2000+ built-in patterns + entropy + ML + **custom rule pack** (below) | 74k+ findings incl. PII 7,692 / customer_data 4,844 / cards (Luhn) 4,146 / IBAN 693 |
| Scan at scale, stay fresh | Scheduler (6h) + **incremental scans** (unchanged repos skip in ~0.4s; rule changes force a full walk automatically) | scan logs show `Skipping unchanged repo ... matches the last complete scan` |
| Proactive alerting before the client reports | Email/Slack/Teams/webhook/SIEM/ticketing + suppression pipeline + MTTD/SLA dashboards | 548 alerts sent, 4,006 suppressed honestly |
| Visibility/reporting | Dashboards, triage workflow, GDPR/SOC2/HIPAA reports, JSON/CSV/SARIF exports, SIEM push | see docs/06 runbook |

## The customer-data rule pack

`rules/customer_data_pack.json` — 18 engagement rules in CustomRuleEngine
schema, names carry `CD-*` catalog ids for traceable findings:

| Catalog | Rules | Focus |
|---|---|---|
| CD-PII-00x (5) | high/medium | SSN, UK NI number, DOB/passport/driver's-licence in context |
| CD-FIN-00x (4) | critical/high/medium | card numbers (major brands), sort-code/account contexts, SWIFT/BIC, wire+account |
| CD-CID-00x (3) | high/medium | customer/client/policy/member IDs, account numbers, order/transaction IDs |
| CD-HC-00x (2) | high/medium | medical-record/patient IDs, NPI (HIPAA-class) |
| CD-CRD-00x (2) | critical | connection strings with embedded passwords, basic-auth URLs |
| CD-SIG-00x (2) | medium/high | INSERT INTO customer tables, CSV customer-column headers (dump signatures) |

### Seeding & lifecycle

```powershell
# 1. seed (idempotent; needs admin+ token; demo token works in demo mode)
.\git-shield\.venv\Scripts\python.exe scripts\seed_customer_rules.py
# 2. the engine persists data/custom_rules.json; the scanner merges it into
#    EVERY scan via load_config._normalize_custom_rules (enabled +
#    pattern_match + compiling rules only; info->low; category from tags)
```

The adapter is covered by `tests/unit/test_customer_data_rules.py`: every
pack rule has a sample that MUST match and a non-sample that MUST NOT
(precision guard), plus adapter filtering/mapping tests.

## Rule-change invalidation (why new rules actually get seen)

Incremental scans skip repos whose HEAD sha is unchanged — valid ONLY for
the same detection config. `_rules_fingerprint()` (rules + allowlist +
detection flags) and `_invalidate_stale_shas()` (src/main.py) clear every
seeded sha whenever the effective config changes, so the next scan is a
FULL walk. State lives in `data/detection_state.json`. Without this, a new
rule pack would silently apply to nothing.

## Running the pilot (step by step)

1. **Seed the pack** (command above).
2. **Onboard the inventory**: fill `examples/monitored-users-template.csv`
   (headers must match the target instance's import endpoint), then
   `POST /api/monitored-users/import-csv` (or the dashboard). Every user
   goes through the approval workflow before monitoring starts.
3. **Trigger a scan**: dashboard button or `POST /api/scan/trigger`
   (analyst+). The rule change forces a full walk automatically.
4. **Review findings**: dashboard → filter categories `pii`, `financial`,
   `customer_data`, `healthcare`, `secret`; or the findings browser on the
   monitor map; evidence is redacted + hashed by design.
5. **Tune**: confirmed false positives go to `data/allowlist.json` (the
   scanner honours it per rule/path/evidence). Detection quality is an
   ongoing process — budget for it in the engagement.
6. **Report**: compliance reports, JSON/CSV/SARIF exports, SIEM push.

## Honest limits (state these to the client)

- **Public repos only** — by design and by law; private repos need explicit
  authorization + token scope.
- **Rule-based detection** — customer data must be representable as patterns
  (shapes, IDs, formats, code signatures). Free-text data that matches no
  rule needs a custom rule; the pack is a starting catalog, not a guarantee.
- **False-positive tuning is real work** — this instance's 57k medium
  findings come from intentional CTF/pentest repos; allowlists + severity
  gating + the suppression pipeline manage the noise.
- **GitHub API rate limits** (5,000/hr) — incremental scanning + scheduling
  keep a large inventory sustainable.
- **Non-GitHub surfaces** (dark web, pastes) only via approved feeds/imports
  (the 5-feed sync + MISP/STIX/CSV dual-write path).
- **Usage tracking is aggregate** — the Traffic panel shows how much content
  is consumed, never who the anonymous actors are (GitHub exposes no
  identities; no vendor can change that).

## First live pilot (2026-12-30, this instance)

Seeded the pack via `scripts/seed_customer_rules.py` (18/18 rules — after
fixing two CustomRuleEngine bugs found en route: burst-create id collisions
and reload type loss), bootstrap-cleared the stale incremental state, and
triggered a full-walk scan. Within ~10 minutes (the walk was still running —
findings stream in per repo):

| Rule | Severity | Category | Hits |
|---|---|---|---|
| CD-CID-001 customer/client/policy/member identifier | high | customer_data | 76 |
| CD-CRD-002 URL with embedded basic-auth credentials | **critical** | secret | 5 |
| CD-CID-003 order/transaction/invoice/reference id | medium | customer_data | 3 |
| CD-HC-001 medical record / patient identifier | high | healthcare | 3 |
| CD-PII-001 US SSN shape | high | pii | 3 |
| CD-SIG-002 CSV customer-column header | high | customer_data | 1 |

**91 customer-data-shaped findings** — including 5 CRITICAL embedded-
credential URLs. Tuning reality, demonstrated honestly: several hits are
the platform's OWN test fixtures (a security tool's tests contain SSN-shaped
samples) — exactly the allowlist workflow described above. Evidence is
redacted + hashed by design throughout.

## Compliance checklist (for the data-sharing arrangement)

- [ ] Legal/HR/privacy approval for monitoring AND for sharing CT Users data
      with BKD (purpose limitation, minimization, retention)
- [ ] Approved inventory with the platform's approval workflow (built in)
- [ ] Data minimisation verified: findings store redacted evidence +
      SHA-256 digests, never raw customer secrets (by design)
- [ ] Retention policy for findings; canary hits include IPs (personal data)
- [ ] Alert routing + IRM escalation process defined (docs/06)
- [ ] Periodic rule review + red-team test data (docs/04 backlog)
