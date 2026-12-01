# 05 - Dark Web Monitoring (Safe & Legal Approach)

## Principle
Dark web monitoring can provide early warning that company/customer data has been exposed. **Do not build or use unauthorized crawlers, breached-data dumps, or illicit marketplace access.** Use approved commercial threat-intelligence providers and legal processes.

## Recommended Approach
1. **Legal/Compliance review**: confirm what data can be monitored, retention, jurisdictions, and incident notification obligations.
2. **Select approved provider**: Recorded Future, Flare, SpyCloud, ZeroFox, ReliaQuest, or similar provider approved by procurement/security/legal.
3. **Define monitored indicators**:
   - Company domains/email domains.
   - Executive/brand keywords (approved).
   - Leaked credential/hash fingerprints (never store plaintext customer secrets unnecessarily).
   - Canary tokens or synthetic identifiers.
4. **Ingest alerts**: Provider API/webhook -> normalization -> correlation engine.
5. **Correlate**: Match dark-web alert to GitHub finding, monitored user, customer impact, or incident case.
6. **Respond**: IRM triage, validate, contain, reset credentials, notify affected parties as required.

## Correlation Data Flow

```mermaid
flowchart LR
    DW[Approved Dark Web Provider] --> API[Provider API/Webhook]
    API --> NORM[Normalize Indicator/Alert]
    NORM --> CORR[Correlation Engine]
    GH[(GitHub Findings DB)] --> CORR
    INV[(Monitored User Inventory)] --> CORR
    CORR --> CASE[IRM Case / Ticket]
    CASE --> IRM[IRM Team]
```

## What to Store
- Provider alert ID, source category, timestamp, confidence.
- Indicator type and redacted/fingerprinted value.
- Correlated finding/user/case ID.
- Analyst disposition and action taken.

## What NOT to Do
- Do not scrape or authenticate to illicit marketplaces.
- Do not download or redistribute stolen datasets.
- Do not store raw breached PII/secrets beyond what policy allows.
- Do not alert on unvalidated dark-web claims without triage.

## MVP Implementation Placeholder
- Add a `ThreatIntelProvider` adapter interface in future.
- Start with manual CSV/API import from approved provider.
- Store only metadata and approved indicators.