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

## Built-in External Threat Intelligence (operational)

GitShield ships a server-side external-intel pipeline (`src/dashboard/threat_feed.py`, exposed at `GET /api/threat-feed/external`) that consumes **public, legal, no-auth** threat feeds and powers the Global Threat Map's Live Attack & Incident Feed (`/threat-map`, also served at `monitor.localhost:8080`):

| Source | URL | What it provides | Cache TTL |
|---|---|---|---|
| CISA KEV | `cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` | Catalog of Known Exploited Vulnerabilities (actively exploited CVEs, ransomware-use flag) | 6 h |
| abuse.ch Feodo Tracker | `feodotracker.abuse.ch/downloads/ipblocklist.csv` | Live botnet C2 IP blocklist (malware family, online/offline, last-seen) | 15 min |

Design rules (honesty contract):
- **Real data only.** No simulated attacks or invented events anywhere in the product — if a feed is down, the UI says so (`STATUS` entry, `unavailable` status) and retries.
- Server-side fetch with timeouts, streaming size cap (4 MB), polite User-Agent; thread-safe TTL caches; **stale-on-error fallback** serves the last known-good snapshot marked `stale`.
- Statuses: `ok` / `stale` (last-known served, fetch failed) / `unavailable` (never fetched successfully). Gaps are never filled with fabricated data.
- Endpoint is role-gated (`require_viewer`); sync fetches run in the threadpool so upstream latency never blocks the event loop.

## Import Path (approved providers)
- Import MISP/STIX/CSV intel from your approved provider into the dark-web tables (actors, IOCs, alerts) — the Threat Map and correlation engine consume it immediately.
- Store only metadata and approved indicators.