# 03 - Data Flow Diagram

## End-to-End Data Flow

```mermaid
flowchart TD
    A[Approved User Inventory] --> B[Scheduler starts scan]
    B --> C[GitHub Connector: list public repos]
    C --> D[Fetch file tree/content metadata]
    D --> E[Filter files by size/type/ignore rules]
    E --> F[Compute SHA-256 content hash]
    E --> G[Run detection rules / DLP patterns]
    F --> H[Compare with previous snapshot]
    G --> I[Create/update finding fingerprint]
    H --> J[(Metadata DB)]
    I --> J
    J --> K{New or high severity?}
    K -- Yes --> L[Redact evidence & build alert payload]
    L --> M[Notify IRM / Slack / Teams / Ticket]
    M --> N[(Alert log)]
    K -- No --> O[Store for dashboard/report]
    J --> P[Audit log / SIEM]
    N --> P
    O --> P
    Q[Approved Dark Web/Threat Intel Alert] --> R[Correlation Engine]
    J --> R
    R --> K
```

## Threat-Feed Sync Flow (added 2026-12-29)

```mermaid
flowchart TD
    S[Feed sync daemon: at startup + every 6h<br/>or manual Sync now / POST /api/threat-feed/sync] --> F{5 feeds}
    F --> F1[Spamhaus DROP - CIDR blocks]
    F --> F2[blocklist.de - attack IPs]
    F --> F3[abuse.ch Feodo C2 - ip/port/malware]
    F --> F4[ThreatFox API - ip:port/domain/url/hash<br/>free ABUSE_CH_API_KEY]
    F --> F5[URLhaus API - malicious URLs<br/>free ABUSE_CH_API_KEY]
    F1 & F2 & F3 & F4 & F5 --> P[Parsers: normalize + validate<br/>invalid values skipped, never guessed]
    P --> U[Dedup-upsert into iocs<br/>value_hash; first_seen kept, last_seen advanced, tags merged]
    U --> G[Geo enrichment: own DB / GeoLite2-City + ASN<br/>city/country/lat-lon stored with geo_source]
    G --> M[Consumers: monitor map pins, indicator browser,<br/>detail records, exports, hunt pivots, correlations]
    U --> REG[(threat_feed_syncs registry:<br/>ok / error / skipped_no_key - honest status)]
```

Honesty rules: feeds without a configured key report `skipped_no_key`
(never fetched, never faked); unreachable feeds report `error` with the
real message; the UI note renders the LIVE state every 30s.

## User-Intel Import Flow (dual-write, 2026-12-29)

`POST /api/dark-web/import` (MISP/STIX/CSV) stores into the dark-web
monitor DB **and** mirrors the same payload into the unified `iocs`
store (source-tagged `MISP import` / `STIX import` / `CSV import`), so
user-imported intel appears beside synced feeds in every consumer.

## Monitor Map Findings Layer (2026-12-29)

`GET /api/monitor/overview`: monitored accounts → GitHub profile
"location" (self-declared, 24h cache) → OpenStreetMap Nominatim geocode
(30d cache) → account pins with real finding counts. No profile
location → no pin (never invented). GitHub never discloses who leaked a
secret or from where — the UI says exactly that.

## Automation Daemons (2026-12-29/30)

- **Scan scheduler**: every `monitoring.scan_interval_hours` (default 6;
  `SCAN_INTERVAL_HOURS` overrides). Never stacks scans (liveness-guarded
  via `scans.worker_pid`); dead-worker phantom rows close honestly.
- **Feed sync daemon**: every `THREAT_FEED_SYNC_HOURS` (default 6) +
  ~20s after boot.
- Both are in-process daemon threads; `SCAN_SCHEDULER_DISABLED=1` /
  `THREAT_FEED_SYNC_DISABLED=1` turn them off (tests/CI).

## Alert Suppression Pipeline (existing, now documented)

New finding → severity floor (`min_severity`) → fingerprint dedup
(`alert_suppression`) → per-window rate limit (default 50/10min) →
circuit breaker → channel delivery (email/Slack/Teams/webhook).
Suppressed alerts are recorded honestly (`status=suppressed`,
`suppression_reason`) — the alert log always shows what happened.

## Data Lifecycle

| Stage | Data | Storage | Retention | Notes |
|---|---|---|---|---|
| Inventory | Company user mapping | DB/config | While in scope + policy | Approved users only |
| Collection | Public repo metadata/file content | Memory/temp | Short-lived | Respect rate limits; do not store unnecessary full content |
| Detection | Match metadata, redacted snippet | DB | Policy-defined | Redact secrets/PII |
| Hashing | SHA-256 file hash, finding fingerprint | DB | Policy-defined | Enables change tracking and dedupe |
| **Feed sync** | Public threat indicators (IPs, CIDRs, domains, URLs, hashes) | `iocs` + registry | Policy-defined | Source-tagged; feeds without keys report honestly; never faked |
| **Geo enrichment** | City/country/lat-lon/ASN per indicator | `iocs` geo columns | Policy-defined | Real DB lookups only; `geo_source` records which DB |
| Alerting | Alert payload, delivery status | DB/SIEM | Policy-defined | Include identified and referenced user; suppression pipeline |
| Audit | Scan/finding/alert/analyst events | Audit log/SIEM | Longer retention | Append-only/tamper-resistant |
| Dark web correlation | Provider alert metadata, indicators | DB/SIEM | Policy-defined | Use approved provider only |

## Change Detection Logic

1. Identify file by repo + path + blob SHA/commit context.
2. Compute SHA-256 of content.
3. Compare against last snapshot:
   - **New**: no prior snapshot for path/fingerprint.
   - **Unchanged**: same hash.
   - **Modified**: same path, different hash.
   - **Deleted**: previously seen, now missing.
   - **Renamed**: optional heuristic using same hash/different path.
4. Emit audit event and update finding state.

## Alert Payload (Example)

```json
{
  "finding_id": "FND-2026-000123",
  "severity": "high",
  "company_user": {"id": "EMP001", "email": "alice@company.example"},
  "github_user": "alice-dev",
  "repository": "alice-dev/public-scripts",
  "file_path": "config/export.py",
  "commit_sha": "abc123...",
  "file_hash_sha256": "...",
  "rule_id": "CUS-001",
  "rule_name": "Customer ID pattern",
  "evidence_redacted": "customer_id=CUST-****1234",
  "first_seen": "2026-11-25T03:00:00Z",
  "last_seen": "2026-11-25T03:00:00Z",
  "recommended_action": "Validate with repo owner, remove sensitive data, rotate credentials if applicable."
}
```