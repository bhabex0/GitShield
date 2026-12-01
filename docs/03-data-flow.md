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

## Data Lifecycle

| Stage | Data | Storage | Retention | Notes |
|---|---|---|---|---|
| Inventory | Company user mapping | DB/config | While in scope + policy | Approved users only |
| Collection | Public repo metadata/file content | Memory/temp | Short-lived | Respect rate limits; do not store unnecessary full content |
| Detection | Match metadata, redacted snippet | DB | Policy-defined | Redact secrets/PII |
| Hashing | SHA-256 file hash, finding fingerprint | DB | Policy-defined | Enables change tracking and dedupe |
| Alerting | Alert payload, delivery status | DB/SIEM | Policy-defined | Include identified and referenced user |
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