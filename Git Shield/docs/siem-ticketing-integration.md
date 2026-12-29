# SIEM & Ticketing Integrations

## Overview

GitShield integrates with enterprise SIEM and ticketing systems to route
findings into existing security operations workflows.

## Supported SIEM Formats

| SIEM System | Format | Endpoint Type | Config Env Var |
|---|---|---|---|
| Splunk | HTTP Event Collector (HEC) JSON | Webhook | `SIEM_ENDPOINT`, `SIEM_TYPE=splunk_hec` |
| Microsoft Sentinel | Common Event Format (CEF) / JSON | Webhook | `SIEM_ENDPOINT`, `SIEM_TYPE=sentinel_cef` or `sentinel_json` |
| Elastic | Elastic Common Schema (ECS) JSON | Webhook | `SIEM_ENDPOINT`, `SIEM_TYPE=elastic_ecs` |
| Generic | JSON | Webhook | `SIEM_ENDPOINT`, `SIEM_TYPE=generic` |

## Threat-Intel Integration Layer (added 2026-12-29)

The unified indicator store (synced real feeds + user imports) has its
own SIEM/SOAR surface — `src/dashboard/intel_exports.py`, full details in
`docs/10-threat-intel-feeds.md`:

| Capability | Endpoint | Notes |
|---|---|---|
| Export | `GET /api/threat-feed/export?format=misp\|stix\|csv\|json\|elastic` | MISP event JSON, STIX 2.1 bundle, round-trip CSV, full-fidelity JSON, **Elasticsearch `_bulk` NDJSON** (monthly index `gitshield-indicators-YYYY.MM`, ECS-ish fields: `ip`, `domain`, `url`, `file.hash.*`, `as.number`, `geo.location`, `labels`) |
| SIEM/SOAR push | `POST /api/threat-feed/export/push` (analyst+) | Batch push to `SIEM_WEBHOOK_URL` / `SOAR_WEBHOOK_URL`; audited; unconfigured target → honest 400 with setup guidance; delivery failures report the real HTTP status |
| Enrichment | `GET /api/threat-feed/enrich?value=` | Reputation + live city/country + ASN + related findings/actors — the primitive SOAR playbooks call |
| Hunt pivot | `GET /api/threat-feed/hunt?q=` | One query across indicators, findings, actors, campaigns |

Findings continue to flow through the scan-path SIEM integration above
(`SIEM_ENDPOINT`/`SIEM_TYPE`) and ticketing (Jira/ServiceNow) unchanged.

## Supported Ticketing Systems

| System | API | Severity Threshold | Config Env Vars |
|---|---|---|---|
| Jira Cloud/Server | REST API v2 /issue | high/critical | `TICKET_SYSTEM=jira`, `JIRA_URL`, `JIRA_EMAIL`, `JIRA_API_TOKEN`, `JIRA_PROJECT_KEY` |
| ServiceNow | Table API /incident | high/critical | `TICKET_SYSTEM=servicenow`, `SERVICENOW_URL`, `SERVICENOW_USERNAME`, `SERVICENOW_PASSWORD` |

## Configuration Example (.env)

```bash
# SIEM - Splunk HEC
SIEM_ENDPOINT=https://splunk.company.example:8088/services/collector/event
SIEM_TYPE=splunk_hec
SPLUNK_INDEX=gitshield

# SIEM - Microsoft Sentinel (CEF)
# SIEM_ENDPOINT=https://sentinel.company.example/webhook
# SIEM_TYPE=sentinel_cef

# SIEM - Elastic (ECS)
# SIEM_ENDPOINT=https://elastic.company.example:9200/gitshield/_doc
# SIEM_TYPE=elastic_ecs

# Ticketing - Jira
TICKET_SYSTEM=jira
JIRA_URL=https://jira.company.example
JIRA_EMAIL=security@company.example
JIRA_API_TOKEN=your-api-token
JIRA_PROJECT_KEY=SEC
JIRA_ISSUE_TYPE=Security
JIRA_LABELS=gitshield,data-leakage

# Ticketing - ServiceNow
# TICKET_SYSTEM=servicenow
# SERVICENOW_URL=https://company.service-now.com
# SERVICENOW_USERNAME=integrator
# SERVICENOW_PASSWORD=your-password
# SERVICENOW_ASSIGNMENT_GROUP=security-ops
# SERVICENOW_CALLER_ID=security-manager
```

## SIEM Payload Examples

### Splunk HEC

```json
{
  "event": {
    "finding_id": "sha256:abc123...",
    "severity": "critical",
    "rule_id": "SEC-001",
    "rule_name": "AWS Access Key",
    "category": "secret",
    "company_user_id": "EMP001",
    "github_user": "alice-dev",
    "repository": "alice-dev/public-scripts",
    "file_path": "config/prod.env",
    "file_hash_sha256": "sha256:def456...",
    "evidence_redacted": "AKIA****XAMPLE",
    "first_seen_at": "2026-11-25T09:00:00Z",
    "last_seen_at": "2026-11-25T09:00:00Z",
    "source": "gitshield",
    "timestamp": "2026-11-25T09:00:00Z",
    "event_id": "sha256:7890...",
    "sourcetype": "_json",
    "index": "gitshield"
  },
  "sourcetype": "_json",
  "index": "gitshield",
  "host": "gitshield",
  "source": "github:leak-monitor",
  "time": 1732515600
}
```

### Microsoft Sentinel CEF

```
CEF:0|GitShield|LeakMonitor|0.2.0|SEC-001|AWS Access Key|10|rt=2026-11-25T09:00:00Z src=github.com suser=alice-dev duser=EMP001 request=https://github.com/alice-dev/public-scripts/blob/main/config/prod.env filePath=config/prod.env fileHash=sha256:def456... msg=AWS Access Key category=secret evidence=AKIA****XAMPLE findingId=sha256:abc123... firstSeen=2026-11-25T09:00:00Z lastSeen=2026-11-25T09:00:00Z externalId=sha256:abc123...
```

### Elastic ECS

```json
{
  "@timestamp": "2026-11-25T09:00:00Z",
  "event": {
    "kind": "event",
    "category": ["web", "application"],
    "type": ["info"],
    "dataset": "github.gitshield",
    "action": "data_leakage_detected",
    "outcome": "failure",
    "id": "sha256:abc123..."
  },
  "rule": {
    "id": "SEC-001",
    "name": "AWS Access Key",
    "risk_score": 100,
    "severity": "critical"
  },
  "observer": {
    "name": "gitshield",
    "type": "scanner",
    "vendor": "GitShield"
  },
  "github": {
    "gitshield": {
      "finding_id": "sha256:abc123...",
      "category": "secret",
      "evidence_redacted": "AKIA****XAMPLE"
    }
  }
}
```

## CLI Usage

```powershell
# Scan with SIEM integration (Splunk HEC)
$env:SIEM_ENDPOINT="https://splunk.company.example:8088/services/collector/event"
$env:SIEM_TYPE="splunk_hec"
.\.venv\Scripts\python -m src.main --config src/config.example.yaml

# Scan with Jira ticketing
$env:TICKET_SYSTEM="jira"
$env:JIRA_URL="https://jira.company.example"
.\.venv\Scripts\python -m src.main --config src/config.example.yaml
```

## Dashboard Integration

- **Triage findings**: `PATCH /api/findings/{id}/status` with status `triaged/notified/remediated/false_positive/reopened`
- **Export SARIF**: `GET /api/export/sarif?repo=owner/repo` for GitHub Advanced Security
- **View metrics**: `GET /api/metrics` for Prometheus-compatible counts
- **Authentication**: Bearer token with RBAC (viewer/analyst/admin/api)

## Security Notes

- SIEM/webhook endpoints should use HTTPS only
- API tokens and secrets stored in environment variables or Kubernetes Secrets
- Evidence is redacted before sending to external systems
- Audit log records all SIEM/ticketing deliveries and failures