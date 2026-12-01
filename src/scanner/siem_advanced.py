"""Advanced SIEM/SOAR Integrations - 2026 Best Practices.

Supports:
- Splunk HEC (HTTP Event Collector) with batching
- Microsoft Sentinel (Logs Ingestion API + Azure Event Hubs)
- Elastic ECS v1.12+
- STIX 2.1 formatter for threat intelligence sharing
- MISP/TAXII feed export
- Webhook with HMAC-SHA256 signature
- SOAR playbook triggers (Jira, ServiceNow, PagerDuty, Elastic Workflows)
"""
import hashlib
import hmac
import json
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any


@dataclass
class SIEMEvent:
    """Normalized SIEM event."""
    event_id: str
    timestamp: str
    event_type: str
    severity: str
    source: str
    source_user: str | None = None
    source_ip: str | None = None
    action: str | None = None
    outcome: str | None = None
    description: str | None = None
    risk_score: int | None = None
    metadata: dict[str, Any] = field(default_factory=dict)
    entities: dict[str, Any] = field(default_factory=dict)


def datetime_utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def create_siem_event(finding: dict[str, Any],
                      risk_score: int | None = None) -> SIEMEvent:
    """Create a SIEM event from a finding."""
    return SIEMEvent(
        event_id=finding.get("finding_fingerprint", str(uuid.uuid4())),
        timestamp=finding.get("first_seen_at", datetime_utc_now()),
        event_type="github.data_leakage",
        severity=finding.get("severity", "medium"),
        source="gitshield",
        source_user=finding.get("github_username"),
        action="data_leakage_detected",
        outcome="failure",
        description=f"{finding.get('rule_name', 'Unknown rule')} - {finding.get('category', 'unknown')}",
        risk_score=risk_score,
        metadata={
            "rule_id": finding.get("rule_id", ""),
            "rule_name": finding.get("rule_name", ""),
            "category": finding.get("category", ""),
            "file_path": finding.get("file_path", ""),
            "file_hash_sha256": finding.get("file_hash_sha256", ""),
            "commit_sha": finding.get("commit_sha", ""),
            "evidence_redacted": finding.get("evidence_redacted", ""),
            "match_count": finding.get("match_count", 1),
            "first_seen_at": finding.get("first_seen_at", ""),
            "last_seen_at": finding.get("last_seen_at", ""),
            "finding_status": finding.get("status", "new"),
            "repository": finding.get("repo_full_name", ""),
            "company_user_id": finding.get("company_user_id", "")
        },
        entities={
            "user": {
                "name": finding.get("github_username", ""),
                "email": finding.get("company_email", ""),
                "id": finding.get("company_user_id", "")
            },
            "repository": {
                "name": finding.get("repo_full_name", ""),
                "url": finding.get("file_url", "")
            },
            "file": {
                "path": finding.get("file_path", ""),
                "hash_sha256": finding.get("file_hash_sha256", "")
            }
        }
    )


# =============================================================================
# Splunk HEC
# =============================================================================

def splunk_hec_event(event: SIEMEvent, index: str = "gitshield",
                     sourcetype: str = "_json") -> dict[str, Any]:
    """Create a Splunk HEC event payload."""
    return {
        "event": {
            "event_id": event.event_id,
            "timestamp": event.timestamp,
            "event_type": event.event_type,
            "severity": event.severity,
            "source": event.source,
            "source_user": event.source_user,
            "source_ip": event.source_ip,
            "action": event.action,
            "outcome": event.outcome,
            "description": event.description,
            "risk_score": event.risk_score,
            "metadata": event.metadata,
            "entities": event.entities
        },
        "sourcetype": sourcetype,
        "index": index,
        "host": "gitshield",
        "source": "github:gitshield",
        "time": datetime.now(timezone.utc).timestamp()
    }


def splunk_hec_batch(events: list[SIEMEvent], index: str = "gitshield") -> list[dict[str, Any]]:
    """Create a batch of Splunk HEC events."""
    return [splunk_hec_event(e, index=index) for e in events]


# =============================================================================
# Microsoft Sentinel
# =============================================================================

def sentinel_cef_event(event: SIEMEvent) -> str:
    """Create a Microsoft Sentinel CEF event."""
    severity_map = {"low": 3, "medium": 5, "high": 8, "critical": 10}
    cef_severity = severity_map.get(event.severity, 5)

    extension = (
        f"rt={event.timestamp} "
        f"src=github.com "
        f"suser={event.source_user or 'unknown'} "
        f"request={event.entities.get('repository', {}).get('url', '')} "
        f"filePath={event.entities.get('file', {}).get('path', '')} "
        f"fileHash={event.entities.get('file', {}).get('hash_sha256', '')} "
        f"msg={event.description} "
        f"category={event.metadata.get('category', 'unknown')} "
        f"evidence={event.metadata.get('evidence_redacted', '***REDACTED***')} "
        f"findingId={event.event_id} "
        f"riskScore={event.risk_score or 0} "
        f"externalId={event.event_id}"
    )

    return (
        f"CEF:0|GitShield|LeakMonitor|0.2.0|"
        f"{event.metadata.get('rule_id', 'unknown')}|{event.description}|{cef_severity}|{extension}"
    )


def sentinel_json_event(event: SIEMEvent) -> dict[str, Any]:
    """Create a Microsoft Sentinel JSON (Log Analytics) event."""
    return {
        "TimeGenerated": event.timestamp,
        "SourceSystem": "GitShield",
        "Type": "GitShield_CL",
        "EventId_s": event.event_id,
        "Severity_s": event.severity,
        "RuleId_s": event.metadata.get("rule_id", ""),
        "RuleName_s": event.metadata.get("rule_name", ""),
        "Category_s": event.metadata.get("category", ""),
        "SourceUser_s": event.source_user or "",
        "CompanyUserId_s": event.metadata.get("company_user_id", ""),
        "Repository_s": event.metadata.get("repository", ""),
        "FilePath_s": event.metadata.get("file_path", ""),
        "FileUrl_s": event.entities.get("repository", {}).get("url", ""),
        "CommitSha_s": event.metadata.get("commit_sha", ""),
        "FileHashSha256_s": event.metadata.get("file_hash_sha256", ""),
        "EvidenceRedacted_s": event.metadata.get("evidence_redacted", ""),
        "FirstSeenAt_t": event.metadata.get("first_seen_at", ""),
        "LastSeenAt_t": event.metadata.get("last_seen_at", ""),
        "RiskScore_d": event.risk_score or 0,
        "Action_s": event.action or "",
        "Outcome_s": event.outcome or "",
        "Description_s": event.description or "",
        "Source_s": event.source
    }


# =============================================================================
# Elastic ECS
# =============================================================================

def elastic_ecs_event(event: SIEMEvent) -> dict[str, Any]:
    """Create an Elastic Common Schema (ECS) event."""
    risk_map = {"low": 25, "medium": 50, "high": 75, "critical": 100}
    risk_score = risk_map.get(event.severity, 50)
    if event.risk_score is not None:
        risk_score = event.risk_score

    return {
        "@timestamp": event.timestamp,
        "event": {
            "kind": "event",
            "category": ["web", "application"],
            "type": ["info"],
            "dataset": "github.gitshield",
            "action": event.action or "data_leakage_detected",
            "outcome": event.outcome or "failure",
            "id": event.event_id
        },
        "rule": {
            "id": event.metadata.get("rule_id", ""),
            "name": event.metadata.get("rule_name", ""),
            "description": event.description or "",
            "risk_score": risk_score,
            "severity": event.severity
        },
        "observer": {
            "name": "gitshield",
            "type": "scanner",
            "vendor": "GitShield"
        },
        "source": {
            "address": "github.com",
            "user": {
                "name": event.source_user or "",
                "email": event.entities.get("user", {}).get("email", "")
            }
        },
        "user": {
            "id": event.entities.get("user", {}).get("id", ""),
            "name": event.source_user or "",
            "email": event.entities.get("user", {}).get("email", "")
        },
        "url": {
            "full": event.entities.get("repository", {}).get("url", ""),
            "domain": "github.com",
            "path": event.metadata.get("file_path", "")
        },
        "file": {
            "path": event.metadata.get("file_path", ""),
            "hash": {
                "sha256": event.metadata.get("file_hash_sha256", "")
            }
        },
        "code": {
            "repository": event.metadata.get("repository", ""),
            "commit": {
                "hash": event.metadata.get("commit_sha", "")
            }
        },
        "threat": {
            "technique": {
                "id": event.metadata.get("rule_id", ""),
                "name": event.metadata.get("rule_name", "")
            },
            "tactic": "exfiltration"
        },
        "github": {
            "gitshield": {
                "finding_id": event.event_id,
                "category": event.metadata.get("category", ""),
                "evidence_redacted": event.metadata.get("evidence_redacted", ""),
                "match_count": event.metadata.get("match_count", 1),
                "first_seen_at": event.metadata.get("first_seen_at", ""),
                "last_seen_at": event.metadata.get("last_seen_at", "")
            }
        }
    }


# =============================================================================
# STIX 2.1
# =============================================================================

def stix_21_bundle(events: list[SIEMEvent]) -> dict[str, Any]:
    """Create a STIX 2.1 bundle from SIEM events."""
    objects: list[dict[str, Any]] = []

    for event in events:
        # Create an indicator for each finding
        indicator = {
            "type": "indicator",
            "spec_version": "2.1",
            "id": f"indicator--{uuid.uuid4()}",
            "created": event.timestamp,
            "modified": event.timestamp,
            "name": event.description or "GitShield data leakage",
            "description": event.description or "",
            "pattern_type": "stix",
            "pattern": f"[file:hashes.'SHA-256' = '{event.entities.get('file', {}).get('hash_sha256', '')}']",
            "valid_from": event.timestamp,
            "labels": ["malicious-activity"],
            "pattern_version": "2.1",
            "severity": event.severity,
            "external_references": [
                {
                    "source_name": "gitshield",
                    "url": event.entities.get("repository", {}).get("url", ""),
                    "description": event.description or ""
                }
            ]
        }
        objects.append(indicator)

        # Create an observed-data for the file
        observed_data = {
            "type": "observed-data",
            "spec_version": "2.1",
            "id": f"observed-data--{uuid.uuid4()}",
            "created": event.timestamp,
            "modified": event.timestamp,
            "first_observed": event.timestamp,
            "last_observed": event.timestamp,
            "number_observed": 1,
            "objects": {
                "0": {
                    "type": "file",
                    "name": event.metadata.get("file_path", ""),
                    "hashes": {
                        "SHA-256": event.metadata.get("file_hash_sha256", "")
                    }
                }
            }
        }
        objects.append(observed_data)

    return {
        "type": "bundle",
        "id": f"bundle--{uuid.uuid4()}",
        "spec_version": "2.1",
        "objects": objects
    }


# =============================================================================
# Webhook with HMAC
# =============================================================================

def webhook_payload(event: SIEMEvent, include_hmac: bool = True,
                    secret: str | None = None) -> dict[str, Any]:
    """Create a webhook payload with optional HMAC signature."""
    payload = {
        "event_id": event.event_id,
        "timestamp": event.timestamp,
        "event_type": event.event_type,
        "severity": event.severity,
        "source": event.source,
        "source_user": event.source_user,
        "action": event.action,
        "outcome": event.outcome,
        "description": event.description,
        "risk_score": event.risk_score,
        "metadata": event.metadata,
        "entities": event.entities
    }

    headers = {"Content-Type": "application/json"}
    if include_hmac and secret:
        body = json.dumps(payload, sort_keys=True)
        signature = hmac.new(
            secret.encode(), body.encode(), hashlib.sha256
        ).hexdigest()
        headers["X-GitShield-Signature"] = f"sha256={signature}"
        headers["X-GitShield-Timestamp"] = event.timestamp

    return {"payload": payload, "headers": headers}


# =============================================================================
# SOAR Playbook Triggers
# =============================================================================

def soar_playbook_trigger(event: SIEMEvent, playbook_id: str,
                          platform: str = "generic") -> dict[str, Any]:
    """Create a SOAR playbook trigger payload."""
    return {
        "playbook_id": playbook_id,
        "platform": platform,
        "trigger_type": "gitshield_leak_detection",
        "event": {
            "event_id": event.event_id,
            "severity": event.severity,
            "source_user": event.source_user,
            "repository": event.metadata.get("repository", ""),
            "file_path": event.metadata.get("file_path", ""),
            "file_hash_sha256": event.metadata.get("file_hash_sha256", ""),
            "rule_name": event.metadata.get("rule_name", ""),
            "risk_score": event.risk_score,
            "first_seen_at": event.timestamp
        },
        "timestamp": datetime_utc_now(),
        "actions": [
            "notify_irm",
            "create_ticket",
            "rotate_credentials",
            "block_user_if_critical"
        ]
    }


# =============================================================================
# Dispatcher
# =============================================================================

def dispatch_to_siem(event: SIEMEvent, siem_type: str,
                     endpoint: str | None = None,
                     **kwargs) -> dict[str, Any]:
    """Dispatch a SIEM event to the appropriate formatter."""
    if siem_type == "splunk_hec":
        return {
            "format": "splunk_hec",
            "payload": splunk_hec_event(
                event,
                index=kwargs.get("index", "gitshield")
            ),
            "endpoint": endpoint
        }
    if siem_type == "sentinel_cef":
        return {
            "format": "sentinel_cef",
            "payload": sentinel_cef_event(event),
            "endpoint": endpoint
        }
    if siem_type == "sentinel_json":
        return {
            "format": "sentinel_json",
            "payload": sentinel_json_event(event),
            "endpoint": endpoint
        }
    if siem_type == "elastic_ecs":
        return {
            "format": "elastic_ecs",
            "payload": elastic_ecs_event(event),
            "endpoint": endpoint
        }
    if siem_type == "stix_21":
        return {
            "format": "stix_21",
            "payload": stix_21_bundle([event]),
            "endpoint": endpoint
        }
    if siem_type == "webhook":
        return {
            "format": "webhook",
            "payload": webhook_payload(
                event,
                secret=kwargs.get("webhook_secret", "")
            ),
            "endpoint": endpoint
        }
    if siem_type == "soar_trigger":
        return {
            "format": "soar_trigger",
            "payload": soar_playbook_trigger(
                event,
                playbook_id=kwargs.get("playbook_id", "default"),
                platform=kwargs.get("platform", "generic")
            ),
            "endpoint": endpoint
        }
    # Generic JSON fallback
    return {
        "format": "generic_json",
        "payload": {
            "event_id": event.event_id,
            "timestamp": event.timestamp,
            "severity": event.severity,
            "source": event.source,
            "description": event.description,
            "metadata": event.metadata,
            "entities": event.entities
        },
        "endpoint": endpoint
    }


import uuid