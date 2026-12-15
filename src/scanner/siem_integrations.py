"""SIEM integrations for GitShield.

2026 SIEM formats supported:
- Splunk HTTP Event Collector (HEC) JSON
- Microsoft Sentinel (Common Event Format / JSON)
- Elastic (ECS - Elastic Common Schema)

Each function accepts a finding dict and returns a payload ready to POST
to the SIEM webhook endpoint.
"""
import hashlib
from datetime import datetime, timezone
from typing import Any


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _base_finding(finding: dict[str, Any]) -> dict[str, Any]:
    """Extract common fields from a finding."""
    return {
        "finding_id": finding.get("finding_fingerprint", ""),
        "severity": finding.get("severity", "medium"),
        "rule_id": finding.get("rule_id", "unknown"),
        "rule_name": finding.get("rule_name", "Unknown Rule"),
        "category": finding.get("category", "unknown"),
        "company_user_id": finding.get("company_user_id", ""),
        "github_user": finding.get("github_username", ""),
        "repository": finding.get("repo_full_name", ""),
        "file_path": finding.get("file_path", ""),
        "file_url": finding.get("file_url", ""),
        "commit_sha": finding.get("commit_sha", ""),
        "file_hash_sha256": finding.get("file_hash_sha256", ""),
        "evidence_redacted": finding.get("evidence_redacted", "***REDACTED***"),
        "first_seen_at": finding.get("first_seen_at", ""),
        "last_seen_at": finding.get("last_seen_at", ""),
        "source": "gitshield",
        "timestamp": utc_now_iso(),
    }


def splunk_hec_payload(finding: dict[str, Any], index: str = "gitshield",
                       sourcetype: str = "_json") -> dict[str, Any]:
    """Build Splunk HTTP Event Collector (HEC) JSON event.

    Splunk HEC expects events in a specific format with event, sourcetype, index.
    See: https://docs.splunk.com/Documentation/Splunk/latest/Data/AboutHEC
    """
    base = _base_finding(finding)
    base["sourcetype"] = sourcetype
    base["index"] = index

    # Add a unique event ID for deduplication
    base["event_id"] = hashlib.sha256(
        f"{base['finding_id']}:{base['timestamp']}".encode("utf-8")
    ).hexdigest()[:16]

    return {
        "event": base,
        "sourcetype": sourcetype,
        "index": index,
        "host": "gitshield",
        "source": "github:leak-monitor",
        "time": datetime.now(timezone.utc).timestamp(),
    }


def splunk_hec_batch(findings: list[dict[str, Any]],
                     index: str = "gitshield") -> list[dict[str, Any]]:
    """Build a batch of Splunk HEC events."""
    return [splunk_hec_payload(f, index=index) for f in findings]


def microsoft_sentinel_cef_payload(finding: dict[str, Any]) -> dict[str, Any]:
    """Build Microsoft Sentinel Common Event Format (CEF) payload.

    CEF format: CEF:Version|Device Vendor|Device Product|Device Version|Signature ID|Name|Severity|Extension
    See: https://learn.microsoft.com/en-us/azure/sentinel/common-event-format
    """
    base = _base_finding(finding)

    # Map severity to CEF numeric scale (0-10)
    severity_map = {"low": 3, "medium": 5, "high": 8, "critical": 10}
    cef_severity = severity_map.get(base["severity"], 5)

    # Build extension key-value pairs
    extension = (
        f"rt={base['timestamp']} "
        f"src=github.com "
        f"suser={base['github_user']} "
        f"duser={base['company_user_id']} "
        f"request={base['file_url']} "
        f"filePath={base['file_path']} "
        f"fileHash={base['file_hash_sha256']} "
        f"msg={base['rule_name']} "
        f"category={base['category']} "
        f"evidence={base['evidence_redacted']} "
        f"findingId={base['finding_id']} "
        f"firstSeen={base['first_seen_at']} "
        f"lastSeen={base['last_seen_at']} "
        f"externalId={base['finding_id']}"
    )

    cef_header = (
        f"CEF:0|GitShield|LeakMonitor|0.2.0|"
        f"{base['rule_id']}|{base['rule_name']}|{cef_severity}|{extension}"
    )

    return {
        "cef": cef_header,
        "json": base,
        "timeGeneratedUtc": base["timestamp"],
        "sourceSystem": "GitShield",
        "type": "GitHubLeakFinding",
    }


def microsoft_sentinel_json_payload(finding: dict[str, Any]) -> dict[str, Any]:
    """Build Microsoft Sentinel native JSON payload (Azure Monitor Logs format)."""
    base = _base_finding(finding)
    return {
        "TimeGenerated": base["timestamp"],
        "SourceSystem": "GitShield",
        "Type": "GitShield_CL",
        "FindingId_s": base["finding_id"],
        "Severity_s": base["severity"],
        "RuleId_s": base["rule_id"],
        "RuleName_s": base["rule_name"],
        "Category_s": base["category"],
        "CompanyUserId_s": base["company_user_id"],
        "GitHubUser_s": base["github_user"],
        "Repository_s": base["repository"],
        "FilePath_s": base["file_path"],
        "FileUrl_s": base["file_url"],
        "CommitSha_s": base["commit_sha"],
        "FileHashSha256_s": base["file_hash_sha256"],
        "EvidenceRedacted_s": base["evidence_redacted"],
        "FirstSeenAt_t": base["first_seen_at"],
        "LastSeenAt_t": base["last_seen_at"],
        "Source_s": base["source"],
    }


def elastic_ecs_payload(finding: dict[str, Any]) -> dict[str, Any]:
    """Build Elastic Common Schema (ECS) payload.

    ECS v1.12+ fields for security findings.
    See: https://www.elastic.co/guide/en/ecs/current/ecs-reference.html
    """
    base = _base_finding(finding)

    # Map severity to ECS risk score (0-100)
    risk_map = {"low": 25, "medium": 50, "high": 75, "critical": 100}
    risk_score = risk_map.get(base["severity"], 50)

    return {
        "@timestamp": base["timestamp"],
        "event": {
            "kind": "event",
            "category": ["web", "application"],
            "type": ["info"],
            "dataset": "github.gitshield",
            "action": "data_leakage_detected",
            "outcome": "failure",
            "id": base["finding_id"],
        },
        "rule": {
            "id": base["rule_id"],
            "name": base["rule_name"],
            "description": f"{base['category']} detected by {base['rule_name']}",
            "risk_score": risk_score,
            "severity": base["severity"],
        },
        "observer": {
            "name": "gitshield",
            "type": "scanner",
            "vendor": "GitShield",
        },
        "source": {
            "address": "github.com",
            "user": {
                "name": base["github_user"],
                "email": base.get("company_email", ""),
            },
        },
        "user": {
            "id": base["company_user_id"],
            "name": base["company_user_id"],
            "email": base.get("company_email", ""),
        },
        "url": {
            "full": base["file_url"],
            "domain": "github.com",
            "path": base["file_path"],
        },
        "file": {
            "path": base["file_path"],
            "hash": {
                "sha256": base["file_hash_sha256"],
            },
        },
        "code": {
            "repository": base["repository"],
            "commit": {
                "hash": base["commit_sha"],
            },
        },
        "threat": {
            "technique": {
                "id": base["rule_id"],
                "name": base["rule_name"],
            },
            "tactic": "exfiltration",
        },
        "github": {
            "gitshield": {
                "finding_id": base["finding_id"],
                "category": base["category"],
                "evidence_redacted": base["evidence_redacted"],
                "match_count": finding.get("match_count", 1),
                "first_seen_at": base["first_seen_at"],
                "last_seen_at": base["last_seen_at"],
            },
        },
    }


def siem_payload(finding: dict[str, Any], siem_type: str = "generic", **kwargs) -> dict[str, Any]:
    """Dispatch to the appropriate SIEM formatter.

    siem_type: 'splunk_hec', 'sentinel_cef', 'sentinel_json', 'elastic_ecs', 'generic'
    """
    if siem_type == "splunk_hec":
        return splunk_hec_payload(finding, index=kwargs.get("index", "gitshield"))
    if siem_type == "sentinel_cef":
        return microsoft_sentinel_cef_payload(finding)
    if siem_type == "sentinel_json":
        return microsoft_sentinel_json_payload(finding)
    if siem_type == "elastic_ecs":
        return elastic_ecs_payload(finding)
    # Generic fallback
    return _base_finding(finding)


def send_to_siem_endpoint(
    finding: dict[str, Any],
    endpoint: str,
    siem_type: str = "generic",
    timeout: int = 15,
    **kwargs,
) -> dict[str, Any]:
    """Send a finding to a SIEM webhook endpoint in the correct format."""
    import requests

    try:
        payload = siem_payload(finding, siem_type=siem_type, **kwargs)
        headers = {"Content-Type": "application/json", "User-Agent": "gitshield/0.2.0"}
        resp = requests.post(endpoint, json=payload, headers=headers, timeout=timeout)
        if resp.status_code >= 400:
            return {
                "channel": f"siem:{siem_type}",
                "endpoint": endpoint,
                "status": "failed",
                "error": f"HTTP {resp.status_code}: {resp.text[:200]}",
            }
        return {
            "channel": f"siem:{siem_type}",
            "endpoint": endpoint,
            "status": "sent",
            "error": None,
        }
    except Exception as e:
        return {
            "channel": f"siem:{siem_type}",
            "endpoint": endpoint,
            "status": "failed",
            "error": str(e),
        }
