"""SIEM / SOAR integration stub.

Send findings to an external SIEM/SOAR webhook. Configure the endpoint in config.
"""
from typing import Any

import requests


def send_to_siem(finding: dict[str, Any], endpoint: str
                 | None, timeout: int = 15) -> dict[str, Any]:
    if not endpoint:
        return {"channel": "siem", "status": "skipped", "error": "SIEM endpoint not configured"}

    payload = {
        "finding_fingerprint": finding.get("finding_fingerprint"),
        "severity": finding.get("severity"),
        "rule_id": finding.get("rule_id"),
        "rule_name": finding.get("rule_name"),
        "category": finding.get("category"),
        "company_user_id": finding.get("company_user_id"),
        "github_user": finding.get("github_username"),
        "repository": finding.get("repo_full_name"),
        "file_path": finding.get("file_path"),
        "file_url": finding.get("file_url"),
        "commit_sha": finding.get("commit_sha"),
        "file_hash_sha256": finding.get("file_hash_sha256"),
        "evidence_redacted": finding.get("evidence_redacted"),
        "first_seen_at": finding.get("first_seen_at"),
        "last_seen_at": finding.get("last_seen_at"),
        "source": "gitshield",
    }

    try:
        resp = requests.post(endpoint, json=payload, timeout=timeout)
        if resp.status_code >= 400:
            return {"channel": "siem", "endpoint": endpoint, "status": "failed",
                    "error": f"HTTP {resp.status_code}: {resp.text[:200]}"}
        return {"channel": "siem", "endpoint": endpoint, "status": "sent", "error": None}
    except Exception as e:
        return {"channel": "siem", "endpoint": endpoint, "status": "failed", "error": str(e)}
