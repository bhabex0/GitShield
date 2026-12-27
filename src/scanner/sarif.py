"""SARIF (Static Analysis Results Interchange Format) export.

OASIS standard for reporting scanner findings. GitHub Advanced Security
ingests SARIF natively. Schema: https://docs.oasis-open.org/sarif/sarif/v2.1.0/csprd01/sarif-v2.1.0-csprd01.html
"""
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def finding_to_sarif_result(finding: dict[str, Any], repo_full_name: str) -> dict[str, Any]:
    """Convert a single finding dict to a SARIF result object."""
    level = "error" if finding.get("severity") in ("critical", "high") else "warning"
    return {
        "ruleId": finding.get("rule_id", "unknown"),
        "rule": {
            "id": finding.get("rule_id", "unknown"),
            "name": finding.get("rule_name", "Unknown Rule"),
            "description": {
                "text": f"{finding.get('category', 'unknown')} detected by {finding.get('rule_name', 'scanner')}"
            },
            "defaultConfiguration": {"level": level},
        },
        "level": level,
        "message": {"text": finding.get("rule_name", "Potential data leakage detected")},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": f"https://github.com/{repo_full_name}/blob/main/{finding.get('file_path', 'unknown')}"},
                    "region": {"startLine": 1, "snippet": {"text": finding.get("evidence_redacted", "***REDACTED***")}},
                }
            }
        ],
        "properties": {
            "severity": finding.get("severity", "medium"),
            "category": finding.get("category", "unknown"),
            "company_user_id": finding.get("company_user_id", ""),
            "github_username": finding.get("github_username", ""),
            "file_hash_sha256": finding.get("file_hash_sha256", ""),
            "finding_fingerprint": finding.get("finding_fingerprint", ""),
            "first_seen_at": finding.get("first_seen_at", ""),
            "last_seen_at": finding.get("last_seen_at", ""),
        },
    }


def export_findings_sarif(
    findings: list[dict[str, Any]],
    repo_full_name: str,
    tool_name: str = "gitshield",
    tool_version: str = "1.1.0",
    output_path: str | Path = "findings.sarif",
) -> Path:
    """Export findings to SARIF v2.1.0 format."""
    sarif = {
        "$schema": "https://docs.oasis-open.org/ns/oasis/tc/sarif/2.1.0/csprd02/json/sarif-2.1.0-csprd02.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": tool_name,
                        "version": tool_version,
                        "rules": [
                            {
                                "id": f.get("rule_id", "unknown"),
                                "name": f.get("rule_name", "Unknown Rule"),
                                "fullDescription": {"text": f.get("category", "unknown")},
                                "defaultConfiguration": {"level": "error" if f.get("severity") in ("critical", "high") else "warning"},
                            }
                            for f in findings
                        ],
                    }
                },
                "results": [
                    finding_to_sarif_result(f, repo_full_name) for f in findings
                ],
            }
        ],
    }

    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(sarif, indent=2, ensure_ascii=False), encoding="utf-8")
    return out
