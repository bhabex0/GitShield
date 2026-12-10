import re
from dataclasses import dataclass
from typing import Any

from .hasher import redact_evidence


@dataclass
class Detection:
    rule_id: str
    rule_name: str
    category: str
    severity: str
    evidence_redacted: str
    match_count: int


SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}


def severity_gte(severity: str, minimum: str) -> bool:
    return SEVERITY_ORDER.get(severity.lower(), 0) >= SEVERITY_ORDER.get(minimum.lower(), 0)


def _is_allowlisted(rule: dict[str, Any], file_path: str, evidence: str, allowlist: list[dict[str, Any]]) -> bool:
    for entry in allowlist:
        if entry.get("rule_id") not in (None, "", rule.get("id")):
            continue
        path_contains = entry.get("file_path_contains")
        if path_contains and path_contains.lower() not in file_path.lower():
            continue
        evidence_contains = entry.get("evidence_contains")
        if evidence_contains and str(evidence_contains).lower() not in str(evidence).lower():
            continue
        # Expiration check is intentionally simple for MVP; ISO date string comparison works for YYYY-MM-DD.
        expires_at = entry.get("expires_at")
        if expires_at:
            from datetime import datetime, timezone

            try:
                exp = datetime.fromisoformat(str(expires_at).replace("Z", "+00:00")).date()
                if datetime.now(timezone.utc).date() > exp:
                    continue
            except Exception:
                pass
        return True
    return False


def detect_text(text: str, file_path: str, rules: list[dict[str, Any]], allowlist: list[dict[str, Any]] | None = None) -> list[dict[str, Any]]:
    allowlist = allowlist or []
    findings: list[dict[str, Any]] = []
    for rule in rules:
        pattern = rule.get("pattern")
        if not pattern:
            continue
        try:
            regex = re.compile(pattern, re.IGNORECASE | re.MULTILINE)
        except re.error:
            continue
        matches = list(regex.finditer(text))
        if not matches:
            continue
        evidence = matches[0].group(0)
        if _is_allowlisted(rule, file_path, evidence, allowlist):
            continue
        findings.append({
            "rule_id": str(rule.get("id", "UNKNOWN")),
            "rule_name": str(rule.get("name", "Unnamed rule")),
            "category": str(rule.get("category", "unknown")),
            "severity": str(rule.get("severity", "medium")).lower(),
            "evidence_redacted": redact_evidence(evidence),
            "match_count": len(matches),
        })
    return findings