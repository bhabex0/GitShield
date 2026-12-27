"""Regex-based secret detector."""
import hashlib
import re
from datetime import datetime, timezone

from gitshield.detectors.base import Detector, Finding


class RegexDetector(Detector):
    """Regex-based secret detector."""

    DEFAULT_RULES = [
        {"id": "SEC-001", "name": "AWS Access Key", "category": "secret",
            "severity": "critical", "pattern": r"AKIA[0-9A-Z]{16}"},
        {"id": "SEC-002", "name": "GitHub Token", "category": "secret",
            "severity": "high", "pattern": r"gh[pousr]_[A-Za-z0-9_]{36,}"},
        {"id": "SEC-003", "name": "Private Key", "category": "secret", "severity": "critical",
            "pattern": r"-----BEGIN (RSA|EC|OPENSSH|DSA) PRIVATE KEY-----"},
        {"id": "SEC-004", "name": "Slack Webhook", "category": "secret",
            "severity": "high", "pattern": r"https://hooks.slack.com/services/"},
        {"id": "SEC-005", "name": "Stripe Key", "category": "secret",
            "severity": "critical", "pattern": r"sk_(live|test)_"},
        {"id": "SEC-006", "name": "Email Address", "category": "pii", "severity": "medium",
            "pattern": r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"},
        {"id": "SEC-007", "name": "Customer ID", "category": "customer_data",
            "severity": "high", "pattern": r"CUST-[0-9]{6,}"},
        {"id": "SEC-008", "name": "DB Connection String", "category": "secret",
            "severity": "high", "pattern": r"(?i)(mongodb|postgres|postgresql|mysql|redis)://"},
    ]

    def __init__(self, rules=None, enabled=True):
        super().__init__("regex_detector", enabled)
        self.rules = rules or self.DEFAULT_RULES
        self._compiled = [(r, re.compile(r["pattern"], re.IGNORECASE | re.MULTILINE))
                          for r in self.rules]

    def detect(self, content, file_path, repo_name="", **kwargs):
        findings = []
        for rule, compiled in self._compiled:
            for match in compiled.finditer(content):
                evidence = match.group(0)
                fingerprint = self._fingerprint(rule["id"], repo_name, file_path, evidence)
                finding = Finding(
                    id=fingerprint,
                    rule_id=rule["id"],
                    rule_name=rule["name"],
                    category=rule["category"],
                    severity=rule["severity"],
                    file_path=file_path,
                    evidence_redacted=self.redact_evidence(evidence),
                    match_count=1,
                    confidence_score=0.85,
                    source="regex_detector",
                    timestamp=datetime.now(timezone.utc).isoformat(),
                    repo_full_name=repo_name,
                    metadata={"pattern": rule["pattern"], "match": evidence[:20]},
                )
                findings.append(finding)
        return findings

    def _fingerprint(self, rule_id, repo, file_path, evidence):
        raw = f"{rule_id}:{repo}:{file_path}:{evidence}"
        return hashlib.sha256(raw.encode()).hexdigest()
