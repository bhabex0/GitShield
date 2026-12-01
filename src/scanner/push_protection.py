"""
GitShield Push Protection - Phase 2
Pre-commit/push protection that scans code BEFORE it reaches GitHub,
blocking secrets from ever being published.
"""

import hashlib
import hmac
import json
import re
from dataclasses import dataclass
from typing import Any


@dataclass
class PushResult:
    """Result of push protection scan."""
    allowed: bool
    blocked_findings: list[dict[str, Any]]
    message: str
    scan_id: str


class PushProtection:
    """
    Pre-push protection that scans code before it reaches GitHub.
    Integrates with GitHub pre-receive webhooks or local pre-commit hooks.
    """

    def __init__(self, detector, rules: list[dict[str, Any]], allowlist: list[dict[str, Any]] | None = None):
        self.detector = detector
        self.rules = rules
        self.allowlist = allowlist or []

    def _is_allowlisted(self, file_path: str, rule_id: str) -> bool:
        """Check if a finding is allowlisted."""
        for entry in self.allowlist:
            if entry.get("rule_id") == rule_id:
                path_contains = entry.get("file_path_contains", "")
                if path_contains and path_contains.lower() in file_path.lower():
                    return True
        return False

    def scan_content(
        self,
        content: str,
        file_path: str,
        repo_name: str,
        commit_sha: str | None = None,
    ) -> list[dict[str, Any]]:
        """
        Scan file content for secrets using both regex and ML detection.
        Returns list of findings.
        """
        findings = []

        # Regex detection
        from .detector import detect_text
        regex_findings = detect_text(content, file_path, self.rules, self.allowlist)

        for det in regex_findings:
            findings.append({
                "rule_id": det.rule_id,
                "rule_name": det.rule_name,
                "category": det.category,
                "severity": det.severity,
                "evidence_redacted": det.evidence_redacted,
                "match_count": det.match_count,
                "file_path": file_path,
                "repo": repo_name,
                "commit_sha": commit_sha,
                "source": "regex",
            })

        # ML detection
        ml_findings = self.detector.scan_with_ml(text=content, file_path=file_path, regex_findings=[])
        for ml_finding in ml_findings:
            findings.append({
                "rule_id": ml_finding.get("rule_id", "ML-001"),
                "rule_name": ml_finding.get("rule_name", "ML Detected Secret"),
                "category": ml_finding.get("category", "ml_detected_secret"),
                "severity": ml_finding.get("severity", "medium"),
                "evidence_redacted": ml_finding.get("evidence_redacted", ""),
                "match_count": ml_finding.get("match_count", 1),
                "file_path": file_path,
                "repo": repo_name,
                "commit_sha": commit_sha,
                "source": "ml_detector",
                "ml_confidence": ml_finding.get("ml_confidence", 0.0),
            })

        # Filter allowlisted
        findings = [f for f in findings if not self._is_allowlisted(f["file_path"], f.get("rule_id", ""))]

        return findings

    def evaluate_push(
        self,
        files: list[dict[str, Any]],
        repo_name: str,
        commit_sha: str | None = None,
        block_on_critical: bool = True,
        block_on_high: bool = True,
    ) -> PushResult:
        """
        Evaluate a push (set of file changes) for secrets.
        Returns PushResult with decision to allow or block.
        """
        all_findings = []

        for file_info in files:
            file_path = file_info.get("file_path", "")
            content = file_info.get("content", "")

            if not content:
                continue

            findings = self.scan_content(content, file_path, repo_name, commit_sha)
            all_findings.extend(findings)

        # Categorize findings
        critical_findings = [f for f in all_findings if f.get("severity") == "critical"]
        high_findings = [f for f in all_findings if f.get("severity") == "high"]

        # Decision logic
        blocked = False
        reasons = []

        if critical_findings and block_on_critical:
            blocked = True
            reasons.append(f"{len(critical_findings)} critical secret(s) detected")

        if high_findings and block_on_high:
            blocked = True
            reasons.append(f"{len(high_findings)} high severity secret(s) detected")

        message = "Push blocked: " + "; ".join(reasons) if blocked else "Push allowed: no secrets detected"

        return PushResult(
            allowed=not blocked,
            blocked_findings=all_findings,
            message=message,
            scan_id=hashlib.sha256(f"{repo_name}:{commit_sha or 'unknown'}".encode()).hexdigest()[:12],
        )


class PreCommitHook:
    """
    Pre-commit hook integration for GitShield.
    Scans staged files before commit to prevent secrets from entering git history.
    """

    def __init__(self, detector, rules: list[dict[str, Any]], allowlist: list[dict[str, Any]] | None = None):
        self.protector = PushProtection(detector, rules, allowlist)

    def scan_staged_files(self, staged_files: list[dict[str, Any]]) -> dict[str, Any]:
        """
        Scan staged files before commit.
        Returns dict with 'blocked' bool and findings list.
        """
        result = self.protector.evaluate_push(
            files=staged_files,
            repo_name="local",
            commit_sha=None,
            block_on_critical=True,
            block_on_high=True,
        )

        return {
            "blocked": not result.allowed,
            "message": result.message,
            "findings": result.blocked_findings,
            "scan_id": result.scan_id,
        }


# Convenience function
def create_push_protection(
    rules: list[dict[str, Any]],
    allowlist: list[dict[str, Any]] | None = None,
    entropy_threshold: float = 3.5,
) -> PushProtection:
    """Create a PushProtection instance with ML detector."""
    from .ml_detector import MLSecretDetector
    detector = MLSecretDetector(entropy_threshold=entropy_threshold)
    return PushProtection(detector, rules, allowlist)


def push_protection(
    rules: list[dict[str, Any]],
    allowlist: list[dict[str, Any]] | None = None,
    entropy_threshold: float = 3.5,
) -> PushProtection:
    """Create a PushProtection instance (alias for create_push_protection)."""
    return create_push_protection(rules, allowlist, entropy_threshold)