"""
GitShield Push Protection - Phase 2
Pre-commit/push protection that scans code BEFORE it reaches GitHub,
blocking secrets from ever being published.
"""

from dataclasses import dataclass
from typing import Any

from .detector import detect_text, is_allowlisted
from .hasher import (
    finding_fingerprint,
    finding_fingerprint_from_raw,
    raw_evidence_digest,
    redact_evidence,
    sha256_text,
)


@dataclass
class PushResult:
    """Result of push protection scan."""

    allowed: bool
    blocked_findings: list[dict[str, Any]]
    message: str
    scan_id: str


class PushProtection:
    """Combine regex and ML findings for a local or server-side push gate."""

    # Only known non-secret metadata is copied from detector output. In particular,
    # arbitrary detector metadata and raw evidence fields are never returned.
    _SAFE_METADATA_FIELDS = (
        "ml_confidence",
        "ml_is_secret",
        "ml_backend",
        "model_status",
        "ml_score",
        "combined_confidence",
        "combined_score",
        "confidence",
        "entropy",
        "string_length",
        "entity_type",
        "file_url",
    )

    def __init__(self, detector, rules: list[dict[str, Any]],
                 allowlist: list[dict[str, Any]] | None = None):
        self.detector = detector
        self.rules = rules
        self.allowlist = allowlist or []

    def _is_allowlisted(
        self,
        file_path: str,
        rule_id: str,
        evidence: str = "",
    ) -> bool:
        """Use the same wildcard, evidence, path, and expiry semantics as scanners."""
        return is_allowlisted(rule_id, file_path, evidence, self.allowlist)

    @staticmethod
    def _raw_evidence(finding: dict[str, Any]) -> str | None:
        for key in ("raw_match", "raw_evidence"):
            value = finding.get(key)
            if value:
                return str(value)
        return None

    @staticmethod
    def _valid_digest(value: Any) -> str | None:
        digest = str(value or "")
        if len(digest) == 64 and all(char in "0123456789abcdef" for char in digest.lower()):
            return digest.lower()
        return None

    def _redacted_finding(
        self,
        finding: dict[str, Any],
        *,
        file_path: str,
        repo_name: str,
        commit_sha: str | None,
        raw_evidence: str | None,
    ) -> dict[str, Any]:
        evidence = str(finding.get("evidence_redacted") or "")
        if not evidence or evidence == raw_evidence:
            evidence = redact_evidence(raw_evidence or str(finding.get("evidence") or ""))
        elif "****" not in evidence and "***REDACTED***" not in evidence:
            # Treat an unmarked value from a custom detector as unsafe and redact it.
            evidence = redact_evidence(evidence)

        safe = {
            "rule_id": str(finding.get("rule_id", "ML-001")),
            "rule_name": str(finding.get("rule_name", "ML Detected Secret")),
            "category": str(finding.get("category", "ml_detected_secret")),
            "severity": str(finding.get("severity", "medium")).lower(),
            "evidence_redacted": evidence,
            "match_count": finding.get("match_count", 1),
            "file_path": file_path,
            "repo": repo_name,
            "commit_sha": commit_sha,
            "source": str(finding.get("source", "ml_detector")),
        }
        for key in self._SAFE_METADATA_FIELDS:
            if key in finding:
                safe[key] = finding[key]

        fingerprint_payload = {
            "rule_id": safe["rule_id"],
            "repo": repo_name,
            "file_path": file_path,
            "category": safe["category"],
        }
        digest = raw_evidence_digest(raw_evidence) if raw_evidence else self._valid_digest(
            finding.get("evidence_sha256")
        )
        if raw_evidence:
            safe["finding_fingerprint"] = finding_fingerprint_from_raw(
                fingerprint_payload, raw_evidence
            )
        elif digest:
            safe["finding_fingerprint"] = finding_fingerprint({
                **fingerprint_payload,
                "evidence_sha256": digest,
            })
        else:
            # External detectors that expose only redacted evidence cannot provide
            # collision-resistant identity. They should return evidence_sha256 from
            # their in-memory raw candidate; never pretend redaction is raw evidence.
            safe["finding_fingerprint"] = finding_fingerprint({
                **fingerprint_payload,
                "evidence_redacted": evidence,
            })
        if digest:
            safe["evidence_sha256"] = digest
        return safe

    def scan_content(
        self,
        content: str,
        file_path: str,
        repo_name: str,
        commit_sha: str | None = None,
    ) -> list[dict[str, Any]]:
        """Return allowlisted, redacted findings from one combined regex+ML pass."""
        regex_findings = detect_text(
            content, file_path, self.rules, self.allowlist, include_raw=True
        )
        for finding in regex_findings:
            finding["source"] = "regex"

        if self.detector is None:
            combined_findings = regex_findings
        else:
            # scan_with_ml retains and enriches every regex finding, including ones
            # ML does not confirm, while also returning independent ML candidates.
            combined_findings = self.detector.scan_with_ml(
                text=content,
                file_path=file_path,
                regex_findings=regex_findings,
            )

        findings: list[dict[str, Any]] = []
        for finding in combined_findings:
            raw_evidence = self._raw_evidence(finding)
            evidence_for_allowlist = raw_evidence or str(
                finding.get("evidence_redacted") or finding.get("evidence") or ""
            )
            if self._is_allowlisted(
                file_path,
                str(finding.get("rule_id", "ML-001")),
                evidence_for_allowlist,
            ):
                continue
            findings.append(self._redacted_finding(
                finding,
                file_path=file_path,
                repo_name=repo_name,
                commit_sha=commit_sha,
                raw_evidence=raw_evidence,
            ))
        return findings

    @staticmethod
    def _content_scan_id(
        files: list[dict[str, Any]], repo_name: str, commit_sha: str | None
    ) -> str:
        # Hash only content digests into the canonical payload, not raw file content.
        material = {
            "repo_name": repo_name,
            "commit_sha": commit_sha or "",
            "files": [
                {
                    "file_path": str(file_info.get("file_path", "")),
                    "content_sha256": sha256_text(str(file_info.get("content", ""))),
                }
                for file_info in files
            ],
        }
        return finding_fingerprint(material)[:24]

    def evaluate_push(
        self,
        files: list[dict[str, Any]],
        repo_name: str,
        commit_sha: str | None = None,
        block_on_critical: bool = True,
        block_on_high: bool = True,
    ) -> PushResult:
        """Evaluate file changes and return a content-specific, redacted decision."""
        all_findings: list[dict[str, Any]] = []
        for file_info in files:
            file_path = str(file_info.get("file_path", ""))
            content = str(file_info.get("content", ""))
            if not content:
                continue
            all_findings.extend(self.scan_content(
                content, file_path, repo_name, commit_sha
            ))

        critical_findings = [
            finding for finding in all_findings if finding.get("severity") == "critical"
        ]
        high_findings = [
            finding for finding in all_findings if finding.get("severity") == "high"
        ]
        reasons: list[str] = []
        if critical_findings and block_on_critical:
            reasons.append(f"{len(critical_findings)} critical secret(s) detected")
        if high_findings and block_on_high:
            reasons.append(f"{len(high_findings)} high severity secret(s) detected")

        blocked = bool(reasons)
        if blocked:
            message = "Push blocked: " + "; ".join(reasons)
        elif all_findings:
            message = (
                f"Push allowed: {len(all_findings)} finding(s) below the configured "
                "blocking severity"
            )
        else:
            message = "Push allowed: no secrets detected"

        return PushResult(
            allowed=not blocked,
            blocked_findings=all_findings,
            message=message,
            scan_id=self._content_scan_id(files, repo_name, commit_sha),
        )


class PreCommitHook:
    """Scan staged file dictionaries before they enter Git history."""

    def __init__(self, detector, rules: list[dict[str, Any]],
                 allowlist: list[dict[str, Any]] | None = None):
        self.protector = PushProtection(detector, rules, allowlist)

    def scan_staged_files(self, staged_files: list[dict[str, Any]]) -> dict[str, Any]:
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


def create_push_protection(
    rules: list[dict[str, Any]],
    allowlist: list[dict[str, Any]] | None = None,
    entropy_threshold: float = 3.5,
) -> PushProtection:
    """Create a PushProtection instance with the local ML/heuristic detector."""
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
