"""Entropy-based secret detector."""
import math
import re
from datetime import datetime, timezone
from typing import Any, Dict, List

from gitshield.detectors.base import Detector, Finding


class EntropyDetector(Detector):
    """Entropy-based secret detector using Shannon entropy."""

    def __init__(self, threshold=3.5, min_length=8, enabled=True):
        super().__init__("entropy_detector", enabled)
        self.threshold = threshold
        self.min_length = min_length
        self.keywords = [
            "password", "secret", "api_key", "api_secret", "access_token",
            "secret_key", "private_key", "client_secret", "auth_token",
            "session_token", "encryption_key", "signing_key", "hmac_key",
            "db_password", "database_password", "redis_password", "aws_secret",
            "github_token", "aws_secret_key", "azure_secret", "gcp_secret",
        ]

    def _shannon_entropy(self, text: str) -> float:
        if not text:
            return 0.0
        freq = {}
        for ch in text:
            freq[ch] = freq.get(ch, 0) + 1
        entropy = 0.0
        length = len(text)
        for count in freq.values():
            p = count / length
            entropy -= p * math.log2(p)
        return round(entropy, 4)

    def _has_secret_keyword(self, text: str, context: str = "") -> bool:
        combined = (text + " " + context).lower()
        for kw in self.keywords:
            if kw in combined:
                return True
        return False

    def _extract_candidates(self, text: str) -> List[str]:
        candidates = []
        for match in re.finditer(r'["\']([^"\']{8,})["\']', text):
            candidates.append(match.group(1))
        for match in re.finditer(r'[=:]\s*["\']?([^"\'\s]{8,})["\']?', text):
            candidates.append(match.group(1))
        return candidates

    def detect(self, content: str, file_path: str, repo_name: str = "", **kwargs) -> List:
        findings = []
        seen = set()
        for candidate in self._extract_candidates(content):
            if candidate in seen:
                continue
            seen.add(candidate)
            if len(candidate) < self.min_length:
                continue
            entropy = self._shannon_entropy(candidate)
            if entropy < self.threshold:
                continue
            if not self._has_secret_keyword(candidate, content):
                continue
            import hashlib
            raw = f"ENTROPY-001:{repo_name}:{file_path}:{candidate}"
            fingerprint = hashlib.sha256(raw.encode()).hexdigest()
            finding = Finding(
                id=fingerprint,
                rule_id="ENT-001",
                rule_name="High Entropy Secret",
                category="secret",
                severity="high",
                file_path=file_path,
                evidence_redacted=self.redact_evidence(candidate),
                match_count=1,
                confidence_score=min(0.9, 0.5 + entropy / 10.0),
                source="entropy_detector",
                timestamp=datetime.now(timezone.utc).isoformat(),
                repo_full_name=repo_name,
                metadata={"entropy": entropy, "length": len(candidate)},
            )
            findings.append(finding)
        return findings