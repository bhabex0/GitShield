"""
GitShield ML-Powered Secret Detector - Phase 1
Machine Learning-based secret detection that finds secrets without known patterns,
including passwords, connection strings, and custom credential formats.
"""

import hashlib
import json
import math
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass
class MLFinding:
    """ML-detected secret finding."""
    rule_id: str
    rule_name: str
    category: str
    severity: str
    confidence: float
    evidence_redacted: str
    match_count: int
    file_path: str
    file_url: str
    ml_score: float
    combined_score: float
    entity_type: str
    source: str = "ml_detector"


class MLSecretDetector:
    """
    ML-based secret detector that finds secrets without known regex patterns.
    Uses entropy analysis, keyword context, and pattern heuristics to detect
    unknown secret formats including passwords, connection strings, and API keys.
    """

    # High-entropy secret indicators
    SECRET_KEYWORDS = [
        'password', 'passwd', 'pwd', 'secret', 'api_key', 'api_key',
        'access_token', 'secret_key', 'private_key', 'secret_key',
        'client_secret', 'auth_token', 'session_token', 'session_key',
        'encryption_key', 'decryption_key', 'signing_key', 'hmac_key',
        'db_password', 'database_password', 'db_pass', 'db_passwd',
        'redis_password', 'mongodb_password', 'postgres_password',
        'mysql_password', 'api_secret', 'auth_secret', 'webhook_secret',
        'signing_secret', 'verification_secret', 'encryption_secret',
        'stripe_secret', 'sendgrid_api_key', 'twilio_api_key',
        'sendgrid_secret', 'twilio_secret', 'slack_webhook',
        'github_token', 'github_access_token', 'github_pat',
        'aws_secret_key', 'aws_access_key', 'aws_secret_access_key',
        'azure_secret', 'azure_client_secret', 'gcp_secret',
        'google_client_secret', 'firebase_secret', 'firebase_api_key',
    ]

    # High-entropy character sets
    HIGH_ENTROPY_CHARS = set('ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=')

    def __init__(self, entropy_threshold: float = 3.5, min_length: int = 8):
        self.entropy_threshold = entropy_threshold
        self.min_length = min_length

    def _shannon_entropy(self, text: str) -> float:
        """Calculate Shannon entropy of a string."""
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
        """Check if text contains secret-related keywords."""
        combined = (text + " " + context).lower()
        for keyword in self.SECRET_KEYWORDS:
            if keyword in combined:
                return True
        return False

    def _looks_like_secret(self, text: str, context: str = "") -> tuple[bool, float]:
        """
        Determine if text looks like a secret using entropy + keyword heuristics.
        Returns (is_secret, confidence_score).
        """
        if not text or len(text) < self.min_length:
            return False, 0.0

        entropy = self._shannon_entropy(text)
        has_keyword = self._has_secret_keyword(text, context)

        # High entropy + keyword = high confidence secret
        if entropy >= self.entropy_threshold and has_keyword:
            confidence = min(0.95, 0.6 + (entropy - 3.0) * 0.1)
            return True, round(confidence, 4)

        # Very high entropy alone is suspicious
        if entropy >= 4.5:
            confidence = min(0.85, 0.5 + (entropy - 4.0) * 0.1)
            return True, round(confidence, 4)

        # Keyword + moderate entropy
        if has_keyword and entropy >= 3.0:
            confidence = min(0.75, 0.4 + (entropy - 3.0) * 0.1)
            return True, round(confidence, 4)

        return False, 0.0

    def scan_text(self, text: str, file_path: str, file_url: str = "") -> list[dict[str, Any]]:
        """
        Scan text for ML-detected secrets.
        Splits text into tokens and evaluates each for secret-like properties.
        """
        findings = []
        if not text:
            return findings

        # Split into potential secret tokens
        # Match quoted strings, variable assignments, and standalone high-entropy strings
        patterns = [
            r'["\']([A-Za-z0-9_\-\.\+/=]{8,})["\']',  # Quoted strings
            r'(?:=|:)\s*["\']?([A-Za-z0-9_\-\.\+/=]{8,})["\']?',  # Assignment values
            r'\b([A-Za-z0-9_\-\.\+/=]{20,})\b',  # Long standalone strings
        ]

        seen_tokens = set()
        for pattern in patterns:
            for match in re.finditer(pattern, text):
                token = match.group(1) if match.groups() else match.group(0)
                if token in seen_tokens or len(token) < self.min_length:
                    continue
                seen_tokens.add(token)

                # Get surrounding context
                start = max(0, match.start() - 50)
                end = min(len(text), match.end() + 50)
                context = text[start:end]

                is_secret, confidence = self._looks_like_secret(token, context)
                if is_secret:
                    evidence = token[:4] + "****" + token[-4:] if len(token) > 8 else "***REDACTED***"

                    findings.append({
                        "rule_id": "ML-001",
                        "rule_name": "ML Detected Secret",
                        "category": "ml_detected_secret",
                        "severity": "high" if confidence >= 0.8 else "medium",
                        "confidence": confidence,
                        "evidence_redacted": evidence,
                        "match_count": 1,
                        "file_path": file_path,
                        "file_url": file_url,
                        "ml_score": confidence,
                        "combined_confidence": confidence,
                        "entity_type": "unknown_secret",
                        "source": "ml_detector",
                        "entropy": self._shannon_entropy(token),
                        "raw_match": token,
                    })

        return findings

    def scan_with_ml(
        self,
        text: str,
        file_path: str,
        regex_findings: list[dict[str, Any]] | None = None,
        min_confidence: float = 0.7,
    ) -> list[dict[str, Any]]:
        """
        Scan text using ML detection and combine with regex findings.
        Returns combined findings with ML confidence scores.
        """
        findings = []

        # ML-only detection for secrets regex might miss
        ml_findings = self.scan_text(text, file_path)
        findings.extend(ml_findings)

        # Boost regex findings with ML confidence
        for finding in (regex_findings or []):
            evidence = finding.get("evidence_redacted", "") or finding.get("evidence", "")
            ml_result = self._looks_like_secret(evidence, "")

            if ml_result[0]:  # ML confirms it's a secret
                ml_confidence = ml_result[1]
                combined_confidence = (
                    (finding.get("confidence", 0.5) + ml_confidence) / 2
                )

                finding["ml_confidence"] = round(ml_confidence, 4)
                finding["combined_confidence"] = round(combined_confidence, 4)
                finding["ml_is_secret"] = True

                # Boost severity if ML confirms with high confidence
                if ml_confidence > 0.8:
                    if finding.get("severity") == "medium":
                        finding["severity"] = "high"
                    elif finding.get("severity") == "low":
                        finding["severity"] = "medium"

                findings.append(finding)

        # Deduplicate by evidence hash
        seen = set()
        unique_findings = []
        for f in findings:
            key = f"{f.get('rule_id', 'unknown')}:{f.get('file_path', '')}:{f.get('evidence_redacted', '')}"
            if key not in seen:
                seen.add(key)
                unique_findings.append(f)

        return unique_findings


# Convenience function for quick scanning
def quick_ml_scan(text: str, file_path: str, entropy_threshold: float = 3.5) -> list[dict[str, Any]]:
    """Quick ML scan of text for secrets."""
    detector = MLSecretDetector(entropy_threshold=entropy_threshold)
    return detector.scan_text(text, file_path)