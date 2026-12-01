"""Shannon entropy analysis for high-entropy secret detection.

Based on industry best practices from TruffleHog and Gitleaks:
- High entropy strings often indicate cryptographic keys, tokens, or hashes.
- Combine entropy with keyword hints (key, token, secret, password, etc.) to reduce false positives.
"""
import math
import re
from dataclasses import dataclass
from typing import Optional

# Common keyword hints that suggest a high-entropy string might be a credential
SECRET_KEYWORDS = re.compile(
    r"(?i)(api[_-]?key|secret|token|password|passwd|pwd|private[_-]?key|access[_-]?key|"
    r"secret[_-]?key|auth[_-]?token|bearer|credentials|client[_-]?secret|"
    r"aws[_-]?secret|github[_-]?token|git[_-]?token|database[_-]?url|db[_-]?password|"
    r"encryption[_-]?key|signing[_-]?key|jwt|private|pem|rsa|ec|openssh)",
)

# Minimum entropy threshold (Shannon bits per character). 3.0-4.5 is typical for secrets.
DEFAULT_ENTROPY_THRESHOLD = 3.5
# Minimum string length to analyze (avoid flagging very short strings)
DEFAULT_MIN_LENGTH = 20


def shannon_entropy(data: str) -> float:
    """Calculate Shannon entropy of a string in bits per character."""
    if not data:
        return 0.0
    freq: dict[str, int] = {}
    for ch in data:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(data)
    entropy = 0.0
    for count in freq.values():
        probability = count / length
        entropy -= probability * math.log2(probability)
    return entropy


@dataclass
class EntropyFinding:
    rule_id: str = "ENT-001"
    rule_name: str = "High Entropy String"
    category: str = "potential_secret"
    severity: str = "medium"
    evidence_redacted: str = ""
    match_count: int = 1
    entropy: float = 0.0
    string_length: int = 0


def detect_high_entropy_strings(
    text: str,
    file_path: str,
    threshold: float = DEFAULT_ENTROPY_THRESHOLD,
    min_length: int = DEFAULT_MIN_LENGTH,
    allowlist: list[dict] | None = None,
) -> list[EntropyFinding]:
    """Scan text for high-entropy substrings that may be secrets.

    Splits text on common delimiters and evaluates each token.
    Returns findings for tokens exceeding the entropy threshold that also
    contain a secret-related keyword nearby or look like base64/hex.
    """
    allowlist = allowlist or []
    findings: list[EntropyFinding] = []

    # Tokenize on whitespace and common delimiters
    tokens = re.findall(r"[A-Za-z0-9_\-\.\+/=]{%d,}" % min_length, text)
    for token in tokens:
        # Skip if allowlisted
        if any(
            entry.get("file_path_contains", "").lower() in file_path.lower()
            and entry.get("rule_id") == "ENT-001"
            for entry in allowlist
        ):
            continue

        ent = shannon_entropy(token)
        if ent < threshold:
            continue

        # Additional confidence: token contains a secret keyword nearby in the original text
        # or looks like base64/hex
        is_base64_like = bool(re.fullmatch(r"[A-Za-z0-9+/]{20,}={0,2}", token))
        is_hex_like = bool(re.fullmatch(r"[0-9a-fA-F]{40,}", token))

        # Only flag if there's a keyword hint OR it's strongly base64/hex-like
        has_keyword_hint = bool(SECRET_KEYWORDS.search(text[max(0, text.find(token) - 80): text.find(token) + len(token) + 80]))
        if not (has_keyword_hint or is_base64_like or is_hex_like):
            continue

        # Redact the token for safe logging
        redacted = token[:4] + "****" + token[-4:] if len(token) > 8 else "***REDACTED***"
        findings.append({
            "rule_id": "ENT-001",
            "rule_name": "High Entropy String",
            "category": "potential_secret",
            "severity": "medium",
            "evidence_redacted": redacted,
            "match_count": 1,
            "entropy": round(ent, 2),
            "string_length": len(token),
        })
    return findings