"""Shannon entropy analysis for high-entropy secret detection.

Based on industry best practices from TruffleHog and Gitleaks:
- High entropy strings often indicate cryptographic keys, tokens, or hashes.
- Combine entropy with keyword hints (key, token, secret, password, etc.) to reduce false positives.
"""
import math
import re
from dataclasses import dataclass
from typing import Any

from .detector import is_allowlisted
from .hasher import raw_evidence_digest, redact_evidence

# Common keyword hints that suggest a high-entropy string might be a credential.
# NOTE: bare short alternatives ("ec", "rsa") were removed - unbounded they
# matched inside ordinary words ("connect", "section", "decode") and handed a
# keyword hint to every nearby token (review item C5). EC/RSA private keys are
# still caught via "private[_-]?key" and the PEM headers that contain it.
SECRET_KEYWORDS = re.compile(
    r"(?i)(api[_-]?key|secret|token|password|passwd|pwd|private[_-]?key|access[_-]?key|"
    r"secret[_-]?key|auth[_-]?token|bearer|credentials|client[_-]?secret|"
    r"aws[_-]?secret|github[_-]?token|git[_-]?token|database[_-]?url|db[_-]?password|"
    r"encryption[_-]?key|signing[_-]?key|jwt|pem|openssh)",
)
# NOTE: bare "private" was dropped - it matches ordinary code prose ("private
# field", "private repo") and handed keyword hints to nearby tokens; real
# private keys are covered by the "private[_-]?key" alternative above.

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
    allowlist: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Scan text for high-entropy substrings that may be secrets.

    Splits text on common delimiters and evaluates each token.
    Returns findings for tokens exceeding the entropy threshold that also
    contain a secret-related keyword nearby or look like base64/hex.
    """
    findings: list[dict[str, Any]] = []

    # Keep match positions so each token and its own context are evaluated independently.
    tokens = re.finditer(r"[A-Za-z0-9_\-\.\+/=]{%d,}" % min_length, text)
    for token_match in tokens:
        token = token_match.group(0)
        if is_allowlisted("ENT-001", file_path, token, allowlist):
            continue

        ent = shannon_entropy(token)
        if ent < threshold:
            continue

        # Additional confidence: token contains a secret keyword nearby in the original text
        # or looks like base64/hex. The hex gate requires 64+ chars: 40-char hex is
        # the git-commit-SHA shape and auto-flagging it flooded ENT-001 across
        # every repo (review item C5). Shorter hex strings are still flagged when
        # a keyword hint is present in context.
        # Pure-hex tokens (git SHAs, checksums) must NOT ride the base64 gate:
        # hex chars are a subset of [A-Za-z0-9+/], so every 40-char SHA matched
        # it and flooded ENT-001 (review item C5). Hex strings are evaluated by
        # the hex gate instead; genuine base64 secrets are mixed-case and still
        # match here.
        is_pure_hex = bool(re.fullmatch(r"[0-9a-fA-F]{20,}", token))
        is_base64_like = (
            not is_pure_hex
            and bool(re.fullmatch(r"[A-Za-z0-9+/]{20,}={0,2}", token))
        )
        is_hex_like = bool(re.fullmatch(r"[0-9a-fA-F]{64,}", token))

        # Only flag if there's a keyword hint OR it's strongly base64/hex-like
        context_start = max(0, token_match.start() - 80)
        context_end = token_match.end() + 80
        has_keyword_hint = bool(SECRET_KEYWORDS.search(text[context_start:context_end]))
        if not (has_keyword_hint or is_base64_like or is_hex_like):
            continue

        findings.append({
            "rule_id": "ENT-001",
            "rule_name": "High Entropy String",
            "category": "potential_secret",
            "severity": "medium",
            "file_path": file_path,
            "evidence_redacted": redact_evidence(token),
            "evidence_sha256": raw_evidence_digest(token),
            "match_count": 1,
            "entropy": round(ent, 2),
            "string_length": len(token),
        })
    return findings
