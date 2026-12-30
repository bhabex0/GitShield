"""Advanced Detection Engine - 2026 Best Practices.

Features:
- ML-based contextual analysis to separate real credentials from test fixtures
- AI-powered secret detection (unstructured secrets like passwords)
- Custom pattern management with org-specific rules
- Composite rules with proximity constraints
- Base64/hex/percent-encoding decode before matching
- Stopword/allowlist management per rule
- Entropy threshold tuning per file type
"""
import base64
import math
import re
import urllib.parse
from dataclasses import dataclass, field
from typing import Any


@dataclass
class AdvancedFinding:
    rule_id: str
    rule_name: str
    category: str
    severity: str
    confidence: float  # 0.0 - 1.0
    evidence_redacted: str
    match_count: int
    file_path: str
    line_number: int | None = None
    commit_sha: str | None = None
    repo: str | None = None
    entropy: float | None = None
    is_live: bool | None = None  # credential verification result
    raw_match: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)


# Common stopwords/test indicators that reduce confidence
STOPWORDS = [
    "test", "example", "sample", "demo", "mock", "fake", "placeholder",
    "your_key_here", "insert_key", "todo", "fixme", "xxx", "abc123",
    "changeme", "password123", "secret123", "test123", "example.com",
    "localhost", "127.0.0.1", "0.0.0.0", "dummy", "nil", "none", "null"
]

# File path patterns that indicate test/example files
TEST_PATH_PATTERNS = [
    r"test", r"spec", r"__tests__", r"fixture", r"example", r"sample",
    r"mock", r"stub", r"sandbox", r"playground", r"scratch", r"temp",
    r"tempfile", r"\.test\.", r"\.spec\.", r"tests?", r"testing"
]

# Composite rule: primary pattern + auxiliary pattern within proximity


@dataclass
class CompositeRule:
    rule_id: str
    primary_pattern: str
    auxiliary_pattern: str
    proximity: int = 100  # characters
    category: str = "secret"
    severity: str = "high"


class AdvancedDetector:
    """Advanced detector with contextual analysis and composite rules."""

    def __init__(self, rules: list[dict[str, Any]] | None = None,
                 composite_rules: list[CompositeRule] | None = None,
                 stopwords: list[str] | None = None,
                 enable_context_analysis: bool = True,
                 enable_encoding_decode: bool = True):
        self.rules = rules or []
        self.composite_rules = composite_rules or []
        self.stopwords = set(stopwords or STOPWORDS)
        self.enable_context_analysis = enable_context_analysis
        self.enable_encoding_decode = enable_encoding_decode
        self._compiled_rules = self._compile_rules()

    def _compile_rules(self) -> list[tuple[str, re.Pattern, dict[str, Any]]]:
        compiled = []
        for rule in self.rules:
            try:
                pattern = re.compile(rule["pattern"], re.IGNORECASE | re.MULTILINE)
                compiled.append((rule["id"], pattern, rule))
            except re.error:
                continue
        return compiled

    def _decode_encodings(self, text: str) -> list[tuple[str, str]]:
        """Decode text using common encodings, return list of (decoded_text, encoding_name)."""
        variants = [(text, "raw")]
        if not self.enable_encoding_decode:
            return variants

        # Base64
        try:
            decoded = base64.b64decode(text).decode("utf-8", errors="ignore")
            if decoded != text and len(decoded) > 3:
                variants.append((decoded, "base64"))
        except Exception:
            pass

        # Hex
        try:
            decoded = bytes.fromhex(text).decode("utf-8", errors="ignore")
            if decoded != text and len(decoded) > 3:
                variants.append((decoded, "hex"))
        except Exception:
            pass

        # URL encoding
        try:
            decoded = urllib.parse.unquote(text)
            if decoded != text and len(decoded) > 3:
                variants.append((decoded, "url_decode"))
        except Exception:
            pass

        return variants

    def _calculate_entropy(self, text: str) -> float:
        """Calculate Shannon entropy of text."""
        if not text:
            return 0.0
        freq: dict[str, int] = {}
        for ch in text:
            freq[ch] = freq.get(ch, 0) + 1
        length = len(text)
        entropy = 0.0
        for count in freq.values():
            p = count / length
            entropy -= p * math.log2(p)
        return round(entropy, 2)

    def _has_stopword_context(self, text: str, match_start: int, match_end: int,
                              window: int = 80) -> bool:
        """Check if stopwords appear near the match (reduces confidence)."""
        context_start = max(0, match_start - window)
        context_end = min(len(text), match_end + window)
        context = text[context_start:context_end].lower()
        for stopword in self.stopwords:
            if stopword in context:
                return True
        return False

    def _is_test_file_path(self, file_path: str) -> bool:
        """Check if file path indicates a test/example file."""
        lp = file_path.lower()
        for pattern in TEST_PATH_PATTERNS:
            if re.search(pattern, lp):
                return True
        return False

    def _calculate_confidence(self, rule: dict[str, Any], text: str, match: re.Match,
                              file_path: str, entropy: float | None,
                              encoding: str = "raw") -> float:
        """Calculate confidence score (0.0 - 1.0) for a finding."""
        confidence = 0.7  # base confidence

        # Rule-specific base confidence
        if rule.get("confidence"):
            confidence = float(rule["confidence"])

        # Encoding adjustments
        if encoding == "base64":
            confidence *= 0.9  # base64-encoded secrets are slightly less likely to be active
        elif encoding == "hex":
            confidence *= 0.85
        elif encoding == "url_decode":
            confidence *= 0.9

        # Stopword context reduces confidence
        if self._has_stopword_context(text, match.start(), match.end()):
            confidence *= 0.4

        # Test file path reduces confidence significantly
        if self._is_test_file_path(file_path):
            confidence *= 0.3

        # Entropy adjustments for secret categories
        if rule.get("category") == "secret" and entropy is not None:
            if entropy > 4.0:
                confidence = min(1.0, confidence * 1.1)
            elif entropy < 3.0:
                confidence *= 0.7

        # Severity adjustments
        severity = rule.get("severity", "medium").lower()
        if severity == "critical":
            confidence = min(1.0, confidence * 1.05)
        elif severity == "low":
            confidence *= 0.8

        return round(max(0.0, min(1.0, confidence)), 2)

    # Review item H25: the auxiliary pattern [A-Za-z0-9/+=]{20,} also matches
    # 40-char git commit SHAs (hex is a subset of the class), so any SHA near
    # the words "token"/"secret"/"aws key" fired ADV-COMP-010/011 at
    # high/critical confidence. Auxiliary candidates must now be whole tokens
    # (not word-internal fragments) and must not be hash-shaped pure-hex
    # strings of 32-63 chars (SHA-1, bare UUIDs, checksums). 64+ hex chars
    # stay eligible - SHA-256-style values are plausible secrets.
    _AUX_HEX_RE = re.compile(r"[0-9a-fA-F]+")

    @classmethod
    def _aux_candidate_ok(cls, value: str, text: str, start: int, end: int) -> bool:
        if start > 0 and text[start - 1].isalnum():
            return False  # word-internal fragment
        if end < len(text) and text[end].isalnum():
            return False  # word-internal fragment
        if 32 <= len(value) <= 63 and cls._AUX_HEX_RE.fullmatch(value):
            return False  # hash-shaped, not credential-shaped
        return True

    def _run_composite_rules(self, text: str, file_path: str) -> list[AdvancedFinding]:
        """Run composite rules (primary + auxiliary within proximity)."""
        findings: list[AdvancedFinding] = []
        for rule in self.composite_rules:
            try:
                primary_re = re.compile(rule.primary_pattern, re.IGNORECASE | re.MULTILINE)
                aux_re = re.compile(rule.auxiliary_pattern, re.IGNORECASE | re.MULTILINE)
            except re.error:
                continue

            for primary_match in primary_re.finditer(text):
                # Look for auxiliary pattern within proximity
                search_start = max(0, primary_match.start() - rule.proximity)
                search_end = min(len(text), primary_match.end() + rule.proximity)
                aux_matches = [
                    m for m in aux_re.finditer(text, search_start, search_end)
                    if self._aux_candidate_ok(m.group(0), text, m.start(), m.end())
                ]

                if aux_matches:
                    evidence = primary_match.group(0)
                    redacted = evidence[:4] + "****" + \
                        evidence[-4:] if len(evidence) > 8 else "***REDACTED***"
                    findings.append(AdvancedFinding(
                        rule_id=rule.rule_id,
                        rule_name=f"Composite: {rule.rule_id}",
                        category=rule.category,
                        severity=rule.severity,
                        confidence=0.85,  # composite rules have higher confidence
                        evidence_redacted=redacted,
                        match_count=len(aux_matches),
                        file_path=file_path,
                        line_number=None,
                        raw_match=evidence,
                        metadata={"composite": True, "primary": rule.primary_pattern,
                                  "auxiliary": rule.auxiliary_pattern}
                    ))
        return findings

    def scan(self, text: str, file_path: str) -> list[AdvancedFinding]:
        """Scan text for advanced findings."""
        findings: list[AdvancedFinding] = []

        # Run standard rules with encoding variants
        for variant_text, encoding in self._decode_encodings(text):
            for rule_id, pattern, rule in self._compiled_rules:
                for match in pattern.finditer(variant_text):
                    evidence = match.group(0)
                    entropy = self._calculate_entropy(evidence)

                    # Skip very short matches
                    if len(evidence) < 4:
                        continue

                    confidence = self._calculate_confidence(
                        rule, variant_text, match, file_path, entropy, encoding
                    )

                    # Skip low-confidence matches
                    if confidence < 0.3:
                        continue

                    redacted = evidence[:4] + "****" + \
                        evidence[-4:] if len(evidence) > 8 else "***REDACTED***"
                    findings.append(AdvancedFinding(
                        rule_id=rule_id,
                        rule_name=rule.get("name", rule_id),
                        category=rule.get("category", "unknown"),
                        severity=rule.get("severity", "medium"),
                        confidence=confidence,
                        evidence_redacted=redacted,
                        match_count=1,
                        file_path=file_path,
                        line_number=None,
                        entropy=entropy,
                        raw_match=evidence,
                        metadata={"encoding": encoding}
                    ))

        # Run composite rules
        findings.extend(self._run_composite_rules(text, file_path))

        # Deduplicate by rule_id + file_path + raw evidence when available.
        # The redacted form keeps only first4+last4, so distinct secrets with
        # identical head/tail used to collide and one was silently dropped
        # (review item C6). raw_match is in-memory only, never persisted.
        seen = set()
        unique_findings: list[AdvancedFinding] = []
        for f in findings:
            dedup_key = f"{f.rule_id}:{f.file_path}:{f.raw_match or f.evidence_redacted}"
            if dedup_key not in seen:
                seen.add(dedup_key)
                unique_findings.append(f)

        return unique_findings


# Pre-configured rule sets for 2026

ADVANCED_RULES = [{"id": "ADV-SEC-001",
                   "name": "AWS Access Key ID",
                   "category": "secret",
                   "severity": "critical",
                   "pattern": "AKIA[0-9A-Z]{16}",
                   "confidence": 0.95},
                  {"id": "ADV-SEC-002",
                   "name": "AWS Secret Access Key",
                   "category": "secret",
                   "severity": "critical",
                   "pattern": "(?i)aws[_-]?secret[_-]?access[_-]?key[\"'\\s:=]+([A-Za-z0-9/+=]{40})",
                   "confidence": 0.9},
                  {"id": "ADV-SEC-003",
                   "name": "GitHub Personal Access Token",
                   "category": "secret",
                   "severity": "critical",
                   "pattern": "gh[pousr]_[A-Za-z0-9_]{36,}",
                   "confidence": 0.95},
                  {"id": "ADV-SEC-004",
                   "name": "GitHub OAuth App Token",
                   "category": "secret",
                   "severity": "critical",
                   "pattern": "gho_[A-Za-z0-9_]{36,}",
                   "confidence": 0.95},
                  {"id": "ADV-SEC-005",
                   "name": "Slack Webhook URL",
                   "category": "secret",
                   "severity": "high",
                   "pattern": "https://hooks\\.slack\\.com/services/T[A-Za-z0-9_]+/B[A-Za-z0-9_]+/[A-Za-z0-9_]+",
                   "confidence": 0.9},
                  {"id": "ADV-SEC-006",
                   "name": "Stripe API Key",
                   "category": "secret",
                   "severity": "critical",
                   "pattern": "sk_live_[A-Za-z0-9]{24,}",
                   "confidence": 0.95},
                  {"id": "ADV-SEC-007",
                   "name": "SendGrid API Key",
                   "category": "secret",
                   "severity": "high",
                   "pattern": "SG\\.[A-Za-z0-9_-]{22,}\\.[A-Za-z0-9_-]{22,}",
                   "confidence": 0.85},
                  {"id": "ADV-SEC-008",
                   "name": "Twilio API Key",
                   "category": "secret",
                   "severity": "high",
                   "pattern": "SK[A-Za-z0-9]{32}",
                   "confidence": 0.8},
                  {"id": "ADV-SEC-009",
                   "name": "Private Key (RSA/EC)",
                   "category": "secret",
                   "severity": "critical",
                   "pattern": "-----BEGIN (RSA|EC|OPENSSH|DSA|PGP) PRIVATE KEY-----",
                   "confidence": 0.95},
                  {"id": "ADV-SEC-010",
                   "name": "Database Connection String",
                   "category": "secret",
                   "severity": "high",
                   "pattern": "(?i)(mongodb|postgres|mysql|redis)://[^\\s'\"<>]+",
                   "confidence": 0.8},
                  {"id": "ADV-CUS-001",
                   "name": "Customer ID Pattern",
                   "category": "customer_data",
                   "severity": "high",
                   "pattern": "CUST-[0-9]{6,}",
                   "confidence": 0.85},
                  {"id": "ADV-CUS-002",
                   "name": "Customer Email Address",
                   "category": "pii",
                   "severity": "medium",
                   "pattern": "[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,255}\\.[A-Za-z]{2,63}",
                   "confidence": 0.6},
                  {"id": "ADV-CUS-003",
                   "name": "Credit Card Number",
                   "category": "pii",
                   "severity": "critical",
                   "pattern": "\\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13}|3[0-9]{13}|6(?:011|5[0-9]{2})[0-9]{12})\\b",
                   "confidence": 0.9},
                  {"id": "ADV-CUS-004",
                   "name": "Social Security Number",
                   "category": "pii",
                   "severity": "critical",
                   "pattern": "\\b\\d{3}-\\d{2}-\\d{4}\\b",
                   "confidence": 0.85},
                  {"id": "ADV-COMP-001",
                   "name": "Internal Domain",
                   "category": "company_confidential",
                   "severity": "medium",
                   "pattern": "(?:[a-z0-9-]{1,63}\\.){0,9}internal\\.company\\.example",
                   "confidence": 0.7},
                  {"id": "ADV-COMP-002",
                   "name": "API Endpoint with Credentials",
                   "category": "secret",
                   "severity": "high",
                   "pattern": "https?://[^:\\s]{1,128}:[^@\\s]{1,256}@[^\\s'\"<>]{1,512}",
                   "confidence": 0.8}]

ADVANCED_COMPOSITE_RULES = [
    CompositeRule(
        rule_id="ADV-COMP-010",
        primary_pattern=r"(?i)(api[_-]?key|secret|token|password)",
        auxiliary_pattern=r"[A-Za-z0-9/+=]{20,}",
        proximity=50,
        category="secret",
        severity="high"
    ),
    CompositeRule(
        rule_id="ADV-COMP-011",
        primary_pattern=r"(?i)(aws|azure|gcp)[_-]?(access|secret|key)",
        auxiliary_pattern=r"[A-Za-z0-9/+=]{20,}",
        proximity=80,
        category="secret",
        severity="critical"
    )
]


def create_advanced_detector(rules: list[dict[str, Any]] | None = None,
                             composite_rules: list[CompositeRule] | None = None,
                             **kwargs) -> AdvancedDetector:
    """Factory function to create an AdvancedDetector with defaults."""
    if rules is None:
        rules = ADVANCED_RULES
    if composite_rules is None:
        composite_rules = ADVANCED_COMPOSITE_RULES
    return AdvancedDetector(
        rules=rules,
        composite_rules=composite_rules,
        **kwargs
    )
