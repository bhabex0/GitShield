import hashlib
import json
import unicodedata
from typing import Any


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_text(text: str) -> str:
    return sha256_bytes(text.encode("utf-8", errors="replace"))


def finding_fingerprint(payload: dict[str, Any]) -> str:
    """Stable fingerprint for dedupe. Do not include volatile fields like scan_id."""
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return sha256_text(canonical)


def normalize_raw_evidence(raw_evidence: str) -> str:
    """Normalize evidence for identity checks without changing its secret material.

    Unicode compatibility normalization, line-ending normalization, and removal of
    surrounding whitespace make fingerprints stable across equivalent source
    representations. Internal whitespace is deliberately preserved.
    """
    normalized = unicodedata.normalize("NFKC", str(raw_evidence))
    return normalized.replace("\r\n", "\n").replace("\r", "\n").strip()


def raw_evidence_digest(raw_evidence: str) -> str:
    """Return a one-way digest of normalized raw evidence.

    The raw value is used only while calculating this digest. Callers can persist
    the digest instead of raw or redacted evidence when constructing fingerprints.
    """
    return sha256_text(normalize_raw_evidence(raw_evidence))


def finding_fingerprint_from_raw(payload: dict[str, Any], raw_evidence: str) -> str:
    """Build a finding fingerprint from metadata and normalized raw evidence.

    Any evidence fields in ``payload`` are replaced by a one-way raw-evidence
    digest. This prevents distinct secrets with identical redaction from sharing
    a fingerprint, and ensures the canonical payload never contains a raw secret.
    """
    evidence_fields = {"evidence", "evidence_redacted", "raw_match", "raw_evidence"}
    fingerprint_payload = {
        key: value for key, value in payload.items() if key not in evidence_fields
    }
    fingerprint_payload["evidence_sha256"] = raw_evidence_digest(raw_evidence)
    return finding_fingerprint(fingerprint_payload)


def redact_evidence(text: str, max_len: int = 120) -> str:
    """Redact obvious secret-like middle content for alert/log safety."""
    clean = " ".join(text.strip().split())
    if len(clean) <= 12:
        return "***REDACTED***"
    if len(clean) > max_len:
        clean = clean[:max_len] + "..."
    if len(clean) <= 8:
        return "***REDACTED***"
    return clean[:4] + "****" + clean[-4:]
