import hashlib
import json
from typing import Any


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_text(text: str) -> str:
    return sha256_bytes(text.encode("utf-8", errors="replace"))


def finding_fingerprint(payload: dict[str, Any]) -> str:
    """Stable fingerprint for dedupe. Do not include volatile fields like scan_id."""
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return sha256_text(canonical)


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