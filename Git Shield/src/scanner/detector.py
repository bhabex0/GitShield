import logging
import os
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from .hasher import raw_evidence_digest, redact_evidence

_logger = logging.getLogger("gitshield.scanner.detector")

# Backtracking-resistant regex engine (2026-12-31 spin-lock incident).
# The `regex` module is a superset of `re` with the two properties this
# platform needs: (1) an engine that resists catastrophic backtracking on
# most patterns (the incident's old email/domain patterns ran 300x+ faster
# under it), and (2) a hard per-call ``timeout`` for the residual cases - a
# rule exceeding REGEX_TIMEOUT_SECONDS is skipped honestly (logged, partial
# matches kept) instead of deadlocking the scan worker. Falls back to stdlib
# ``re`` (unguarded - logged once at import) when the dependency is absent.
try:
    import regex as _rx
    _HAS_TIMEOUT_ENGINE = True
except ImportError:  # pragma: no cover - fallback path
    _rx = None  # type: ignore
    _HAS_TIMEOUT_ENGINE = False
    logging.getLogger("gitshield.scanner.detector").warning(
        "the 'regex' package is not installed - detection falls back to stdlib "
        "re WITHOUT the per-rule timeout guard (install 'regex' to restore it)")

REGEX_TIMEOUT_SECONDS = float(os.getenv("GITSHIELD_REGEX_TIMEOUT", "2.0"))


@dataclass
class Detection:
    rule_id: str
    rule_name: str
    category: str
    severity: str
    evidence_redacted: str
    match_count: int
    raw_match: str = ""
    evidence_sha256: str = ""


SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}


def severity_gte(severity: str, minimum: str) -> bool:
    return SEVERITY_ORDER.get(severity.lower(), 0) >= SEVERITY_ORDER.get(minimum.lower(), 0)


def _is_expired(expires_at: Any, now: datetime) -> bool:
    """Parse an ISO expiry, raising ``ValueError`` for malformed values."""
    if isinstance(expires_at, datetime):
        expiry = expires_at
        date_only = False
    elif isinstance(expires_at, str):
        value = expires_at.strip()
        if not value:
            return False
        date_only = bool(re.fullmatch(r"\d{4}-\d{2}-\d{2}", value))
        if value.endswith(("Z", "z")):
            value = value[:-1] + "+00:00"
        expiry = datetime.fromisoformat(value)
    else:
        raise ValueError("expires_at must be an ISO date or datetime")

    if date_only:
        # Date-only exceptions remain valid through the end of that UTC date.
        return now.date() > expiry.date()
    if expiry.tzinfo is None:
        expiry = expiry.replace(tzinfo=timezone.utc)
    else:
        expiry = expiry.astimezone(timezone.utc)
    return now >= expiry


def is_allowlisted(
    rule_id: str,
    file_path: str,
    evidence: str,
    allowlist: list[dict[str, Any]] | None,
    *,
    now: datetime | None = None,
) -> bool:
    """Return whether one finding matches a valid, unexpired allowlist entry.

    ``rule_id: '*'`` (or an omitted rule ID) applies to every detector. Path and
    evidence constraints are case-insensitive substring matches against the raw
    match where available. Expired entries do not match. An invalid expiry makes
    only that entry invalid, so malformed configuration fails closed rather than
    accidentally suppressing a secret.
    """
    current_time = now or datetime.now(timezone.utc)
    if current_time.tzinfo is None:
        current_time = current_time.replace(tzinfo=timezone.utc)
    else:
        current_time = current_time.astimezone(timezone.utc)

    for entry in allowlist or []:
        if not isinstance(entry, dict):
            continue
        # Repo-level entries ('repo' key) belong to is_repo_allowlisted and
        # must NEVER match detection-level findings. Without this skip an
        # unconstrained repo entry would allowlist EVERY finding - the exact
        # bug that zeroed webhook-scan findings until the integration test
        # caught it (2026-12-31).
        if str(entry.get("repo") or "").strip():
            continue
        entry_rule_id = entry.get("rule_id")
        if entry_rule_id not in (
            None,
            "",
                "*") and str(entry_rule_id).casefold() != str(rule_id).casefold():
            continue
        path_contains = entry.get("file_path_contains")
        if path_contains is not None and str(
                path_contains).casefold() not in str(file_path).casefold():
            continue
        evidence_contains = entry.get("evidence_contains")
        if evidence_contains is not None and str(
                evidence_contains).casefold() not in str(evidence).casefold():
            continue
        expires_at = entry.get("expires_at")
        if expires_at not in (None, ""):
            try:
                if _is_expired(expires_at, current_time):
                    continue
            except (TypeError, ValueError, OverflowError):
                continue
        return True
    return False


def _is_allowlisted(rule: dict[str, Any], file_path: str,
                    evidence: str, allowlist: list[dict[str, Any]]) -> bool:
    """Backward-compatible wrapper for callers using the original private helper."""
    return is_allowlisted(str(rule.get("id", "UNKNOWN")), file_path, evidence, allowlist)


def is_repo_allowlisted(
    repo_full_name: str,
    allowlist: list[dict[str, Any]] | None,
    *,
    now: datetime | None = None,
) -> bool:
    """Repo-level allowlist (2026-12-30): entries carrying a ``repo`` key
    suppress the WHOLE repository from scanning - used for known-good noise
    sources (e.g. the operator's own repo, whose test fixtures trip the
    customer-data rules).

    Matching: exact ``owner/name`` or wildcard ``owner/*`` (prefix), both
    case-insensitive. ``expires_at`` is honoured exactly like the other
    allowlist entries; a malformed expiry invalidates only that entry, so a
    typo fails toward SCANNING the repo (never toward silently hiding it).
    Non-dict entries and entries without ``repo`` are ignored here (they
    belong to the detection-level :func:`is_allowlisted`).
    """
    current_time = now or datetime.now(timezone.utc)
    if current_time.tzinfo is None:
        current_time = current_time.replace(tzinfo=timezone.utc)
    else:
        current_time = current_time.astimezone(timezone.utc)

    repo = str(repo_full_name or "").strip().casefold()
    if not repo:
        return False

    for entry in allowlist or []:
        if not isinstance(entry, dict):
            continue
        pattern = entry.get("repo")
        if pattern in (None, ""):
            continue
        pat = str(pattern).strip().casefold()
        if pat.endswith("/*"):
            matched = repo.startswith(pat[:-1])  # 'owner/' prefix match
        else:
            matched = repo == pat
        if not matched:
            continue
        expires_at = entry.get("expires_at")
        if expires_at not in (None, ""):
            try:
                if _is_expired(expires_at, current_time):
                    continue
            except (TypeError, ValueError, OverflowError):
                continue
        return True
    return False


def detect_text(text: str,
                file_path: str,
                rules: list[dict[str,
                                 Any]],
                allowlist: list[dict[str,
                                     Any]] | None = None,
                include_raw: bool = False) -> list[dict[str,
                                                        Any]]:
    """Run the configured regex rules over ``text``.

    Every regex match is checked against the allowlist independently. Findings
    are grouped only when their normalized raw evidence is identical, so one
    allowlisted match cannot hide another secret matched by the same rule.

    ``include_raw`` additionally returns the un-redacted match under
    ``raw_match``. That value is used **in-memory only** for live credential
    verification and raw-evidence fingerprints; it must never be persisted. The
    always-present ``evidence_sha256`` is a safe alternative for dedupe payloads.
    """
    findings: list[dict[str, Any]] = []
    for rule in rules:
        pattern = rule.get("pattern")
        if not pattern:
            continue
        try:
            compiled = (_rx.compile if _HAS_TIMEOUT_ENGINE
                        else re.compile)(pattern,
                                         re.IGNORECASE | re.MULTILINE)
        except (re.error, getattr(_rx, "error", re.error)):
            continue

        rule_id = str(rule.get("id", "UNKNOWN"))
        grouped: dict[str, dict[str, Any]] = {}
        try:
            if _HAS_TIMEOUT_ENGINE:
                matcher = compiled.finditer(
                    text, timeout=REGEX_TIMEOUT_SECONDS)
            else:
                matcher = compiled.finditer(text)
            for match in matcher:
                evidence = match.group(0)
                if is_allowlisted(rule_id, file_path, evidence, allowlist):
                    continue
                evidence_digest = raw_evidence_digest(evidence)
                if evidence_digest in grouped:
                    grouped[evidence_digest]["match_count"] += 1
                    continue
                finding = {
                    "rule_id": rule_id,
                    "rule_name": str(rule.get("name", "Unnamed rule")),
                    "category": str(rule.get("category", "unknown")),
                    "severity": str(rule.get("severity", "medium")).lower(),
                    "file_path": file_path,
                    "evidence_redacted": redact_evidence(evidence),
                    "evidence_sha256": evidence_digest,
                    "match_count": 1,
                }
                if include_raw:
                    finding["raw_match"] = evidence
                grouped[evidence_digest] = finding
        except Exception as exc:
            # Hard timeout guard (2026-12-31 incident class): one pathological
            # pattern - including any future user-added custom rule - can no
            # longer deadlock a scan worker. Honest skip: the rule is dropped
            # for THIS file (matches found before the timeout are kept), and
            # the skip is logged loudly so the pattern gets reviewed.
            if isinstance(exc, TimeoutError) or type(exc).__name__ == "TimeoutError":
                _logger.warning(
                    "rule %s exceeded the %.1fs regex timeout on %s - skipped "
                    "for this file (backtracking guard); review the pattern",
                    rule_id, REGEX_TIMEOUT_SECONDS, file_path)
            else:
                raise
        findings.extend(grouped.values())
    return findings
