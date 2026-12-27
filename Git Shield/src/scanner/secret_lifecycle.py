"""Secret lifecycle: live verification, rotation case opening, SLA tracking.

This module closes the gap where ``detection.verify_credentials`` was read by
the scan pipeline but never acted upon.  It ties three existing pieces
together:

* :mod:`src.scanner.credential_verifier` - provider-backed live checks
  (AWS STS, GitHub, Slack, Stripe, generic bearer).
* :mod:`src.scanner.rotation_tracker` - rotation cases with SLA due dates.
* The ``findings`` table - now carries the verification verdict so the
  dashboard can distinguish "pattern matched" from "credential is actually
  live and exploitable".

Only credentials detected by the rule set are checked, and every provider
call is an authenticated request made by the operator's own configured
GitHub/AWS/Slack/Stripe credentials.  No third-party scanning service is
involved.
"""
from __future__ import annotations

import sqlite3
from datetime import datetime, timezone
from typing import Any

from .credential_verifier import classify_verification_result, get_verifier
from .rotation_tracker import RotationTracker


#: Rules whose detected value can be checked against a live provider.
LIVE_VERIFIABLE_CATEGORIES = {"secret", "potential_secret", "ml_detected_secret"}

#: Rule id prefixes that are safe to check live (no PII / customer data).
VERIFIABLE_RULE_PREFIXES = ("SEC-", "ADV-SEC-", "ENT-", "ML-", "EXT:")

VERIFICATION_COLUMNS = (
    ("verified_live", "INTEGER NOT NULL DEFAULT 0"),
    ("verification_status", "TEXT DEFAULT 'not_checked'"),
    ("verified_at", "TEXT"),
    ("verification_detail", "TEXT"),
    ("credential_provider", "TEXT DEFAULT ''"),
)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def ensure_verification_schema(conn: sqlite3.Connection) -> None:
    """Add verification columns to the findings table if they are missing."""
    existing = {r[1] for r in conn.execute("PRAGMA table_info(findings)").fetchall()}
    added: list[str] = []
    for column, ddl in VERIFICATION_COLUMNS:
        if column not in existing:
            conn.execute(f"ALTER TABLE findings ADD COLUMN {column} {ddl}")
            added.append(column)
    if added:
        conn.commit()
    try:
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_findings_verified_live ON findings(verified_live, severity)"
        )
        conn.commit()
    except Exception:
        pass


def is_verifiable(rule_id: str, category: str) -> bool:
    """Only secret-shaped rules are checked against live providers."""
    if str(category).lower() not in LIVE_VERIFIABLE_CATEGORIES:
        return False
    rid = str(rule_id or "")
    return rid.startswith(VERIFIABLE_RULE_PREFIXES)


def classify_provider(rule_id: str, rule_name: str) -> str:
    """Best-effort provider label for a finding (used for rotation cases)."""
    blob = f"{rule_id} {rule_name}".lower()
    if "aws" in blob:
        return "aws"
    if "github" in blob or "ghp_" in blob or "gho_" in blob:
        return "github"
    if "slack" in blob:
        return "slack"
    if "stripe" in blob:
        return "stripe"
    if "supabase" in blob:
        return "supabase"
    if "cloudflare" in blob:
        return "cloudflare"
    if "gcp" in blob or "google" in blob:
        return "gcp"
    if "openai" in blob:
        return "openai"
    if "anthropic" in blob or "claude" in blob:
        return "anthropic"
    if "figma" in blob:
        return "figma"
    if "database" in blob or "postgres" in blob or "mysql" in blob or "mongodb" in blob:
        return "database"
    if "jwt" in blob:
        return "jwt"
    return "generic"


def persist_verification(
    conn: sqlite3.Connection,
    finding_id: int,
    *,
    status: str,
    live: bool,
    detail: str = "",
    provider: str = "",
) -> None:
    """Write the verification verdict back onto the finding row.

    Database failures are intentionally visible to the caller; silently losing
    a verification verdict can otherwise make a finding look merely unchecked.
    """
    if live and status != "live":
        raise ValueError("A finding can only be verified_live with status 'live'")
    cursor = conn.execute(
        """UPDATE findings SET verified_live=?, verification_status=?, verified_at=?,
               verification_detail=?, credential_provider=? WHERE id=?""",
        (1 if live else 0, status, _now(), detail[:2000], provider, finding_id),
    )
    if cursor.rowcount != 1:
        raise ValueError(f"Finding {finding_id} does not exist")
    conn.commit()


def _safe_diagnostic(value: Any, raw_secret: str) -> str:
    """Keep provider diagnostics useful without copying the credential to storage."""
    text = str(value or "")
    if raw_secret:
        text = text.replace(raw_secret, "***REDACTED***")
    return text


def verify_and_track(
    conn: sqlite3.Connection,
    *,
    finding_id: int,
    rule_id: str,
    rule_name: str,
    category: str,
    severity: str,
    raw_secret: str,
    repository: str = "",
    file_path: str = "",
    github_user: str = "",
    owner: str = "",
    fingerprint: str = "",
    rotation_tracker: RotationTracker | None = None,
    context: dict[str, Any] | None = None,
    timeout: int = 10,
) -> dict[str, Any]:
    """Verify a detected credential and open a rotation case when it is live.

    Returns a summary dict. Provider failures are recorded as ``network`` (or
    ``inconclusive`` for local configuration/dependency failures), while database
    persistence failures remain visible to the caller.
    """
    ensure_verification_schema(conn)

    if not is_verifiable(rule_id, category):
        persist_verification(conn, finding_id, status="not_applicable", live=False,
                             detail="Rule is not a verifiable credential type")
        return {"status": "not_applicable", "verified_live": False, "rotation_case": None}

    if not raw_secret:
        persist_verification(conn, finding_id, status="no_secret_material", live=False,
                             detail="Raw secret not retained for this finding")
        return {"status": "no_secret_material", "verified_live": False, "rotation_case": None}

    provider = classify_provider(rule_id, rule_name)
    verifier = get_verifier(rule_name)
    ctx = dict(context or {})
    ctx.setdefault("timeout", timeout)
    ctx.setdefault("repository", repository)
    ctx.setdefault("file_path", file_path)

    try:
        result = verifier.verify(raw_secret, ctx)
    except Exception as exc:
        detail = _safe_diagnostic(f"{type(exc).__name__}: {exc}", raw_secret)
        persist_verification(
            conn, finding_id, status="network", live=False,
            detail=detail, provider=provider,
        )
        return {
            "status": "network",
            "error": detail,
            "confidence": 0.0,
            "verified_live": False,
            "provider": provider,
            "rotation_case": None,
        }

    status, live = classify_verification_result(result)
    detail = _safe_diagnostic(result.detail, raw_secret)
    error = _safe_diagnostic(result.error, raw_secret)
    persisted_detail = "; ".join(part for part in (detail, error) if part)
    persist_verification(
        conn, finding_id, status=status, live=live,
        detail=persisted_detail, provider=provider,
    )

    rotation_case = None
    if live and rotation_tracker is not None:
        try:
            rotation_case = rotation_tracker.open_case(
                finding_id=finding_id,
                fingerprint=fingerprint or f"{rule_id}:{repository}:{file_path}",
                severity=severity,
                repository=repository,
                file_path=file_path,
                github_user=github_user,
                credential_type=provider,
                provider=provider,
                owner=owner,
                verified_live=True,
            )
        except Exception as exc:
            rotation_case = {"status": "error", "error": _safe_diagnostic(exc, raw_secret)}

    return {
        "status": status,
        "verified_live": live,
        "provider": provider,
        "detail": detail[:500],
        "error": error[:500] or None,
        "confidence": float(result.confidence),
        "rotation_case": rotation_case,
    }


def verification_summary(conn: sqlite3.Connection) -> dict[str, Any]:
    """Aggregate verification coverage for the dashboard."""
    ensure_verification_schema(conn)
    try:
        rows = conn.execute(
            """SELECT verification_status, COUNT(*) FROM findings GROUP BY verification_status"""
        ).fetchall()
        by_status = {str(r[0]): int(r[1]) for r in rows}
        live = conn.execute(
            "SELECT COUNT(*) FROM findings WHERE verified_live=1"
        ).fetchone()[0]
        providers = conn.execute(
            """SELECT credential_provider, COUNT(*) FROM findings
               WHERE credential_provider IS NOT NULL AND credential_provider != ''
               GROUP BY credential_provider ORDER BY COUNT(*) DESC"""
        ).fetchall()
        total = conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0]
    except Exception:
        return {"total_findings": 0, "verified_live": 0, "by_status": {}, "by_provider": []}

    checked = sum(v for k, v in by_status.items() if k not in ("not_checked", "not_applicable"))
    return {
        "total_findings": total,
        "verified_live": int(live),
        "checked": checked,
        "coverage_pct": round(checked / total * 100, 2) if total else 0.0,
        "by_status": by_status,
        "by_provider": [{"provider": str(p), "count": int(c)} for p, c in providers],
    }
