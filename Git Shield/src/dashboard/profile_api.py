"""Client Monitoring Profile API (2026-12-30).

Manage a client company's authorized leak-discovery watchlist and run / review
discovery over PUBLIC GitHub. Engine: src/scanner/profile_discovery.py.

Scope boundary (deliberate): this API detects leaked client/company data on
public GitHub and attributes it reactively (public leak-source metadata + the
client's own roster). It does NOT resolve "does human X have a GitHub account"
for an arbitrary population - that is individual profiling, which this platform
does not do (see docs/13-client-monitoring-profiles.md).

Endpoints:
  GET    /api/profiles                                  list profiles (viewer)
  POST   /api/profiles                                  create profile (admin)
  GET    /api/profiles/{key}                            profile detail (viewer)
  GET    /api/profiles/{key}/summary                    counts (viewer)
  POST   /api/profiles/{key}/identifiers                add identifier (admin)
  GET    /api/profiles/{key}/identifiers                list identifiers (viewer)
  DELETE /api/profiles/{key}/identifiers/{id}           remove identifier (admin)
  POST   /api/profiles/{key}/roster/import              import roster (admin)
  GET    /api/profiles/{key}/roster                     list roster (admin, PII)
  POST   /api/profiles/{key}/discover                   run discovery (analyst+, audited)
  GET    /api/profiles/{key}/discoveries                list discoveries (viewer)
  POST   /api/profiles/{key}/discoveries/{id}/triage    triage discovery (analyst+, audited)

Honesty contract: discovery without a configured GITHUB_TOKEN is a no-op that
reports skipped_no_token; per-identifier-type failures are reported per-type;
evidence is stored redacted + hashed, never raw.
"""
from __future__ import annotations

import csv
import io
import os
import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from .auth import require_admin, require_analyst, require_viewer

router = APIRouter(prefix="/api/profiles", tags=["monitoring-profiles"])

BASE_DIR = Path(__file__).resolve().parent.parent.parent

_PROFILE_KEY_RE = re.compile(r"^[a-z0-9][a-z0-9\-_.]{1,99}$")

TRIAGE_STATUSES = ("confirmed", "false_positive", "ignored")


# --------------------------------------------------------------------------
# Request bodies
# --------------------------------------------------------------------------

class ProfileCreate(BaseModel):
    profile_key: str
    client_name: str
    description: Optional[str] = None


class IdentifierCreate(BaseModel):
    id_type: str
    value: str
    notes: Optional[str] = None
    confidence_weight: float = 1.0


class RosterUser(BaseModel):
    company_user_id: str
    full_name: Optional[str] = None
    email: Optional[str] = None
    department: Optional[str] = None


class RosterImport(BaseModel):
    users: Optional[List[RosterUser]] = None
    csv: Optional[str] = None  # CSV text: company_user_id,full_name,email,department


class TriageBody(BaseModel):
    status: str
    notes: Optional[str] = None


class ProfileSettings(BaseModel):
    auto_alert_verified: Optional[bool] = None


class AuditReposBody(BaseModel):
    repos: List[str]


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------

def _conn() -> sqlite3.Connection:
    from .app import get_db_connection
    conn = get_db_connection()
    from ..scanner.profile_discovery import ensure_profile_tables
    ensure_profile_tables(conn)
    return conn


def _utcnow() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _gh_token() -> Optional[str]:
    tok = (os.getenv("GITHUB_TOKEN") or "").strip()
    return tok or None


def _build_notifier() -> Any:
    """The SAME multi-channel Notifier the scan pipeline uses (email/Slack/
    Teams/webhook), built from the same config source as operations.py.
    Discovery alerts therefore honour the operator's existing alerting
    configuration - no parallel alert system."""
    from ..main import load_config
    from ..scanner.notifier import Notifier
    config = load_config(os.getenv("GITSHIELD_CONFIG",
                                   str(BASE_DIR / "src" / "config.example.yaml")))
    return Notifier(config)


# Public alias for the scheduled-discovery loop (app.py) - same builder.
build_notifier = _build_notifier


def _audit(conn: sqlite3.Connection, actor: str, event_type: str,
           entity_id: str, details: Dict[str, Any]) -> None:
    from .audit import write_audit
    write_audit(conn, actor=str(actor or "api"), event_type=event_type,
                entity_type="monitoring_profile", entity_id=entity_id,
                details=details)


def _get_profile(conn: sqlite3.Connection, key: str) -> Dict[str, Any]:
    row = conn.execute(
        "SELECT * FROM monitoring_profiles WHERE profile_key=?", (key,)
    ).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="monitoring profile not found")
    return dict(row)


def _counts(conn: sqlite3.Connection, profile_id: int) -> Dict[str, Any]:
    def one(sql: str) -> int:
        return int(conn.execute(sql, (profile_id,)).fetchone()[0] or 0)

    id_by_type = {r["id_type"]: r["n"] for r in conn.execute(
        """SELECT id_type, COUNT(*) n FROM profile_identifiers
           WHERE profile_id=? AND active=1 GROUP BY id_type""", (profile_id,))}
    disc_by_status = {r["status"]: r["n"] for r in conn.execute(
        """SELECT status, COUNT(*) n FROM profile_discoveries
           WHERE profile_id=? GROUP BY status""", (profile_id,))}
    disc_by_band = {r["confidence_band"]: r["n"] for r in conn.execute(
        """SELECT confidence_band, COUNT(*) n FROM profile_discoveries
           WHERE profile_id=? GROUP BY confidence_band""", (profile_id,))}
    return {
        "identifiers_active": one(
            "SELECT COUNT(*) FROM profile_identifiers WHERE profile_id=? AND active=1"),
        "identifiers_by_type": id_by_type,
        "roster_users": one(
            "SELECT COUNT(*) FROM profile_user_roster WHERE profile_id=? AND active=1"),
        "audit_repos": one(
            "SELECT COUNT(*) FROM profile_audit_repos WHERE profile_id=? AND active=1"),
        "discoveries_total": one(
            "SELECT COUNT(*) FROM profile_discoveries WHERE profile_id=?"),
        "discoveries_by_status": disc_by_status,
        "discoveries_by_confidence": disc_by_band,
        # Scale visibility (10k+ requirement): pool sizes for the tiered
        # rotation - tier 1 scans every run, tier 2 rotates via cursors.
        "watchlist_tiers": {
            "tier1_email_username": one(
                "SELECT COUNT(*) FROM profile_identifiers WHERE profile_id=? "
                "AND active=1 AND id_type IN ('email','username')"),
            "tier2_searchable": one(
                "SELECT COUNT(*) FROM profile_identifiers WHERE profile_id=? "
                "AND active=1 AND id_type IN ('email_domain','keyword','acronym',"
                "'repo_name','name','file_path')"),
            "file_hash_audit": one(
                "SELECT COUNT(*) FROM profile_identifiers WHERE profile_id=? "
                "AND active=1 AND id_type='file_hash'"),
            "data_pattern_deferred": one(
                "SELECT COUNT(*) FROM profile_identifiers WHERE profile_id=? "
                "AND active=1 AND id_type='data_pattern'"),
        },
    }


# --------------------------------------------------------------------------
# Profiles
# --------------------------------------------------------------------------

@router.get("")
def list_profiles(current_user: dict = Depends(require_viewer)) -> Dict[str, Any]:
    conn = _conn()
    rows = conn.execute(
        "SELECT * FROM monitoring_profiles ORDER BY created_at DESC").fetchall()
    items = []
    for r in rows:
        d = dict(r)
        d["counts"] = _counts(conn, int(d["id"]))
        items.append(d)
    return {"profiles": items, "total": len(items)}


@router.post("", status_code=201)
def create_profile(body: ProfileCreate,
                   current_user: dict = Depends(require_admin)) -> Dict[str, Any]:
    key = (body.profile_key or "").strip().lower()
    if not _PROFILE_KEY_RE.match(key):
        raise HTTPException(
            status_code=400,
            detail="profile_key must be 2-100 chars of [a-z0-9-.] "
                   "(must start with a letter or digit)")
    if not (body.client_name or "").strip():
        raise HTTPException(status_code=400, detail="client_name is required")
    conn = _conn()
    exists = conn.execute(
        "SELECT id FROM monitoring_profiles WHERE profile_key=?", (key,)).fetchone()
    if exists:
        raise HTTPException(status_code=409,
                            detail=f"profile '{key}' already exists")
    now = _utcnow()
    # 9 columns: 8 params + the 'active' status literal (a previous 8-value
    # VALUES clause was a 500 - the API-level regression test below exists
    # because engine-level tests cannot see this statement).
    conn.execute(
        """INSERT INTO monitoring_profiles
               (profile_key, client_name, description, status, created_by,
                approved_by, approved_at, created_at, updated_at)
           VALUES (?,?,?,'active',?,?,?,?,?)""",
        (key, body.client_name.strip(), (body.description or "").strip() or None,
         str(current_user.get("name") or current_user.get("id") or "api"),
         str(current_user.get("name") or current_user.get("id") or "api"),
         now, now, now),
    )
    conn.commit()
    _audit(conn, str(current_user.get("id") or "api"), "profile_created", key,
           {"client_name": body.client_name})
    return _get_profile(conn, key)


@router.get("/{key}")
def get_profile(key: str, current_user: dict = Depends(require_viewer)) -> Dict[str, Any]:
    conn = _conn()
    prof = _get_profile(conn, key)
    prof["counts"] = _counts(conn, int(prof["id"]))
    return prof


@router.get("/{key}/summary")
def profile_summary(key: str,
                    current_user: dict = Depends(require_viewer)) -> Dict[str, Any]:
    conn = _conn()
    prof = _get_profile(conn, key)
    return {"profile": prof, "counts": _counts(conn, int(prof["id"]))}


# --------------------------------------------------------------------------
# Identifiers (the authorized watchlist)
# --------------------------------------------------------------------------

@router.get("/{key}/identifiers")
def list_identifiers(key: str,
                     current_user: dict = Depends(require_viewer)) -> Dict[str, Any]:
    from ..scanner.profile_discovery import IDENTIFIER_TYPES
    conn = _conn()
    prof = _get_profile(conn, key)
    rows = conn.execute(
        """SELECT * FROM profile_identifiers WHERE profile_id=?
           ORDER BY id_type, id""", (int(prof["id"]),)).fetchall()
    return {
        "profile_key": key,
        "supported_types": list(IDENTIFIER_TYPES),
        "identifiers": [dict(r) for r in rows],
        "total": len(rows),
    }


@router.post("/{key}/identifiers", status_code=201)
def add_identifier(key: str, body: IdentifierCreate,
                   current_user: dict = Depends(require_admin)) -> Dict[str, Any]:
    from ..scanner.profile_discovery import (IDENTIFIER_TYPES,
                                             normalize_identifier)
    id_type = (body.id_type or "").strip().lower()
    if id_type not in IDENTIFIER_TYPES:
        raise HTTPException(
            status_code=400,
            detail=f"id_type must be one of {sorted(IDENTIFIER_TYPES)}")
    try:
        confidence_weight = float(body.confidence_weight)
    except (TypeError, ValueError):
        raise HTTPException(status_code=400,
                            detail="confidence_weight must be a number")
    if not (0.0 < confidence_weight <= 5.0):
        raise HTTPException(status_code=400,
                            detail="confidence_weight must be in (0, 5]")
    conn = _conn()
    prof = _get_profile(conn, key)
    try:
        normalized = normalize_identifier(id_type, body.value)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    try:
        conn.execute(
            """INSERT INTO profile_identifiers
                   (profile_id, id_type, value, normalized_value,
                    confidence_weight, notes, active, created_at)
               VALUES (?,?,?,?,?,?,1,?)""",
            (int(prof["id"]), id_type, str(body.value).strip(), normalized,
             confidence_weight, (body.notes or "").strip() or None, _utcnow()),
        )
        conn.commit()
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=409,
                            detail="identifier already present on this profile")
    _audit(conn, str(current_user.get("id") or "api"), "identifier_added", key,
           {"id_type": id_type, "normalized": normalized})
    row = conn.execute(
        """SELECT * FROM profile_identifiers WHERE profile_id=?
             AND id_type=? AND normalized_value=?""",
        (int(prof["id"]), id_type, normalized)).fetchone()
    return dict(row)


@router.delete("/{key}/identifiers/{ident_id}")
def remove_identifier(key: str, ident_id: int,
                      current_user: dict = Depends(require_admin)) -> Dict[str, Any]:
    conn = _conn()
    prof = _get_profile(conn, key)
    row = conn.execute(
        "SELECT * FROM profile_identifiers WHERE id=? AND profile_id=?",
        (ident_id, int(prof["id"]))).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="identifier not found")
    # Soft-remove: keep history, stop hunting for it.
    conn.execute(
        "UPDATE profile_identifiers SET active=0 WHERE id=?", (ident_id,))
    conn.commit()
    _audit(conn, str(current_user.get("id") or "api"), "identifier_removed", key,
           {"id": ident_id, "id_type": row["id_type"]})
    return {"removed": True, "id": ident_id}


# --------------------------------------------------------------------------
# Roster (the client's own authorized users - matched against, never resolved)
# --------------------------------------------------------------------------

@router.post("/{key}/roster/import")
def import_roster(key: str, body: RosterImport,
                  current_user: dict = Depends(require_admin)) -> Dict[str, Any]:
    conn = _conn()
    prof = _get_profile(conn, key)
    pid = int(prof["id"])

    users: List[Dict[str, Any]] = []
    if body.users:
        users = [u.model_dump() for u in body.users]
    elif body.csv:
        reader = csv.DictReader(io.StringIO(body.csv))
        for row in reader:
            uid = (row.get("company_user_id") or "").strip()
            if not uid:
                continue
            users.append({
                "company_user_id": uid,
                "full_name": (row.get("full_name") or "").strip() or None,
                "email": (row.get("email") or "").strip() or None,
                "department": (row.get("department") or "").strip() or None,
            })
    else:
        raise HTTPException(
            status_code=400,
            detail="provide either 'users' (list) or 'csv' (company_user_id,"
                   "full_name,email,department)")

    if not users:
        raise HTTPException(status_code=400, detail="no roster rows supplied")
    if len(users) > 20000:
        raise HTTPException(status_code=400,
                            detail="too many rows in one import (max 20000); "
                                   "split into batches")

    now = _utcnow()
    imported = 0
    for u in users:
        uid = str(u.get("company_user_id") or "").strip()
        if not uid:
            continue
        conn.execute(
            """INSERT INTO profile_user_roster
                   (profile_id, company_user_id, full_name, email, department,
                    active, created_at, updated_at)
               VALUES (?,?,?,?,?,1,?,?)
               ON CONFLICT(profile_id, company_user_id) DO UPDATE SET
                   full_name=excluded.full_name,
                   email=excluded.email,
                   department=excluded.department,
                   active=1,
                   updated_at=excluded.updated_at""",
            (pid, uid, u.get("full_name"), u.get("email"), u.get("department"),
             now, now),
        )
        imported += 1
    conn.commit()
    _audit(conn, str(current_user.get("id") or "api"), "roster_imported", key,
           {"imported": imported})
    return {"profile_key": key, "imported": imported,
            "roster_total": _counts(conn, pid)["roster_users"]}


@router.get("/{key}/roster")
def list_roster(key: str, current_user: dict = Depends(require_admin),
                limit: int = 200, offset: int = 0) -> Dict[str, Any]:
    # Roster contains personal data (names/emails) -> admin only.
    conn = _conn()
    prof = _get_profile(conn, key)
    rows = conn.execute(
        """SELECT id, company_user_id, full_name, email, department, active,
                  created_at FROM profile_user_roster
           WHERE profile_id=? ORDER BY id LIMIT ? OFFSET ?""",
        (int(prof["id"]), min(max(limit, 1), 1000), max(offset, 0))).fetchall()
    total = int(conn.execute(
        "SELECT COUNT(*) FROM profile_user_roster WHERE profile_id=?",
        (int(prof["id"]),)).fetchone()[0])
    return {"profile_key": key, "total": total, "limit": limit, "offset": offset,
            "roster": [dict(r) for r in rows]}


# --------------------------------------------------------------------------
# Audit repos (phase 2): client-pointed repos for direct SHA-256 content
# comparison - the strongest true-positive path, no candidate source needed.
# --------------------------------------------------------------------------

@router.get("/{key}/audit-repos")
def list_audit_repos(key: str,
                     current_user: dict = Depends(require_viewer)) -> Dict[str, Any]:
    conn = _conn()
    prof = _get_profile(conn, key)
    rows = conn.execute(
        """SELECT * FROM profile_audit_repos WHERE profile_id=?
           ORDER BY id""", (int(prof["id"]),)).fetchall()
    return {"profile_key": key, "audit_repos": [dict(r) for r in rows],
            "total": len(rows),
            "note": ("Each active repo is SHA-256 content-compared against "
                     "the profile's file_hash identifiers on every discovery "
                     "run (bounded by PROFILE_AUDIT_MAX_BLOBS).") }


@router.post("/{key}/audit-repos", status_code=201)
def add_audit_repos(key: str, body: AuditReposBody,
                    current_user: dict = Depends(require_admin)) -> Dict[str, Any]:
    conn = _conn()
    prof = _get_profile(conn, key)
    added = 0
    skipped: List[str] = []
    for repo in body.repos or []:
        repo = str(repo or "").strip()
        if "/" not in repo:
            skipped.append(repo or "(empty)")
            continue  # honest skip: must be 'owner/name'
        conn.execute(
            """INSERT INTO profile_audit_repos
                   (profile_id, repo_full_name, active, created_at)
               VALUES (?,?,1,?)
               ON CONFLICT(profile_id, repo_full_name)
               DO UPDATE SET active=1""",
            (int(prof["id"]), repo, _utcnow()))
        added += 1
    conn.commit()
    _audit(conn, str(current_user.get("id") or "api"), "audit_repos_added", key,
           {"added": added, "skipped": skipped[:10]})
    return {"profile_key": key, "added": added, "skipped": skipped,
            "audit_repos_total": _counts(conn, int(prof["id"]))["audit_repos"]}


@router.delete("/{key}/audit-repos/{audit_id}")
def remove_audit_repo(key: str, audit_id: int,
                      current_user: dict = Depends(require_admin)) -> Dict[str, Any]:
    conn = _conn()
    prof = _get_profile(conn, key)
    row = conn.execute(
        "SELECT * FROM profile_audit_repos WHERE id=? AND profile_id=?",
        (audit_id, int(prof["id"]))).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="audit repo not found")
    conn.execute("UPDATE profile_audit_repos SET active=0 WHERE id=?",
                 (audit_id,))
    conn.commit()
    _audit(conn, str(current_user.get("id") or "api"), "audit_repo_removed", key,
           {"id": audit_id, "repo": row["repo_full_name"]})
    return {"removed": True, "id": audit_id}


# --------------------------------------------------------------------------
# Discovery
# --------------------------------------------------------------------------

@router.post("/{key}/discover")
def run_discovery(key: str, current_user: dict = Depends(require_analyst)) -> Dict[str, Any]:
    conn = _conn()
    prof = _get_profile(conn, key)
    token = _gh_token()
    gh = None
    if token:
        try:
            from ..scanner.github_client import GitHubClient
        except ImportError:  # pragma: no cover - standalone-import fallback
            from scanner.github_client import GitHubClient
        gh = GitHubClient(token=token)
    from ..scanner.profile_discovery import run_profile_discovery
    try:
        summary = run_profile_discovery(conn, gh, int(prof["id"]), token=token)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    # Phase 2: auto-alert the strongest true positives (exact SHA-256 matches
    # of known sensitive files) without waiting for manual triage - when the
    # profile opts in. A discovery still alerts only once, ever.
    summary["auto_alerted"] = 0
    auto_on = bool(prof["auto_alert_verified"]) \
        if "auto_alert_verified" in prof.keys() else True
    if auto_on:
        try:
            # Shared with the scheduled loop (engine) so manual and scheduled
            # runs behave identically.
            from ..scanner.profile_discovery import auto_alert_verified
            summary["auto_alerted"] = auto_alert_verified(
                conn, prof, _build_notifier)
        except Exception as exc:  # never fail the discovery run over alerts
            summary["auto_alert_error"] = str(exc)[:200]

    _audit(conn, str(current_user.get("id") or "api"), "discovery_run", key,
           {"new": summary.get("new_discoveries"),
            "refreshed": summary.get("refreshed_discoveries"),
            "auto_alerted": summary.get("auto_alerted"),
            "token": bool(token)})
    return summary


@router.get("/{key}/alerts")
def list_discovery_alerts(key: str,
                          current_user: dict = Depends(require_viewer),
                          limit: int = 100, offset: int = 0) -> Dict[str, Any]:
    """Alert-delivery log for this profile's discoveries (auditable trail)."""
    conn = _conn()
    prof = _get_profile(conn, key)
    rows = conn.execute(
        """SELECT a.id, a.discovery_id, a.channel, a.target, a.status, a.error,
                  a.sent_at, a.created_at,
                  d.id_type, d.source_repo, d.confidence_band
           FROM profile_discovery_alerts a
           LEFT JOIN profile_discoveries d ON d.id = a.discovery_id
           WHERE a.profile_id=?
           ORDER BY a.id DESC LIMIT ? OFFSET ?""",
        (int(prof["id"]), min(max(limit, 1), 500), max(offset, 0))).fetchall()
    total = int(conn.execute(
        "SELECT COUNT(*) FROM profile_discovery_alerts WHERE profile_id=?",
        (int(prof["id"]),)).fetchone()[0])
    return {"profile_key": key, "total": total, "limit": limit,
            "offset": offset, "alerts": [dict(r) for r in rows]}


@router.post("/{key}/settings")
def update_settings(key: str, body: ProfileSettings,
                    current_user: dict = Depends(require_admin)) -> Dict[str, Any]:
    conn = _conn()
    prof = _get_profile(conn, key)
    fields: List[str] = []
    params: List[Any] = []
    if body.auto_alert_verified is not None:
        fields.append("auto_alert_verified=?")
        params.append(1 if body.auto_alert_verified else 0)
    if not fields:
        raise HTTPException(status_code=400, detail="no settings supplied")
    params.extend([_utcnow(), int(prof["id"])])
    conn.execute(
        f"UPDATE monitoring_profiles SET {', '.join(fields)}, updated_at=? "
        f"WHERE id=?", params)
    conn.commit()
    _audit(conn, str(current_user.get("id") or "api"), "profile_settings", key,
           {"auto_alert_verified": body.auto_alert_verified})
    return _get_profile(conn, key)


@router.get("/{key}/discoveries")
def list_discoveries(key: str, current_user: dict = Depends(require_viewer),
                     status: Optional[str] = None,
                     band: Optional[str] = None,
                     limit: int = 100, offset: int = 0) -> Dict[str, Any]:
    conn = _conn()
    prof = _get_profile(conn, key)
    pid = int(prof["id"])
    where = ["d.profile_id=?"]
    params: List[Any] = [pid]
    if status:
        where.append("d.status=?")
        params.append(status)
    if band:
        where.append("d.confidence_band=?")
        params.append(band)
    clause = " AND ".join(where)
    rows = conn.execute(
        f"""SELECT d.*, r.company_user_id AS matched_company_user_id
            FROM profile_discoveries d
            LEFT JOIN profile_user_roster r
              ON r.id = d.matched_roster_user_id
            WHERE {clause}
            ORDER BY d.confidence DESC, d.last_seen_at DESC
            LIMIT ? OFFSET ?""",
        (*params, min(max(limit, 1), 500), max(offset, 0))).fetchall()
    total = int(conn.execute(
        f"SELECT COUNT(*) FROM profile_discoveries d WHERE {clause}",
        params).fetchone()[0])
    return {"profile_key": key, "total": total, "limit": limit, "offset": offset,
            "discoveries": [dict(r) for r in rows]}


@router.post("/{key}/discoveries/{disc_id}/triage")
def triage_discovery(key: str, disc_id: int, body: TriageBody,
                     current_user: dict = Depends(require_analyst)) -> Dict[str, Any]:
    status = (body.status or "").strip().lower()
    if status not in TRIAGE_STATUSES:
        raise HTTPException(
            status_code=400,
            detail=f"status must be one of {list(TRIAGE_STATUSES)}")
    conn = _conn()
    prof = _get_profile(conn, key)
    row = conn.execute(
        "SELECT * FROM profile_discoveries WHERE id=? AND profile_id=?",
        (disc_id, int(prof["id"]))).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="discovery not found")
    now = _utcnow()
    notes = (body.notes or "").strip() or row["notes"]
    conn.execute(
        """UPDATE profile_discoveries SET status=?, notes=?, updated_at=?
           WHERE id=?""",
        (status, notes, now, disc_id),
    )
    conn.commit()

    # Phase 2: confirming a discovery fires the alert pipeline (shared
    # Notifier). Dedupe lives in the engine: a discovery alerts once.
    alerts_out: List[Dict[str, Any]] = []
    if status == "confirmed":
        discovery = dict(row)
        discovery["status"] = status
        discovery["notes"] = notes
        try:
            from ..scanner.profile_discovery import send_discovery_alert
            alerts_out = send_discovery_alert(conn, prof, discovery,
                                              _build_notifier())
        except Exception as exc:  # alert failure never loses the triage
            alerts_out = [{"channel": "-", "target": "-", "status": "failed",
                           "error": str(exc)[:200]}]

    _audit(conn, str(current_user.get("id") or "api"), "discovery_triaged", key,
           {"discovery_id": disc_id, "status": status,
            "alerted": any(a.get("status") == "sent" for a in alerts_out)})
    return {"triaged": True, "id": disc_id, "status": status,
            "alerts": alerts_out}
