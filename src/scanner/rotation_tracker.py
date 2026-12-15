"""Secret rotation and incident lifecycle tracking.

Modern secret-security platforms (GitGuardian 2026 releases) add:

* due dates on secret incidents,
* warnings before a secret expires / rotation is late,
* rotation status per credential,
* automatic incident creation for confirmed live leaks.

This module implements a self-hosted equivalent with no external dependency.
It tracks each verified finding as a **rotation case** with a lifecycle:

    new -> triaged -> rotation_in_progress -> rotated -> verified_revoked
                     \\-> accepted_risk (with expiry) / false_positive

Rotation deadlines are derived from severity (critical = 24h, high = 72h,
medium = 7d, low = 30d) and can be overridden per case.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any


SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}

DEFAULT_SLA_HOURS = {"critical": 24, "high": 72, "medium": 168, "low": 720}

VALID_STATUSES = (
    "new",
    "triaged",
    "rotation_in_progress",
    "rotated",
    "verified_revoked",
    "accepted_risk",
    "false_positive",
)

TERMINAL_STATUSES = {"verified_revoked", "accepted_risk", "false_positive"}


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime | None = None) -> str:
    return (dt or _now()).isoformat().replace("+00:00", "Z")


def _parse(ts: str | None) -> datetime | None:
    if not ts:
        return None
    try:
        return datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
    except Exception:
        return None


def severity_gte(severity: str, minimum: str) -> bool:
    return SEVERITY_ORDER.get(
        str(severity).lower(),
        0) >= SEVERITY_ORDER.get(
        str(minimum).lower(),
        0)


@dataclass
class RotationCase:
    case_id: str
    finding_id: int | None
    fingerprint: str
    severity: str
    status: str
    due_at: str | None
    credential_type: str
    repository: str
    file_path: str
    github_user: str
    owner: str
    provider: str
    verified_live: bool
    created_at: str
    updated_at: str
    rotation_notes: str = ""
    rotation_completed_at: str | None = None
    risk_accepted_until: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "case_id": self.case_id,
            "finding_id": self.finding_id,
            "fingerprint": self.fingerprint,
            "severity": self.severity,
            "status": self.status,
            "due_at": self.due_at,
            "credential_type": self.credential_type,
            "repository": self.repository,
            "file_path": self.file_path,
            "github_user": self.github_user,
            "owner": self.owner,
            "provider": self.provider,
            "verified_live": self.verified_live,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "rotation_notes": self.rotation_notes,
            "rotation_completed_at": self.rotation_completed_at,
            "risk_accepted_until": self.risk_accepted_until,
        }


class RotationTracker:
    """Persistent rotation cases with SLA due dates and overdue detection."""

    def __init__(self, conn: sqlite3.Connection | None = None) -> None:
        self.conn = conn
        self._ensure_schema()

    def _ensure_schema(self) -> None:
        if self.conn is None:
            return
        self.conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS rotation_cases (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                case_id TEXT NOT NULL UNIQUE,
                finding_id INTEGER,
                fingerprint TEXT NOT NULL,
                severity TEXT NOT NULL DEFAULT 'medium',
                status TEXT NOT NULL DEFAULT 'new',
                due_at TEXT,
                credential_type TEXT DEFAULT 'unknown',
                repository TEXT DEFAULT '',
                file_path TEXT DEFAULT '',
                github_user TEXT DEFAULT '',
                owner TEXT DEFAULT '',
                provider TEXT DEFAULT '',
                verified_live INTEGER NOT NULL DEFAULT 0,
                rotation_notes TEXT DEFAULT '',
                rotation_completed_at TEXT,
                risk_accepted_until TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS rotation_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_time TEXT NOT NULL,
                case_id TEXT NOT NULL,
                event_type TEXT NOT NULL,
                actor TEXT DEFAULT '',
                from_status TEXT,
                to_status TEXT,
                details_json TEXT
            );

            CREATE INDEX IF NOT EXISTS idx_rotation_status ON rotation_cases(status);
            CREATE INDEX IF NOT EXISTS idx_rotation_due ON rotation_cases(due_at);
            CREATE INDEX IF NOT EXISTS idx_rotation_events_case ON rotation_events(case_id);
            """
        )
        try:
            self.conn.commit()
        except Exception:
            pass

    # --------------------------------------------------------------- create

    def open_case(
        self,
        *,
        finding_id: int | None,
        fingerprint: str,
        severity: str,
        repository: str = "",
        file_path: str = "",
        github_user: str = "",
        credential_type: str = "unknown",
        provider: str = "",
        owner: str = "",
        verified_live: bool = False,
        sla_hours: int | None = None,
    ) -> dict[str, Any]:
        """Open (or return the existing) rotation case for a finding."""
        if self.conn is None:
            return {"status": "skipped", "reason": "no_database"}
        severity = str(severity or "medium").lower()
        case_id = "ROT-" + hashlib.sha256(
            f"{fingerprint}|{repository}|{file_path}".encode("utf-8")
        ).hexdigest()[:12].upper()

        existing = self.conn.execute(
            "SELECT case_id, status FROM rotation_cases WHERE case_id=?", (case_id,)
        ).fetchone()
        if existing:
            return {"status": "exists", "case_id": existing[0], "case_status": existing[1]}

        hours = sla_hours if sla_hours is not None else DEFAULT_SLA_HOURS.get(severity, 168)
        due = _iso(_now() + timedelta(hours=hours))
        now = _iso()
        self.conn.execute(
            """INSERT INTO rotation_cases
                (case_id, finding_id, fingerprint, severity, status, due_at, credential_type,
                 repository, file_path, github_user, owner, provider, verified_live, created_at, updated_at)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                case_id,
                finding_id,
                fingerprint,
                severity,
                "new",
                due,
                credential_type,
                repository,
                file_path,
                github_user,
                owner,
                provider,
                1 if verified_live else 0,
                now,
                now,
            ),
        )
        self.conn.execute(
            """INSERT INTO rotation_events (event_time, case_id, event_type, actor, from_status, to_status, details_json)
               VALUES (?,?,?,?,?,?,?)""",
            (now, case_id, "case_opened", "system", None, "new",
             json.dumps({"severity": severity, "due_at": due})),
        )
        self.conn.commit()
        return {"status": "opened", "case_id": case_id, "due_at": due, "sla_hours": hours}

    # -------------------------------------------------------------- update

    def update_status(
        self,
        case_id: str,
        to_status: str,
        *,
        actor: str = "system",
        notes: str = "",
        owner: str | None = None,
        due_at: str | None = None,
        risk_accepted_until: str | None = None,
    ) -> dict[str, Any]:
        if self.conn is None:
            return {"status": "skipped"}
        to_status = str(to_status or "").lower()
        if to_status not in VALID_STATUSES:
            return {
                "status": "error",
                "error": f"Invalid status. Valid: {
                    ', '.join(VALID_STATUSES)}"}
        row = self.conn.execute(
            "SELECT status, severity FROM rotation_cases WHERE case_id=?", (case_id,)
        ).fetchone()
        if not row:
            return {"status": "error", "error": "Case not found"}
        from_status = row[0]
        now = _iso()
        completed = now if to_status in ("rotated", "verified_revoked") else None
        self.conn.execute(
            """UPDATE rotation_cases SET status=?, updated_at=?, rotation_notes=?,
                   owner=COALESCE(?, owner), due_at=COALESCE(?, due_at),
                   rotation_completed_at=COALESCE(?, rotation_completed_at),
                   risk_accepted_until=COALESCE(?, risk_accepted_until)
               WHERE case_id=?""",
            (to_status, now, notes, owner, due_at, completed, risk_accepted_until, case_id),
        )
        self.conn.execute(
            """INSERT INTO rotation_events (event_time, case_id, event_type, actor, from_status, to_status, details_json)
               VALUES (?,?,?,?,?,?,?)""",
            (now, case_id, "status_changed", actor, from_status,
             to_status, json.dumps({"notes": notes})),
        )
        self.conn.commit()
        return {
            "status": "updated",
            "case_id": case_id,
            "from_status": from_status,
            "to_status": to_status}

    def add_note(self, case_id: str, note: str, actor: str = "analyst") -> dict[str, Any]:
        if self.conn is None:
            return {"status": "skipped"}
        now = _iso()
        self.conn.execute(
            "UPDATE rotation_cases SET rotation_notes = rotation_notes || ?, updated_at=? WHERE case_id=?",
            (f"\n[{now}] {actor}: {note}", now, case_id),
        )
        self.conn.execute(
            """INSERT INTO rotation_events (event_time, case_id, event_type, actor, details_json)
               VALUES (?,?,?,?,?)""",
            (now, case_id, "note_added", actor, json.dumps({"note": note})),
        )
        self.conn.commit()
        return {"status": "ok", "case_id": case_id}

    # -------------------------------------------------------------- report

    def list_cases(self, status: str = "", severity: str = "",
                   limit: int = 200) -> list[dict[str, Any]]:
        if self.conn is None:
            return []
        q = "SELECT * FROM rotation_cases"
        params: list[Any] = []
        where: list[str] = []
        if status:
            where.append("status=?")
            params.append(status.lower())
        if severity:
            where.append("severity=?")
            params.append(severity.lower())
        if where:
            q += " WHERE " + " AND ".join(where)
        q += " ORDER BY CASE WHEN due_at IS NULL THEN 1 ELSE 0 END, due_at ASC LIMIT ?"
        params.append(max(1, min(int(limit), 1000)))
        rows = self.conn.execute(q, params).fetchall()
        return [dict(r) for r in rows]

    def get_case(self, case_id: str) -> dict[str, Any] | None:
        if self.conn is None:
            return None
        row = self.conn.execute(
            "SELECT * FROM rotation_cases WHERE case_id=?", (case_id,)).fetchone()
        return dict(row) if row else None

    def case_events(self, case_id: str) -> list[dict[str, Any]]:
        if self.conn is None:
            return []
        rows = self.conn.execute(
            "SELECT event_time, event_type, actor, from_status, to_status, details_json FROM rotation_events WHERE case_id=? ORDER BY event_time DESC",
            (case_id,),
        ).fetchall()
        return [dict(r) for r in rows]

    def overdue_cases(self) -> list[dict[str, Any]]:
        if self.conn is None:
            return []
        rows = self.conn.execute(
            """SELECT * FROM rotation_cases
               WHERE due_at IS NOT NULL
                 AND status NOT IN ('verified_revoked','accepted_risk','false_positive')
                 AND datetime(due_at) < datetime('now')
               ORDER BY due_at ASC"""
        ).fetchall()
        return [dict(r) for r in rows]

    def due_soon(self, hours: int = 24) -> list[dict[str, Any]]:
        if self.conn is None:
            return []
        rows = self.conn.execute(
            """SELECT * FROM rotation_cases
               WHERE due_at IS NOT NULL
                 AND status NOT IN ('verified_revoked','accepted_risk','false_positive')
                 AND datetime(due_at) BETWEEN datetime('now') AND datetime('now', ?)
               ORDER BY due_at ASC""",
            (f"+{max(1, int(hours))} hours",),
        ).fetchall()
        return [dict(r) for r in rows]

    def stats(self) -> dict[str, Any]:
        if self.conn is None:
            return {}
        by_status = self.conn.execute(
            "SELECT status, COUNT(*) FROM rotation_cases GROUP BY status"
        ).fetchall()
        by_sev = self.conn.execute(
            "SELECT severity, COUNT(*) FROM rotation_cases GROUP BY severity"
        ).fetchall()
        overdue = len(self.overdue_cases())
        due_soon = len(self.due_soon(24))
        total = sum(c for _, c in by_status)
        terminal = sum(c for s, c in by_status if s in TERMINAL_STATUSES)
        avg = self.conn.execute(
            """SELECT AVG((julianday(rotation_completed_at) - julianday(created_at)) * 24.0)
               FROM rotation_cases WHERE rotation_completed_at IS NOT NULL"""
        ).fetchone()[0]
        return {
            "total_cases": total,
            "open_cases": total - terminal,
            "terminal_cases": terminal,
            "overdue_cases": overdue,
            "due_soon_24h": due_soon,
            "completion_rate_pct": round((terminal / total * 100), 1) if total else 0.0,
            "avg_rotation_hours": round(avg, 1) if avg is not None else None,
            "by_status": [{"status": s, "count": c} for s, c in by_status],
            "by_severity": [{"severity": s, "count": c} for s, c in by_sev],
        }
