"""Enterprise operations API for GitShield's dashboard.

Incident campaigns, SLA/on-call, remediation plans, integrations, detection
rules, and NHI governance. All state is persisted in the existing local DB.
"""
from __future__ import annotations

import json
import os
import re
import sqlite3
import uuid
from dataclasses import asdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import requests
from fastapi import HTTPException, Request
from fastapi.responses import FileResponse
import yaml

from .auth import require_admin, require_analyst, require_viewer
from ..scanner.detector import detect_text
from ..scanner.github_client import GitHubClient
from ..scanner.notifier import Notifier
from ..scanner.sla_tracker import SLA_Tracker
from ..scanner.webhook_handler import GitHubWebhookHandler, WebhookError, verify_github_signature
from ..scanner.compliance import ComplianceReporter
from ..scanner.nhi_governance import NHIGovernance
from ..scanner.alert_suppressor import fingerprint_for, suppressor_from_env
from ..scanner.evidence_ledger import EvidenceLedger
from .audit import write_audit
from ..scanner.history_scanner import HistoryScanner
from ..scanner.rotation_tracker import RotationTracker
from ..scanner.sbom import SBOMGenerator


BASE_DIR = Path(__file__).resolve().parent.parent.parent
CONFIG_PATH = BASE_DIR / "src" / "config.example.yaml"
CUSTOM_RULES_PATH = BASE_DIR / "data" / "custom_rules.json"
REPORTS_DIR = BASE_DIR / "data" / "reports"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _rows(cursor) -> list[dict[str, Any]]:
    return [dict(row) for row in cursor.fetchall()]


def _audit(
        conn,
        actor: str,
        event_type: str,
        entity_type: str,
        entity_id: str,
        details: dict | None = None) -> None:
    """Record the action in the audit log and the tamper-evident evidence ledger."""
    write_audit(conn, actor, event_type, entity_type, entity_id, details or {})


def _ensure_schema(conn: sqlite3.Connection) -> None:
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS security_campaigns (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            campaign_uuid TEXT NOT NULL UNIQUE,
            name TEXT NOT NULL,
            description TEXT,
            owner_team TEXT NOT NULL,
            assignee TEXT,
            priority TEXT NOT NULL DEFAULT 'medium',
            status TEXT NOT NULL DEFAULT 'open',
            sla_days INTEGER NOT NULL DEFAULT 7,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            completed_at TEXT
        );
        CREATE TABLE IF NOT EXISTS campaign_findings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            campaign_id INTEGER NOT NULL,
            finding_id INTEGER NOT NULL UNIQUE,
            assigned_to TEXT,
            status TEXT NOT NULL DEFAULT 'new',
            added_at TEXT NOT NULL,
            remediated_at TEXT,
            FOREIGN KEY (campaign_id) REFERENCES security_campaigns(id),
            FOREIGN KEY (finding_id) REFERENCES findings(id)
        );
        CREATE TABLE IF NOT EXISTS remediation_actions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            finding_id INTEGER NOT NULL,
            action TEXT NOT NULL,
            target TEXT NOT NULL,
            status TEXT NOT NULL,
            detail TEXT,
            actor TEXT NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY (finding_id) REFERENCES findings(id)
        );
        CREATE TABLE IF NOT EXISTS oncall_state (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            current_index INTEGER NOT NULL DEFAULT 0,
            last_rotated_at TEXT
        );
        CREATE TABLE IF NOT EXISTS escalations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            finding_id INTEGER NOT NULL,
            level INTEGER NOT NULL DEFAULT 1,
            escalated_to TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'open',
            created_at TEXT NOT NULL,
            acknowledged_at TEXT,
            resolved_at TEXT,
            FOREIGN KEY (finding_id) REFERENCES findings(id)
        );
        CREATE TABLE IF NOT EXISTS post_incident_reviews (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            review_id TEXT UNIQUE NOT NULL,
            finding_id INTEGER,
            incident_title TEXT NOT NULL,
            severity TEXT NOT NULL,
            root_cause TEXT,
            lessons_learned TEXT,
            preventive_actions TEXT,
            status TEXT NOT NULL DEFAULT 'open',
            created_by TEXT,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS monitored_user_activity (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            github_username TEXT NOT NULL,
            event_type TEXT NOT NULL,
            repo_full_name TEXT,
            ref_name TEXT,
            message TEXT,
            event_time TEXT,
            public_payload_json TEXT,
            raw_event_id TEXT UNIQUE,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS osint_leads (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            github_username TEXT NOT NULL,
            source TEXT NOT NULL,
            profile_url TEXT,
            display_name TEXT,
            location TEXT,
            confidence TEXT NOT NULL DEFAULT 'low',
            notes TEXT,
            created_by TEXT,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS access_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            event_time TEXT NOT NULL,
            actor TEXT,
            method TEXT,
            path TEXT,
            status_code INTEGER,
            ip_address TEXT,
            user_agent TEXT,
            forwarded_for TEXT
        );
        CREATE TABLE IF NOT EXISTS activity_alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            event_time TEXT NOT NULL,
            github_username TEXT,
            event_type TEXT,
            risk_level TEXT,
            reasons TEXT,
            payload_json TEXT,
            status TEXT,
            error TEXT
        );
        CREATE TABLE IF NOT EXISTS webhook_deliveries (
            delivery_id TEXT PRIMARY KEY,
            event_type TEXT NOT NULL,
            repo_full_name TEXT NOT NULL,
            received_at TEXT NOT NULL,
            processed_at TEXT,
            status TEXT NOT NULL,
            error TEXT,
            details_json TEXT
        );
    """)
    # safe migrations
    for ddl in [
        "ALTER TABLE monitored_user_activity ADD COLUMN risk_level TEXT DEFAULT 'low'",
        "ALTER TABLE monitored_user_activity ADD COLUMN risk_reasons TEXT DEFAULT ''",
        "ALTER TABLE monitored_user_activity ADD COLUMN notified_at TEXT",
        "ALTER TABLE findings ADD COLUMN verified_live INTEGER NOT NULL DEFAULT 0",
        "ALTER TABLE findings ADD COLUMN verification_status TEXT DEFAULT 'not_checked'",
        "ALTER TABLE findings ADD COLUMN verified_at TEXT",
        "ALTER TABLE findings ADD COLUMN verification_detail TEXT",
        "ALTER TABLE findings ADD COLUMN credential_provider TEXT DEFAULT ''",
        "ALTER TABLE findings ADD COLUMN exposure_at TEXT",
        "ALTER TABLE findings ADD COLUMN detected_at TEXT",
        "ALTER TABLE findings ADD COLUMN first_triaged_at TEXT",
        "ALTER TABLE findings ADD COLUMN remediated_at TEXT",
        "ALTER TABLE activity_alerts ADD COLUMN repo_full_name TEXT",
        "ALTER TABLE activity_alerts ADD COLUMN channels_json TEXT",
        "ALTER TABLE activity_alerts ADD COLUMN created_at TEXT",
    ]:
        try:
            conn.execute(ddl)
        except Exception:
            pass
    # Performance indexes - without these the per-repository aggregations in
    # the SBOM / coverage endpoints degrade to full table scans.
    for ddl in [
        "CREATE INDEX IF NOT EXISTS idx_findings_repository_id ON findings(repository_id)",
        "CREATE INDEX IF NOT EXISTS idx_findings_monitored_user ON findings(monitored_user_id)",
        "CREATE INDEX IF NOT EXISTS idx_file_snapshots_repository_id ON file_snapshots(repository_id)",
        "CREATE INDEX IF NOT EXISTS idx_file_snapshots_created_at ON file_snapshots(created_at)",
        "CREATE INDEX IF NOT EXISTS idx_findings_verified_live ON findings(verified_live, severity)",
        "CREATE INDEX IF NOT EXISTS idx_audit_finding_id ON audit_log(finding_id)",
        "CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity)",
        "CREATE INDEX IF NOT EXISTS idx_findings_status ON findings(status)",
        "CREATE INDEX IF NOT EXISTS idx_findings_first_seen ON findings(first_seen_at)",
        "CREATE INDEX IF NOT EXISTS idx_findings_repo_status_sev ON findings(repository_id, severity, status)",
        "CREATE INDEX IF NOT EXISTS idx_findings_user_severity ON findings(monitored_user_id, severity)",
        "CREATE INDEX IF NOT EXISTS idx_scans_started_at ON scans(started_at)",
        "CREATE INDEX IF NOT EXISTS idx_audit_event_time ON audit_log(event_time)",
        "CREATE INDEX IF NOT EXISTS idx_access_logs_event_time ON access_logs(event_time)",
        "CREATE INDEX IF NOT EXISTS idx_activity_username ON monitored_user_activity(github_username)",
        "CREATE INDEX IF NOT EXISTS idx_webhook_deliveries_received ON webhook_deliveries(received_at)",
        "CREATE INDEX IF NOT EXISTS idx_dark_web_correlations_finding_user ON dark_web_correlations(finding_id, monitored_user_id)",
    ]:
        try:
            conn.execute(ddl)
        except Exception:
            pass
    conn.commit()


def _custom_rules() -> list[dict[str, Any]]:
    if not CUSTOM_RULES_PATH.exists():
        return []
    try:
        data = json.loads(CUSTOM_RULES_PATH.read_text(encoding="utf-8"))
        return data if isinstance(data, list) else []
    except (OSError, json.JSONDecodeError):
        return []


def _load_allowlist_from_data() -> list[dict[str, Any]]:
    path = BASE_DIR / "data" / "allowlist.json"
    if not path.exists():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, list) else []
    except Exception:
        return []


def _all_rules() -> list[dict[str, Any]]:
    from ..scanner.rules import builtin_rules

    return builtin_rules(CONFIG_PATH) + _custom_rules()


def _load_nhi(conn: sqlite3.Connection) -> NHIGovernance:
    governance = NHIGovernance()
    rows = _rows(conn.execute("""
        SELECT f.rule_id, f.rule_name, f.category, f.severity, f.file_path,
               f.evidence_redacted, f.verified_live,
               COALESCE(r.repo_full_name, '(unknown repo)') AS repo_full_name,
               COALESCE(u.github_username, '(unknown user)') AS github_username
        FROM findings f
        LEFT JOIN repositories r ON r.id = f.repository_id
        LEFT JOIN monitored_users u ON u.id = f.monitored_user_id
        ORDER BY f.first_seen_at DESC LIMIT 200
    """))
    for row in rows:
        governance.create_credential_from_finding({
            "rule_id": row["rule_id"],
            "rule_name": row["rule_name"],
            "category": row["category"],
            "severity": row["severity"],
            "file_path": row["file_path"],
            "raw_match": row["evidence_redacted"] or "",
            "verified": bool(row["verified_live"]),
        }, owner_service=row["repo_full_name"], owner_team=row["github_username"])
    return governance


def _load_sla(conn: sqlite3.Connection) -> SLA_Tracker:
    rows = _rows(conn.execute(
        """SELECT finding_fingerprint, severity, status, first_seen_at,
                  exposure_at, detected_at, first_triaged_at, remediated_at
           FROM findings"""
    ))
    now = datetime.now(timezone.utc)
    tracker = SLA_Tracker(clock=lambda: now)
    tracker.track_findings(rows, now=now)
    return tracker


def _report_file(framework: str) -> Path:
    return REPORTS_DIR / f"{framework.lower()}-latest.json"


def _campaign_summary(row: dict[str, Any] | sqlite3.Row) -> dict[str, Any]:
    total = row["finding_total"] or 0
    closed = row["closed_total"] or 0
    overdue = False
    if row["status"] != "complete" and row["created_at"]:
        try:
            created = datetime.fromisoformat(str(row["created_at"]).replace("Z", "+00:00"))
            if created.tzinfo is None:
                created = created.replace(tzinfo=timezone.utc)
            age_days = (datetime.now(timezone.utc) - created).days
            overdue = age_days > int(row["sla_days"])
        except ValueError:
            pass
    return {
        "id": row["id"],
        "campaign_uuid": row["campaign_uuid"],
        "name": row["name"],
        "description": row["description"],
        "owner_team": row["owner_team"],
        "assignee": row["assignee"],
        "priority": row["priority"],
        "status": row["status"],
        "sla_days": row["sla_days"],
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
        "total_findings": total,
        "remediated_findings": closed,
        "open_findings": total - closed,
        "remediation_rate": round(closed / total * 100, 1) if total else 0,
        "overdue": overdue,
    }


def _execute_history_scan(
        conn,
        body: dict,
        actor: str,
        repo_full_name: str,
        apply_quota: bool = True) -> dict[str, Any]:
    """Run a real GitHub history scan for one monitored public repository.

    Shared by ``POST /api/history/scan`` and the monitor page actions
    (``POST /api/scans/trigger``, ``POST /api/scans/{id}/retry`` and
    ``POST /api/repositories/{id}/scan``) so every entry point uses the same
    scope checks, persistence and audit trail.

    Throttled since 2026-12-30 (zombie-server hardening): a global
    concurrency cap + per-actor hourly quota (see scan_throttle). At cap or
    quota the call raises HTTP 429 with Retry-After instead of piling work
    onto the server. ``apply_quota=False`` skips ONLY the per-actor quota
    (full-inventory admin triggers); the concurrency cap always applies.
    """
    from ..scanner.db import complete_scan, create_scan
    from .scan_throttle import (HistoryScanThrottled, acquire_scan_slot,
                                release_scan_slot)

    body = body or {}
    repo_full_name = str(repo_full_name or "").strip()
    if "/" not in repo_full_name:
        raise HTTPException(status_code=400, detail="repository must be 'owner/name'")

    scan_id = None
    slot_held = False
    try:
        scope = conn.execute(
            """SELECT r.id AS repository_id, r.visibility, u.id AS user_id,
                      u.status, u.approved_by, u.approved_at
               FROM repositories r JOIN monitored_users u ON u.id=r.monitored_user_id
               WHERE r.repo_full_name=?""",
            (repo_full_name,),
        ).fetchone()
        if scope is None:
            raise HTTPException(
                status_code=404, detail="Repository is not in the monitored inventory")
        if str(scope["visibility"]).lower() != "public":
            raise HTTPException(status_code=403, detail="History scanning is restricted to public repositories")
        if scope["status"] != "active" or not scope["approved_by"] or not scope["approved_at"]:
            raise HTTPException(status_code=403, detail="Repository owner is not active and approved")

        # Throttle (2026-12-30 zombie-server hardening). Acquire AFTER scope
        # validation so 404/403 rejections never consume quota. Honest 429
        # with Retry-After at the concurrency cap or the actor's hourly quota.
        try:
            acquire_scan_slot(actor=actor, apply_quota=apply_quota)
            slot_held = True
        except HistoryScanThrottled as exc:
            raise HTTPException(status_code=429, detail=exc.message,
                                headers={"Retry-After": str(exc.retry_after)})

        scan_id = create_scan(conn, str(uuid.uuid4()))
        scanner = HistoryScanner(
            GitHubClient(token=os.getenv("GITHUB_TOKEN", "")),
            rules=_all_rules(),
            allowlist=_load_allowlist_from_data(),
            max_commits=min(int(body.get("max_commits", 50)), 500),
            max_files_per_commit=min(int(body.get("max_files_per_commit", 30)), 100),
            enable_entropy=bool(body.get("enable_entropy", True)),
        )
        result = scanner.scan_repository(
            repo_full_name,
            repository_visibility="public",
            approved=True,
            branch=body.get("branch") or None,
            until=body.get("until") or None,
            since=body.get("since") or None,
        )
        stored = scanner.persist(
            conn,
            result,
            scan_id=scan_id,
            monitored_user_id=int(scope["user_id"]),
            repository_id=int(scope["repository_id"]),
        )
        totals = {"users": 1, "repos": 1, "files": result.files_scanned, "findings": stored}
        complete_scan(conn, scan_id, status="completed", totals=totals)
        _audit(conn, actor, "history_scan", "repository",
               repo_full_name, {"scan_id": scan_id, "commits": result.commits_scanned,
                                "findings": len(result.findings), "stored": stored})
        out = result.to_dict()
        out["scan_id"] = scan_id
        out["stored_findings"] = stored
        out["repository"] = repo_full_name
        return out
    except HTTPException:
        if scan_id is not None:
            complete_scan(conn, scan_id, status="failed",
                          totals={}, error="History scan rejected")
        raise
    except Exception as exc:
        if scan_id is not None:
            complete_scan(conn, scan_id, status="failed", totals={}, error=str(exc)[:500])
        raise
    finally:
        if slot_held:
            release_scan_slot()


def register_operations(app, get_db_connection) -> None:
    """Register enterprise operations routes on the FastAPI app."""
    from fastapi import Depends, HTTPException

    def conn_ops():
        conn = get_db_connection()
        _ensure_schema(conn)
        return conn

    @app.get("/api/repositories")
    async def list_repositories(current_user: dict = Depends(require_viewer)):
        conn = conn_ops()
        try:
            rows = _rows(conn.execute("""
                SELECT r.id, r.repo_full_name, r.html_url, r.default_branch, r.visibility,
                       r.monitored_user_id, u.github_username, u.company_user_id,
                       r.last_scanned_at, r.last_commit_sha, r.created_at, r.updated_at,
                       (SELECT COUNT(*) FROM findings f WHERE f.repository_id = r.id) AS finding_count,
                       (SELECT COUNT(*) FROM findings f WHERE f.repository_id = r.id
                        AND f.status NOT IN ('remediated', 'false_positive', 'accepted_risk')) AS open_finding_count,
                       (SELECT COUNT(*) FROM findings f WHERE f.repository_id = r.id AND f.severity = 'critical') AS critical_count,
                       (SELECT COUNT(*) FROM findings f WHERE f.repository_id = r.id AND f.severity = 'high') AS high_count,
                       (SELECT COUNT(DISTINCT fs.file_path) FROM file_snapshots fs WHERE fs.repository_id = r.id) AS file_count
                FROM repositories r
                LEFT JOIN monitored_users u ON u.id = r.monitored_user_id
                ORDER BY finding_count DESC, r.repo_full_name
            """))
            return {"items": rows, "data": rows, "total": len(rows)}
        finally:
            conn.close()

    @app.get("/api/repositories/{repo_id}")
    async def get_repository(repo_id: int, current_user: dict = Depends(require_viewer)):
        conn = conn_ops()
        try:
            row = conn.execute("""
                SELECT r.id, r.repo_full_name, r.html_url, r.default_branch, r.visibility,
                       r.monitored_user_id, u.github_username, u.company_user_id,
                       r.last_scanned_at, r.last_commit_sha, r.created_at, r.updated_at,
                       (SELECT COUNT(*) FROM findings f WHERE f.repository_id = r.id) AS finding_count,
                       (SELECT COUNT(*) FROM findings f WHERE f.repository_id = r.id
                        AND f.status NOT IN ('remediated', 'false_positive', 'accepted_risk')) AS open_finding_count,
                       (SELECT COUNT(*) FROM findings f WHERE f.repository_id = r.id AND f.severity = 'critical') AS critical_count,
                       (SELECT COUNT(*) FROM findings f WHERE f.repository_id = r.id AND f.severity = 'high') AS high_count
                FROM repositories r
                LEFT JOIN monitored_users u ON u.id = r.monitored_user_id
                WHERE r.id = ?
            """, (repo_id,)).fetchone()
            if row is None:
                raise HTTPException(status_code=404, detail="Repository not found")
            findings = _rows(conn.execute("""
                SELECT f.id, f.severity, f.status, f.rule_id, f.rule_name, f.category,
                       f.file_path, f.file_url, f.risk_score, f.evidence_redacted,
                       f.first_seen_at, f.last_seen_at
                FROM findings f WHERE f.repository_id = ?
                ORDER BY f.first_seen_at DESC LIMIT 200
            """, (repo_id,)))
            scans = _rows(conn.execute("""
                SELECT DISTINCT s.id, s.scan_uuid, s.started_at, s.completed_at, s.status, s.total_findings
                FROM scans s JOIN findings f ON f.scan_id = s.id
                WHERE f.repository_id = ? ORDER BY s.started_at DESC LIMIT 20
            """, (repo_id,)))
            return {"repository": dict(row), "findings": findings, "scans": scans}
        finally:
            conn.close()

    @app.get("/api/scans/{scan_id}")
    async def get_scan_detail(scan_id: str, current_user: dict = Depends(require_viewer)):
        conn = conn_ops()
        try:
            if str(scan_id).isdigit():
                row = conn.execute("SELECT * FROM scans WHERE id = ?", (int(scan_id),)).fetchone()
            else:
                row = conn.execute("SELECT * FROM scans WHERE scan_uuid = ?", (str(scan_id),)).fetchone()
            if row is None:
                raise HTTPException(status_code=404, detail="Scan not found")
            scan = dict(row)
            findings = _rows(conn.execute("""
                SELECT f.id, f.severity, f.status, f.rule_id, f.rule_name, f.category,
                       f.file_path, f.risk_score, f.evidence_redacted, f.first_seen_at,
                       r.repo_full_name, u.github_username
                FROM findings f
                LEFT JOIN repositories r ON r.id = f.repository_id
                LEFT JOIN monitored_users u ON u.id = f.monitored_user_id
                WHERE f.scan_id = ? ORDER BY f.severity, f.first_seen_at DESC LIMIT 500
            """, (scan["id"],)))
            return {"scan": scan, "findings": findings}
        finally:
            conn.close()

    @app.get("/api/incidents")
    async def list_incidents(current_user: dict = Depends(require_viewer)):
        conn = conn_ops()
        try:
            rows = _rows(conn.execute("""
                SELECT c.*,
                    (SELECT COUNT(*) FROM campaign_findings cf WHERE cf.campaign_id = c.id) AS finding_total,
                    (SELECT COUNT(*) FROM campaign_findings cf
                     WHERE cf.campaign_id = c.id AND cf.status IN ('remediated', 'false_positive')) AS closed_total
                FROM security_campaigns c ORDER BY c.created_at DESC
            """))
            return {"items": [_campaign_summary(row) for row in rows]}
        finally:
            conn.close()

    @app.post("/api/incidents")
    async def create_incident(body: dict, current_user: dict = Depends(require_analyst)):
        name = str(body.get("name", "")).strip()
        if not name:
            raise HTTPException(status_code=400, detail="Campaign name is required")
        conn = conn_ops()
        try:
            now = _now()
            severity = body.get("severity") or None
            limit = min(int(body.get("limit", 50)), 200)
            params: list[Any] = []
            where = "status IN ('new', 'triaged', 'notified')"
            if severity:
                where += " AND severity = ?"
                params.append(severity)
            findings = _rows(
                conn.execute(
                    f"SELECT id, finding_fingerprint FROM findings WHERE {where} ORDER BY first_seen_at DESC LIMIT ?",
                    (
                        * params,
                        limit),
                ))
            cursor = conn.cursor()
            cursor.execute("""
                INSERT INTO security_campaigns
                    (campaign_uuid, name, description, owner_team, assignee, priority, sla_days, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                str(uuid.uuid4()), name,
                str(body.get("description", "")),
                str(body.get("owner_team", "IRM Team")),
                str(body.get("assignee", current_user.get("id", "irm-analyst"))),
                str(body.get("priority", "medium")),
                min(int(body.get("sla_days", 7)), 365), now, now,
            ))
            campaign_id = cursor.lastrowid
            for finding in findings:
                cursor.execute(
                    """INSERT OR IGNORE INTO campaign_findings
                       (campaign_id, finding_id, assigned_to, status, added_at)
                       VALUES (?, ?, ?, 'new', ?)""",
                    (campaign_id, finding["id"], current_user.get("id"), now),
                )
            conn.commit()
            _audit(conn, current_user.get("id", "system"), "incident_created", "incident",
                   str(campaign_id), {"name": name, "finding_count": len(findings)})
            return {
                "id": campaign_id,
                "name": name,
                "finding_count": len(findings),
                "status": "created"}
        finally:
            conn.close()

    @app.get("/api/incidents/{campaign_id}")
    async def incident_detail(campaign_id: int, current_user: dict = Depends(require_viewer)):
        conn = conn_ops()
        try:
            campaign = conn.execute(
                """SELECT c.*,
                       (SELECT COUNT(*) FROM campaign_findings cf WHERE cf.campaign_id = c.id) AS finding_total,
                       (SELECT COUNT(*) FROM campaign_findings cf
                        WHERE cf.campaign_id = c.id AND cf.status IN ('remediated', 'false_positive')) AS closed_total
                   FROM security_campaigns c WHERE c.id = ?""",
                (campaign_id,),
            ).fetchone()
            if campaign is None:
                raise HTTPException(status_code=404, detail="Campaign not found")
            findings = _rows(conn.execute("""
                SELECT f.id, f.rule_name, f.severity, f.category, f.file_path, f.file_url,
                       f.evidence_redacted, f.first_seen_at, cf.status, cf.assigned_to
                FROM campaign_findings cf JOIN findings f ON f.id = cf.finding_id
                WHERE cf.campaign_id = ? ORDER BY f.severity DESC, f.first_seen_at DESC
            """, (campaign_id,)))
            return {"campaign": _campaign_summary(campaign), "findings": findings}
        finally:
            conn.close()

    @app.post("/api/incidents/{campaign_id}/assign")
    async def assign_incident(
            campaign_id: int,
            body: dict,
            current_user: dict = Depends(require_analyst)):
        assignee = str(body.get("assignee", "")).strip()
        if not assignee:
            raise HTTPException(status_code=400, detail="assignee is required")
        conn = conn_ops()
        try:
            cursor = conn.cursor()
            cursor.execute(
                "UPDATE security_campaigns SET assignee = ?, updated_at = ? WHERE id = ?",
                (assignee, _now(), campaign_id),
            )
            if cursor.rowcount == 0:
                raise HTTPException(status_code=404, detail="Campaign not found")
            conn.commit()
            _audit(conn, current_user.get("id", "system"), "incident_assigned", "incident",
                   str(campaign_id), {"assignee": assignee})
            return {"status": "ok", "campaign_id": campaign_id, "assignee": assignee}
        finally:
            conn.close()

    @app.post("/api/incidents/{campaign_id}/findings/{finding_id}/status")
    async def update_incident_finding(campaign_id: int, finding_id: int, body: dict,
                                      current_user: dict = Depends(require_analyst)):
        status = str(body.get("status", "triaged"))
        allowed = {"new", "triaged", "notified", "remediated", "false_positive", "reopened"}
        if status not in allowed:
            raise HTTPException(status_code=400, detail="Invalid status")
        conn = conn_ops()
        try:
            now = _now()
            cursor = conn.cursor()
            cursor.execute(
                """UPDATE findings SET status = ?, updated_at = ?,
                       first_triaged_at = CASE
                           WHEN ? IN ('triaged', 'notified') THEN COALESCE(first_triaged_at, ?)
                           ELSE first_triaged_at END,
                       remediated_at = CASE
                           WHEN ? = 'remediated' THEN COALESCE(remediated_at, ?)
                           ELSE remediated_at END
                   WHERE id = ?""",
                (status, now, status, now, status, now, finding_id),
            )
            cursor.execute(
                """UPDATE campaign_findings SET status = ?,
                       remediated_at = CASE
                           WHEN ? IN ('remediated', 'false_positive') THEN COALESCE(remediated_at, ?)
                           ELSE remediated_at END
                   WHERE campaign_id = ? AND finding_id = ?""",
                (status, status, now, campaign_id, finding_id),
            )
            counts = conn.execute("""
                SELECT COUNT(*) AS total,
                       SUM(CASE WHEN status IN ('remediated', 'false_positive') THEN 1 ELSE 0 END) AS closed,
                       SUM(CASE WHEN status IN ('triaged', 'notified') THEN 1 ELSE 0 END) AS active
                FROM campaign_findings WHERE campaign_id = ?
            """, (campaign_id,)).fetchone()
            campaign_status = "complete" if counts["total"] == counts["closed"] else (
                "in_progress" if counts["active"] else "open"
            )
            cursor.execute(
                "UPDATE security_campaigns SET status = ?, updated_at = ?, completed_at = ? WHERE id = ?",
                (campaign_status,
                 now,
                 now if campaign_status == "complete" else None,
                 campaign_id),
            )
            conn.commit()
            _audit(conn, current_user.get("id", "system"), "incident_finding_updated", "finding",
                   str(finding_id), {"campaign_id": campaign_id, "status": status})
            return {"status": "ok", "campaign_status": campaign_status}
        finally:
            conn.close()

    @app.get("/api/sla/report")
    async def sla_report(current_user: dict = Depends(require_viewer)):
        conn = conn_ops()
        try:
            rows = _rows(conn.execute(
                """SELECT finding_fingerprint, severity, status, first_seen_at,
                          exposure_at, detected_at, first_triaged_at, remediated_at
                   FROM findings"""
            ))
            now = datetime.now(timezone.utc)
            tracker = SLA_Tracker(clock=lambda: now)
            tracker.track_findings(rows, now=now)
            report = tracker.get_report(now=now)
            thresholds = tracker.sla_thresholds
            open_breached = sum(
                1 for metric in tracker.findings.values()
                if metric.sla_breached and metric.status not in ("remediated", "false_positive")
            )
            late_remediated = sum(
                1 for metric in tracker.findings.values()
                if metric.sla_breached and metric.status == "remediated"
            )
            return {
                "total_findings": report.total_findings,
                "findings_with_mttd": report.findings_with_mttd,
                "findings_with_mttr": report.findings_with_mttr,
                "findings_sla_evaluated": report.findings_sla_evaluated,
                "average_mttd_hours": report.average_mttd_hours,
                "average_mttr_hours": report.average_mttr_hours,
                "sla_compliance_rate": report.sla_compliance_rate,
                "findings_breached_sla": report.findings_breached_sla,
                "open_findings_breached_sla": open_breached,
                "late_remediated_findings": late_remediated,
                "by_severity": {
                    name: report.findings_by_severity.get(
                        name,
                        0) for name in thresholds},
                "breaches_by_severity": {
                    name: report.sla_breaches_by_severity.get(
                        name,
                        0) for name in thresholds},
                "thresholds_hours": thresholds,
            }
        finally:
            conn.close()

    @app.get("/api/on-call")
    async def oncall_status(current_user: dict = Depends(require_viewer)):
        conn = conn_ops()
        try:
            state = conn.execute("SELECT * FROM oncall_state WHERE id = 1").fetchone()
            members = [m.strip() for m in os.getenv(
                "ONCALL_EMAILS", "irm-team@company.example").split(",") if m.strip()]
            index = int(state["current_index"]) if state else 0
            current = members[index % len(members)] if members else "irm-team@company.example"
            next_member = members[(index + 1) % len(members)] if members else current
            escalations = _rows(conn.execute("""
                SELECT e.*, f.rule_name, f.severity, f.file_path, r.repo_full_name
                FROM escalations e
                JOIN findings f ON f.id = e.finding_id
                JOIN repositories r ON r.id = f.repository_id
                WHERE e.status = 'open' ORDER BY e.created_at DESC LIMIT 50
            """)) if _table_exists(conn, "escalations") else []
            return {
                "current_oncall": current,
                "next_oncall": next_member,
                "members": members,
                "last_rotated_at": state["last_rotated_at"] if state else None,
                "open_escalations": escalations,
            }
        finally:
            conn.close()

    @app.post("/api/on-call/rotate")
    async def rotate_oncall(current_user: dict = Depends(require_analyst)):
        conn = conn_ops()
        try:
            now = _now()
            state = conn.execute("SELECT * FROM oncall_state WHERE id = 1").fetchone()
            next_index = (int(state["current_index"]) + 1) if state else 1
            if state:
                conn.execute(
                    "UPDATE oncall_state SET current_index = ?, last_rotated_at = ? WHERE id = 1", (next_index, now))
            else:
                conn.execute(
                    "INSERT INTO oncall_state (id, current_index, last_rotated_at) VALUES (1, ?, ?)", (next_index, now))
            conn.commit()
            _audit(conn, current_user.get("id", "system"), "oncall_rotated", "oncall", "1")
            return {"status": "ok", "current_index": next_index, "last_rotated_at": now}
        finally:
            conn.close()

    @app.post("/api/findings/{finding_id}/escalate")
    async def escalate_finding(finding_id: int, current_user: dict = Depends(require_analyst)):
        conn = conn_ops()
        try:
            finding = conn.execute("SELECT id FROM findings WHERE id = ?", (finding_id,)).fetchone()
            if not finding:
                raise HTTPException(status_code=404, detail="Finding not found")
            members = [m.strip() for m in os.getenv(
                "ONCALL_EMAILS", "irm-team@company.example").split(",") if m.strip()]
            state = conn.execute("SELECT current_index FROM oncall_state WHERE id = 1").fetchone()
            index = int(state["current_index"]) if state else 0
            target = members[index % len(members)] if members else "irm-team@company.example"
            level = conn.execute(
                "SELECT COALESCE(MAX(level), 0) + 1 AS next_level FROM escalations WHERE finding_id = ?",
                (finding_id,),
            ).fetchone()["next_level"]
            conn.execute(
                """INSERT INTO escalations (finding_id, level, escalated_to, created_at)
                   VALUES (?, ?, ?, ?)""",
                (finding_id, level, target, _now()),
            )
            now = _now()
            conn.execute(
                """UPDATE findings SET status = 'notified', updated_at = ?,
                       first_triaged_at = COALESCE(first_triaged_at, ?)
                   WHERE id = ?""",
                (now, now, finding_id),
            )
            conn.commit()
            _audit(conn, current_user.get("id", "system"), "finding_escalated", "finding",
                   str(finding_id), {"level": level, "escalated_to": target})
            return {"status": "ok", "level": level, "escalated_to": target}
        finally:
            conn.close()

    @app.get("/api/remediation/actions")
    async def remediation_actions(current_user: dict = Depends(require_viewer)):
        conn = conn_ops()
        try:
            actions = _rows(conn.execute("""
                SELECT ra.*, f.rule_name, f.severity, r.repo_full_name, f.file_path
                FROM remediation_actions ra
                JOIN findings f ON f.id = ra.finding_id
                JOIN repositories r ON r.id = f.repository_id
                ORDER BY ra.created_at DESC LIMIT 100
            """))
            # ``data`` mirrors ``items`` so table clients can read either key
            return {"items": actions, "data": actions, "total": len(actions)}
        finally:
            conn.close()

    @app.post("/api/findings/{finding_id}/remediate")
    async def create_remediation_plan(finding_id: int, body: dict | None = None,
                                      current_user: dict = Depends(require_analyst)):
        body = body or {}
        conn = conn_ops()
        try:
            finding = conn.execute(
                """SELECT f.id, r.repo_full_name, f.file_path, f.rule_name
                   FROM findings f JOIN repositories r ON r.id = f.repository_id
                   WHERE f.id = ?""",
                (finding_id,),
            ).fetchone()
            if not finding:
                raise HTTPException(status_code=404, detail="Finding not found")
            target = f"{finding['repo_full_name']}:{finding['file_path']}"
            webhook = os.getenv("REMEDIATION_WEBHOOK_URL", "").strip()
            status = "manual_required"
            detail = "No remediation webhook configured; rotate the credential manually and attach evidence."
            if webhook:
                try:
                    response = requests.post(webhook, json={
                        "action": "remediate", "target": target,
                        "finding_id": finding_id, "requested_by": current_user.get("id"),
                        "notes": body.get("notes", ""),
                    }, timeout=8)
                    if response.ok:
                        status = "requested"
                        detail = f"Remediation request accepted by webhook (HTTP {
                            response.status_code})."
                    else:
                        detail = f"Remediation webhook returned HTTP {
                            response.status_code}; manual action required."
                except requests.RequestException as exc:
                    detail = f"Remediation webhook failed: {exc}; manual action required."
            conn.execute(
                """INSERT INTO remediation_actions
                   (finding_id, action, target, status, detail, actor, created_at)
                   VALUES (?, 'remediation_plan', ?, ?, ?, ?, ?)""",
                (finding_id, target, status, detail, current_user.get("id", "system"), _now()),
            )
            conn.commit()
            _audit(conn, current_user.get("id", "system"), "remediation_plan_created", "finding",
                   str(finding_id), {"status": status, "target": target})
            return {"status": status, "detail": detail}
        finally:
            conn.close()

    @app.get("/api/integrations/status")
    async def integration_status(current_user: dict = Depends(require_analyst)):
        # Integration status echoes SMTP host / alert recipients - analyst+
        # (review item H18).
        def configured(value): return bool(os.getenv(value, "").strip())
        return {
            "email": {"configured": configured("SMTP_HOST"), "host": os.getenv("SMTP_HOST", ""), "recipient": os.getenv("IRM_EMAIL_TO", "")},
            "slack": {"configured": configured("SLACK_WEBHOOK_URL")},
            "teams": {"configured": configured("TEAMS_WEBHOOK_URL")},
            "siem": {"configured": configured("SIEM_ENDPOINT"), "type": os.getenv("SIEM_TYPE", "generic")},
            "jira": {"configured": configured("JIRA_URL") and configured("JIRA_API_TOKEN")},
            "servicenow": {"configured": configured("SERVICENOW_URL") and configured("SERVICENOW_PASSWORD")},
            "github": {"configured": configured("GITHUB_TOKEN")},
            "github_webhook": {"configured": configured("GITHUB_WEBHOOK_SECRET"), "endpoint": "/api/webhooks/github"},
            "misp": {"configured": configured("MISP_URL") and configured("MISP_API_KEY")},
            "remediation_webhook": {"configured": configured("REMEDIATION_WEBHOOK_URL")},
            "pagerduty": {
                "configured": bool(os.getenv("PAGERDUTY_ROUTING_KEY", "").strip() or
                                   (os.getenv("PAGERDUTY_API_TOKEN", "").strip() and os.getenv("PAGERDUTY_SERVICE_ID", "").strip())),
                "mode": "events_v2" if os.getenv("PAGERDUTY_ROUTING_KEY", "").strip() else (
                    "rest_v2" if os.getenv("PAGERDUTY_API_TOKEN", "").strip() and os.getenv("PAGERDUTY_SERVICE_ID", "").strip() else "not_configured"),
            },
            "github_app": {
                "configured": bool(os.getenv("GITHUB_APP_ID", "").strip() and
                                   (os.getenv("GITHUB_APP_PRIVATE_KEY", "").strip() or os.getenv("GITHUB_APP_PRIVATE_KEY_PATH", "").strip())),
                "installation_id": os.getenv("GITHUB_APP_INSTALLATION_ID", "").strip() or None,
            },
        }

    @app.post("/api/integrations/test")
    async def test_integrations_bulk(body: dict | None = None,
                                     current_user: dict = Depends(require_analyst)):
        """Test one channel or all supported notification integrations."""
        body = body or {}
        channel = str(body.get("channel") or body.get("name") or "all").strip().lower()
        supported = ["email", "slack", "teams", "siem", "jira", "servicenow", "remediation_webhook", "pagerduty", "github_app"]
        targets = supported if channel == "all" else [channel]
        if channel != "all" and channel not in supported:
            raise HTTPException(status_code=400, detail="Unknown integration")
        results: dict[str, Any] = {}
        for name in targets:
            try:
                results[name] = await test_integration(name, current_user)
            except HTTPException as exc:
                results[name] = {"status": "error", "message": str(exc.detail)}
        configured = sum(
            1 for result in results.values()
            if result.get("status") in {"ok", "sent"}
        )
        return {
            "status": "ok",
            "channel": channel,
            "results": results,
            "tested": len(results),
            "successful": configured,
            "message": f"Tested {len(results)} integration(s); {configured} responded successfully",
        }

    @app.post("/api/integrations/{name}/test")
    async def test_integration(name: str, current_user: dict = Depends(require_analyst)):
        endpoints = {
            "slack": os.getenv("SLACK_WEBHOOK_URL", ""),
            "teams": os.getenv("TEAMS_WEBHOOK_URL", ""),
            "siem": os.getenv("SIEM_ENDPOINT", ""),
            "remediation_webhook": os.getenv("REMEDIATION_WEBHOOK_URL", ""),
        }
        if name == "email":
            conn = conn_ops()
            try:
                _audit(conn, current_user.get("id", "system"), "integration_test",
                       "integration", name, {"configured": bool(os.getenv("SMTP_HOST"))})
                return {
                    "status": "ok",
                    "message": "SMTP configuration test event logged; no email sent by the test endpoint."}
            finally:
                conn.close()
        if name in {"jira", "servicenow"}:
            configured = {
                "jira": bool(
                    os.getenv("JIRA_URL") and os.getenv("JIRA_USER") and os.getenv("JIRA_API_TOKEN") and os.getenv("JIRA_PROJECT_KEY")),
                "servicenow": bool(
                    os.getenv("SERVICENOW_URL") and os.getenv("SERVICENOW_USER") and os.getenv("SERVICENOW_PASSWORD")),
            }[name]
            conn = conn_ops()
            try:
                _audit(conn, current_user.get("id", "system"), "integration_test",
                       "integration", name, {"configured": configured, "mode": "native_api"})
                return {
                    "status": "ok" if configured else "not_configured",
                    "message": f"{name} native API credentials {
                        'configured' if configured else 'not configured'}"}
            finally:
                conn.close()
        if name == "pagerduty":
            routing_key = os.getenv("PAGERDUTY_ROUTING_KEY", "").strip()
            if not routing_key:
                return {"status": "not_configured",
                        "message": "PagerDuty Events API routing key is not configured (set PAGERDUTY_ROUTING_KEY)"}
            import uuid as _uuid
            payload = {
                "routing_key": routing_key,
                "event_action": "trigger",
                "dedup_key": f"gitshield-test-{_uuid.uuid4().hex[:10]}",
                "payload": {
                    "summary": "GitShield PagerDuty integration test",
                    "source": "gitshield",
                    "severity": "info",
                    "timestamp": _now(),
                    "custom_details": {"actor": current_user.get("id"), "event": "integration_test"},
                },
            }
            try:
                response = requests.post("https://events.pagerduty.com/v2/enqueue", json=payload, timeout=8)
                result = {"status": "sent" if response.ok else "failed", "http_status": response.status_code}
            except requests.RequestException as exc:
                result = {"status": "failed", "error": str(exc)}
            conn = conn_ops()
            try:
                _audit(conn, current_user.get("id", "system"), "integration_test", "integration", "pagerduty", result)
            finally:
                conn.close()
            return result
        if name == "github_app":
            app_id = os.getenv("GITHUB_APP_ID", "").strip()
            key_present = bool(os.getenv("GITHUB_APP_PRIVATE_KEY", "").strip() or os.getenv("GITHUB_APP_PRIVATE_KEY_PATH", "").strip())
            try:
                import jwt as _jwt  # noqa: F401
                jwt_ok = True
            except ImportError:
                jwt_ok = False
            configured = bool(app_id and key_present)
            return {
                "status": "ok" if (configured and jwt_ok) else ("not_configured" if not configured else "dependency_missing"),
                "message": (
                    "GitHub App credentials configured; JWT signing dependency available (PyJWT)." if configured and jwt_ok
                    else ("GitHub App is missing GITHUB_APP_ID or a private key" if not configured
                          else "GitHub App credentials configured but the GitHub App client dependency is unavailable")
                ),
                "configured": configured,
                "jwt_available": jwt_ok,
            }
        if name not in endpoints:
            raise HTTPException(status_code=400, detail="Unknown integration")
        url = endpoints[name]
        conn = conn_ops()
        try:
            if not url:
                _audit(conn, current_user.get("id", "system"), "integration_test_skipped",
                       "integration", name, {"reason": "not_configured"})
                return {"status": "not_configured", "message": f"{name} webhook is not configured"}
            try:
                response = requests.post(url, json={
                    "source": "gitshield", "event": "integration_test",
                    "actor": current_user.get("id"), "timestamp": _now(),
                }, timeout=8)
                result = {"status": "sent" if response.ok else "failed",
                          "http_status": response.status_code}
            except requests.RequestException as exc:
                result = {"status": "failed", "error": str(exc)}
            _audit(conn, current_user.get("id", "system"),
                   "integration_test", "integration", name, result)
            return result
        finally:
            conn.close()

    @app.post("/api/integrations/{name}/ticket")
    async def create_ticket(name: str, body: dict, current_user: dict = Depends(require_analyst)):
        """Create a ticket in Jira/ServiceNow (native API when configured)."""
        if name not in {"jira", "servicenow"}:
            raise HTTPException(status_code=400, detail="Only jira or servicenow supported")
        finding_id = body.get("finding_id")
        title = str(body.get("title") or f"GitShield finding {finding_id or ''}").strip()
        description = str(body.get("description")
                          or "GitShield security finding requires triage/remediation.").strip()
        conn = conn_ops()
        try:
            if finding_id:
                row = conn.execute("""
                    SELECT f.id, f.rule_name, f.severity, f.file_path, r.repo_full_name, u.github_username
                    FROM findings f
                    LEFT JOIN repositories r ON r.id = f.repository_id
                    LEFT JOIN monitored_users u ON u.id = f.monitored_user_id
                    WHERE f.id=?
                """, (finding_id,)).fetchone()
                if row:
                    title = str(
                        body.get("title") or f"[GitShield] {
                            row['severity']} {
                            row['rule_name']} in {
                            row['repo_full_name']}").strip()
                    description = str(
                        body.get("description") or (
                            f"Finding ID: {
                                row['id']}\nRule: {
                                row['rule_name']}\nSeverity: {
                                row['severity']}\n" f"Repository: {
                                row['repo_full_name']}\nFile: {
                                row['file_path']}\nUser: {
                                row['github_username']}\n" f"Action: investigate and remediate exposed data.")).strip()

            if name == "jira":
                base = os.getenv("JIRA_URL", "").rstrip("/")
                user = os.getenv("JIRA_USER", "")
                token = os.getenv("JIRA_API_TOKEN", "")
                project = os.getenv("JIRA_PROJECT_KEY", "")
                if not (base and user and token and project):
                    return {
                        "status": "not_configured",
                        "message": "Jira native API not configured (set JIRA_URL, JIRA_USER, JIRA_API_TOKEN, JIRA_PROJECT_KEY)"}
                payload = {"fields": {"project": {"key": project},
                                      "summary": title[:255],
                                      "description": description,
                                      "issuetype": {"name": os.getenv("JIRA_ISSUE_TYPE",
                                                                      "Task")}}}
                resp = requests.post(f"{base}/rest/api/2/issue",
                                     json=payload, auth=(user, token), timeout=10)  # type: ignore[arg-type]
                result = {"status": "created" if resp.ok else "failed",
                          "http_status": resp.status_code}
                if resp.ok:
                    data = resp.json()
                    key = data.get("key")
                    result["ticket_key"] = str(key) if key is not None else ""  # type: ignore[assignment]
                    result["ticket_url"] = (f"{base}/browse/{key}"
                                            if key else None)  # type: ignore[assignment]
                else:
                    result["detail"] = resp.text[:300]
            else:
                base = os.getenv("SERVICENOW_URL", "").rstrip("/")
                user = os.getenv("SERVICENOW_USER", "")
                password = os.getenv("SERVICENOW_PASSWORD", "")
                if not (base and user and password):
                    return {
                        "status": "not_configured",
                        "message": "ServiceNow native API not configured (set SERVICENOW_URL, SERVICENOW_USER, SERVICENOW_PASSWORD)"}
                sn_payload: dict[str, Any] = {"short_description": title[:160], "description": description,
                                              "category": "Security", "subcategory": "Data Exposure"}
                sn_resp = requests.post(
                    f"{base}/api/now/table/incident",
                    json=sn_payload,  # type: ignore[arg-type]
                    auth=(
                        user,
                        password),
                    headers={
                        "Accept": "application/json"},
                    timeout=10)
                sn_result: dict[str, Any] = {"status": "created" if sn_resp.ok else "failed",
                                             "http_status": sn_resp.status_code}
                if sn_resp.ok:
                    data = sn_resp.json().get("result", {})
                    sys_id = data.get("sys_id")
                    num = data.get("number")
                    sn_result["ticket_key"] = str(num) if num is not None else (str(sys_id) if sys_id is not None else "")  # type: ignore[assignment]
                    sn_result["ticket_url"] = (f"{base}/nav_to.do?uri=incident.do?sys_id={sys_id}"
                                               if sys_id else None)  # type: ignore[assignment]
                else:
                    sn_result["detail"] = sn_resp.text[:300]
            _audit(conn, current_user.get("id", "system"), "ticket_create",
                   "integration", name, sn_result | {"finding_id": finding_id})
            return sn_result
        except requests.RequestException as exc:
            err = {"status": "failed", "error": str(exc)}
            _audit(conn, current_user.get("id", "system"), "ticket_create_failed",
                   "integration", name, err | {"finding_id": finding_id})
            return err
        finally:
            conn.close()

    @app.get("/api/detection/rules")
    async def detection_rules(current_user: dict = Depends(require_analyst)):
        # Detection patterns aid evasion if disclosed broadly - analyst+.
        return {"items": _all_rules(), "custom_rules_count": len(_custom_rules())}

    @app.get("/api/post-incident-reviews")
    async def list_post_incident_reviews(current_user: dict = Depends(require_viewer)):
        conn = conn_ops()
        try:
            rows = _rows(conn.execute(
                "SELECT * FROM post_incident_reviews ORDER BY created_at DESC LIMIT 100"))
            return {"items": rows}
        finally:
            conn.close()

    @app.post("/api/post-incident-reviews")
    async def create_post_incident_review(body: dict,
                                          current_user: dict = Depends(require_analyst)):
        title = str(body.get("incident_title") or "").strip()
        if not title:
            raise HTTPException(status_code=400, detail="incident_title is required")
        conn = conn_ops()
        try:
            review_id = uuid.uuid4().hex[:16]
            now = _now()
            conn.execute(
                """INSERT INTO post_incident_reviews
                   (review_id, finding_id, incident_title, severity, root_cause, lessons_learned, preventive_actions, status, created_by, created_at, updated_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (review_id, body.get("finding_id"), title, str(body.get("severity") or "high"),
                 str(body.get("root_cause") or ""), str(body.get("lessons_learned") or ""),
                 str(body.get("preventive_actions") or ""), str(body.get("status") or "open"),
                 current_user.get("id", "system"), now, now),
            )
            conn.commit()
            _audit(conn, current_user.get("id", "system"), "post_incident_review_created",
                   "post_incident_review", review_id, {"title": title})
            return {"status": "ok", "review_id": review_id}
        finally:
            conn.close()

    @app.post("/api/push-protection/scan")
    async def push_protection_scan(body: dict, current_user: dict = Depends(require_analyst)):
        content = str(body.get("content") or "")
        file_path = str(body.get("file_path") or "sample.txt")
        if not content.strip():
            raise HTTPException(status_code=400, detail="content is required")
        findings = detect_text(content[:200000], file_path,
                               _all_rules(), _load_allowlist_from_data())
        blocked = any(f.get("severity") in {"critical", "high"} for f in findings)
        return {"allowed": not blocked, "blocked": blocked, "findings": findings[:100], "message": (
            "Push blocked: critical/high secrets detected" if blocked else "Push allowed: no blocking secrets detected")}

    def _activity_risk(event_type: str, repo: str | None, message: str
                       | None, payload: dict) -> tuple[str, str]:
        reasons = []
        level = "low"
        et = (event_type or "").upper()
        if et == "PUBLICEVENT":
            level = "high"
            reasons.append("repository made public")
        if et == "FORKEVENT":
            level = "high"
            reasons.append("repository forked (possible exfil path)")
        if et == "DELETEEVENT":
            level = "medium"
            reasons.append("deletion event")
        if et == "PUSHEVENT":
            level = "medium"
            reasons.append("push/upload activity")
            commits = payload.get("commits") or []
            if len(commits) >= 5:
                level = "high"
                reasons.append("large push batch")
        text = f"{repo or ''} {message or ''}".lower()
        for kw in [
            "secret",
            "token",
            "password",
            "key",
            "prod",
            "backup",
            "dump",
            "customer",
            "confidential",
                "internal"]:
            if kw in text:
                level = "high"
                reasons.append(f"keyword:{kw}")
        if et == "MEMBEREVENT":
            level = "medium" if level == "low" else level
            reasons.append("member/collaborator change")
        return level, ", ".join(dict.fromkeys(reasons))

    def _notify_activity(
            conn,
            actor: str,
            username: str,
            event_type: str,
            repo: str | None,
            message: str | None,
            risk_level: str,
            reasons: str,
            event_time: str | None):
        # For personal-repo monitoring, notify on key repo actions
        # (push/delete/create/fork/public/member) when channels are configured.
        noteworthy = event_type in {
            "PublicEvent",
            "ForkEvent",
            "DeleteEvent",
            "PushEvent",
            "CreateEvent",
            "MemberEvent",
            "PullRequestEvent",
            "IssuesEvent"}
        if risk_level not in {"medium", "high", "critical"} and not noteworthy:
            return {"sent": False, "reason": "not_noteworthy"}
        try:
            from ..main import load_config
            from ..scanner.notifier import Notifier
            config = load_config(os.getenv("GITSHIELD_CONFIG", str(
                BASE_DIR / "src" / "config.example.yaml")))
            notifier = Notifier(config)
            payload = {
                "rule_name": "Monitored GitHub Activity",
                "category": "user-activity",
                "severity": "high" if risk_level in {
                    "high",
                    "critical"} else "medium",
                "company_user_id": username,
                "github_user": username,
                "repository": repo or "",
                "file_path": event_type,
                "file_url": f"https://github.com/{username}",
                "commit_sha": "",
                "file_hash_sha256": "",
                "evidence_redacted": (
                    message or event_type)[
                    :300],
                "recommended_action": f"Review public GitHub activity. Risk={risk_level}. Reasons={
                    reasons or 'n/a'}",
                "event_type": event_type,
                "event_time": event_time or _now(),
            }
            results = notifier.send(payload)
            ok = any(r.get("status") == "sent" for r in results)
            try:
                conn.execute(
                    """INSERT INTO activity_alerts (event_time, github_username, event_type, risk_level, reasons, payload_json, status, error)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?)""", (_now(), username, event_type, risk_level, reasons, json.dumps(
                        payload | {
                            "results": results}, ensure_ascii=False)[
                        :20000], "sent" if ok else "failed", None if ok else json.dumps(results)[
                        :500]))
            except Exception:
                pass
            return {"sent": ok, "results": results}
        except Exception as e:
            return {"sent": False, "error": str(e)}

    @app.post("/api/activity/collect")
    async def collect_user_activity(body: dict, current_user: dict = Depends(require_analyst)):
        """Collect PUBLIC GitHub activity/events for an approved monitored user and alert on risky events."""
        username = str(body.get("github_username") or "").strip().lower()
        if not username:
            raise HTTPException(status_code=400, detail="github_username is required")
        # Review item H19: enforce the consent model the docstring promises.
        # Previously ANY analyst could track ANY GitHub username - only
        # approved, active monitored users may be collected.
        _conn_check = conn_ops()
        try:
            _approved = _conn_check.execute(
                """SELECT 1 FROM monitored_users
                   WHERE lower(github_username) = ?
                     AND lower(COALESCE(status, '')) IN ('active', 'approved')
                   LIMIT 1""",
                (username,),
            ).fetchone()
        finally:
            _conn_check.close()
        if not _approved:
            raise HTTPException(
                status_code=403,
                detail=(
                    f"'{username}' is not an approved active monitored user - "
                    "add and approve them under Users before collecting activity"
                ),
            )
        token = os.getenv("GITHUB_TOKEN") or os.getenv("GITHUB_API_TOKEN") or ""
        from ..scanner.github_client import GitHubClient
        client = GitHubClient(token=token or None)
        try:
            profile = client.get_user_profile(username)
            events = client.list_public_events(username, limit=100)
        except Exception as e:
            raise HTTPException(status_code=502, detail=f"GitHub fetch failed: {e}")

        conn = conn_ops()
        try:
            inserted = 0
            notified = 0
            for ev in events:
                raw_id = str(ev.get("id") or "")
                et = str(ev.get("type") or "unknown")
                repo = ((ev.get("repo") or {}) or {}).get("name")
                payload = ev.get("payload") or {}
                ref = payload.get("ref") or payload.get("master_branch")
                msg = ""
                if et == "PushEvent":
                    commits = payload.get("commits") or []
                    if commits:
                        msg = str(commits[-1].get("message") or "")[:300]
                    msg = msg or f"Push ({payload.get('size', 0)} commit(s))"
                elif et == "CreateEvent":
                    msg = f"Create {
                        payload.get(
                            'ref_type',
                            'item')} {
                        payload.get(
                            'ref',
                            '')}".strip()
                elif et == "DeleteEvent":
                    msg = f"Delete {
                        payload.get(
                            'ref_type',
                            'item')} {
                        payload.get(
                            'ref',
                            '')}".strip()
                elif et == "ForkEvent":
                    forkee = (payload.get("forkee") or {}).get("full_name")
                    msg = f"Forked to {forkee}" if forkee else "Repository forked"
                elif et == "PublicEvent":
                    msg = "Repository made public"
                elif et == "PullRequestEvent":
                    msg = f"Pull request {payload.get('action', 'updated')}"
                elif et == "IssuesEvent":
                    msg = f"Issue {payload.get('action', 'updated')}"
                elif et == "MemberEvent":
                    msg = f"Member {payload.get('action', 'updated')}"
                else:
                    msg = et
                event_time = ev.get("created_at")
                risk_level, reasons = _activity_risk(et, repo, msg, payload)
                cur = conn.execute(
                    """INSERT OR IGNORE INTO monitored_user_activity
                       (github_username,event_type,repo_full_name,ref_name,message,event_time,public_payload_json,raw_event_id,created_at,risk_level,risk_reasons)
                       VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
                    (username,
                     et,
                     repo,
                     ref,
                     msg,
                     event_time,
                     json.dumps(
                         payload,
                         ensure_ascii=False)[
                         :20000],
                        raw_id or None,
                        _now(),
                        risk_level,
                        reasons))
                if cur.rowcount and raw_id:
                    inserted += 1
                    notify_res = _notify_activity(conn, current_user.get(
                        "id", "system"), username, et, repo, msg, risk_level, reasons, event_time)
                    if notify_res.get("sent"):
                        notified += 1
                        conn.execute(
                            "UPDATE monitored_user_activity SET notified_at=? WHERE raw_event_id=?", (_now(), raw_id))
            conn.commit()
            row = conn.execute(
                "SELECT COUNT(*) c FROM monitored_user_activity WHERE github_username=?", (username,)).fetchone()
            total = int(row["c"]) if row else 0
            _audit(conn, current_user.get("id", "system"), "user_activity_collected", "monitored_user", username, {
                   "events_fetched": len(events), "stored_total": total, "inserted": inserted, "notified": notified})
            return {
                "status": "ok",
                "github_username": username,
                "profile": profile,
                "events_fetched": len(events),
                "inserted": inserted,
                "notified": notified,
                "stored_total": total}
        finally:
            conn.close()

    @app.get("/api/activity")
    async def list_user_activity(
            github_username: str = "",
            limit: int = 100,
            current_user: dict = Depends(require_viewer)):
        conn = conn_ops()
        try:
            limit = max(1, min(int(limit), 500))
            if github_username:
                rows = _rows(
                    conn.execute(
                        "SELECT * FROM monitored_user_activity WHERE github_username=? ORDER BY COALESCE(event_time, created_at) DESC LIMIT ?",
                        (github_username.lower().strip(),
                         limit)))
            else:
                rows = _rows(
                    conn.execute(
                        "SELECT * FROM monitored_user_activity ORDER BY COALESCE(event_time, created_at) DESC LIMIT ?",
                        (limit,
                         )))
            return {"items": rows, "count": len(rows)}
        finally:
            conn.close()

    @app.get("/api/activity/events")
    async def list_user_activity_events(
            github_username: str = "",
            limit: int = 100,
            current_user: dict = Depends(require_viewer)):
        """Alias of /api/activity used by the static dashboard."""
        return await list_user_activity(github_username, limit, current_user)

    @app.post("/api/integrations/test-notification")
    async def send_test_notification(
            body: dict | None = None,
            current_user: dict = Depends(require_analyst)):
        """Send a real test notification through configured channels (Email/Teams/Slack/webhook)."""
        body = body or {}
        username = str(body.get("github_username") or "test-user").strip() or "test-user"
        repo = str(body.get("repository") or "bhabex0/GitShield").strip()
        event_type = str(body.get("event_type") or "TestNotification").strip()
        message = str(body.get("message")
                      or "GitShield test notification requested by analyst.").strip()
        severity = str(body.get("severity") or "medium").lower()
        if severity not in {"low", "medium", "high", "critical"}:
            severity = "medium"
        try:
            from ..main import load_config
            from ..scanner.notifier import Notifier
            config = load_config(os.getenv("GITSHIELD_CONFIG", str(
                BASE_DIR / "src" / "config.example.yaml")))
            notifier = Notifier(config)
            payload = {
                "rule_name": "GitShield Test Notification",
                "category": "test-notification",
                "severity": severity,
                "company_user_id": username,
                "github_user": username,
                "repository": repo,
                "file_path": event_type,
                "file_url": f"https://github.com/{repo}" if "/" in repo else f"https://github.com/{username}",
                "commit_sha": "",
                "file_hash_sha256": "",
                "evidence_redacted": message[:500],
                "recommended_action": "No action needed. Confirm delivery channel received this test alert.",
                "event_type": event_type,
                "event_time": _now(),
            }
            results = notifier.send(payload)
            ok = any(r.get("status") == "sent" for r in results)
            conn = conn_ops()
            try:
                _audit(conn, current_user.get("id", "system"), "test_notification_sent", "notification", username, {
                       "repository": repo, "event_type": event_type, "severity": severity, "sent": ok, "results": results})
                conn.execute(
                    """INSERT INTO activity_alerts (event_time,github_username,event_type,repo_full_name,risk_level,reasons,status,channels_json,error,created_at)
                       VALUES (?,?,?,?,?,?,?,?,?,?)""",
                    (_now(),
                     username.lower(),
                        event_type,
                        repo,
                        severity,
                        "manual_test",
                        "sent" if ok else "failed",
                        json.dumps(results),
                        None if ok else json.dumps(results)[
                        :1000],
                        _now()))
                conn.commit()
            finally:
                conn.close()
            return {
                "status": "ok" if ok else "failed",
                "sent": ok,
                "results": results,
                "payload_preview": payload}
        except Exception as e:
            return {"status": "error", "sent": False, "error": str(e)}

    @app.get("/api/activity/analytics")
    async def activity_analytics(days: int = 30, current_user: dict = Depends(require_viewer)):
        """Risk analytics for monitored user activity (enterprise SOC view)."""
        conn = conn_ops()
        try:
            days = max(1, min(int(days), 365))
            since = f"-{days} days"
            rows = _rows(conn.execute("""
                SELECT github_username,
                       COUNT(*) AS total_events,
                       SUM(CASE WHEN risk_level='high' OR risk_level='critical' THEN 1 ELSE 0 END) AS high_risk_events,
                       SUM(CASE WHEN notified_at IS NOT NULL AND notified_at != '' THEN 1 ELSE 0 END) AS notified_events,
                       MAX(COALESCE(event_time, created_at)) AS last_event_at
                FROM monitored_user_activity
                WHERE datetime(COALESCE(event_time, created_at)) >= datetime('now', ?)
                GROUP BY github_username
                ORDER BY high_risk_events DESC, total_events DESC
                LIMIT 200
            """, (since,)))
            by_type = _rows(conn.execute("""
                SELECT event_type, COUNT(*) AS count,
                       SUM(CASE WHEN risk_level='high' OR risk_level='critical' THEN 1 ELSE 0 END) AS high_risk
                FROM monitored_user_activity
                WHERE datetime(COALESCE(event_time, created_at)) >= datetime('now', ?)
                GROUP BY event_type ORDER BY count DESC LIMIT 50
            """, (since,)))
            totals = conn.execute("""
                SELECT COUNT(*) AS total,
                       SUM(CASE WHEN risk_level='high' OR risk_level='critical' THEN 1 ELSE 0 END) AS high_risk,
                       SUM(CASE WHEN notified_at IS NOT NULL AND notified_at != '' THEN 1 ELSE 0 END) AS notified
                FROM monitored_user_activity
                WHERE datetime(COALESCE(event_time, created_at)) >= datetime('now', ?)
            """, (since,)).fetchone()
            return {
                "window_days": days,
                "totals": {
                    "total_events": totals[0] or 0,
                    "high_risk_events": totals[1] or 0,
                    "notified_events": totals[2] or 0},
                "by_user": rows,
                "by_event_type": by_type,
            }
        finally:
            conn.close()

    @app.post("/api/webhooks/test-github-event")
    async def simulate_github_event(
            body: dict | None = None,
            current_user: dict = Depends(require_analyst)):
        """Safe local simulation of a GitHub webhook event (no real GitHub action performed)."""
        body = body or {}
        event = str(body.get("event") or "push").strip().lower()
        username = str(body.get("github_username") or "test-user").strip().lower()
        repo = str(body.get("repository") or "bhabex0/GitShield").strip()
        delivery = str(body.get("delivery_id") or f"sim-{uuid.uuid4()}")
        mapping: dict[str, dict[str, Any]] = {
            "push": {
                "commits": [
                    {
                        "message": body.get("message") or "test commit"}],
                "ref": body.get("ref") or "refs/heads/main",
                "size": 1},
            "delete": {
                "ref_type": body.get("ref_type") or "branch",
                "ref": body.get("ref") or "test-branch"},
            "create": {
                "ref_type": body.get("ref_type") or "branch",
                "ref": body.get("ref") or "test-branch"},
            "fork": {
                "forkee": {
                    "full_name": body.get("forkee") or f"{username}/forked-repo"}},
            "public": {},
            "repository": {
                "action": body.get("action") or "renamed"},
            "member": {
                "action": "added",
                "member": {
                    "login": body.get("member") or "new-collaborator"}},
            "pull_request": {
                "action": "opened"},
        }
        payload = {"repository": {"full_name": repo, "html_url": f"https://github.com/{repo}"},
                   "sender": {"login": username}, **mapping.get(event, {})}
        # Reuse webhook logic by calling internal handler through FastAPI
        # TestClient-like path is not available here; store directly.
        et_map = {
            "push": "PushEvent",
            "delete": "DeleteEvent",
            "create": "CreateEvent",
            "fork": "ForkEvent",
            "public": "PublicEvent",
            "repository": "RepositoryEvent",
            "member": "MemberEvent",
            "pull_request": "PullRequestEvent",
            "issues": "IssuesEvent"}
        et = et_map.get(event, event)
        msg = body.get("message") or {
            "push": "Test push event",
            "delete": "Delete branch test-branch",
            "create": "Create branch test-branch",
            "fork": f"Forked to {
                payload.get(
                    'forkee',
                    {}).get(
                    'full_name',
                    'unknown')}",
            "public": "Repository made public",
            "repository": f"Repository {
                payload.get(
                    'action',
                    'updated')}",
            "member": "Member added: new-collaborator",
            "pull_request": "Pull request opened"}.get(
            event,
            f"{event} event")
        ref = payload.get("ref")
        risk_level, reasons = _activity_risk(et, repo, msg, payload)
        conn = conn_ops()
        try:
            conn.execute(
                """INSERT OR IGNORE INTO monitored_user_activity
                   (github_username,event_type,repo_full_name,ref_name,message,event_time,public_payload_json,raw_event_id,created_at,risk_level,risk_reasons)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
                (username, et, repo, ref, str(msg)[:500], _now(), json.dumps(
                    payload, ensure_ascii=False)[:20000], delivery, _now(), risk_level, reasons)
            )
            notify_res = _notify_activity(conn, current_user.get(
                "id", "system"), username, et, repo, str(msg), risk_level, reasons, _now())
            if notify_res.get("sent"):
                conn.execute(
                    "UPDATE monitored_user_activity SET notified_at=? WHERE raw_event_id=?", (_now(), delivery))
            conn.commit()
            _audit(conn, current_user.get("id", "system"), "github_event_simulated", "repository", repo, {
                   "event": event, "risk": risk_level, "notified": bool(notify_res.get("sent"))})
            return {
                "status": "ok",
                "simulated": True,
                "event": event,
                "risk_level": risk_level,
                "notified": bool(
                    notify_res.get("sent")),
                "notification": notify_res}
        finally:
            conn.close()

    @app.post("/api/simulate-github-event")
    async def simulate_github_event_alias(
            body: dict | None = None,
            current_user: dict = Depends(require_analyst)):
        """Alias used by the dashboard; maps event_type/repo to the webhook simulator."""
        body = body or {}
        mapped = dict(body)
        if "event" not in mapped:
            mapped["event"] = mapped.get("event_type") or "push"
        if "repository" not in mapped and mapped.get("repo"):
            mapped["repository"] = mapped.get("repo")
        if "github_username" not in mapped:
            mapped["github_username"] = mapped.get("username") or "test-user"
        return await simulate_github_event(mapped, current_user)

    @app.get("/api/osint/profile")
    async def osint_public_profile(
            github_username: str,
            current_user: dict = Depends(require_viewer)):
        """Public-only profile enrichment from GitHub (no deanonymization / no private IP)."""
        username = (github_username or "").strip().lower()
        if not username:
            raise HTTPException(status_code=400, detail="github_username is required")
        from ..scanner.github_client import GitHubClient
        client = GitHubClient(token=os.getenv("GITHUB_TOKEN") or None)
        try:
            profile = client.get_user_profile(username)
        except Exception as e:
            raise HTTPException(status_code=502, detail=f"GitHub fetch failed: {e}")
        name = profile.get("name") or username
        pivots = {
            "github": profile.get("html_url"),
            "linkedin_search_url": f"https://www.linkedin.com/search/results/all/?keywords={requests.utils.quote(str(name))}",
            "x_search_url": f"https://x.com/search?q={requests.utils.quote(str(name))}",
            "google_search_url": f"https://www.google.com/search?q={requests.utils.quote(str(name) + ' ' + username + ' GitHub')}",
        }
        return {
            "profile": profile,
            "public_pivots": pivots,
            "note": "Public OSINT pivots only. Analyst review required. No VPN bypass/private-IP deanonymization."}

    @app.get("/api/osint/profile/{username}")
    async def osint_public_profile_path(username: str, current_user: dict = Depends(require_viewer)):
        """Path-param alias for /api/osint/profile?github_username=..."""
        return await osint_public_profile(username, current_user)

    @app.post("/api/osint/leads")
    async def create_osint_lead(body: dict, current_user: dict = Depends(require_analyst)):
        username = str(body.get("github_username") or "").strip().lower()
        source = str(body.get("source") or "").strip()
        if not username or not source:
            raise HTTPException(status_code=400, detail="github_username and source are required")
        conn = conn_ops()
        try:
            conn.execute(
                """INSERT INTO osint_leads (github_username,source,profile_url,display_name,location,confidence,notes,created_by,created_at)
                   VALUES (?,?,?,?,?,?,?,?,?)""", (username, source, str(
                    body.get("profile_url") or ""), str(
                    body.get("display_name") or ""), str(
                    body.get("location") or ""), str(
                    body.get("confidence") or "low"), str(
                        body.get("notes") or ""), current_user.get(
                            "id", "system"), _now()))
            conn.commit()
            _audit(conn, current_user.get("id", "system"), "osint_lead_added", "monitored_user",
                   username, {"source": source, "profile_url": body.get("profile_url")})
            return {"status": "ok"}
        finally:
            conn.close()

    @app.get("/api/osint/leads")
    async def list_osint_leads(
            github_username: str = "",
            current_user: dict = Depends(require_viewer)):
        conn = conn_ops()
        try:
            if github_username:
                rows = _rows(
                    conn.execute(
                        "SELECT * FROM osint_leads WHERE github_username=? ORDER BY created_at DESC LIMIT 200",
                        (github_username.lower().strip(),
                         )))
            else:
                rows = _rows(conn.execute(
                    "SELECT * FROM osint_leads ORDER BY created_at DESC LIMIT 200"))
            return {"items": rows}
        finally:
            conn.close()

    @app.get("/api/access-logs")
    async def list_access_logs(limit: int = 200, current_user: dict = Depends(require_admin)):
        # Access logs contain client IPs / user agents - admin only
        # (surveillance surface; 2026-12-26 audit).
        conn = conn_ops()
        try:
            limit = max(1, min(int(limit), 1000))
            rows = _rows(conn.execute(
                "SELECT * FROM access_logs ORDER BY event_time DESC LIMIT ?", (limit,)))
            return {"items": rows}
        finally:
            conn.close()

    @app.get("/api/activity/alerts")
    async def list_activity_alerts(
            github_username: str = "",
            limit: int = 100,
            current_user: dict = Depends(require_viewer)):
        conn = conn_ops()
        try:
            limit = max(1, min(int(limit), 500))
            if github_username:
                rows = _rows(
                    conn.execute(
                        "SELECT * FROM activity_alerts WHERE github_username=? ORDER BY event_time DESC LIMIT ?",
                        (github_username.lower().strip(),
                         limit)))
            else:
                rows = _rows(conn.execute(
                    "SELECT * FROM activity_alerts ORDER BY event_time DESC LIMIT ?", (limit,)))
            return {"items": rows, "count": len(rows)}
        finally:
            conn.close()

    @app.post("/api/webhooks/github")
    async def github_webhook(request: Request):
        """Canonical authenticated receiver for approved public GitHub repositories."""
        def env_int(name: str, default: int) -> int:
            try:
                return int(os.getenv(name, str(default)))
            except ValueError:
                return default

        raw = await request.body()
        secret = os.getenv("GITHUB_WEBHOOK_SECRET", "")
        if not secret.strip():
            raise HTTPException(
                status_code=503,
                detail="GitHub webhook is not configured: set GITHUB_WEBHOOK_SECRET",
            )
        if not verify_github_signature(raw, request.headers.get("X-Hub-Signature-256"), secret):
            raise HTTPException(
                status_code=401, detail="Invalid or missing X-Hub-Signature-256 signature")
        conn = conn_ops()
        try:
            config_path = Path(os.getenv("GITSHIELD_CONFIG", str(CONFIG_PATH)))
            config = yaml.safe_load(config_path.read_text(encoding="utf-8")) or {}
            detection = config.get("detection", {}) or {}
            try:
                entropy_threshold = float(detection.get("entropy_threshold", 3.5))
            except (TypeError, ValueError):
                entropy_threshold = 3.5
            handler = GitHubWebhookHandler(
                secret,
                Notifier(config),
                github_client=GitHubClient(
                    token=os.getenv("GITHUB_TOKEN") or os.getenv("GITHUB_API_TOKEN") or None
                ),
                conn=conn,
                rules=list(detection.get("rules", []) or []) + _custom_rules(),
                allowlist=_load_allowlist_from_data(),
                enable_entropy=True,
                entropy_threshold=entropy_threshold,
                max_files=env_int("GITHUB_WEBHOOK_MAX_FILES", 25),
                max_file_bytes=env_int("GITHUB_WEBHOOK_MAX_FILE_KB", 256) * 1024,
                max_total_bytes=env_int("GITHUB_WEBHOOK_MAX_TOTAL_KB", 2048) * 1024,
            )
            return handler.process_delivery(
                event_type=request.headers.get("X-GitHub-Event", ""),
                payload_body=raw,
                signature_header=request.headers.get("X-Hub-Signature-256"),
                delivery_id=request.headers.get("X-GitHub-Delivery"),
            )
        except WebhookError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc
        finally:
            conn.close()

    @app.get("/api/mobile/status")
    async def mobile_status(current_user: dict = Depends(require_viewer)):
        base = Path(__file__).resolve().parents[2]
        return {
            "available": (
                base
                / "mobile"
                / "package.json").exists(),
            "path": "mobile/",
            "platform": "React Native / Expo",
            "start": "cd mobile && npm install && npm run start"}

    @app.get("/api/extension/status")
    async def extension_status(current_user: dict = Depends(require_viewer)):
        base = Path(__file__).resolve().parents[2]
        manifest = base / "browser-extension" / "manifest.json"
        data = {}
        if manifest.exists():
            try:
                data = json.loads(manifest.read_text(encoding="utf-8"))
            except Exception:
                data = {}
        return {
            "available": manifest.exists(),
            "path": "browser-extension/",
            "name": data.get("name"),
            "version": data.get("version"),
            "browsers": [
                "Chrome",
                "Firefox",
                "Edge"]}

    @app.post("/api/detection/rules")
    async def create_detection_rule(body: dict, current_user: dict = Depends(require_analyst)):
        required = ("id", "name", "category", "severity", "pattern")
        if any(not str(body.get(field, "")).strip() for field in required):
            raise HTTPException(
                status_code=400, detail="id, name, category, severity, and pattern are required")
        try:
            re.compile(str(body["pattern"]))
        except re.error as exc:
            raise HTTPException(status_code=400, detail=f"Invalid regular expression: {exc}")
        severity = str(body["severity"]).lower()
        if severity not in {"low", "medium", "high", "critical"}:
            raise HTTPException(status_code=400, detail="Invalid severity")
        rule = {field: str(body[field]).strip() for field in required}
        if any(existing["id"].lower() == rule["id"].lower() for existing in _all_rules()):
            raise HTTPException(status_code=409, detail="Rule ID already exists")
        rules = _custom_rules()
        rules.append(rule)
        CUSTOM_RULES_PATH.parent.mkdir(parents=True, exist_ok=True)
        CUSTOM_RULES_PATH.write_text(json.dumps(rules, indent=2), encoding="utf-8")
        conn = conn_ops()
        try:
            _audit(conn, current_user.get("id", "system"), "detection_rule_created",
                   "detection_rule", rule["id"], {"name": rule["name"], "severity": severity})
        finally:
            conn.close()
        return {"status": "created", "rule": rule}

    @app.post("/api/detection/rules/test")
    async def test_detection_rules(body: dict, current_user: dict = Depends(require_viewer)):
        content = str(body.get("content", ""))[:65536]
        if not content.strip():
            raise HTTPException(status_code=400, detail="Sample content is required")
        findings = detect_text(content, str(body.get("file_path", "sample.txt")), _all_rules(), [])
        return {"count": len(findings), "findings": findings[:100]}

    @app.get("/api/nhi/summary")
    async def nhi_summary(current_user: dict = Depends(require_viewer)):
        conn = conn_ops()
        try:
            return _load_nhi(conn).get_nhi_summary()
        finally:
            conn.close()

    @app.get("/api/nhi/inventory")
    async def nhi_inventory(current_user: dict = Depends(require_viewer)):
        conn = conn_ops()
        try:
            items = _load_nhi(conn).list_inventory()
            return {"items": items, "count": len(items)}
        finally:
            conn.close()

    @app.get("/api/nhi/governance-report")
    async def nhi_governance_report(current_user: dict = Depends(require_viewer)):
        conn = conn_ops()
        try:
            return _load_nhi(conn).governance_report()
        finally:
            conn.close()

    @app.get("/api/campaigns")
    async def list_campaigns(current_user: dict = Depends(require_viewer)):
        return await list_incidents(current_user)

    @app.post("/api/campaigns")
    async def create_campaign(body: dict, current_user: dict = Depends(require_analyst)):
        return await create_incident(body, current_user)

    @app.get("/api/campaigns/{campaign_id}/progress")
    async def campaign_progress(campaign_id: int, current_user: dict = Depends(require_viewer)):
        detail = await incident_detail(campaign_id, current_user)
        campaign = detail["campaign"]
        findings = detail["findings"]
        mttr_hours = None
        durations = []
        conn = conn_ops()
        try:
            rows = _rows(conn.execute(
                """SELECT f.first_seen_at, cf.remediated_at
                   FROM campaign_findings cf
                   JOIN findings f ON f.id = cf.finding_id
                   WHERE cf.campaign_id = ? AND cf.remediated_at IS NOT NULL""",
                (campaign_id,),
            ))
        finally:
            conn.close()
        for row in rows:
            try:
                start = datetime.fromisoformat(str(row["first_seen_at"]).replace("Z", "+00:00"))
                end = datetime.fromisoformat(str(row["remediated_at"]).replace("Z", "+00:00"))
                durations.append((end - start).total_seconds() / 3600)
            except (TypeError, ValueError):
                continue
        if durations:
            mttr_hours = round(sum(durations) / len(durations), 2)
        return {
            "campaign_id": campaign_id,
            "name": campaign["name"],
            "status": campaign["status"],
            "priority": campaign["priority"],
            "assignee": campaign["assignee"],
            "owner_team": campaign["owner_team"],
            "sla_days": campaign["sla_days"],
            "overdue": campaign["overdue"],
            "total_findings": campaign["total_findings"],
            "remediated": campaign["remediated_findings"],
            "open": campaign["open_findings"],
            "remediation_rate": campaign["remediation_rate"],
            "mttr_hours": mttr_hours,
            "findings": findings,
        }

    @app.get("/api/sla/breaches")
    async def sla_breaches(current_user: dict = Depends(require_viewer)):
        conn = conn_ops()
        try:
            tracker = _load_sla(conn)
            items = []
            for metric in tracker.get_overdue_findings():
                items.append({
                    "finding_fingerprint": metric.finding_fingerprint,
                    "severity": metric.severity,
                    "status": metric.status,
                    "sla_threshold_hours": metric.sla_threshold_hours,
                    "mttd_hours": None if metric.mttd_seconds is None else round(metric.mttd_seconds / 3600, 4),
                    "mttr_hours": None if metric.mttr_seconds is None else round(metric.mttr_seconds / 3600, 4),
                    "exposure_at": metric.exposure_at,
                    "detected_at": metric.detected_at,
                    "first_seen_at": metric.first_seen_at,
                })
            return {"count": len(items), "items": items}
        finally:
            conn.close()

    @app.get("/api/oncall")
    async def oncall_alias(current_user: dict = Depends(require_viewer)):
        return await oncall_status(current_user)

    @app.post("/api/remediation/execute")
    async def execute_remediation(body: dict, current_user: dict = Depends(require_analyst)):
        finding_id = body.get("finding_id")
        if finding_id is None:
            raise HTTPException(status_code=400, detail="finding_id is required")
        try:
            finding_id = int(finding_id)
        except (TypeError, ValueError):
            raise HTTPException(status_code=400, detail="finding_id must be an integer")
        return await create_remediation_plan(finding_id, body, current_user)

    @app.get("/api/reports/generate/{framework}")
    async def generate_stored_report(framework: str, current_user: dict = Depends(require_viewer)):
        fw = framework.lower()
        generators = {
            "gdpr": "generate_gdpr_report",
            "soc2": "generate_soc2_report",
            "hipaa": "generate_hipaa_report",
        }
        if fw not in generators:
            raise HTTPException(status_code=400, detail="Invalid framework. Use: gdpr, soc2, hipaa")
        conn = conn_ops()
        try:
            findings = _rows(conn.execute("""
                SELECT f.id, f.severity, f.status, f.rule_id, f.rule_name, f.category,
                       f.file_path, f.file_hash_sha256, f.first_seen_at, f.last_seen_at,
                       f.remediated_at, u.company_user_id, u.github_username, r.repo_full_name
                FROM findings f
                JOIN monitored_users u ON u.id = f.monitored_user_id
                JOIN repositories r ON r.id = f.repository_id
            """))
            audit_rows = _rows(conn.execute(
                "SELECT event_time, actor, event_type, entity_type, entity_id, details_json FROM audit_log ORDER BY id DESC LIMIT 500"
            ))
        finally:
            conn.close()
        period_end = datetime.now(timezone.utc)
        period_start = period_end - timedelta(days=90)
        reporter = ComplianceReporter(findings, audit_rows)
        report = getattr(reporter, generators[fw])(
            period_start.replace(microsecond=0).isoformat().replace("+00:00", "Z"),
            period_end.replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        )
        payload = asdict(report)
        payload["compliance_status"] = "compliant" if report.critical_findings == 0 else "non_compliant"
        payload["severity_counts"] = {
            "critical": report.critical_findings,
            "high": report.high_findings,
        }
        payload["total_findings"] = report.total_findings
        payload["remediated_count"] = report.remediated_findings
        payload["summary"] = {
            "total_findings": report.total_findings,
            "critical_findings": report.critical_findings,
            "high_findings": report.high_findings,
            "remediated_findings": report.remediated_findings,
            "open_findings": report.open_findings,
            "avg_mttr_hours": report.avg_mttr_hours,
        }
        payload["download_url"] = f"/api/reports/download?framework={fw}"
        REPORTS_DIR.mkdir(parents=True, exist_ok=True)
        _report_file(fw).write_text(json.dumps(payload, indent=2), encoding="utf-8")
        return payload

    @app.get("/api/reports/download")
    async def download_stored_report(
            framework: str = "gdpr",
            current_user: dict = Depends(require_viewer)):
        fw = framework.lower()
        if fw not in {"gdpr", "soc2", "hipaa"}:
            raise HTTPException(status_code=400, detail="Invalid framework. Use: gdpr, soc2, hipaa")
        path = _report_file(fw)
        if not path.exists():
            raise HTTPException(status_code=404, detail="Generate the report before downloading it")
        return FileResponse(path, media_type="application/json",
                            filename=f"gitshield-{fw}-report.json")

    # ==================================================================
    # Alert suppression / dedup / rate limiting
    # ==================================================================

    @app.get("/api/alert-suppression/stats")
    def alert_suppression_stats(current_user: dict = Depends(require_viewer)):
        conn = conn_ops()
        try:
            suppressor = suppressor_from_env(conn)
            stats = suppressor.stats()
            stats["config"] = {
                "enabled": os.getenv("ALERT_SUPPRESSION_ENABLED", "true"),
                "min_severity": os.getenv("ALERT_MIN_SEVERITY", "medium"),
                "dedup_window_minutes": os.getenv("ALERT_DEDUP_WINDOW_MINUTES", "60"),
                "max_alerts_per_window": os.getenv("ALERT_MAX_PER_WINDOW", "50"),
                "rate_limit_window_minutes": os.getenv("ALERT_RATE_LIMIT_WINDOW_MINUTES", "10"),
                "max_channel_failures": os.getenv("ALERT_MAX_CHANNEL_FAILURES", "5"),
                "circuit_break_minutes": os.getenv("ALERT_CIRCUIT_BREAK_MINUTES", "30"),
                "quiet_hours": os.getenv("ALERT_QUIET_HOURS", ""),
            }
            return stats
        finally:
            conn.close()

    @app.get("/api/alert-suppression/events")
    def alert_suppression_events(limit: int = 100, current_user: dict = Depends(require_viewer)):
        conn = conn_ops()
        try:
            suppressor = suppressor_from_env(conn)
            return {"items": suppressor.recent_events(limit=limit)}
        finally:
            conn.close()

    @app.post("/api/alert-suppression/test")
    async def alert_suppression_test(body: dict, current_user: dict = Depends(require_analyst)):
        """Dry-run the suppression engine against a synthetic alert payload."""
        conn = conn_ops()
        try:
            suppressor = suppressor_from_env(conn)
            payload = {
                "finding_fingerprint": str(body.get("finding_fingerprint", "test-fingerprint")),
                "rule_id": str(body.get("rule_id", "TEST-001")),
                "repository": str(body.get("repository", "test/repo")),
                "file_path": str(body.get("file_path", "test.py")),
                "github_user": str(body.get("github_user", "test-user")),
                "severity": str(body.get("severity", "high")).lower(),
            }
            channel = str(body.get("channel", "email"))
            decision = suppressor.check(
                fingerprint=fingerprint_for(payload),
                severity=payload["severity"],
                channel=channel,
            )
            return decision.to_dict()
        finally:
            conn.close()

    # ==================================================================
    # Credential rotation / secret lifecycle
    # ==================================================================

    @app.get("/api/rotation/cases")
    def rotation_cases(status: str = "", severity: str = "", limit: int = 200,
                       current_user: dict = Depends(require_viewer)):
        conn = conn_ops()
        try:
            tracker = RotationTracker(conn)
            cases = tracker.list_cases(status=status, severity=severity, limit=limit)
            return {"items": cases, "count": len(cases)}
        finally:
            conn.close()

    @app.get("/api/rotation/stats")
    def rotation_stats(current_user: dict = Depends(require_viewer)):
        conn = conn_ops()
        try:
            tracker = RotationTracker(conn)
            stats = tracker.stats()
            stats["overdue"] = [
                {k: v for k, v in c.items() if k not in ("rotation_notes",)}
                for c in tracker.overdue_cases()[:50]
            ]
            stats["due_soon"] = [
                {k: v for k, v in c.items() if k not in ("rotation_notes",)}
                for c in tracker.due_soon(24)[:50]
            ]
            return stats
        finally:
            conn.close()

    @app.get("/api/rotation/cases/{case_id}")
    def rotation_case_detail(case_id: str, current_user: dict = Depends(require_viewer)):
        conn = conn_ops()
        try:
            tracker = RotationTracker(conn)
            case = tracker.get_case(case_id)
            if not case:
                raise HTTPException(status_code=404, detail="Rotation case not found")
            return {"case": case, "events": tracker.case_events(case_id)}
        finally:
            conn.close()

    @app.post("/api/rotation/cases/{case_id}/status")
    async def rotation_case_status(
            case_id: str,
            body: dict,
            current_user: dict = Depends(require_analyst)):
        to_status = str(body.get("status", "")).strip().lower()
        if not to_status:
            raise HTTPException(status_code=400, detail="status is required")
        conn = conn_ops()
        try:
            tracker = RotationTracker(conn)
            result = tracker.update_status(
                case_id,
                to_status,
                actor=str(current_user.get("id", "analyst")),
                notes=str(body.get("notes", "")),
                owner=body.get("owner"),
                due_at=body.get("due_at"),
                risk_accepted_until=body.get("risk_accepted_until"),
            )
            if result.get("status") == "error":
                raise HTTPException(status_code=400, detail=result.get("error"))
            _audit(conn, current_user.get("id", "system"), "rotation_case_status_changed",
                   "rotation_case", case_id, {"to_status": to_status, "notes": body.get("notes", "")})
            return result
        finally:
            conn.close()

    @app.post("/api/rotation/cases/{case_id}/note")
    async def rotation_case_note(
            case_id: str,
            body: dict,
            current_user: dict = Depends(require_analyst)):
        note = str(body.get("note", "")).strip()
        if not note:
            raise HTTPException(status_code=400, detail="note is required")
        conn = conn_ops()
        try:
            tracker = RotationTracker(conn)
            result = tracker.add_note(case_id, note, actor=str(current_user.get("id", "analyst")))
            if result.get("status") == "error":
                raise HTTPException(status_code=404, detail="Rotation case not found")
            return result
        finally:
            conn.close()

    @app.get("/api/verification/summary")
    def verification_summary(current_user: dict = Depends(require_viewer)):
        from ..scanner.secret_lifecycle import verification_summary as _summary
        conn = conn_ops()
        try:
            return _summary(conn)
        finally:
            conn.close()

    @app.post("/api/verify-credentials")
    async def verify_credentials(body: dict | None = None,
                                 current_user: dict = Depends(require_analyst)):
        """Verify a submitted credential for a finding, or return coverage summary.

        Raw secrets are never stored by GitShield.  To check a specific finding,
        supply ``finding_id`` plus the candidate ``raw_secret``/``secret``.
        Without a finding id this returns the verification coverage summary.
        """
        from ..scanner.secret_lifecycle import verify_and_track, verification_summary as _summary
        body = body or {}
        conn = conn_ops()
        try:
            finding_id = body.get("finding_id")
            if finding_id is None:
                summary = _summary(conn)
                summary["status"] = "ok"
                summary["note"] = (
                    "Provide finding_id and raw_secret to verify one credential. "
                    "Raw secrets are not retained from scans."
                )
                return summary
            try:
                finding_id = int(finding_id)
            except (TypeError, ValueError):
                raise HTTPException(status_code=400, detail="finding_id must be an integer")
            row = conn.execute(
                """SELECT f.id, f.finding_fingerprint, f.rule_id, f.rule_name, f.category,
                          f.severity, f.file_path, r.repo_full_name, u.github_username
                   FROM findings f
                   LEFT JOIN repositories r ON r.id = f.repository_id
                   LEFT JOIN monitored_users u ON u.id = f.monitored_user_id
                   WHERE f.id = ?""",
                (finding_id,),
            ).fetchone()
            if not row:
                raise HTTPException(status_code=404, detail="Finding not found")
            raw_secret = str(body.get("raw_secret") or body.get("secret") or "")
            result = verify_and_track(
                conn,
                finding_id=finding_id,
                rule_id=row["rule_id"] or "",
                rule_name=row["rule_name"] or "",
                category=row["category"] or "",
                severity=row["severity"] or "medium",
                raw_secret=raw_secret,
                repository=row["repo_full_name"] or "",
                file_path=row["file_path"] or "",
                github_user=row["github_username"] or "",
                fingerprint=row["finding_fingerprint"] or "",
                rotation_tracker=RotationTracker(conn),
            )
            _audit(conn, current_user.get("id", "system"), "credential_verification_run",
                   "finding", str(finding_id),
                   {"status": result.get("status"),
                    "verified_live": bool(result.get("verified_live"))})
            return result
        finally:
            conn.close()

    # ==================================================================
    # SBOM / CycloneDX + evidence provenance
    # ==================================================================

    @app.get("/api/sbom/platform")
    def sbom_platform(current_user: dict = Depends(require_viewer)):
        conn = conn_ops()
        try:
            generator = SBOMGenerator(conn)
            return generator.platform_sbom()
        finally:
            conn.close()

    @app.get("/api/sbom/repository/{repo_full_name:path}")
    def sbom_repository(repo_full_name: str, limit: int = 5000,
                        current_user: dict = Depends(require_viewer)):
        conn = conn_ops()
        try:
            generator = SBOMGenerator(conn)
            sbom = generator.repository_sbom(repo_full_name, limit=limit)
            if sbom.get("error"):
                raise HTTPException(status_code=404, detail=repo_full_name)
            return sbom
        finally:
            conn.close()

    @app.get("/api/evidence/provenance/{finding_id}")
    def evidence_provenance(finding_id: int, current_user: dict = Depends(require_analyst)):
        conn = conn_ops()
        try:
            generator = SBOMGenerator(conn)
            manifest = generator.evidence_provenance(finding_id)
            if manifest.get("error"):
                raise HTTPException(status_code=404, detail="Finding not found")
            return manifest
        finally:
            conn.close()

    @app.get("/api/evidence/summary")
    def evidence_summary(current_user: dict = Depends(require_analyst)):
        conn = conn_ops()
        try:
            return SBOMGenerator(conn).evidence_package_summary()
        finally:
            conn.close()

    # ==================================================================
    # Tamper-evident evidence ledger
    # ==================================================================

    @app.get("/api/evidence/ledger")
    def evidence_ledger_events(limit: int = 100, event_type: str = "",
                               current_user: dict = Depends(require_analyst)):
        conn = conn_ops()
        try:
            ledger = EvidenceLedger(conn)
            return {"items": ledger.list_events(limit=limit, event_type=event_type)}
        finally:
            conn.close()

    @app.get("/api/evidence/ledger/verify")
    def evidence_ledger_verify(current_user: dict = Depends(require_analyst)):
        conn = conn_ops()
        try:
            return EvidenceLedger(conn).verify_chain()
        finally:
            conn.close()

    @app.post("/api/evidence/ledger/anchor")
    async def evidence_ledger_anchor(body: dict, current_user: dict = Depends(require_analyst)):
        conn = conn_ops()
        try:
            result = EvidenceLedger(conn).anchor(body)
            _audit(conn, current_user.get("id", "system"), "evidence_ledger_anchored",
                   "evidence_ledger", str(result.get("head_hash", ""))[:16], result)
            return result
        finally:
            conn.close()

    @app.get("/api/evidence/ledger/export")
    def evidence_ledger_export(limit: int = 1000, current_user: dict = Depends(require_analyst)):
        conn = conn_ops()
        try:
            return EvidenceLedger(conn).export_ledger(limit=limit)
        finally:
            conn.close()

    # ==================================================================
    # Git history scanning
    # ==================================================================

    @app.post("/api/history/scan")
    def history_scan(body: dict, current_user: dict = Depends(require_analyst)):
        """Scan and persist history only for an approved, active public repo.

        Sync def on purpose: FastAPI runs it on the worker-thread pool, so a
        multi-minute walk never blocks the event loop (2026-12-30 zombie
        hardening). Throttled via scan_throttle (429 at cap/quota).
        """
        body = body or {}
        repo_full_name = str(body.get("repository", "")).strip()
        conn = conn_ops()
        try:
            return _execute_history_scan(
                conn,
                body,
                current_user.get("id", "security-manager"),
                repo_full_name,
            )
        finally:
            conn.close()

    @app.get("/api/alerting/email-usage")
    def email_usage(current_user: dict = Depends(require_viewer)):
        """Daily email-quota state - the Gmail ~500/day guard (2026-12-30).

        Read-only view of the shared per-UTC-day counter + digest queue used
        by the notifier (scanner and dashboard processes). No personal data.
        """
        from ..scanner.notifier import email_usage_snapshot
        return email_usage_snapshot()

    # ==================================================================
    # Coverage / blind-spot report
    # ==================================================================

    @app.get("/api/coverage/report")
    def coverage_report(current_user: dict = Depends(require_viewer)):
        """Where GitShield can and cannot see - the coverage / blind-spot report."""
        conn = conn_ops()
        try:
            monitored = conn.execute(
                "SELECT COUNT(*) FROM monitored_users WHERE status='active'"
            ).fetchone()[0]
            repos = conn.execute("SELECT COUNT(*) FROM repositories").fetchone()[0]
            files = conn.execute("SELECT COUNT(*) FROM file_snapshots").fetchone()[0]
            scanned_repos = conn.execute(
                "SELECT COUNT(DISTINCT repository_id) FROM file_snapshots"
            ).fetchone()[0]
            rules = _all_rules()
            categories = sorted({str(r.get("category", "unknown")) for r in rules})
            providers = sorted({str(r.get("name", "")).split()[0] for r in rules if r.get("name")})
            verification = conn.execute(
                """SELECT
                     (SELECT COUNT(*) FROM findings WHERE verified_live=1),
                     (SELECT COUNT(*) FROM findings WHERE verification_status NOT IN ('not_checked','not_applicable')),
                     (SELECT COUNT(*) FROM findings)"""
            ).fetchone()
            history_scanned = conn.execute(
                "SELECT COUNT(DISTINCT repository_id) FROM findings WHERE commit_sha IS NOT NULL AND commit_sha != ''"
            ).fetchone()[0]
            total_findings = conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0]
            return {"monitored_users": monitored,
                    "repositories": repos,
                    "repositories_with_scans": scanned_repos,
                    "files_scanned": files,
                    "total_findings": total_findings,
                    "rule_count": len(rules),
                    "rule_categories": categories,
                    "rule_providers": [p for p in providers if p],
                    "verification": {"verified_live": verification[0] or 0,
                                     "checked": verification[1] or 0,
                                     "coverage_pct": round((verification[1] or 0) / verification[2] * 100,
                                                           2) if verification[2] else 0.0,
                                     },
                    "visible": ["Public GitHub repositories owned by monitored employees",
                                "Default-branch file contents of those repositories",
                                "Public commit history via REST history scanning",
                                "Public GitHub code search results for secret fingerprints",
                                "Public account activity events and public profile metadata",
                                "Local pattern / entropy / contextual detection rules",
                                ],
                    "blind_spots": [{"area": "Private repositories",
                                     "reason": "Not observable without a GitHub App installation covering the org. Not attempted.",
                                     "mitigation": "Install the GitShield GitHub App on the org to extend coverage."},
                                    {"area": "Private / internal GitLab, Bitbucket, Azure DevOps",
                                     "reason": "Out of scope for the GitHub-only connector.",
                                     "mitigation": "Add a connector for each SCM; the scanner interface is source-agnostic."},
                                    {"area": "Deleted commits outside the walked window",
                                     "reason": "History walking is bounded by max_commits per run.",
                                     "mitigation": "Raise max_commits or schedule recurring history scans."},
                                    {"area": "Repositories deleted or made private",
                                     "reason": "GitHub no longer exposes the content.",
                                     "mitigation": "Findings already captured are retained with their evidence hashes."},
                                    {"area": "Who cloned / downloaded a repository",
                                     "reason": "GitHub does not expose viewer/download identities for public repos.",
                                     "mitigation": "Out of scope by design - no fingerprinting or IP collection is performed."},
                                    {"area": "Leaked secrets rotated before first scan",
                                     "reason": "The value is no longer live, so verification returns invalid.",
                                     "mitigation": "Findings are still recorded with redacted evidence for the audit trail."},
                                    {"area": "Non-GitHub secret stores (Vault, AWS Secrets Manager)",
                                     "reason": "Not queried - GitShield never reads production secret stores.",
                                     "mitigation": "Rotation case workflow can be driven manually from the dashboard."},
                                    {"area": "Historical verification state",
                                     "reason": "Only secrets present at scan time can be checked live.",
                                     "mitigation": "Re-run scans with verify_credentials enabled after each rotation."},
                                    ],
                    "coverage_pct": round((scanned_repos / repos * 100),
                                          1) if repos else 0.0,
                    "history_repository_coverage": history_scanned,
                    "generated_at": _now(),
                    }
        finally:
            conn.close()

    # ==================================================================
    # MCP (Model Context Protocol) server for AI agents
    # ==================================================================

    @app.get("/api/mcp/manifest")
    def mcp_manifest(current_user: dict = Depends(require_viewer)):
        """Tool manifest exposed to AI agents over the MCP-compatible endpoint."""
        return {"protocol": "mcp",
                "protocol_version": "2025-06-18",
                "server": {"name": "gitshield",
                            "version": "0.2.0"},
                "transport": "http-jsonrpc",
                "endpoint": "/api/mcp",
                "tools": [{"name": "list_findings",
                           "description": "List leaked-data findings, optionally filtered by severity or status.",
                           "inputSchema": {"type": "object",
                                           "properties": {"severity": {"type": "string"},
                                                          "status": {"type": "string"},
                                                          "limit": {"type": "integer",
                                                                    "default": 20}}}},
                          {"name": "get_finding",
                           "description": "Get full detail for one finding including evidence provenance.",
                           "inputSchema": {"type": "object",
                                           "properties": {"finding_id": {"type": "integer"}},
                                           "required": ["finding_id"]}},
                          {"name": "open_rotation_case",
                           "description": "Open a credential rotation case for a finding.",
                           "inputSchema": {"type": "object",
                                           "properties": {"finding_id": {"type": "integer"}},
                                           "required": ["finding_id"]}},
                          {"name": "summarize_risk",
                           "description": "Summarise current IRM risk posture by severity and category.",
                           "inputSchema": {"type": "object",
                                           "properties": {}}},
                          {"name": "coverage_report",
                           "description": "Return the coverage / blind-spot report for monitored sources.",
                           "inputSchema": {"type": "object",
                                           "properties": {}}},
                          ],
                "notes": "All tools are read-only by default; mutating tools require analyst role.",
                }

    @app.post("/api/mcp")
    def mcp_rpc(body: dict, current_user: dict = Depends(require_analyst)):
        """Minimal JSON-RPC endpoint implementing the MCP tool surface."""
        method = str(body.get("method", ""))
        params = body.get("params", {}) or {}
        rid = body.get("id")
        try:
            if method == "tools/list":
                manifest = mcp_manifest(current_user)
                return {"jsonrpc": "2.0", "id": rid, "result": {"tools": manifest["tools"]}}
            if method == "tools/call":
                name = str(params.get("name", ""))
                args = params.get("arguments", {}) or {}
                conn = conn_ops()
                try:
                    if name == "list_findings":
                        limit = min(int(args.get("limit", 20)), 200)
                        where, p = [], []
                        if args.get("severity"):
                            where.append("severity=?")
                            p.append(str(args["severity"]).lower())
                        if args.get("status"):
                            where.append("status=?")
                            p.append(str(args["status"]).lower())
                        q = "SELECT id, rule_id, rule_name, category, severity, file_path, file_url, status, first_seen_at FROM findings"
                        if where:
                            q += " WHERE " + " AND ".join(where)
                        q += " ORDER BY id DESC LIMIT ?"
                        p.append(str(limit))
                        return {"jsonrpc": "2.0", "id": rid, "result": {"content": [
                            {"type": "text", "text": json.dumps(_rows(conn.execute(q, p)), indent=2)}]}}
                    if name == "get_finding":
                        fid = int(args.get("finding_id", 0))
                        row = conn.execute("SELECT * FROM findings WHERE id=?", (fid,)).fetchone()
                        if not row:
                            return {
                                "jsonrpc": "2.0", "id": rid, "error": {
                                    "code": -32602, "message": "finding not found"}}
                        manifest = SBOMGenerator(conn).evidence_provenance(fid)
                        return {"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": json.dumps(
                            {"finding": dict(row), "provenance": manifest}, indent=2, default=str)}]}}
                    if name == "open_rotation_case":
                        fid = int(args.get("finding_id", 0))
                        row = conn.execute(
                            "SELECT id, finding_fingerprint, rule_id, rule_name, severity, category, file_path, repository_id FROM findings WHERE id=?",
                            (fid,)).fetchone()
                        if not row:
                            return {
                                "jsonrpc": "2.0", "id": rid, "error": {
                                    "code": -32602, "message": "finding not found"}}
                        repo = conn.execute(
                            "SELECT repo_full_name FROM repositories WHERE id=?", (row["repository_id"],)).fetchone()
                        tracker = RotationTracker(conn)
                        case = tracker.open_case(
                            finding_id=fid,
                            fingerprint=row["finding_fingerprint"],
                            severity=row["severity"],
                            repository=repo["repo_full_name"] if repo else "",
                            file_path=row["file_path"] or "",
                            credential_type=row["rule_id"],
                        )
                        return {"jsonrpc": "2.0", "id": rid, "result": {"content": [
                            {"type": "text", "text": json.dumps(case, indent=2)}]}}
                    if name == "summarize_risk":
                        sev = _rows(conn.execute(
                            "SELECT severity, COUNT(*) c FROM findings GROUP BY severity"))
                        cat = _rows(
                            conn.execute("SELECT category, COUNT(*) c FROM findings GROUP BY category ORDER BY c DESC LIMIT 10"))
                        return {"jsonrpc": "2.0", "id": rid, "result": {"content": [
                            {"type": "text", "text": json.dumps({"by_severity": sev, "by_category": cat}, indent=2)}]}}
                    if name == "coverage_report":
                        return {"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": json.dumps(
                            {"note": "Use GET /api/coverage/report", "rule_count": len(_all_rules())}, indent=2)}]}}
                finally:
                    conn.close()
                return {
                    "jsonrpc": "2.0",
                    "id": rid,
                    "error": {
                        "code": -32601,
                        "message": f"Unknown tool: {name}"}}
            return {
                "jsonrpc": "2.0",
                "id": rid,
                "error": {
                    "code": -32601,
                    "message": f"Unknown method: {method}"}}
        except Exception as exc:
            return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32603, "message": str(exc)}}


def _table_exists(conn: sqlite3.Connection, table: str) -> bool:
    return conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?", (table,)
    ).fetchone() is not None
