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
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import requests
import yaml

from .auth import require_analyst, require_viewer
from ..scanner.detector import detect_text
from ..scanner.nhi_governance import NHIGovernance


BASE_DIR = Path(__file__).resolve().parent.parent.parent
CONFIG_PATH = BASE_DIR / "src" / "config.example.yaml"
CUSTOM_RULES_PATH = BASE_DIR / "data" / "custom_rules.json"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _rows(cursor) -> list[dict[str, Any]]:
    return [dict(row) for row in cursor.fetchall()]


def _audit(conn, actor: str, event_type: str, entity_type: str, entity_id: str, details: dict | None = None) -> None:
    conn.execute(
        """INSERT INTO audit_log (event_time, actor, event_type, entity_type, entity_id, details_json)
           VALUES (?, ?, ?, ?, ?, ?)""",
        (_now(), actor, event_type, entity_type, entity_id, json.dumps(details or {})),
    )
    conn.commit()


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
    """)
    conn.commit()


def _custom_rules() -> list[dict[str, Any]]:
    if not CUSTOM_RULES_PATH.exists():
        return []
    try:
        data = json.loads(CUSTOM_RULES_PATH.read_text(encoding="utf-8"))
        return data if isinstance(data, list) else []
    except (OSError, json.JSONDecodeError):
        return []


def _all_rules() -> list[dict[str, Any]]:
    config = yaml.safe_load(CONFIG_PATH.read_text(encoding="utf-8")) or {}
    return list(config.get("detection", {}).get("rules", [])) + _custom_rules()


def _campaign_summary(row: sqlite3.Row) -> dict[str, Any]:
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


def register_operations(app, get_db_connection) -> None:
    """Register enterprise operations routes on the FastAPI app."""
    from fastapi import Depends, HTTPException

    def conn_ops():
        conn = get_db_connection()
        _ensure_schema(conn)
        return conn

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
            findings = _rows(conn.execute(
                f"SELECT id, finding_fingerprint FROM findings WHERE {where} ORDER BY first_seen_at DESC LIMIT ?",
                (*params, limit),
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
            return {"id": campaign_id, "name": name, "finding_count": len(findings), "status": "created"}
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
    async def assign_incident(campaign_id: int, body: dict, current_user: dict = Depends(require_analyst)):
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
                "UPDATE findings SET status = ?, updated_at = ? WHERE id = ?",
                (status, now, finding_id),
            )
            cursor.execute(
                """UPDATE campaign_findings SET status = ?, remediated_at = ?
                   WHERE campaign_id = ? AND finding_id = ?""",
                (status, now if status in ("remediated", "false_positive") else None,
                 campaign_id, finding_id),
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
                (campaign_status, now, now if campaign_status == "complete" else None, campaign_id),
            )
            conn.commit()
            _audit(conn, current_user.get("id", "system"), "incident_finding_updated", "finding",
                   str(finding_id), {"campaign_id": campaign_id, "status": status})
            return {"status": "ok", "campaign_status": campaign_status}
        finally:
            conn.close()

    @app.get("/api/sla/report")
    async def sla_report(current_user: dict = Depends(require_viewer)):
        thresholds = {"critical": 4, "high": 24, "medium": 72, "low": 168}
        conn = get_db_connection()
        try:
            rows = _rows(conn.execute(
                "SELECT severity, status, first_seen_at, updated_at FROM findings"
            ))
            now = datetime.now(timezone.utc)
            mttd, mttr = [], []
            breached = {"critical": 0, "high": 0, "medium": 0, "low": 0}
            severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}

            def parse(value: str | None) -> datetime | None:
                if not value:
                    return None
                try:
                    parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
                    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
                except ValueError:
                    return None

            for row in rows:
                severity = row["severity"] if row["severity"] in thresholds else "medium"
                severity_counts[severity] = severity_counts.get(severity, 0) + 1
                first = parse(row["first_seen_at"])
                updated = parse(row["updated_at"])
                if first is None:
                    continue
                if row["status"] in ("triaged", "notified") and updated:
                    mttd.append(max(0.0, (updated - first).total_seconds() / 3600))
                if row["status"] == "remediated" and updated:
                    mttr.append(max(0.0, (updated - first).total_seconds() / 3600))
                if row["status"] not in ("remediated", "false_positive"):
                    age = (now - first).total_seconds() / 3600
                    if age > thresholds[severity]:
                        breached[severity] += 1
            total = sum(severity_counts.values())
            total_breached = sum(breached.values())
            return {
                "total_findings": total,
                "average_mttd_hours": round(sum(mttd) / len(mttd), 2) if mttd else 0,
                "average_mttr_hours": round(sum(mttr) / len(mttr), 2) if mttr else 0,
                "sla_compliance_rate": round((total - total_breached) / total * 100, 2) if total else 100,
                "findings_breached_sla": total_breached,
                "by_severity": severity_counts,
                "breaches_by_severity": breached,
                "thresholds_hours": thresholds,
            }
        finally:
            conn.close()

    @app.get("/api/on-call")
    async def oncall_status(current_user: dict = Depends(require_viewer)):
        conn = conn_ops()
        try:
            state = conn.execute("SELECT * FROM oncall_state WHERE id = 1").fetchone()
            members = [m.strip() for m in os.getenv("ONCALL_EMAILS", "irm-team@company.example").split(",") if m.strip()]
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
                conn.execute("UPDATE oncall_state SET current_index = ?, last_rotated_at = ? WHERE id = 1",
                             (next_index, now))
            else:
                conn.execute("INSERT INTO oncall_state (id, current_index, last_rotated_at) VALUES (1, ?, ?)",
                             (next_index, now))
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
            members = [m.strip() for m in os.getenv("ONCALL_EMAILS", "irm-team@company.example").split(",") if m.strip()]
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
            conn.execute("UPDATE findings SET status = 'notified', updated_at = ? WHERE id = ?",
                         (_now(), finding_id))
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
            return {"items": actions}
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
                        detail = f"Remediation request accepted by webhook (HTTP {response.status_code})."
                    else:
                        detail = f"Remediation webhook returned HTTP {response.status_code}; manual action required."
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
    async def integration_status(current_user: dict = Depends(require_viewer)):
        configured = lambda value: bool(os.getenv(value, "").strip())
        return {
            "email": {"configured": configured("SMTP_HOST"), "host": os.getenv("SMTP_HOST", "")},
            "slack": {"configured": configured("SLACK_WEBHOOK_URL")},
            "teams": {"configured": configured("TEAMS_WEBHOOK_URL")},
            "siem": {"configured": configured("SIEM_ENDPOINT"), "type": os.getenv("SIEM_TYPE", "generic")},
            "jira": {"configured": configured("JIRA_URL") and configured("JIRA_API_TOKEN")},
            "servicenow": {"configured": configured("SERVICENOW_URL") and configured("SERVICENOW_PASSWORD")},
            "github": {"configured": configured("GITHUB_TOKEN")},
            "misp": {"configured": configured("MISP_URL") and configured("MISP_API_KEY")},
            "remediation_webhook": {"configured": configured("REMEDIATION_WEBHOOK_URL")},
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
                _audit(conn, current_user.get("id", "system"), "integration_test", "integration", name,
                       {"configured": bool(os.getenv("SMTP_HOST"))})
                return {"status": "ok", "message": "SMTP configuration test event logged; no email sent by the test endpoint."}
            finally:
                conn.close()
        if name in {"jira", "servicenow"}:
            configured = {
                "jira": bool(os.getenv("JIRA_URL") and os.getenv("JIRA_USER") and os.getenv("JIRA_API_TOKEN") and os.getenv("JIRA_PROJECT_KEY")),
                "servicenow": bool(os.getenv("SERVICENOW_URL") and os.getenv("SERVICENOW_USER") and os.getenv("SERVICENOW_PASSWORD")),
            }[name]
            conn = conn_ops()
            try:
                _audit(conn, current_user.get("id", "system"), "integration_test", "integration", name,
                       {"configured": configured, "mode": "native_api"})
                return {"status": "ok" if configured else "not_configured", "message": f"{name} native API credentials {'configured' if configured else 'not configured'}"}
            finally:
                conn.close()
        if name not in endpoints:
            raise HTTPException(status_code=400, detail="Unknown integration")
        url = endpoints[name]
        conn = conn_ops()
        try:
            if not url:
                _audit(conn, current_user.get("id", "system"), "integration_test_skipped", "integration", name,
                       {"reason": "not_configured"})
                return {"status": "not_configured", "message": f"{name} webhook is not configured"}
            try:
                response = requests.post(url, json={
                    "source": "gitshield", "event": "integration_test",
                    "actor": current_user.get("id"), "timestamp": _now(),
                }, timeout=8)
                result = {"status": "sent" if response.ok else "failed", "http_status": response.status_code}
            except requests.RequestException as exc:
                result = {"status": "failed", "error": str(exc)}
            _audit(conn, current_user.get("id", "system"), "integration_test", "integration", name, result)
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
        description = str(body.get("description") or "GitShield security finding requires triage/remediation.").strip()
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
                    title = str(body.get("title") or f"[GitShield] {row['severity']} {row['rule_name']} in {row['repo_full_name']}").strip()
                    description = str(body.get("description") or (
                        f"Finding ID: {row['id']}\nRule: {row['rule_name']}\nSeverity: {row['severity']}\n"
                        f"Repository: {row['repo_full_name']}\nFile: {row['file_path']}\nUser: {row['github_username']}\n"
                        f"Action: investigate and remediate exposed data."
                    )).strip()

            if name == "jira":
                base = os.getenv("JIRA_URL", "").rstrip("/")
                user = os.getenv("JIRA_USER", "")
                token = os.getenv("JIRA_API_TOKEN", "")
                project = os.getenv("JIRA_PROJECT_KEY", "")
                if not (base and user and token and project):
                    return {"status": "not_configured", "message": "Jira native API not configured (set JIRA_URL, JIRA_USER, JIRA_API_TOKEN, JIRA_PROJECT_KEY)"}
                payload = {"fields": {"project": {"key": project}, "summary": title[:255], "description": description, "issuetype": {"name": os.getenv("JIRA_ISSUE_TYPE", "Task")}}}
                resp = requests.post(f"{base}/rest/api/2/issue", json=payload, auth=(user, token), timeout=10)
                result = {"status": "created" if resp.ok else "failed", "http_status": resp.status_code}
                if resp.ok:
                    data = resp.json()
                    result["ticket_key"] = data.get("key")
                    result["ticket_url"] = f"{base}/browse/{data.get('key')}" if data.get("key") else None
                else:
                    result["detail"] = resp.text[:300]
            else:
                base = os.getenv("SERVICENOW_URL", "").rstrip("/")
                user = os.getenv("SERVICENOW_USER", "")
                password = os.getenv("SERVICENOW_PASSWORD", "")
                if not (base and user and password):
                    return {"status": "not_configured", "message": "ServiceNow native API not configured (set SERVICENOW_URL, SERVICENOW_USER, SERVICENOW_PASSWORD)"}
                payload = {"short_description": title[:160], "description": description, "category": "Security", "subcategory": "Data Exposure"}
                resp = requests.post(f"{base}/api/now/table/incident", json=payload, auth=(user, password), headers={"Accept": "application/json"}, timeout=10)
                result = {"status": "created" if resp.ok else "failed", "http_status": resp.status_code}
                if resp.ok:
                    data = resp.json().get("result", {})
                    result["ticket_key"] = data.get("number") or data.get("sys_id")
                    result["ticket_url"] = f"{base}/nav_to.do?uri=incident.do?sys_id={data.get('sys_id')}" if data.get("sys_id") else None
                else:
                    result["detail"] = resp.text[:300]
            _audit(conn, current_user.get("id", "system"), "ticket_create", "integration", name, result | {"finding_id": finding_id})
            return result
        except requests.RequestException as exc:
            err = {"status": "failed", "error": str(exc)}
            _audit(conn, current_user.get("id", "system"), "ticket_create_failed", "integration", name, err | {"finding_id": finding_id})
            return err
        finally:
            conn.close()

    @app.get("/api/detection/rules")
    async def detection_rules(current_user: dict = Depends(require_viewer)):
        return {"items": _all_rules(), "custom_rules_count": len(_custom_rules())}

    @app.post("/api/detection/rules")
    async def create_detection_rule(body: dict, current_user: dict = Depends(require_analyst)):
        required = ("id", "name", "category", "severity", "pattern")
        if any(not str(body.get(field, "")).strip() for field in required):
            raise HTTPException(status_code=400, detail="id, name, category, severity, and pattern are required")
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
            _audit(conn, current_user.get("id", "system"), "detection_rule_created", "detection_rule",
                   rule["id"], {"name": rule["name"], "severity": severity})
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
        governance = NHIGovernance()
        conn = get_db_connection()
        try:
            rows = _rows(conn.execute("""
                SELECT f.rule_id, f.rule_name, f.category, f.severity, f.file_path,
                       f.evidence_redacted, r.repo_full_name, u.github_username
                FROM findings f
                JOIN repositories r ON r.id = f.repository_id
                JOIN monitored_users u ON u.id = f.monitored_user_id
                ORDER BY f.first_seen_at DESC LIMIT 100
            """))
            for row in rows:
                governance.create_credential_from_finding({
                    "rule_id": row["rule_id"], "rule_name": row["rule_name"],
                    "category": row["category"], "severity": row["severity"],
                    "file_path": row["file_path"], "raw_match": row["evidence_redacted"] or "",
                }, owner_service=row["repo_full_name"], owner_team=row["github_username"])
            return governance.get_nhi_summary()
        finally:
            conn.close()


def _table_exists(conn: sqlite3.Connection, table: str) -> bool:
    return conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?", (table,)
    ).fetchone() is not None

