"""Action endpoints used by the IRM monitor pages.

The monitor frontend (``git-shield/frontend``, served through the
gateway as the ``monitor`` service) renders management pages for monitored
users, scans, repositories and findings. The buttons on those pages call
mutation endpoints that never existed in this build, so every one of them
failed with a 404 even though the local engines behind them (the history
scanner, the local database, the HA orchestrator) are present.

This module registers those missing routes. Honesty rules used throughout:

* actions operate on the real local database and the real local scanner;
* an action that needs something this machine does not have (GitHub
  credentials, network access) reports the real failure instead of
  pretending the work was done;
* destructive actions write an ``audit_log`` entry describing what was
  removed, and they keep the audit history itself intact.
"""

from __future__ import annotations

import json
import logging
import os
import sqlite3
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional

from fastapi import Depends, HTTPException, Query

from .auth import require_admin, require_analyst, require_feature, require_viewer
from .audit import write_audit

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def _db_connection():
    """Best effort access to the dashboard database (optional)."""
    try:
        from .app import get_db_connection  # imported lazily to avoid a cycle

        return get_db_connection()
    except Exception:
        return None


def _audit(conn, actor: str, event_type: str, entity_type: str,
           entity_id: Any, details: Optional[Dict[str, Any]] = None) -> None:
    """Record an action in the audit log and the tamper-evident evidence ledger."""
    try:
        write_audit(conn, actor, event_type, entity_type, str(entity_id), details or {})
    except Exception as exc:  # pragma: no cover - defensive
        logger.warning("Could not write audit entry: %s", exc)


# Tables that reference findings. They are constant names (never user input).
_FINDING_DEPENDENTS = (
    "alerts",
    "campaign_findings",
    "remediation_actions",
    "escalations",
    "dark_web_correlations",
)


def _delete_findings(conn, finding_ids: Iterable[int]) -> int:
    """Delete findings plus the rows that reference them."""
    ids = [int(fid) for fid in finding_ids]
    if not ids:
        return 0
    marks = ",".join("?" for _ in ids)
    for table in _FINDING_DEPENDENTS:
        try:
            conn.execute(f"DELETE FROM {table} WHERE finding_id IN ({marks})", ids)
        except sqlite3.Error as exc:  # table may not exist in older databases
            logger.debug("Could not clear %s rows: %s", table, exc)
    try:
        conn.execute(f"UPDATE audit_log SET finding_id=NULL WHERE finding_id IN ({marks})", ids)
    except sqlite3.Error:
        pass
    cursor = conn.execute(f"DELETE FROM findings WHERE id IN ({marks})", ids)
    conn.commit()
    return int(cursor.rowcount or 0)


def _row_to_dict(row) -> Dict[str, Any]:
    return {key: row[key] for key in row.keys()}


def _as_int(value: Any) -> Optional[int]:
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


# ---------------------------------------------------------------------------
# registration
# ---------------------------------------------------------------------------

def register_monitor_actions(app) -> None:
    """Register the monitor page action routes on the FastAPI application."""

    def ha_orchestrator():
        from ..scanner.ha_dr import create_ha_dr_orchestrator

        return create_ha_dr_orchestrator({})

    def _execute_history_scan(conn, body, actor, repo_full_name,
                              apply_quota: bool = True):
        from .operations import _execute_history_scan as run_history_scan

        return run_history_scan(conn, body, actor, repo_full_name,
                                apply_quota=apply_quota)

    # ======================================================================
    # Monitored users
    # ======================================================================
    @app.post("/api/users/invite")
    async def invite_user(body: dict, current_user: dict = Depends(require_feature("users.manage"))):
        """Add an approved GitHub account to the monitored inventory."""
        from .app import _upsert_monitored_user

        connection = _db_connection()
        if connection is None:
            raise HTTPException(status_code=503, detail="Database is unavailable")
        try:
            result = _upsert_monitored_user(
                connection, body or {}, current_user.get("id", "security-manager"))
        except HTTPException:
            connection.close()
            raise
        except Exception as exc:
            connection.close()
            raise HTTPException(
                status_code=400, detail=f"Could not add monitored user: {exc}") from exc
        connection.close()
        return {"status": "ok", "user": result}

    @app.patch("/api/users/{user_id}")
    async def update_user(user_id: int, body: dict,
                          current_user: dict = Depends(require_feature("users.manage"))):
        """Update contact details or the monitoring status of a monitored user."""
        body = body or {}
        connection = _db_connection()
        if connection is None:
            raise HTTPException(status_code=503, detail="Database is unavailable")
        allowed_statuses = {"active", "inactive", "offboarded", "pending"}
        updates: List[str] = []
        params: List[Any] = []
        changes: Dict[str, Any] = {}
        if "email" in body:
            updates.append("email=?")
            params.append(str(body.get("email") or "").strip() or None)
            changes["email"] = params[-1]
        if "department" in body:
            updates.append("department=?")
            params.append(str(body.get("department") or "").strip() or None)
            changes["department"] = params[-1]
        if "status" in body:
            status = str(body.get("status") or "").strip().lower()
            if status not in allowed_statuses:
                raise HTTPException(
                    status_code=400,
                    detail="status must be one of " + ", ".join(sorted(allowed_statuses)))
            updates.append("status=?")
            params.append(status)
            changes["status"] = status
        if not updates:
            raise HTTPException(
                status_code=400,
                detail="No supported fields supplied (email, department, status)")
        try:
            row = connection.execute(
                "SELECT * FROM monitored_users WHERE id=?", (user_id,)).fetchone()
            if row is None:
                raise HTTPException(status_code=404, detail="Monitored user not found")
            connection.execute(
                f"UPDATE monitored_users SET {', '.join(updates)}, "
                "updated_at=datetime('now') WHERE id=?",
                (*params, user_id),
            )
            connection.commit()
            _audit(connection, current_user.get("id", "security-manager"),
                   "monitored_user_updated", "monitored_user", user_id, changes)
            updated = connection.execute(
                "SELECT * FROM monitored_users WHERE id=?", (user_id,)).fetchone()
            return {"status": "ok", "user": _row_to_dict(updated)}
        except HTTPException:
            connection.close()
            raise
        except Exception as exc:
            connection.close()
            raise HTTPException(
                status_code=400, detail=f"Could not update monitored user: {exc}") from exc
        finally:
            try:
                connection.close()
            except Exception:
                pass

    @app.delete("/api/users/{user_id}")
    async def remove_user(user_id: int, current_user: dict = Depends(require_feature("users.manage"))):
        """Remove a user from the monitoring scope.

        The account is offboarded rather than deleted: repositories, findings
        and the audit trail stay intact so historical evidence is not lost.
        """
        connection = _db_connection()
        if connection is None:
            raise HTTPException(status_code=503, detail="Database is unavailable")
        try:
            row = connection.execute(
                "SELECT * FROM monitored_users WHERE id=?", (user_id,)).fetchone()
            if row is None:
                raise HTTPException(status_code=404, detail="Monitored user not found")
            connection.execute(
                "UPDATE monitored_users SET status='offboarded', updated_at=datetime('now') "
                "WHERE id=?", (user_id,))
            connection.commit()
            _audit(connection, current_user.get("id", "security-manager"),
                   "monitored_user_removed", "monitored_user", user_id,
                   {"github_username": row["github_username"], "status": "offboarded"})
            return {
                "status": "ok",
                "action": "offboarded",
                "user_id": user_id,
                "github_username": row["github_username"],
                "note": ("Monitoring scope removed. Retained findings, repositories and "
                         "audit history are preserved."),
            }
        except HTTPException:
            connection.close()
            raise
        except Exception as exc:
            connection.close()
            raise HTTPException(
                status_code=400, detail=f"Could not remove monitored user: {exc}") from exc
        finally:
            try:
                connection.close()
            except Exception:
                pass

    # ======================================================================
    # Scans
    # ======================================================================
    @app.post("/api/scans/trigger")
    def trigger_scan(body: dict | None = None,
                     current_user: dict = Depends(require_feature("scans.manage"))):
        """Start a history scan for one repository or for every monitored repo.

        Sync def on purpose: FastAPI runs it on the worker-thread pool so the
        multi-repo walk never blocks the event loop (2026-12-30 zombie
        hardening). The full-inventory form is an explicit admin bulk action:
        it skips the per-actor hourly quota (apply_quota=False) but still
        holds a concurrency slot. A single-repo request is quota-checked.
        """
        body = body or {}
        connection = _db_connection()
        if connection is None:
            raise HTTPException(status_code=503, detail="Database is unavailable")
        actor = current_user.get("id", "security-manager")
        requested = str(body.get("repository") or "").strip()
        try:
            if requested:
                repos = [requested]
            else:
                rows = connection.execute(
                    """SELECT r.repo_full_name FROM repositories r
                       JOIN monitored_users u ON u.id=r.monitored_user_id
                       WHERE u.status='active' AND lower(r.visibility)='public'
                       ORDER BY r.repo_full_name"""
                ).fetchall()
                repos = [str(row["repo_full_name"]) for row in rows]
            if not repos:
                raise HTTPException(
                    status_code=400,
                    detail=("No active public repositories are in the monitored inventory, "
                            "so there is nothing to scan."))
            scans: List[Dict[str, Any]] = []
            errors: List[Dict[str, Any]] = []
            findings = 0
            for repo_full_name in repos:
                try:
                    out = _execute_history_scan(connection, body, actor,
                                                repo_full_name,
                                                apply_quota=bool(requested))
                    scans.append({
                        "repository": repo_full_name,
                        "scan_id": out.get("scan_id"),
                        "commits_scanned": out.get("commits_scanned", 0),
                        "findings_stored": out.get("stored_findings", 0),
                    })
                    findings += int(out.get("stored_findings") or 0)
                except HTTPException as exc:
                    errors.append({"repository": repo_full_name, "error": str(exc.detail)})
                except Exception as exc:
                    errors.append({"repository": repo_full_name, "error": str(exc)[:300]})
            if not scans:
                raise HTTPException(
                    status_code=502,
                    detail=("No scan could be completed: "
                            + "; ".join(f"{e['repository']}: {e['error']}" for e in errors)))
            return {
                "status": "ok" if not errors else "partial",
                "scans": scans,
                "errors": errors,
                "repositories": len(repos),
                "findings_stored": findings,
                "note": ("Scans use the local history scanner and the configured GitHub "
                         "credentials; a repository without credentials fails instead of "
                         "reporting a fake clean result."),
            }
        except HTTPException:
            connection.close()
            raise
        except Exception as exc:
            connection.close()
            raise HTTPException(status_code=500, detail=f"Scan failed: {exc}") from exc
        finally:
            try:
                connection.close()
            except Exception:
                pass

    @app.post("/api/scans/{scan_id}/cancel")
    async def cancel_scan(scan_id: str, current_user: dict = Depends(require_feature("scans.manage"))):
        """Cancel a scan that is still running."""
        connection = _db_connection()
        if connection is None:
            raise HTTPException(status_code=503, detail="Database is unavailable")
        numeric = _as_int(scan_id)
        try:
            row = None
            if numeric is not None:
                row = connection.execute(
                    "SELECT * FROM scans WHERE id=?", (numeric,)).fetchone()
            if row is None:
                row = connection.execute(
                    "SELECT * FROM scans WHERE scan_uuid=?", (str(scan_id),)).fetchone()
            if row is None:
                raise HTTPException(status_code=404, detail="Scan not found")
            if str(row["status"]).lower() != "running":
                raise HTTPException(
                    status_code=400,
                    detail=f"Scan {row['id']} is already '{row['status']}' and cannot be cancelled.")
            connection.execute(
                "UPDATE scans SET status='cancelled', completed_at=datetime('now') WHERE id=?",
                (row["id"],))
            connection.commit()
            _audit(connection, current_user.get("id", "security-manager"),
                   "scan_cancelled", "scan", row["id"], {"scan_uuid": row["scan_uuid"]})
            return {"status": "ok", "scan_id": row["id"], "scan_status": "cancelled"}
        except HTTPException:
            connection.close()
            raise
        except Exception as exc:
            connection.close()
            raise HTTPException(status_code=400, detail=f"Could not cancel scan: {exc}") from exc
        finally:
            try:
                connection.close()
            except Exception:
                pass

    @app.post("/api/scans/{scan_id}/retry")
    def retry_scan(scan_id: str, current_user: dict = Depends(require_feature("scans.manage"))):
        """Re-run the repositories covered by a previous scan.

        Sync def on purpose (thread-pool execution - 2026-12-30 zombie
        hardening); per-repo scans are quota-checked via scan_throttle.
        """
        connection = _db_connection()
        if connection is None:
            raise HTTPException(status_code=503, detail="Database is unavailable")
        actor = current_user.get("id", "security-manager")
        numeric = _as_int(scan_id)
        try:
            row = None
            if numeric is not None:
                row = connection.execute(
                    "SELECT * FROM scans WHERE id=?", (numeric,)).fetchone()
            if row is None:
                row = connection.execute(
                    "SELECT * FROM scans WHERE scan_uuid=?", (str(scan_id),)).fetchone()
            if row is None:
                raise HTTPException(status_code=404, detail="Scan not found")
            repos = [str(item["repo_full_name"]) for item in connection.execute(
                """SELECT DISTINCT r.repo_full_name FROM repositories r
                   JOIN file_snapshots fs ON fs.repository_id=r.id
                   WHERE fs.scan_id=?
                   UNION
                   SELECT DISTINCT r.repo_full_name FROM repositories r
                   JOIN findings f ON f.repository_id=r.id
                   WHERE f.scan_id=?""",
                (row["id"], row["id"])).fetchall()]
            if not repos:
                raise HTTPException(
                    status_code=400,
                    detail="This scan has no repository scope to retry.")
            scans: List[Dict[str, Any]] = []
            errors: List[Dict[str, Any]] = []
            for repo_full_name in repos:
                try:
                    out = _execute_history_scan(connection, {}, actor, repo_full_name)
                    scans.append({
                        "repository": repo_full_name,
                        "scan_id": out.get("scan_id"),
                        "findings_stored": out.get("stored_findings", 0),
                    })
                except HTTPException as exc:
                    errors.append({"repository": repo_full_name, "error": str(exc.detail)})
                except Exception as exc:
                    errors.append({"repository": repo_full_name, "error": str(exc)[:300]})
            if not scans:
                raise HTTPException(
                    status_code=502,
                    detail="No retry could be completed: "
                           + "; ".join(f"{e['repository']}: {e['error']}" for e in errors))
            return {
                "status": "ok" if not errors else "partial",
                "retried_scan_id": row["id"],
                "scans": scans,
                "errors": errors,
            }
        except HTTPException:
            connection.close()
            raise
        except Exception as exc:
            connection.close()
            raise HTTPException(status_code=500, detail=f"Retry failed: {exc}") from exc
        finally:
            try:
                connection.close()
            except Exception:
                pass

    @app.delete("/api/scans/{scan_id}")
    async def delete_scan(scan_id: str, current_user: dict = Depends(require_feature("scans.manage"))):
        """Delete a scan and the findings that were produced by it."""
        connection = _db_connection()
        if connection is None:
            raise HTTPException(status_code=503, detail="Database is unavailable")
        numeric = _as_int(scan_id)
        try:
            row = None
            if numeric is not None:
                row = connection.execute(
                    "SELECT * FROM scans WHERE id=?", (numeric,)).fetchone()
            if row is None:
                row = connection.execute(
                    "SELECT * FROM scans WHERE scan_uuid=?", (str(scan_id),)).fetchone()
            if row is None:
                raise HTTPException(status_code=404, detail="Scan not found")
            finding_ids = [int(item["id"]) for item in connection.execute(
                "SELECT id FROM findings WHERE scan_id=?", (row["id"],)).fetchall()]
            deleted_findings = _delete_findings(connection, finding_ids)
            connection.execute("DELETE FROM file_snapshots WHERE scan_id=?", (row["id"],))
            connection.execute("UPDATE audit_log SET scan_id=NULL WHERE scan_id=?", (row["id"],))
            connection.execute("DELETE FROM scans WHERE id=?", (row["id"],))
            connection.commit()
            _audit(connection, current_user.get("id", "security-manager"),
                   "scan_deleted", "scan", row["id"],
                   {"scan_uuid": row["scan_uuid"], "findings_deleted": deleted_findings})
            return {
                "status": "ok",
                "scan_id": row["id"],
                "findings_deleted": deleted_findings,
                "note": "The scan and its findings were removed; the audit trail is kept.",
            }
        except HTTPException:
            connection.close()
            raise
        except Exception as exc:
            connection.close()
            raise HTTPException(status_code=400, detail=f"Could not delete scan: {exc}") from exc
        finally:
            try:
                connection.close()
            except Exception:
                pass

    # ======================================================================
    # Repositories
    # ======================================================================
    @app.post("/api/repositories/{repo_id}/scan")
    def scan_repository(repo_id: int, body: dict | None = None,
                        current_user: dict = Depends(require_feature("repositories.manage"))):
        """Run a history scan for one monitored repository.

        Sync def on purpose (thread-pool execution - 2026-12-30 zombie
        hardening); throttled via scan_throttle (429 at cap/quota).
        """
        body = body or {}
        connection = _db_connection()
        if connection is None:
            raise HTTPException(status_code=503, detail="Database is unavailable")
        actor = current_user.get("id", "security-manager")
        try:
            row = connection.execute(
                "SELECT repo_full_name FROM repositories WHERE id=?", (repo_id,)).fetchone()
            if row is None:
                raise HTTPException(status_code=404, detail="Repository not found")
            out = _execute_history_scan(
                connection, body, actor, str(row["repo_full_name"]))
            return {"status": "ok", "repository": row["repo_full_name"], **out}
        except HTTPException:
            connection.close()
            raise
        except Exception as exc:
            connection.close()
            raise HTTPException(status_code=502, detail=f"Scan failed: {exc}") from exc
        finally:
            try:
                connection.close()
            except Exception:
                pass

    @app.delete("/api/repositories/{repo_id}")
    async def delete_repository(repo_id: int, current_user: dict = Depends(require_feature("repositories.manage"))):
        """Stop monitoring a repository and remove its local scan history."""
        connection = _db_connection()
        if connection is None:
            raise HTTPException(status_code=503, detail="Database is unavailable")
        try:
            row = connection.execute(
                "SELECT * FROM repositories WHERE id=?", (repo_id,)).fetchone()
            if row is None:
                raise HTTPException(status_code=404, detail="Repository not found")
            finding_ids = [int(item["id"]) for item in connection.execute(
                "SELECT id FROM findings WHERE repository_id=?", (repo_id,)).fetchall()]
            deleted_findings = _delete_findings(connection, finding_ids)
            connection.execute("DELETE FROM file_snapshots WHERE repository_id=?", (repo_id,))
            connection.execute("DELETE FROM repositories WHERE id=?", (repo_id,))
            connection.commit()
            _audit(connection, current_user.get("id", "security-manager"),
                   "repository_removed", "repository", repo_id,
                   {"repo_full_name": row["repo_full_name"],
                    "findings_deleted": deleted_findings})
            return {
                "status": "ok",
                "repository_id": repo_id,
                "repo_full_name": row["repo_full_name"],
                "findings_deleted": deleted_findings,
                "note": "The repository was removed from monitoring; the audit trail is kept.",
            }
        except HTTPException:
            connection.close()
            raise
        except Exception as exc:
            connection.close()
            raise HTTPException(status_code=400, detail=f"Could not remove repository: {exc}") from exc
        finally:
            try:
                connection.close()
            except Exception:
                pass

    # ======================================================================
    # Findings
    # ======================================================================
    @app.delete("/api/findings/{finding_id}")
    async def delete_finding(finding_id: int, current_user: dict = Depends(require_feature("findings.manage"))):
        """Delete a single finding and the rows that reference it."""
        connection = _db_connection()
        if connection is None:
            raise HTTPException(status_code=503, detail="Database is unavailable")
        try:
            row = connection.execute(
                "SELECT id, rule_id, repository_id FROM findings WHERE id=?",
                (finding_id,)).fetchone()
            if row is None:
                raise HTTPException(status_code=404, detail="Finding not found")
            deleted = _delete_findings(connection, [finding_id])
            _audit(connection, current_user.get("id", "security-manager"),
                   "finding_deleted", "finding", finding_id,
                   {"rule_id": row["rule_id"], "repository_id": row["repository_id"]})
            return {
                "status": "ok",
                "finding_id": finding_id,
                "deleted": deleted,
                "note": "The finding was removed; the audit trail is kept.",
            }
        except HTTPException:
            connection.close()
            raise
        except Exception as exc:
            connection.close()
            raise HTTPException(status_code=400, detail=f"Could not delete finding: {exc}") from exc
        finally:
            try:
                connection.close()
            except Exception:
                pass

    # ======================================================================
    # Scan report download
    # ======================================================================
    @app.get("/api/scans/{scan_id}/report")
    async def scan_report(scan_id: str, current_user: dict = Depends(require_viewer)):
        """Downloadable JSON report for one scan."""
        from fastapi.responses import Response

        connection = _db_connection()
        if connection is None:
            raise HTTPException(status_code=503, detail="Database is unavailable")
        numeric = _as_int(scan_id)
        try:
            row = None
            if numeric is not None:
                row = connection.execute(
                    "SELECT * FROM scans WHERE id=?", (numeric,)).fetchone()
            if row is None:
                row = connection.execute(
                    "SELECT * FROM scans WHERE scan_uuid=?", (str(scan_id),)).fetchone()
            if row is None:
                raise HTTPException(status_code=404, detail="Scan not found")
            findings = [{
                "id": item["id"],
                "severity": item["severity"],
                "status": item["status"],
                "rule_id": item["rule_id"],
                "rule_name": item["rule_name"],
                "category": item["category"],
                "file_path": item["file_path"],
                "file_url": item["file_url"],
                "risk_score": item["risk_score"],
                "evidence_redacted": item["evidence_redacted"],
                "commit_sha": item["commit_sha"],
                "first_seen_at": item["first_seen_at"],
                "last_seen_at": item["last_seen_at"],
                "repository": item["repo_full_name"],
                "github_username": item["github_username"],
            } for item in connection.execute(
                """SELECT f.id, f.severity, f.status, f.rule_id, f.rule_name, f.category,
                          f.file_path, f.file_url, f.risk_score, f.evidence_redacted,
                          f.commit_sha, f.first_seen_at, f.last_seen_at,
                          r.repo_full_name, u.github_username
                   FROM findings f
                   LEFT JOIN repositories r ON r.id = f.repository_id
                   LEFT JOIN monitored_users u ON u.id = f.monitored_user_id
                   WHERE f.scan_id = ? ORDER BY f.severity, f.first_seen_at DESC""",
                (row["id"],)).fetchall()]
            report = {
                "scan": _row_to_dict(row),
                "findings": findings,
                "generated_at": datetime.now(timezone.utc).isoformat(),
                "engine": "local-database",
            }
            body = json.dumps(report, indent=2, default=str)
            return Response(
                content=body,
                media_type="application/json",
                headers={
                    "Content-Disposition": f'attachment; filename="scan-{row["id"]}-report.json"'
                },
            )
        except HTTPException:
            connection.close()
            raise
        except Exception as exc:
            connection.close()
            raise HTTPException(status_code=400, detail=f"Could not build report: {exc}") from exc
        finally:
            try:
                connection.close()
            except Exception:
                pass

    # ======================================================================
    # Enterprise cluster actions (same local HA orchestrator as /api/ha/*)
    # ======================================================================
    @app.post("/api/enterprise/replicas/sync")
    async def enterprise_replica_sync(current_user: dict = Depends(require_feature("ha.manage"))):
        orchestrator = ha_orchestrator()
        results = orchestrator.replication.sync_replicas()
        return {"status": "ok", "results": results, "engine": "local-ha-orchestrator"}

    @app.post("/api/enterprise/replicas/{replica_id}/failover")
    async def enterprise_replica_failover(replica_id: str,
                                          current_user: dict = Depends(require_feature("ha.manage"))):
        orchestrator = ha_orchestrator()
        success = orchestrator.failover(replica_id)
        if not success:
            raise HTTPException(
                status_code=400,
                detail=(f"Failover to {replica_id} did not complete; the local orchestrator "
                        "reported a failure."),
            )
        return {"status": "ok", "replica_id": replica_id, "failover_executed": True}

    @app.post("/api/enterprise/backups/{backup_id}/run")
    async def enterprise_run_backup(backup_id: str,
                                    current_user: dict = Depends(require_feature("ha.manage"))):
        orchestrator = ha_orchestrator()
        orchestrator.backup.load_jobs()
        if backup_id not in orchestrator.backup.jobs:
            raise HTTPException(status_code=404, detail=f"No backup job with id {backup_id}")
        result = orchestrator.backup.run_job(backup_id)
        if not result.get("success"):
            raise HTTPException(status_code=400, detail=result.get("error") or "Backup run failed")
        return {"status": "ok", "backup": result}
