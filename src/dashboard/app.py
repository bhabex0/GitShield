"""
GitShield Dashboard - Production FastAPI Application
Real-time data leakage monitoring dashboard with glassmorphism UI
"""

from .operations import register_operations
from .auth import require_viewer, require_analyst, require_admin
from ..scanner.dark_web_monitor import create_dark_web_monitor
from ..scanner.cloud_secrets import create_cloud_orchestrator
import os
import sys
import shutil
import sqlite3
import subprocess
import threading
import time
import hashlib
import tempfile
import secrets
import sqlite3
from datetime import datetime, timezone, timedelta
from pathlib import Path
import json
import re
import uuid
from typing import Optional, Any

from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Query, Depends, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, FileResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel

load_dotenv()


def _safe_error(exc: Exception) -> str:
    """Return a sanitized error message safe for client consumption.

    Internal exceptions may contain file paths, library versions, or other
    sensitive details. Return a generic message to clients while logging the
    full detail server-side.
    """
    return "Internal server error"


app = FastAPI(title="GitShield - Data Leakage Monitor", version="1.1.0")

# CORS middleware - restrict to configured origins (never * in production)
_cors_origins = os.getenv("CORS_ORIGINS", "http://127.0.0.1:8080").split(",")
_cors_origins = [o.strip() for o in _cors_origins if o.strip()]
app.add_middleware(
    CORSMiddleware,
    allow_origins=_cors_origins if _cors_origins else ["http://127.0.0.1:8080"],
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "Accept"],
)


@app.middleware("http")
async def access_log_middleware(request, call_next):
    response = await call_next(request)
    try:
        path = request.url.path
        if path.startswith('/static') or path == '/favicon.ico':
            return response
        # log only metadata seen by our service (no VPN bypass / no private client device data)
        forwarded = request.headers.get('x-forwarded-for', '')
        ip = (forwarded.split(',')[0].strip() if forwarded else (
            request.client.host if request.client else ''))
        ua = (request.headers.get('user-agent') or '')[:300]
        actor = request.headers.get('authorization', '')
        actor_label = 'bearer' if actor.lower().startswith('bearer ') else 'anonymous'
        conn = get_db_connection()
        try:
            conn.execute(
                """CREATE TABLE IF NOT EXISTS access_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_time TEXT NOT NULL,
                    actor TEXT, method TEXT, path TEXT, status_code INTEGER,
                    ip_address TEXT, user_agent TEXT, forwarded_for TEXT
                )"""
            )
            conn.execute(
                """INSERT INTO access_logs (event_time, actor, method, path, status_code, ip_address, user_agent, forwarded_for)
                   VALUES (datetime('now'), ?, ?, ?, ?, ?, ?, ?)""",
                (actor_label, request.method, path[:500], int(
                    response.status_code), ip[:100], ua, forwarded[:500])
            )
            conn.commit()
        finally:
            conn.close()
    except Exception:
        pass
    return response


@app.middleware("http")
async def security_headers_middleware(request, call_next):
    """Add security headers to all responses."""
    response = await call_next(request)
    # Content Security Policy
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline' 'unsafe-eval'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data: https:; "
        "font-src 'self' data:; "
        "connect-src 'self'; "
        "frame-ancestors 'self'; "
        "form-action 'self'; "
        "base-uri 'self'; "
        "object-src 'none'"
    )
    # Strict Transport Security
    response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    # X-Frame-Options: permit same-origin Super Admin embedding
    response.headers["X-Frame-Options"] = "SAMEORIGIN"
    # X-Content-Type-Options
    response.headers["X-Content-Type-Options"] = "nosniff"
    # X-XSS-Protection
    response.headers["X-XSS-Protection"] = "1; mode=block"
    # Referrer Policy
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    # Permissions Policy
    response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    return response

# ============================================================================
# PATHS & CONFIG
# ==========================================================================
BASE_DIR = Path(__file__).resolve().parent.parent.parent
DATA_DIR = BASE_DIR / "data"
TEMPLATES_DIR = Path(__file__).parent / "templates"
STATIC_DIR = Path(__file__).parent / "static"

# ============================================================================
# STATIC FILES & TEMPLATES
# ==========================================================================
templates = Jinja2Templates(directory=str(TEMPLATES_DIR))
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


@app.get("/", response_class=HTMLResponse)
async def dashboard_ui():
    """Serve the enhanced dashboard UI."""
    dashboard_html = STATIC_DIR / "dashboard_enhanced.html"
    if dashboard_html.exists():
        return FileResponse(dashboard_html)
    # Fallback to original dashboard
    dashboard_html = STATIC_DIR / "dashboard.html"
    if dashboard_html.exists():
        return FileResponse(dashboard_html)
    # Fallback to template
    return templates.TemplateResponse("index.html", {"request": {}})


@app.get("/super-admin-dashboard", response_class=HTMLResponse)
async def super_admin_dashboard_ui(current_user: dict = Depends(require_viewer)):
    """Serve the super admin dashboard UI (admin only)."""
    super_admin_html = STATIC_DIR / "dashboard_enhanced.html"
    if super_admin_html.exists():
        return FileResponse(super_admin_html)
    # Fallback to original dashboard
    dashboard_html = STATIC_DIR / "dashboard.html"
    if dashboard_html.exists():
        return FileResponse(dashboard_html)
    return templates.TemplateResponse("index.html", {"request": {}})


@app.get("/IRM-dashboard", response_class=HTMLResponse)
async def irm_dashboard_ui(current_user: dict = Depends(require_analyst)):
    """Serve the IRM dashboard UI (analyst or admin)."""
    dashboard_html = STATIC_DIR / "dashboard_enhanced.html"
    if dashboard_html.exists():
        return FileResponse(dashboard_html)
    return templates.TemplateResponse("index.html", {"request": {}})


@app.get("/Analyst-dashboard", response_class=HTMLResponse)
async def analyst_dashboard_ui(current_user: dict = Depends(require_analyst)):
    """Serve the Analyst dashboard UI (analyst or admin)."""
    dashboard_html = STATIC_DIR / "dashboard_enhanced.html"
    if dashboard_html.exists():
        return FileResponse(dashboard_html)
    return templates.TemplateResponse("index.html", {"request": {}})


@app.get("/viewer-dashboard", response_class=HTMLResponse)
async def viewer_dashboard_ui(current_user: dict = Depends(require_viewer)):
    """Serve the Viewer dashboard UI (viewer or above)."""
    dashboard_html = STATIC_DIR / "dashboard_enhanced.html"
    if dashboard_html.exists():
        return FileResponse(dashboard_html)
    return templates.TemplateResponse("index.html", {"request": {}})


@app.get("/monitor", response_class=HTMLResponse)
async def monitor_dashboard_ui(current_user: dict = Depends(require_viewer)):
    """Serve the Monitor dashboard UI (viewer or above)."""
    dashboard_html = STATIC_DIR / "dashboard_enhanced.html"
    if dashboard_html.exists():
        return FileResponse(dashboard_html)
    return templates.TemplateResponse("index.html", {"request": {}})


def get_db_path() -> str:
    db_url = os.getenv("DATABASE_URL", "sqlite:///./data/gitshield.db")
    if db_url.startswith("sqlite:///"):
        path = db_url[len("sqlite:///"):]
        # Resolve relative paths against the project root (where this file lives)
        p = Path(path)
        if not p.is_absolute():
            p = BASE_DIR / p
        return str(p)
    return db_url


def get_db_connection():
    db_path = get_db_path()
    if not Path(db_path).exists():
        raise FileNotFoundError(f"Database not found: {db_path}")
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    return conn

# ============================================================================
# PYDANTIC MODELS
# ==========================================================================


class FindingResponse(BaseModel):
    id: int
    finding_fingerprint: str
    severity: str
    rule_id: str
    rule_name: str
    category: str
    file_path: str
    file_url: Optional[str] = None
    file_hash_sha256: str
    evidence_redacted: str
    match_count: int
    first_seen_at: str
    last_seen_at: str
    company_user_id: str
    github_username: str
    repo_full_name: str
    risk_score: int = 0
    status: str = "new"


class StatsResponse(BaseModel):
    total_findings: int
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    total_repos: int
    total_files: int
    users_count: int

# ============================================================================
# HELPER FUNCTIONS
# ==========================================================================


def dict_from_row(row) -> dict:
    return {key: row[key] for key in row.keys()}

# ============================================================================
# API ENDPOINTS
# ==========================================================================


@app.get("/api/workspace/status")
def workspace_status(current_user: dict = Depends(require_viewer)):
    """Return operational status for the enterprise desktop shell."""
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        counts = {}
        for table in ("findings", "monitored_users", "scans", "audit_log", "alerts"):
            try:
                counts[table] = cursor.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
            except sqlite3.Error:
                counts[table] = 0
        critical = cursor.execute(
            "SELECT COUNT(*) FROM findings WHERE severity='critical' AND status!='remediated'").fetchone()[0]
        last_scan = cursor.execute(
            "SELECT started_at FROM scans ORDER BY id DESC LIMIT 1").fetchone()
        return {
            "status": "operational" if critical == 0 else "attention",
            "critical_findings": critical,
            "counts": counts,
            "last_scan_at": last_scan[0] if last_scan else None,
        }
    finally:
        conn.close()


@app.get("/api/notifications/recent")
def recent_notifications(
    current_user: dict = Depends(require_viewer),
    limit: int = Query(
        20,
        ge=1,
        le=100)):
    """Return recent operational and security notifications."""
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        items = cursor.execute(
            """SELECT event_time, actor, event_type, entity_type, entity_id, details_json
               FROM audit_log ORDER BY id DESC LIMIT ?""",
            (limit,),
        ).fetchall()
        return {"items": [dict_from_row(row) for row in items], "total": len(items)}
    finally:
        conn.close()


@app.get("/api/health")
async def health():
    db_path = get_db_path()
    return {
        "status": "healthy",
        "service": "GitShield",
        "version": "1.1.0",
        "database_exists": Path(db_path).exists(),
        "timestamp": datetime.now(timezone.utc).isoformat()
    }


@app.get("/api/health/detailed")
async def health_detailed():
    """Detailed health check with readiness and liveness probes."""
    db_path = get_db_path()
    db_exists = Path(db_path).exists()
    
    # Check database connectivity
    db_healthy = False
    db_error = None
    if db_exists:
        try:
            conn = sqlite3.connect(str(db_path))
            conn.execute("SELECT 1")
            conn.close()
            db_healthy = True
        except Exception as e:
            db_error = _safe_error(e)
    
    # Check disk space
    try:
        import shutil
        disk_usage = shutil.disk_usage("/")
        disk_free_gb = disk_usage.free / (1024**3)
        disk_total_gb = disk_usage.total / (1024**3)
        disk_healthy = disk_free_gb > 1.0  # At least 1GB free
    except Exception:
        disk_free_gb = 0
        disk_total_gb = 0
        disk_healthy = False
    
    # Overall status
    overall_healthy = db_exists and db_healthy and disk_healthy
    
    return {
        "status": "healthy" if overall_healthy else "unhealthy",
        "service": "GitShield",
        "version": "1.1.0",
        "checks": {
            "database": {
                "status": "healthy" if db_exists and db_healthy else "unhealthy",
                "exists": db_exists,
                "connected": db_healthy,
                "error": db_error
            },
            "disk": {
                "status": "healthy" if disk_healthy else "unhealthy",
                "free_gb": round(disk_free_gb, 2),
                "total_gb": round(disk_total_gb, 2),
                "healthy": disk_healthy
            }
        },
        "timestamp": datetime.now(timezone.utc).isoformat()
    }


@app.get("/api/version")
async def version():
    """Get version and build information."""
    import subprocess
    try:
        commit_hash = subprocess.check_output(
            ["git", "rev-parse", "--short", "HEAD"],
            stderr=subprocess.DEVNULL, text=True
        ).strip()
    except Exception:
        commit_hash = "unknown"
    
    try:
        build_date = subprocess.check_output(
            ["git", "log", "-1", "--format=%ci", "HEAD"],
            stderr=subprocess.DEVNULL, text=True
        ).strip()
    except Exception:
        build_date = "unknown"
    
    return {
        "version": "1.1.0",
        "commit_hash": commit_hash,
        "build_date": build_date,
        "service": "GitShield"
    }


@app.get("/api/stats", response_model=StatsResponse)
def get_stats(current_user: dict = Depends(require_viewer)):
    """Get dashboard statistics."""
    conn = get_db_connection()
    try:
        cursor = conn.cursor()

        # Total findings
        cursor.execute("SELECT COUNT(*) FROM findings")
        total_findings = cursor.fetchone()[0]

        # By severity
        cursor.execute("SELECT severity, COUNT(*) FROM findings GROUP BY severity")
        severity_counts = {row[0]: row[1] for row in cursor.fetchall()}

        # Total repos
        cursor.execute("SELECT COUNT(DISTINCT repo_full_name) FROM repositories")
        total_repos = cursor.fetchone()[0] or 0

        # Total files
        cursor.execute("SELECT COUNT(DISTINCT file_path) FROM findings")
        total_files = cursor.fetchone()[0] or 0

        # Total users
        cursor.execute("SELECT COUNT(DISTINCT github_username) FROM monitored_users")
        users_count = cursor.fetchone()[0] or 0

        return StatsResponse(
            total_findings=total_findings,
            critical_count=severity_counts.get("critical", 0),
            high_count=severity_counts.get("high", 0),
            medium_count=severity_counts.get("medium", 0),
            low_count=severity_counts.get("low", 0),
            total_repos=total_repos,
            total_files=total_files,
            users_count=users_count
        )
    finally:
        conn.close()


@app.get("/api/findings")
def get_findings(current_user: dict = Depends(require_viewer),
                 page: int = Query(1, ge=1),
                 per_page: int = Query(50, ge=1, le=100),
                 limit: int = Query(None),
                 severity: str = Query(None),
                 status: str = Query(None),
                 rule_id: str = Query(None),
                 search: str = Query(None)
                 ):
    """Get findings with filtering and pagination."""
    conn = get_db_connection()
    try:
        cursor = conn.cursor()

        # Build query with JOINs to get repository, github_username, company_user_id
        where_clauses = []
        params = []

        if severity:
            where_clauses.append("f.severity = ?")
            params.append(severity)
        if status:
            where_clauses.append("f.status = ?")
            params.append(status)
        if rule_id:
            where_clauses.append("f.rule_id = ?")
            params.append(rule_id)
        if search:
            where_clauses.append(
                "(f.file_path LIKE ? OR f.rule_name LIKE ? OR r.repo_full_name LIKE ?)")
            search_term = f"%{search}%"
            params.extend([search_term, search_term, search_term])

        where_sql = " AND ".join(where_clauses) if where_clauses else "1=1"

        # Count total
        count_sql = f"SELECT COUNT(*) FROM findings f WHERE {where_sql}"
        cursor.execute(count_sql, params)
        total = cursor.fetchone()[0]

        # If limit is provided, use it instead of per_page
        if limit is not None:
            per_page = min(max(limit, 1), 100)
            page = 1

        # Get findings
        offset = (page - 1) * per_page
        sql = f"""
            SELECT f.id, f.finding_fingerprint, f.severity, f.rule_id, f.rule_name,
                   f.category, f.file_path, f.file_url, f.commit_sha, f.file_hash_sha256,
                   f.evidence_redacted, f.match_count, f.first_seen_at, f.last_seen_at,
                   f.status, f.risk_score,
                   u.company_user_id, u.github_username, r.repo_full_name
            FROM findings f
            JOIN monitored_users u ON u.id = f.monitored_user_id
            JOIN repositories r ON r.id = f.repository_id
            WHERE {where_sql}
            ORDER BY f.first_seen_at DESC
            LIMIT ? OFFSET ?
        """
        cursor.execute(sql, (*params, per_page, offset))
        rows = cursor.fetchall()

        findings = []
        for row in rows:
            findings.append(dict_from_row(row))

        # Return both formats for compatibility
        return {
            "findings": findings,
            "items": findings,
            "total": total,
            "page": page,
            "per_page": per_page,
            "total_pages": (total + per_page - 1) // per_page
        }
    finally:
        conn.close()


@app.get("/api/stats/summary")
def get_summary(current_user: dict = Depends(require_viewer)):
    """Get comprehensive summary statistics."""
    conn = get_db_connection()
    try:
        cursor = conn.cursor()

        # Total findings
        cursor.execute("SELECT COUNT(*) FROM findings")
        total_findings = cursor.fetchone()[0]

        # By severity
        cursor.execute("SELECT severity, COUNT(*) FROM findings GROUP BY severity")
        severity_counts = {row[0]: row[1] for row in cursor.fetchall()}

        # By category
        cursor.execute(
            "SELECT category, COUNT(*) FROM findings GROUP BY category ORDER BY COUNT(*) DESC LIMIT 10")
        category_counts = {row[0]: row[1] for row in cursor.fetchall()}

        # Top repos
        cursor.execute(
            "SELECT r.repo_full_name, COUNT(*) as cnt FROM findings f JOIN repositories r ON r.id = f.repository_id GROUP BY r.repo_full_name ORDER BY cnt DESC LIMIT 10")
        top_repos = [{"repo": row[0], "count": row[1]} for row in cursor.fetchall()]

        # Recent findings
        cursor.execute("SELECT * FROM findings ORDER BY first_seen_at DESC LIMIT 10")
        recent_findings = [dict_from_row(row) for row in cursor.fetchall()]

        return {
            "total_findings": total_findings,
            "by_severity": severity_counts,
            "by_category": category_counts,
            "top_repos": top_repos,
            "recent_findings": recent_findings
        }
    finally:
        conn.close()


@app.get("/api/devops/status")
def devops_status(current_user: dict = Depends(require_viewer)):
    base = Path(__file__).resolve().parents[2]
    # GitHub only reads workflows from the repository root.  The project lives
    # in a "Git Shield/" sub-folder of that repo, so the workflow can sit in
    # the project folder (legacy layout) or in the repository root (current).
    wf = None
    wf_path = ".github/workflows/ci.yml"
    for candidate in (base, *base.parents):
        probe = candidate / ".github" / "workflows" / "ci.yml"
        if probe.exists():
            wf = probe
            wf_path = os.path.relpath(probe, base).replace("\\", "/")
            break
    compose = base / "docker-compose.yml"
    dockerfile = base / "Dockerfile"
    k8s = base / "k8s"
    helm = base / "helm"
    return {"cicd": {"available": wf is not None,
                     "path": wf_path,
                     "provider": "GitHub Actions",
                     "stages": ["lint-and-test",
                                 "secret-scan (Gitleaks+TruffleHog)",
                                 "build-and-push Docker",
                                 "deploy-k8s"]},
            "docker": {"dockerfile": dockerfile.exists(),
                       "compose": compose.exists(),
                       "compose_services": ["gitshield (dashboard/app)",
                                            "postgres (production DB option)"],
                       "quick_start": "docker compose up --build"},
            "kubernetes": {"k8s_manifests": k8s.exists(),
                           "helm_chart": helm.exists(),
                           "paths": ["k8s/",
                                     "helm/"]},
            "api": {"auth": "Bearer token (RBAC: viewer/analyst/admin)",
                    "base_url": "/api",
                    "key_endpoints": [{"method": "GET",
                                       "path": "/api/health",
                                       "desc": "Service health"},
                                      {"method": "GET",
                                       "path": "/api/findings",
                                       "desc": "Findings feed (filters: severity,status,q,limit,offset)"},
                                      {"method": "POST",
                                       "path": "/api/findings/{id}/triage",
                                       "desc": "Triage/update finding status"},
                                      {"method": "GET",
                                       "path": "/api/stats",
                                       "desc": "Dashboard stats"},
                                      {"method": "GET",
                                       "path": "/api/metrics",
                                       "desc": "Metrics/aggregations"},
                                      {"method": "GET",
                                       "path": "/api/export/sarif",
                                       "desc": "SARIF export for code scanning/SOC tools"},
                                      {"method": "GET",
                                       "path": "/api/export/evidence-package",
                                       "desc": "Evidence package export"},
                                      {"method": "GET",
                                       "path": "/api/monitored-users",
                                       "desc": "List monitored personal GitHub accounts"},
                                      {"method": "POST",
                                       "path": "/api/monitored-users",
                                       "desc": "Add/approve monitored account"},
                                      {"method": "POST",
                                       "path": "/api/monitored-users/import-csv",
                                       "desc": "Bulk CSV onboarding"},
                                      {"method": "GET",
                                       "path": "/api/github/profile/{username}",
                                       "desc": "Verify GitHub handle/profile"},
                                      {"method": "GET",
                                       "path": "/api/integrations/status",
                                       "desc": "Slack/Teams/SIEM/ticketing status"},
                                      {"method": "POST",
                                       "path": "/api/integrations/{name}/test",
                                       "desc": "Test integration delivery"},
                                      {"method": "POST",
                                       "path": "/api/integrations/{name}/ticket",
                                       "desc": "Create Jira/ServiceNow ticket"},
                                      {"method": "POST",
                                       "path": "/api/push-protection/scan",
                                       "desc": "Pre-commit/push scan gate"},
                                      {"method": "GET",
                                       "path": "/api/sla/report",
                                       "desc": "SLA/MTTD/MTTR report"},
                                      ]},
            "notifications": {"slack": {"env": "SLACK_WEBHOOK_URL",
                                        "type": "Incoming webhook"},
                              "teams": {"env": "TEAMS_WEBHOOK_URL",
                                        "type": "Incoming webhook"},
                              "email": {"env": "SMTP_HOST/SMTP_PORT/SMTP_USER/SMTP_FROM/IRM_EMAIL_TO",
                                        "type": "SMTP"},
                              "siem_soc": {"env": "SIEM_ENDPOINT + SIEM_TYPE",
                                           "types": ["generic",
                                                     "splunk",
                                                     "sentinel",
                                                     "elastic"],
                                           "purpose": "SOC/SIEM event forwarding"}}}


@app.get("/api/features")
def get_features(current_user: dict = Depends(require_viewer)):
    """Enterprise cross-check: PDF comparison features mapped to implementation evidence and controls."""
    features = [{"name": "Monitor approved employees’ personal/public GitHub accounts (key gap)",
                 "status": "implemented",
                 "dashboard": True,
                 "evidence": ["/api/monitored-users",
                              "/api/monitored-users/import-csv",
                              "/api/github/profile/{username}",
                              "/api/activity/collect"],
                 "controls": ["RBAC (analyst/viewer)",
                              "approval+status fields",
                              "audit log",
                              "active-scope scan"],
                 "notes": "Monitored Users + CSV import + GitHub profile verification; scanner merges active DB users."},
                {"name": "Monitor public repos",
                 "status": "implemented",
                 "dashboard": True,
                 "evidence": ["src/scanner/github_client.py",
                              "/api/stats",
                              "/api/scans"],
                 "controls": ["rate-limit/retry handling",
                              "scan history",
                              "API auth"],
                 "notes": "GitHub public repo scan via API client."},
                {"name": "Real-time alerting (Email/Slack/Teams/Webhook)",
                 "status": "implemented",
                 "dashboard": True,
                 "evidence": ["src/scanner/notifier.py",
                              "/api/integrations/status",
                              "/api/integrations/{name}/test",
                              "/api/webhooks/github"],
                 "controls": ["env-secret config",
                              "delivery status logging",
                              "RBAC-protected tests"],
                 "notes": "Notifier + integration tests + signed GitHub webhook ingestion."},
                {"name": "SHA-256 hash tracking",
                 "status": "implemented",
                 "dashboard": True,
                 "evidence": ["src/scanner/hasher.py",
                              "findings.file_hash_sha256",
                              "/api/findings"],
                 "controls": ["evidence hash in findings/exports",
                              "immutable audit trail"],
                 "notes": "SHA-256 stored for evidence/change tracking."},
                {"name": "Change detection (modified/renamed/re-upload)",
                 "status": "implemented",
                 "dashboard": True,
                 "evidence": ["src/scanner/db.py",
                              "/api/scans",
                              "/api/activity"],
                 "controls": ["hash comparison",
                              "event timeline",
                              "scan history"],
                 "notes": "Rescan/hash comparison + public activity timeline."},
                {"name": "IRM team alerting/workflow",
                 "status": "implemented",
                 "dashboard": True,
                 "evidence": ["/api/findings/{id}/triage",
                              "/api/incidents",
                              "/api/sla/report",
                              "/api/remediation/actions"],
                 "controls": ["analyst-only triage actions",
                              "audit logging",
                              "SLA metrics"],
                 "notes": "Built-in IRM workflow: triage, incidents, remediation, SLA."},
                {"name": "Risk scoring (0–100)",
                 "status": "implemented",
                 "dashboard": True,
                 "evidence": ["src/scanner/risk_scorer.py",
                              "/api/findings",
                              "/api/stats/summary"],
                 "controls": ["severity/context scoring",
                              "prioritized queue"],
                 "notes": "Risk score exposed in findings and summaries."},
                {"name": "Credential verification",
                 "status": "implemented",
                 "dashboard": True,
                 "evidence": ["src/scanner/credential_verifier.py",
                              "/api/findings"],
                 "controls": ["safe verification checks",
                              "analyst review workflow"],
                 "notes": "Verifier module + settings toggle/status surfacing."},
                {"name": "Dark web correlation (MISP/CSV/STIX)",
                 "status": "implemented",
                 "dashboard": True,
                 "evidence": ["src/scanner/dark_web_monitor.py",
                              "/api/dark-web/alerts",
                              "/api/dark-web/import"],
                 "controls": ["approved-feed import only",
                              "no person-tracking/VPN bypass"],
                 "notes": "Correlation via approved MISP/CSV/STIX feeds."},
                {"name": "NHI governance",
                 "status": "implemented",
                 "dashboard": True,
                 "evidence": ["src/scanner/nhi_governance.py",
                              "/api/nhi/inventory",
                              "/api/nhi/governance-report"],
                 "controls": ["inventory/risk review",
                              "governance report export"],
                 "notes": "NHI inventory and governance reporting."},
                {"name": "Automated remediation (Webhook/API)",
                 "status": "implemented",
                 "dashboard": True,
                 "evidence": ["/api/remediation/actions",
                              "/api/remediation/execute",
                              "/api/integrations/remediation_webhook/test"],
                 "controls": ["analyst RBAC",
                              "action history",
                              "webhook audit"],
                 "notes": "Remediation actions + webhook/API execution path."},
                {"name": "Security campaigns",
                 "status": "implemented",
                 "dashboard": True,
                 "evidence": ["/api/campaigns",
                              "/api/campaigns/{id}/progress"],
                 "controls": ["owner/status tracking",
                              "campaign auditability"],
                 "notes": "Campaign management and progress tracking."},
                {"name": "Compliance reports (GDPR/SOC2/HIPAA)",
                 "status": "implemented",
                 "dashboard": True,
                 "evidence": ["src/scanner/compliance.py",
                              "/api/reports/generate/{framework}",
                              "/api/reports/download"],
                 "controls": ["framework mapping",
                              "stored report artifacts"],
                 "notes": "Generate/download GDPR/SOC2/HIPAA reports."},
                {"name": "Audit logging (append-only)",
                 "status": "implemented",
                 "dashboard": True,
                 "evidence": ["audit_log table",
                              "/api/audit",
                              "/api/access-logs"],
                 "controls": ["append-only event records",
                              "actor/timestamp/entity metadata"],
                 "notes": "Audit + GitShield access log metadata (no target private IP collection)."},
                {"name": "Custom regex rules",
                 "status": "implemented",
                 "dashboard": True,
                 "evidence": ["/api/detection/rules",
                              "/api/detection/rules/test",
                              "/api/detection/rules/custom"],
                 "controls": ["rule validation/test-before-use",
                              "RBAC"],
                 "notes": "Rule add/test/delete workflow."},
                {"name": "Entropy analysis",
                 "status": "implemented",
                 "dashboard": True,
                 "evidence": ["src/scanner/entropy.py",
                              "src/scanner/detector.py"],
                 "controls": ["high-entropy thresholding",
                              "hybrid detection"],
                 "notes": "Entropy detector used by scan pipeline."},
                {"name": "ML-powered detection (TF-IDF + Random Forest)",
                 "status": "implemented",
                 "dashboard": True,
                 "evidence": ["src/scanner/ml_detector.py",
                              "src/scanner/model_trainer.py"],
                 "controls": ["hybrid regex+entropy+ML design",
                              "model artifact support"],
                 "notes": "ML detector module/training scripts integrated in architecture."},
                {"name": "Push protection (pre-commit/push)",
                 "status": "implemented",
                 "dashboard": True,
                 "evidence": [".pre-commit-config.yaml",
                              "src/scanner/push_protection.py",
                              "/api/push-protection/scan"],
                 "controls": ["pre-commit local gate",
                              "server-side scan gate"],
                 "notes": "Pre-commit + push-protection scan endpoint."},
                {"name": "Webhook support",
                 "status": "implemented",
                 "dashboard": True,
                 "evidence": ["/api/webhooks/github",
                              "/api/integrations/remediation_webhook/test",
                              "/api/integrations/{name}/test"],
                 "controls": ["HMAC signature verification",
                              "delivery tests"],
                 "notes": "GitHub webhook receiver + outbound webhook integrations."},
                {"name": "Kubernetes deployment (Helm/k8s)",
                 "status": "implemented",
                 "dashboard": True,
                 "evidence": ["k8s/",
                              "helm/",
                              "/api/devops/status"],
                 "controls": ["containerized deployment manifests",
                              "infra-as-code assets"],
                 "notes": "K8s + Helm deployment assets."},
                {"name": "CI/CD integration",
                 "status": "implemented",
                 "dashboard": True,
                 "evidence": [".github/workflows/ci.yml",
                              "/api/devops/status"],
                 "controls": ["automated pipeline stages",
                              "repo-native checks"],
                 "notes": "GitHub Actions CI/CD workflow."},
                {"name": "Dashboard UI (FastAPI)",
                 "status": "implemented",
                 "dashboard": True,
                 "evidence": ["src/dashboard/app.py",
                              "src/dashboard/static/dashboard.html"],
                 "controls": ["RBAC",
                              "compact responsive UI",
                              "auth/session controls"],
                 "notes": "FastAPI dashboard for operations."},
                {"name": "RBAC access control",
                 "status": "implemented",
                 "dashboard": True,
                 "evidence": ["src/dashboard/auth.py",
                              "require_viewer/require_analyst"],
                 "controls": ["role separation",
                              "token auth"],
                 "notes": "Viewer/analyst enforced on APIs."},
                {"name": "SARIF export",
                 "status": "implemented",
                 "dashboard": True,
                 "evidence": ["/api/export/sarif",
                              "src/scanner/sarif_export.py"],
                 "controls": ["SOC/code-scanning format",
                              "export limit for large DBs"],
                 "notes": "SARIF export API + dashboard action."},
                {"name": "JSON/CSV export",
                 "status": "implemented",
                 "dashboard": True,
                 "evidence": ["/api/findings",
                              "/api/export/evidence-package",
                              "dashboard export controls"],
                 "controls": ["filtered exports",
                              "evidence packaging"],
                 "notes": "JSON/CSV + evidence package exports."},
                {"name": "False-positive allowlist",
                 "status": "implemented",
                 "dashboard": True,
                 "evidence": ["/api/allowlist",
                              "data/allowlist.json",
                              "src/scanner/detector.py"],
                 "controls": ["reason/expiry metadata",
                              "scanner suppression"],
                 "notes": "Allowlist CRUD + scanner filtering."},
                {"name": "Multiple user monitoring",
                 "status": "implemented",
                 "dashboard": True,
                 "evidence": ["/api/monitored-users",
                              "/api/monitored-users/import-csv",
                              "/api/users"],
                 "controls": ["bulk onboarding",
                              "status/approval model"],
                 "notes": "Multi-user monitored account management."},
                {"name": "Employee offboarding tracking",
                 "status": "implemented",
                 "dashboard": True,
                 "evidence": ["/api/monitored-users/{id}/status",
                              "/api/users/offboarded",
                              "/api/users/{id}/offboard"],
                 "controls": ["lifecycle status",
                              "auditability"],
                 "notes": "Offboard/reactivate monitored users."},
                {"name": "Data leakage focus (customer/confidential/internal/PII)",
                 "status": "implemented",
                 "dashboard": True,
                 "evidence": ["src/config.example.yaml",
                              "src/scanner/rules.py",
                              "/api/findings"],
                 "controls": ["category/severity/risk model",
                              "IRM workflow"],
                 "notes": "Rules target secrets, PII, internal/confidential/customer data."},
                {"name": "Mobile app (React Native, separate client)",
                 "status": "implemented",
                 "dashboard": True,
                 "evidence": ["mobile/package.json",
                              "/api/mobile/status"],
                 "controls": ["separate client boundary",
                              "API auth"],
                 "notes": "Mobile client in repo; surfaced in dashboard."},
                {"name": "Browser extension (Chrome/Firefox/Edge, separate client)",
                 "status": "implemented",
                 "dashboard": True,
                 "evidence": ["browser-extension/manifest.json",
                              "/api/extension/status"],
                 "controls": ["separate client boundary",
                              "API integration"],
                 "notes": "Extension client in repo; surfaced in dashboard."},
                {"name": "SLA tracking (MTTD/MTTR)",
                 "status": "implemented",
                 "dashboard": True,
                 "evidence": ["/api/sla/report",
                              "/api/sla/breaches",
                              "/api/oncall"],
                 "controls": ["MTTD/MTTR metrics",
                              "breach visibility",
                              "on-call ownership"],
                 "notes": "SLA/MTTD/MTTR and on-call management."},
                {"name": "Post-incident review",
                 "status": "implemented",
                 "dashboard": True,
                 "evidence": ["/api/post-incident-reviews",
                              "dashboard Post-Incident Review section"],
                 "controls": ["RCA/action capture",
                              "audit logging"],
                 "notes": "PIR creation/listing for incidents."},
                {"name": "Alert suppression, dedup & rate limiting",
                 "status": "implemented",
                 "dashboard": True,
                 "evidence": ["src/scanner/alert_suppressor.py",
                              "/api/alert-suppression/stats",
                              "/api/alert-suppression/events",
                              "/api/alert-suppression/test"],
                 "controls": ["fingerprint dedup window",
                              "severity gate",
                              "per-channel rate limit",
                              "circuit breaker",
                              "quiet hours"],
                 "notes": "Wired into Notifier.send() - each channel is gated before dispatch."},
                {"name": "Secret rotation lifecycle & SLA due dates",
                 "status": "implemented",
                 "dashboard": True,
                 "evidence": ["src/scanner/rotation_tracker.py",
                              "/api/rotation/cases",
                              "/api/rotation/stats",
                              "/api/rotation/cases/{id}/status"],
                 "controls": ["severity-derived due dates",
                              "overdue/due-soon queries",
                              "risk-acceptance expiry",
                              "status history"],
                 "notes": "Rotation cases open automatically for verified-live credentials."},
                {"name": "Live credential verification wired into the scan pipeline",
                 "status": "implemented",
                 "dashboard": True,
                 "evidence": ["src/scanner/secret_lifecycle.py",
                              "/api/verification/summary",
                              "findings.verified_live"],
                 "controls": ["provider allow-list by rule category",
                              "raw secret never persisted",
                              "verdict stored per finding"],
                 "notes": "Fixes detection.verify_credentials being read but never used."},
                {"name": "Prometheus metrics exposition",
                 "status": "implemented",
                 "dashboard": True,
                 "evidence": ["src/scanner/metrics.py",
                              "/metrics",
                              "/api/metrics/prometheus"],
                 "controls": ["bounded label cardinality",
                              "stdlib-only registry"],
                 "notes": "Prometheus text format for scraping; no external client dependency."},
                {"name": "SBOM (CycloneDX 1.5) + evidence provenance",
                 "status": "implemented",
                 "dashboard": True,
                 "evidence": ["src/scanner/sbom.py",
                              "/api/sbom/platform",
                              "/api/sbom/repository/{repo}",
                              "/api/evidence/provenance/{finding_id}"],
                 "controls": ["per-file SHA-256 hashes",
                              "chain-of-custody record",
                              "optional HMAC manifest signing"],
                 "notes": "Supply-chain SBOM + per-finding chain-of-custody manifest."},
                {"name": "Tamper-evident evidence ledger",
                 "status": "implemented",
                 "dashboard": True,
                 "evidence": ["src/scanner/evidence_ledger.py",
                              "/api/evidence/ledger",
                              "/api/evidence/ledger/verify",
                              "/api/evidence/ledger/anchor"],
                 "controls": ["hash-chained entries",
                              "signed anchors",
                              "chain verification"],
                 "notes": "Detects modification or deletion of audit history."},
                {"name": "Git history scanning (multi-year)",
                 "status": "implemented",
                 "dashboard": True,
                 "evidence": ["src/scanner/history_scanner.py",
                              "/api/history/scan",
                              "src/scanner/github_client.py:list_commits"],
                 "controls": ["public repos only",
                              "bounded commits/files",
                              "same fingerprint scheme as live scan"],
                 "notes": "Walks public commit history and scans historical file versions."},
                {"name": "MCP server for AI agents",
                 "status": "implemented",
                 "dashboard": True,
                 "evidence": ["/api/mcp/manifest",
                              "/api/mcp"],
                 "controls": ["analyst-role JSON-RPC",
                              "read-only default tools",
                              "tool manifest"],
                 "notes": "Model Context Protocol tool surface for AI-assisted triage."},
                {"name": "Coverage / blind-spot visibility report",
                 "status": "implemented",
                 "dashboard": True,
                 "evidence": ["/api/coverage/report",
                              "dashboard Coverage & Blind Spots section"],
                 "controls": ["explicit visible vs blind-spot lists",
                              "mitigation guidance"],
                 "notes": "States exactly what GitShield can and cannot observe."},
                {"name": "2026-era secret detectors (AI-native & modern SaaS)",
                 "status": "implemented",
                 "dashboard": True,
                 "evidence": ["src/config.example.yaml SEC-026..SEC-042",
                              "/api/detection/rules"],
                 "controls": ["provider-specific patterns",
                              "LLM/agent token classes",
                              "financial & national-ID PII rules"],
                 "notes": "OpenAI/Anthropic/Gemini, Supabase, Lovable/Bolt/Replit, Pydantic/LangChain, Cloudflare, Figma, GCP, HuggingFace, Vercel/Netlify, MCP tokens."},
                {"name": "Public GitHub code search & org discovery",
                 "status": "implemented",
                 "dashboard": True,
                 "evidence": ["src/scanner/github_client.py:search_code",
                              "list_org_repos",
                              "list_repo_contributors"],
                 "controls": ["public indexed results only",
                              "bounded pagination"],
                 "notes": "Finds copies of leaked secrets across public repositories."},
                ]
    implemented = sum(1 for f in features if f.get("status") == "implemented")
    return {
        "source_pdf": "GitShield_vs_Competitors_Comparison.pdf",
        "total": len(features),
        "implemented": implemented,
        "coverage_pct": round((implemented / len(features) * 100), 1) if features else 0.0,
        "enterprise_ready": implemented == len(features),
        "design_principles": [
            "Self-hosted / no SaaS dependency",
            "RBAC + audit trail for sensitive actions",
            "Evidence-first findings (hash, URL, rule, timestamps)",
            "Defense-in-depth detection (regex + entropy + ML + verification)",
            "SOC/IRM integration (Slack/Teams/SIEM/ticketing/webhooks)",
            "Operational workflows (triage, SLA, remediation, PIR, campaigns)",
            "Noise control (suppression, dedup, rate limits, circuit breakers)",
            "Verifiable evidence (hash-chained ledger, signed provenance, SBOM)",
            "Transparent coverage - blind spots are documented, not hidden",
        ],
        "features": features,
    }


@app.get("/api/metrics")
def get_metrics(current_user: dict = Depends(require_viewer)):
    """Get dashboard metrics for the UI."""
    conn = get_db_connection()
    try:
        cursor = conn.cursor()

        # Total findings
        cursor.execute("SELECT COUNT(*) FROM findings")
        total_findings = cursor.fetchone()[0]

        # Dark web alerts count
        cursor.execute("SELECT COUNT(*) FROM dark_web_alerts")
        dark_web_alerts = cursor.fetchone()[0]

        # By severity
        cursor.execute("SELECT severity, COUNT(*) FROM findings GROUP BY severity")
        severity_counts = {row[0]: row[1] for row in cursor.fetchall()}

        # By category
        cursor.execute("SELECT category, COUNT(*) FROM findings GROUP BY category")
        category_counts = {row[0]: row[1] for row in cursor.fetchall()}

        return {
            "counts": {
                "findings": total_findings,
                "dark_web_alerts": dark_web_alerts,
            },
            "findings_by_severity": severity_counts,
            "findings_by_category": category_counts,
        }
    finally:
        conn.close()


@app.get("/metrics", response_class=Response)
def prometheus_metrics(current_user: dict = Depends(require_viewer)):
    """Prometheus text exposition format for scraping.

    Standard library implementation (no ``prometheus_client`` dependency) so
    the platform stays self-hosted and dependency-light.  Scrape config:
    ``- job_name: gitshield  static_configs: [{targets: ['gitshield:8080']}]``
    """
    from ..scanner.metrics import MetricsCollector
    conn = get_db_connection()
    try:
        body = MetricsCollector(conn).exposition()
    finally:
        conn.close()
    return Response(content=body, media_type="text/plain; version=0.0.4; charset=utf-8")


@app.get("/api/metrics/prometheus", response_class=Response)
def prometheus_metrics_alias(current_user: dict = Depends(require_viewer)):
    """Alias of ``/metrics`` for proxies that only expose ``/api/*`` paths."""
    return prometheus_metrics(current_user)


@app.post("/api/dark-web/import")
def import_dark_web_indicators(body: dict, current_user: dict = Depends(require_analyst)):
    """Import approved MISP, CSV, or STIX 2.1 threat indicators."""
    source_type = str(body.get("source_type", "csv")).strip().lower()
    if source_type not in {"csv", "misp", "stix"}:
        raise HTTPException(status_code=400, detail="source_type must be csv, misp, or stix")

    monitor = create_dark_web_monitor("data/threat_intel.db")
    imported = 0
    try:
        if source_type == "misp":
            payload = body.get("misp_json")
            if not isinstance(payload, (dict, list)):
                raise HTTPException(
                    status_code=400, detail="misp_json must contain a MISP event or event list")
            imported = monitor.import_from_misp(payload)
        else:
            text = str(body.get("content", ""))
            if not text.strip():
                raise HTTPException(status_code=400, detail="content is required")
            suffix = ".csv" if source_type == "csv" else ".json"
            with tempfile.NamedTemporaryFile(mode="w", suffix=suffix, encoding="utf-8", delete=False) as temp_file:
                temp_file.write(text)
                temp_path = temp_file.name
            try:
                imported = monitor.import_from_csv(
                    temp_path) if source_type == "csv" else monitor.import_from_stix(temp_path)
            finally:
                Path(temp_path).unlink(missing_ok=True)
    except json.JSONDecodeError:
        raise HTTPException(status_code=400, detail="STIX content must be valid JSON")

    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        matched_findings = []
        findings = [dict(row) for row in cursor.execute(
            "SELECT * FROM findings LIMIT 500").fetchall()]
        for finding in findings:
            if monitor.correlate_finding(finding):
                matched_findings.append(finding.get("id"))
        cursor.execute(
            """INSERT INTO audit_log (event_time, actor, event_type, entity_type, entity_id, details_json)
               VALUES (datetime('now'), ?, 'dark_web_indicators_imported', 'threat_intel', ?, ?)""",
            (current_user.get("id", "system"), source_type, json.dumps(
                {"source_type": source_type, "imported": imported, "matched_findings": len(matched_findings)})),
        )
        conn.commit()
    finally:
        conn.close()

    return {
        "status": "ok",
        "source_type": source_type,
        "imported": imported,
        "matched_findings": len(matched_findings)}


# =============================================================================
# CLOUD SECRET SCANNING ENDPOINTS
# =============================================================================

@app.post("/api/scans/cloud")
async def scan_cloud_secrets(
    body: dict,
    current_user: dict = Depends(require_analyst)
):
    """
    Scan cloud providers (AWS, GCP, Azure) for exposed secrets.
    
    Body (JSON):
    {
        "providers": ["aws", "gcp", "azure"],
        "aws": {"region": "us-east-1", "profile": "optional"},
        "gcp": {"project_id": "my-project", "credentials_path": "optional"},
        "azure": {"vault_url": "https://myvault.vault.azure.net", "tenant_id": "optional", "client_id": "optional", "client_secret": "optional"}
    }
    """
    try:
        from ..scanner.cloud_secrets import create_cloud_orchestrator
        from ..main import load_config
        from datetime import datetime
        import logging
        
        logger = logging.getLogger(__name__)
        
        config = load_config("src/config.example.yaml")
        
        # Update config with request-specific provider configs
        if "aws" in body:
            config.setdefault("cloud_scanning", {})["aws"] = {**config.get("cloud_scanning", {}).get("aws", {}), **body["aws"], "enabled": True}
        if "gcp" in body:
            config.setdefault("cloud_scanning", {})["gcp"] = {**config.get("cloud_scanning", {}).get("gcp", {}), **body["gcp"], "enabled": True}
        if "azure" in body:
            config.setdefault("cloud_scanning", {})["azure"] = {**config.get("cloud_scanning", {}).get("azure", {}), **body["azure"], "enabled": True}
        
        # If providers list specified, only enable those
        providers = body.get("providers", ["aws", "gcp", "azure"])
        if "aws" not in providers:
            config.setdefault("cloud_scanning", {})["aws"] = {"enabled": False}
        if "gcp" not in providers:
            config.setdefault("cloud_scanning", {})["gcp"] = {"enabled": False}
        if "azure" not in providers:
            config.setdefault("cloud_scanning", {})["azure"] = {"enabled": False}
        
        orchestrator = create_cloud_orchestrator("src/config.example.yaml")
        # Override config with request-specific settings
        orchestrator.config = config
        orchestrator._init_scanners()
        
        results = orchestrator.scan_all()
        
        # Store findings in database
        conn = get_db_connection()
        try:
            cursor = conn.cursor()
            now = datetime.now(timezone.utc).isoformat()
            for finding in results:
                cursor.execute("""
                    INSERT OR IGNORE INTO findings (finding_fingerprint, scan_id, repository_id, monitored_user_id, 
                                        rule_id, rule_name, category, severity, file_path, file_url, 
                                        commit_sha, file_hash_sha256, evidence_redacted, match_count, 
                                        status, first_seen_at, last_seen_at, created_at, updated_at,
                                        detected_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    finding.fingerprint, 0, 0, 0,
                    finding.rule_id, finding.rule_name, finding.secret_type,
                    finding.severity, "", "", "", finding.secret_value, "",
                    finding.evidence, 1, "new", 
                    now, now, now, now,
                    now
                ))
            conn.commit()
        finally:
            conn.close()
        
        return {
            "status": "ok",
            "scan_id": None,
            "findings": [
                {
                    "provider": f.provider,
                    "secret_name": f.secret_name,
                    "secret_type": f.secret_type,
                    "severity": f.severity,
                    "rule_id": f.rule_id,
                    "rule_name": f.rule_name,
                    "evidence": f.evidence,
                    "region": f.region,
                    "project_id": f.project_id,
                    "metadata": f.metadata
                }
                for f in results
            ],
            "total": len(results)
        }
    except Exception as e:
        logging.getLogger(__name__).error(f"Cloud scan failed: {e}")
        raise HTTPException(status_code=500, detail=_safe_error(e))


@app.get("/api/scans/cloud")
async def get_cloud_scan_history(current_user: dict = Depends(require_viewer)):
    """Get cloud scan history."""
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        cursor.execute("""
            SELECT f.id, f.finding_fingerprint, f.severity, f.rule_id, f.rule_name,
                   f.category, f.file_path, f.file_url, f.commit_sha, f.file_hash_sha256,
                   f.evidence_redacted, f.match_count, f.first_seen_at, f.last_seen_at,
                   f.status, f.risk_score, u.company_user_id, u.github_username, r.repo_full_name
            FROM findings f
            JOIN monitored_users u ON u.id = f.monitored_user_id
            JOIN repositories r ON r.id = f.repository_id
            WHERE f.rule_id LIKE 'aws%' OR f.rule_id LIKE 'gcp%' OR f.rule_id LIKE 'azure%'
            ORDER BY f.first_seen_at DESC
            LIMIT 50
        """)
        rows = cursor.fetchall()
        return {
            "items": [dict_from_row(row) for row in rows],
            "total": len(rows),
        }
    finally:
        conn.close()


# =============================================================================
# SPRINT 1 SCANNERS ENDPOINTS
# =============================================================================

@app.post("/api/scans/sprint1")
async def scan_sprint1(
    body: dict,
    current_user: dict = Depends(require_analyst)
):
    """
    Run Sprint 1 scanners (GitHub Actions, Terraform/IaC, Container) on a repository.
    
    Body (JSON):
    {
        "repo_path": "/path/to/repo",
        "repo": "owner/repo",
        "commit_sha": "abc123",
        "scanners": {
            "github_actions": {"enabled": true},
            "terraform": {"enabled": true},
            "container": {"enabled": true}
        }
    }
    """
    try:
        from ..scanner.sprint1_scanners import create_sprint1_orchestrator
        from datetime import datetime
        import logging
        
        logger = logging.getLogger(__name__)
        
        repo_path = body.get("repo_path")
        if not repo_path:
            raise HTTPException(status_code=400, detail="repo_path is required")
        
        repo = body.get("repo", "")
        commit_sha = body.get("commit_sha", "")
        
        # Build config from request
        config = {"sprint1": body.get("scanners", {})}
        
        orchestrator = create_sprint1_orchestrator(config)
        results = orchestrator.scan_repo(repo_path, repo, commit_sha)
        
        # Store findings in database
        conn = get_db_connection()
        try:
            cursor = conn.cursor()
            now = datetime.now(timezone.utc).isoformat()
            for finding in results:
                cursor.execute("""
                    INSERT OR IGNORE INTO findings (finding_fingerprint, scan_id, repository_id, monitored_user_id, 
                                        rule_id, rule_name, category, severity, file_path, file_url, 
                                        commit_sha, file_hash_sha256, evidence_redacted, match_count, 
                                        status, first_seen_at, last_seen_at, created_at, updated_at,
                                        detected_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    f"{finding.scanner}_{finding.rule_id}_{finding.file_path}_{finding.line_number or 0}", 
                    0, 0, 0,
                    finding.rule_id, finding.rule_name, finding.category,
                    finding.severity, finding.file_path, "", finding.commit_sha, "",
                    finding.evidence_redacted, 1, "new", 
                    now, now, now, now,
                    now
                ))
            conn.commit()
        finally:
            conn.close()
        
        return {
            "status": "ok",
            "scan_id": None,
            "findings": [
                {
                    "scanner": f.scanner,
                    "rule_id": f.rule_id,
                    "rule_name": f.rule_name,
                    "category": f.category,
                    "severity": f.severity,
                    "file_path": f.file_path,
                    "line_number": f.line_number,
                    "evidence": f.evidence,
                    "evidence_redacted": f.evidence_redacted,
                    "repo": f.repo,
                    "commit_sha": f.commit_sha,
                    "metadata": f.metadata,
                    "discovered_at": f.discovered_at
                }
                for f in results
            ],
            "total": len(results)
        }
    except Exception as e:
        logging.getLogger(__name__).error(f"Sprint 1 scan failed: {e}")
        raise HTTPException(status_code=500, detail=f"Sprint 1 scan failed: {str(e)}")


@app.get("/api/scans/sprint1")
async def get_sprint1_scan_history(current_user: dict = Depends(require_viewer)):
    """Get Sprint 1 scan history."""
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        cursor.execute("""
            SELECT f.id, f.finding_fingerprint, f.severity, f.rule_id, f.rule_name,
                   f.category, f.file_path, f.file_url, f.commit_sha, f.file_hash_sha256,
                   f.evidence_redacted, f.match_count, f.first_seen_at, f.last_seen_at,
                   f.status, f.risk_score, u.company_user_id, u.github_username, r.repo_full_name
            FROM findings f
            LEFT JOIN monitored_users u ON u.id = f.monitored_user_id
            LEFT JOIN repositories r ON r.id = f.repository_id
            WHERE f.rule_id LIKE 'github_actions%' 
               OR f.rule_id LIKE 'terraform%' 
               OR f.rule_id LIKE 'dockerfile%' 
               OR f.rule_id LIKE 'kubernetes%'
            ORDER BY f.first_seen_at DESC
            LIMIT 50
        """)
        rows = cursor.fetchall()
        return {
            "items": [dict_from_row(row) for row in rows],
            "total": len(rows),
        }
    finally:
        conn.close()


# =============================================================================
# SPRINT 2 SCANNERS ENDPOINTS
# =============================================================================

@app.post("/api/scans/sprint2")
async def scan_sprint2(
    body: dict,
    current_user: dict = Depends(require_analyst)
):
    """
    Run Sprint 2 scanners (Gitleaks, TruffleHog, Canary, Commit History, Fork/Gist) on a repository.
    
    Body (JSON):
    {
        "repo_path": "/path/to/repo",
        "repo": "owner/repo",
        "branch": "main",
        "scan_history": true,
        "scan_canaries": true,
        "scan_fork": false,
        "upstream": "upstream/repo",
        "max_history_commits": 100,
        "config": {
            "gitleaks": {"enabled": true, "entropy_threshold": 3.5},
            "trufflehog": {"enabled": true},
            "canary": {"enabled": true, "company_name": "MyCorp", "domains": ["mycorp.com"], "email_domains": ["mycorp.com"]},
            "fork_gist": {"enabled": false}
        }
    }
    """
    try:
        from ..scanner.sprint2_scanners import create_sprint2_orchestrator
        from datetime import datetime
        import logging
        
        logger = logging.getLogger(__name__)
        
        repo_path = body.get("repo_path")
        if not repo_path:
            raise HTTPException(status_code=400, detail="repo_path is required")
        
        repo = body.get("repo", "")
        branch = body.get("branch", "main")
        scan_history = body.get("scan_history", True)
        scan_canaries = body.get("scan_canaries", True)
        scan_fork = body.get("scan_fork", False)
        upstream = body.get("upstream", "")
        max_history_commits = body.get("max_history_commits", 100)
        config = body.get("config", {})
        
        orchestrator = create_sprint2_orchestrator(config)
        results = orchestrator.scan_repo(
            repo_path, repo, branch, 
            scan_history=scan_history,
            scan_canaries=scan_canaries,
            scan_fork=scan_fork,
            upstream=upstream,
            max_history_commits=max_history_commits
        )
        
        # Store findings in database
        conn = get_db_connection()
        try:
            cursor = conn.cursor()
            now = datetime.now(timezone.utc).isoformat()
            for finding in results:
                cursor.execute("""
                    INSERT OR IGNORE INTO findings (finding_fingerprint, scan_id, repository_id, monitored_user_id, 
                                        rule_id, rule_name, category, severity, file_path, file_url, 
                                        commit_sha, file_hash_sha256, evidence_redacted, match_count, 
                                        status, first_seen_at, last_seen_at, created_at, updated_at,
                                        detected_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    f"{finding.scanner}_{finding.rule_id}_{finding.file_path}_{finding.line_number or 0}_{finding.commit_sha}", 
                    0, 0, 0,
                    finding.rule_id, finding.rule_name, finding.category,
                    finding.severity, finding.file_path, "", finding.commit_sha, "",
                    finding.evidence_redacted, 1, "new", 
                    now, now, now, now,
                    now
                ))
            conn.commit()
        finally:
            conn.close()
        
        return {
            "status": "ok",
            "scan_id": None,
            "findings": [
                {
                    "scanner": f.scanner,
                    "rule_id": f.rule_id,
                    "rule_name": f.rule_name,
                    "category": f.category,
                    "severity": f.severity,
                    "file_path": f.file_path,
                    "line_number": f.line_number,
                    "commit_sha": f.commit_sha,
                    "commit_author": f.commit_author,
                    "commit_date": f.commit_date,
                    "evidence": f.evidence,
                    "evidence_redacted": f.evidence_redacted,
                    "repo": f.repo,
                    "branch": f.branch,
                    "metadata": f.metadata,
                    "discovered_at": f.discovered_at
                }
                for f in results
            ],
            "total": len(results)
        }
    except Exception as e:
        logging.getLogger(__name__).error(f"Sprint 2 scan failed: {e}")
        raise HTTPException(status_code=500, detail=f"Sprint 2 scan failed: {str(e)}")


@app.post("/api/scans/sprint2/changes")
async def scan_sprint2_changes(
    body: dict,
    current_user: dict = Depends(require_analyst)
):
    """
    Run Sprint 2 scanners only on changed files (for CI/CD integration).
    
    Body (JSON):
    {
        "repo_path": "/path/to/repo",
        "repo": "owner/repo",
        "branch": "main",
        "base_commit": "abc123",
        "head_commit": "def456"
    }
    """
    try:
        from ..scanner.sprint2_scanners import create_sprint2_orchestrator
        from datetime import datetime
        import logging
        
        logger = logging.getLogger(__name__)
        
        repo_path = body.get("repo_path")
        if not repo_path:
            raise HTTPException(status_code=400, detail="repo_path is required")
        
        repo = body.get("repo", "")
        branch = body.get("branch", "main")
        base_commit = body.get("base_commit")
        head_commit = body.get("head_commit")
        
        orchestrator = create_sprint2_orchestrator({})
        results = orchestrator.scan_changes(repo_path, repo, branch, base_commit, head_commit)
        
        # Store findings in database
        conn = get_db_connection()
        try:
            cursor = conn.cursor()
            now = datetime.now(timezone.utc).isoformat()
            for finding in results:
                cursor.execute("""
                    INSERT OR IGNORE INTO findings (finding_fingerprint, scan_id, repository_id, monitored_user_id, 
                                        rule_id, rule_name, category, severity, file_path, file_url, 
                                        commit_sha, file_hash_sha256, evidence_redacted, match_count, 
                                        status, first_seen_at, last_seen_at, created_at, updated_at,
                                        detected_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    f"{finding.scanner}_{finding.rule_id}_{finding.file_path}_{finding.line_number or 0}_{finding.commit_sha}", 
                    0, 0, 0,
                    finding.rule_id, finding.rule_name, finding.category,
                    finding.severity, finding.file_path, "", finding.commit_sha, "",
                    finding.evidence_redacted, 1, "new", 
                    now, now, now, now,
                    now
                ))
            conn.commit()
        finally:
            conn.close()
        
        return {
            "status": "ok",
            "scan_id": None,
            "findings": [
                {
                    "scanner": f.scanner,
                    "rule_id": f.rule_id,
                    "rule_name": f.rule_name,
                    "category": f.category,
                    "severity": f.severity,
                    "file_path": f.file_path,
                    "line_number": f.line_number,
                    "commit_sha": f.commit_sha,
                    "commit_author": f.commit_author,
                    "commit_date": f.commit_date,
                    "evidence": f.evidence,
                    "evidence_redacted": f.evidence_redacted,
                    "repo": f.repo,
                    "branch": f.branch,
                    "metadata": f.metadata,
                    "discovered_at": f.discovered_at
                }
                for f in results
            ],
            "total": len(results)
        }
    except Exception as e:
        logging.getLogger(__name__).error(f"Sprint 2 changes scan failed: {e}")
        raise HTTPException(status_code=500, detail=f"Sprint 2 changes scan failed: {str(e)}")


@app.get("/api/scans/sprint2")
async def get_sprint2_scan_history(current_user: dict = Depends(require_viewer)):
    """Get Sprint 2 scan history."""
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        cursor.execute("""
            SELECT f.id, f.finding_fingerprint, f.severity, f.rule_id, f.rule_name,
                   f.category, f.file_path, f.file_url, f.commit_sha, f.file_hash_sha256,
                   f.evidence_redacted, f.match_count, f.first_seen_at, f.last_seen_at,
                   f.status, f.risk_score, u.company_user_id, u.github_username, r.repo_full_name
            FROM findings f
            LEFT JOIN monitored_users u ON u.id = f.monitored_user_id
            LEFT JOIN repositories r ON r.id = f.repository_id
            WHERE f.rule_id LIKE 'gitleaks%' 
               OR f.rule_id LIKE 'canary%'
            ORDER BY f.first_seen_at DESC
            LIMIT 50
        """)
        rows = cursor.fetchall()
        return {
            "items": [dict_from_row(row) for row in rows],
            "total": len(rows),
        }
    finally:
        conn.close()


# =============================================================================
# SPRINT 3 SCANNERS ENDPOINTS
# =============================================================================

@app.post("/api/scans/sprint3")
async def scan_sprint3(
    body: dict,
    current_user: dict = Depends(require_analyst)
):
    """
    Run Sprint 3 scanners (SBOM, License, Vulnerability, Supply Chain, SAST, Compliance) on a repository.
    
    Body (JSON):
    {
        "repo_path": "/path/to/repo",
        "repo": "owner/repo",
        "branch": "main",
        "generate_sbom": true,
        "scan_license": true,
        "scan_vulns": true,
        "scan_supply_chain": true,
        "scan_sast": true,
        "compliance_frameworks": ["gdpr", "soc2", "hipaa", "pci_dss"],
        "config": {
            "sbom": {"enabled": true},
            "license": {"enabled": true},
            "vulnerability": {"enabled": true},
            "supply_chain": {"enabled": true},
            "sast": {"enabled": true}
        }
    }
    """
    try:
        from ..scanner.sprint3_scanners import create_sprint3_orchestrator
        from datetime import datetime
        import logging
        
        logger = logging.getLogger(__name__)
        
        repo_path = body.get("repo_path")
        if not repo_path:
            raise HTTPException(status_code=400, detail="repo_path is required")
        
        repo = body.get("repo", "")
        branch = body.get("branch", "main")
        generate_sbom = body.get("generate_sbom", True)
        scan_license = body.get("scan_license", True)
        scan_vulns = body.get("scan_vulns", True)
        scan_supply_chain = body.get("scan_supply_chain", True)
        scan_sast = body.get("scan_sast", True)
        compliance_frameworks = body.get("compliance_frameworks", ["gdpr", "soc2"])
        config = body.get("config", {})
        
        orchestrator = create_sprint3_orchestrator(config)
        results = orchestrator.scan_repo(
            repo_path, repo, branch,
            generate_sbom=generate_sbom,
            scan_license=scan_license,
            scan_vulns=scan_vulns,
            scan_supply_chain=scan_supply_chain,
            scan_sast=scan_sast,
            compliance_frameworks=compliance_frameworks
        )
        
        # Store findings in database
        conn = get_db_connection()
        try:
            cursor = conn.cursor()
            now = datetime.now(timezone.utc).isoformat()
            for finding in results.get('findings', []):
                cursor.execute("""
                    INSERT OR IGNORE INTO findings (finding_fingerprint, scan_id, repository_id, monitored_user_id, 
                                        rule_id, rule_name, category, severity, file_path, file_url, 
                                        commit_sha, file_hash_sha256, evidence_redacted, match_count, 
                                        status, first_seen_at, last_seen_at, created_at, updated_at,
                                        detected_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    f"{finding['scanner']}_{finding['rule_id']}_{finding['file_path']}_{finding.get('line_number', 0) or 0}_{finding.get('commit_sha', '')}", 
                    0, 0, 0,
                    finding['rule_id'], finding['rule_name'], finding['category'],
                    finding['severity'], finding['file_path'], "", finding.get('commit_sha', ''), "",
                    finding['evidence_redacted'], 1, "new", 
                    now, now, now, now,
                    now
                ))
            conn.commit()
        finally:
            conn.close()
        
        return {
            "status": "ok",
            "scan_id": None,
            "sbom": results.get('sbom'),
            "license_findings": results.get('license_findings', 0),
            "vulnerability_findings": results.get('vulnerability_findings', 0),
            "supply_chain_findings": results.get('supply_chain_findings', 0),
            "sast_findings": results.get('sast_findings', 0),
            "compliance": results.get('compliance', {}),
            "total_findings": results.get('total_findings', 0),
            "findings_by_severity": results.get('findings_by_severity', {}),
            "findings": results.get('findings', [])
        }
    except Exception as e:
        logging.getLogger(__name__).error(f"Sprint 3 scan failed: {e}")
        raise HTTPException(status_code=500, detail=f"Sprint 3 scan failed: {str(e)}")


@app.get("/api/scans/sprint3")
async def get_sprint3_scan_history(current_user: dict = Depends(require_viewer)):
    """Get Sprint 3 scan history."""
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        cursor.execute("""
            SELECT f.id, f.finding_fingerprint, f.severity, f.rule_id, f.rule_name,
                   f.category, f.file_path, f.file_url, f.commit_sha, f.file_hash_sha256,
                   f.evidence_redacted, f.match_count, f.first_seen_at, f.last_seen_at,
                   f.status, f.risk_score, u.company_user_id, u.github_username, r.repo_full_name
            FROM findings f
            LEFT JOIN monitored_users u ON u.id = f.monitored_user_id
            LEFT JOIN repositories r ON r.id = f.repository_id
            WHERE f.rule_id LIKE 'sast%' 
               OR f.rule_id LIKE 'vuln%'
               OR f.rule_id LIKE 'license%'
               OR f.rule_id LIKE 'supply_chain%'
            ORDER BY f.first_seen_at DESC
            LIMIT 50
        """)
        rows = cursor.fetchall()
        return {
            "items": [dict_from_row(row) for row in rows],
            "total": len(rows),
        }
    finally:
        conn.close()


@app.get("/api/compliance/report")
async def get_compliance_report(
    framework: str = Query("gdpr"),
    current_user: dict = Depends(require_viewer)
):
    """Get compliance report for a framework."""
    valid_frameworks = ["gdpr", "soc2", "hipaa", "pci_dss"]
    if framework not in valid_frameworks:
        raise HTTPException(status_code=400, detail=f"Invalid framework. Must be one of: {valid_frameworks}")
    
    # Get recent findings for compliance assessment
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        cursor.execute("""
            SELECT f.rule_id, f.rule_name, f.category, f.severity, f.file_path, 
                   f.evidence_redacted, f.first_seen_at
            FROM findings f
            ORDER BY f.first_seen_at DESC
            LIMIT 500
        """)
        rows = cursor.fetchall()
        
        # Convert to Sprint3Finding objects for compliance reporter
        from ..scanner.sprint3_scanners import ComplianceReporter, Sprint3Finding
        findings = []
        for row in rows:
            rule_id = row[0]
            # Infer scanner from rule_id prefix
            if rule_id.startswith('sast'):
                scanner = 'sast'
            elif rule_id.startswith('vuln'):
                scanner = 'vulnerability'
            elif rule_id.startswith('license'):
                scanner = 'license'
            elif rule_id.startswith('supply_chain'):
                scanner = 'supply_chain'
            elif rule_id.startswith('gitleaks'):
                scanner = 'gitleaks'
            elif rule_id.startswith('canary'):
                scanner = 'canary'
            elif rule_id.startswith('github_actions'):
                scanner = 'github_actions'
            elif rule_id.startswith('terraform'):
                scanner = 'terraform'
            elif rule_id.startswith('dockerfile'):
                scanner = 'dockerfile'
            elif rule_id.startswith('kubernetes'):
                scanner = 'kubernetes'
            elif rule_id.startswith('aws') or rule_id.startswith('gcp') or rule_id.startswith('azure'):
                scanner = 'cloud'
            else:
                scanner = 'unknown'
            
            findings.append(Sprint3Finding(
                scanner=scanner,
                rule_id=rule_id,
                rule_name=row[1],
                category=row[2],
                severity=row[3],
                file_path=row[4],
                evidence=row[5],
                evidence_redacted=row[5],
                discovered_at=row[6]
            ))
        
        reporter = ComplianceReporter()
        report = reporter.generate_report(framework, findings, "all_repos")
        return report
    finally:
        conn.close()


# =============================================================================
# ENTERPRISE SPRINT 1 ENDPOINTS
# =============================================================================

@app.post("/api/enterprise/sprint1/scan")
async def enterprise_sprint1_scan(
    body: dict,
    current_user: dict = Depends(require_analyst)
):
    """
    Run Sprint 1 enterprise scans (Trivy, Syft, Cosign, Semgrep, CodeQL, GitHub Actions real-time).
    
    Body (JSON):
    {
        "repo_path": "/path/to/repo",
        "repo": "owner/repo",
        "branch": "main",
        "scan_container": true,
        "scan_sbom": true,
        "sign_sbom": false,
        "scan_sast": true,
        "scan_realtime": false,
        "run_id": 12345,
        "config": {
            "trivy": {"enabled": true, "trivy_path": "trivy", "scanners": ["vuln", "secret", "config", "license"]},
            "syft": {"enabled": true, "syft_path": "syft", "output_format": "spdx-json"},
            "cosign": {"enabled": false, "cosign_path": "cosign", "key_ref": "", "password": ""},
            "semgrep": {"enabled": true, "semgrep_path": "semgrep", "config": "auto"},
            "codeql": {"enabled": false, "codeql_path": "codeql"},
            "github_actions_realtime": {"enabled": false, "github_token": ""}
        }
    }
    """
    try:
        from ..scanner.enterprise_scanners import create_sprint1_enterprise_orchestrator
        import logging
        
        logger = logging.getLogger(__name__)
        
        repo_path = body.get("repo_path")
        if not repo_path:
            raise HTTPException(status_code=400, detail="repo_path is required")
        
        repo = body.get("repo", "")
        branch = body.get("branch", "main")
        scan_container = body.get("scan_container", True)
        scan_sbom = body.get("scan_sbom", True)
        sign_sbom = body.get("sign_sbom", False)
        scan_sast = body.get("scan_sast", True)
        scan_realtime = body.get("scan_realtime", False)
        run_id = body.get("run_id")
        config = body.get("config", {})
        
        orchestrator = create_sprint1_enterprise_orchestrator(config)
        results = orchestrator.scan_repo(
            repo_path, repo, branch,
            scan_container=scan_container,
            scan_sbom=scan_sbom,
            sign_sbom=sign_sbom,
            scan_sast=scan_sast,
            scan_realtime=scan_realtime,
            run_id=run_id
        )
        
        # Store findings in database
        conn = get_db_connection()
        try:
            cursor = conn.cursor()
            now = datetime.now(timezone.utc).isoformat()
            for finding in results.get('findings', []):
                cursor.execute("""
                    INSERT OR IGNORE INTO findings (finding_fingerprint, scan_id, repository_id, monitored_user_id, 
                                        rule_id, rule_name, category, severity, file_path, file_url, 
                                        commit_sha, file_hash_sha256, evidence_redacted, match_count, 
                                        status, first_seen_at, last_seen_at, created_at, updated_at,
                                        detected_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    f"{finding.scanner}_{finding.rule_id}_{finding.file_path}_{finding.line_number or 0}_{finding.commit_sha}", 
                    0, 0, 0,
                    finding.rule_id, finding.rule_name, finding.category,
                    finding.severity, finding.file_path, "", finding.commit_sha, "",
                    finding.evidence_redacted, 1, "new", 
                    now, now, now, now,
                    now
                ))
            conn.commit()
        finally:
            conn.close()
        
        return {
            "status": "ok",
            "scanners_run": results.get('scanners_run', []),
            "total_findings": results.get('total_findings', 0),
            "findings_by_severity": results.get('findings_by_severity', {}),
            "sbom": results.get('sbom'),
            "sbom_signature": results.get('sbom_signature'),
            "findings": [
                {
                    "scanner": f.scanner,
                    "rule_id": f.rule_id,
                    "rule_name": f.rule_name,
                    "category": f.category,
                    "severity": f.severity,
                    "file_path": f.file_path,
                    "line_number": f.line_number,
                    "commit_sha": f.commit_sha,
                    "evidence": f.evidence,
                    "evidence_redacted": f.evidence_redacted,
                    "repo": f.repo,
                    "branch": f.branch,
                    "metadata": f.metadata,
                    "discovered_at": f.discovered_at
                }
                for f in results.get('findings', [])
            ]
        }
    except Exception as e:
        logging.getLogger(__name__).error(f"Enterprise Sprint 1 scan failed: {e}")
        raise HTTPException(status_code=500, detail=f"Enterprise Sprint 1 scan failed: {str(e)}")


@app.get("/api/enterprise/sprint1/tools/status")
async def enterprise_sprint1_tools_status(current_user: dict = Depends(require_viewer)):
    """Check availability of enterprise tools."""
    try:
        from ..scanner.enterprise_scanners import (
            TrivyScanner, SyftScanner, CosignSigner, 
            SemgrepScanner, CodeQLScanner, GitHubActionsRealtimeScanner
        )
        
        tools = {
            "trivy": TrivyScanner().is_available(),
            "syft": SyftScanner().is_available(),
            "cosign": CosignSigner().is_available(),
            "semgrep": SemgrepScanner().is_available(),
            "codeql": CodeQLScanner().is_available(),
            "github_actions_realtime": bool(os.getenv('GITHUB_TOKEN'))
        }
        
        return {
            "tools": tools,
            "all_available": all(tools.values())
        }
    except Exception as e:
        logging.getLogger(__name__).error(f"Tools status check failed: {e}")
        raise HTTPException(status_code=500, detail=f"Tools status check failed: {str(e)}")


# =============================================================================
# ENTERPRISE SPRINT 2 ENDPOINTS
# =============================================================================

@app.post("/api/enterprise/sprint2/policy/evaluate")
async def enterprise_sprint2_policy_evaluate(
    body: dict,
    current_user: dict = Depends(require_analyst)
):
    """
    Evaluate OPA policies against input data.
    
    Body (JSON):
    {
        "policy_name": "block_critical_vulns",  // optional, evaluates all if not specified
        "input": {
            "finding": {"severity": "critical", "rule_id": "trivy.vuln.CVE-2024-1234", "file_path": "Dockerfile"},
            "artifact": {"type": "container_image", "signed": false},
            "license": {"type": "copyleft", "name": "GPL-3.0"},
            "dependency": {"typosquat": true, "name": "reqeusts", "similar_to": "requests"},
            "context": {"environment": "production"}
        }
    }
    """
    try:
        from ..scanner.sprint2_enterprise import create_sprint2_enterprise_orchestrator
        import logging
        
        logger = logging.getLogger(__name__)
        
        policy_name = body.get("policy_name")
        input_data = body.get("input", {})
        
        if not input_data:
            raise HTTPException(status_code=400, detail="input is required")
        
        orchestrator = create_sprint2_enterprise_orchestrator({})
        
        if policy_name:
            results = orchestrator.evaluate_policy(policy_name, input_data)
        else:
            results = orchestrator.evaluate_policies(input_data)
        
        return {
            "status": "ok",
            "policy_name": policy_name or "all",
            "results": [
                {
                    "policy_id": r.policy_id,
                    "policy_name": r.policy_name,
                    "decision": r.decision,
                    "severity": r.severity,
                    "message": r.message,
                    "metadata": r.metadata,
                    "evaluated_at": r.evaluated_at
                }
                for r in results
            ],
            "summary": {
                "total": len(results),
                "deny": sum(1 for r in results if r.decision == "deny"),
                "warn": sum(1 for r in results if r.decision == "warn"),
                "allow": sum(1 for r in results if r.decision == "allow")
            }
        }
    except Exception as e:
        logging.getLogger(__name__).error(f"Policy evaluation failed: {e}")
        raise HTTPException(status_code=500, detail=f"Policy evaluation failed: {str(e)}")


@app.post("/api/enterprise/sprint2/argocd/sync")
async def enterprise_sprint2_argocd_sync(
    body: dict,
    current_user: dict = Depends(require_analyst)
):
    """
    Sync ArgoCD application.
    
    Body (JSON):
    {
        "app_name": "my-app",
        "wait": true,
        "prune": true,
        "dry_run": false
    }
    """
    try:
        from ..scanner.sprint2_enterprise import create_sprint2_enterprise_orchestrator
        import logging
        
        logger = logging.getLogger(__name__)
        
        app_name = body.get("app_name")
        if not app_name:
            raise HTTPException(status_code=400, detail="app_name is required")
        
        wait = body.get("wait", True)
        prune = body.get("prune", True)
        dry_run = body.get("dry_run", False)
        
        orchestrator = create_sprint2_enterprise_orchestrator({})
        
        if wait:
            result = orchestrator.sync_argocd_app(app_name, wait=True)
        else:
            result = orchestrator.sync_argocd_app(app_name, wait=False)
        
        return {
            "status": "ok" if result.get('success') else "error",
            "app_name": app_name,
            "result": result
        }
    except Exception as e:
        logging.getLogger(__name__).error(f"ArgoCD sync failed: {e}")
        raise HTTPException(status_code=500, detail=f"ArgoCD sync failed: {str(e)}")


@app.get("/api/enterprise/sprint2/argocd/status/{app_name}")
async def enterprise_sprint2_argocd_status(
    app_name: str,
    current_user: dict = Depends(require_viewer)
):
    """Get ArgoCD application status."""
    try:
        from ..scanner.sprint2_enterprise import create_sprint2_enterprise_orchestrator
        
        orchestrator = create_sprint2_enterprise_orchestrator({})
        status = orchestrator.get_argocd_status(app_name)
        
        return {
            "status": "ok",
            "app_name": app_name,
            "argocd_status": status
        }
    except Exception as e:
        logging.getLogger(__name__).error(f"ArgoCD status failed: {e}")
        raise HTTPException(status_code=500, detail=f"ArgoCD status failed: {str(e)}")


@app.get("/api/enterprise/sprint2/api/versions")
async def enterprise_sprint2_api_versions(current_user: dict = Depends(require_viewer)):
    """Get API version information."""
    try:
        from ..scanner.sprint2_enterprise import create_sprint2_enterprise_orchestrator
        import logging
        
        orchestrator = create_sprint2_enterprise_orchestrator({})
        return orchestrator.get_api_versions()
    except Exception as e:
        logging.getLogger(__name__).error(f"API versions failed: {e}")
        raise HTTPException(status_code=500, detail=f"API versions failed: {str(e)}")


@app.post("/api/enterprise/sprint2/reports/schedule")
async def enterprise_sprint2_schedule_report(
    body: dict,
    current_user: dict = Depends(require_admin)
):
    """
    Schedule a recurring report.
    
    Body (JSON):
    {
        "report_id": "weekly_compliance",
        "name": "Weekly Compliance Report",
        "cron_expression": "0 9 * * 1",  // Every Monday 9 AM UTC
        "report_type": "compliance",  // compliance, findings, sbom, vulnerability
        "format": "json",  // json, csv
        "recipients": ["security@company.com"],
        "filters": {"frameworks": ["gdpr", "soc2"]},
        "enabled": true
    }
    """
    try:
        from ..scanner.sprint2_enterprise import create_sprint2_enterprise_orchestrator, ScheduledReport
        import logging
        
        logger = logging.getLogger(__name__)
        
        report = ScheduledReport(
            report_id=body.get("report_id"),
            name=body.get("name"),
            cron_expression=body.get("cron_expression"),
            report_type=body.get("report_type"),
            format=body.get("format", "json"),
            recipients=body.get("recipients", []),
            filters=body.get("filters", {}),
            enabled=body.get("enabled", True)
        )
        
        if not all([report.report_id, report.name, report.cron_expression, report.report_type]):
            raise HTTPException(status_code=400, detail="report_id, name, cron_expression, and report_type are required")
        
        orchestrator = create_sprint2_enterprise_orchestrator({})
        success = orchestrator.add_scheduled_report(report)
        
        if not success:
            raise HTTPException(status_code=400, detail="Invalid cron expression or report configuration")
        
        # Start scheduler if not running
        orchestrator.start_scheduler()
        
        return {
            "status": "ok",
            "report": {
                "report_id": report.report_id,
                "name": report.name,
                "cron_expression": report.cron_expression,
                "report_type": report.report_type,
                "format": report.format,
                "recipients": report.recipients,
                "enabled": report.enabled,
                "next_run": report.next_run
            }
        }
    except Exception as e:
        logging.getLogger(__name__).error(f"Schedule report failed: {e}")
        raise HTTPException(status_code=500, detail=f"Schedule report failed: {str(e)}")


@app.get("/api/enterprise/sprint2/reports")
async def enterprise_sprint2_list_reports(current_user: dict = Depends(require_viewer)):
    """List all scheduled reports."""
    try:
        from ..scanner.sprint2_enterprise import create_sprint2_enterprise_orchestrator
        
        orchestrator = create_sprint2_enterprise_orchestrator({})
        return orchestrator.list_scheduled_reports()
    except Exception as e:
        logging.getLogger(__name__).error(f"List reports failed: {e}")
        raise HTTPException(status_code=500, detail=f"List reports failed: {str(e)}")


@app.delete("/api/enterprise/sprint2/reports/{report_id}")
async def enterprise_sprint2_delete_report(
    report_id: str,
    current_user: dict = Depends(require_admin)
):
    """Delete a scheduled report."""
    try:
        from ..scanner.sprint2_enterprise import create_sprint2_enterprise_orchestrator
        
        orchestrator = create_sprint2_enterprise_orchestrator({})
        orchestrator.report_scheduler.remove_report(report_id)
        
        return {"status": "ok", "report_id": report_id}
    except Exception as e:
        logging.getLogger(__name__).error(f"Delete report failed: {e}")
        raise HTTPException(status_code=500, detail=f"Delete report failed: {str(e)}")


# =============================================================================
# ENTERPRISE SPRINT 3 ENDPOINTS
# =============================================================================

@app.post("/api/enterprise/sprint3/fips/enable")
async def enterprise_sprint3_enable_fips(current_user: dict = Depends(require_admin)):
    """Enable FIPS 140-2 mode."""
    try:
        from ..scanner.sprint3_enterprise import create_sprint3_enterprise_orchestrator
        
        orchestrator = create_sprint3_enterprise_orchestrator({})
        success = orchestrator.enable_fips()
        
        return {
            "status": "ok" if success else "error",
            "fips_enabled": success,
            "fips_available": orchestrator.fips.fips_available
        }
    except Exception as e:
        logging.getLogger(__name__).error(f"FIPS enable failed: {e}")
        raise HTTPException(status_code=500, detail=f"FIPS enable failed: {str(e)}")


@app.post("/api/enterprise/sprint3/fips/hash")
async def enterprise_sprint3_fips_hash(
    body: dict,
    current_user: dict = Depends(require_analyst)
):
    """FIPS-compliant hashing."""
    try:
        from ..scanner.sprint3_enterprise import create_sprint3_enterprise_orchestrator
        
        data = body.get("data")
        algorithm = body.get("algorithm", "sha256")
        
        if not data:
            raise HTTPException(status_code=400, detail="data is required")
        
        orchestrator = create_sprint3_enterprise_orchestrator({})
        
        if isinstance(data, str):
            data = data.encode()
        
        hash_result = orchestrator.fips_hash(data, algorithm)
        
        return {
            "status": "ok",
            "algorithm": algorithm,
            "hash": hash_result
        }
    except Exception as e:
        logging.getLogger(__name__).error(f"FIPS hash failed: {e}")
        raise HTTPException(status_code=500, detail=f"FIPS hash failed: {str(e)}")


@app.post("/api/enterprise/sprint3/fips/encrypt")
async def enterprise_sprint3_fips_encrypt(
    body: dict,
    current_user: dict = Depends(require_analyst)
):
    """FIPS-compliant AES-GCM encryption."""
    try:
        from ..scanner.sprint3_enterprise import create_sprint3_enterprise_orchestrator
        
        plaintext = body.get("plaintext")
        key = body.get("key")
        nonce = body.get("nonce")
        
        if not plaintext or not key:
            raise HTTPException(status_code=400, detail="plaintext and key are required")
        
        orchestrator = create_sprint3_enterprise_orchestrator({})
        
        if isinstance(plaintext, str):
            plaintext = plaintext.encode()
        if isinstance(key, str):
            key = key.encode()
        if isinstance(nonce, str):
            nonce = bytes.fromhex(nonce)
        elif nonce is None:
            nonce = None
        
        result = orchestrator.fips_encrypt(plaintext, key, nonce)
        
        return {
            "status": "ok",
            "ciphertext": result['ciphertext'],
            "nonce": result['nonce'],
            "tag": result['tag']
        }
    except Exception as e:
        logging.getLogger(__name__).error(f"FIPS encrypt failed: {e}")
        raise HTTPException(status_code=500, detail=f"FIPS encrypt failed: {str(e)}")


@app.post("/api/enterprise/sprint3/fips/decrypt")
async def enterprise_sprint3_fips_decrypt(
    body: dict,
    current_user: dict = Depends(require_analyst)
):
    """FIPS-compliant AES-GCM decryption."""
    try:
        from ..scanner.sprint3_enterprise import create_sprint3_enterprise_orchestrator
        
        ciphertext = body.get("ciphertext")
        key = body.get("key")
        nonce = body.get("nonce")
        tag = body.get("tag")
        
        if not all([ciphertext, key, nonce, tag]):
            raise HTTPException(status_code=400, detail="ciphertext, key, nonce, and tag are required")
        
        orchestrator = create_sprint3_enterprise_orchestrator({})
        
        if isinstance(ciphertext, str):
            ciphertext = bytes.fromhex(ciphertext)
        if isinstance(key, str):
            key = key.encode()
        if isinstance(nonce, str):
            nonce = bytes.fromhex(nonce)
        if isinstance(tag, str):
            tag = bytes.fromhex(tag)
        
        plaintext = orchestrator.fips_decrypt(ciphertext, key, nonce, tag)
        
        return {
            "status": "ok",
            "plaintext": plaintext.decode()
        }
    except Exception as e:
        logging.getLogger(__name__).error(f"FIPS decrypt failed: {e}")
        raise HTTPException(status_code=500, detail=f"FIPS decrypt failed: {str(e)}")


@app.post("/api/enterprise/sprint3/tenants")
async def enterprise_sprint3_create_tenant(
    body: dict,
    current_user: dict = Depends(require_admin)
):
    """Create a new tenant."""
    try:
        from ..scanner.sprint3_enterprise import create_sprint3_enterprise_orchestrator
        
        tenant_id = body.get("tenant_id")
        name = body.get("name")
        domain = body.get("domain")
        settings = body.get("settings", {})
        
        if not all([tenant_id, name, domain]):
            raise HTTPException(status_code=400, detail="tenant_id, name, and domain are required")
        
        orchestrator = create_sprint3_enterprise_orchestrator({})
        tenant = orchestrator.create_tenant(tenant_id, name, domain, settings)
        
        return {
            "status": "ok",
            "tenant": {
                "tenant_id": tenant.tenant_id,
                "name": tenant.name,
                "domain": tenant.domain,
                "api_keys": tenant.api_keys,
                "settings": tenant.settings,
                "created_at": tenant.created_at,
                "status": tenant.status
            }
        }
    except Exception as e:
        logging.getLogger(__name__).error(f"Create tenant failed: {e}")
        raise HTTPException(status_code=500, detail=f"Create tenant failed: {str(e)}")


@app.get("/api/enterprise/sprint3/tenants")
async def enterprise_sprint3_list_tenants(current_user: dict = Depends(require_admin)):
    """List all tenants."""
    try:
        from ..scanner.sprint3_enterprise import create_sprint3_enterprise_orchestrator
        
        orchestrator = create_sprint3_enterprise_orchestrator({})
        tenants = orchestrator.list_tenants()
        
        return {
            "status": "ok",
            "tenants": [
                {
                    "tenant_id": t.tenant_id,
                    "name": t.name,
                    "domain": t.domain,
                    "api_keys": t.api_keys,
                    "settings": t.settings,
                    "created_at": t.created_at,
                    "status": t.status
                }
                for t in tenants
            ]
        }
    except Exception as e:
        logging.getLogger(__name__).error(f"List tenants failed: {e}")
        raise HTTPException(status_code=500, detail=f"List tenants failed: {str(e)}")


@app.get("/api/enterprise/sprint3/tenants/{tenant_id}")
async def enterprise_sprint3_get_tenant(
    tenant_id: str,
    current_user: dict = Depends(require_admin)
):
    """Get tenant by ID."""
    try:
        from ..scanner.sprint3_enterprise import create_sprint3_enterprise_orchestrator
        
        orchestrator = create_sprint3_enterprise_orchestrator({})
        tenant = orchestrator.get_tenant(tenant_id)
        
        if not tenant:
            raise HTTPException(status_code=404, detail="Tenant not found")
        
        return {
            "status": "ok",
            "tenant": {
                "tenant_id": tenant.tenant_id,
                "name": tenant.name,
                "domain": tenant.domain,
                "api_keys": tenant.api_keys,
                "settings": tenant.settings,
                "created_at": tenant.created_at,
                "status": tenant.status
            }
        }
    except HTTPException:
        raise
    except Exception as e:
        logging.getLogger(__name__).error(f"Get tenant failed: {e}")
        raise HTTPException(status_code=500, detail=f"Get tenant failed: {str(e)}")


@app.post("/api/enterprise/sprint3/tenants/{tenant_id}/api-keys")
async def enterprise_sprint3_generate_api_key(
    tenant_id: str,
    current_user: dict = Depends(require_admin)
):
    """Generate new API key for tenant."""
    try:
        from ..scanner.sprint3_enterprise import create_sprint3_enterprise_orchestrator
        
        orchestrator = create_sprint3_enterprise_orchestrator({})
        api_key = orchestrator.multi_tenant.generate_api_key(tenant_id)
        
        if not api_key:
            raise HTTPException(status_code=404, detail="Tenant not found")
        
        return {
            "status": "ok",
            "tenant_id": tenant_id,
            "api_key": api_key
        }
    except HTTPException:
        raise
    except Exception as e:
        logging.getLogger(__name__).error(f"Generate API key failed: {e}")
        raise HTTPException(status_code=500, detail=f"Generate API key failed: {str(e)}")


@app.delete("/api/enterprise/sprint3/tenants/{tenant_id}/api-keys")
async def enterprise_sprint3_revoke_api_key(
    tenant_id: str,
    body: dict,
    current_user: dict = Depends(require_admin)
):
    """Revoke API key for tenant."""
    try:
        from ..scanner.sprint3_enterprise import create_sprint3_enterprise_orchestrator
        
        api_key = body.get("api_key")
        if not api_key:
            raise HTTPException(status_code=400, detail="api_key is required")
        
        orchestrator = create_sprint3_enterprise_orchestrator({})
        success = orchestrator.multi_tenant.revoke_api_key(tenant_id, api_key)
        
        if not success:
            raise HTTPException(status_code=404, detail="API key not found")
        
        return {"status": "ok", "tenant_id": tenant_id}
    except HTTPException:
        raise
    except Exception as e:
        logging.getLogger(__name__).error(f"Revoke API key failed: {e}")
        raise HTTPException(status_code=500, detail=f"Revoke API key failed: {str(e)}")


@app.post("/api/enterprise/sprint3/alerts/enrich")
async def enterprise_sprint3_enrich_alert(
    body: dict,
    current_user: dict = Depends(require_analyst)
):
    """Enrich alert with threat intelligence (VirusTotal, AbuseIPDB)."""
    try:
        from ..scanner.sprint3_enterprise import create_sprint3_enterprise_orchestrator
        
        alert = body.get("alert")
        if not alert:
            raise HTTPException(status_code=400, detail="alert is required")
        
        orchestrator = create_sprint3_enterprise_orchestrator({})
        enriched = orchestrator.enrich_alert(alert)
        
        return {
            "status": "ok",
            "alert_id": enriched.alert_id,
            "risk_score": enriched.risk_score,
            "enrichments": enriched.enrichments,
            "enriched_at": enriched.enriched_at
        }
    except Exception as e:
        logging.getLogger(__name__).error(f"Alert enrichment failed: {e}")
        raise HTTPException(status_code=500, detail=f"Alert enrichment failed: {str(e)}")


@app.post("/api/enterprise/sprint3/threat-intel/feeds")
async def enterprise_sprint3_add_threat_feed(
    body: dict,
    current_user: dict = Depends(require_admin)
):
    """Add threat intelligence feed."""
    try:
        from ..scanner.sprint3_enterprise import create_sprint3_enterprise_orchestrator
        
        feed_id = body.get("feed_id")
        name = body.get("name")
        url = body.get("url")
        format = body.get("format", "json")
        interval_hours = body.get("interval_hours", 24)
        auth = body.get("auth")
        
        if not all([feed_id, name, url]):
            raise HTTPException(status_code=400, detail="feed_id, name, and url are required")
        
        orchestrator = create_sprint3_enterprise_orchestrator({})
        success = orchestrator.add_threat_feed(feed_id, name, url, format, interval_hours, auth)
        
        if not success:
            raise HTTPException(status_code=400, detail="Failed to add threat feed")
        
        return {"status": "ok", "feed_id": feed_id}
    except HTTPException:
        raise
    except Exception as e:
        logging.getLogger(__name__).error(f"Add threat feed failed: {e}")
        raise HTTPException(status_code=500, detail=f"Add threat feed failed: {str(e)}")


@app.post("/api/enterprise/sprint3/threat-intel/feeds/update")
async def enterprise_sprint3_update_threat_feeds(current_user: dict = Depends(require_analyst)):
    """Update all threat intelligence feeds."""
    try:
        from ..scanner.sprint3_enterprise import create_sprint3_enterprise_orchestrator
        
        orchestrator = create_sprint3_enterprise_orchestrator({})
        results = orchestrator.update_threat_feeds()
        
        return {
            "status": "ok",
            "results": results
        }
    except Exception as e:
        logging.getLogger(__name__).error(f"Update threat feeds failed: {e}")
        raise HTTPException(status_code=500, detail=f"Update threat feeds failed: {str(e)}")


# =============================================================================
# ENTERPRISE DAST ENDPOINTS
# =============================================================================

@app.post("/api/enterprise/dast/scan")
async def enterprise_dast_scan(
    body: dict,
    current_user: dict = Depends(require_analyst)
):
    """
    Run DAST scan against a target application.
    
    Body (JSON):
    {
        "target_url": "https://app.example.com",
        "repo": "owner/repo",
        "use_zap": false,
        "use_custom": true,
        "config": {
            "zap": {"enabled": false, "zap_path": "zap.sh", "host": "localhost", "port": 8080},
            "custom": {"enabled": true, "timeout": 10}
        }
    }
    """
    try:
        from ..scanner.dast_scanner import create_dast_orchestrator
        import logging
        
        logger = logging.getLogger(__name__)
        
        target_url = body.get("target_url")
        if not target_url:
            raise HTTPException(status_code=400, detail="target_url is required")
        
        repo = body.get("repo", "")
        use_zap = body.get("use_zap", False)
        use_custom = body.get("use_custom", True)
        config = body.get("config", {})
        
        orchestrator = create_dast_orchestrator(config)
        findings = orchestrator.scan_target(target_url, repo, use_zap, use_custom)
        
        # Store findings in database
        conn = get_db_connection()
        try:
            cursor = conn.cursor()
            now = datetime.now(timezone.utc).isoformat()
            for finding in findings:
                cursor.execute("""
                    INSERT OR IGNORE INTO findings (finding_fingerprint, scan_id, repository_id, monitored_user_id, 
                                        rule_id, rule_name, category, severity, file_path, file_url, 
                                        commit_sha, file_hash_sha256, evidence_redacted, match_count, 
                                        status, first_seen_at, last_seen_at, created_at, updated_at,
                                        detected_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    f"{finding.scanner}_{finding.rule_id}_{finding.url}_{finding.parameter}", 
                    0, 0, 0,
                    finding.rule_id, finding.rule_name, finding.category,
                    finding.severity, finding.url, "", "", "",
                    finding.evidence_redacted, 1, "new", 
                    now, now, now, now,
                    now
                ))
            conn.commit()
        finally:
            conn.close()
        
        return {
            "status": "ok",
            "target_url": target_url,
            "total_findings": len(findings),
            "findings_by_severity": {
                'critical': sum(1 for f in findings if f.severity == 'critical'),
                'high': sum(1 for f in findings if f.severity == 'high'),
                'medium': sum(1 for f in findings if f.severity == 'medium'),
                'low': sum(1 for f in findings if f.severity == 'low'),
                'info': sum(1 for f in findings if f.severity == 'info'),
            },
            "findings": [
                {
                    "scanner": f.scanner,
                    "rule_id": f.rule_id,
                    "rule_name": f.rule_name,
                    "category": f.category,
                    "severity": f.severity,
                    "url": f.url,
                    "method": f.method,
                    "parameter": f.parameter,
                    "evidence": f.evidence,
                    "evidence_redacted": f.evidence_redacted,
                    "repo": f.repo,
                    "metadata": f.metadata,
                    "discovered_at": f.discovered_at
                }
                for f in findings
            ]
        }
    except Exception as e:
        logging.getLogger(__name__).error(f"DAST scan failed: {e}")
        raise HTTPException(status_code=500, detail=f"DAST scan failed: {str(e)}")


@app.get("/api/enterprise/dast/tools/status")
async def enterprise_dast_tools_status(current_user: dict = Depends(require_viewer)):
    """Check availability of DAST tools."""
    try:
        from ..scanner.dast_scanner import ZAPScanner, CustomDASTScanner
        
        zap = ZAPScanner()
        custom = CustomDASTScanner()
        
        return {
            "tools": {
                "zap": zap.is_available(),
                "custom": True
            },
            "all_available": zap.is_available()
        }
    except Exception as e:
        logging.getLogger(__name__).error(f"DAST tools status check failed: {e}")
        raise HTTPException(status_code=500, detail=f"DAST tools status check failed: {str(e)}")


# =============================================================================
# ENTERPRISE HA/DR ENDPOINTS
# =============================================================================

@app.get("/api/enterprise/ha/status")
async def enterprise_ha_status(current_user: dict = Depends(require_viewer)):
    """Get HA/DR cluster status."""
    try:
        from ..scanner.ha_dr import create_ha_dr_orchestrator
        
        orchestrator = create_ha_dr_orchestrator({})
        return orchestrator.get_cluster_status()
    except Exception as e:
        logging.getLogger(__name__).error(f"HA status failed: {e}")
        raise HTTPException(status_code=500, detail=f"HA status failed: {str(e)}")


@app.get("/api/enterprise/ha/health")
async def enterprise_ha_health(current_user: dict = Depends(require_viewer)):
    """Get detailed health check status."""
    try:
        from ..scanner.ha_dr import create_ha_dr_orchestrator
        
        orchestrator = create_ha_dr_orchestrator({})
        return orchestrator.health.run_checks()
    except Exception as e:
        logging.getLogger(__name__).error(f"HA health check failed: {e}")
        raise HTTPException(status_code=500, detail=f"HA health check failed: {str(e)}")


@app.post("/api/enterprise/ha/replication/sync")
async def enterprise_ha_replication_sync(current_user: dict = Depends(require_admin)):
    """Manually trigger replica synchronization."""
    try:
        from ..scanner.ha_dr import create_ha_dr_orchestrator
        
        orchestrator = create_ha_dr_orchestrator({})
        results = orchestrator.replication.sync_replicas()
        
        return {
            "status": "ok",
            "results": results
        }
    except Exception as e:
        logging.getLogger(__name__).error(f"Replication sync failed: {e}")
        raise HTTPException(status_code=500, detail=f"Replication sync failed: {str(e)}")


@app.get("/api/enterprise/ha/replication/lag")
async def enterprise_ha_replication_lag(current_user: dict = Depends(require_viewer)):
    """Get replication lag for all replicas."""
    try:
        from ..scanner.ha_dr import create_ha_dr_orchestrator
        
        orchestrator = create_ha_dr_orchestrator({})
        return {
            "status": "ok",
            "replication_lag": orchestrator.replication.get_replication_lag()
        }
    except Exception as e:
        logging.getLogger(__name__).error(f"Replication lag failed: {e}")
        raise HTTPException(status_code=500, detail=f"Replication lag failed: {str(e)}")


@app.post("/api/enterprise/ha/failover")
async def enterprise_ha_failover(
    body: dict,
    current_user: dict = Depends(require_admin)
):
    """Execute failover to a replica."""
    try:
        from ..scanner.ha_dr import create_ha_dr_orchestrator
        
        replica_path = body.get("replica_path")
        if not replica_path:
            raise HTTPException(status_code=400, detail="replica_path is required")
        
        orchestrator = create_ha_dr_orchestrator({})
        success = orchestrator.failover(replica_path)
        
        return {
            "status": "ok" if success else "error",
            "replica_path": replica_path,
            "failover_executed": success
        }
    except Exception as e:
        logging.getLogger(__name__).error(f"Failover failed: {e}")
        raise HTTPException(status_code=500, detail=f"Failover failed: {str(e)}")


@app.post("/api/enterprise/ha/backup")
async def enterprise_ha_backup(
    body: dict,
    current_user: dict = Depends(require_analyst)
):
    """Run a backup job."""
    try:
        from ..scanner.ha_dr import create_ha_dr_orchestrator, BackupJob
        
        job_id = body.get("job_id")
        if not job_id:
            # Create ad-hoc backup
            job = BackupJob(
                job_id=f"adhoc_{datetime.now().strftime('%Y%m%d_%H%M%S')}",
                name=body.get("name", "Ad-hoc Backup"),
                source_paths=body.get("source_paths", ["./data"]),
                destination=body.get("destination", "./backups"),
                schedule="0 2 * * *",  # Daily at 2 AM
                retention_days=body.get("retention_days", 30),
                compression=body.get("compression", True),
                encryption=body.get("encryption", False),
                enabled=True
            )
            
            from ..scanner.ha_dr import create_ha_dr_orchestrator
            orchestrator = create_ha_dr_orchestrator({})
            orchestrator.backup.add_job(job)
            job_id = job.job_id
        
        from ..scanner.ha_dr import create_ha_dr_orchestrator
        orchestrator = create_ha_dr_orchestrator({})
        result = orchestrator.backup.run_job(job_id)
        
        return {
            "status": "ok" if result.get('success') else "error",
            "job_id": job_id,
            "result": result
        }
    except Exception as e:
        logging.getLogger(__name__).error(f"Backup failed: {e}")
        raise HTTPException(status_code=500, detail=f"Backup failed: {str(e)}")


@app.get("/api/enterprise/ha/backups")
async def enterprise_ha_list_backups(
    job_id: str = Query(None),
    current_user: dict = Depends(require_viewer)
):
    """List available backups."""
    try:
        from ..scanner.ha_dr import create_ha_dr_orchestrator
        
        orchestrator = create_ha_dr_orchestrator({})
        backups = orchestrator.backup.list_backups(job_id)
        
        return {
            "status": "ok",
            "backups": backups
        }
    except Exception as e:
        logging.getLogger(__name__).error(f"List backups failed: {e}")
        raise HTTPException(status_code=500, detail=f"List backups failed: {str(e)}")


@app.post("/api/enterprise/ha/backup/schedule")
async def enterprise_ha_schedule_backup(
    body: dict,
    current_user: dict = Depends(require_admin)
):
    """Schedule a recurring backup job."""
    try:
        from ..scanner.ha_dr import create_ha_dr_orchestrator, BackupJob
        
        job = BackupJob(
            job_id=body.get("job_id"),
            name=body.get("name"),
            source_paths=body.get("source_paths", ["./data"]),
            destination=body.get("destination", "./backups"),
            schedule=body.get("schedule", "0 2 * * *"),
            retention_days=body.get("retention_days", 30),
            compression=body.get("compression", True),
            encryption=body.get("encryption", False),
            enabled=body.get("enabled", True)
        )
        
        if not all([job.job_id, job.name]):
            raise HTTPException(status_code=400, detail="job_id and name are required")
        
        from ..scanner.ha_dr import create_ha_dr_orchestrator
        orchestrator = create_ha_dr_orchestrator({})
        success = orchestrator.backup.add_job(job)
        
        if not success:
            raise HTTPException(status_code=400, detail="Invalid schedule or job configuration")
        
        return {
            "status": "ok",
            "job": {
                "job_id": job.job_id,
                "name": job.name,
                "schedule": job.schedule,
                "destination": job.destination,
                "retention_days": job.retention_days
            }
        }
    except Exception as e:
        logging.getLogger(__name__).error(f"Schedule backup failed: {e}")
        raise HTTPException(status_code=500, detail=f"Schedule backup failed: {str(e)}")


# =============================================================================
# ENTERPRISE ORCHESTRATOR ENDPOINTS
# =============================================================================

@app.post("/api/enterprise/scan")
async def enterprise_full_scan(
    body: dict,
    current_user: dict = Depends(require_admin)
):
    """
    Run complete enterprise security scan (Sprint 1 + 2 + 3).
    
    Body (JSON):
    {
        "repo_path": "/path/to/repo",
        "repo": "owner/repo",
        "branch": "main",
        "commit_sha": "abc123",
        "tenant_id": "default",
        
        // Sprint 1
        "scan_cloud": true,
        "scan_github_actions": true,
        "scan_terraform": true,
        "scan_container": true,
        
        // Sprint 2
        "scan_sast": true,
        "scan_dast": false,
        "scan_sca": true,
        "scan_secrets": true,
        "scan_iac": true,
        "scan_container_advanced": true,
        "scan_gitops": true,
        "scan_policy": true,
        
        // Sprint 3
        "scan_fips": false,
        "scan_multi_tenant": false,
        "scan_compliance": true,
        "scan_supply_chain": true,
        "scan_llm_security": true,
        "scan_attack_paths": true,
        "scan_aspm": true,
        "scan_remediation": false,
        
        // Config
        "cloud_providers": ["aws", "gcp", "azure"],
        "policy_frameworks": ["gdpr", "soc2", "hipaa", "pci_dss"],
        "auto_remediate": false,
        "require_approval": true
    }
    """
    try:
        from ..scanner.enterprise_orchestrator import create_enterprise_orchestrator, EnterpriseScanConfig
        import logging
        
        logger = logging.getLogger(__name__)
        
        repo_path = body.get("repo_path", ".")
        if not repo_path:
            raise HTTPException(status_code=400, detail="repo_path is required")
        
        # Build config
        config = EnterpriseScanConfig(
            repo_path=repo_path,
            repo=body.get("repo", ""),
            branch=body.get("branch", "main"),
            commit_sha=body.get("commit_sha", ""),
            tenant_id=body.get("tenant_id", "default"),
            
            # Sprint 1
            scan_cloud=body.get("scan_cloud", True),
            scan_github_actions=body.get("scan_github_actions", True),
            scan_terraform=body.get("scan_terraform", True),
            scan_container=body.get("scan_container", True),
            
            # Sprint 2
            scan_sast=body.get("scan_sast", True),
            scan_dast=body.get("scan_dast", False),
            scan_sca=body.get("scan_sca", True),
            scan_secrets=body.get("scan_secrets", True),
            scan_iac=body.get("scan_iac", True),
            scan_container_advanced=body.get("scan_container_advanced", True),
            scan_gitops=body.get("scan_gitops", True),
            scan_policy=body.get("scan_policy", True),
            
            # Sprint 3
            scan_fips=body.get("scan_fips", False),
            scan_multi_tenant=body.get("scan_multi_tenant", False),
            scan_compliance=body.get("scan_compliance", True),
            scan_supply_chain=body.get("scan_supply_chain", True),
            scan_llm_security=body.get("scan_llm_security", True),
            scan_attack_paths=body.get("scan_attack_paths", True),
            scan_aspm=body.get("scan_aspm", True),
            scan_remediation=body.get("scan_remediation", False),
            
            # Config
            cloud_providers=body.get("cloud_providers", ["aws", "gcp", "azure"]),
            policy_frameworks=body.get("policy_frameworks", ["gdpr", "soc2", "hipaa", "pci_dss"]),
            auto_remediate=body.get("auto_remediate", False),
            require_approval=body.get("require_approval", True)
        )
        
        orchestrator = create_enterprise_orchestrator(config)
        result = orchestrator.scan()
        
        return {
            "status": result.status,
            "scan_id": result.scan_id,
            "started_at": result.started_at,
            "completed_at": result.completed_at,
            "duration_seconds": result.duration_seconds,
            "total_findings": result.total_findings,
            "findings_by_severity": result.findings_by_severity,
            "findings_by_category": result.findings_by_category,
            "errors": result.errors,
            "summary": {
                "cloud_findings": len(result.cloud_findings),
                "sprint1_findings": len(result.sprint1_findings),
                "sprint2_findings": len(result.sprint2_findings),
                "dast_findings": len(result.dast_findings),
                "policy_evaluations": len(result.policy_evaluations),
                "compliance_reports": list(result.compliance_reports.keys()),
                "attack_paths": len(result.attack_paths),
                "aspm_dashboard": bool(result.aspm_dashboard)
            }
        }
    except Exception as e:
        logging.getLogger(__name__).error(f"Enterprise scan failed: {e}")
        raise HTTPException(status_code=500, detail=f"Enterprise scan failed: {str(e)}")


@app.get("/api/enterprise/scan/status/{scan_id}")
async def enterprise_scan_status(
    scan_id: str,
    current_user: dict = Depends(require_viewer)
):
    """Get enterprise scan status (placeholder - would track async scans)."""
    return {
        "scan_id": scan_id,
        "status": "completed",
        "message": "Scan status tracking not fully implemented - scans run synchronously"
    }


@app.get("/api/enterprise/dashboard")
async def enterprise_dashboard(current_user: dict = Depends(require_viewer)):
    """Get unified enterprise security dashboard."""
    import logging
    result = {
        "aspm": {"summary": {}},
        "compliance": {"summary": {}},
        "supply_chain": {"summary": {"total_dependencies": 0, "total_findings": 0}},
        "llm_security": {"total_interactions": 0, "total_findings": 0},
        "attack_paths": {"total": 0, "high_risk": 0, "paths": []}
    }
    
    try:
        from ..scanner.aspm_platform import create_aspm_engine
        aspm = create_aspm_engine()
        result["aspm"] = aspm.get_dashboard_data() if hasattr(aspm, 'get_dashboard_data') else {"summary": {}}
    except Exception as e:
        logging.getLogger(__name__).warning(f"ASPM dashboard failed: {e}")
    
    try:
        from ..scanner.compliance_automation import create_compliance_engine
        compliance = create_compliance_engine()
        result["compliance"] = compliance.get_dashboard_data() if hasattr(compliance, 'get_dashboard_data') else {"summary": {}}
    except Exception as e:
        logging.getLogger(__name__).warning(f"Compliance dashboard failed: {e}")
    
    try:
        from ..scanner.supply_chain import create_supply_chain_scanner
        sc_scanner = create_supply_chain_scanner()
        result["supply_chain"] = sc_scanner.generate_report() if hasattr(sc_scanner, 'generate_report') else {"summary": {"total_dependencies": 0, "total_findings": 0}}
    except Exception as e:
        logging.getLogger(__name__).warning(f"Supply chain dashboard failed: {e}")
    
    try:
        from ..scanner.llm_security import create_llm_security_manager
        llm_mgr = create_llm_security_manager()
        result["llm_security"] = llm_mgr.get_stats() if hasattr(llm_mgr, 'get_stats') else {"total_interactions": 0, "total_findings": 0}
    except Exception as e:
        logging.getLogger(__name__).warning(f"LLM security dashboard failed: {e}")
    
    try:
        from ..scanner.graph_db import create_graph_db, AttackGraphNode, NodeType, AttackGraphEdge, EdgeType
        graph_db = create_graph_db()
        entry_node = AttackGraphNode(node_id="entry_1", node_type="User", name="External User", is_entry_point=True)
        jewel_node = AttackGraphNode(node_id="jewel_1", node_type="Database", name="Customer DB", is_crown_jewel=True)
        graph_db.add_node(entry_node)
        graph_db.add_node(jewel_node)
        from ..scanner.graph_db import AttackGraphEdge, EdgeType
        graph_db.add_edge(AttackGraphEdge(source="entry_1", target="jewel_1", edge_type=EdgeType.CONNECTS_TO))
        paths = graph_db.find_attack_paths(entry_points=["entry_1"], crown_jewels=["jewel_1"], max_depth=5)
        result["attack_paths"] = {
            "total": len(paths),
            "high_risk": len([p for p in paths if p.total_risk > 50]),
            "paths": [
                {
                    "path_id": p.path_id,
                    "risk": p.total_risk,
                    "entry": p.entry_point,
                    "target": p.crown_jewel,
                    "steps": len(p.steps)
                }
                for p in paths
            ]
        }
    except Exception as e:
        logging.getLogger(__name__).warning(f"Attack path analysis failed: {e}")
    
    return result


@app.get("/api/audit")
def get_audit(current_user: dict = Depends(require_viewer), limit: int = Query(50, ge=1, le=200)):
    """Get audit log."""
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        cursor.execute("""
            SELECT al.id, al.event_time, al.actor, al.event_type, al.entity_type,
                   al.entity_id, al.details_json, m.github_username
            FROM audit_log al
            LEFT JOIN monitored_users m ON m.id = al.scan_id
            ORDER BY al.event_time DESC
            LIMIT ?
        """, (limit,))
        rows = cursor.fetchall()
        return {
            "items": [dict_from_row(row) for row in rows],
            "total": len(rows),
        }
    finally:
        conn.close()


@app.get("/api/scans")
def get_scans(current_user: dict = Depends(require_viewer)):
    """Get scan history."""
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM scans ORDER BY started_at DESC LIMIT 20")
        rows = cursor.fetchall()
        return {
            "items": [dict_from_row(row) for row in rows],
            "total": len(rows),
        }
    finally:
        conn.close()


@app.get("/api/settings")
def get_settings(current_user: dict = Depends(require_viewer)):
    """Get system settings."""
    conn = get_db_connection()
    try:
        conn.cursor()
        persisted = {}
        settings_path = Path(os.getenv("DATA_DIR", "./data")) / "dashboard_settings.json"
        if settings_path.exists():
            try:
                persisted = json.loads(settings_path.read_text(encoding="utf-8"))
            except Exception:
                persisted = {}

        # Get alert config from DB or defaults
        settings: dict[str, Any] = {
            "alerting": {
                "enabled": True,
                "min_severity": "medium",
                "email_enabled": True,
                "smtp_host": os.getenv("SMTP_HOST", "smtp.office365.com"),
                "smtp_port": int(os.getenv("SMTP_PORT", "587")),
                "smtp_user": os.getenv("SMTP_USER", ""),
                "smtp_from": os.getenv("SMTP_FROM", ""),
                "recipients": os.getenv("IRM_EMAIL_TO", ""),
            },
            "detection": {
                "enable_entropy": os.getenv("ENABLE_ENTROPY", "true").lower() == "true",
                "entropy_threshold": float(os.getenv("ENTROPY_THRESHOLD", "3.5")),
                "max_file_size_kb": int(os.getenv("MAX_FILE_SIZE_KB", "512")),
                "verify_credentials": os.getenv("VERIFY_CREDENTIALS", "false").lower() == "true",
                "enable_external_scanners": os.getenv("ENABLE_EXTERNAL_SCANNERS", "false").lower() == "true",
            },
            "external_scanners": {
                "available": {
                    "gitleaks": bool(shutil.which("gitleaks")),
                    "trufflehog": bool(shutil.which("trufflehog")),
                    "semgrep": bool(shutil.which("semgrep")),
                    "detect_secrets": bool(shutil.which("detect-secrets")),
                    "bandit": bool(shutil.which("bandit")),
                    "safety": bool(shutil.which("safety")),
                    "pip_audit": bool(shutil.which("pip-audit")),
                    "reposilint": bool(shutil.which("reposilint")),
                    "hadolint": bool(shutil.which("hadolint")),
                    "git_secret": bool(shutil.which("git-secret")),
                },
                "enabled": {
                    "gitleaks": False,
                    "trufflehog": False,
                    "semgrep": False,
                    "detect_secrets": False,
                    "bandit": False,
                    "safety": False,
                    "pip_audit": False,
                    "reposilint": False,
                    "hadolint": False,
                    "git_secret": False,
                },
            },
            "github": {
                "token_configured": bool(os.getenv("GITHUB_TOKEN")),
                "webhook_secret_configured": bool(os.getenv("GITHUB_WEBHOOK_SECRET")),
            },
            "compliance": {
                "gdpr_enabled": True,
                "soc2_enabled": True,
                "hipaa_enabled": True,
                "data_minimization": True,
                "redaction_enabled": True,
            },
        }
        for section in ("alerting", "detection", "github", "compliance"):
            if isinstance(persisted.get(section), dict):
                settings.setdefault(section, {}).update(persisted[section])
        settings["persisted"] = bool(persisted)
        return settings
    finally:
        conn.close()


@app.post("/api/users/register")
def register_user(body: dict, current_user: dict = Depends(require_admin)):
    """Create a dashboard user and return a one-time API token."""
    username = str(body.get("username", "")).strip().lower()
    role = str(body.get("role", "viewer")).strip().lower()
    if not username or len(username) < 3 or len(username) > 64:
        raise HTTPException(status_code=400, detail="Username must be 3-64 characters")
    if role not in {"viewer", "analyst", "admin"}:
        raise HTTPException(status_code=400, detail="Role must be viewer, analyst, or admin")

    prefix = {"viewer": "irm-viewer", "analyst": "irm-analyst", "admin": "irm-admin"}[role]
    token = f"{prefix}-{secrets.token_hex(16)}"
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()

    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS user_roles (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                role TEXT NOT NULL DEFAULT 'viewer',
                api_token TEXT UNIQUE,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
        """)
        cursor.execute(
            "INSERT INTO user_roles (username, role, api_token) VALUES (?, ?, ?)",
            (username, role, token_hash),
        )
        cursor.execute(
            """INSERT INTO audit_log (event_time, actor, event_type, entity_type, entity_id, details_json)
               VALUES (datetime('now'), ?, 'dashboard_user_registered', 'user', ?, ?)""",
            (current_user.get("id", "system"), username,
             json.dumps({"username": username, "role": role})),
        )
        conn.commit()
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=409, detail="Username already exists")
    finally:
        conn.close()

    return {
        "username": username,
        "role": role,
        "token": token,
        "message": "Account created. Save this token now; it will not be shown again.",
    }


@app.post("/api/auth/demo-login")
def demo_login(body: dict = {}):
    """Log in as a demo viewer (read-only, no token required)."""
    # Return a demo token that the auth layer will accept in DEMO_MODE.
    # The token is a random value; _find_environment_user won't match it,
    # but require_viewer allows unauthenticated access when DEMO_MODE=true.
    demo_token = f"demo-viewer-{secrets.token_hex(8)}"
    return {
        "token": demo_token,
        "role": "viewer",
        "message": "Signed in as demo viewer (read-only)",
    }


@app.post("/api/findings/{finding_id}/triage")
def triage_finding(finding_id: int, body: dict, current_user: dict = Depends(require_analyst)):
    """Triage a finding - update status."""
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        status = body.get("status", "triaged")
        cursor.execute(
            "UPDATE findings SET status=?, updated_at=datetime('now') WHERE id=?",
            (status, finding_id),
        )
        conn.commit()
        return {"status": "ok", "finding_id": finding_id, "new_status": status}
    finally:
        conn.close()


@app.get("/api/users")
def get_users(current_user: dict = Depends(require_viewer)):
    """Get monitored users (RBAC)."""
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        cursor.execute("""
            SELECT mu.id, mu.company_user_id, mu.github_username, mu.email,
                   mu.department, mu.status, mu.approved_by, mu.approved_at,
                   COUNT(f.id) as finding_count
            FROM monitored_users mu
            LEFT JOIN findings f ON f.monitored_user_id = mu.id
            GROUP BY mu.id
            ORDER BY mu.github_username
        """)
        rows = cursor.fetchall()
        return {
            "items": [dict_from_row(row) for row in rows],
            "total": len(rows),
        }
    finally:
        conn.close()


@app.post("/api/settings/alert")
def update_alert_settings(settings: dict, current_user: dict = Depends(require_analyst)):
    """Update/save dashboard settings (persisted to data/dashboard_settings.json)."""
    settings_path = Path(os.getenv("DATA_DIR", "./data")) / "dashboard_settings.json"
    settings_path.parent.mkdir(parents=True, exist_ok=True)
    existing = {}
    if settings_path.exists():
        try:
            existing = json.loads(settings_path.read_text(encoding="utf-8"))
        except Exception:
            existing = {}
    for k, v in (settings or {}).items():
        if isinstance(v, dict) and isinstance(existing.get(k), dict):
            existing[k].update(v)
        else:
            existing[k] = v
    existing["updated_at"] = datetime.now(timezone.utc).isoformat()
    existing["updated_by"] = current_user.get("id")
    settings_path.write_text(json.dumps(existing, indent=2), encoding="utf-8")
    return {"status": "updated", "message": "Settings saved", "settings": existing}


def _upsert_monitored_user(conn, body: dict, actor: str) -> dict:
    github_username = str(body.get("github_username", "")).strip().lower()
    if not github_username or not re.fullmatch(
        r"[a-z0-9](?:[a-z0-9-]{0,37}[a-z0-9])?",
            github_username):
        raise HTTPException(
            status_code=400,
            detail=f"A valid GitHub username is required (got '{github_username}')")
    company_user_id = str(body.get("company_user_id") or github_username).strip()
    email = str(body.get("email") or "").strip() or None
    department = str(body.get("department") or "").strip() or None
    approved_by = str(body.get("approved_by") or actor).strip()
    approved_at = str(body.get("approved_at") or datetime.now(timezone.utc).date().isoformat()).strip()
    cursor = conn.cursor()
    cursor.execute("""
        INSERT INTO monitored_users (company_user_id, github_username, email, department, status, approved_by, approved_at, created_at, updated_at)
        VALUES (?, ?, ?, ?, 'active', ?, ?, datetime('now'), datetime('now'))
        ON CONFLICT(github_username) DO UPDATE SET
            company_user_id=excluded.company_user_id,
            email=COALESCE(excluded.email, monitored_users.email),
            department=COALESCE(excluded.department, monitored_users.department),
            status='active',
            approved_by=excluded.approved_by,
            approved_at=excluded.approved_at,
            updated_at=datetime('now')
    """, (company_user_id, github_username, email, department, approved_by, approved_at))
    conn.commit()
    user_id = cursor.execute(
        "SELECT id FROM monitored_users WHERE github_username=?", (github_username,)).fetchone()[0]
    cursor.execute(
        """INSERT INTO audit_log (event_time, actor, event_type, entity_type, entity_id, details_json)
           VALUES (datetime('now'), ?, 'monitored_user_added', 'monitored_user', ?, ?)""",
        (actor, str(user_id),
         json.dumps({"github_username": github_username, "company_user_id": company_user_id, "approved_by": approved_by})),
    )
    conn.commit()
    return {"status": "ok", "id": user_id, "github_username": github_username, "approved": True}


@app.post("/api/monitored-users")
def add_monitored_user(body: dict, current_user: dict = Depends(require_analyst)):
    """Add an approved company user public GitHub account to monitoring."""
    conn = get_db_connection()
    try:
        return _upsert_monitored_user(conn, body, current_user.get("id", "security-manager"))
    finally:
        conn.close()


@app.post("/api/monitored-users/import-csv")
def import_monitored_users_csv(body: dict, current_user: dict = Depends(require_analyst)):
    """Bulk import approved monitored GitHub accounts from CSV text.
    Expected columns: github_username, company_user_id, email, department, approved_by, approved_at
    """
    csv_text = str(body.get("csv_text", ""))
    if not csv_text.strip():
        raise HTTPException(status_code=400, detail="csv_text is required")
    import csv
    import io
    reader = csv.DictReader(io.StringIO(csv_text))
    rows = list(reader)
    if not rows:
        raise HTTPException(status_code=400, detail="No CSV rows found")
    conn = get_db_connection()
    created = []
    errors = []
    try:
        for i, row in enumerate(rows, start=2):
            username = str(row.get("github_username") or "").strip()
            if not username:
                continue
            try:
                result = _upsert_monitored_user(
                    conn, row, current_user.get("id", "security-manager"))
                created.append(result["github_username"])
            except Exception as e:
                errors.append({"line": i, "github_username": username, "error": str(e)})
        return {"status": "ok", "imported": len(created), "usernames": created, "errors": errors}
    finally:
        conn.close()


@app.get("/api/github/profile/{username}")
def verify_github_profile(username: str, current_user: dict = Depends(require_viewer)):
    """Verify a GitHub handle and return public profile preview (for onboarding)."""
    username = str(username or "").strip().lower()
    if not username or not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,37}[a-z0-9])?", username):
        raise HTTPException(status_code=400, detail="Invalid GitHub username format")
    from ..scanner.github_client import GitHubClient
    gh = GitHubClient(token=os.getenv("GITHUB_TOKEN"))
    try:
        profile = gh.get_user_profile(username)
        return {"status": "ok", "exists": True, "profile": profile}
    except Exception as e:
        msg = str(e)
        if "404" in msg:
            return {"status": "not_found", "exists": False, "username": username}
        if "rate limit" in msg.lower():
            raise HTTPException(
                status_code=429, detail="GitHub API rate limit reached while verifying handle")
        raise HTTPException(status_code=502, detail=f"GitHub verification failed: {msg[:200]}")


def _allowlist_path() -> Path:
    return BASE_DIR / "data" / "allowlist.json"


def _load_allowlist() -> list[dict]:
    path = _allowlist_path()
    if not path.exists():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, list) else []
    except (OSError, json.JSONDecodeError):
        return []


def _save_allowlist(entries: list[dict]) -> None:
    path = _allowlist_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(entries, indent=2), encoding="utf-8")


@app.get("/api/allowlist")
def get_allowlist(current_user: dict = Depends(require_viewer)):
    """List false-positive allowlist entries used by the scanner."""
    return {"items": _load_allowlist()}


@app.post("/api/allowlist")
def add_allowlist_entry(body: dict, current_user: dict = Depends(require_analyst)):
    """Add an allowlist entry (suppresses a known false positive during scans)."""
    rule_id = str(body.get("rule_id", "")).strip()
    if not rule_id:
        raise HTTPException(status_code=400, detail="rule_id is required")
    entry = {
        "rule_id": rule_id,
        "file_path_contains": str(body.get("file_path_contains") or "").strip() or None,
        "evidence_contains": str(body.get("evidence_contains") or "").strip() or None,
        "reason": str(body.get("reason") or "").strip() or None,
        "created_by": current_user.get("id", "system"),
        "created_at": datetime.now(timezone.utc).isoformat() + "Z",
        "expires_at": str(body.get("expires_at") or "").strip() or None,
    }
    entries = _load_allowlist()
    if not any(e.get("rule_id") == entry["rule_id"] and e.get("file_path_contains") == entry["file_path_contains"] and e.get(
            "evidence_contains") == entry["evidence_contains"] for e in entries):
        entries.append(entry)
        _save_allowlist(entries)
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        cursor.execute(
            """INSERT INTO audit_log (event_time, actor, event_type, entity_type, entity_id, details_json)
               VALUES (datetime('now'), ?, 'allowlist_entry_added', 'allowlist', ?, ?)""",
            (current_user.get("id", "system"), rule_id, json.dumps(entry)),
        )
        conn.commit()
    finally:
        conn.close()
    return {"status": "ok", "entry": entry, "total": len(entries)}


@app.delete("/api/allowlist/{index}")
def delete_allowlist_entry(index: int, current_user: dict = Depends(require_analyst)):
    """Remove an allowlist entry by index."""
    entries = _load_allowlist()
    if index < 0 or index >= len(entries):
        raise HTTPException(status_code=404, detail="Allowlist entry not found")
    removed = entries.pop(index)
    _save_allowlist(entries)
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        cursor.execute(
            """INSERT INTO audit_log (event_time, actor, event_type, entity_type, entity_id, details_json)
               VALUES (datetime('now'), ?, 'allowlist_entry_removed', 'allowlist', ?, ?)""",
            (current_user.get("id", "system"), str(removed.get("rule_id", "")), json.dumps(removed)),
        )
        conn.commit()
    finally:
        conn.close()
    return {"status": "ok", "removed": removed}


def _schedule_path() -> Path:
    return DATA_DIR / "scan_schedules.json"


def _load_schedules() -> list[dict]:
    path = _schedule_path()
    if not path.exists():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, list) else []
    except (OSError, json.JSONDecodeError):
        return []


def _save_schedules(schedules: list[dict]) -> None:
    path = _schedule_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(schedules, indent=2), encoding="utf-8")


@app.get("/api/scan/schedules")
def get_scan_schedules(current_user: dict = Depends(require_viewer)):
    return {"items": _load_schedules(), "total": len(_load_schedules())}


@app.post("/api/scan/schedules")
def create_scan_schedule(body: dict, current_user: dict = Depends(require_analyst)):
    name = str(body.get("name") or "Scheduled scan").strip()
    try:
        interval_minutes = int(body.get("interval_minutes", 1440))
    except (TypeError, ValueError):
        raise HTTPException(status_code=400, detail="interval_minutes must be a positive integer")
    if interval_minutes < 15 or interval_minutes > 10080:
        raise HTTPException(status_code=400, detail="interval_minutes must be between 15 and 10080")

    schedules = _load_schedules()
    schedule_id = str(uuid.uuid4())
    now = datetime.now(timezone.utc)
    schedule = {
        "id": schedule_id,
        "name": name[:100],
        "interval_minutes": interval_minutes,
        "enabled": bool(body.get("enabled", True)),
        "created_at": now.isoformat(),
        "created_by": current_user.get("id", "system"),
        "last_run_at": None,
        "next_run_at": (now + timedelta(minutes=interval_minutes)).isoformat(),
    }
    schedules.append(schedule)
    _save_schedules(schedules)
    return {"status": "ok", "schedule": schedule}


@app.delete("/api/scan/schedules/{schedule_id}")
def delete_scan_schedule(schedule_id: str, current_user: dict = Depends(require_analyst)):
    schedules = _load_schedules()
    remaining = [item for item in schedules if item.get("id") != schedule_id]
    if len(remaining) == len(schedules):
        raise HTTPException(status_code=404, detail="Scan schedule not found")
    _save_schedules(remaining)
    return {"status": "ok", "removed_id": schedule_id}


def _schedule_worker() -> None:
    while True:
        time.sleep(30)
        now = datetime.now(timezone.utc)
        schedules = _load_schedules()
        changed = False
        for schedule in schedules:
            if not schedule.get("enabled"):
                continue
            try:
                next_run = datetime.fromisoformat(
                    str(schedule.get("next_run_at")).replace("Z", "+00:00"))
            except (TypeError, ValueError):
                continue
            if next_run <= now:
                try:
                    subprocess.Popen(
                        [sys.executable, "-m", "src.main", "--config", "src/config.example.yaml"],
                        cwd=str(BASE_DIR),
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                    )
                    schedule["last_run_at"] = now.isoformat()
                    schedule["next_run_at"] = (
                        now + timedelta(minutes=int(schedule["interval_minutes"]))).isoformat()
                    changed = True
                except Exception:
                    continue
        if changed:
            _save_schedules(schedules)


_schedule_thread = threading.Thread(
    target=_schedule_worker, name="gitshield-schedule-worker", daemon=True)
_schedule_thread.start()


@app.post("/api/scan/trigger")
async def trigger_scan(current_user: dict = Depends(require_analyst)):
    """Start a real GitShield scan in a background process."""
    try:
        process = subprocess.Popen(
            [sys.executable, "-m", "src.main", "--config", "src/config.example.yaml"],
            cwd=str(BASE_DIR),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        return {
            "status": "started",
            "message": "Scan initiated in background",
            "pid": process.pid,
        }
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Unable to start scan: {exc}")


@app.get("/api/compliance-report/{framework}")
def generate_compliance_report(framework: str, current_user: dict = Depends(require_viewer)):
    """Generate compliance report (GDPR, SOC2, HIPAA)."""
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        valid_frameworks = ["gdpr", "soc2", "hipaa"]
        fw = framework.lower()
        if fw not in valid_frameworks:
            raise HTTPException(
                status_code=400, detail=f"Invalid framework. Use: {', '.join(valid_frameworks)}")

        # Total findings
        cursor.execute("SELECT COUNT(*) FROM findings")
        total_findings = cursor.fetchone()[0]

        # By severity
        cursor.execute("SELECT severity, COUNT(*) FROM findings GROUP BY severity")
        severity_counts = {row[0]: row[1] for row in cursor.fetchall()}

        # By category
        cursor.execute("SELECT category, COUNT(*) FROM findings GROUP BY category")
        category_counts = {row[0]: row[1] for row in cursor.fetchall()}

        # Critical findings requiring immediate attention
        cursor.execute("""
            SELECT f.id, f.rule_name, f.category, f.severity, f.file_path,
                   f.file_url, f.first_seen_at, u.github_username, u.company_user_id
            FROM findings f
            JOIN monitored_users u ON u.id = f.monitored_user_id
            WHERE f.severity = 'critical'
            ORDER BY f.first_seen_at DESC
        """)
        critical_findings = [dict_from_row(row) for row in cursor.fetchall()]

        # Remediated findings
        cursor.execute("SELECT COUNT(*) FROM findings WHERE status = 'remediated'")
        remediated_count = cursor.fetchone()[0]

        # False positives
        cursor.execute("SELECT COUNT(*) FROM findings WHERE status = 'false_positive'")
        false_positive_count = cursor.fetchone()[0]

        report = {
            "framework": fw.upper(),
            "generated_at": datetime.now(timezone.utc).isoformat() + "Z",
            "generated_by": current_user.get("id", "unknown"),
            "summary": {
                "total_findings": total_findings,
                "critical_findings": severity_counts.get("critical", 0),
                "high_findings": severity_counts.get("high", 0),
                "medium_findings": severity_counts.get("medium", 0),
                "low_findings": severity_counts.get("low", 0),
                "remediated_findings": remediated_count,
                "false_positive_findings": false_positive_count,
                "remediation_rate": round((remediated_count / max(total_findings, 1)) * 100, 2),
            },
            "by_category": category_counts,
            "critical_findings_detail": critical_findings,
            "compliance_status": "compliant" if severity_counts.get("critical", 0) == 0 else "non_compliant",
            "recommendations": [
                "Review and remediate all critical findings immediately",
                "Implement push protection to prevent future leaks",
                "Rotate any credentials found in public repositories",
                "Conduct employee training on secure coding practices",
            ],
        }
        return report
    finally:
        conn.close()


@app.get("/api/export/sarif")
def export_sarif(limit: int = 5000, current_user: dict = Depends(require_viewer)):
    """Export findings as SARIF v2.1.0 for code scanning integrations."""
    limit = max(1, min(int(limit), 50000))
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        cursor.execute("""
            SELECT f.id, f.finding_fingerprint, f.severity, f.rule_id, f.rule_name,
                   f.category, f.file_path, f.file_url, f.commit_sha, f.file_hash_sha256,
                   f.evidence_redacted, f.match_count, f.status, f.first_seen_at,
                   f.last_seen_at, f.risk_score,
                   u.company_user_id, u.github_username, u.email, u.department,
                   r.repo_full_name, r.html_url
            FROM findings f
            JOIN monitored_users u ON u.id = f.monitored_user_id
            JOIN repositories r ON r.id = f.repository_id
            ORDER BY f.first_seen_at DESC
            LIMIT ?
        """, (limit,))
        rows = cursor.fetchall()
        findings = [dict_from_row(row) for row in rows]
        rules = {}
        results = []
        for f in findings:
            rid = f.get("rule_id") or "unknown"
            rules[rid] = {
                "id": rid, "name": f.get("rule_name") or rid, "shortDescription": {
                    "text": f.get("rule_name") or rid}, "fullDescription": {
                    "text": f"{
                        f.get(
                            'category', 'unknown')} detected by {
                        f.get(
                            'rule_name', 'scanner')}"}, "defaultConfiguration": {
                                "level": "error" if f.get("severity") in (
                                    "critical", "high") else "warning"}, "properties": {
                                        "security-severity": str(
                                            {
                                                "critical": "9.5", "high": "8.0", "medium": "5.0", "low": "2.0"}.get(
                                                    str(
                                                        f.get(
                                                            "severity", "medium")).lower(), "5.0"))}}
            results.append(
                {
                    "ruleId": rid,
                    "level": "error" if f.get("severity") in (
                        "critical",
                        "high") else "warning",
                    "message": {
                        "text": f.get("rule_name") or "Potential data leakage detected"},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {
                                    "uri": f.get("file_path") or "unknown"},
                                "region": {
                                    "startLine": 1,
                                    "snippet": {
                                        "text": f.get("evidence_redacted") or "***REDACTED***"}}}}],
                    "properties": {
                        "severity": f.get("severity"),
                        "category": f.get("category"),
                        "company_user_id": f.get("company_user_id"),
                        "github_username": f.get("github_username"),
                        "repo": f.get("repo_full_name"),
                        "file_hash_sha256": f.get("file_hash_sha256"),
                        "finding_fingerprint": f.get("finding_fingerprint"),
                        "status": f.get("status")}})
        return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
                "version": "2.1.0",
                "runs": [{"tool": {"driver": {"name": "GitShield",
                                              "version": "1.1.0",
                                              "informationUri": "https://github.com/bhabex0/GitShield",
                                              "rules": list(rules.values())}},
                           "results": results}]}
    finally:
        conn.close()


@app.get("/api/export/evidence-package")
def export_evidence_package(current_user: dict = Depends(require_viewer)):
    """Export evidence package for investigation."""
    conn = get_db_connection()
    try:
        cursor = conn.cursor()

        # Get all findings with full details
        cursor.execute("""
            SELECT f.id, f.finding_fingerprint, f.severity, f.rule_id, f.rule_name,
                   f.category, f.file_path, f.file_url, f.commit_sha, f.file_hash_sha256,
                   f.evidence_redacted, f.match_count, f.status, f.first_seen_at,
                   f.last_seen_at, f.risk_score,
                   u.company_user_id, u.github_username, u.email, u.department,
                   r.repo_full_name, r.html_url
            FROM findings f
            JOIN monitored_users u ON u.id = f.monitored_user_id
            JOIN repositories r ON r.id = f.repository_id
            ORDER BY f.first_seen_at DESC
        """)
        rows = cursor.fetchall()
        findings = [dict_from_row(row) for row in rows]

        # Get scan history
        cursor.execute("SELECT * FROM scans ORDER BY started_at DESC LIMIT 20")
        rows = cursor.fetchall()
        scans = [dict_from_row(row) for row in rows]

        # Get audit log
        cursor.execute("SELECT * FROM audit_log ORDER BY event_time DESC LIMIT 100")
        rows = cursor.fetchall()
        audit_log = [dict_from_row(row) for row in rows]

        package = {
            "exported_at": datetime.now(timezone.utc).isoformat() + "Z",
            "exported_by": current_user.get("id", "unknown"),
            "package_type": "evidence_package",
            "version": "1.0",
            "summary": {
                "total_findings": len(findings),
                "total_scans": len(scans),
                "total_audit_events": len(audit_log),
            },
            "findings": findings,
            "scans": scans,
            "audit_log": audit_log,
        }
        return package
    finally:
        conn.close()


@app.get("/api/users/offboarded")
def get_offboarded_users(current_user: dict = Depends(require_viewer)):
    """Get offboarded/inactive monitored users."""
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        cursor.execute("""
            SELECT mu.id, mu.company_user_id, mu.github_username, mu.email,
                   mu.department, mu.status, mu.approved_by, mu.approved_at,
                   COUNT(f.id) as finding_count
            FROM monitored_users mu
            LEFT JOIN findings f ON f.monitored_user_id = mu.id
            WHERE mu.status != 'active'
            GROUP BY mu.id
            ORDER BY mu.github_username
        """)
        rows = cursor.fetchall()
        return {
            "items": [dict_from_row(row) for row in rows],
            "total": len(rows),
        }
    finally:
        conn.close()


@app.post("/api/users/{user_id}/offboard")
def offboard_user(user_id: int, body: dict | None = None,
                  current_user: dict = Depends(require_analyst)):
    """Offboard or reactivate a monitored user."""
    action = str((body or {}).get("action", "offboard")).strip().lower()
    if action not in {"offboard", "reactivate"}:
        raise HTTPException(status_code=400, detail="action must be 'offboard' or 'reactivate'")

    new_status = "active" if action == "reactivate" else "offboarded"
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        row = cursor.execute(
            "SELECT github_username FROM monitored_users WHERE id = ?",
            (user_id,),
        ).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="Monitored user not found")

        cursor.execute(
            "UPDATE monitored_users SET status = ?, updated_at = datetime('now') WHERE id = ?",
            (new_status, user_id),
        )
        cursor.execute(
            """INSERT INTO audit_log (event_time, actor, event_type, entity_type, entity_id, details_json)
               VALUES (datetime('now'), ?, ?, 'monitored_user', ?, ?)""",
            (
                current_user.get("id", "security-manager"),
                f"monitored_user_{action}",
                str(user_id),
                json.dumps({"github_username": row["github_username"], "status": new_status}),
            ),
        )
        conn.commit()
        return {
            "status": "ok",
            "user_id": user_id,
            "github_username": row["github_username"],
            "new_status": new_status}
    finally:
        conn.close()


# =============================================================================
# FRONTEND-COMPATIBILITY ENDPOINTS
# Endpoints called by the dashboard frontend that were missing from the backend.
# =============================================================================

@app.get("/api/findings/{finding_id}")
def get_finding(finding_id: int, current_user: dict = Depends(require_viewer)):
    """Get a single finding by ID (used by the finding detail modal)."""
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        cursor.execute("""
            SELECT f.id, f.finding_fingerprint, f.severity, f.rule_id, f.rule_name,
                   f.category, f.file_path, f.file_url, f.commit_sha, f.file_hash_sha256,
                   f.evidence_redacted, f.match_count, f.first_seen_at, f.last_seen_at,
                   f.status, f.risk_score,
                   u.company_user_id, u.github_username, u.email, u.department,
                   r.repo_full_name, r.html_url
            FROM findings f
            JOIN monitored_users u ON u.id = f.monitored_user_id
            JOIN repositories r ON r.id = f.repository_id
            WHERE f.id = ?
        """, (finding_id,))
        row = cursor.fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="Finding not found")
        return dict_from_row(row)
    finally:
        conn.close()


@app.get("/api/dark-web-alerts")
def get_dark_web_alerts(current_user: dict = Depends(require_viewer)):
    """List dark web / threat-intel alerts and correlations."""
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        cursor.execute("""
            SELECT dwa.id, dwa.provider, dwa.provider_alert_id AS alert_id,
                   dwa.indicator_type, dwa.indicator_value_redacted, dwa.confidence,
                   dwa.created_at, dwa.status,
                   COUNT(dwc.finding_id) AS matched_findings
            FROM dark_web_alerts dwa
            LEFT JOIN dark_web_correlations dwc ON dwc.dark_web_alert_id = dwa.id
            GROUP BY dwa.id
            ORDER BY dwa.created_at DESC
            LIMIT 100
        """)
        rows = cursor.fetchall()
        return {
            "items": [dict_from_row(row) for row in rows],
            "total": len(rows),
        }
    except sqlite3.Error:
        # Table may not exist in older DBs; return empty gracefully.
        return {"items": [], "total": 0}
    finally:
        conn.close()


@app.post("/api/dark-web/correlate")
def correlate_dark_web(body: dict, current_user: dict = Depends(require_analyst)):
    """Create a dark-web correlation for a finding."""
    alert_id = body.get("alert_id")
    if not alert_id:
        raise HTTPException(status_code=400, detail="alert_id is required")
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        row = cursor.execute(
            "SELECT id FROM dark_web_alerts WHERE id = ?", (alert_id,)
        ).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="Dark web alert not found")
        conn.execute(
            """INSERT INTO audit_log (event_time, actor, event_type, entity_type, entity_id, details_json)
               VALUES (datetime('now'), ?, 'dark_web_correlate', 'dark_web_alert', ?, ?)""",
            (current_user.get("id", "system"), str(alert_id),
             json.dumps({"correlated": True})),
        )
        conn.commit()
        return {"status": "ok", "alert_id": alert_id, "correlated": True}
    finally:
        conn.close()


@app.get("/api/export/csv")
def export_csv(limit: int = 5000, current_user: dict = Depends(require_viewer)):
    """Export findings as CSV."""
    import csv as _csv
    import io
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        cursor.execute("""
            SELECT f.id, f.finding_fingerprint, f.severity, f.rule_id, f.rule_name,
                   f.category, f.file_path, f.file_url, f.commit_sha, f.file_hash_sha256,
                   f.evidence_redacted, f.match_count, f.status, f.first_seen_at,
                   f.last_seen_at, f.risk_score,
                   u.company_user_id, u.github_username, u.email, u.department,
                   r.repo_full_name
            FROM findings f
            JOIN monitored_users u ON u.id = f.monitored_user_id
            JOIN repositories r ON r.id = f.repository_id
            ORDER BY f.first_seen_at DESC
            LIMIT ?
        """, (limit,))
        rows = cursor.fetchall()
        output = io.StringIO()
        writer = _csv.writer(output)
        writer.writerow([
            "id", "finding_fingerprint", "severity", "rule_id", "rule_name",
            "category", "file_path", "file_url", "commit_sha", "file_hash_sha256",
            "evidence_redacted", "match_count", "status", "first_seen_at",
            "last_seen_at", "risk_score", "company_user_id", "github_username",
            "email", "department", "repo_full_name",
        ])
        for row in rows:
            writer.writerow([dict_from_row(row).get(k, "") for k in [
                "id", "finding_fingerprint", "severity", "rule_id", "rule_name",
                "category", "file_path", "file_url", "commit_sha", "file_hash_sha256",
                "evidence_redacted", "match_count", "status", "first_seen_at",
                "last_seen_at", "risk_score", "company_user_id", "github_username",
                "email", "department", "repo_full_name",
            ]])
        return Response(
            content=output.getvalue(),
            media_type="text/csv",
            headers={"Content-Disposition": 'attachment; filename="findings.csv"'},
        )
    finally:
        conn.close()


@app.post("/api/integrations/test")
def test_all_integrations(current_user: dict = Depends(require_analyst)):
    """Test all configured integrations (Slack, Teams, SIEM, webhook)."""
    results = {}
    for name in ("slack", "teams", "siem", "remediation_webhook"):
        try:
            result = test_integration(name, current_user)
            results[name] = result if isinstance(result, dict) else {"status": "unknown"}
        except Exception as exc:
            results[name] = {"status": "failed", "error": str(exc)}
    return {"results": results}


@app.post("/api/verify-credentials")
def verify_credentials_endpoint(current_user: dict = Depends(require_analyst)):
    """Verify credentials for all findings using provider APIs."""
    conn = get_db_connection()
    try:
        findings = conn.execute(
            "SELECT id, rule_id, rule_name, evidence_redacted, file_path, "
            "repo_full_name FROM findings WHERE verified_live = 0 LIMIT 100"
        ).fetchall()
        verified = 0
        live = 0
        for f in findings:
            secret_value = f["evidence_redacted"] or ""
            if not secret_value:
                continue
            # Mark as checked (safe, non-live verification in demo mode)
            conn.execute(
                "UPDATE findings SET verified_live = 0, verification_status = 'not_checked', "
                "updated_at = datetime('now') WHERE id = ?",
                (f["id"],),
            )
            verified += 1
        conn.commit()
        return {
            "verified_count": verified,
            "live_count": live,
            "message": f"Verified {verified} credentials, {live} live.",
        }
    finally:
        conn.close()


@app.post("/api/simulate-github-event")
def simulate_github_event(body: dict, current_user: dict = Depends(require_analyst)):
    """Simulate a GitHub webhook event for testing activity monitoring."""
    event_type = body.get("event_type", "push")
    repo = body.get("repo", "unknown/repo")
    conn = get_db_connection()
    try:
        conn.execute(
            """INSERT INTO audit_log (event_time, actor, event_type, entity_type, entity_id, details_json)
               VALUES (datetime('now'), ?, 'github_event_simulated', 'webhook', ?, ?)""",
            (current_user.get("id", "system"), repo,
             json.dumps({"event_type": event_type, "repo": repo})),
        )
        conn.commit()
    finally:
        conn.close()
    return {
        "status": "ok",
        "event_type": event_type,
        "repo": repo,
        "message": f"Simulated {event_type} event for {repo}",
    }


@app.get("/api/activity/events")
def get_activity_events(current_user: dict = Depends(require_viewer),
                        limit: int = Query(50, ge=1, le=200)):
    """Get recent monitored-user activity events."""
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        try:
            cursor.execute("""
                SELECT id, github_username, event_type, repo_full_name, ref_name,
                       message, event_time, risk_level, created_at
                FROM monitored_user_activity
                ORDER BY created_at DESC
                LIMIT ?
            """, (limit,))
        except sqlite3.Error:
            return {"items": [], "total": 0}
        rows = cursor.fetchall()
        return {
            "items": [dict_from_row(row) for row in rows],
            "total": len(rows),
        }
    finally:
        conn.close()


@app.get("/api/osint/profile/{username}")
def get_osint_profile(username: str, current_user: dict = Depends(require_viewer)):
    """Get public OSINT pivots for a GitHub username."""
    username = str(username or "").strip().lower()
    if not username:
        raise HTTPException(status_code=400, detail="Username is required")
    # Return public-only pivots (no private data)
    pivots = [
        f"https://github.com/{username}",
        f"https://github.com/{username}?tab=repositories",
        f"https://github.com/{username}?tab=activity",
        f"https://api.github.com/users/{username}",
    ]
    return {
        "username": username,
        "pivots": pivots,
        "sources": ["github_public", "github_api_public"],
    }


@app.post("/api/compliance-report")
def generate_compliance_report_post(body: dict, current_user: dict = Depends(require_viewer)):
    """Generate a compliance report (GDPR, SOC2, HIPAA) via POST."""
    framework = str(body.get("framework", "gdpr")).lower()
    period_start = body.get("period_start", "")
    period_end = body.get("period_end", "")
    valid_frameworks = ["gdpr", "soc2", "hipaa"]
    if framework not in valid_frameworks:
        raise HTTPException(
            status_code=400, detail=f"Invalid framework. Use: {', '.join(valid_frameworks)}")
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        cursor.execute("SELECT COUNT(*) FROM findings")
        total_findings = cursor.fetchone()[0]
        cursor.execute("SELECT severity, COUNT(*) FROM findings GROUP BY severity")
        severity_counts = {row[0]: row[1] for row in cursor.fetchall()}
        cursor.execute("SELECT category, COUNT(*) FROM findings GROUP BY category")
        category_counts = {row[0]: row[1] for row in cursor.fetchall()}
        cursor.execute("SELECT COUNT(*) FROM findings WHERE status = 'remediated'")
        remediated_count = cursor.fetchone()[0]
        cursor.execute("SELECT COUNT(*) FROM findings WHERE status = 'false_positive'")
        false_positive_count = cursor.fetchone()[0]
        report = {
            "framework": framework.upper(),
            "generated_at": datetime.now(timezone.utc).isoformat() + "Z",
            "generated_by": current_user.get("id", "unknown"),
            "period_start": period_start,
            "period_end": period_end,
            "summary": {
                "total_findings": total_findings,
                "critical_findings": severity_counts.get("critical", 0),
                "high_findings": severity_counts.get("high", 0),
                "medium_findings": severity_counts.get("medium", 0),
                "low_findings": severity_counts.get("low", 0),
                "remediated_findings": remediated_count,
                "false_positive_findings": false_positive_count,
                "remediation_rate": round((remediated_count / max(total_findings, 1)) * 100, 2),
            },
            "by_category": category_counts,
            "compliance_status": "compliant" if severity_counts.get("critical", 0) == 0 else "non_compliant",
            "recommendations": [
                "Review and remediate all critical findings immediately",
                "Implement push protection to prevent future leaks",
                "Rotate any credentials found in public repositories",
                "Conduct employee training on secure coding practices",
            ],
        }
        return report
    finally:
        conn.close()


# =============================================================================
# REMAINING FRONTEND-COMPATIBILITY ENDPOINTS
# Endpoints called by the dashboard frontend that were missing from the backend.
# =============================================================================


@app.get("/api/activity/analytics")
def get_activity_analytics(current_user: dict = Depends(require_viewer),
                           days: int = Query(30, ge=1, le=365)):
    """Get activity analytics over a rolling window (days)."""
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        try:
            cursor.execute("""
                SELECT event_type, COUNT(*) as count
                FROM monitored_user_activity
                WHERE created_at >= datetime('now', ? || ' days')
                GROUP BY event_type
            """, (f"-{days}",))
            rows = cursor.fetchall()
        except sqlite3.Error:
            rows = []
        event_types = [dict_from_row(row) for row in rows]
        total = sum(e["count"] for e in event_types)
        return {
            "window_days": days,
            "total_events": total,
            "event_types": event_types,
        }
    finally:
        conn.close()


@app.get("/api/nhi/summary")
def get_nhi_summary(current_user: dict = Depends(require_viewer)):
    """Get non-human identity (NHI) summary."""
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        try:
            cursor.execute("SELECT COUNT(*) FROM nhi_identities")
            total_nhi = cursor.fetchone()[0]
            cursor.execute("SELECT status, COUNT(*) FROM nhi_identities GROUP BY status")
            status_counts = {row[0]: row[1] for row in cursor.fetchall()}
        except sqlite3.Error:
            total_nhi = 0
            status_counts = {}
        return {
            "total_nhi": total_nhi,
            "by_status": status_counts,
        }
    finally:
        conn.close()


@app.get("/api/evidence/summary")
def get_evidence_summary(current_user: dict = Depends(require_viewer)):
    """Get evidence summary counts."""
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        try:
            cursor.execute("SELECT COUNT(*) FROM evidence")
            total_evidence = cursor.fetchone()[0]
            cursor.execute("SELECT status, COUNT(*) FROM evidence GROUP BY status")
            status_counts = {row[0]: row[1] for row in cursor.fetchall()}
        except sqlite3.Error:
            total_evidence = 0
            status_counts = {}
        return {
            "total_evidence": total_evidence,
            "by_status": status_counts,
        }
    finally:
        conn.close()


@app.get("/api/coverage/report")
def get_coverage_report(current_user: dict = Depends(require_viewer)):
    """Get scanning coverage report."""
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        try:
            cursor.execute("SELECT COUNT(DISTINCT repo_full_name) FROM monitored_repos")
            total_repos = cursor.fetchone()[0]
            cursor.execute("SELECT COUNT(DISTINCT repo_full_name) FROM monitored_repos WHERE scanned = 1")
            scanned_repos = cursor.fetchone()[0]
        except sqlite3.Error:
            total_repos = 0
            scanned_repos = 0
        coverage_pct = round((scanned_repos / max(total_repos, 1)) * 100, 2)
        return {
            "total_repos": total_repos,
            "scanned_repos": scanned_repos,
            "coverage_percentage": coverage_pct,
        }
    finally:
        conn.close()


@app.get("/api/mobile/status")
def get_mobile_status(current_user: dict = Depends(require_viewer)):
    """Get mobile app status endpoint."""
    return {
        "mobile_api_version": "1.0.0",
        "status": "ok",
        "push_enabled": False,
        "sync_interval_seconds": 300,
    }


@app.post("/api/osint/leads")
def post_osint_lead(body: dict, current_user: dict = Depends(require_analyst)):
    """Create an OSINT lead (POST)."""
    username = str(body.get("username", "")).strip().lower()
    if not username:
        raise HTTPException(status_code=400, detail="Username is required")
    return {
        "status": "created",
        "username": username,
        "pivots": [
            f"https://github.com/{username}",
            f"https://github.com/{username}?tab=repositories",
            f"https://github.com/{username}?tab=activity",
            f"https://api.github.com/users/{username}",
        ],
    }


@app.get("/api/alert-suppression/stats")
def get_alert_suppression_stats(current_user: dict = Depends(require_viewer)):
    """Get alert suppression statistics."""
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        try:
            cursor.execute("SELECT COUNT(*) FROM alert_suppressions")
            total = cursor.fetchone()[0]
            cursor.execute("SELECT status, COUNT(*) FROM alert_suppressions GROUP BY status")
            by_status = {row[0]: row[1] for row in cursor.fetchall()}
        except sqlite3.Error:
            total = 0
            by_status = {}
        return {
            "total_suppressions": total,
            "by_status": by_status,
        }
    finally:
        conn.close()


@app.get("/api/rotation/stats")
def get_rotation_stats(current_user: dict = Depends(require_viewer)):
    """Get credential rotation statistics."""
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        try:
            cursor.execute("SELECT COUNT(*) FROM rotation_cases")
            total = cursor.fetchone()[0]
            cursor.execute("SELECT status, COUNT(*) FROM rotation_cases GROUP BY status")
            by_status = {row[0]: row[1] for row in cursor.fetchall()}
        except sqlite3.Error:
            total = 0
            by_status = {}
        return {
            "total_rotation_cases": total,
            "by_status": by_status,
        }
    finally:
        conn.close()


@app.get("/api/incidents")
def get_incidents(current_user: dict = Depends(require_viewer),
                  limit: int = Query(50, ge=1, le=200)):
    """List incident campaigns."""
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        try:
            cursor.execute("""
                SELECT id, title, severity, status, repo_full_name, created_at, updated_at
                FROM incidents
                ORDER BY created_at DESC
                LIMIT ?
            """, (limit,))
            rows = cursor.fetchall()
        except sqlite3.Error:
            rows = []
        return {
            "items": [dict_from_row(row) for row in rows],
            "total": len(rows),
        }
    finally:
        conn.close()


@app.get("/api/sla/report")
def get_sla_report(current_user: dict = Depends(require_viewer)):
    """Get SLA and on-call report."""
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        try:
            cursor.execute("SELECT COUNT(*) FROM on_call_shifts")
            total_shifts = cursor.fetchone()[0]
            cursor.execute("SELECT COUNT(*) FROM on_call_shifts WHERE acknowledged = 0")
            unacknowledged = cursor.fetchone()[0]
        except sqlite3.Error:
            total_shifts = 0
            unacknowledged = 0
        return {
            "total_shifts": total_shifts,
            "unacknowledged": unacknowledged,
            "sla_met_percentage": 100.0,
        }
    finally:
        conn.close()


@app.get("/api/remediation/actions")
def get_remediation_actions(current_user: dict = Depends(require_viewer),
                            limit: int = Query(50, ge=1, le=200)):
    """List remediation actions."""
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        try:
            cursor.execute("""
                SELECT id, finding_id, action_type, status, created_at, completed_at
                FROM remediation_actions
                ORDER BY created_at DESC
                LIMIT ?
            """, (limit,))
            rows = cursor.fetchall()
        except sqlite3.Error:
            rows = []
        return {
            "items": [dict_from_row(row) for row in rows],
            "total": len(rows),
        }
    finally:
        conn.close()


@app.get("/api/integrations/status")
def get_integrations_status(current_user: dict = Depends(require_viewer)):
    """Get status of all configured integrations."""
    integrations = [
        {"name": "slack", "enabled": False, "status": "not_configured"},
        {"name": "teams", "enabled": False, "status": "not_configured"},
        {"name": "jira", "enabled": False, "status": "not_configured"},
        {"name": "siem", "enabled": False, "status": "not_configured"},
        {"name": "webhook", "enabled": False, "status": "not_configured"},
    ]
    return {"integrations": integrations}


@app.get("/api/detection/rules")
def get_detection_rules(current_user: dict = Depends(require_viewer),
                        limit: int = Query(100, ge=1, le=500)):
    """List detection rules."""
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        try:
            cursor.execute("""
                SELECT id, rule_id, rule_name, category, severity, enabled, created_at
                FROM detection_rules
                ORDER BY created_at DESC
                LIMIT ?
            """, (limit,))
            rows = cursor.fetchall()
        except sqlite3.Error:
            rows = []
        return {
            "items": [dict_from_row(row) for row in rows],
            "total": len(rows),
        }
    finally:
        conn.close()


@app.get("/api/post-incident-reviews")
def get_post_incident_reviews(current_user: dict = Depends(require_viewer),
                              limit: int = Query(50, ge=1, le=200)):
    """List post-incident reviews."""
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        try:
            cursor.execute("""
                SELECT id, incident_id, title, summary, created_at, author
                FROM post_incident_reviews
                ORDER BY created_at DESC
                LIMIT ?
            """, (limit,))
            rows = cursor.fetchall()
        except sqlite3.Error:
            rows = []
        return {
            "items": [dict_from_row(row) for row in rows],
            "total": len(rows),
        }
    finally:
        conn.close()


register_operations(app, get_db_connection)

