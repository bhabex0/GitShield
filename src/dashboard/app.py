"""
GitShield Dashboard - Production FastAPI Application
Real-time data leakage monitoring dashboard with glassmorphism UI
"""

from .operations import register_operations
from .auth import require_viewer, require_analyst, require_admin
from ..scanner.dark_web_monitor import create_dark_web_monitor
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
from fastapi.responses import HTMLResponse, FileResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel

load_dotenv()


app = FastAPI(title="GitShield - Data Leakage Monitor", version="0.2.0")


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
        "frame-ancestors 'none'; "
        "form-action 'self'; "
        "base-uri 'self'; "
        "object-src 'none'"
    )
    # Strict Transport Security
    response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    # X-Frame-Options
    response.headers["X-Frame-Options"] = "DENY"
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
        "version": "0.2.0",
        "database_exists": Path(db_path).exists(),
        "timestamp": datetime.utcnow().isoformat()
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
            db_error = str(e)
    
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
        "version": "0.2.0",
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
        "timestamp": datetime.utcnow().isoformat()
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
        "version": "0.2.0",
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
    wf = base / ".github" / "workflows" / "ci.yml"
    compose = base / "docker-compose.yml"
    dockerfile = base / "Dockerfile"
    k8s = base / "k8s"
    helm = base / "helm"
    return {"cicd": {"available": wf.exists(),
                     "path": ".github/workflows/ci.yml",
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


@app.get("/api/dark-web-alerts")
def get_dark_web_alerts(current_user: dict = Depends(require_viewer)):
    """Get dark web alerts."""
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        cursor.execute("""
            SELECT dwa.id, dwa.provider, dwa.provider_alert_id, dwa.indicator_type,
                   dwa.indicator_value_redacted, dwa.confidence, dwa.status, dwa.created_at
            FROM dark_web_alerts dwa
            ORDER BY dwa.created_at DESC
            LIMIT 50
        """)
        rows = cursor.fetchall()
        return {
            "items": [dict_from_row(row) for row in rows],
            "total": len(rows),
        }
    finally:
        conn.close()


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
    existing["updated_at"] = datetime.utcnow().isoformat()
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
    approved_at = str(body.get("approved_at") or datetime.utcnow().date().isoformat()).strip()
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
        "created_at": datetime.utcnow().isoformat() + "Z",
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
            "generated_at": datetime.utcnow().isoformat() + "Z",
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
                                              "version": "0.2.0",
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
            "exported_at": datetime.utcnow().isoformat() + "Z",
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


register_operations(app, get_db_connection)
