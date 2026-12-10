"""
GitShield Dashboard - Production FastAPI Application
Real-time data leakage monitoring dashboard with glassmorphism UI
"""

import os
import sys
import shutil
import sqlite3
import subprocess
import hashlib
import secrets
import sqlite3
from datetime import datetime, timezone, timedelta
from pathlib import Path
import json
import re
from typing import Any, Dict, List, Optional

from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Query, Depends, HTTPException
from fastapi.responses import HTMLResponse, JSONResponse, FileResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel

load_dotenv()

from .auth import require_viewer, require_analyst

app = FastAPI(title="GitShield - Data Leakage Monitor", version="0.2.0")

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
    """Serve the dashboard UI."""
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

@app.get("/api/stats", response_model=StatsResponse)
async def get_stats(current_user: dict = Depends(require_viewer)):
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
async def get_findings(current_user: dict = Depends(require_viewer),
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
            where_clauses.append("(f.file_path LIKE ? OR f.rule_name LIKE ? OR r.repo_full_name LIKE ?)")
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

@app.get("/api/scans")
async def get_scans(current_user: dict = Depends(require_viewer)):
    """Get scan history."""
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM scans ORDER BY started_at DESC LIMIT 20")
        rows = cursor.fetchall()
        return [dict_from_row(row) for row in rows]
    finally:
        conn.close()

@app.get("/api/stats/summary")
async def get_summary(current_user: dict = Depends(require_viewer)):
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
        cursor.execute("SELECT category, COUNT(*) FROM findings GROUP BY category ORDER BY COUNT(*) DESC LIMIT 10")
        category_counts = {row[0]: row[1] for row in cursor.fetchall()}
        
        # Top repos
        cursor.execute("SELECT r.repo_full_name, COUNT(*) as cnt FROM findings f JOIN repositories r ON r.id = f.repository_id GROUP BY r.repo_full_name ORDER BY cnt DESC LIMIT 10")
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


@app.get("/api/metrics")
async def get_metrics(current_user: dict = Depends(require_viewer)):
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


@app.get("/api/dark-web-alerts")
async def get_dark_web_alerts(current_user: dict = Depends(require_viewer)):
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
async def get_audit(current_user: dict = Depends(require_viewer), limit: int = Query(50, ge=1, le=200)):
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
async def get_scans(current_user: dict = Depends(require_viewer)):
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
async def get_settings(current_user: dict = Depends(require_viewer)):
    """Get system settings."""
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        
        # Get alert config from DB or defaults
        settings = {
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
        return settings
    finally:
        conn.close()


@app.post("/api/users/register")
async def register_user(body: dict):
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
async def triage_finding(finding_id: int, body: dict, current_user: dict = Depends(require_analyst)):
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
async def get_users(current_user: dict = Depends(require_viewer)):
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
async def update_alert_settings(settings: dict, current_user: dict = Depends(require_analyst)):
    """Update alert settings."""
    return {"status": "updated", "message": "Alert settings saved"}


def _upsert_monitored_user(conn, body: dict, actor: str) -> dict:
    github_username = str(body.get("github_username", "")).strip().lower()
    if not github_username or not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,37}[a-z0-9])?", github_username):
        raise HTTPException(status_code=400, detail=f"A valid GitHub username is required (got '{github_username}')")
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
    user_id = cursor.execute("SELECT id FROM monitored_users WHERE github_username=?", (github_username,)).fetchone()[0]
    cursor.execute(
        """INSERT INTO audit_log (event_time, actor, event_type, entity_type, entity_id, details_json)
           VALUES (datetime('now'), ?, 'monitored_user_added', 'monitored_user', ?, ?)""",
        (actor, str(user_id),
         json.dumps({"github_username": github_username, "company_user_id": company_user_id, "approved_by": approved_by})),
    )
    conn.commit()
    return {"status": "ok", "id": user_id, "github_username": github_username, "approved": True}


@app.post("/api/monitored-users")
async def add_monitored_user(body: dict, current_user: dict = Depends(require_analyst)):
    """Add an approved company user public GitHub account to monitoring."""
    conn = get_db_connection()
    try:
        return _upsert_monitored_user(conn, body, current_user.get("id", "security-manager"))
    finally:
        conn.close()


@app.post("/api/monitored-users/import-csv")
async def import_monitored_users_csv(body: dict, current_user: dict = Depends(require_analyst)):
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
                result = _upsert_monitored_user(conn, row, current_user.get("id", "security-manager"))
                created.append(result["github_username"])
            except Exception as e:
                errors.append({"line": i, "github_username": username, "error": str(e)})
        return {"status": "ok", "imported": len(created), "usernames": created, "errors": errors}
    finally:
        conn.close()


@app.get("/api/github/profile/{username}")
async def verify_github_profile(username: str, current_user: dict = Depends(require_viewer)):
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
            raise HTTPException(status_code=429, detail="GitHub API rate limit reached while verifying handle")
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
async def get_allowlist(current_user: dict = Depends(require_viewer)):
    """List false-positive allowlist entries used by the scanner."""
    return {"items": _load_allowlist()}


@app.post("/api/allowlist")
async def add_allowlist_entry(body: dict, current_user: dict = Depends(require_analyst)):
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
    if not any(e.get("rule_id") == entry["rule_id"] and e.get("file_path_contains") == entry["file_path_contains"] and e.get("evidence_contains") == entry["evidence_contains"] for e in entries):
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
async def delete_allowlist_entry(index: int, current_user: dict = Depends(require_analyst)):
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
async def generate_compliance_report(framework: str, current_user: dict = Depends(require_viewer)):
    """Generate compliance report (GDPR, SOC2, HIPAA)."""
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        valid_frameworks = ["gdpr", "soc2", "hipaa"]
        fw = framework.lower()
        if fw not in valid_frameworks:
            raise HTTPException(status_code=400, detail=f"Invalid framework. Use: {', '.join(valid_frameworks)}")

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


@app.get("/api/export/evidence-package")
async def export_evidence_package(current_user: dict = Depends(require_viewer)):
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
async def get_offboarded_users(current_user: dict = Depends(require_viewer)):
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
async def offboard_user(user_id: int, body: dict | None = None, current_user: dict = Depends(require_analyst)):
    """Offboard or reactivate a monitored user."""
    action = (body or {}).get("action", "offboard")
    new_status = "active" if action == "reactivate" else "offboarded"
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        cursor.execute(
            "UPDATE monitored_users SET status = ?, updated_at = datetime('now') WHERE id = ?",
            (new_status, user_id),
        )
        conn.commit()
        return {"status": "ok", "user_id": user_id, "new_status": new_status}
    finally:
        conn.close()


from .operations import register_operations
register_operations(app, get_db_connection)