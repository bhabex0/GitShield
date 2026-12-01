import json
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from dotenv import load_dotenv
from fastapi import Depends, FastAPI, HTTPException, Query, status
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from .auth import Role, require_admin, require_analyst, require_viewer

load_dotenv()
app = FastAPI(title="GitShield Dashboard", version="0.2.0")


@app.exception_handler(Exception)
async def global_exception_handler(request, exc):
    return JSONResponse(
        status_code=500,
        content={"detail": f"Internal server error: {str(exc)}"},
    )


@app.on_event("startup")
def init_db_on_startup():
    """Auto-initialize database on startup if tables don't exist."""
    from ..scanner.db import connect, init_db
    from pathlib import Path

    db_url = os.getenv("DATABASE_URL", "sqlite:///./data/gitshield.db")
    if db_url.startswith("sqlite:///"):
        p = db_url[len("sqlite:///"):]
    else:
        p = db_url
    path = Path(p)
    if not path.is_absolute():
        path = Path.cwd() / path

    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)

    conn = connect(db_url)
    try:
        # Schema is at project root /sql/schema.sql (two levels up from src/dashboard/)
        schema_path = Path(__file__).resolve().parents[2] / "sql" / "schema.sql"
        if not schema_path.exists():
            # Fallback: try relative to CWD
            schema_path = Path.cwd() / "sql" / "schema.sql"
        init_db(conn, schema_path)
    finally:
        conn.close()

# Static files
static_path = Path(__file__).resolve().parent / "static"
app.mount("/static", StaticFiles(directory=str(static_path)), name="static")


class FindingStatusUpdate(BaseModel):
    status: str  # new/triaged/notified/remediated/false_positive/reopened
    analyst: str | None = None
    notes: str | None = None


def db_path() -> Path:
    db_url = os.getenv("DATABASE_URL", "sqlite:///./data/gitshield.db")
    if db_url.startswith("sqlite:///"):
        p = db_url[len("sqlite:///"):]
    else:
        p = db_url
    path = Path(p)
    if not path.is_absolute():
        path = Path.cwd() / path
    return path


def query(sql: str, args: tuple = ()) -> list[dict[str, Any]]:
    path = db_path()
    if not path.exists():
        return []
    conn = sqlite3.connect(str(path))
    conn.row_factory = sqlite3.Row
    try:
        rows = conn.execute(sql, args).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def _get_findings(status: str | None = None, severity: str | None = None, limit: int = 200) -> dict[str, Any]:
    sql = """
    SELECT f.id, f.finding_fingerprint, f.severity, f.status, f.rule_id, f.rule_name, f.category,
           f.file_path, f.file_url, f.file_hash_sha256, f.evidence_redacted, f.match_count,
           f.first_seen_at, f.last_seen_at,
           u.company_user_id, u.github_username, u.email as company_email,
           r.repo_full_name
    FROM findings f
    JOIN monitored_users u ON u.id = f.monitored_user_id
    JOIN repositories r ON r.id = f.repository_id
    WHERE 1=1
    """
    args = []
    if status:
        sql += " AND f.status = ?"
        args.append(status)
    if severity:
        sql += " AND f.severity = ?"
        args.append(severity)
    sql += " ORDER BY f.last_seen_at DESC LIMIT ?"
    args.append(limit)
    path = db_path()
    if not path.exists():
        return {"items": []}
    conn = sqlite3.connect(str(path))
    conn.row_factory = sqlite3.Row
    try:
        rows = conn.execute(sql, tuple(args)).fetchall()
        return {"items": [dict(r) for r in rows]}
    finally:
        conn.close()


@app.get("/api/health")
def health():
    return {"status": "ok", "db": str(db_path()), "db_exists": db_path().exists()}


@app.get("/api/metrics")
def metrics(_user: dict = Depends(require_viewer)):
    path = db_path()
    if not path.exists():
        return {"error": "database not initialized"}
    conn = sqlite3.connect(str(path))
    conn.row_factory = sqlite3.Row
    try:
        counts = {}
        for table in ["scans", "findings", "alerts", "audit_log", "dark_web_alerts", "dark_web_correlations", "monitored_users", "repositories"]:
            try:
                counts[table] = conn.execute(f"SELECT COUNT(*) AS c FROM {table}").fetchone()["c"]
            except Exception:
                counts[table] = None
        severity = {}
        try:
            rows = conn.execute("SELECT severity, COUNT(*) AS c FROM findings GROUP BY severity").fetchall()
            severity = {r["severity"]: r["c"] for r in rows}
        except Exception:
            severity = {}
        status_counts = {}
        try:
            rows = conn.execute("SELECT status, COUNT(*) AS c FROM findings GROUP BY status").fetchall()
            status_counts = {r["status"]: r["c"] for r in rows}
        except Exception:
            status_counts = {}
        return {"counts": counts, "findings_by_severity": severity, "findings_by_status": status_counts}
    finally:
        conn.close()


@app.get("/api/findings")
def findings(
    status: str | None = None,
    severity: str | None = None,
    limit: int = Query(default=200, le=1000),
    _user: dict = Depends(require_viewer),
):
    return _get_findings(status, severity, limit)


@app.patch("/api/findings/{finding_id}/status")
def update_finding_status(
    finding_id: int,
    update: FindingStatusUpdate,
    _user: dict = Depends(require_analyst),
):
    valid_statuses = {"new", "triaged", "notified", "remediated", "false_positive", "reopened"}
    if update.status not in valid_statuses:
        raise HTTPException(status_code=400, detail=f"Invalid status. Must be one of {sorted(valid_statuses)}")

    path = db_path()
    if not path.exists():
        raise HTTPException(status_code=404, detail="Database not initialized")
    conn = sqlite3.connect(str(path))
    conn.row_factory = sqlite3.Row
    try:
        row = conn.execute("SELECT id FROM findings WHERE id=?", (finding_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Finding not found")
        conn.execute(
            """UPDATE findings SET status=?, updated_at=?
                 WHERE id=?""",
            (update.status, datetime.now(timezone.utc).isoformat() + "Z", finding_id),
        )
        conn.execute(
            """INSERT INTO audit_log (event_time, actor, event_type, entity_type, entity_id, details_json)
                 VALUES (?, ?, ?, ?, ?, ?)""",
            (
                datetime.now(timezone.utc).isoformat() + "Z",
                update.analyst or _user.get("id", "dashboard"),
                "finding_status_changed",
                "finding",
                str(finding_id),
                json.dumps({"new_status": update.status, "analyst": update.analyst, "notes": update.notes}),
            ),
        )
        conn.commit()
        return {"id": finding_id, "status": update.status, "updated": True}
    finally:
        conn.close()


@app.get("/api/scans")
def scans(_user: dict = Depends(require_viewer)):
    return {"items": query("SELECT * FROM scans ORDER BY id DESC LIMIT 50")}


@app.get("/api/audit")
def audit(_user: dict = Depends(require_viewer)):
    return {"items": query("SELECT * FROM audit_log ORDER BY id DESC LIMIT 200")}


@app.get("/api/dark-web-alerts")
def dark_web_alerts(_user: dict = Depends(require_viewer)):
    path = db_path()
    if not path.exists():
        return {"items": []}
    conn = sqlite3.connect(str(path))
    conn.row_factory = sqlite3.Row
    try:
        rows = conn.execute("SELECT * FROM dark_web_alerts ORDER BY created_at DESC LIMIT 200").fetchall()
        return {"items": [dict(r) for r in rows]}
    finally:
        conn.close()


@app.get("/api/export/sarif")
def export_sarif(
    repo: str = "unknown/unknown",
    _user: dict = Depends(require_analyst),
):
    from ..scanner.sarif import export_findings_sarif
    findings_result = _get_findings(status=None, severity=None, limit=200)
    findings_items = findings_result["items"]
    out_path = Path("data/findings.sarif")
    export_findings_sarif(findings_items, repo, output_path=out_path)
    return FileResponse(out_path, media_type="application/sarif+json", filename="findings.sarif")


@app.get("/favicon.ico")
def favicon():
    return FileResponse(static_path / "favicon.ico")


@app.get("/", response_class=HTMLResponse)
def index(_user: dict = Depends(require_viewer)):
    dashboard_path = static_path / "dashboard.html"
    if dashboard_path.exists():
        return FileResponse(dashboard_path, media_type="text/html")
    return HTMLResponse(content="<h1>Dashboard not found</h1>", status_code=404)