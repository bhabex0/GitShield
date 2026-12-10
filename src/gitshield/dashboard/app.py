"""GitShield FastAPI Dashboard API."""
from typing import Any, Dict, List, Optional

from fastapi import Depends, FastAPI, HTTPException, Query
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials

from gitshield.core.config import config
from gitshield.db.connection import session_scope
from gitshield.db.models import AuditLog, Finding, Scan, User

security = HTTPBearer()
app = FastAPI(title="GitShield - IRM Dashboard", version="1.0.0")


def get_current_user(credentials: HTTPAuthorizationCredentials = Depends(security)) -> dict:
    token = credentials.credentials
    with session_scope() as session:
        user = session.query(User).filter(User.api_token == token).first()
        if not user:
            raise HTTPException(status_code=401, detail="Invalid token")
        return {"id": user.id, "username": user.username, "role": user.role}


@app.get("/health")
async def health():
    return {"status": "healthy", "service": "GitShield", "version": config.app_version}


@app.get("/api/stats")
async def get_stats(current_user: dict = Depends(get_current_user)):
    with session_scope() as session:
        total = session.query(Finding).count()
        critical = session.query(Finding).filter(Finding.severity == "critical").count()
        high = session.query(Finding).filter(Finding.severity == "high").count()
        medium = session.query(Finding).filter(Finding.severity == "medium").count()
        low = session.query(Finding).filter(Finding.severity == "low").count()
        return {
            "total_findings": total,
            "critical_count": critical,
            "high_count": high,
            "medium_count": medium,
            "low_count": low,
        }


@app.get("/api/findings")
async def get_findings(
    current_user: dict = Depends(get_current_user),
    page: int = Query(1, ge=1),
    per_page: int = Query(50, ge=1, le=100),
    severity: str = Query(None),
    status: str = Query(None),
):
    with session_scope() as session:
        query = session.query(Finding)
        if severity:
            query = query.filter(Finding.severity == severity)
        if status:
            query = query.filter(Finding.status == status)
        total = query.count()
        findings = query.offset((page - 1) * per_page).limit(per_page).all()
        return {
            "findings": [f.to_dict() for f in findings],
            "total": total,
            "page": page,
            "per_page": per_page,
        }


@app.get("/api/scans")
async def get_scans(current_user: dict = Depends(get_current_user)):
    with session_scope() as session:
        scans = session.query(Scan).order_by(Scan.started_at.desc()).limit(20).all()
        return {
            "scans": [
                {
                    "id": s.id,
                    "scan_uuid": s.scan_uuid,
                    "status": s.status,
                    "started_at": s.started_at.isoformat() if s.started_at else None,
                    "total_findings": s.total_findings,
                }
                for s in scans
            ]
        }


@app.get("/api/users")
async def get_users(current_user: dict = Depends(get_current_user)):
    with session_scope() as session:
        users = session.query(User).all()
        return {
            "users": [
                {
                    "id": u.id,
                    "company_user_id": u.company_user_id,
                    "github_username": u.github_username,
                    "email": u.email,
                    "department": u.department,
                    "status": u.status,
                }
                for u in users
            ]
        }


@app.post("/api/findings/{finding_id}/triage")
async def triage_finding(
    finding_id: int,
    body: dict,
    current_user: dict = Depends(get_current_user),
):
    with session_scope() as session:
        finding = session.query(Finding).filter(Finding.id == finding_id).first()
        if not finding:
            raise HTTPException(status_code=404, detail="Finding not found")
        new_status = body.get("status", "triaged")
        finding.status = new_status
        return {"status": "ok", "finding_id": finding_id, "new_status": new_status}


@app.get("/api/compliance-report/{framework}")
async def compliance_report(framework: str, current_user: dict = Depends(get_current_user)):
    valid = ["gdpr", "soc2", "hipaa"]
    if framework.lower() not in valid:
        raise HTTPException(status_code=400, detail="Invalid framework")
    with session_scope() as session:
        total = session.query(Finding).count()
        critical = session.query(Finding).filter(Finding.severity == "critical").count()
        high = session.query(Finding).filter(Finding.severity == "high").count()
        medium = session.query(Finding).filter(Finding.severity == "medium").count()
        low = session.query(Finding).filter(Finding.severity == "low").count()
        remediated = session.query(Finding).filter(Finding.status == "remediated").count()
        return {
            "framework": framework.upper(),
            "total_findings": total,
            "critical": critical,
            "high": high,
            "medium": medium,
            "low": low,
            "remediated": remediated,
        }


@app.get("/api/export/evidence-package")
async def export_evidence(current_user: dict = Depends(get_current_user)):
    with session_scope() as session:
        findings = session.query(Finding).all()
        scans = session.query(Scan).all()
        audits = session.query(AuditLog).all()
        return {
            "findings": [f.to_dict() for f in findings],
            "scans": [{"id": s.id, "scan_uuid": s.scan_uuid, "status": s.status} for s in scans],
            "audits": [{"actor": a.actor, "event_type": a.event_type} for a in audits],
        }


app.mount("/static", StaticFiles(directory="src/dashboard/static"), name="static")


@app.get("/", response_class=HTMLResponse)
async def dashboard_ui():
    return HTMLResponse(content="""
    <!DOCTYPE html>
    <html>
    <head><title>GitShield - IRM Dashboard</title></head>
    <body>
        <h1>GitShield IRM Dashboard</h1>
        <p>API is running. Visit <a href="/docs">/docs</a> for API documentation.</p>
    </body>
    </html>
    """)


def create_app():
    return app