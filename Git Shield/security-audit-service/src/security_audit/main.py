"""
Security Audit Service - Main Application Entry Point.

FastAPI application with webhook endpoints, REST API, and background tasks.
"""

from __future__ import annotations

import asyncio
import logging
import sys
from contextlib import asynccontextmanager
from datetime import datetime
from typing import AsyncGenerator, List, Optional

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import JSONResponse

from security_audit.core.config import load_config, Config
from security_audit.core.models import PROHIBITED_FIELDS
from security_audit.storage.repository import AuditRepository
from security_audit.rbac.manager import RBACManager, init_rbac_manager
from security_audit.detection.engine import DetectionEngine
from security_audit.alerts.manager import AlertManager
from security_audit.webhooks.handler import WebhookHandler, WebhookRouter
from security_audit.privacy.manager import PrivacyManager

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
)
logger = logging.getLogger(__name__)

# Global instances
config: Config = None
repository: AuditRepository = None
detection_engine: DetectionEngine = None
alert_manager: AlertManager = None
webhook_handler: WebhookHandler = None
webhook_router: WebhookRouter = None
rbac_manager: RBACManager = None
privacy_manager: PrivacyManager = None


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
    """Application lifespan manager."""
    global config, repository, detection_engine, alert_manager, webhook_handler, webhook_router, rbac_manager, privacy_manager
    
    logger.info("Starting Security Audit Service...")
    
    # Load configuration
    config = load_config()
    
    # Initialize components
    repository = AuditRepository(config)
    await repository.initialize()
    
    detection_engine = DetectionEngine(config, repository)
    
    alert_manager = AlertManager(config, repository)
    await alert_manager.start()
    
    webhook_handler = WebhookHandler(config, detection_engine, repository)
    webhook_router = WebhookRouter(webhook_handler)
    
    rbac_manager = init_rbac_manager(config, repository)
    await rbac_manager.initialize()
    
    privacy_manager = PrivacyManager(config)
    
    # Store in app state
    app.state.config = config
    app.state.repository = repository
    app.state.detection_engine = detection_engine
    app.state.alert_manager = alert_manager
    app.state.webhook_handler = webhook_handler
    app.state.rbac_manager = rbac_manager
    app.state.privacy_manager = privacy_manager
    
    logger.info("Security Audit Service started successfully")
    
    yield
    
    # Shutdown
    logger.info("Shutting down Security Audit Service...")
    await alert_manager.stop()
    await rbac_manager.close()
    await repository.close()
    logger.info("Security Audit Service stopped")


def create_app(config: Optional[Config] = None) -> FastAPI:
    """Create and configure FastAPI application."""
    
    if config is None:
        config = load_config()
    
    app = FastAPI(
        title="Security Audit Service",
        description="Privacy-first security audit service for GitHub/GitLab repositories",
        version="1.0.0",
        docs_url="/docs" if config.app.environment != "production" else None,
        redoc_url="/redoc" if config.app.environment != "production" else None,
        lifespan=lifespan,
    )
    
    # Middleware
    app.add_middleware(
        CORSMiddleware,
        allow_origins=config.app.get("cors_origins", ["*"]),
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )
    
    app.add_middleware(
        TrustedHostMiddleware,
        allowed_hosts=config.app.get("allowed_hosts", ["*"]),
    )
    
    # Request middleware for privacy
    @app.middleware("http")
    async def privacy_middleware(request: Request, call_next):
        # Remove prohibited headers
        prohibited_headers = {
            "x-forwarded-for",  # We process this ourselves
            "x-real-ip",  # We process this ourselves
        }
        
        # Process request
        response = await call_next(request)
        
        # Add security headers
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-XSS-Protection"] = "1; mode=block"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Content-Security-Policy"] = "default-src 'self'"
        
        return response
    
    # Health check endpoint
    @app.get("/health")
    async def health_check():
        """Health check endpoint."""
        health = {"status": "healthy", "version": "1.0.0"}
        
        # Check database
        try:
            health["database"] = await repository.health_check()
        except Exception as e:
            health["database"] = {"status": "unhealthy", "error": str(e)}
            health["status"] = "degraded"
        
        return health
    
    # Metrics endpoint
    @app.get("/metrics")
    async def metrics():
        """Prometheus metrics endpoint."""
        # In production, integrate with prometheus_client
        return Response(content="# Metrics not implemented yet", media_type="text/plain")
    
    # Include webhook routes
    app.include_router(webhook_router, prefix="/webhooks", tags=["webhooks"])
    
    # API Routes
    @app.get("/api/v1/audit/events")
    async def get_audit_events(
        organization: Optional[str] = None,
        repository: Optional[str] = None,
        actor: Optional[str] = None,
        event_type: Optional[str] = None,
        status: Optional[str] = None,
        start_time: Optional[str] = None,
        end_time: Optional[str] = None,
        limit: int = 100,
        offset: int = 0,
    ):
        """Get audit events with filters."""
        # Parse timestamps
        start_time = None
        end_time = None
        if start_time:
            start_time = datetime.fromisoformat(start_time.replace("Z", "+00:00"))
        if end_time:
            end_time = datetime.fromisoformat(end_time.replace("Z", "+00:00"))
        
        events = await repository.get_audit_events(
            organization=organization,
            repository=repository,
            actor=actor,
            event_type=event_type,
            status=status,
            start_time=start_time,
            end_time=end_time,
            limit=limit,
            offset=offset,
        )
        return {"events": [e.to_dict() for e in events], "total": len(events)}
    
    @app.get("/api/v1/audit/events/{event_id}")
    async def get_audit_event(event_id: str):
        """Get a single audit event by ID."""
        event = await repository.get_audit_event(event_id)
        if not event:
            raise HTTPException(status_code=404, detail="Event not found")
        return event.to_dict()
    
    @app.get("/api/v1/threats")
    async def get_threats(
        event_id: Optional[str] = None,
        severity: Optional[str] = None,
        acknowledged: Optional[bool] = None,
        limit: int = 100,
    ):
        """Get threat detections."""
        threats = await repository.get_threat_detections(
            event_id=event_id,
            severity=severity,
            acknowledged=acknowledged,
            limit=limit,
        )
        return {"threats": [t.to_dict() for t in threats]}
    
    @app.post("/api/v1/threats/{threat_id}/acknowledge")
    async def acknowledge_threat(threat_id: str, acknowledged_by: str):
        """Acknowledge a threat detection."""
        success = await repository.acknowledge_threat(threat_id, acknowledged_by)
        if not success:
            raise HTTPException(status_code=404, detail="Threat not found or already acknowledged")
        return {"status": "acknowledged"}
    
    @app.get("/api/v1/alerts")
    async def get_alerts(limit: int = 100, offset: int = 0):
        """Get alerts."""
        alerts = await repository.get_alerts(limit=limit, offset=offset)
        return {"alerts": [a.to_dict() for a in alerts]}
    
    @app.get("/api/v1/repositories")
    async def get_repositories(organization: Optional[str] = None, limit: int = 100):
        """Get repositories."""
        # Would query repositories from database
        return {"repositories": [], "total": 0}
    
    @app.get("/api/v1/users")
    async def get_users(limit: int = 100):
        """Get users."""
        # Would query users from database
        return {"users": []}
    
    @app.post("/api/v1/users")
    async def create_user(
        email: str,
        username: str,
        full_name: str,
        roles: Optional[List[str]] = None,
        groups: Optional[List[str]] = None,
    ):
        """Create a new user."""
        from security_audit.core.models import User
        from security_audit.rbac.manager import get_rbac_manager
        
        rbac = get_rbac_manager()
        user = await rbac.create_user(
            email=email,
            username=username,
            full_name=full_name,
            roles=roles,
            groups=groups,
        )
        return user.to_dict()
    
    # Privacy endpoints
    @app.post("/api/v1/privacy/access")
    async def privacy_access_request(subject_id: str, requester: str):
        """Handle data subject access request (GDPR Article 15)."""
        from security_audit.privacy.manager import get_privacy_manager
        privacy = get_privacy_manager()
        result = await privacy.handle_access_request(subject_id, requester)
        return result
    
    @app.post("/api/v1/privacy/deletion")
    async def privacy_deletion_request(subject_id: str, requester: str):
        """Handle data subject deletion request (GDPR Article 17)."""
        from security_audit.privacy.manager import get_privacy_manager
        privacy = get_privacy_manager()
        result = await privacy.handle_deletion_request(subject_id, requester)
        return result
    
    @app.post("/api/v1/privacy/portability")
    async def privacy_portability_request(subject_id: str, requester: str):
        """Handle data portability request (GDPR Article 20)."""
        from security_audit.privacy.manager import get_privacy_manager
        privacy = get_privacy_manager()
        result = await privacy.handle_portability_request(subject_id, requester)
        return result
    
    @app.get("/api/v1/privacy/report")
    async def privacy_compliance_report():
        """Generate privacy compliance report."""
        from security_audit.privacy.manager import get_privacy_manager
        privacy = get_privacy_manager()
        return privacy.generate_compliance_report()
    
    @app.get("/api/v1/privacy/notice")
    async def privacy_notice(language: str = "en"):
        """Get privacy notice."""
        from security_audit.privacy.manager import get_privacy_manager
        privacy = get_privacy_manager()
        return {"notice": privacy.generate_privacy_notice(language)}
    
    # Admin endpoints
    @app.post("/api/v1/admin/retention/cleanup")
    async def run_retention_cleanup():
        """Run data retention cleanup."""
        deleted = await repository.run_retention_cleanup()
        return {"deleted_records": deleted}
    
    @app.get("/api/v1/admin/health")
    async def admin_health():
        """Detailed health check for administrators."""
        health = await repository.health_check()
        return health
    
    # Global exception handler
    @app.exception_handler(Exception)
    async def global_exception_handler(request: Request, exc: Exception):
        logger.exception(f"Unhandled exception: {exc}")
        return JSONResponse(
            status_code=500,
            content={"detail": "Internal server error"},
        )
    
    return app


# Create app instance
app = create_app()


# For direct execution
if __name__ == "__main__":
    import uvicorn
    
    uvicorn.run(
        "security_audit.main:app",
        host="0.0.0.0",
        port=8080,
        reload=True,
        log_level="info",
    )