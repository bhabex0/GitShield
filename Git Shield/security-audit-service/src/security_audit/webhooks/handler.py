"""
Webhook handler for GitHub and GitLab events.

Implements secure webhook ingestion with:
- HMAC-SHA256 signature verification (GitHub/GitLab)
- Timestamp validation (replay attack prevention)
- Rate limiting per source IP
- Privacy-preserving IP processing
- Event normalization and routing to detection engine
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import secrets
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Callable, Awaitable

from fastapi import Request, HTTPException, Header, Depends
from pydantic import BaseModel, Field

from security_audit.core.config import get_config, Config
from security_audit.core.models import (
    AuditEvent, EventType, EventStatus, AuditEventCreate, ThreatType,
    extract_github_event_info, extract_gitlab_event_info,
    hash_ip_address, hash_user_agent, sanitize_metadata,
    PROHIBITED_FIELDS, generate_event_id, generate_request_id
)
from security_audit.detection.engine import DetectionEngine
from security_audit.storage.repository import AuditRepository

logger = logging.getLogger(__name__)


class WebhookSource(str, Enum):
    GITHUB = "github"
    GITLAB = "gitlab"


@dataclass
class WebhookVerificationResult:
    """Result of webhook signature verification."""
    valid: bool
    error: Optional[str] = None
    timestamp_valid: bool = True
    source_ip: Optional[str] = None


class GitHubWebhookPayload(BaseModel):
    """GitHub webhook payload model."""
    action: str
    installation: Optional[Dict] = None
    organization: Optional[Dict] = None
    repository: Optional[Dict] = None
    sender: Dict
    payload: Dict = Field(default_factory=dict)


class GitLabWebhookPayload(BaseModel):
    """GitLab webhook payload model."""
    object_kind: str
    event_name: str
    project: Optional[Dict] = None
    user: Optional[Dict] = None
    payload: Dict = Field(default_factory=dict)


class WebhookHandler:
    """
    Main webhook handler for GitHub and GitLab events.
    
    Responsibilities:
    - Signature verification (HMAC-SHA256)
    - Timestamp validation (replay attack prevention)
    - Rate limiting
    - IP address privacy processing
    - Event normalization and routing
    """
    
    def __init__(
        self,
        config: Config,
        detection_engine: DetectionEngine,
        repository: AuditRepository,
    ):
        self.config = config
        self.detection_engine = detection_engine
        self.repository = repository
        
        # GitHub webhook secret
        self.github_secret = config.github.webhook_secret.encode()
        # GitLab webhook secret
        self.gitlab_secret = config.gitlab.webhook_secret.encode()
        
        # Rate limiting state (in production, use Redis)
        self._rate_limit_state: Dict[str, List[float]] = {}
        
        # IP salt for rotating hash (rotated periodically)
        self._ip_salt = secrets.token_bytes(32)
        self._salt_created = time.time()
        self._salt_rotation_seconds = config.webhook_security.ip_handling.get("salt_rotation_hours", 24) * 3600
        
        # Timestamp validation window
        self.max_timestamp_drift = config.webhook_security.max_timestamp_drift_seconds
        
        # Rate limit config
        self.rate_limit_config = config.webhook_security.rate_limit
    
    async def verify_github_signature(
        self,
        payload: bytes,
        signature_header: str,
    ) -> WebhookVerificationResult:
        """
        Verify GitHub webhook signature.
        
        GitHub uses HMAC-SHA256 with the webhook secret.
        Signature format: "sha256=<hex_digest>"
        """
        if not self.config.webhook_security.verify_signatures:
            return WebhookVerificationResult(valid=True)
        
        if not signature_header:
            return WebhookVerificationResult(
                valid=False,
                error="Missing X-Hub-Signature-256 header"
            )
        
        try:
            # Parse signature
            algo, signature = signature_header.split("=", 1)
            if algo != "sha256":
                return WebhookVerificationResult(
                    valid=False,
                    error=f"Unsupported signature algorithm: {algo}"
                )
        except ValueError:
            return WebhookVerificationResult(
                valid=False,
                error="Invalid signature header format"
            )
        
        # Compute expected signature
        expected = hmac.new(
            self.github_secret,
            payload,
            hashlib.sha256
        ).hexdigest()
        
        # Constant-time comparison
        if not hmac.compare_digest(expected, signature):
            logger.warning("GitHub webhook signature verification failed")
            return WebhookVerificationResult(
                valid=False,
                error="Invalid signature"
            )
        
        return WebhookVerificationResult(valid=True)
    
    async def verify_gitlab_signature(
        self,
        payload: bytes,
        token_header: str,
    ) -> WebhookVerificationResult:
        """
        Verify GitLab webhook signature.
        
        GitLab uses a secret token in the X-Gitlab-Token header.
        """
        if not self.config.webhook_security.verify_signatures:
            return WebhookVerificationResult(valid=True)
        
        if not token_header:
            return WebhookVerificationResult(
                valid=False,
                error="Missing X-Gitlab-Token header"
            )
        
        if not hmac.compare_digest(token_header, self.gitlab_secret.decode()):
            logger.warning("GitLab webhook token verification failed")
            return WebhookVerificationResult(
                valid=False,
                error="Invalid GitLab token"
            )
        
        return WebhookVerificationResult(valid=True)
    
    def _check_rate_limit(self, source_ip: str) -> bool:
        """
        Check rate limit for source IP.
        
        Args:
            source_ip: Source IP address (already hashed)
            
        Returns:
            True if allowed, False if rate limited
        """
        if not self.rate_limit_config.get("enabled", True):
            return True
        
        now = time.time()
        window_start = now - 60  # 1 minute window
        
        # Clean old entries
        if source_ip in self._rate_limit_state:
            self._rate_limit_state[source_ip] = [
                ts for ts in self._rate_limit_state[source_ip]
                if ts > window_start
            ]
        else:
            self._rate_limit_state[source_ip] = []
        
        # Check limit
        requests = len(self._rate_limit_state[source_ip])
        limit = self.rate_limit_config.get("requests_per_minute", 100)
        
        if requests >= limit:
            logger.warning(f"Rate limit exceeded for IP hash: {source_ip}")
            return False
        
        # Add current request
        self._rate_limit_state[source_ip].append(now)
        return True
    
    def _process_ip_address(self, ip: Optional[str]) -> Optional[str]:
        """
        Process IP address according to privacy configuration.
        
        Returns hashed/truncated IP or None.
        """
        if not ip:
            return None
        
        ip_config = self.config.webhook_security.ip_handling
        mode_str = ip_config.get("mode", "rotating_salt_hash")
        
        # Rotate salt if needed
        if time.time() - self._salt_created > self._salt_rotation_seconds:
            self._ip_salt = secrets.token_bytes(32)
            self._salt_created = time.time()
            logger.info("Rotated IP salt")
        
        from security_audit.core.models import IPHandlingMode
        try:
            mode = IPHandlingMode(mode_str)
        except ValueError:
            mode = IPHandlingMode.ROTATING_SALT_HASH
        
        from security_audit.core.models import hash_ip_address
        return hash_ip_address(ip, self._ip_salt.hex(), mode)
    
    def _process_user_agent(self, user_agent: Optional[str]) -> Optional[str]:
        """
        Hash user agent string for privacy.
        """
        if not user_agent:
            return None
        
        from security_audit.core.models import hash_user_agent
        return hash_user_agent(user_agent, self._ip_salt.hex())
    
    def _validate_timestamp(self, timestamp_header: Optional[str]) -> bool:
        """
        Validate request timestamp to prevent replay attacks.
        
        Args:
            timestamp_header: Timestamp from X-GitHub-Delivery-Time or similar
            
        Returns:
            True if timestamp is valid
        """
        if not timestamp_header:
            return False  # Reject if no timestamp
        
        try:
            request_time = float(timestamp_header)
            now = time.time()
            drift = abs(now - request_time)
            return drift <= self.max_timestamp_drift
        except (ValueError, TypeError):
            return False
    
    async def handle_github_webhook(
        self,
        payload: bytes,
        signature: Optional[str] = Header(None, alias="X-Hub-Signature-256"),
        event_type: Optional[str] = Header(None, alias="X-GitHub-Event"),
        delivery_id: Optional[str] = Header(None, alias="X-GitHub-Delivery"),
        timestamp: Optional[str] = Header(None, alias="X-GitHub-Delivery-Time"),
        source_ip: Optional[str] = Header(None, alias="X-Forwarded-For"),
        user_agent: Optional[str] = Header(None, alias="User-Agent"),
    ) -> Dict[str, Any]:
        """
        Handle GitHub webhook.
        
        Args:
            payload: Raw request body
            signature: X-Hub-Signature-256 header
            event_type: X-GitHub-Event header
            delivery_id: X-GitHub-Delivery header
            timestamp: X-GitHub-Delivery-Time header
            source_ip: X-Forwarded-For header
            user_agent: User-Agent header
            
        Returns:
            Processing result
        """
        # Verify signature
        verification = await self.verify_github_signature(payload, signature or "")
        if not verification.valid:
            raise HTTPException(status_code=401, detail=verification.error)
        
        # Validate timestamp
        if not self._validate_timestamp(timestamp):
            raise HTTPException(status_code=401, detail="Invalid or expired timestamp")
        
        # Parse payload
        try:
            payload_dict = json.loads(payload.decode())
        except json.JSONDecodeError:
            raise HTTPException(status_code=400, detail="Invalid JSON payload")
        
        # Rate limiting
        source_ip_hash = self._process_ip_address(source_ip)
        if source_ip_hash and not self._check_rate_limit(source_ip_hash):
            raise HTTPException(status_code=429, detail="Rate limit exceeded")
        
        # Process user agent
        user_agent_hash = self._process_user_agent(None)  # Don't store raw UA
        
        # Extract event info
        event_info = extract_github_event_info(payload_dict)
        
        # Create audit event
        audit_event = self._create_audit_event(
            source=WebhookSource.GITHUB,
            delivery_id=delivery_id,
            event_info=event_info,
            source_ip_hash=self._process_ip_address(source_ip),
            user_agent_hash=user_agent_hash,
        )
        
        # Store audit event
        await self.repository.store_audit_event(audit_event)
        
        # Run threat detection
        threats = await self.detection_engine.detect(audit_event)
        
        # Generate alerts if threats detected
        if threats:
            await self._generate_alerts(audit_event, threats)
        
        return {
            "status": "processed",
            "event_id": audit_event.id,
            "threats_detected": len(threats),
        }
    
    async def handle_gitlab_webhook(
        self,
        payload: bytes,
        token: Optional[str] = Header(None, alias="X-Gitlab-Token"),
        event_type: Optional[str] = Header(None, alias="X-Gitlab-Event"),
        source_ip: Optional[str] = Header(None, alias="X-Forwarded-For"),
        user_agent: Optional[str] = Header(None, alias="User-Agent"),
    ) -> Dict[str, Any]:
        """
        Handle GitLab webhook.
        """
        # Verify token
        verification = await self.verify_gitlab_signature(payload, token or "")
        if not verification.valid:
            raise HTTPException(status_code=401, detail=verification.error)
        
        # Parse payload
        try:
            payload_dict = json.loads(payload.decode())
        except json.JSONDecodeError:
            raise HTTPException(status_code=400, detail="Invalid JSON payload")
        
        # Rate limiting
        source_ip_hash = self._process_ip_address(source_ip)
        if source_ip_hash and not self._check_rate_limit(source_ip_hash):
            raise HTTPException(status_code=429, detail="Rate limit exceeded")
        
        # Process user agent
        user_agent_hash = self._process_user_agent(None)
        
        # Extract event info
        event_info = extract_gitlab_event_info(payload_dict)
        
        # Create audit event
        audit_event = self._create_audit_event(
            source=WebhookSource.GITLAB,
            delivery_id=event_type,  # GitLab uses event type as identifier
            event_info=event_info,
            source_ip_hash=self._process_ip_address(source_ip),
            user_agent_hash=user_agent_hash,
        )
        
        # Store audit event
        await self.repository.store_audit_event(audit_event)
        
        # Run threat detection
        threats = await self.detection_engine.detect(audit_event)
        
        # Generate alerts if threats detected
        if threats:
            await self._generate_alerts(audit_event, threats)
        
        return {
            "status": "processed",
            "event_id": audit_event.id,
            "threats_detected": len(threats),
        }
    
    def _create_audit_event(
        self,
        source: WebhookSource,
        delivery_id: Optional[str],
        event_info: Dict[str, Any],
        source_ip_hash: Optional[str],
        user_agent_hash: Optional[str],
    ) -> AuditEvent:
        """Create audit event from webhook data."""
        
        # Map source event to our event type
        event_type = self._map_event_type(event_info.get("event_type", "unknown"))
        
        # Extract actor
        actor = self._extract_actor(event_info)
        
        # Extract repository
        repo = event_info.get("repository") or event_info.get("project")
        repo_name = repo.get("full_name") if repo else None
        
        # Build action description
        action = self._build_action_description(event_info)
        
        # Determine status
        status = self._determine_status(event_info)
        
        # Sanitize metadata
        metadata = sanitize_metadata(
            event_info.get("payload", {}),
            PROHIBITED_FIELDS
        )
        
        return AuditEvent(
            id=generate_event_id(),
            event_type=event_type,
            timestamp=datetime.now(timezone.utc),
            organization=event_info.get("organization", {}).get("login", "unknown"),
            repository=repo_name,
            actor=actor,
            action=action,
            status=EventStatus.SUCCESS if status == "success" else EventStatus.FAILURE,
            request_id=generate_request_id(),
            source_ip_hash=source_ip_hash,
            user_agent_hash=user_agent_hash,
            metadata=metadata,
            success=True,
        )
    
    def _map_event_type(self, event_type: str) -> EventType:
        """Map source event type to internal EventType."""
        # GitHub event mapping
        github_mapping = {
            "created": EventType.REPO_CREATED,
            "deleted": EventType.REPO_DELETED,
            "archived": EventType.REPO_ARCHIVED,
            "unarchived": EventType.REPO_UNARCHIVED,
            "publicized": EventType.REPO_PUBLICIZED,
            "privatized": EventType.REPO_PRIVATIZED,
            "push": EventType.PUSH,
            "force_push": EventType.FORCE_PUSH,
            "member_added": EventType.MEMBER_ADDED,
            "removed": EventType.MEMBER_REMOVED,
            "edited": EventType.MEMBER_PERMISSION_CHANGED,
            "added": EventType.MEMBER_ADDED,
            # dedup (audit 2026-12-30, F601): created/deleted/push were
            # repeated at the tail of this mapping with identical values -
            # the earlier entries were effective; removing the tail copies
            # changes nothing at runtime.
        }
        
        # GitLab event mapping
        gitlab_mapping = {
            "push": EventType.PUSH,
            "tag_push": EventType.TAG_CREATED,
            "merge_request": EventType.PUSH,  # Approximation
            "repository_update": EventType.REPO_UNARCHIVED,  # Approximation
            "member": EventType.MEMBER_ADDED,  # Approximation
            "pipeline": EventType.WORKFLOW_RUN,
            "deployment": EventType.DEPLOYMENT_CREATED,
        }
        
        # Try both mappings
        return github_mapping.get(event_type) or gitlab_mapping.get(event_type) or EventType.AUDIT_LOG_ENTRY
    
    def _extract_actor(self, event_info: Dict[str, Any]) -> str:
        """Extract actor from event info."""
        sender = event_info.get("sender") or event_info.get("user") or {}
        return sender.get("login") or sender.get("username") or "unknown"
    
    def _build_action_description(self, event_info: Dict[str, Any]) -> str:
        """Build human-readable action description."""
        action = event_info.get("action", "unknown")
        event_type = event_info.get("event_type", "unknown")
        return f"{event_type}.{action}"
    
    def _determine_status(self, event_info: Dict[str, Any]) -> str:
        """Determine event status from event info."""
        # Default to success unless explicitly failed
        return "success"
    
    async def _generate_alerts(self, event: AuditEvent, threats: List[ThreatType]) -> None:
        """Generate alerts for detected threats."""
        # This will be implemented in the alerts module
        pass


class WebhookRouter:
    """
    FastAPI router for webhook endpoints.
    """
    
    def __init__(self, handler: WebhookHandler):
        self.handler = handler
    
    async def github_webhook(
        self,
        request: Request,
        signature: Optional[str] = Header(None, alias="X-Hub-Signature-256"),
        event_type: Optional[str] = Header(None, alias="X-GitHub-Event"),
        delivery_id: Optional[str] = Header(None, alias="X-GitHub-Delivery"),
        timestamp: Optional[str] = Header(None, alias="X-GitHub-Delivery-Time"),
        source_ip: Optional[str] = Header(None, alias="X-Forwarded-For"),
        user_agent: Optional[str] = Header(None, alias="User-Agent"),
    ) -> Dict[str, Any]:
        """Handle GitHub webhook."""
        payload = await request.body()
        return await self.handler.handle_github_webhook(
            payload=payload,
            signature=signature,
            event_type=event_type,
            delivery_id=delivery_id,
            timestamp=timestamp,
            source_ip=source_ip,
            user_agent=user_agent,
        )
    
    async def gitlab_webhook(
        self,
        request: Request,
        token: Optional[str] = Header(None, alias="X-Gitlab-Token"),
        event_type: Optional[str] = Header(None, alias="X-Gitlab-Event"),
        source_ip: Optional[str] = Header(None, alias="X-Forwarded-For"),
        user_agent: Optional[str] = Header(None, alias="User-Agent"),
    ) -> Dict[str, Any]:
        """Handle GitLab webhook."""
        payload = await request.body()
        return await self.handler.handle_gitlab_webhook(
            payload=payload,
            token=token,
            event_type=event_type,
            source_ip=source_ip,
            user_agent=user_agent,
        )