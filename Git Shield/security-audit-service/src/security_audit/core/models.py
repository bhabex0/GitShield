"""
Core data models for the Security Audit Service.

All models enforce privacy-by-design principles and explicitly prohibit
collection of prohibited fields as defined in the privacy configuration.
"""

from __future__ import annotations

import enum
import hashlib
import hmac
import json
import secrets
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Union
from urllib.parse import urlparse

from pydantic import BaseModel, Field, field_validator, model_validator
from typing_extensions import Annotated


# ============================================================================
# Enums
# ============================================================================

class EventType(str, Enum):
    """Types of audit events we record."""
    # Repository events
    REPO_CREATED = "repo.created"
    REPO_DELETED = "repo.deleted"
    REPO_ARCHIVED = "repo.archived"
    REPO_UNARCHIVED = "repo.unarchived"
    REPO_PUBLICIZED = "repo.publicized"
    REPO_PRIVATIZED = "repo.privatized"
    
    # Push/Commit events
    PUSH = "push"
    FORCE_PUSH = "push.force"
    COMMIT_CREATED = "commit.created"
    
    # Branch/Tag events
    BRANCH_CREATED = "branch.created"
    BRANCH_DELETED = "branch.deleted"
    BRANCH_PROTECTION_CHANGED = "branch.protection_changed"
    TAG_CREATED = "tag.created"
    TAG_DELETED = "tag.deleted"
    
    # Access/Authorization events
    MEMBER_ADDED = "member.added"
    MEMBER_REMOVED = "member.removed"
    MEMBER_PERMISSION_CHANGED = "member.permission_changed"
    TEAM_ADDED = "team.added"
    TEAM_REMOVED = "team.removed"
    TEAM_PERMISSION_CHANGED = "team.permission_changed"
    DEPLOY_KEY_ADDED = "deploy_key.added"
    DEPLOY_KEY_REMOVED = "deploy_key.removed"
    
    # Authentication events
    AUTH_SUCCESS = "auth.success"
    AUTH_FAILURE = "auth.failure"
    MFA_CHALLENGE = "auth.mfa_challenge"
    MFA_SUCCESS = "auth.mfa_success"
    MFA_FAILURE = "auth.mfa_failure"
    TOKEN_CREATED = "token.created"
    TOKEN_REVOKED = "token.revoked"
    TOKEN_EXPIRED = "token.expired"
    
    # Access control events
    UNAUTHORIZED_ACCESS = "unauthorized_access"
    
    # Deployment events
    DEPLOYMENT_CREATED = "deployment.created"
    DEPLOYMENT_SUCCESS = "deployment.success"
    DEPLOYMENT_FAILURE = "deployment.failure"
    DEPLOYMENT_STATUS = "deployment.status"
    
    # Security events
    SECRET_DETECTED = "secret.detected"
    SECRET_REVOKED = "secret.revoked"
    VULNERABILITY_DETECTED = "vulnerability.detected"
    DEPENDABOT_ALERT = "dependabot.alert"
    CODE_SCANNING_ALERT = "code_scanning.alert"
    SECRET_SCANNING_ALERT = "secret_scanning.alert"
    
    # Workflow/CI events
    WORKFLOW_RUN = "workflow.run"
    WORKFLOW_JOB = "workflow.job"
    WORKFLOW_RUN_COMPLETED = "workflow.run_completed"
    
    # Additional events for completeness

class EventStatus(str, Enum):
    """Status of the event."""
    SUCCESS = "success"
    FAILURE = "failure"
    PENDING = "pending"
    BLOCKED = "blocked"
    PARTIAL = "partial"


class ThreatType(str, Enum):
    """Types of threats we detect."""
    HIGH_VOLUME_DOWNLOAD = "high_volume_download"
    REPEATED_AUTH_FAILURE = "repeated_auth_failure"
    UNAUTHORIZED_ACCESS = "unauthorized_access"
    SUSPICIOUS_TOKEN_USAGE = "suspicious_token_usage"
    SECRET_EXPOSURE = "secret_exposure"
    CROSS_REPO_TOKEN_REUSE = "cross_repo_token_reuse"
    TIME_ANOMALY = "time_anomaly"
    GEO_ANOMALY = "geo_anomaly"  # Disabled by default per privacy requirements
    SECRET_SCANNING_ALERT = "secret_scanning_alert"
    VULNERABILITY = "vulnerability"
    DEPENDABOT_ALERT = "dependabot_alert"
    CODE_SCANNING_ALERT = "code_scanning_alert"


class ThreatSeverity(str, Enum):
    """Severity levels for threats."""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class AlertChannel(str, Enum):
    """Alert delivery channels."""
    SLACK = "slack"
    TEAMS = "teams"
    EMAIL = "email"
    WEBHOOK = "webhook"


class UserRole(str, Enum):
    """User roles in the system."""
    ADMIN = "admin"
    AUDITOR = "auditor"
    VIEWER = "viewer"
    ANALYST = "analyst"
    WEBHOOK_PROCESSOR = "webhook_processor"


class IPHandlingMode(str, Enum):
    """IP address handling modes for privacy."""
    NONE = "none"
    TRUNCATE = "truncate"
    ROTATING_SALT_HASH = "rotating_salt_hash"


# ============================================================================
# Core Data Models
# ============================================================================

@dataclass(frozen=True)
class AuditEvent:
    """
    Core audit event record.
    
    Contains only permitted fields. Prohibited fields are explicitly
    excluded and will be rejected during validation.
    """
    # Required fields
    id: str
    event_type: EventType
    timestamp: datetime
    organization: str
    repository: Optional[str]
    actor: str  # User/service account identifier
    action: str  # Human-readable action description
    status: EventStatus
    
    # Request context (minimal)
    request_id: str
    source_ip_hash: Optional[str] = None  # Hashed/truncated per privacy config
    user_agent_hash: Optional[str] = None  # Hashed per privacy config
    
    # Event details
    metadata: Dict[str, Any] = field(default_factory=dict)
    success: bool = True
    error_message: Optional[str] = None
    
    # Threat detection (populated by detection engine)
    threats_detected: List[ThreatType] = field(default_factory=list)
    threat_severity: Optional[ThreatSeverity] = None
    
    # Processing metadata
    received_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    processed_at: Optional[datetime] = None
    
    def __post_init__(self):
        # Validate prohibited fields are not present
        self._validate_no_prohibited_fields()
        
        # Ensure IDs are present
        if not self.id:
            object.__setattr__(self, 'id', self._generate_id())
        
        if not self.request_id:
            object.__setattr__(self, 'request_id', self._generate_request_id())
    
    def _generate_id(self) -> str:
        """Generate a unique event ID."""
        timestamp = self.timestamp.strftime("%Y%m%d%H%M%S%f")
        random_part = secrets.token_hex(8)
        return f"evt_{timestamp}_{random_part}"
    
    def _generate_request_id(self) -> str:
        """Generate a unique request ID."""
        return f"req_{secrets.token_hex(16)}"
    
    def _validate_no_prohibited_fields(self):
        """Ensure no prohibited fields are present in metadata."""
        prohibited = {
            "device_fingerprint", "browser_fingerprint", "canvas_fingerprint",
            "audio_fingerprint", "geolocation_latitude", "geolocation_longitude",
            "geolocation_accuracy", "isp", "asn", "organization", "connection_type",
            "vpn_detected", "tor_detected", "proxy_detected", "user_agent_string",
            "screen_resolution", "timezone_offset", "language", "platform",
            "cookie_enabled", "dnt_header", "battery_status", "memory_info", "cpu_cores"
        }
        
        for field_name in prohibited:
            if field_name in self.metadata:
                raise ValueError(f"Prohibited field '{field_name}' found in metadata")
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for storage/serialization."""
        return {
            "id": self.id,
            "event_type": self.event_type.value,
            "timestamp": self.timestamp.isoformat(),
            "organization": self.organization,
            "repository": self.repository,
            "actor": self.actor,
            "action": self.action,
            "status": self.status.value,
            "request_id": self.request_id,
            "source_ip_hash": self.source_ip_hash,
            "user_agent_hash": self.user_agent_hash,
            "metadata": self.metadata,
            "success": self.success,
            "error_message": self.error_message,
            "threats_detected": [t.value for t in self.threats_detected],
            "threat_severity": self.threat_severity.value if self.threat_severity else None,
            "received_at": self.received_at.isoformat(),
            "processed_at": self.processed_at.isoformat() if self.processed_at else None,
        }
    
    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "AuditEvent":
        """Create from dictionary."""
        return cls(
            id=data["id"],
            event_type=EventType(data["event_type"]),
            timestamp=datetime.fromisoformat(data["timestamp"]),
            organization=data["organization"],
            repository=data.get("repository"),
            actor=data["actor"],
            action=data["action"],
            status=EventStatus(data["status"]),
            request_id=data["request_id"],
            source_ip_hash=data.get("source_ip_hash"),
            user_agent_hash=data.get("user_agent_hash"),
            metadata=data.get("metadata", {}),
            success=data.get("success", True),
            error_message=data.get("error_message"),
            threats_detected=[ThreatType(t) for t in data.get("threats_detected", [])],
            threat_severity=ThreatSeverity(data["threat_severity"]) if data.get("threat_severity") else None,
            received_at=datetime.fromisoformat(data["received_at"]),
            processed_at=datetime.fromisoformat(data["processed_at"]) if data.get("processed_at") else None,
        )


@dataclass(frozen=True)
class ThreatDetection:
    """Threat detection result."""
    id: str
    event_id: str
    threat_type: ThreatType
    severity: ThreatSeverity
    description: str
    evidence: Dict[str, Any]
    confidence: float  # 0.0 to 1.0
    detected_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    acknowledged: bool = False
    acknowledged_by: Optional[str] = None
    acknowledged_at: Optional[datetime] = None
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "event_id": self.event_id,
            "threat_type": self.threat_type.value,
            "severity": self.severity.value,
            "description": self.description,
            "evidence": self.evidence,
            "confidence": self.confidence,
            "detected_at": self.detected_at.isoformat(),
            "acknowledged": self.acknowledged,
            "acknowledged_by": self.acknowledged_by,
            "acknowledged_at": self.acknowledged_at.isoformat() if self.acknowledged_at else None,
        }


@dataclass(frozen=True)
class Alert:
    """Security alert for notification delivery."""
    id: str
    threat_id: str
    event_id: str
    severity: ThreatSeverity
    title: str
    message: str
    channels: List[AlertChannel]
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    sent_at: Optional[datetime] = None
    delivery_status: Dict[AlertChannel, bool] = field(default_factory=dict)
    deduplication_key: str = field(default_factory=lambda: "")
    
    def __post_init__(self):
        if not self.deduplication_key:
            object.__setattr__(self, 'deduplication_key', f"{self.threat_id}:{self.event_id}")
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "threat_id": self.threat_id,
            "event_id": self.event_id,
            "severity": self.severity.value,
            "title": self.title,
            "message": self.message,
            "channels": [c.value for c in self.channels],
            "created_at": self.created_at.isoformat(),
            "sent_at": self.sent_at.isoformat() if self.sent_at else None,
            "delivery_status": {k.value: v for k, v in self.delivery_status.items()},
            "deduplication_key": self.deduplication_key,
        }


@dataclass(frozen=True)
class User:
    """User account with RBAC."""
    id: str
    email: str
    full_name: str
    username: str
    roles: List[UserRole] = field(default_factory=list)
    groups: List[str] = field(default_factory=list)
    is_active: bool = True
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    last_login: Optional[datetime] = None
    mfa_enabled: bool = False
    
    def has_permission(self, permission: str) -> bool:
        """Check if user has a specific permission."""
        # This would be checked against the RBAC configuration
        # Simplified for the model
        role_permissions = {
            UserRole.ADMIN: ["*"],
            UserRole.AUDITOR: ["audit:read", "alerts:read", "audit_logs:read"],
            UserRole.VIEWER: ["audit:read", "alerts:read"],
            UserRole.WEBHOOK_PROCESSOR: ["audit:write"],
        }
        
        for role in self.roles:
            perms = role_permissions.get(role, [])
            if "*" in perms or permission in perms:
                return True
        return False
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "email": self.email,
            "full_name": self.full_name,
            "username": self.username,
            "roles": [r.value for r in self.roles],
            "groups": self.groups,
            "is_active": self.is_active,
            "created_at": self.created_at.isoformat(),
            "last_login": self.last_login.isoformat() if self.last_login else None,
            "mfa_enabled": self.mfa_enabled,
        }


@dataclass(frozen=True)
class Repository:
    """Repository information."""
    id: str
    name: str
    full_name: str
    organization: str
    private: bool
    default_branch: str
    clone_url: str
    ssh_url: str
    html_url: str
    description: Optional[str] = None
    language: Optional[str] = None
    size_kb: int = 0
    default_branch_protected: bool = False
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    updated_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    last_scan: Optional[datetime] = None
    scan_status: Optional[str] = None
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "full_name": self.full_name,
            "organization": self.organization,
            "private": self.private,
            "default_branch": self.default_branch,
            "clone_url": self.clone_url,
            "ssh_url": self.ssh_url,
            "html_url": self.html_url,
            "description": self.description,
            "language": self.language,
            "size_kb": self.size_kb,
            "default_branch_protected": self.default_branch_protected,
            "created_at": self.created_at.isoformat(),
            "updated_at": self.updated_at.isoformat(),
            "last_scan": self.last_scan.isoformat() if self.last_scan else None,
            "scan_status": self.scan_status,
        }


# ============================================================================
# Pydantic Models for API/Serialization
# ============================================================================

class AuditEventCreate(BaseModel):
    """API model for creating audit events."""
    event_type: EventType
    organization: str
    repository: Optional[str] = None
    actor: str
    action: str
    status: EventStatus = EventStatus.SUCCESS
    request_id: str
    source_ip_hash: Optional[str] = None
    user_agent_hash: Optional[str] = None
    metadata: Dict[str, Any] = Field(default_factory=dict)
    success: bool = True
    error_message: Optional[str] = None
    
    @field_validator("metadata")
    @classmethod
    def validate_metadata(cls, v: Dict[str, Any]) -> Dict[str, Any]:
        """Reject prohibited fields in metadata."""
        prohibited = {
            "device_fingerprint", "browser_fingerprint", "canvas_fingerprint",
            "audio_fingerprint", "geolocation_latitude", "geolocation_longitude",
            "geolocation_accuracy", "isp", "asn", "organization", "connection_type",
            "vpn_detected", "tor_detected", "proxy_detected", "user_agent_string",
            "screen_resolution", "timezone_offset", "language", "platform",
            "cookie_enabled", "dnt_header", "battery_status", "memory_info", "cpu_cores"
        }
        
        for field_name in prohibited:
            if field_name in v:
                raise ValueError(f"Prohibited field '{field_name}' not allowed in metadata")
        
        return v


class AuditEventResponse(BaseModel):
    """API response model for audit events."""
    id: str
    event_type: EventType
    timestamp: datetime
    organization: str
    repository: Optional[str]
    actor: str
    action: str
    status: EventStatus
    request_id: str
    source_ip_hash: Optional[str]
    user_agent_hash: Optional[str]
    metadata: Dict[str, Any]
    success: bool
    error_message: Optional[str]
    threats_detected: List[ThreatType] = []
    threat_severity: Optional[ThreatSeverity] = None
    received_at: datetime
    processed_at: Optional[datetime] = None


class ThreatDetectionResponse(BaseModel):
    """API response for threat detections."""
    id: str
    event_id: str
    threat_type: ThreatType
    severity: ThreatSeverity
    description: str
    evidence: Dict[str, Any]
    confidence: float
    detected_at: datetime
    acknowledged: bool = False
    acknowledged_by: Optional[str] = None
    acknowledged_at: Optional[datetime] = None


class AlertResponse(BaseModel):
    """API response for alerts."""
    id: str
    threat_id: str
    event_id: str
    severity: ThreatSeverity
    title: str
    message: str
    channels: List[AlertChannel]
    created_at: datetime
    sent_at: Optional[datetime] = None
    delivery_status: Dict[AlertChannel, bool] = {}


class WebhookPayload(BaseModel):
    """Base webhook payload model."""
    # Common fields across GitHub/GitLab
    event_type: str
    timestamp: datetime
    organization: str
    repository: Optional[Dict[str, Any]] = None
    sender: Dict[str, Any]  # Actor information
    
    # Request context
    request_id: str
    source_ip: Optional[str] = None
    user_agent: Optional[str] = None


class GitHubWebhookPayload(WebhookPayload):
    """GitHub-specific webhook payload."""
    action: str
    installation: Optional[Dict[str, Any]] = None
    organization: Optional[Dict[str, Any]] = None
    repository: Optional[Dict[str, Any]] = None
    sender: Dict[str, Any]
    # Event-specific payload
    payload: Dict[str, Any] = Field(default_factory=dict)


class GitLabWebhookPayload(WebhookPayload):
    """GitLab-specific webhook payload."""
    object_kind: str
    event_name: str
    project: Optional[Dict[str, Any]] = None
    user: Optional[Dict[str, Any]] = None
    # Event-specific payload
    payload: Dict[str, Any] = Field(default_factory=dict)


# ============================================================================
# Utility Functions
# ============================================================================

def generate_event_id() -> str:
    """Generate a unique event ID."""
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S%f")
    random_part = secrets.token_hex(8)
    return f"evt_{timestamp}_{random_part}"


def generate_request_id() -> str:
    """Generate a unique request ID."""
    return f"req_{secrets.token_hex(16)}"


def hash_ip_address(ip: str, salt: str, mode: IPHandlingMode = IPHandlingMode.ROTATING_SALT_HASH) -> str:
    """
    Hash an IP address using the specified mode.
    
    Args:
        ip: IP address string
        salt: Salt for hashing
        mode: Hashing mode
        
    Returns:
        Hashed/truncated IP string
    """
    if mode == IPHandlingMode.NONE:
        return ip
    
    if mode == IPHandlingMode.TRUNCATE:
        # Simple truncation - keep only prefix bits
        try:
            if ":" in ip:  # IPv6
                parts = ip.split(":")
                return ":".join(parts[:4]) + "::/64"  # First 64 bits
            else:  # IPv4
                parts = ip.split(".")
                return ".".join(parts[:2]) + ".0.0/16"  # First 16 bits
        except Exception:
            return "unknown"
    
    if mode == IPHandlingMode.ROTATING_SALT_HASH:
        # HMAC-SHA256 with rotating salt
        message = ip.encode()
        key = salt.encode()
        digest = hmac.new(key, message, hashlib.sha256).hexdigest()
        return digest[:16]  # First 16 chars of hash
    
    return "unknown"


def hash_user_agent(user_agent: str, salt: str) -> str:
    """
    Hash a user agent string with salt.
    
    Args:
        user_agent: User agent string
        salt: Salt for hashing
        
    Returns:
        Hashed user agent
    """
    message = user_agent.encode()
    key = salt.encode()
    digest = hmac.new(key, message, hashlib.sha256).hexdigest()
    return digest[:16]


def sanitize_metadata(metadata: Dict[str, Any], prohibited_fields: Set[str]) -> Dict[str, Any]:
    """
    Remove prohibited fields from metadata.
    
    Args:
        metadata: Input metadata dictionary
        prohibited_fields: Set of prohibited field names
        
    Returns:
        Sanitized metadata dictionary
    """
    return {
        k: v for k, v in metadata.items()
        if k not in prohibited_fields
    }


def extract_github_event_info(payload: Dict[str, Any]) -> Dict[str, Any]:
    """
    Extract standardized event info from GitHub webhook payload.
    
    Args:
        payload: GitHub webhook payload
        
    Returns:
        Standardized event information
    """
    return {
        "event_type": payload.get("action", "unknown"),
        "action": payload.get("action", "unknown"),
        "repository": payload.get("repository", {}),
        "sender": payload.get("sender", {}),
        "organization": payload.get("organization", {}),
        "installation": payload.get("installation"),
        "payload": payload,
    }


def extract_gitlab_event_info(payload: Dict[str, Any]) -> Dict[str, Any]:
    """
    Extract standardized event info from GitLab webhook payload.
    
    Args:
        payload: GitLab webhook payload
        
    Returns:
        Standardized event information
    """
    return {
        "event_type": payload.get("object_kind", "unknown"),
        "action": payload.get("event_name", "unknown"),
        "project": payload.get("project", {}),
        "user": payload.get("user", {}),
        "payload": payload,
    }


# ============================================================================
# Constants
# ============================================================================

# Prohibited fields that must never be collected or stored
PROHIBITED_FIELDS: Set[str] = {
    "device_fingerprint",
    "browser_fingerprint", 
    "canvas_fingerprint",
    "audio_fingerprint",
    "geolocation_latitude",
    "geolocation_longitude",
    "geolocation_accuracy",
    "isp",
    "asn",
    "organization",
    "connection_type",
    "vpn_detected",
    "tor_detected",
    "proxy_detected",
    "user_agent_string",
    "screen_resolution",
    "timezone_offset",
    "language",
    "platform",
    "cookie_enabled",
    "dnt_header",
    "battery_status",
    "memory_info",
    "cpu_cores",
}

# Event types that require threat detection
THREAT_DETECTION_EVENT_TYPES = {
    EventType.PUSH,
    EventType.FORCE_PUSH,
    EventType.MEMBER_ADDED,
    EventType.MEMBER_REMOVED,
    EventType.MEMBER_PERMISSION_CHANGED,
    EventType.DEPLOY_KEY_ADDED,
    EventType.DEPLOY_KEY_REMOVED,
    EventType.SECRET_DETECTED,
    EventType.VULNERABILITY_DETECTED,
    EventType.DEPENDABOT_ALERT,
    EventType.CODE_SCANNING_ALERT,
    EventType.SECRET_SCANNING_ALERT,
    EventType.AUTH_FAILURE,
    EventType.MFA_FAILURE,
    EventType.TOKEN_CREATED,
    EventType.TOKEN_REVOKED,
    EventType.WORKFLOW_RUN,
    EventType.WORKFLOW_JOB,
}

# Event types that are high-risk and require immediate alerting
HIGH_RISK_EVENT_TYPES = {
    EventType.SECRET_DETECTED,
    EventType.FORCE_PUSH,
    EventType.MEMBER_PERMISSION_CHANGED,
    EventType.DEPLOY_KEY_ADDED,
    EventType.AUTH_FAILURE,
    EventType.MFA_FAILURE,
    EventType.SECRET_SCANNING_ALERT,
    EventType.CODE_SCANNING_ALERT,
}