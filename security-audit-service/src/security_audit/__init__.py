"""
Security Audit Service

A privacy-first security audit service for monitoring GitHub/GitLab repositories
for security threats, compliance violations, and policy violations.
"""

__version__ = "1.0.0"
__author__ = "Security Audit Team"
__description__ = "Privacy-first security audit service for GitHub/GitLab repositories"

# Main exports
from security_audit.core.config import load_config, get_config, Config
from security_audit.core.models import (
    AuditEvent,
    ThreatDetection,
    Alert,
    User,
    Repository,
    EventType,
    EventStatus,
    ThreatType,
    ThreatSeverity,
    AlertChannel,
    UserRole,
)

__all__ = [
    "load_config",
    "get_config",
    "Config",
    "AuditEvent",
    "ThreatDetection",
    "Alert",
    "User",
    "Repository",
    "EventType",
    "EventStatus",
    "ThreatType",
    "ThreatSeverity",
    "AlertChannel",
    "UserRole",
]