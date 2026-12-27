"""Database module for GitShield."""
from .connection import get_engine, get_session_factory, init_db, get_session
from .models import Base, User, MonitoredUser, Finding, Repository, Scan, FileSnapshot, Alert, AuditLog, DarkWebAlert, DarkWebCorrelation, UserRole, ThreatIntelIndicator

__all__ = [
    "get_engine",
    "get_session_factory",
    "init_db",
    "get_session",
    "Base",
    "User",
    "MonitoredUser",
    "Finding",
    "Repository",
    "Scan",
    "FileSnapshot",
    "Alert",
    "AuditLog",
    "DarkWebAlert",
    "DarkWebCorrelation",
    "UserRole",
    "ThreatIntelIndicator",
]
