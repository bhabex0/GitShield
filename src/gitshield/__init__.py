"""
GitShield - GitHub Data Leakage Monitoring Tool
Enterprise-grade, self-hosted data leakage monitoring system.

Public API:
    from gitshield.core.config import Config
    from gitshield.core.detector import DetectionEngine
    from gitshield.core.scanner import ScanEngine
    from gitshield.core.alerting import AlertBus
    from gitshield.db.models import Base, Finding, AuditLog
"""

__version__ = "1.1.0"
__author__ = "GitShield Team"

from gitshield.core.config import Config  # noqa: F401
from gitshield.core.detector import DetectionEngine  # noqa: F401
from gitshield.core.scanner import ScanEngine  # noqa: F401
from gitshield.alerting.notifier import AlertBus  # noqa: F401
