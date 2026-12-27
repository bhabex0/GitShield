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

# NOTE: legacy parallel package (kept because tests/conftest.py imports it;
# see CODE_REVIEW_REPORT deletion procedure). Version synced with the single
# source of truth in src/__init__.py (2026-12-26 audit: three conflicting
# product versions were spread across the repo).
__version__ = "0.2.0"
__author__ = "GitShield Team"

from gitshield.core.config import Config  # noqa: F401
from gitshield.core.detector import DetectionEngine  # noqa: F401
from gitshield.core.scanner import ScanEngine  # noqa: F401
from gitshield.alerting.notifier import AlertBus  # noqa: F401
