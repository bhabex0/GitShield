"""
Alerting and Notification module exports.
"""

from security_audit.alerting.notification_engine import (
    NotificationEngine,
    NotificationConfig,
    NotificationChannel,
    AlertSeverity,
    Alert,
    AlertTemplate,
    NotificationChannel,
)

__all__ = [
    "NotificationEngine",
    "NotificationConfig",
    "NotificationChannel",
    "AlertSeverity",
    "Alert",
    "AlertTemplate",
]

__version__ = "2.0.0"