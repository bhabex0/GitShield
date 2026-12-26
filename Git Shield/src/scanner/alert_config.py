"""
GitShield Alert Configuration
Configure your email alerts and GitHub webhook settings here.
"""

import os
from dataclasses import dataclass


@dataclass
class AlertConfig:
    """Alert configuration for GitShield."""

    # Email Settings
    SMTP_HOST: str = "smtp.gmail.com"
    SMTP_PORT: int = 587
    SMTP_USER: str = ""  # Your email address
    SMTP_PASSWORD: str = ""  # Your email password or app password
    FROM_EMAIL: str = ""  # Usually same as SMTP_USER
    TO_EMAIL: str = ""  # Where to send alerts (e.g., security-team@company.example)
    USE_TLS: bool = True
    ENABLED: bool = False  # Set to True after configuring

    # GitHub Webhook Settings
    GITHUB_WEBHOOK_SECRET: str = ""  # Set in GitHub repo webhook settings

    # Alert Thresholds
    MIN_SEVERITY: str = "medium"  # low, medium, high, critical
    ALERT_ON_NEW_FINDING: bool = True
    ALERT_ON_DARK_WEB: bool = True
    ALERT_ON_REPO_CHANGE: bool = True

    @classmethod
    def from_env(cls):
        """Create config from environment variables."""
        return cls(
            SMTP_HOST=os.getenv("SMTP_HOST", "smtp.gmail.com"),
            SMTP_PORT=int(os.getenv("SMTP_PORT", "587")),
            SMTP_USER=os.getenv("SMTP_USER", ""),
            SMTP_PASSWORD=os.getenv("SMTP_PASSWORD", ""),
            FROM_EMAIL=os.getenv("FROM_EMAIL", ""),
            TO_EMAIL=os.getenv("TO_EMAIL", ""),
            USE_TLS=os.getenv("USE_TLS", "true").lower() == "true",
            ENABLED=os.getenv("ALERT_ENABLED", "false").lower() == "true",
            GITHUB_WEBHOOK_SECRET=os.getenv("GITHUB_WEBHOOK_SECRET", ""),
            MIN_SEVERITY=os.getenv("ALERT_MIN_SEVERITY", "medium"),
            ALERT_ON_NEW_FINDING=os.getenv("ALERT_ON_NEW_FINDING", "true").lower() == "true",
            ALERT_ON_DARK_WEB=os.getenv("ALERT_ON_DARK_WEB", "true").lower() == "true",
            ALERT_ON_REPO_CHANGE=os.getenv("ALERT_ON_REPO_CHANGE", "true").lower() == "true",
        )


# Default config - USER: Edit this file or set environment variables
DEFAULT_CONFIG = AlertConfig(
    SMTP_HOST="smtp.gmail.com",
    SMTP_PORT=587,
    SMTP_USER="",  # Add your email here: bhabe.codes@gmail.com
    SMTP_PASSWORD="",  # Add your app password here
    FROM_EMAIL="",  # Same as SMTP_USER
    TO_EMAIL="",  # Add your email here: bhabe.codes@gmail.com
    USE_TLS=True,
    ENABLED=False,  # Set to True after configuring
    GITHUB_WEBHOOK_SECRET="",
    MIN_SEVERITY="medium",
    ALERT_ON_NEW_FINDING=True,
    ALERT_ON_DARK_WEB=True,
    ALERT_ON_REPO_CHANGE=True,
)
