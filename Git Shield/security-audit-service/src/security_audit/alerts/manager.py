"""
Alert Manager for Security Audit Service.

Handles alert generation, deduplication, and delivery via
Slack, Microsoft Teams, and Email.
"""

from __future__ import annotations

import asyncio
import logging
import smtplib
import ssl
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from enum import Enum
from typing import Any, Dict, List, Optional, Set

import aiohttp
import httpx

from security_audit.core.models import AuditEvent

from security_audit.core.config import get_config, Config
from security_audit.core.models import (
    Alert, AlertChannel, ThreatSeverity, ThreatDetection,
    Alert as AlertModel, ThreatType, generate_event_id
)
from security_audit.storage.repository import AuditRepository

logger = logging.getLogger(__name__)


class DeliveryStatus(str, Enum):
    """Alert delivery status."""
    PENDING = "pending"
    SENT = "sent"
    FAILED = "failed"
    RETRYING = "retrying"


@dataclass
class AlertDelivery:
    """Tracks delivery status for an alert."""
    alert_id: str
    channel: str
    status: DeliveryStatus = DeliveryStatus.PENDING
    attempts: int = 0
    last_attempt: Optional[datetime] = None
    error: Optional[str] = None
    sent_at: Optional[datetime] = None


class AlertDeduplicator:
    """
    Deduplicates alerts to prevent alert fatigue.
    
    Uses configurable time windows and grouping criteria.
    """
    
    def __init__(self, config: Config):
        self.config = config
        self.dedup_config = config.alerts.deduplication
        self._alert_cache: Dict[str, datetime] = {}
        self._group_cache: Dict[str, List[str]] = {}
    
    def _generate_dedup_key(self, alert: Alert) -> str:
        """Generate deduplication key from alert."""
        group_by = self.dedup_config.get("group_by", ["event_type", "repository", "actor"])
        
        parts = []
        for field_name in group_by:
            if field_name == "event_type":
                parts.append(alert.event_id.split("_")[0] if "_" in alert.event_id else "unknown")
            elif field_name == "repository":
                # Extract repo from event_id or metadata
                parts.append("repo")  # Placeholder
            elif field_name == "actor":
                parts.append("actor")  # Placeholder
            else:
                parts.append("default")
        
        return "|".join(parts)
    
    def should_alert(self, alert: Alert) -> bool:
        """Check if alert should be sent (not deduplicated)."""
        if not self.dedup_config.get("enabled", True):
            return True
        
        key = self._generate_dedup_key(alert)
        window_minutes = self.dedup_config.get("window_minutes", 60)
        window_start = datetime.now(timezone.utc) - timedelta(minutes=window_minutes)
        
        # Check if we've seen this key recently
        if key in self._alert_cache:
            last_sent = self._alert_cache[key]
            if last_sent > window_start:
                logger.info(f"Alert deduplicated: {key}")
                return False
        
        # Update cache
        self._alert_cache[key] = datetime.now(timezone.utc)
        
        # Clean old entries
        cutoff = datetime.now(timezone.utc) - timedelta(minutes=window_minutes * 2)
        self._alert_cache = {
            k: v for k, v in self._alert_cache.items()
            if v > cutoff
        }
        
        return True


class SlackAlerter:
    """Sends alerts to Slack via webhook."""
    
    def __init__(self, config: Config):
        self.config = config
        self.slack_config = config.alerts.slack
        self.webhook_url = self.slack_config.get("webhook_url", "")
        self.enabled = self.slack_config.get("enabled", True)
    
    async def send(self, alert: Alert) -> bool:
        """Send alert to Slack."""
        if not self.enabled or not self.webhook_url:
            logger.warning("Slack alerts not configured")
            return False
        
        # Determine channel based on severity
        channel = self.slack_config.get("channel", "#security-alerts")
        if alert.severity == ThreatSeverity.CRITICAL:
            channel = self.slack_config.get("critical_channel", channel)
        elif alert.severity in (ThreatSeverity.HIGH, ThreatSeverity.MEDIUM):
            channel = self.slack_config.get("warning_channel", channel)
        
        # Build Slack message
        color_map = {
            "critical": "#ff0000",
            "high": "#ff8c00",
            "medium": "#ffd700",
            "low": "#00bfff",
            "info": "#808080",
        }
        
        color = color_map.get(alert.severity.value, "#808080")
        
        payload = {
            "channel": channel,
            "username": self.slack_config.get("username", "Security Audit Bot"),
            "icon_emoji": self.slack_config.get("icon_emoji", ":shield:"),
            "attachments": [{
                "color": color,
                "title": alert.title,
                "text": alert.message,
                "fields": [
                    {"title": "Severity", "value": alert.severity.value.upper(), "short": True},
                    {"title": "Event ID", "value": alert.event_id[:8], "short": True},
                    {"title": "Threat ID", "value": alert.threat_id[:8], "short": True},
                ],
                "footer": "Security Audit Service",
                "ts": int(datetime.now(timezone.utc).timestamp()),
            }],
        }
        
        try:
            async with aiohttp.ClientSession() as session:
                async with session.post(
                    self.webhook_url,
                    json=payload,
                    timeout=aiohttp.ClientTimeout(total=10)
                ) as response:
                    if response.status == 200:
                        logger.info(f"Slack alert sent for {alert.id}")
                        return True
                    else:
                        logger.error(f"Slack alert failed: {response.status}")
                        return False
        except Exception as e:
            logger.error(f"Slack alert error: {e}")
            return False


class TeamsAlerter:
    """Sends alerts to Microsoft Teams via webhook."""
    
    def __init__(self, config: Config):
        self.config = config
        self.teams_config = config.alerts.teams
        self.webhook_url = self.teams_config.get("webhook_url", "")
        self.enabled = self.teams_config.get("enabled", True)
    
    async def send(self, alert: Alert) -> bool:
        """Send alert to Microsoft Teams."""
        if not self.enabled or not self.webhook_url:
            logger.warning("Teams alerts not configured")
            return False
        
        # Build Teams Adaptive Card
        color_map = {
            "critical": "FF0000",
            "high": "FF8C00",
            "medium": "FFD700",
            "low": "00BFFF",
            "info": "808080",
        }
        
        card = {
            "type": "message",
            "attachments": [{
                "contentType": "application/vnd.microsoft.card.adaptive",
                "content": {
                    "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                    "type": "AdaptiveCard",
                    "version": "1.4",
                    "body": [
                        {
                            "type": "TextBlock",
                            "text": alert.title,
                            "weight": "Bolder",
                            "size": "Large",
                            "color": alert.severity.value.capitalize(),
                        },
                        {
                            "type": "TextBlock",
                            "text": alert.message,
                            "wrap": True,
                        },
                        {
                            "type": "FactSet",
                            "facts": [
                                {"title": "Severity", "value": alert.severity.value.upper()},
                                {"title": "Event ID", "value": alert.event_id[:8]},
                                {"title": "Threat ID", "value": alert.threat_id[:8]},
                                {"title": "Time", "value": alert.created_at.strftime("%Y-%m-%d %H:%M:%S UTC")},
                            ],
                        },
                    ],
                }
            }]
        }
        
        try:
            async with aiohttp.ClientSession() as session:
                async with session.post(
                    self.webhook_url,
                    json=card,
                    timeout=aiohttp.ClientTimeout(total=10)
                ) as response:
                    if response.status == 200:
                        logger.info(f"Teams alert sent for {alert.id}")
                        return True
                    else:
                        logger.error(f"Teams alert failed: {response.status}")
                        return False
        except Exception as e:
            logger.error(f"Teams alert error: {e}")
            return False


class EmailAlerter:
    """Sends alerts via email."""
    
    def __init__(self, config: Config):
        self.config = config
        self.email_config = config.alerts.email
        self.enabled = self.email_config.get("enabled", True)
        
        self.smtp_host = self.email_config.get("smtp_host", "")
        self.smtp_port = self.email_config.get("smtp_port", 587)
        self.smtp_username = self.email_config.get("smtp_username", "")
        self.smtp_password = self.email_config.get("smtp_password", "")
        self.from_address = self.email_config.get("from_address", "security-audit@company.com")
        self.from_name = self.email_config.get("from_name", "Security Audit Service")
        self.recipients = self.email_config.get("recipients", ["security-team@company.com"])
        self.use_tls = self.email_config.get("use_tls", True)
    
    async def send(self, alert: Alert) -> bool:
        """Send alert via email."""
        if not self.enabled or not self.smtp_host:
            logger.warning("Email alerts not configured")
            return False
        
        # Build email
        msg = MIMEMultipart("alternative")
        msg["Subject"] = f"[SECURITY] {alert.severity.value.upper()}: {alert.title}"
        msg["From"] = f"{self.from_name} <{self.from_address}>"
        msg["To"] = ", ".join(self.recipients)
        
        # Plain text version
        text = f"""
Security Alert: {alert.title}

Severity: {alert.severity.value.upper()}
Event ID: {alert.event_id}
Threat ID: {alert.threat_id}
Time: {alert.created_at.strftime('%Y-%m-%d %H:%M:%S UTC')}

{alert.message}

---
Security Audit Service
"""
        
        # HTML version
        color_map = {
            "critical": "#ff0000",
            "high": "#ff8c00",
            "medium": "#ffd700",
            "low": "#00bfff",
            "info": "#808080",
        }
        
        color = color_map.get(alert.severity.value, "#808080")
        
        html = f"""
        <html>
            <body style="font-family: Arial, sans-serif; line-height: 1.6;">
                <div style="border-left: 4px solid {color}; padding-left: 16px;">
                    <h2 style="color: {color};">{alert.title}</h2>
                    <p><strong>Severity:</strong> {alert.severity.value.upper()}</p>
                    <p><strong>Event ID:</strong> {alert.event_id}</p>
                    <p><strong>Threat ID:</strong> {alert.threat_id}</p>
                    <p><strong>Time:</strong> {alert.created_at.strftime('%Y-%m-%d %H:%M:%S UTC')}</p>
                    <p>{alert.message}</p>
                    <hr>
                    <p style="color: #666; font-size: 12px;">
                        Security Audit Service | {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}
                    </p>
                </div>
            </body>
        </html>
        """
        
        msg.attach(MIMEText(text, "plain"))
        msg.attach(MIMEText(html, "html"))
        
        try:
            # Use aiosmtplib for async
            import aiosmtplib
            await aiosmtplib.send(
                msg,
                hostname=self.smtp_host,
                port=self.smtp_port,
                username=self.smtp_username,
                password=self.smtp_password,
                use_tls=self.use_tls,
                start_tls=True,
            )
            logger.info(f"Email alert sent for {alert.id}")
            return True
        except Exception as e:
            logger.error(f"Email alert error: {e}")
            return False


class AlertManager:
    """
    Central alert management.
    
    Coordinates alert generation, deduplication, and delivery
    across all configured channels.
    """
    
    def __init__(
        self,
        config: Config,
        repository: AuditRepository,
    ):
        self.config = config
        self.repository = repository
        
        self.deduplicator = AlertDeduplicator(config)
        
        # Initialize alerters
        self.slack = SlackAlerter(config)
        self.teams = TeamsAlerter(config)
        self.email = EmailAlerter(config)
        
        # Delivery tracking
        self._delivery_tracker: Dict[str, List[AlertDelivery]] = {}
        
        # Alert queue for async processing
        self._alert_queue: asyncio.Queue = asyncio.Queue()
        self._worker_task: Optional[asyncio.Task] = None
    
    async def start(self):
        """Start the alert processing worker."""
        self._worker_task = asyncio.create_task(self._process_queue())
        logger.info("Alert manager started")
    
    async def stop(self):
        """Stop the alert processing worker."""
        if self._worker_task:
            self._worker_task.cancel()
            try:
                await self._worker_task
            except asyncio.CancelledError:
                pass
        logger.info("Alert manager stopped")
    
    async def create_alert(
        self,
        threat: ThreatDetection,
        event: "AuditEvent",
    ) -> Optional[Alert]:
        """Create alert from threat detection."""
        # Determine severity
        severity = threat.severity
        
        # Generate title and message
        title = self._generate_title(threat)
        message = self._generate_message(threat)
        
        # Determine channels based on severity
        channels = self._get_channels_for_severity(threat.severity)
        
        # Generate deduplication key
        dedup_key = f"{threat.threat_type.value}:{event.actor}:{event.repository}"
        
        alert = Alert(
            id=generate_event_id(),
            threat_id=threat.id,
            event_id=event.id,
            severity=severity,
            title=title,
            message=message,
            channels=channels,
            deduplication_key=dedup_key,
        )
        
        # Check deduplication
        if not self.deduplicator.should_alert(alert):
            return None
        
        # Store alert
        await self.repository.store_alert(alert)
        
        # Queue for delivery
        await self._alert_queue.put(alert)
        
        return alert
    
    def _generate_title(self, threat: ThreatDetection) -> str:
        """Generate alert title from threat."""
        titles = {
            ThreatType.HIGH_VOLUME_DOWNLOAD: "High-Volume Download Detected",
            ThreatType.REPEATED_AUTH_FAILURE: "Repeated Authentication Failures",
            ThreatType.UNAUTHORIZED_ACCESS: "Unauthorized Access Attempt",
            ThreatType.SUSPICIOUS_TOKEN_USAGE: "Suspicious Token Usage",
            ThreatType.CROSS_REPO_TOKEN_REUSE: "Cross-Repository Token Reuse",
            ThreatType.TIME_ANOMALY: "Unusual Activity Time",
            ThreatType.SECRET_EXPOSURE: "Secret Exposure Detected",
            ThreatType.SECRET_SCANNING_ALERT: "GitHub Secret Scanning Alert",
            ThreatType.VULNERABILITY: "Vulnerability Detected",
            ThreatType.DEPENDABOT_ALERT: "Dependabot Alert",
            ThreatType.CODE_SCANNING_ALERT: "Code Scanning Alert",
        }
        return titles.get(threat.threat_type, "Security Threat Detected")
    
    def _generate_message(self, threat: ThreatDetection) -> str:
        """Generate alert message from threat."""
        return threat.description
    
    def _get_channels_for_severity(self, severity: ThreatSeverity) -> List[AlertChannel]:
        """Get notification channels for severity."""
        channels = [AlertChannel.SLACK]  # Always send to Slack
        
        if severity in (ThreatSeverity.CRITICAL, ThreatSeverity.HIGH):
            channels.extend([AlertChannel.TEAMS, AlertChannel.EMAIL])
        elif severity == ThreatSeverity.MEDIUM:
            channels.append(AlertChannel.TEAMS)
        
        return channels
    
    async def _process_queue(self):
        """Process alert queue."""
        while True:
            try:
                alert = await self._alert_queue.get()
                await self._deliver_alert(alert)
                self._alert_queue.task_done()
            except asyncio.CancelledError:
                break
            except Exception as e:
                logger.error(f"Error processing alert queue: {e}")
                await asyncio.sleep(1)
    
    async def _deliver_alert(self, alert: Alert):
        """Deliver alert to all configured channels."""
        delivery_results = {}
        
        for channel in alert.channels:
            delivery = AlertDelivery(
                alert_id=alert.id,
                channel=channel.value,
                status=DeliveryStatus.PENDING,
            )
            
            if channel == AlertChannel.SLACK:
                success = await self.slack.send(alert)
                delivery_results["slack"] = success
            elif channel == AlertChannel.TEAMS:
                success = await self.teams.send(alert)
                delivery_results["teams"] = success
            elif channel == AlertChannel.EMAIL:
                success = await self.email.send(alert)
                delivery_results["email"] = success
            elif channel == AlertChannel.WEBHOOK:
                # Custom webhook delivery
                success = await self._send_webhook(alert)
                delivery_results["webhook"] = success
            
            # Update delivery status
            # In production, store in database
            logger.info(f"Alert {alert.id} delivery: {delivery_results}")
    
    async def _send_webhook(self, alert: Alert) -> bool:
        """Send alert to custom webhook."""
        # Implementation for custom webhook delivery
        return False