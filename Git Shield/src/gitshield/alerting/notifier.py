"""Alert notifier with multi-channel support."""
import json
import smtplib
import ssl
from abc import ABC, abstractmethod
from email.mime.text import MIMEText
from typing import List

from gitshield.core.config import config


class AlertChannel(ABC):
    """Base class for alert channels."""

    def __init__(self, name: str, enabled: bool = True) -> None:
        self.name = name
        self.enabled = enabled

    @abstractmethod
    def send(self, payload: dict) -> dict:
        pass


class ConsoleChannel(AlertChannel):
    """Console/stdout alert channel."""

    def __init__(self, enabled: bool = True) -> None:
        super().__init__("console", enabled)

    def send(self, payload: dict) -> dict:
        print("[ALERT:%s] %s - %s - %s - %s" % (
            payload.get("severity", "unknown").upper(),
            payload.get("rule_name", "unknown"),
            payload.get("github_user", "unknown"),
            payload.get("repository", "unknown"),
            payload.get("file_path", "unknown"),
        ))
        return {"channel": "console", "status": "sent"}


class EmailChannel(AlertChannel):
    """Email/SMTP alert channel."""

    def __init__(self, enabled: bool = True) -> None:
        super().__init__("email", enabled)

    def send(self, payload: dict) -> dict:
        if not config.email_enabled or not config.smtp_host:
            return {"channel": "email", "status": "failed", "error": "SMTP not configured"}

        try:
            msg = MIMEText(self._build_body(payload))
            msg["Subject"] = "GitShield Alert: %s - %s" % (
                payload.get("severity", "unknown").upper(),
                payload.get("rule_name", "unknown"),
            )
            msg["From"] = config.smtp_from
            msg["To"] = ", ".join(config.smtp_user.split(","))

            # 2026-12-28: implicit TLS (SMTPS) for port 465 - mirrors
            # scanner/notifier.py (networks that drop the 587 STARTTLS
            # upgrade negotiate TLS from the first byte on 465).
            if config.smtp_port == 465:
                with smtplib.SMTP_SSL(config.smtp_host, config.smtp_port, timeout=20,
                                      context=ssl.create_default_context()) as smtp:
                    if config.smtp_user and config.smtp_password:
                        smtp.login(config.smtp_user, config.smtp_password)
                    smtp.send_message(msg)
            else:
                with smtplib.SMTP(config.smtp_host, config.smtp_port, timeout=20) as smtp:
                    smtp.starttls()
                    if config.smtp_user and config.smtp_password:
                        smtp.login(config.smtp_user, config.smtp_password)
                    smtp.send_message(msg)

            return {"channel": "email", "status": "sent"}
        except Exception as e:
            return {"channel": "email", "status": "failed", "error": str(e)}

    def _build_body(self, payload: dict) -> str:
        lines = []
        lines.append("GitShield Alert")
        lines.append("Severity: %s" % payload.get("severity", "unknown"))
        lines.append("Rule: %s (%s)" %
                     (payload.get("rule_name", "unknown"), payload.get("category", "unknown")))
        lines.append("GitHub User: %s" % payload.get("github_user", "unknown"))
        lines.append("Repository: %s" % payload.get("repository", "unknown"))
        lines.append("File: %s" % payload.get("file_path", "unknown"))
        lines.append("Hash: %s" % payload.get("file_hash_sha256", "unknown"))
        lines.append("Evidence: %s" % payload.get("evidence_redacted", "N/A"))
        lines.append("Recommended: %s" % payload.get(
            "recommended_action", "Validate with repo owner"))
        return "\n".join(lines)


class WebhookChannel(AlertChannel):
    """Webhook alert channel."""

    def __init__(self, enabled: bool = True) -> None:
        super().__init__("webhook", enabled)

    def send(self, payload: dict) -> dict:
        if not config.webhook_enabled or not config.webhook_url:
            return {"channel": "webhook", "status": "failed", "error": "Webhook not configured"}

        try:
            data = json.dumps(payload).encode("utf-8")
            req = __import__("urllib.request").Request(
                config.webhook_url,
                data=data,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with __import__("urllib.request").urlopen(req, timeout=20) as resp:
                return {"channel": "webhook", "status": "sent", "code": resp.getcode()}
        except Exception as e:
            return {"channel": "webhook", "status": "failed", "error": str(e)}


class AlertBus:
    """Event-driven alert bus with multiple channels."""

    def __init__(self, channels: list = None) -> None:
        self.channels: List[AlertChannel] = channels or self._default_channels()

    def _default_channels(self) -> List[AlertChannel]:
        channels = []
        channels.append(ConsoleChannel(enabled=True))
        if config.email_enabled:
            channels.append(EmailChannel(enabled=True))
        if config.webhook_enabled:
            channels.append(WebhookChannel(enabled=True))
        return channels

    def add_channel(self, channel: AlertChannel) -> None:
        self.channels.append(channel)

    def send(self, payload: dict) -> List[dict]:
        """Send alert through all enabled channels."""
        results = []
        for channel in self.channels:
            if not channel.enabled:
                continue
            try:
                result = channel.send(payload)
                results.append(result)
            except Exception as e:
                results.append({"channel": channel.name, "status": "failed", "error": str(e)})
        return results


# Global alert bus instance
alert_bus = AlertBus()
