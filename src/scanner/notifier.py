"""
GitShield Alert Notifier - Multi-channel alerting system
Sends alerts via Email, Slack, Teams, Webhooks for all data leakage events.
"""

import smtplib
import json
import os
from email.message import EmailMessage
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from datetime import datetime, timezone
from typing import Any, Dict, List

class Notifier:
    """GitShield Alert Notifier - Sends alerts via email, Slack, Teams, webhooks."""

    def __init__(self, config: dict[str, Any] | None = None):
        self.config = config or {}
        self.alerting = self.config.get("alerting", {})
        self.enabled_channels = self._get_enabled_channels()

    def _get_enabled_channels(self) -> list[str]:
        """Get list of enabled alert channels from config."""
        channels = self.alerting.get("channels", {})
        enabled = []
        for name, cfg in channels.items():
            if isinstance(cfg, dict) and cfg.get("enabled"):
                enabled.append(name)
        return enabled

    @property
    def enabled(self) -> bool:
        """Whether alerting is enabled."""
        return bool(self.alerting.get("enabled", False))

    def is_enabled(self) -> bool:
        return bool(self.alerting.get("enabled", False))

    def min_severity(self) -> str:
        return str(self.alerting.get("min_severity", "medium")).lower()

    def _get_email_recipients(self) -> list[str]:
        """Get list of email recipients from config and environment variables."""
        config_email = self.alerting.get("email", {})
        to_addrs = list(config_email.get("to", [])) if config_email.get("to") else []

        # Also add from environment variable IRM_EMAIL_TO
        env_to = os.getenv("IRM_EMAIL_TO", "")
        if env_to:
            for email in env_to.split(","):
                email = email.strip()
                if email and email not in to_addrs:
                    to_addrs.append(email)

        # Also add from ALERT_EMAILS env var if set
        alert_emails = os.getenv("ALERT_EMAILS", "")
        if alert_emails:
            for email in alert_emails.split(","):
                email = email.strip()
                if email and email not in to_addrs:
                    to_addrs.append(email)

        return to_addrs

    def _get_webhook_url(self, channel_name: str) -> str:
        """Get webhook URL from config or environment."""
        channels = self.alerting.get("channels", {})
        channel_cfg = channels.get(channel_name, {})
        webhook_env = channel_cfg.get("webhook_env", "")
        if webhook_env:
            return os.getenv(webhook_env, "")
        return ""

    def send(self, payload: dict[str, Any]) -> list[dict[str, Any]]:
        """Send alert via all enabled channels."""
        results = []
        channels = self.alerting.get("channels", {})

        email_cfg = channels.get("email", {})
        if email_cfg.get("enabled"):
            result = self._send_email(payload, email_cfg)
            results.append(result)

        slack_cfg = channels.get("slack", {})
        if slack_cfg.get("enabled"):
            result = self._send_webhook(payload, "slack", self._get_webhook_url("slack"))
            results.append(result)

        teams_cfg = channels.get("teams", {})
        if teams_cfg.get("enabled"):
            result = self._send_webhook(payload, "teams", self._get_webhook_url("teams"))
            results.append(result)

        if not results:
            # Safe default for MVP/demo: console audit alert
            print(f"[ALERT:{payload.get('severity','').upper()}] "
                  f"{payload.get('rule_name')} user={payload.get('github_user')} "
                  f"repo={payload.get('repository')} file={payload.get('file_path')} "
                  f"hash={str(payload.get('file_hash_sha256',''))[:16]}")
            results.append({"channel": "console", "target": "stdout",
                          "status": "sent", "error": None})

        return results

    def _send_email(self, payload: dict[str, Any], email_cfg: dict[str, Any]) -> dict[str, Any]:
        """Send alert email via SMTP."""
        host = os.getenv("SMTP_HOST", "")
        port = int(os.getenv("SMTP_PORT", "587"))
        user = os.getenv("SMTP_USER", "")
        password = os.getenv("SMTP_PASSWORD", "")
        from_addr = os.getenv("SMTP_FROM", self.config.get("alerting", {}).get("from", "leak-monitor@company.example"))
        to_addrs = self._get_email_recipients()

        if not host:
            return {"channel": "email", "target": ",".join(to_addrs),
                    "status": "failed", "error": "SMTP_HOST not configured"}

        try:
            msg = MIMEMultipart()
            msg["Subject"] = (f"🚨 GitShield Alert: {payload.get('severity','').upper()} - "
                             f"{payload.get('rule_name', 'Unknown')} - "
                              f"{payload.get('github_user', 'unknown')}")
            msg["From"] = from_addr
            msg["To"] = ", ".join(to_addrs)

            # Build HTML email body
            html_body = self._build_email_html(payload)
            msg.attach(MIMEText(html_content, "html"))

            # Also add plain text version
            plain_text = self._build_alert_text(payload)
            msg.attach(MIMEText(plain_text, "plain"))

            with smtplib.SMTP(host, port, timeout=20) as smtp:
                smtp.starttls()
                if user:
                    smtp.login(user, password)
                smtp.send_message(msg)

            return {
                "channel": "email",
                "target": ", ".join(to_addrs),
                "status": "sent",
                "error": None,
                "recipients": to_addrs,
            }
        except Exception as e:
            return {
                "channel": "email",
                "target": ", ".join(to_addrs),
                "status": "failed",
                "error": str(e),
            }

    def _build_alert_html(self, payload: dict[str, Any]) -> str:
        """Build HTML email body for alert."""
        severity = payload.get("severity", "medium").lower()
        severity_color = {
            "critical": "#dc2626",
            "high": "#f97316",
            "medium": "#f59e0b",
            "low": "#84cc16",
        }.get(severity, "#6b7280")

        evidence = payload.get("evidence_redacted", "***REDACTED***")
        file_hash = payload.get("file_hash_sha256", "N/A")
        file_url = payload.get("file_url", "#")
        commit_sha = payload.get("commit_sha", "N/A")

        html = f"""<!DOCTYPE html>
<html>
<head>
    <meta charset="utf-8">
    <style>
        body {{ font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; margin: 0; padding: 20px; background-color: #f3f4f6; }}
        .container {{ max-width: 800px; margin: 0 auto; background-color: white; border-radius: 8px; box-shadow: 0 8px 32px rgba(0,0,0,0.3); }}
        .header {{ background-color: {severity_color}; color: white; padding: 20px; border-radius: 8px 8px 0 0; }}
        .header h1 {{ margin: 0; font-size: 24px; }}
        .header .subtitle {{ font-size: 14px; opacity: 0.9; }}
        .content {{ padding: 24px; }}
        .detail-row {{ display: flex; margin-bottom: 8px; }}
        .detail-label {{ font-weight: bold; width: 200px; color: #64748b; }}
        .detail-value {{ flex: 1; word-wrap: break-word; }}
        .evidence-box {{
            background-color: #fef2f2;
            border-left: 4px solid {severity_color};
            padding: 15px;
            margin: 16px 0;
            font-family: 'Courier New', monospace;
            font-size: 13px;
            color: #991b1b;
            word-wrap: break-word;
        }}
        .footer {{ margin-top: 24px; padding-top: 16px; border-top: 1px solid #e2e8f0; color: #64748b; font-size: 13px; }}
        .severity-badge {{
            display: inline-block;
            padding: 4px 12px;
            border-radius: 20px;
            font-weight: bold;
            font-size: 12px;
            color: white;
        }}
        .severity-critical {{ background-color: #dc2626; }}
        .severity-high {{ background-color: #f97316; }}
        .severity-medium {{ background-color: #f59e0b; }}
        .severity-low {{ background-color: #84cc16; }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>🚨 GitShield Alert: {severity.upper()}</h1>
            <p>{rule_name} — {category}</p>
        </div>
        <div class="content">
            <div class="detail-row">
                <span class="detail-label">Company User:</span>
                <span class="detail-value">{payload.get('company_user_id', 'N/A')}</span>
            </div>
            <div class="detail-row">
                <span class="detail-label">GitHub User:</span>
                <span class="detail-value">{payload.get('github_user', 'unknown')}</span>
            </div>
            <div class="detail-row">
                <span class="detail-label">Repository:</span>
                <span class="detail-value">{payload.get('repository', 'unknown')}</span>
            </div>
            <div class="detail-row">
                <span class="detail-label">File Path:</span>
                <span class="detail-value">{payload.get('file_path', 'unknown')}</span>
            </div>
            <div class="detail-row">
                <span class="detail-label">File URL:</span>
                <span class="detail-value"><a href="{payload.get('file_url', '#')}">{payload.get('file_url', '#')}</a></span>
                </div>
                <div class="detail-row">
                    <span class="detail-label">Commit SHA:</span>
                    <span class="detail-value">{payload.get('commit_sha', 'N/A')}</span>
                </div>
                <div class="detail-row">
                    <span class="detail-label">File Hash (SHA-256):</span>
                    <span class="detail-value">{payload.get('file_hash_sha256', 'N/A')}</span>
                </div>
                <div class="detail-row">
                    <span class="detail-label">First Seen:</span>
                    <span class="detail-value">{payload.get('first_seen_at', 'N/A')}</span>
                </div>
                <div class="detail-row">
                    <span class="detail-label">Last Seen:</span>
                    <span class="detail-value">{payload.get('last_seen_at', 'N/A')}</span>
                </div>
                <div class="detail-row">
                    <span class="detail-label">Recommended Action:</span>
                    <span class="detail-value">{payload.get('recommended_action', 'Validate with repo owner')}</span>
                </div>
                <div class="evidence-box">
                    <strong>Evidence (Redacted):</strong><br>
                    {payload.get('evidence_redacted', '***REDACTED***')}
                </div>
                <div class="footer">
                    <p><strong>GitShield Data Leak Monitor</strong> | Security Alert System</p>
                    <p>This is an automated security alert. Do not reply to this email.</p>
                    <p>Time: {utc_now_iso()}</p>
                </div>
            </div>
        </body>
        </html>
        """

        msg = MIMEText(html_content, "html")
        msg["Subject"] = f"🚨 GitShield Alert: {payload.get('severity', '').upper()} - {payload.get('rule_name', 'Unknown')} - {payload.get('github_user', 'unknown')}"
        msg["From"] = from_addr
        msg["To"] = ", ".join(to_addrs)

        return msg

    def _build_alert_text(self, payload: dict[str, Any]) -> str:
        """Build plain text email body for alert."""
        text = f"""🚨 GitShield Alert: {payload.get('severity', '').upper()}
Rule: {payload.get('rule_name', 'Unknown')}
Category: {payload.get('category', 'unknown')}
Severity: {payload.get('severity', 'medium')}
Company User: {payload.get('company_user_id', 'N/A')}
GitHub User: {payload.get('github_user', 'unknown')}
Repository: {payload.get('repository', 'unknown')}
File Path: {payload.get('file_path', 'unknown')}
File URL: {payload.get('file_url', 'N/A')}
Commit SHA: {payload.get('commit_sha', 'N/A')}
File Hash (SHA-256): {payload.get('file_hash_sha256', 'N/A')}
Evidence (Redacted): {payload.get('evidence_redacted', '***REDACTED***')}
Match Count: {payload.get('match_count', 0)}
First Seen: {payload.get('first_seen_at', 'N/A')}
Last Seen: {payload.get('last_seen_at', 'N/A')}
Recommended Action: {payload.get('recommended_action', 'Validate with repo owner')}
Status: New Finding
Source: GitHub Leak Monitor
Time: {utc_now_iso()}
"""
        return text


# Module-level function for external use
def utc_now_iso() -> str:
    """Get current UTC timestamp in ISO format."""
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")