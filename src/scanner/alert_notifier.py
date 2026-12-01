"""
GitShield - Alert Notification System
Sends real-time alerts via email for all data leakage events,
GitHub webhook events, and dark web correlations.
"""

import smtplib
import json
import os
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from email.mime.application import MIMEApplication
from datetime import datetime
from typing import Any, Dict, List
from dataclasses import dataclass
from pathlib import Path


@dataclass
class AlertConfig:
    """Alert configuration settings."""
    smtp_host: str = "smtp.gmail.com"
    smtp_port: int = 587
    smtp_user: str = ""
    smtp_password: str = ""
    from_email: str = ""
    to_email: str = ""
    use_tls: bool = True
    enabled: bool = False


class AlertNotifier:
    """
    Sends real-time email alerts for all GitHub Leak Monitor events.
    Supports SMTP email notifications for all data leakage events.
    """

    def __init__(self, config: AlertConfig = None):
        self.config = config or AlertConfig()
        self.alert_count = 0
        self.last_alert_time = None

    def is_enabled(self) -> bool:
        """Check if alerting is enabled."""
        return self.config.enabled and bool(self.config.smtp_user) and bool(self.config.smtp_password)

    def send_alert(
        self,
        severity: str,
        rule_name: str,
        category: str,
        file_path: str,
        repository: str,
        github_user: str,
        evidence_redacted: str,
        file_hash_sha256: str = "",
        file_url: str = "",
        commit_sha: str = "",
        company_user_id: str = "",
        recommended_action: str = "",
        event_type: str = "data_leakage",
        source: str = "github_scanner",
    ) -> dict:
        """
        Send an alert email for a detected finding.

        Args:
            severity: Severity level (critical, high, medium, low)
            rule_name: Name of the detection rule
            category: Category of the finding (secret, pii, company_confidential, etc.)
            file_path: Path to the file containing the leak
            repository: Repository name
            github_user: GitHub username
            evidence_redacted: Redacted evidence text
            file_hash_sha256: SHA-256 hash of the file
            file_url: URL to the file on GitHub
            commit_sha: Commit SHA
            company_user_id: Company user ID
            recommended_action: Recommended action for IRM
            event_type: Type of event (data_leakage, dark_web, etc.)
            source: Source of the detection

        Returns:
            Dict with send status
        """
        if not self.is_enabled():
            return {"status": "disabled", "error": "Email alerting not configured"}

        try:
            msg = self._build_alert_email(
                severity=severity,
                rule_name=rule_name,
                category=category,
                file_path=file_path,
                repository=repository,
                github_user=github_user,
                evidence_redacted=evidence_redacted,
                file_hash_sha256=file_hash_sha256,
                file_url=file_url,
                commit_sha=commit_sha,
                company_user_id=company_user_id,
                recommended_action=recommended_action,
                event_type=event_type,
                source=source,
            )

            self._send_email(msg)
            self.alert_count += 1
            self.last_alert_time = self._get_timestamp()

            return {
                "status": "sent",
                "channel": "email",
                "target": self.config.to_email,
                "severity": severity,
                "rule_id": rule_name,
                "timestamp": self.last_alert_time,
            }

        except Exception as e:
            return {
                "status": "failed",
                "channel": "email",
                "target": self.config.to_email,
                "error": str(e),
            }

    def send_dark_web_alert(
        self,
        provider: str,
        alert_id: str,
        indicator_type: str,
        indicator_value_redacted: str,
        confidence: str,
        severity: str,
        source: str,
        matched_findings: list = None,
    ) -> dict[str, Any]:
        """
        Send alert for dark web threat intelligence correlation.

        Args:
            provider: Threat intel provider name
            alert_id: Provider alert ID
            indicator_type: Type of indicator (file_hash, domain, email, etc.)
            indicator_value_redacted: Redacted indicator value
            confidence: Confidence level
            severity: Severity level
            source: Source of the alert
            matched_findings: List of correlated GitHub findings

        Returns:
            Dict with send status
        """
        if not self.is_enabled():
            return {"status": "disabled", "error": "Email alerting not configured"}

        try:
            msg = self._build_dark_web_alert_email(
                provider=provider,
                alert_id=alert_id,
                indicator_type=indicator_type,
                indicator_value_redacted=indicator_value_redacted,
                confidence=confidence,
                severity=severity,
                source=source,
                matched_findings=matched_findings,
            )

            self._send_email(msg)
            self.alert_count += 1
            self.last_alert_time = self._get_timestamp()

            return {
                "status": "sent",
                "channel": "email",
                "target": self.config.to_email,
                "severity": severity,
                "rule_id": f"dark_web_{provider}_{alert_id}",
                "timestamp": self.last_alert_time,
            }

        except Exception as e:
            return {
                "status": "failed",
                "channel": "email",
                "target": self.config.to_email,
                "error": str(e),
            }

    def _build_alert_email(
        self,
        severity: str,
        rule_name: str,
        category: str,
        file_path: str,
        repository: str,
        github_user: str,
        evidence_redacted: str,
        file_hash_sha256: str = "",
        file_url: str = "",
        commit_sha: str = "",
        company_user_id: str = "",
        recommended_action: str = "",
        event_type: str = "data_leakage",
        source: str = "github_scanner",
    ) -> MIMEText:
        """Build HTML email alert for a finding."""
        severity_colors = {
            "critical": "#ff0000",
            "high": "#ff8c00",
            "medium": "#ffa500",
            "low": "#00ff00",
        }
        severity_color = severity_colors.get(severity.lower(), "#808080")

        html_content = f"""
        <!DOCTYPE html>
        <html>
        <head>
            <meta charset="utf-8">
            <style>
                body {{ font-family: Arial, sans-serif; margin: 0; padding: 20px; background-color: #f5f5f5; }}
                .container {{ max-width: 800px; margin: 0 auto; background-color: white; padding: 20px; border-radius: 8px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); }}
                .header {{ background-color: {severity_color}; color: white; padding: 20px; border-radius: 8px 8px 0 0; }}
                .header h1 {{ margin: 0; font-size: 24px; }}
                .content {{ padding: 20px; }}
                .detail-row {{ display: flex; margin-bottom: 8px; }}
                .detail-label {{ font-weight: bold; width: 200px; color: #64748b; }}
                .detail-value {{ flex: 1; word-wrap: break-word; }}
                .evidence-box {{
                    background-color: #f8f9fa;
                    border-left: 4px solid {severity_color};
                    padding: 15px;
                    margin: 16px 0;
                    font-family: monospace;
                    font-size: 13px;
                    color: #333;
                    word-wrap: break-word;
                }}
                .footer {{ margin-top: 24px; padding-top: 16px; border-top: 1px solid #e2e8f0; color: #64748b; font-size: 13px; }}
            </style>
        </head>
        <body>
            <div class="container">
                <div class="header">
                    <h1>🚨 GitShield Alert: {severity.upper()}</h1>
                </div>
                <div class="content">
                    <div class="detail-row">
                        <span class="detail-label">Finding ID:</span>
                        <span class="detail-value">{f"SH-{rule_name.replace(' ', '-')[:20]}"}</span>
                    </div>
                    <div class="detail-row">
                        <span class="detail-label">Severity:</span>
                        <span class="detail-value" style="color: {severity_color}; font-weight: bold;">{severity.upper()}</span>
                    </div>
                    <div class="detail-row">
                        <span class="detail-label">Rule:</span>
                        <span class="detail-value">{rule_name}</span>
                    </div>
                    <div class="detail-row">
                        <span class="detail-label">Category:</span>
                        <span class="detail-value">{category}</span>
                    </div>
                    <div class="detail-row">
                        <span class="detail-label">Company User:</span>
                        <span class="detail-value">{company_user_id}</span>
                    </div>
                    <div class="detail-row">
                        <span class="detail-label">GitHub User:</span>
                        <span class="detail-value">{github_user}</span>
                    </div>
                    <div class="detail-row">
                        <span class="detail-label">Repository:</span>
                        <span class="detail-value">{repository}</span>
                    </div>
                    <div class="detail-row">
                        <span class="detail-label">File Path:</span>
                        <span class="detail-value">{file_path}</span>
                    </div>
                    <div class="detail-row">
                        <span class="detail-label">File URL:</span>
                        <span class="detail-value">{file_url}</span>
                    </div>
                    <div class="detail-row">
                        <span class="detail-label">Commit SHA:</span>
                        <span class="detail-value">{commit_sha}</span>
                    </div>
                    <div class="detail-row">
                        <span class="detail-label">File Hash (SHA-256):</span>
                        <span class="detail-value">{file_hash_sha256}</span>
                    </div>
                    <div class="detail-row">
                        <span class="detail-label">First Seen:</span>
                        <span class="detail-value">{self.last_alert_time or 'Just now'}</span>
                    </div>
                    <div style="margin-top: 20px;">
                        <div class="evidence-redacted">
                            <strong>Evidence (Redacted):</strong><br>
                            <code>{evidence_redacted}</code>
                        </div>
                    </div>
                    <div class="detail-row">
                        <span class="detail-label">Recommended Action:</span>
                        <span class="detail-value">{recommended_action}</span>
                    </div>
                </div>
                <div class="footer">
                    <p><strong>GitShield Data Leak Monitor</strong> | Security Alert System</p>
                    <p>This is an automated security alert. Do not reply to this email.</p>
                </div>
            </div>
        </body>
        </html>
        """

        msg = MIMEText(html_content, "html")
        msg["Subject"] = f"🚨 GitShield Alert: {severity.upper()} - {rule_name} - {github_user}"
        msg["From"] = self.config.from_email or self.config.smtp_user
        msg["To"] = self.config.target_email
        msg["X-GitShield-Severity"] = severity
        msg["X-GitShield-Rule"] = rule_name
        msg["X-GitShield-Category"] = category

        return msg

    def _build_dark_web_alert_email(
        self,
        provider: str,
        alert_id: str,
        indicator_type: str,
        indicator_value_redacted: str,
        confidence: str,
        severity: str,
        source: str,
        matched_findings: list = None,
    ) -> MIMEText:
        """Build dark web alert email."""
        matched_count = len(matched_findings) if matched_findings else 0

        html_content = f"""
        <!DOCTYPE html>
        <html>
        <head>
            <meta charset="utf-8">
            <style>
                body {{ font-family: Arial, sans-serif; margin: 0; padding: 20px; background-color: #f5f5f5; }}
                .container {{ max-width: 800px; margin: 0 auto; background-color: white; padding: 20px; border-radius: 8px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); }}
                .header {{ background-color: #dc2626; color: white; padding: 20px; border-radius: 8px 8px 0 0; }}
                .header h1 {{ margin: 0; font-size: 24px; }}
                .content {{ padding: 20px; }}
                .detail-row {{ display: flex; margin-bottom: 8px; }}
                .detail-label {{ font-weight: bold; width: 200px; color: #64748b; }}
                .detail-value {{ flex: 1; word-wrap: break-word; }}
                .evidence-box {{
                    background-color: #fef2f2;
                    border-left: 4px solid #dc2626;
                    padding: 15px;
                    margin: 16px 0;
                    font-family: monospace;
                    font-size: 13px;
                    color: #991b1b;
                    word-wrap: break-word;
                }}
                .footer {{ margin-top: 24px; padding-top: 16px; border-top: 1px solid #e2e8f0; color: #64748b; font-size: 13px; }}
            </style>
        </head>
        <body>
            <div class="container">
                <div class="header">
                    <h1>🚨 Dark Web Alert: {severity.upper()}</h1>
                </div>
                <div class="content">
                    <div class="detail-row">
                        <span class="detail-label">Provider:</span>
                        <span class="detail-value">{provider}</span>
                    </div>
                    <div class="detail-row">
                        <span class="detail-label">Alert ID:</span>
                        <span class="detail-value">{alert_id}</span>
                    </div>
                    <div class="detail-row">
                        <span class="detail-label">Indicator Type:</span>
                        <span class="detail-value">{indicator_type}</span>
                    </div>
                    <div class="detail-row">
                        <span class="detail-label">Indicator Value (Redacted):</span>
                        <span class="detail-value">{indicator_value_redacted}</span>
                    </div>
                    <div class="detail-row">
                        <span class="detail-label">Confidence:</span>
                        <span class="detail-value">{confidence}</span>
                    </div>
                    <div class="detail-row">
                        <span class="detail-label">Source:</span>
                        <span class="detail-value">{source}</span>
                    </div>
                    <div class="detail-row">
                        <span class="detail-label">Severity:</span>
                        <span class="detail-value" style="color: {severity_colors.get(severity.lower(), '#808080')}; font-weight: bold;">{severity.upper()}</span>
                    </div>
                    {f'<div class="detail-row"><span class="detail-label">Correlated Findings:</span><span class="detail-value">{matched_count} finding(s) found</span></div>' if matched_findings else ''}
                    {f'''
                    <div class="detail-row">
                        <span class="detail-label">Correlated Findings:</span>
                        <ul>
                            {"".join(f"<li>{f.get('file_path', 'Unknown')} - {f.get('rule_name', 'Unknown')}</li>" for f in matched_findings[:10])}
                        </ul>
                    </div>
                    ''' if matched_findings and len(matched_findings) > 0 else ""}
                </div>
                <div class="footer">
                    <p><strong>GitShield Dark Web Monitor</strong> | Security Alert System</p>
                    <p>This is an automated security alert. Do not reply to this email.</p>
                </div>
            </div>
        </body>
        </html>
        """

        msg = MIMEText(html_content, "html")
        msg["Subject"] = f"🚨 GitShield Dark Web Alert: {severity.upper()} - {provider}"
        msg["From"] = self.config.from_email or self.config.smtp_user
        msg["To"] = self.config.target_email
        msg["X-GitShield-Severity"] = severity
        msg["X-GitShield-Rule"] = f"dark_web_{provider}_{alert_id}"
        msg["X-GitShield-Category"] = indicator_type

        return msg

    def _send_email(self, msg: MIMEText):
        """Send email via SMTP."""
        import smtplib

        with smtplib.SMTP(self.config.smtp_host, self.config.smtp_port) as server:
            if self.config.use_tls:
                server.starttls()
            server.login(self.config.smtp_user, self.config.smtp_password)
            server.send_message(msg)

    @staticmethod
    def _get_timestamp() -> str:
        from datetime import datetime, timezone

        return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")