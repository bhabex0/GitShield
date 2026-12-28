"""
GitShield Alert Notifier - Multi-channel alerting system
Sends alerts via Email, Slack, Teams, Webhooks for all data leakage events.
"""

import os
import smtplib
import ssl
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from datetime import datetime, timezone
from typing import Any

import requests

from .alert_suppressor import AlertSuppressor, fingerprint_for


class Notifier:
    """GitShield Alert Notifier - Sends alerts via email, Slack, Teams, webhooks.

    When an :class:`AlertSuppressor` is supplied, every channel is gated by
    fingerprint deduplication, severity thresholds, per-channel rate limits,
    a circuit breaker and quiet-hours rules.  This keeps high-volume
    repositories from flooding the incident channel while still guaranteeing
    that critical leaks get through.
    """

    def __init__(self, config: dict[str, Any] | None = None,
                 suppressor: AlertSuppressor | None = None):
        self.config = config or {}
        self.alerting = self.config.get("alerting", {})
        self.suppressor = suppressor

    def _get_enabled_channels(self) -> list[str]:
        channels = self.alerting.get("channels", {})
        enabled = []
        for name, cfg in channels.items():
            if isinstance(cfg, dict) and cfg.get("enabled"):
                enabled.append(name)
        return enabled

    @property
    def enabled(self) -> bool:
        return bool(self.alerting.get("enabled", False))

    def is_enabled(self) -> bool:
        return bool(self.alerting.get("enabled", False))

    def min_severity(self) -> str:
        return str(self.alerting.get("min_severity", "medium")).lower()

    def _get_email_recipients(self) -> list[str]:
        # 2026-12-28: explicit env recipients (IRM_EMAIL_TO / ALERT_EMAILS)
        # take PRECEDENCE over the config list, and obvious placeholder
        # addresses (*.example / example.com) are never real alert targets -
        # a stale config.example.yaml recipient must not silently receive
        # (or bounce) production alerts.
        env_addrs: list[str] = []
        for env_name in ("IRM_EMAIL_TO", "ALERT_EMAILS"):
            env_to = os.getenv(env_name, "")
            if env_to:
                for email in env_to.split(","):
                    email = email.strip()
                    if email and email not in env_addrs:
                        env_addrs.append(email)
        if env_addrs:
            return env_addrs
        config_email = (self.alerting.get("channels", {}).get("email", {}) or {})
        to_addrs: list[str] = []
        for email in (config_email.get("to") or []):
            email = str(email).strip()
            low = email.lower()
            if not email or low.endswith(".example") or "@example.com" in low:
                continue  # placeholder from an example config - skip
            if email not in to_addrs:
                to_addrs.append(email)
        return to_addrs

    def _get_webhook_url(self, channel_name: str) -> str:
        channels = self.alerting.get("channels", {})
        channel_cfg = channels.get(channel_name, {})
        webhook_env = channel_cfg.get("webhook_env", "")
        if webhook_env:
            return os.getenv(webhook_env, "")
        # common fallback env names
        defaults = {
            "slack": "SLACK_WEBHOOK_URL",
            "teams": "TEAMS_WEBHOOK_URL",
            "webhook": "WEBHOOK_URL",
        }
        return os.getenv(defaults.get(channel_name, ""), "")

    def send(self, payload: dict[str, Any]) -> list[dict[str, Any]]:
        """Dispatch an alert to every enabled channel, honouring suppression rules."""
        results: list[dict[str, Any]] = []
        channels = self.alerting.get("channels", {})
        fingerprint = fingerprint_for(payload)
        severity = str(payload.get("severity", "medium")).lower()

        planned: list[tuple[str, str]] = []  # (channel, kind)

        email_cfg = channels.get("email", {}) or {}
        if email_cfg.get("enabled") or os.getenv("EMAIL_ENABLED", "").lower() == "true":
            planned.append(("email", "email"))

        slack_cfg = channels.get("slack", {}) or {}
        if slack_cfg.get("enabled"):
            planned.append(("slack", "webhook"))

        teams_cfg = channels.get("teams", {}) or {}
        if teams_cfg.get("enabled"):
            planned.append(("teams", "webhook"))

        generic_cfg = channels.get("webhook", {}) or {}
        if generic_cfg.get("enabled"):
            planned.append(("webhook", "webhook"))

        for channel, kind in planned:
            decision = self._check_suppression(fingerprint, severity, channel)
            if decision is not None and not decision.allowed:
                results.append({
                    "channel": channel,
                    "target": "suppressed",
                    "status": "suppressed",
                    "error": None,
                    "suppression_reason": decision.reason,
                    "retry_after_seconds": decision.retry_after_seconds,
                })
                continue

            if kind == "email":
                result = self._send_email(payload)
            else:
                result = self._send_webhook(payload, channel, self._get_webhook_url(channel))

            self._record_suppression(fingerprint, severity, channel, result)
            results.append(result)

        if not results:
            print(
                f"[ALERT:{
                    str(
                        payload.get(
                            'severity',
                            '')).upper()}] {
                    payload.get('rule_name')} user={
                        payload.get('github_user')} repo={
                            payload.get('repository')} file={
                                payload.get('file_path')}")
            results.append({"channel": "console", "target": "stdout",
                           "status": "sent", "error": None})
        return results

    # ---------------------------------------------------------- suppression

    def _check_suppression(self, fingerprint: str, severity: str, channel: str):
        """Return the suppression decision, or ``None`` when not suppressed."""
        if self.suppressor is None:
            return None
        try:
            return self.suppressor.check(
                fingerprint=fingerprint,
                severity=severity,
                channel=channel,
            )
        except Exception:
            return None

    def _record_suppression(self, fingerprint: str, severity: str,
                            channel: str, result: dict[str, Any]) -> None:
        if self.suppressor is None:
            return
        try:
            ok = result.get("status") == "sent"
            if ok:
                self.suppressor.record_sent(fingerprint, severity, channel, "sent")
            self.suppressor.record_result(channel, ok, result.get("error"))
        except Exception:
            pass

    def _build_alert_text(self, payload: dict[str, Any]) -> str:
        return f"""GitShield Alert: {str(payload.get('severity', '')).upper()}
Rule: {payload.get('rule_name', 'Unknown')}
Category: {payload.get('category', 'unknown')}
User: {payload.get('github_user', payload.get('company_user_id', 'unknown'))}
Repository: {payload.get('repository', 'unknown')}
File/Event: {payload.get('file_path', 'unknown')}
URL: {payload.get('file_url', 'N/A')}
Evidence (redacted): {payload.get('evidence_redacted', '***REDACTED***')}
Recommended Action: {payload.get('recommended_action', 'Review and remediate')}
Time: {utc_now_iso()}
"""

    def _build_email_html(self, payload: dict[str, Any]) -> str:
        sev = str(payload.get('severity', 'medium')).lower()
        color = {"critical": "#dc2626", "high": "#f97316",
                 "medium": "#f59e0b", "low": "#84cc16"}.get(sev, "#6b7280")
        rows = [
            ("Severity", str(payload.get('severity', '')).upper()),
            ("Rule", payload.get('rule_name', 'Unknown')),
            ("Category", payload.get('category', 'unknown')),
            ("Company User", payload.get('company_user_id', 'N/A')),
            ("GitHub User", payload.get('github_user', 'unknown')),
            ("Repository", payload.get('repository', 'unknown')),
            ("File/Event", payload.get('file_path', 'unknown')),
            ("URL", payload.get('file_url', 'N/A')),
            ("Recommended Action", payload.get('recommended_action', 'Review and remediate')),
            ("Time", utc_now_iso()),
        ]
        row_html = ''.join(
            [f"<tr><td style='padding:6px 8px;border:1px solid #e5e7eb;font-weight:600'>{k}</td><td style='padding:6px 8px;border:1px solid #e5e7eb'>{v}</td></tr>" for k, v in rows])
        return f"""<html><body style='font-family:Segoe UI,Arial,sans-serif'>
<div style='max-width:760px;margin:0 auto;border:1px solid #e5e7eb;border-radius:8px;overflow:hidden'>
  <div style='background:{color};color:#fff;padding:14px 16px'><h2 style='margin:0;font-size:18px'>GitShield Alert: {str(payload.get('severity', '')).upper()}</h2><div style='font-size:12px'>{payload.get('rule_name', 'Unknown')}</div></div>
  <div style='padding:14px 16px'>
    <table style='border-collapse:collapse;width:100%;font-size:12px'>{row_html}</table>
    <div style='margin-top:12px;padding:10px;border-left:4px solid {color};background:#fff7ed;font-size:12px'><b>Evidence (redacted):</b><br>{payload.get('evidence_redacted', '***REDACTED***')}</div>
  </div>
</div></body></html>"""

    def _send_email(self, payload: dict[str, Any]) -> dict[str, Any]:
        host = os.getenv("SMTP_HOST", "")
        port = int(os.getenv("SMTP_PORT", "587"))
        user = os.getenv("SMTP_USER", "")
        password = os.getenv("SMTP_PASSWORD", "")
        from_addr = os.getenv("SMTP_FROM", self.config.get(
            "alerting", {}).get("from", "leak-monitor@company.example"))
        to_addrs = self._get_email_recipients()
        if not host or not to_addrs:
            return {
                "channel": "email",
                "target": ",".join(to_addrs),
                "status": "failed",
                "error": "SMTP_HOST or recipient not configured"}
        try:
            msg = MIMEMultipart("alternative")
            msg["Subject"] = f"GitShield Alert: {str(payload.get('severity',
                                                                 '')).upper()} - {payload.get('rule_name',
                                                                                              'Unknown')} - {payload.get('github_user',
                                                                                                                         'unknown')}"
            msg["From"] = from_addr
            msg["To"] = ", ".join(to_addrs)
            msg.attach(MIMEText(self._build_alert_text(payload), "plain"))
            msg.attach(MIMEText(self._build_email_html(payload), "html"))
            # 2026-12-28: implicit TLS (SMTPS) for port 465 - some networks
            # drop the 587 STARTTLS upgrade mid-handshake; 465 negotiates
            # TLS from the first byte. 587 keeps the classic STARTTLS path.
            if port == 465:
                with smtplib.SMTP_SSL(host, port, timeout=20,
                                      context=ssl.create_default_context()) as smtp:
                    if user:
                        smtp.login(user, password)
                    smtp.send_message(msg)
            else:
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
                "recipients": to_addrs}
        except Exception as e:
            return {
                "channel": "email",
                "target": ", ".join(to_addrs),
                "status": "failed",
                "error": str(e)}

    def _send_webhook(self, payload: dict[str, Any], channel: str, url: str) -> dict[str, Any]:
        if not url:
            return {"channel": channel, "target": "webhook", "status": "failed",
                    "error": f"{channel.upper()} webhook URL not configured"}
        try:
            if channel == "slack":
                body = {
                    "text": f"*GitShield Alert ({
                        str(
                            payload.get(
                                'severity', '')).upper()})*\n*Rule:* {
                        payload.get('rule_name')}\n*User:* {
                        payload.get('github_user')}\n*Repo:* {
                            payload.get('repository')}\n*Event/File:* {
                                payload.get('file_path')}\n*Action:* {
                                    payload.get('recommended_action')}\n*URL:* {
                                        payload.get('file_url')}"}
            elif channel == "teams":
                text = self._build_alert_text(payload)
                body = {
                    "@type": "MessageCard",
                    "@context": "http://schema.org/extensions",
                    "summary": f"GitShield Alert: {payload.get('rule_name')}",
                    "themeColor": "D83B01" if str(payload.get('severity', '')).lower() in {"high", "critical"} else "FFAA00",
                    "title": f"GitShield Alert ({str(payload.get('severity', '')).upper()})",
                    "text": text.replace('\n', '<br>')
                }
            else:
                body = {"source": "gitshield", "payload": payload, "timestamp": utc_now_iso()}
            resp = requests.post(url, json=body, timeout=10)
            return {"channel": channel,
                    "target": "webhook",
                    "status": "sent" if resp.ok else "failed",
                    "http_status": resp.status_code,
                    "error": None if resp.ok else resp.text[:300]}
        except Exception as e:
            return {"channel": channel, "target": "webhook", "status": "failed", "error": str(e)}


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
