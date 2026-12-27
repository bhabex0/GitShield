"""Alert notification routing (Slack, Teams, Email, Twilio SMS)."""
from __future__ import annotations

import base64
import json
import logging
import smtplib
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from email.mime.text import MIMEText
from typing import Any

logger = logging.getLogger("git_shield.notifications")


def format_alert_message(alert: dict[str, Any], event: dict[str, Any] | None = None) -> str:
    lines = [f"[{alert.get('severity')}] {alert.get('rule_detail')}"]
    if event:
        actor = (event.get("actor") or {}).get("login", "?")
        repo = (event.get("repo") or {}).get("full_name", "?")
        ref = (event.get("ref") or "").replace("refs/heads/", "") or "-"
        lines.extend(
            [
                f"Repository: {repo}",
                f"Actor: @{actor}",
                f"Branch: {ref}",
                f"Commit: {(event.get('commit_sha') or '')[:7] or '-'}",
                f"IP: {event.get('ip_address') or '-'}",
            ]
        )
    lines.append(f"Time: {alert.get('created_at')}")
    lines.append(f"Alert ID: {alert.get('id')}")
    return "\n".join(lines)


def _post_json(url: str, payload: dict[str, Any], timeout: float = 5.0) -> tuple[bool, str]:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            if 200 <= resp.status < 300:
                return True, "ok"
            return False, f"HTTP {resp.status}"
    except urllib.error.HTTPError as exc:
        return False, f"HTTP {exc.code}"
    except Exception as exc:  # noqa: BLE001
        return False, str(exc)


def _send_email(config: dict[str, Any], subject: str, body: str) -> tuple[bool, str]:
    host = config.get("email_smtp") or ""
    user = config.get("email_user") or ""
    password = config.get("email_pass") or ""
    recipients = config.get("email_to") or []
    if not host or not recipients:
        return False, "not configured"
    try:
        msg = MIMEText(body, "plain", "utf-8")
        msg["Subject"] = subject
        msg["From"] = user or "git-shield@localhost"
        msg["To"] = ", ".join(recipients)
        port = int(config.get("email_port") or 587)
        if port == 465:
            with smtplib.SMTP_SSL(host, port, timeout=5) as smtp:
                if user and password:
                    smtp.login(user, password)
                smtp.send_message(msg)
        else:
            with smtplib.SMTP(host, port, timeout=5) as smtp:
                try:
                    smtp.starttls()
                except smtplib.SMTPException:
                    pass
                if user and password:
                    smtp.login(user, password)
                smtp.send_message(msg)
        return True, "sent"
    except Exception as exc:  # noqa: BLE001
        return False, str(exc)


def _send_sms(config: dict[str, Any], body: str) -> tuple[bool, str]:
    sid = config.get("twilio_sid") or ""
    token = config.get("twilio_token") or ""
    sender = config.get("twilio_from") or ""
    recipients = config.get("twilio_to") or []
    if not all([sid, token, sender, recipients]):
        return False, "not configured"
    url = f"https://api.twilio.com/2010-04-01/Accounts/{sid}/Messages.json"
    auth = base64.b64encode(f"{sid}:{token}".encode()).decode()
    ok_all = True
    detail = "sent"
    for to in recipients:
        data = urllib.parse.urlencode({"From": sender, "To": to, "Body": body[:160]}).encode()
        req = urllib.request.Request(url, data=data, method="POST")
        req.add_header("Authorization", f"Basic {auth}")
        req.add_header("Content-Type", "application/x-www-form-urlencoded")
        try:
            with urllib.request.urlopen(req, timeout=6) as resp:
                if not (200 <= resp.status < 300):
                    ok_all = False
                    detail = f"HTTP {resp.status}"
        except Exception as exc:  # noqa: BLE001
            ok_all = False
            detail = str(exc)
    return ok_all, detail


def in_quiet_hours(config: dict[str, Any], now: datetime | None = None) -> bool:
    now = now or datetime.now(timezone.utc)
    start = int(config.get("quiet_start") or 0)
    end = int(config.get("quiet_end") or 0)
    hour = now.hour
    if start == end:
        return False
    if start < end:
        return start <= hour < end
    return hour >= start or hour < end


def dispatch_alert(config: dict[str, Any], alert: dict[str, Any], event: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    """Route an alert to configured channels based on severity. Returns results."""
    severity = alert.get("severity") or "LOW"
    message = format_alert_message(alert, event)
    results: list[dict[str, Any]] = []
    if severity == "LOW":
        logger.info("LOW alert: %s", alert.get("rule_detail"))
        return results

    slack = config.get("slack_webhook") or ""
    teams = config.get("teams_webhook") or ""

    if slack:
        ok, detail = _post_json(slack, {"text": message})
        results.append({"channel": "slack", "ok": ok, "detail": detail})
    if severity in ("HIGH", "CRIT") and teams:
        ok, detail = _post_json(teams, {"text": message})
        results.append({"channel": "teams", "ok": ok, "detail": detail})
    if severity in ("HIGH", "CRIT") and (config.get("email_smtp") or ""):
        ok, detail = _send_email(config, f"[{severity}] git-shield alert", message)
        results.append({"channel": "email", "ok": ok, "detail": detail})
    if (config.get("twilio_sid") or "") and not in_quiet_hours(config):
        ok, detail = _send_sms(config, message)
        results.append({"channel": "sms", "ok": ok, "detail": detail})
    return results


def test_channel(config: dict[str, Any], kind: str) -> tuple[bool, str]:
    """Test a single integration without mutating config."""
    kind = (kind or "").lower()
    if kind == "slack":
        url = config.get("slack_webhook") or ""
        if not url:
            return False, "Slack webhook URL is not configured"
        return _post_json(url, {"text": "[git-shield] Test notification — Slack integration works."})
    if kind == "teams":
        url = config.get("teams_webhook") or ""
        if not url:
            return False, "Microsoft Teams webhook URL is not configured"
        return _post_json(url, {"text": "[git-shield] Test notification — Teams integration works."})
    if kind == "email":
        if not (config.get("email_smtp") or "") or not (config.get("email_to") or []):
            return False, "SMTP host and recipients must be configured"
        return _send_email(config, "[git-shield] Test notification", "Email integration test from git-shield.")
    if kind == "sms":
        if not all([config.get("twilio_sid"), config.get("twilio_token"), config.get("twilio_from"), config.get("twilio_to")]):
            return False, "Twilio SID, token, from and to numbers must be configured"
        return _send_sms(config, "[git-shield] Test SMS notification.")
    if kind == "ipinfo":
        if not (config.get("ipinfo_token") or ""):
            return False, "IPInfo token is not configured"
        url = f"https://ipinfo.io/8.8.8.8/json?token={urllib.parse.quote(str(config['ipinfo_token']))}"
        try:
            with urllib.request.urlopen(url, timeout=5) as resp:
                return (200 <= resp.status < 300), "ok" if 200 <= resp.status < 300 else f"HTTP {resp.status}"
        except Exception as exc:  # noqa: BLE001
            return False, str(exc)
    if kind == "ai_autopilot":
        ai = config.get("ai_autopilot") or {}
        if not isinstance(ai, dict) or "confidence_threshold" not in ai:
            return False, "AI Autopilot configuration is invalid"
        state = "enabled" if ai.get("enabled") else "disabled"
        return True, f"AI Autopilot config valid ({state}, confidence {ai.get('confidence_threshold')}%)"
    if kind == "all":
        configured = []
        if config.get("slack_webhook"):
            configured.append("slack")
        if config.get("teams_webhook"):
            configured.append("teams")
        if config.get("email_smtp"):
            configured.append("email")
        if config.get("twilio_sid"):
            configured.append("sms")
        return True, f"Configuration loaded; configured channels: {', '.join(configured) or 'none'}"
    return False, f"Unknown test type: {kind}"
