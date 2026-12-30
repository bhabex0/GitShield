"""
GitShield Alert Notifier - Multi-channel alerting system
Sends alerts via Email, Slack, Teams, Webhooks for all data leakage events.
"""

import json
import os
import smtplib
import ssl
import threading
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import requests

from .alert_suppressor import AlertSuppressor, fingerprint_for


# ---------------------------------------------------------------------------
# Email daily-quota guard (2026-12-30): protects the ~500/day provider cap
# (Gmail). The state file is shared by every process that sends mail (scan
# worker + dashboard), keyed per UTC day:
#   * past the SOFT limit (default 400): a warning is logged, sending
#     continues as usual;
#   * past the HARD limit (default 450): non-critical alerts are QUEUED to a
#     digest instead of sent; critical alerts are never queued;
#   * at the next UTC day rollover the queue is flushed as ONE digest email.
#     A failed flush KEEPS the queue for the next attempt - queued alerts are
#     never silently dropped. Corrupt/unreadable state starts fresh (honest
#     zero, never a fake count). Env: EMAIL_DAILY_SOFT_LIMIT /
#     EMAIL_DAILY_HARD_LIMIT / DATA_DIR.
# ---------------------------------------------------------------------------

_EMAIL_STATE_LOCK = threading.Lock()


def _email_state_path() -> Path:
    return Path(os.getenv("DATA_DIR", "./data")) / "email_usage.json"


def _utc_day() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")


def email_soft_limit() -> int:
    try:
        return max(1, int(os.getenv("EMAIL_DAILY_SOFT_LIMIT", "400")))
    except ValueError:
        return 400


def email_hard_limit() -> int:
    try:
        hard = max(1, int(os.getenv("EMAIL_DAILY_HARD_LIMIT", "450")))
    except ValueError:
        hard = 450
    return max(hard, email_soft_limit())


def _load_email_state() -> dict:
    state = {"date": _utc_day(), "sent": 0, "digest_queue": []}
    try:
        path = _email_state_path()
        if path.exists():
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                state["date"] = str(data.get("date") or state["date"])
                state["sent"] = int(data.get("sent") or 0)
                q = data.get("digest_queue")
                state["digest_queue"] = (
                    [x for x in q if isinstance(x, dict)]
                    if isinstance(q, list) else [])
    except (OSError, ValueError, TypeError):
        pass  # unreadable/corrupt -> honest fresh start, never a fake count
    return state


def _save_email_state(state: dict) -> None:
    try:
        path = _email_state_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(path.name + ".tmp")
        tmp.write_text(json.dumps(state, ensure_ascii=False), encoding="utf-8")
        os.replace(tmp, path)  # atomic-ish replace
    except OSError as exc:
        print(f"[email-quota] could not persist usage state: {exc}")


def email_usage_snapshot() -> dict:
    """Read-only daily-quota view for the dashboard status endpoint."""
    state = _load_email_state()
    soft, hard = email_soft_limit(), email_hard_limit()
    return {
        "date_utc": state["date"],
        "sent_today": state["sent"],
        "soft_limit": soft,
        "hard_limit": hard,
        "remaining_to_hard": max(0, hard - state["sent"]),
        "digest_queue": len(state["digest_queue"]),
        "note": ("Guards Gmail's ~500/day limit: past the soft limit a warning "
                 "is logged; past the hard limit non-critical alerts are queued "
                 "and flushed as ONE digest email the next UTC day. Critical "
                 "alerts are never queued. Per-UTC-day counter shared by the "
                 "scanner and dashboard processes."),
    }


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
        # ---- email daily-quota guard (2026-12-30): provider cap protection
        severity = str(payload.get("severity", "medium")).lower()
        stale_queue: list = []
        over_soft = False
        with _EMAIL_STATE_LOCK:
            state = _load_email_state()
            today = _utc_day()
            if state["date"] != today:
                # UTC day rolled over: reset the counter; yesterday's queued
                # non-critical alerts are flushed as ONE digest below.
                stale_queue = list(state.get("digest_queue") or [])
                state = {"date": today, "sent": 0, "digest_queue": []}
                _save_email_state(state)
            if state["sent"] >= email_hard_limit() and severity != "critical":
                state.setdefault("digest_queue", []).append({
                    "queued_at": utc_now_iso(),
                    "severity": severity,
                    "rule_name": str(payload.get("rule_name", "Unknown")),
                    "repository": str(payload.get("repository", "")),
                    "github_user": str(payload.get("github_user", "")),
                    "file_path": str(payload.get("file_path", "")),
                })
                state["digest_queue"] = state["digest_queue"][-500:]
                _save_email_state(state)
                return {
                    "channel": "email",
                    "target": "",
                    "status": "queued_digest",
                    "error": None,
                    "note": (f"daily email limit reached "
                             f"({email_hard_limit()}); queued for the next-day "
                             f"digest - critical alerts are never queued"),
                }
            over_soft = state["sent"] >= email_soft_limit()

        if stale_queue:
            self._flush_digest(stale_queue)
        if over_soft:
            print(f"[email-quota] WARNING: approaching the daily email limit "
                  f"(soft {email_soft_limit()}, hard {email_hard_limit()})")

        to_addrs = self._get_email_recipients()
        host = os.getenv("SMTP_HOST", "")
        if not host or not to_addrs:
            return {
                "channel": "email",
                "target": ",".join(to_addrs),
                "status": "failed",
                "error": "SMTP_HOST or recipient not configured"}
        try:
            msg = MIMEMultipart("alternative")
            msg["Subject"] = f"GitShield Alert: {str(payload.get('severity', '')).upper()} - {payload.get('rule_name', 'Unknown')} - {payload.get('github_user', 'unknown')}"
            msg["From"] = os.getenv("SMTP_FROM", self.config.get(
                "alerting", {}).get("from", "leak-monitor@company.example"))
            msg["To"] = ", ".join(to_addrs)
            msg.attach(MIMEText(self._build_alert_text(payload), "plain"))
            msg.attach(MIMEText(self._build_email_html(payload), "html"))
            self._smtp_send_message(msg)
            self._record_email_sent()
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

    def _smtp_send_message(self, msg) -> None:
        """Deliver one message via SMTP. 2026-12-28: implicit TLS (SMTPS) for
        port 465 - some networks drop the 587 STARTTLS upgrade mid-handshake;
        465 negotiates TLS from the first byte. 587 keeps the classic
        STARTTLS path."""
        host = os.getenv("SMTP_HOST", "")
        port = int(os.getenv("SMTP_PORT", "587"))
        user = os.getenv("SMTP_USER", "")
        password = os.getenv("SMTP_PASSWORD", "")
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

    def _record_email_sent(self, count: int = 1) -> None:
        with _EMAIL_STATE_LOCK:
            state = _load_email_state()
            today = _utc_day()
            if state["date"] != today:  # rolled over mid-send; re-base
                state = {"date": today, "sent": 0,
                         "digest_queue": state.get("digest_queue") or []}
            state["sent"] = int(state.get("sent") or 0) + count
            _save_email_state(state)

    def _flush_digest(self, queue: list) -> None:
        """Send a previous day's queued non-critical alerts as ONE digest
        email. On any failure the queue is kept (appended back) for the next
        attempt - queued alerts are never silently dropped."""
        if not queue:
            return
        lines = [
            f"- [{str(q.get('severity', '?')).upper()}] "
            f"{q.get('rule_name', 'Unknown')} | "
            f"repo={q.get('repository') or 'n/a'} | "
            f"user={q.get('github_user') or 'n/a'} | "
            f"file={q.get('file_path') or 'n/a'} | queued {q.get('queued_at', '?')}"
            for q in queue[:500]
        ]
        body = (f"GitShield daily digest - {len(queue)} non-critical alert(s) "
                f"were queued while the daily email limit was reached:\n\n"
                + "\n".join(lines)
                + "\n\nCritical alerts were delivered immediately as always.")
        to_addrs = self._get_email_recipients()
        if not os.getenv("SMTP_HOST", "") or not to_addrs:
            self._keep_digest_queue(queue)
            print("[email-quota] digest flush skipped (SMTP not configured); "
                  "queue kept")
            return
        msg = MIMEText(body, "plain")
        msg["Subject"] = f"GitShield Digest: {len(queue)} queued alert(s)"
        msg["From"] = os.getenv("SMTP_FROM", self.config.get(
            "alerting", {}).get("from", "leak-monitor@company.example"))
        msg["To"] = ", ".join(to_addrs)
        try:
            self._smtp_send_message(msg)
            self._record_email_sent()
            print(f"[email-quota] digest flush OK: {len(queue)} queued alert(s)")
        except Exception as exc:
            self._keep_digest_queue(queue)
            print(f"[email-quota] digest flush failed (queue kept): {exc}")

    @staticmethod
    def _keep_digest_queue(queue: list) -> None:
        with _EMAIL_STATE_LOCK:
            state = _load_email_state()
            merged = list(state.get("digest_queue") or []) + list(queue)
            state["digest_queue"] = merged[-500:]
            _save_email_state(state)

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
