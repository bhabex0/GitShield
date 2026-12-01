import json
import os
import smtplib
from email.message import EmailMessage
from typing import Any

import requests


class Notifier:
    def __init__(self, config: dict[str, Any]):
        self.config = config or {}
        self.alerting = self.config.get("alerting", {})

    def enabled(self) -> bool:
        return bool(self.alerting.get("enabled", False))

    def min_severity(self) -> str:
        return str(self.alerting.get("min_severity", "medium")).lower()

    def send(self, payload: dict[str, Any]) -> list[dict[str, Any]]:
        results = []
        channels = self.alerting.get("channels", {})

        email_cfg = channels.get("email", {})
        if email_cfg.get("enabled"):
            results.append(self._send_email(payload, email_cfg))

        slack_cfg = channels.get("slack", {})
        if slack_cfg.get("enabled"):
            results.append(self._send_webhook(payload, "slack", os.getenv(slack_cfg.get("webhook_env", "SLACK_WEBHOOK_URL"), "")))

        teams_cfg = channels.get("teams", {})
        if teams_cfg.get("enabled"):
            results.append(self._send_webhook(payload, "teams", os.getenv(teams_cfg.get("webhook_env", "TEAMS_WEBHOOK_URL"), "")))

        if not results:
            # Safe default for MVP/demo: console audit alert, no external transmission.
            print(f"[ALERT:{payload.get('severity','').upper()}] {payload.get('rule_name')} user={payload.get('github_user')} repo={payload.get('repository')} file={payload.get('file_path')} hash={str(payload.get('file_hash_sha256',''))[:16]}")
            results.append({"channel": "console", "target": "stdout", "status": "sent", "error": None})
        return results

    def _send_webhook(self, payload: dict[str, Any], channel: str, url: str) -> dict[str, Any]:
        if not url:
            return {"channel": channel, "target": "missing-webhook", "status": "failed", "error": "Webhook URL not configured"}
        body = {"text": f"[GitShield] {payload['severity'].upper()} finding {payload['finding_fingerprint']}\n```{json.dumps(payload, indent=2)}```"}
        try:
            resp = requests.post(url, json=body, timeout=20)
            if resp.status_code >= 400:
                return {"channel": channel, "target": url, "status": "failed", "error": f"HTTP {resp.status_code}: {resp.text[:200]}"}
            return {"channel": channel, "target": url, "status": "sent", "error": None}
        except Exception as e:
            return {"channel": channel, "target": url, "status": "failed", "error": str(e)}

    def _send_email(self, payload: dict[str, Any], email_cfg: dict[str, Any]) -> dict[str, Any]:
        host = os.getenv("SMTP_HOST", "")
        port = int(os.getenv("SMTP_PORT", "587"))
        user = os.getenv("SMTP_USER", "")
        password = os.getenv("SMTP_PASSWORD", "")
        from_addr = os.getenv("SMTP_FROM", "leak-monitor@company.example")
        to_addrs = email_cfg.get("to") or [os.getenv("IRM_EMAIL_TO", "irm-team@company.example")]
        target = ",".join(to_addrs)
        if not host:
            return {"channel": "email", "target": target, "status": "failed", "error": "SMTP_HOST not configured"}
        msg = EmailMessage()
        msg["Subject"] = f"[{payload['severity'].upper()}] GitHub Leak Finding {payload['finding_fingerprint'][:12]}"
        msg["From"] = from_addr
        msg["To"] = target
        msg.set_content(json.dumps(payload, indent=2, ensure_ascii=False))
        try:
            with smtplib.SMTP(host, port, timeout=20) as smtp:
                smtp.starttls()
                if user:
                    smtp.login(user, password)
                smtp.send_message(msg)
            return {"channel": "email", "target": target, "status": "sent", "error": None}
        except Exception as e:
            return {"channel": "email", "target": target, "status": "failed", "error": str(e)}