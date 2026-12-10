"""
GitShield Webhook Server - Real-time GitHub Event Monitoring
Receives GitHub webhooks and sends alerts to IRM team via email, Slack, Teams.
"""

import hashlib
import hmac
import json
import logging
import os
from datetime import datetime, timezone
from typing import Any, Dict, List

from dotenv import load_dotenv
from flask import Flask, jsonify, request

from .alert_notifier import Notifier
from .webhook_handler import GitHubWebhookHandler

logger = logging.getLogger(__name__)

# Global instances
webhook_handler = None
app = None


def utc_now_iso() -> str:
    """Get current UTC timestamp in ISO format."""
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def create_app(notifier: Notifier = None, webhook_secret: str = None) -> object:
    """Create Flask application with GitHub webhook endpoints."""
    global webhook_handler, app

    app = Flask(__name__)

    # Initialize webhook handler
    webhook_secret = webhook_secret or os.getenv("GITHUB_WEBHOOK_SECRET", "")
    webhook_handler = GitHubWebhookHandler(webhook_secret=webhook_secret, notifier=notifier)

    @app.route("/", methods=["GET"])
    def health_check():
        """Health check endpoint."""
        return jsonify({
            "status": "healthy",
            "service": "GitShield Webhook Server",
            "version": "0.2.0",
            "timestamp": utc_now_iso(),
        })

    @app.route("/webhook/github", methods=["POST"])
    def github_webhook():
        """Handle GitHub webhook events."""
        try:
            # Get payload and signature
            payload_body = request.get_data()
            signature_header = request.headers.get("X-Hub-Signature-256", "")
            event_type = request.headers.get("X-GitHub-Event", "")

            # Parse payload
            try:
                payload = request.get_json(force=True)
            except Exception:
                return jsonify({"error": "Invalid JSON payload"}), 400

            # Process webhook through handler
            result = webhook_handler.process_webhook(
                event_type=event_type,
                payload=payload,
                payload_body=payload_body,
                signature_header=signature_header,
            )

            return jsonify(result), 200 if result.get("status") in ("sent", "processed", "ignored") else 400

        except Exception as e:
            logger.error(f"Webhook error: {e}")
            return jsonify({"error": str(e)}), 500

    @app.route("/webhook/dark-web", methods=["POST"])
    def dark_web_webhook():
        """Handle dark web threat intelligence alerts."""
        try:
            payload = request.get_json(force=True)

            provider = payload.get("provider", "unknown")
            alert_id = payload.get("alert_id", "")
            indicator_type = payload.get("indicator_type", "unknown")
            indicator_value_redacted = payload.get("indicator_value_redacted", "***")
            confidence = payload.get("confidence", "unknown")
            severity = payload.get("severity", "medium")
            source = payload.get("source", "dark_web")
            matched_findings = payload.get("findings", [])

            # Send dark web alert
            result = webhook_handler.notifier.send_dark_web_alert(
                provider=provider,
                alert_id=alert_id,
                indicator_type=indicator_type,
                indicator_value_redacted=indicator_value_redacted,
                confidence=confidence,
                severity=severity,
                source=source,
                matched_findings=matched_findings,
            )

            return jsonify({"status": "sent", "alert_id": alert_id, "channel": result.get("channel")}), 200

        except Exception as e:
            logger.error(f"Dark web webhook error: {e}")
            return jsonify({"error": str(e)}), 500

    @app.route("/webhook/findings", methods=["POST"])
    def findings_webhook():
        """Handle manual finding submissions."""
        try:
            payload = request.get_json(force=True)

            # Extract fields from payload
            finding_data = {
                "severity": payload.get("severity", "medium"),
                "rule_name": payload.get("rule_name", "Unknown Rule"),
                "category": payload.get("category", "unknown"),
                "file_path": payload.get("file_path", ""),
                "repository": payload.get("repository", "unknown"),
                "github_user": payload.get("github_user", "unknown"),
                "evidence_redacted": payload.get("evidence_redacted", "***"),
                "file_hash_sha256": payload.get("file_hash_sha256", ""),
                "file_url": payload.get("file_url", ""),
                "commit_sha": payload.get("commit_sha", ""),
                "company_user_id": payload.get("company_user_id", ""),
                "match_count": payload.get("match_count", 1),
                "recommended_action": payload.get("recommended_action", "Validate with repo owner"),
                "first_seen_at": payload.get("first_seen_at", utc_now_iso()),
                "last_seen_at": payload.get("last_seen_at", utc_now_iso()),
                "event_type": payload.get("event_type", "manual"),
                "source": payload.get("source", "manual"),
            }

            result = webhook_handler.notifier.send_alert(**finding_data)

            return jsonify({"status": result.get("status"), "channel": result.get("channel")}), 200

        except Exception as e:
            logger.error(f"Findings webhook error: {e}")
            return jsonify({"error": str(e)}), 500

    @app.route("/api/status", methods=["GET"])
    def status():
        """System status endpoint."""
        return jsonify({
            "status": "healthy",
            "service": "GitShield Webhook Server",
            "version": "0.2.0",
            "timestamp": utc_now_iso(),
            "webhook_configured": bool(webhook_handler.webhook_secret),
        })

    return app


def create_app_with_notifier(notifier: Notifier) -> object:
    """Create Flask app with notifier configured."""
    webhook_secret = os.getenv("GITHUB_WEBHOOK_SECRET", "")
    return create_app(webhook_secret=webhook_secret, notifier=notifier)


if __name__ == "__main__":
    app = create_app()
    app.run(host="0.0.0.0", port=5000, debug=False)