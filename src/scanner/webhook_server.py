"""
GitShield Webhook Server
Receives GitHub webhooks and sends real-time alerts for data leakage events.
"""

import hashlib
import hmac
import json
import logging
import os
from datetime import datetime
from typing import Any, Dict

from flask import Flask, request, jsonify
from src.scanner.webhook_handler import GitHubWebhookHandler
from src.scanner.notifier import AlertNotifier

logger = logging.getLogger(__name__)

app = Flask(__name__)

# Global webhook handler instance
webhook_handler = None


def create_app(webhook_secret: str = None, notifier: 'Notifier' = None) -> Flask:
    """Create Flask app with webhook endpoints."""
    global webhook_handler
    webhook_handler = GitHubWebhookHandler(webhook_secret or "", notifier)

    @app.route('/webhook/github', methods=['POST'])
    def github_webhook():
        """Handle GitHub webhook events."""
        try:
            # Get payload and signature
            payload_body = request.get_data()
            signature_header = request.headers.get('X-Hub-Signature-256', '')
            event_type = request.headers.get('X-GitHub-Event', '')

            # Parse payload
            try:
                payload = request.get_json(force=True)
            except Exception:
                return jsonify({"error": "Invalid JSON"}), 400

            # Process webhook
            result = webhook_handler.process_webhook(
                event_type=event_type,
                payload=payload,
                payload_body=payload_body,
                signature_header=signature_header,
            )

            return jsonify(result), 200 if result.get("status") in ("sent", "ignored") else 400

        except Exception as e:
            logger.error(f"Webhook error: {e}")
            return jsonify({"error": str(e)}), 500

    @app.route('/webhook/dark-web', methods=['POST'])
    def dark_web_webhook():
        """Handle dark web threat intel alerts."""
        try:
            payload = request.get_json(force=True)

            provider = payload.get("provider", "unknown")
            alert_id = payload.get("alert_id", "")
            indicator_type = payload.get("indicator_type", "unknown")
            indicator_value = payload.get("indicator_value_redacted", "***")
            confidence = payload.get("confidence", "unknown")
            severity = payload.get("severity", "medium")
            source = payload.get("source", "dark_web")
            findings = payload.get("findings", [])

            webhook_handler.notifier.send_dark_web_alert(
                provider=provider,
                alert_id=alert_id,
                indicator_type=indicator_type,
                indicator_value_redacted=indicator_value,
                confidence=confidence,
                severity=severity,
                source=source,
                matched_findings=findings,
            )

            return jsonify({"status": "sent", "alert_id": alert_id}), 200

        except Exception as e:
            logger.error(f"Dark web webhook error: {e}")
            return jsonify({"error": str(e)}), 500

    @app.route('/webhook/findings', methods=['POST'])
    def findings_webhook():
        """Handle direct finding submissions."""
        try:
            payload = request.get_json(force=True)

            webhook_handler.notifier.send_alert(
                severity=payload.get("severity", "medium"),
                rule_name=payload.get("rule_name", "Unknown"),
                category=payload.get("category", "unknown"),
                file_path=payload.get("file_path", ""),
                repository=payload.get("repository", "unknown"),
                github_user=payload.get("github_user", "unknown"),
                evidence_redacted=payload.get("evidence_redacted", "***"),
                file_hash_sha256=payload.get("file_hash_sha256", ""),
                file_url=payload.get("file_url", ""),
                commit_sha=payload.get("commit_sha", ""),
                company_user_id=payload.get("company_user_id", ""),
                recommended_action=payload.get("recommended_action", "Validate finding"),
                event_type=payload.get("event_type", "manual"),
                source=payload.get("source", "manual"),
            )

            return jsonify({"status": "sent"}), 200

        except Exception as e:
            logger.error(f"Finding webhook error: {e}")
            return jsonify({"error": str(e)}), 500

    @app.route('/health', methods=['GET'])
    def health():
        """Health check endpoint."""
        return jsonify({"status": "healthy", "service": "github-leak-monitor"})

    return app


def create_app_with_notifier(notifier: 'Notifier') -> Flask:
    """Create Flask app with notifier configured."""
    webhook_secret = os.getenv("GITHUB_WEBHOOK_SECRET", "")
    return create_app(webhook_secret=webhook_secret, notifier=notifier)


if __name__ == "__main__":
    app = create_app()
    app.run(host="0.0.0.0", port=5000, debug=False)