"""
GitHub Webhook Handler - GitShield
Handles real-time GitHub webhook events for push, pull request, delete, and other events.
Sends alerts for any repository activity that could indicate data leakage.
"""

import hmac
import hashlib
import json
import logging
from datetime import datetime
from typing import Any, Dict, List, Optional

from src.scanner.notifier import Notifier

logger = logging.getLogger(__name__)


class GitHubWebhookHandler:
    """
    Handles GitHub webhook events for real-time leak detection.
    Processes push, pull request, delete, and other repository events.
    """

    def __init__(self, webhook_secret: str, notifier: Notifier):
        """
        Initialize the webhook handler.

        Args:
            webhook_secret: GitHub webhook secret for signature verification
            notifier: Notifier instance for sending alerts
        """
        self.webhook_secret = webhook_secret
        self.notifier = notifier

    def verify_signature(self, payload_body: bytes, signature_header: str) -> bool:
        """
        Verify GitHub webhook HMAC signature.

        Args:
            payload_body: Raw request body bytes
            signature_header: X-Hub-Signature-256 header value

        Returns:
            True if signature is valid
        """
        if not signature_header or not signature_header.startswith("sha256="):
            return False

        expected = hmac.new(
            self.webhook_secret.encode(), payload_body, hashlib.sha256
        ).hexdigest()
        received = signature_header.split("=", 1)[1]

        return hmac.compare_digest(expected, received)

    def parse_webhook(self, event_type: str, payload: dict) -> Optional[dict]:
        """
        Parse GitHub webhook payload based on event type.

        Args:
            event_type: GitHub event type (push, pull_request, etc.)
            payload: Webhook payload JSON

        Returns:
            Parsed event data or None if unsupported
        """
        if event_type == "push":
            return self._parse_push_event(payload)
        elif event_type == "pull_request":
            return self._parse_pull_request_event(payload)
        elif event_type == "delete":
            return self._parse_delete_event(payload)
        elif event_type == "create":
            return self._parse_create_event(payload)
        elif event_type == "push":
            return self._parse_push_event(payload)
        else:
            logger.info(f"Unsupported webhook event type: {event_type}")
            return None

    def _parse_push_event(self, payload: dict) -> dict:
        """Parse push event payload."""
        return {
            "event_type": "push",
            "repository": payload.get("repository", {}),
            "sender": payload.get("pusher", {}),
            "ref": payload.get("ref", ""),
            "before": payload.get("before", ""),
            "after": payload.get("after", ""),
            "commits": payload.get("commits", []),
            "created": payload.get("created", False),
            "deleted": payload.get("deleted", False),
            "forced": payload.get("forced", False),
        }

    def _parse_pull_request_event(self, payload: dict) -> dict:
        """Parse pull request webhook payload."""
        pr = payload.get("pull_request", {})
        return {
            "event_type": "pull_request",
            "action": payload.get("action", ""),
            "repository": payload.get("repository", {}),
            "pull_request": pr,
            "sender": payload.get("sender", {}),
            "pr_number": pr.get("number"),
            "pr_title": pr.get("title", ""),
            "pr_body": pr.get("body", ""),
            "pr_sha": pr.get("head", {}).get("sha", ""),
        }

    def _parse_delete_event(self, payload: dict) -> dict:
        """Parse delete event payload."""
        return {
            "event_type": "delete",
            "repository": payload.get("repository", {}),
            "ref_type": payload.get("ref_type", ""),
            "ref": payload.get("ref", ""),
            "sender": payload.get("sender", {}),
        }

    def _parse_create_event(self, payload: dict) -> dict:
        """Parse create event payload."""
        return {
            "event_type": "create",
            "repository": payload.get("repository", {}),
            "ref_type": payload.get("ref_type", ""),
            "ref": payload.get("ref", ""),
            "sender": payload.get("sender", {}),
        }

    def process_webhook(
        self, event_type: str, payload: dict, payload_body: bytes = None,
        signature_header: str = None
    ) -> dict:
        """
        Process a GitHub webhook event and send alerts if needed.

        Args:
            event_type: GitHub event type
            payload: Webhook payload
            payload_body: Raw request body for signature verification
            signature_header: GitHub webhook signature header

        Returns:
            Processing result dict
        """
        # Verify signature if provided
        if signature_header and self.webhook_secret:
            if not self.verify_signature(payload_body or b"", signature_header):
                return {
                    "status": "failed",
                    "error": "Invalid webhook signature",
                    "status_code": 401,
                }

        # Parse the webhook
        parsed = self.parse_webhook(event_type, payload)
        if not parsed:
            return {"status": "ignored", "reason": f"Unsupported event type: {event_type}"}

        # Process based on event type
        result = {
            "event_type": parsed["event_type"],
            "repository": parsed.get("repository", {}).get("full_name", "unknown"),
            "actions_taken": [],
        }

        # Handle different event types
        if parsed["event_type"] == "push":
            result = self._handle_push_event(parsed, result)
        elif parsed["event_type"] == "pull_request":
            result = self._handle_pull_request_event(parsed, result)
        elif parsed["event_type"] == "delete":
            result = self._handle_delete_event(parsed, result)
        elif parsed["event_type"] == "create":
            result = self._handle_create_event(parsed, result)

        return result

    def _handle_push_event(self, event_data: dict, result: dict) -> dict:
        """Handle push event - check for secrets in new commits."""
        commits = event_data.get("commits", [])
        repo_full_name = event_data.get("repository", {}).get("full_name", "unknown")

        commit_count = len(commits)
        result["commits_processed"] = commit_count

        for commit in commits:
            commit_sha = commit.get("id", "")
            commit_message = commit.get("message", "")
            author_name = commit.get("author", {}).get("name", "unknown")

            # Check commit message for sensitive patterns
            self._check_commit_message(commit_message, repo_full_name, commit_sha, author_name)

            result["commit_scanned"] = True

        result["result"] = f"Scanned {commit_count} commits in {event_data.get('repository', {}).get('full_name', 'unknown')}"
        return result

    def _handle_pull_request_event(self, event_data: dict, result: dict) -> dict:
        """Handle pull request event."""
        action = event_data.get("action", "")
        pr_title = event_data.get("pr_title", "")
        pr_number = event_data.get("pr_number", 0)
        repo_full_name = event_data.get("repository", {}).get("full_name", "unknown")

        result["pr_number"] = pr_number
        result["action"] = action

        if action in ["opened", "reopened", "synchronize"]:
            self._notify_pr_detected(pr_title, pr_number, repo_full_name, event_data.get("sender", {}).get("login", "unknown"))

        result["pr_processed"] = True
        return result

    def _handle_delete_event(self, event_data: dict, result: dict) -> dict:
        """Handle delete event - potential data destruction."""
        repo_full_name = event_data.get("repository", {}).get("full_name", "unknown")
        ref_type = event_data.get("ref_type", "")
        ref = event_data.get("ref", "")

        result["repo_full_name"] = repo_full_name
        result["ref_type"] = ref_type
        result["ref"] = ref

        self._send_deletion_alert(repo_full_name, ref_type, ref, event_data.get("sender", {}).get("login", "unknown"))

        return result

    def _handle_create_event(self, event_data: dict, result: dict) -> dict:
        """Handle create event."""
        repo_full_name = event_data.get("repository", {}).get("full_name", "unknown")
        ref_type = event_data.get("ref_type", "")
        ref = event_data.get("ref", "")

        result["repo_full_name"] = repo_full_name
        result["ref_type"] = ref_type
        result["ref"] = ref

        return result

    def _check_commit_message(self, commit_message: str, repo_full_name: str, commit_sha: str, author: str):
        """Check commit message for secrets."""
        keywords = ["password", "password=", "pwd=", "token=", "token =", "secret=", "secret =",
                    "api_key=", "api_key =", "password =", "passwd =", "pwd ="]

        commit_lower = commit_message.lower()
        for keyword in ["password=", "pwd=", "token=", "api_key=", "secret=", "passwd="]:
            if keyword in commit_lower:
                self._send_secret_alert(
                    rule_name="Commit contains potential secret",
                    category="secret",
                    severity="high",
                    file_path=f"commit message: {commit_message[:100]}",
                    repository=repo_full_name,
                    github_user=author,
                    evidence_redacted=f"Commit message contains potential secret: {commit_message[:200]}",
                    commit_sha=commit_sha,
                )
                break

    def _send_deletion_alert(self, repo_full_name: str, repo_type: str, ref: str, github_user: str):
        """Send alert for deleted repo or branch."""
        self.notifier.send_alert(
            severity="high",
            rule_name="Repository/Item Deleted",
            category="data_loss",
            file_path=ref,
            repository=repo_full_name,
            github_user=github_user,
            evidence_redacted=f"{ref_type} '{ref}' was deleted from repository {repo_full_name}",
            file_hash_sha256="",
            file_url="",
            commit_sha="",
            company_user_id="",
            recommended_action="Investigate deletion - verify if authorized",
            event_type="data_deletion",
            source="github_webhook",
        )

    def _send_secret_alert(self, rule_name: str, category: str, severity: str,
                           file_path: str, repository: str, github_user: str,
                           evidence_redacted: str, commit_sha: str = ""):
        """Send alert for detected secret."""
        self.notifier.send_alert(
            severity=severity,
            rule_name=rule_name,
            category=category,
            file_path=file_path,
            repository=repository,
            github_user=github_user,
            evidence_redacted=evidence_redacted,
            file_hash_sha256="",
            file_url="",
            commit_sha=commit_sha,
            company_user_id="",
            recommended_action="Validate finding, rotate credentials if applicable",
            event_type="secret_detection",
            source="github_webhook",
        )


# Singleton instance for easy use
_webhook_handler_instance = None


def get_webhook_handler(webhook_secret: str = None, notifier: 'Notifier' = None) -> GitHubWebhookHandler:
    """Get or create the webhook handler instance."""
    global _webhook_handler_instance
    if _webhook_handler_instance is None:
        _webhook_handler_instance = GitHubWebhookHandler(webhook_secret or "", notifier)
    return _webhook_handler_instance