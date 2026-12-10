"""
GitHub Webhook Handler for GitShield
Monitors public GitHub accounts and repositories for data leakage in real-time.
Triggers alerts on push, pull request, delete, create, and issue events.
"""

import hmac
import hashlib
import json
import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from flask import Flask, request, jsonify
from src.scanner.notifier import Notifier

logger = logging.getLogger(__name__)


class GitHubWebhookHandler:
    """Handles GitHub webhook events for real-time data leakage detection."""

    def __init__(self, webhook_secret: str = "", notifier: Any = None):
        self.webhook_secret = webhook_secret
        self.notifier = notifier

    def verify_signature(self, payload_body: bytes, signature_header: str) -> bool:
        """Verify GitHub webhook HMAC SHA256 signature."""
        if not self.webhook_secret:
            return True  # Skip verification if no secret configured
        if not signature_header:
            return False
        try:
            expected = hmac.new(
                self.webhook_secret.encode(), payload_body, hashlib.sha256
            ).hexdigest()
            expected_sig = f"sha256={expected}"
            return hmac.compare_digest(expected_sig, signature_header)
        except Exception:
            return False

    def process_webhook(self, event_type: str, payload: dict) -> dict:
        """Process incoming GitHub webhook event."""
        try:
            event_type_lower = event_type.lower()

            if event_type == "push":
                return self._handle_push_event(payload)
            elif event_type == "pull_request":
                return self._handle_pull_request_event(payload)
            elif event_type == "issues":
                return self._handle_issues_event(payload)
            elif event_type == "pull_request_review":
                return self._handle_pr_review_event(payload)
            elif event_type == "delete":
                return self._handle_delete_event(payload)
            elif event_type == "create":
                return self._handle_create_event(payload)
            elif event_type == "push" and payload.get("ref_type") == "tag":
                return self._handle_tag_event(payload)
            else:
                return {"status": "ignored", "event": event_type, "reason": "Unsupported event type"}
        except Exception as e:
            logger.error(f"Error processing webhook event {event_type}: {e}")
            return {"status": "error", "error": str(e)}

    def _extract_repo_info(self, payload: dict) -> dict:
        """Extract repository information from payload."""
        repo = payload.get("repository", {})
        return {
            "full_name": repo.get("full_name", "unknown"),
            "name": repo.get("name", "unknown"),
            "html_url": repo.get("html_url", ""),
            "owner": repo.get("owner", {}).get("login", "unknown"),
            "private": repo.get("private", False),
        }

    def _process_push_event(self, payload: dict) -> dict:
        """Process push event - check each commit for secrets."""
        repo_info = self._extract_repo_info(payload)
        commits = payload.get("commits", [])
        pusher = payload.get("pusher", {})

        alerts_sent = 0
        for commit in commits:
            commit_message = commit.get("message", "")
            author_name = commit.get("author", {}).get("name", "unknown")
            commit_sha = commit.get("id", "")
            files_changed = commit.get("added", []) + commit.get("modified", []) + commit.get("removed", [])

            # Check commit message for secrets
            if commit_message:
                self._check_text_for_secrets(
                    text=commit_message,
                    rule_name="Commit Message Secret",
                    category="secret",
                    severity="high",
                    file_path=f"Commit message: {commit_message[:100]}",
                    repository=repo_info["full_name"],
                    commit_sha=commit_sha,
                    github_user=author_name,
                )

            # Check each changed file
            for file_path in files_changed:
                # We can't get file content from push webhook directly,
                # but we can alert about the file change
                self._send_webhook_alert(
                    rule_name="File Changed in Repository",
                    category="code_change",
                    severity="low",
                    file_path=file_path,
                    repository=repo_info["full_name"],
                    github_user=author_name,
                    evidence_redacted=f"File changed in commit: {commit_sha[:8]}",
                    file_url=f"{repo_info['html_url']}/blob/{payload.get('ref', 'main')}/{file_path}",
                    commit_sha=commit_sha,
                )

        return {
            "status": "processed",
            "commits_processed": len(commits),
            "alerts_sent": alerts_sent,
        }

    def _process_pull_request_event(self, payload: dict) -> dict:
        """Process pull request event."""
        pr = payload.get("pull_request", {})
        repo_info = self._extract_repo_info(payload)

        pr_title = pr.get("title", "")
        pr_body = pr.get("body", "")
        pr_number = pr.get("number", 0)
        pr_author = pr.get("user", {}).get("login", "unknown")
        pr_url = pr.get("html_url", "")
        pr_commit_sha = pr.get("head", {}).get("sha", "")

        # Check PR title and body for secrets
        self._check_text_for_secrets(
            text=f"{pr_title}\n{pr_body}",
            rule_name="Pull Request Content",
            category="secret",
            severity="medium",
            file_path=f"PR #{pr_number}: {pr_title}",
            repository=repo_info["full_name"],
            commit_sha=pr_commit_sha,
            github_user=pr_author,
        )

        self._send_alert(
            severity="medium",
            rule_name="Pull Request Created/Updated",
            category="repository_change",
            file_path=f"PR #{pr_number}: {pr_title}",
            repository=repo_info["full_name"],
            github_user=pr_author,
            evidence_redacted=f"PR: {pr_title}\n{pr_body[:500]}",
            file_url=pr_url,
            commit_sha=pr_commit_sha,
            company_user_id="",
            recommended_action="Review PR for sensitive data before merging",
        )

        return {
            "status": "processed",
            "pr_number": pr_number,
            "action": payload.get("action", "unknown"),
        }

    def _process_delete_event(self, payload: dict) -> dict:
        """Process delete event (branch/tag deletion)."""
        repo_info = self._extract_repo_info(payload)
        ref_type = payload.get("ref_type", "")
        ref = payload.get("ref", "")
        sender = payload.get("sender", {})

        self._send_alert(
            severity="high",
            rule_name="Repository/Branch Deleted",
            category="data_loss",
            file_path=ref,
            repository=repo_info["full_name"],
            github_user=sender.get("login", "unknown"),
            evidence_redacted=f"{ref_type} '{ref}' deleted from repository",
            file_url=f"{repo_info['html_url']}",
            commit_sha="",
            company_user_id="",
            recommended_action="Investigate deletion - verify if authorized",
            event_type="data_deletion",
        )

        return {
            "status": "processed",
            "ref_type": ref_type,
            "ref": ref,
        }

    def _handle_create_event(self, payload: dict) -> dict:
        """Process create event (new branch/tag)."""
        repo_info = self._extract_repo_info(payload)
        ref_type = payload.get("ref_type", "")
        ref = payload.get("ref", "")
        sender = payload.get("sender", {})

        self._send_alert(
            severity="medium",
            rule_name="New Branch/Tag Created",
            category="repository_change",
            file_path=ref,
            repository=repo_info["full_name"],
            github_user=sender.get("login", "unknown"),
            evidence_redacted=f"{ref_type} '{ref}' created in repository",
            file_url=f"{repo_info['html_url']}",
            commit_sha="",
            company_user_id="",
            recommended_action="Review new branch/tag for sensitive data",
        )

        return {
            "event_type": "create",
            "ref_type": ref_type,
            "ref": ref,
        }

    def _check_text_for_secrets(self, text: str, rule_name: str, category: str, severity: str,
                                 file_path: str, repository: str, commit_sha: str,
                                 github_user: str):
        """Check text for secret patterns."""
        import re

        secret_patterns = [
            (r"AKIA[0-9A-Z]{16}", "AWS Access Key"),
            (r"ghp_[A-Za-z0-9_]{36,}", "GitHub Token"),
            (r"ghp_[A-Za-z0-9_]{36,}", "GitHub Token"),
            (r"sk_live_[A-Za-z0-9]{24,}", "Stripe API Key"),
            (r"SG\.[A-Za-z0-9_-]{22,}", "SendGrid API Key"),
            (r"AKIA[0-9A-Z]{16}", "AWS Access Key ID"),
            (r"-----BEGIN RSA PRIVATE KEY-----", "Private Key"),
            (r"-----BEGIN EC PRIVATE KEY-----", "Private Key"),
            (r"-----BEGIN OPENSSH PRIVATE KEY-----", "SSH Private Key"),
            (r"password['\"]?\s*[:=]\s*['\"][^'\"]{8,}['\"]", "Password"),
            (r"DB_PASSWORD['\"]?\s*[:=]\s*['\"][^'\"]+", "Database Password"),
            (r"DB_PASSWORD\s*=\s*['\"][^'\"]+", "Database Password"),
        ]

        found_secrets = []
        for pattern, rule_name_inner in secret_patterns:
            import re as re_module
            matches = re_module.findall(pattern, text, re.IGNORECASE)
            if matches:
                for match in matches[:3]:  # Limit to first 3 matches per rule
                    redacted = match[:4] + "****" + match[-4:] if len(match) > 8 else "***REDACTED***"
                    self._send_alert(
                        severity="critical",
                        rule_name=rule_name_inner,
                        category="secret",
                        file_path=file_path,
                        repository=repository,
                        github_user=github_user,
                        evidence_redacted=redacted,
                        file_url="",
                        commit_sha=commit_sha,
                        company_user_id="",
                        recommended_action="Rotate credential immediately",
                    )
                    found_secrets.append(rule_name_inner)

        return found_secrets

    def _send_alert(self, severity: str, rule_name: str, category: str,
                    file_path: str, repository: str, github_user: str,
                    evidence_redacted: str, file_hash_sha256: str = "",
                    file_url: str = "", commit_sha: str = "",
                    company_user_id: str = "", recommended_action: str = "",
                    event_type: str = "data_leakage", source: str = "github_webhook"):
        """Send alert via notifier."""
        payload = {
            "finding_fingerprint": f"{rule_name}:{file_path}:{commit_sha or 'unknown'}",
            "severity": severity,
            "rule_id": rule_name,
            "rule_name": rule_name,
            "category": category,
            "company_user": {"company_user_id": company_user_id, "email": "", "department": ""},
            "github_user": github_user,
            "referenced_user": github_user,
            "repository": repository,
            "file_path": file_path,
            "file_url": file_url,
            "commit_sha": commit_sha,
            "file_hash_sha256": file_hash_sha256,
            "evidence_redacted": evidence_redacted,
            "match_count": 1,
            "first_seen_at": self._get_timestamp(),
            "last_seen_at": self._get_timestamp(),
            "recommended_action": recommended_action,
            "event_type": event_type,
            "source": source,
        }

        if self.notifier:
            self.notifier.send(payload)

    def _get_timestamp(self) -> str:
        from datetime import datetime, timezone
        return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")