"""GitHub webhook handling for real-time scanning on push events.

2026 best practice: Instead of only scheduled scans, register a GitHub App
webhook to scan repositories in real-time when code is pushed.
"""
import hmac
import hashlib
import json
from typing import Any


def verify_webhook_signature(payload_body: bytes, signature_header: str, secret: str) -> bool:
    """Verify GitHub webhook HMAC signature."""
    if not signature_header:
        return False
    expected = "sha256=" + hmac.new(
        secret.encode("utf-8"), payload_body, hashlib.sha256
    ).hexdigest()
    return hmac.compare_digest(expected, signature_header)


def parse_github_push_event(payload: dict[str, Any]) -> dict[str, Any] | None:
    """Extract relevant info from a GitHub push webhook payload."""
    if payload.get("ref", "").startswith("refs/heads/"):
        repo = payload.get("repository", {})
        pusher = payload.get("pusher", {})
        commits = payload.get("commits", [])
        return {
            "event": "push",
            "repo_full_name": repo.get("full_name"),
            "repo_html_url": repo.get("html_url"),
            "ref": payload.get("ref"),
            "pusher_name": pusher.get("name"),
            "pusher_email": pusher.get("email"),
            "commit_count": len(commits),
            "head_commit": commits[-1] if commits else None,
        }
    return None


def parse_github_webhook(event_type: str, payload: dict[str, Any], secret: str, body: bytes) -> dict[str, Any] | None:
    """Entry point: verify signature and parse the webhook."""
    signature = None
    # In a real framework (FastAPI/Flask), signature comes from X-Hub-Signature-256 header
    if not verify_webhook_signature(body, signature or "", secret):
        return None
    if event_type == "push":
        return parse_github_push_event(payload)
    return None