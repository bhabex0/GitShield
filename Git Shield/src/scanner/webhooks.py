"""Webhook parsing helpers.

Signature verification is shared with the operational handler.  Full webhook
processing is intentionally centralized at ``POST /api/webhooks/github`` so
callers cannot accidentally bypass scope checks or delivery replay dedupe.
"""
from __future__ import annotations

from typing import Any

from .webhook_handler import verify_github_signature


def verify_webhook_signature(
        payload_body: bytes,
        signature_header: str | None,
        secret: str | None) -> bool:
    """Verify HMAC-SHA256; missing secrets and signatures always fail."""
    return verify_github_signature(payload_body, signature_header, secret)


def parse_github_push_event(payload: dict[str, Any]) -> dict[str, Any] | None:
    """Extract metadata from an already authenticated push payload."""
    if payload.get("ref", "").startswith("refs/heads/"):
        repo = payload.get("repository", {})
        pusher = payload.get("pusher", {})
        commits = payload.get("commits", [])
        return {
            "event": "push",
            "repo_full_name": repo.get("full_name"),
            "repo_html_url": repo.get("html_url"),
            "after": payload.get("after"),
            "ref": payload.get("ref"),
            "pusher_name": pusher.get("name"),
            "pusher_email": pusher.get("email"),
            "commit_count": len(commits),
            "head_commit": payload.get("head_commit") or (commits[-1] if commits else None),
        }
    return None


class StandaloneWebhookParserDeprecated(RuntimeError):
    pass


def parse_github_webhook(
    event_type: str,
    payload: dict[str, Any],
    secret: str,
    body: bytes,
    signature_header: str | None = None,
) -> dict[str, Any] | None:
    """Reject use of the incomplete standalone pipeline explicitly."""
    raise StandaloneWebhookParserDeprecated(
        "Standalone webhook parsing is disabled because it does not enforce "
        "approved scope, replay dedupe, persistence, or changed-content scanning. "
        "Use POST /api/webhooks/github."
    )
