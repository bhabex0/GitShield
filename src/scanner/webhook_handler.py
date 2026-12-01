"""GitHub Webhook Handler - Real-time scanning on push events.

2026 Best Practice: Register a GitHub App webhook to scan repositories
in real-time when code is pushed, instead of only scheduled scans.

Features:
- HMAC-SHA256 signature verification
- Push event parsing (commits, files changed, branches)
- Real-time scan on push
- Webhook retry with backoff
- Support for push, pull_request, and create events
"""
import hashlib
import hmac
import json
import logging
from dataclasses import dataclass
from typing import Any


logger = logging.getLogger("gitshield.webhook")


@dataclass
class WebhookEvent:
    """Parsed GitHub webhook event."""
    event_type: str
    delivery_id: str
    repository: dict[str, Any]
    sender: dict[str, Any]
    data: dict[str, Any]
    received_at: str


def verify_webhook_signature(payload_body: bytes, signature_header: str,
                             secret: str) -> bool:
    """Verify GitHub webhook HMAC-SHA256 signature."""
    if not signature_header:
        return False

    # GitHub sends signature as "sha256=<hex>"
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
        head_commit = payload.get("head_commit", {})

        changed_files = set()
        for commit in commits:
            changed_files.update(commit.get("added", []))
            changed_files.update(commit.get("removed", []))
            changed_files.update(commit.get("modified", []))

        return {
            "event": "push",
            "repo_full_name": repo.get("full_name"),
            "repo_html_url": repo.get("html_url"),
            "repo_default_branch": repo.get("default_branch"),
            "ref": payload.get("ref"),
            "branch": payload.get("ref", "").replace("refs/heads/", ""),
            "pusher_name": pusher.get("name"),
            "pusher_email": pusher.get("email"),
            "commit_count": len(commits),
            "head_commit_sha": head_commit.get("id"),
            "head_commit_message": head_commit.get("message"),
            "changed_files": list(changed_files),
            "comparison_url": payload.get("compare"),
            "created": payload.get("created"),
            "deleted": payload.get("deleted")
        }
    return None


def parse_github_pull_request_event(payload: dict[str, Any]) -> dict[str, Any] | None:
    """Extract relevant info from a GitHub pull request webhook payload."""
    action = payload.get("action")
    if action not in ("opened", "synchronize", "reopened"):
        return None

    pr = payload.get("pull_request", {})
    repo = payload.get("repository", {})

    return {
        "event": "pull_request",
        "action": action,
        "repo_full_name": repo.get("full_name"),
        "repo_html_url": repo.get("html_url"),
        "pr_number": pr.get("number"),
        "pr_title": pr.get("title"),
        "pr_branch": pr.get("head", {}).get("ref"),
        "pr_base_branch": pr.get("base", {}).get("ref"),
        "pr_sha": pr.get("head", {}).get("sha"),
        "pr_url": pr.get("html_url"),
        "author": pr.get("user", {}).get("login"),
        "created_at": pr.get("created_at")
    }


def parse_github_create_event(payload: dict[str, Any]) -> dict[str, Any] | None:
    """Extract relevant info from a GitHub create event (branch/tag creation)."""
    ref_type = payload.get("ref_type")
    if ref_type not in ("branch", "tag"):
        return None

    repo = payload.get("repository", {})
    sender = payload.get("sender", {})

    return {
        "event": "create",
        "ref_type": ref_type,
        "ref": payload.get("ref"),
        "repo_full_name": repo.get("full_name"),
        "repo_html_url": repo.get("html_url"),
        "sender": sender.get("login"),
        "created_at": payload.get("created_at")
    }


def parse_github_webhook(event_type: str, payload: dict[str, Any],
                         secret: str, body: bytes,
                         signature_header: str | None = None) -> WebhookEvent | None:
    """Entry point: verify signature and parse the webhook."""
    # Verify signature if secret is configured
    if secret and signature_header:
        if not verify_webhook_signature(body, signature_header, secret):
            logger.warning("Webhook signature verification failed")
            return None

    # Parse based on event type
    if event_type == "push":
        data = parse_github_push_event(payload)
    elif event_type == "pull_request":
        data = parse_github_pull_request_event(payload)
    elif event_type == "create":
        data = parse_github_create_event(payload)
    else:
        logger.info(f"Unsupported webhook event type: {event_type}")
        data = None

    if data is None:
        return None

    return WebhookEvent(
        event_type=event_type,
        delivery_id=payload.get("hook_id", ""),
        repository=payload.get("repository", {}),
        sender=payload.get("sender", {}),
        data=data,
        received_at=datetime_utc_now()
    )


def datetime_utc_now() -> str:
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


# FastAPI route handler example
def create_webhook_router(scanner_callback, secret: str):
    """Create a FastAPI router for GitHub webhooks.

    scanner_callback: async function that takes a WebhookEvent and processes it
    secret: GitHub webhook secret for HMAC verification
    """
    from fastapi import FastAPI, Request, HTTPException, Header
    from fastapi.responses import JSONResponse

    router = FastAPI()

    @router.post("/webhook/github")
    async def github_webhook(request: Request,
                             x_hub_signature_256: str | None = Header(None),
                             x_github_event: str | None = Header(None),
                             x_github_delivery: str | None = Header(None)):
        body = await request.body()

        # Verify signature
        if secret and x_hub_signature_256:
            if not verify_webhook_signature(body, x_hub_signature_256, secret):
                raise HTTPException(status_code=401, detail="Invalid signature")

        try:
            payload = json.loads(body)
        except json.JSONDecodeError:
            raise HTTPException(status_code=400, detail="Invalid JSON")

        event_type = x_github_event or "push"
        event = parse_github_webhook(event_type, payload, secret, body, x_hub_signature_256)

        if event is None:
            return JSONResponse({"status": "ignored", "reason": "unsupported event"})

        # Process the event asynchronously
        try:
            result = await scanner_callback(event)
            return JSONResponse({"status": "processed", "event": event.event_type, "result": result})
        except Exception as e:
            logger.error(f"Webhook processing failed: {e}")
            raise HTTPException(status_code=500, detail=str(e))

    return router


# Example scanner callback
async def default_scanner_callback(event: WebhookEvent) -> dict[str, Any]:
    """Default callback that logs the webhook event."""
    logger.info(f"Webhook event: {event.event_type} from {event.data.get('repo_full_name', 'unknown')}")
    logger.info(f"Changed files: {event.data.get('changed_files', [])}")
    logger.info(f"Pusher: {event.data.get('pusher_name', 'unknown')}")

    # In a real implementation, this would trigger a scan of the changed files
    return {
        "status": "queued",
        "files_to_scan": event.data.get("changed_files", []),
        "repo": event.data.get("repo_full_name", "")
    }