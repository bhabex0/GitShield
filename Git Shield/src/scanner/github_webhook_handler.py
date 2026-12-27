"""Compatibility imports for the canonical GitHub webhook handler.

Use the operational FastAPI route ``/api/webhooks/github``.  This module no
longer contains a second implementation with different signature or alert
behavior.
"""
from .webhook_handler import (
    GitHubWebhookHandler,
    WebhookConfigurationError,
    WebhookError,
    get_webhook_handler,
    verify_github_signature,
)

__all__ = [
    "GitHubWebhookHandler",
    "WebhookConfigurationError",
    "WebhookError",
    "get_webhook_handler",
    "verify_github_signature",
]
