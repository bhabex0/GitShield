"""Deprecated standalone Flask webhook server.

The supported receiver is the operational FastAPI endpoint
``POST /api/webhooks/github`` registered by ``src.dashboard.operations``.
Keeping a second server would create inconsistent signature, replay and scope
controls, so attempts to start it fail explicitly.
"""
from datetime import datetime, timezone
from typing import Any


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


class StandaloneWebhookServerDeprecated(RuntimeError):
    pass


# Import-compatible sentinels only; neither is an operational server/handler.
app = None
webhook_handler = None

_MESSAGE = (
    "The standalone Flask webhook server is deprecated and disabled. "
    "Use POST /api/webhooks/github on the operational FastAPI dashboard with "
    "GITHUB_WEBHOOK_SECRET configured."
)


def create_app(*args: Any, **kwargs: Any) -> None:
    raise StandaloneWebhookServerDeprecated(_MESSAGE)


def create_app_with_notifier(*args: Any, **kwargs: Any) -> None:
    raise StandaloneWebhookServerDeprecated(_MESSAGE)


if __name__ == "__main__":
    raise SystemExit(_MESSAGE)
