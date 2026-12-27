import hashlib
import hmac

import pytest

from src.scanner.webhook_handler import WebhookError, get_webhook_handler, verify_github_signature
from src.scanner.webhook_server import StandaloneWebhookServerDeprecated, create_app
from src.scanner.webhooks import StandaloneWebhookParserDeprecated, parse_github_webhook


def test_signature_helper_never_has_an_unsigned_mode():
    body = b'{"ok":true}'
    signature = "sha256=" + hmac.new(b"secret", body, hashlib.sha256).hexdigest()

    assert verify_github_signature(body, signature, "secret") is True
    assert verify_github_signature(body, signature, "") is False
    assert verify_github_signature(body, "", "secret") is False
    assert verify_github_signature(body, "sha1=" + signature.split("=", 1)[1], "secret") is False


def test_legacy_handler_entry_point_still_fails_closed_without_secret():
    handler = get_webhook_handler()
    with pytest.raises(WebhookError) as exc_info:
        handler.process_webhook("push", {})
    assert exc_info.value.status_code == 503


def test_standalone_pipelines_fail_with_explicit_deprecation_errors():
    with pytest.raises(StandaloneWebhookServerDeprecated, match="/api/webhooks/github"):
        create_app()
    with pytest.raises(StandaloneWebhookParserDeprecated, match="/api/webhooks/github"):
        parse_github_webhook("push", {}, "secret", b"{}")
