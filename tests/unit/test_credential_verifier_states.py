"""Provider response classification tests with all HTTP calls mocked."""
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
import requests

from src.scanner.credential_verifier import (
    GenericBearerTokenVerifier,
    GitHubTokenVerifier,
    SlackTokenVerifier,
    classify_verification_result,
)


def _response(status_code: int, payload: dict | None = None):
    return SimpleNamespace(
        status_code=status_code,
        json=Mock(return_value=payload or {}),
    )


@pytest.mark.parametrize(
    ("http_status", "expected_status", "expected_live"),
    [
        (200, "live", True),
        (401, "invalid", False),
        (403, "inconclusive", False),
        (429, "network", False),
        (503, "network", False),
    ],
)
def test_github_verifier_distinguishes_live_invalid_and_provider_failures(
    monkeypatch, http_status, expected_status, expected_live
):
    get = Mock(return_value=_response(http_status, {"login": "octocat", "id": 1}))
    monkeypatch.setattr(requests, "get", get)

    result = GitHubTokenVerifier().verify("ghp_test_secret", {"timeout": 3})
    status, live = classify_verification_result(result)

    assert status == expected_status
    assert live is expected_live
    assert result.verified is expected_live
    get.assert_called_once()
    assert get.call_args.kwargs["timeout"] == 3


def test_generic_verifier_requires_explicit_endpoint_and_does_not_leak(monkeypatch):
    get = Mock()
    monkeypatch.setattr(requests, "get", get)

    result = GenericBearerTokenVerifier().verify("unknown-secret")
    status, live = classify_verification_result(result)

    assert status == "inconclusive"
    assert live is False
    assert result.confidence == 0
    assert "not sent anywhere" in result.detail
    get.assert_not_called()


@pytest.mark.parametrize(
    ("http_status", "expected_status", "expected_live"),
    [(200, "live", True), (401, "invalid", False), (403, "inconclusive", False), (503, "network", False)],
)
def test_generic_verifier_uses_only_the_configured_endpoint(
    monkeypatch, http_status, expected_status, expected_live
):
    get = Mock(return_value=_response(http_status))
    monkeypatch.setattr(requests, "get", get)
    endpoint = "https://verifier.example.test/me"

    result = GenericBearerTokenVerifier().verify(
        "unknown-secret", {"verification_endpoint": endpoint, "timeout": 2}
    )
    status, live = classify_verification_result(result)

    assert (status, live) == (expected_status, expected_live)
    assert get.call_args.args[0] == endpoint
    assert get.call_args.kwargs["timeout"] == 2


def test_slack_rate_limit_is_not_reported_as_invalid(monkeypatch):
    post = Mock(return_value=_response(200, {"ok": False, "error": "ratelimited"}))
    monkeypatch.setattr(requests, "post", post)

    result = SlackTokenVerifier().verify("xoxb-test-secret")
    status, live = classify_verification_result(result)

    assert (status, live) == ("network", False)
    assert result.verified is False
    assert result.error is not None


def test_transport_exception_is_network_and_not_live(monkeypatch):
    monkeypatch.setattr(requests, "get", Mock(side_effect=TimeoutError("timed out")))

    result = GitHubTokenVerifier().verify("ghp_test_secret")
    status, live = classify_verification_result(result)

    assert (status, live) == ("network", False)
    assert result.verified is False
    assert result.error == "timed out"
