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


def _stub_public_dns(monkeypatch):
    """Stub DNS for the C3 SSRF guard to a deterministic PUBLIC address."""
    import socket
    monkeypatch.setattr(
        socket, "getaddrinfo",
        lambda *a, **k: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))],
    )


@pytest.mark.parametrize(
    ("http_status", "expected_status", "expected_live"),
    [(200, "live", True), (401, "invalid", False), (403, "inconclusive", False), (503, "network", False)],
)
def test_generic_verifier_uses_only_the_configured_endpoint(
    monkeypatch, http_status, expected_status, expected_live
):
    get = Mock(return_value=_response(http_status))
    monkeypatch.setattr(requests, "get", get)
    # The C3 guard requires an explicit host allowlist and resolves the host;
    # stub both so the legit flow stays testable offline.
    monkeypatch.setenv("GITSHIELD_VERIFICATION_HOSTS", "verifier.example.test")
    _stub_public_dns(monkeypatch)
    endpoint = "https://verifier.example.test/me"

    result = GenericBearerTokenVerifier().verify(
        "unknown-secret", {"verification_endpoint": endpoint, "timeout": 2}
    )
    status, live = classify_verification_result(result)

    assert (status, live) == (expected_status, expected_live)
    assert get.call_args.args[0] == endpoint
    assert get.call_args.kwargs["timeout"] == 2
    # redirects must be disabled so a 302 cannot bounce to an internal target
    assert get.call_args.kwargs.get("allow_redirects") is False


def test_generic_verifier_blocks_non_allowlisted_host(monkeypatch):
    """C3: a finding-metadata endpoint outside the allowlist must never receive
    the credential - the old code sent the live bearer secret to any host."""
    get = Mock()
    monkeypatch.setattr(requests, "get", get)
    monkeypatch.setenv("GITSHIELD_VERIFICATION_HOSTS", "verifier.example.test")
    _stub_public_dns(monkeypatch)

    result = GenericBearerTokenVerifier().verify(
        "unknown-secret",
        {"verification_endpoint": "https://evil.attacker.test/steal"},
    )
    assert result.verified is False
    assert result.error == "verification_endpoint_blocked"
    get.assert_not_called()


def test_generic_verifier_blocks_plain_http_and_metadata_ip(monkeypatch):
    """C3: https-only, and allowlisted-but-private hosts are refused."""
    import socket
    get = Mock()
    monkeypatch.setattr(requests, "get", get)
    monkeypatch.setenv("GITSHIELD_VERIFICATION_HOSTS", "verifier.example.test")

    http_result = GenericBearerTokenVerifier().verify(
        "unknown-secret",
        {"verification_endpoint": "http://verifier.example.test/me"},
    )
    assert http_result.error == "verification_endpoint_blocked"

    # even allowlisted, a host resolving to a link-private address is refused
    monkeypatch.setattr(
        socket, "getaddrinfo",
        lambda *a, **k: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 80))],
    )
    meta_result = GenericBearerTokenVerifier().verify(
        "unknown-secret",
        {"verification_endpoint": "https://verifier.example.test/latest/meta-data"},
    )
    assert meta_result.error == "verification_endpoint_blocked"
    get.assert_not_called()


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
