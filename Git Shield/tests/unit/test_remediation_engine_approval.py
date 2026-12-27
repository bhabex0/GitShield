"""Remediation dispatch, approval, and post-action verification tests."""
import sys
from types import ModuleType, SimpleNamespace
from unittest.mock import Mock

import pytest
import requests

from src.scanner.remediation_engine import (
    AWSKeyRemediator,
    GitHubTokenRemediator,
    RemediationAction,
    RemediationEngine,
    RemediationResult,
    SlackTokenRemediator,
    StripeKeyRemediator,
    TicketRemediator,
    WebhookRemediator,
    create_default_engine,
)


def _result(*, success: bool = True, verification_status: str = "verified") -> RemediationResult:
    return RemediationResult(
        action="revoke",
        target="credential-reference",
        success=success,
        detail="mock provider result",
        verification_status=verification_status,
    )


def _response(status_code: int, payload: dict | None = None):
    return SimpleNamespace(
        status_code=status_code,
        json=Mock(return_value=payload or {}),
    )


def test_default_engine_keeps_provider_action_registrations_distinct(monkeypatch):
    monkeypatch.delenv("REMEDIATION_WEBHOOK_URL", raising=False)
    engine = create_default_engine()

    assert {
        ("aws_key", "revoke"),
        ("github_token", "revoke"),
        ("slack_token", "revoke"),
        ("stripe_key", "rotate"),
        ("generic", "webhook"),
        ("generic", "ticket"),
    } == set(engine.remediators)


def test_provider_and_action_key_dispatches_to_the_correct_remediator():
    engine = RemediationEngine()
    aws = SimpleNamespace(execute=Mock(return_value=_result()))
    github = SimpleNamespace(execute=Mock(return_value=_result()))
    engine.register_remediator("aws_key", "revoke", aws)
    engine.register_remediator("github_token", "revoke", github)

    aws_result = engine.execute_action(
        RemediationAction("revoke", "aws_key", "aws-reference", requires_approval=False)
    )
    github_result = engine.execute_action(
        RemediationAction("revoke", "github_token", "github-reference", requires_approval=False)
    )

    assert aws_result.success and github_result.success
    aws.execute.assert_called_once_with("aws-reference", {})
    github.execute.assert_called_once_with("github-reference", {})
    with pytest.raises(ValueError, match="already registered"):
        engine.register_remediator("aws", "revoke", github)


def test_auto_execute_does_not_bypass_named_approval():
    engine = RemediationEngine()
    remediator = SimpleNamespace(execute=Mock(return_value=_result()))
    engine.register_remediator("aws_key", "revoke", remediator)
    action = RemediationAction(
        "revoke",
        "aws_key",
        "credential-reference",
        requires_approval=True,
        auto_execute=True,
    )
    engine.queue_action(action)

    assert engine.execute_all_pending() == []
    blocked = engine.execute_action(action)
    assert blocked.success is False
    assert blocked.verification_status == "not_attempted"
    assert engine.get_pending_approvals() == [action]
    remediator.execute.assert_not_called()

    with pytest.raises(ValueError, match="approver"):
        engine.approve_and_execute(0, " ")

    approved = engine.approve_and_execute(0, "security-analyst")
    assert approved is not None
    assert approved.success is True
    assert approved.verification_status == "verified"
    assert approved.approver == "security-analyst"
    assert action.approved is True
    assert action.approver == "security-analyst"
    remediator.execute.assert_called_once()


def test_engine_rejects_success_without_post_action_verification():
    engine = RemediationEngine()
    remediator = SimpleNamespace(
        execute=Mock(return_value=_result(success=True, verification_status="unverified"))
    )
    engine.register_remediator("github_token", "revoke", remediator)

    result = engine.execute_action(
        RemediationAction("revoke", "github_token", "credential-reference", requires_approval=False)
    )

    assert result.success is False
    assert result.verification_status == "unverified"
    assert "Post-action verification" in result.error


@pytest.mark.parametrize(
    ("check_status", "expected_success", "expected_verification"),
    [(401, True, "verified"), (200, False, "failed"), (503, False, "unverified")],
)
def test_github_revocation_requires_independent_verification(
    monkeypatch, check_status, expected_success, expected_verification
):
    delete = Mock(return_value=_response(204))
    get = Mock(return_value=_response(check_status))
    monkeypatch.setattr(requests, "delete", delete)
    monkeypatch.setattr(requests, "get", get)

    result = GitHubTokenRemediator().execute(
        "github-token-reference",
        {"oauth_client_id": "client-id", "oauth_client_secret": "client-secret"},
    )

    assert result.success is expected_success
    assert result.verification_status == expected_verification
    assert delete.call_args.kwargs["auth"] == ("client-id", "client-secret")
    assert delete.call_args.kwargs["json"] == {"access_token": "github-token-reference"}
    get.assert_called_once()


@pytest.mark.parametrize(
    ("key_status", "expected_success", "expected_verification"),
    [("Inactive", True, "verified"), ("Active", False, "failed")],
)
def test_aws_deactivation_reads_back_key_status(
    monkeypatch, key_status, expected_success, expected_verification
):
    iam = SimpleNamespace(
        update_access_key=Mock(),
        list_access_keys=Mock(return_value={
            "AccessKeyMetadata": [{"AccessKeyId": "AKIA-TEST", "Status": key_status}]
        }),
    )
    boto3 = ModuleType("boto3")
    boto3.client = Mock(return_value=iam)
    monkeypatch.setitem(sys.modules, "boto3", boto3)

    result = AWSKeyRemediator().execute("AKIA-TEST", {"iam_user": "example-user"})

    assert result.success is expected_success
    assert result.verification_status == expected_verification
    iam.update_access_key.assert_called_once_with(
        UserName="example-user", AccessKeyId="AKIA-TEST", Status="Inactive"
    )
    iam.list_access_keys.assert_called_once_with(UserName="example-user")


def test_slack_revocation_requires_auth_test_rejection(monkeypatch):
    post = Mock(side_effect=[
        _response(200, {"ok": True, "revoked": True}),
        _response(200, {"ok": False, "error": "invalid_auth"}),
    ])
    monkeypatch.setattr(requests, "post", post)

    result = SlackTokenRemediator(admin_token="admin-token").execute("slack-token-reference")

    assert result.success is True
    assert result.verification_status == "verified"
    assert post.call_count == 2
    assert post.call_args_list[0].args[0].endswith("/auth.revoke")
    assert post.call_args_list[1].args[0].endswith("/auth.test")


def test_ticket_result_supports_ticket_metadata(monkeypatch):
    create_ticket = Mock(return_value={
        "status": "created",
        "detail": "created",
        "ticket_id": "SEC-123",
        "ticket_url": "https://jira.example.test/SEC-123",
    })
    monkeypatch.setattr("src.scanner.ticketing.jira_create_ticket", create_ticket)

    result = TicketRemediator("jira").execute("finding-reference", {"finding": {}})

    assert result.success is True
    assert result.ticket_id == "SEC-123"
    assert result.ticket_url == "https://jira.example.test/SEC-123"
    assert result.verification_status == "not_applicable"


def test_generic_and_manual_providers_do_not_claim_remediation(monkeypatch):
    post = Mock(return_value=_response(202))
    monkeypatch.setattr(requests, "post", post)

    webhook = WebhookRemediator("https://soar.example.test/remediate").execute("reference")
    stripe = StripeKeyRemediator().execute("stripe-reference")

    assert webhook.success is False
    assert webhook.verification_status == "unverified"
    assert "remains unverified" in webhook.detail
    assert stripe.success is False
    assert stripe.verification_status == "manual_required"
    post.assert_called_once()
