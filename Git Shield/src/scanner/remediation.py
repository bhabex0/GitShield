"""Automated remediation framework.

2026 best practice: When a live secret is confirmed, automatically:
1. Rotate/revoke the credential via provider API
2. Invalidate session cookies/tokens
3. Create incident ticket
4. Notify the owner team

Supports AWS (IAM), GitHub (token revocation), and generic webhook remediation.
"""
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any


@dataclass
class RemediationResult:
    action: str  # rotate, revoke, invalidate, ticket, notify
    target: str
    success: bool
    detail: str
    error: str | None = None


class RemediationAction(ABC):
    @abstractmethod
    def execute(self, target: str, context: dict[str, Any] | None = None) -> RemediationResult:
        ...


class AWSKeyRevoker(RemediationAction):
    """Revoke an AWS access key by deactivating it via IAM."""

    def execute(self, target: str, context: dict[str, Any] | None = None) -> RemediationResult:
        try:
            import boto3
            from botocore.exceptions import ClientError

            # target is the access key ID
            iam = boto3.client("iam", region_name="us-east-1")
            # Find the user associated with the key
            try:
                response = iam.list_access_keys(UserName=context.get(
                    "iam_user", "")) if context and context.get("iam_user") else None
            except ClientError:
                pass

            # Deactivate the key
            iam.update_access_key(
                UserName=context.get("iam_user", "unknown"),
                AccessKeyId=target,
                Status="Inactive",
            )
            return RemediationResult(
                action="revoke",
                target=target,
                success=True,
                detail="AWS access key deactivated via IAM",
            )
        except ImportError:
            return RemediationResult(
                action="revoke",
                target=target,
                success=False,
                detail="boto3 not installed",
                error="Missing dependency",
            )
        except Exception as e:
            return RemediationResult(
                action="revoke",
                target=target,
                success=False,
                detail=str(e),
                error=type(e).__name__,
            )


class GitHubTokenRevoker(RemediationAction):
    """Revoke a GitHub personal access token via the GitHub API."""

    def __init__(self, github_token: str):
        self.github_token = github_token

    def execute(self, target: str, context: dict[str, Any] | None = None) -> RemediationResult:
        import requests

        try:
            # GitHub does not allow revoking arbitrary tokens via API without
            # being the token owner or an org admin with fine-grained token.
            # This is a best-effort attempt; in production use GitHub App or org token.
            resp = requests.delete(
                f"https://api.github.com/applications/{context.get('oauth_app_id', '')}/token",
                auth=(context.get("oauth_client_id", ""), target),
                timeout=30,
            )
            if resp.status_code in (200, 204):
                return RemediationResult(
                    action="revoke",
                    target=target,
                    success=True,
                    detail="GitHub token revoked",
                )
            return RemediationResult(
                action="revoke",
                target=target,
                success=False,
                detail=f"GitHub API returned {resp.status_code}",
            )
        except Exception as e:
            return RemediationResult(
                action="revoke",
                target=target,
                success=False,
                detail=str(e),
                error=type(e).__name__,
            )


class WebhookRemediator(RemediationAction):
    """Send remediation requests to a generic webhook (SOAR, ticketing, etc.)."""

    def __init__(self, webhook_url: str):
        self.webhook_url = webhook_url

    def execute(self, target: str, context: dict[str, Any] | None = None) -> RemediationResult:
        import requests

        try:
            payload = {
                "action": "remediate",
                "target": target,
                "context": context or {},
            }
            resp = requests.post(self.webhook_url, json=payload, timeout=30)
            if resp.status_code >= 400:
                return RemediationResult(
                    action="webhook",
                    target=target,
                    success=False,
                    detail=f"Webhook returned {resp.status_code}",
                )
            return RemediationResult(
                action="webhook",
                target=target,
                success=True,
                detail="Webhook accepted",
            )
        except Exception as e:
            return RemediationResult(
                action="webhook",
                target=target,
                success=False,
                detail=str(e),
                error=type(e).__name__,
            )


def remediate_finding(
    finding_type: str,
    target: str,
    actions: list[RemediationAction],
    context: dict[str, Any] | None = None,
) -> list[RemediationResult]:
    """Run all remediation actions for a finding."""
    results = []
    for action in actions:
        results.append(action.execute(target, context))
    return results
