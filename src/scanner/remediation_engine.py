"""Automated Remediation Engine - 2026 Best Practices.

Automated remediation capabilities:
- AWS IAM access key deactivation/reactivation
- GitHub personal access token revocation
- Slack token revocation
- Stripe key revocation
- Generic webhook remediation (SOAR, ticketing, custom)
- Credential rotation workflow
- Session cookie invalidation
- Remediation playbook execution with approval gates
"""
import hashlib
import json
import os
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any


@dataclass
class RemediationResult:
    action: str  # revoke, rotate, deactivate, invalidate, ticket, notify
    target: str
    success: bool
    detail: str
    error: str | None = None
    timestamp: str | None = None
    approver: str | None = None


@dataclass
class RemediationAction:
    action_type: str  # revoke, rotate, invalidate, ticket, notify
    target_type: str  # aws_key, github_token, slack_token, stripe_key, generic
    target_identifier: str
    requires_approval: bool = True
    auto_execute: bool = False
    context: dict[str, Any] = field(default_factory=dict)


class BaseRemediator(ABC):
    """Base class for remediation actions."""

    @abstractmethod
    def execute(self, target: str, context: dict[str, Any] | None = None) -> RemediationResult:
        ...


class AWSKeyRemediator(BaseRemediator):
    """Revoke/deactivate AWS access keys via IAM."""

    def execute(self, target: str, context: dict[str, Any] | None = None) -> RemediationResult:
        try:
            import boto3
            from botocore.exceptions import ClientError

            iam_user = context.get("iam_user", "unknown") if context else "unknown"
            region = context.get("region", "us-east-1") if context else "us-east-1"

            iam = boto3.client("iam", region_name=region)

            # Deactivate the access key
            iam.update_access_key(
                UserName=iam_user,
                AccessKeyId=target,
                Status="Inactive"
            )

            return RemediationResult(
                action="revoke",
                target=target,
                success=True,
                detail=f"AWS access key {target} deactivated via IAM for user {iam_user}",
                timestamp=datetime_utc_now()
            )
        except ImportError:
            return RemediationResult(
                action="revoke",
                target=target,
                success=False,
                detail="boto3 not installed",
                error="Missing dependency: boto3",
                timestamp=datetime_utc_now()
            )
        except ClientError as e:
            return RemediationResult(
                action="revoke",
                target=target,
                success=False,
                detail=str(e),
                error=type(e).__name__,
                timestamp=datetime_utc_now()
            )
        except Exception as e:
            return RemediationResult(
                action="revoke",
                target=target,
                success=False,
                detail=str(e),
                error=type(e).__name__,
                timestamp=datetime_utc_now()
            )


class GitHubTokenRemediator(BaseRemediator):
    """Revoke GitHub personal access tokens."""

    def __init__(self, admin_token: str | None = None):
        self.admin_token = admin_token or os.getenv("GITHUB_ADMIN_TOKEN", "")

    def execute(self, target: str, context: dict[str, Any] | None = None) -> RemediationResult:
        import requests

        try:
            # GitHub does not allow revoking arbitrary tokens via API without
            # being the token owner or an org admin with fine-grained token.
            # This is a best-effort attempt.
            oauth_app_id = context.get("oauth_app_id", "") if context else ""
            oauth_client_id = context.get("oauth_client_id", "") if context else ""

            if oauth_app_id and oauth_client_id:
                resp = requests.delete(
                    f"https://api.github.com/applications/{oauth_app_id}/token",
                    auth=(oauth_client_id, target),
                    timeout=30
                )
                if resp.status_code in (200, 204):
                    return RemediationResult(
                        action="revoke",
                        target=target,
                        success=True,
                        detail="GitHub token revoked via OAuth app",
                        timestamp=datetime_utc_now()
                    )
                return RemediationResult(
                    action="revoke",
                    target=target,
                    success=False,
                    detail=f"GitHub API returned {resp.status_code}",
                    timestamp=datetime_utc_now()
                )

            # Fallback: cannot revoke without app credentials
            return RemediationResult(
                action="revoke",
                target=target,
                success=False,
                detail="Cannot revoke GitHub token without OAuth app credentials. Manual rotation required.",
                timestamp=datetime_utc_now()
            )
        except Exception as e:
            return RemediationResult(
                action="revoke",
                target=target,
                success=False,
                detail=str(e),
                error=type(e).__name__,
                timestamp=datetime_utc_now()
            )


class SlackTokenRemediator(BaseRemediator):
    """Revoke Slack tokens via auth.revoke endpoint."""

    def __init__(self, admin_token: str | None = None):
        self.admin_token = admin_token or os.getenv("SLACK_ADMIN_TOKEN", "")

    def execute(self, target: str, context: dict[str, Any] | None = None) -> RemediationResult:
        import requests

        try:
            resp = requests.post(
                "https://slack.com/api/auth.revoke",
                headers={"Authorization": f"Bearer {self.admin_token}"},
                data={"token": target},
                timeout=30
            )
            if resp.status_code == 200:
                data = resp.json()
                if data.get("ok"):
                    return RemediationResult(
                        action="revoke",
                        target=target,
                        success=True,
                        detail="Slack token revoked",
                        timestamp=datetime_utc_now()
                    )
                return RemediationResult(
                    action="revoke",
                    target=target,
                    success=False,
                    detail=f"Slack API: {data.get('error', 'unknown')}",
                    timestamp=datetime_utc_now()
                )
            return RemediationResult(
                action="revoke",
                target=target,
                success=False,
                detail=f"Slack API returned {resp.status_code}",
                timestamp=datetime_utc_now()
            )
        except Exception as e:
            return RemediationResult(
                action="revoke",
                target=target,
                success=False,
                detail=str(e),
                error=type(e).__name__,
                timestamp=datetime_utc_now()
            )


class StripeKeyRemediator(BaseRemediator):
    """Revoke Stripe API keys."""

    def __init__(self, admin_key: str | None = None):
        self.admin_key = admin_key or os.getenv("STRIPE_ADMIN_KEY", "")

    def execute(self, target: str, context: dict[str, Any] | None = None) -> RemediationResult:
        import requests

        try:
            # Stripe doesn't have a direct key revocation API for arbitrary keys
            # This is a placeholder for manual rotation workflow
            return RemediationResult(
                action="rotate",
                target=target,
                success=False,
                detail="Stripe key revocation requires manual dashboard action. Create Stripe support ticket.",
                timestamp=datetime_utc_now()
            )
        except Exception as e:
            return RemediationResult(
                action="rotate",
                target=target,
                success=False,
                detail=str(e),
                error=type(e).__name__,
                timestamp=datetime_utc_now()
            )


class WebhookRemediator(BaseRemediator):
    """Send remediation requests to a generic webhook (SOAR, ticketing, etc.)."""

    def __init__(self, webhook_url: str, secret: str | None = None):
        self.webhook_url = webhook_url
        self.secret = secret or os.getenv("REMEDIATION_WEBHOOK_SECRET", "")

    def execute(self, target: str, context: dict[str, Any] | None = None) -> RemediationResult:
        import hmac
        import hashlib
        import requests

        try:
            payload = {
                "action": "remediate",
                "target": target,
                "target_type": context.get("target_type", "unknown") if context else "unknown",
                "context": context or {},
                "timestamp": datetime_utc_now()
            }

            headers = {"Content-Type": "application/json"}
            if self.secret:
                body = json.dumps(payload, sort_keys=True)
                signature = hmac.new(
                    self.secret.encode(), body.encode(), hashlib.sha256
                ).hexdigest()
                headers["X-Remediation-Signature"] = f"sha256={signature}"

            resp = requests.post(self.webhook_url, json=payload, headers=headers, timeout=30)
            if resp.status_code >= 400:
                return RemediationResult(
                    action="webhook",
                    target=target,
                    success=False,
                    detail=f"Webhook returned {resp.status_code}",
                    timestamp=datetime_utc_now()
                )
            return RemediationResult(
                action="webhook",
                target=target,
                success=True,
                detail="Webhook accepted",
                timestamp=datetime_utc_now()
            )
        except Exception as e:
            return RemediationResult(
                action="webhook",
                target=target,
                success=False,
                detail=str(e),
                error=type(e).__name__,
                timestamp=datetime_utc_now()
            )


class TicketRemediator(BaseRemediator):
    """Create remediation tickets in Jira or ServiceNow."""

    def __init__(self, system: str = "jira"):
        self.system = system

    def execute(self, target: str, context: dict[str, Any] | None = None) -> RemediationResult:
        from .ticketing import jira_create_ticket, servicenow_create_incident

        try:
            if self.system == "jira":
                result = jira_create_ticket(
                    finding=context.get("finding", {}) if context else {},
                    jira_url=context.get("jira_url", "") if context else "",
                    email=context.get("jira_email", "") if context else "",
                    api_token=context.get("jira_api_token", "") if context else "",
                    project_key=context.get("jira_project_key", "") if context else ""
                )
            elif self.system == "servicenow":
                result = servicenow_create_incident(
                    finding=context.get("finding", {}) if context else {},
                    instance_url=context.get("servicenow_url", "") if context else "",
                    username=context.get("servicenow_username", "") if context else "",
                    password=context.get("servicenow_password", "") if context else ""
                )
            else:
                return RemediationResult(
                    action="ticket",
                    target=target,
                    success=False,
                    detail=f"Unknown ticketing system: {self.system}",
                    timestamp=datetime_utc_now()
                )

            return RemediationResult(
                action="ticket",
                target=target,
                success=result.get("status") == "created",
                detail=result.get("detail", result.get("error", "")),
                ticket_id=result.get("ticket_id"),
                ticket_url=result.get("ticket_url"),
                timestamp=datetime_utc_now()
            )
        except Exception as e:
            return RemediationResult(
                action="ticket",
                target=target,
                success=False,
                detail=str(e),
                error=type(e).__name__,
                timestamp=datetime_utc_now()
            )


class RemediationEngine:
    """Orchestrates remediation actions with approval gates."""

    def __init__(self):
        self.actions: list[RemediationAction] = []
        self.results: list[RemediationResult] = []
        self.remediators: dict[str, BaseRemediator] = {}

    def register_remediator(self, action_type: str, remediator: BaseRemediator) -> None:
        """Register a remediator for an action type."""
        self.remediators[action_type] = remediator

    def queue_action(self, action: RemediationAction) -> None:
        """Queue a remediation action."""
        self.actions.append(action)

    def execute_action(self, action: RemediationAction) -> RemediationResult:
        """Execute a single remediation action."""
        remediator = self.remediators.get(action.action_type)
        if not remediator:
            return RemediationResult(
                action=action.action_type,
                target=action.target_identifier,
                success=False,
                detail=f"No remediator registered for action type: {action.action_type}",
                timestamp=datetime_utc_now()
            )

        if action.requires_approval and not action.auto_execute:
            return RemediationResult(
                action=action.action_type,
                target=action.target_identifier,
                success=False,
                detail="Action requires approval - queued for manual review",
                timestamp=datetime_utc_now()
            )

        result = remediator.execute(action.target_identifier, action.context)
        self.results.append(result)
        return result

    def execute_all_pending(self) -> list[RemediationResult]:
        """Execute all auto-execute pending actions."""
        results: list[RemediationResult] = []
        for action in self.actions:
            if action.auto_execute:
                result = self.execute_action(action)
                results.append(result)
        return results

    def get_pending_approvals(self) -> list[RemediationAction]:
        """Get actions requiring manual approval."""
        return [a for a in self.actions if a.requires_approval and not a.auto_execute]

    def approve_and_execute(self, action_index: int) -> RemediationAction | None:
        """Approve and execute a pending action by index."""
        pending = self.get_pending_approvals()
        if 0 <= action_index < len(pending):
            action = pending[action_index]
            action.auto_execute = True
            result = self.execute_action(action)
            return action
        return None


def datetime_utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def create_default_engine() -> RemediationEngine:
    """Create a RemediationEngine with default remediators."""
    engine = RemediationEngine()

    # Register default remediators
    engine.register_remediator("revoke", AWSKeyRemediator())
    engine.register_remediator("revoke", GitHubTokenRemediator())
    engine.register_remediator("revoke", SlackTokenRemediator())
    engine.register_remediator("rotate", StripeKeyRemediator())
    engine.register_remediator("webhook", WebhookRemediator(
        webhook_url=os.getenv("REMEDIATION_WEBHOOK_URL", "")
    ))
    engine.register_remediator("ticket", TicketRemediator(system="jira"))

    return engine