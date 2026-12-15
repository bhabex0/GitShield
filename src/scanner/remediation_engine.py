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
    ticket_id: str | None = None
    ticket_url: str | None = None
    # verified, failed, unverified, not_attempted, manual_required, not_applicable
    verification_status: str = "unverified"


@dataclass
class RemediationAction:
    action_type: str  # revoke, rotate, invalidate, ticket, notify
    target_type: str  # aws_key, github_token, slack_token, stripe_key, generic
    target_identifier: str
    requires_approval: bool = True
    auto_execute: bool = False
    context: dict[str, Any] = field(default_factory=dict)
    approved: bool = False
    approver: str | None = None


class BaseRemediator(ABC):
    """Base class for remediation actions."""

    @abstractmethod
    def execute(self, target: str, context: dict[str, Any] | None = None) -> RemediationResult:
        ...


class AWSKeyRemediator(BaseRemediator):
    """Revoke/deactivate AWS access keys via IAM."""

    def execute(self, target: str, context: dict[str, Any] | None = None) -> RemediationResult:
        context = context or {}
        iam_user = str(context.get("iam_user", "")).strip()
        if not iam_user:
            return RemediationResult(
                action="revoke",
                target=target,
                success=False,
                detail="iam_user is required; no AWS request was made",
                verification_status="not_attempted",
                timestamp=datetime_utc_now(),
            )
        try:
            import boto3

            iam = boto3.client("iam", region_name=context.get("region", "us-east-1"))
            iam.update_access_key(
                UserName=iam_user,
                AccessKeyId=target,
                Status="Inactive",
            )
            try:
                response = iam.list_access_keys(UserName=iam_user)
                keys = response.get("AccessKeyMetadata", [])
                key = next((item for item in keys if item.get("AccessKeyId") == target), None)
            except Exception as exc:
                return RemediationResult(
                    action="revoke",
                    target=target,
                    success=False,
                    detail="AWS deactivation was requested but post-action verification failed",
                    error=f"{type(exc).__name__}: {exc}",
                    verification_status="unverified",
                    timestamp=datetime_utc_now(),
                )
            if key and key.get("Status") == "Inactive":
                return RemediationResult(
                    action="revoke",
                    target=target,
                    success=True,
                    detail=f"AWS access key deactivation verified for user {iam_user}",
                    verification_status="verified",
                    timestamp=datetime_utc_now(),
                )
            return RemediationResult(
                action="revoke",
                target=target,
                success=False,
                detail="AWS did not confirm that the access key is inactive",
                verification_status="failed",
                timestamp=datetime_utc_now(),
            )
        except ImportError:
            return RemediationResult(
                action="revoke",
                target=target,
                success=False,
                detail="boto3 not installed",
                error="Missing dependency: boto3",
                verification_status="not_attempted",
                timestamp=datetime_utc_now()
            )
        except Exception as e:
            return RemediationResult(
                action="revoke",
                target=target,
                success=False,
                detail=str(e),
                error=type(e).__name__,
                verification_status="unverified",
                timestamp=datetime_utc_now()
            )


class GitHubTokenRemediator(BaseRemediator):
    """Revoke GitHub personal access tokens."""

    def __init__(self, admin_token: str | None = None):
        self.admin_token = admin_token or os.getenv("GITHUB_ADMIN_TOKEN", "")

    def execute(self, target: str, context: dict[str, Any] | None = None) -> RemediationResult:
        context = context or {}
        client_id = str(context.get("oauth_client_id") or context.get("oauth_app_id") or "").strip()
        client_secret = str(context.get("oauth_client_secret", "")).strip()
        if not client_id or not client_secret:
            return RemediationResult(
                action="revoke",
                target=target,
                success=False,
                detail="OAuth client credentials are required; manual GitHub token rotation is required",
                verification_status="manual_required",
                timestamp=datetime_utc_now(),
            )
        try:
            import requests

            resp = requests.delete(
                f"https://api.github.com/applications/{client_id}/token",
                auth=(client_id, client_secret),
                json={"access_token": target},
                timeout=30,
            )
            if resp.status_code not in (200, 204):
                return RemediationResult(
                    action="revoke",
                    target=target,
                    success=False,
                    detail=f"GitHub revocation API returned {resp.status_code}",
                    verification_status="failed",
                    timestamp=datetime_utc_now()
                )

            # A 204 only acknowledges the request.  Independently check that the
            # credential can no longer authenticate before claiming success.
            try:
                check = requests.get(
                    "https://api.github.com/user",
                    headers={
                        "Authorization": f"Bearer {target}",
                        "User-Agent": "gitshield-remediation-verifier",
                    },
                    timeout=30,
                )
            except Exception as exc:
                return RemediationResult(
                    action="revoke",
                    target=target,
                    success=False,
                    detail="GitHub revocation was requested but post-action verification failed",
                    error=f"{type(exc).__name__}: {exc}",
                    verification_status="unverified",
                    timestamp=datetime_utc_now(),
                )
            if check.status_code == 401:
                return RemediationResult(
                    action="revoke",
                    target=target,
                    success=True,
                    detail="GitHub token revocation verified by a rejected /user request",
                    verification_status="verified",
                    timestamp=datetime_utc_now(),
                )
            return RemediationResult(
                action="revoke",
                target=target,
                success=False,
                detail=(
                    "GitHub token still authenticates after revocation"
                    if check.status_code == 200
                    else f"GitHub post-action verification was inconclusive ({check.status_code})"
                ),
                verification_status="failed" if check.status_code == 200 else "unverified",
                timestamp=datetime_utc_now(),
            )
        except Exception as e:
            return RemediationResult(
                action="revoke",
                target=target,
                success=False,
                detail=str(e),
                error=type(e).__name__,
                verification_status="unverified",
                timestamp=datetime_utc_now()
            )


class SlackTokenRemediator(BaseRemediator):
    """Revoke Slack tokens via auth.revoke endpoint."""

    def __init__(self, admin_token: str | None = None):
        self.admin_token = admin_token or os.getenv("SLACK_ADMIN_TOKEN", "")

    def execute(self, target: str, context: dict[str, Any] | None = None) -> RemediationResult:
        if not self.admin_token:
            return RemediationResult(
                action="revoke",
                target=target,
                success=False,
                detail="Slack admin token is not configured; manual revocation is required",
                verification_status="manual_required",
                timestamp=datetime_utc_now(),
            )
        try:
            import requests

            resp = requests.post(
                "https://slack.com/api/auth.revoke",
                headers={"Authorization": f"Bearer {self.admin_token}"},
                data={"token": target},
                timeout=30
            )
            data = resp.json() if resp.status_code == 200 else {}
            if resp.status_code != 200 or not data.get("ok"):
                detail = (
                    f"Slack API: {data.get('error', 'unknown')}"
                    if resp.status_code == 200 else f"Slack API returned {resp.status_code}"
                )
                return RemediationResult(
                    action="revoke",
                    target=target,
                    success=False,
                    detail=detail,
                    verification_status="failed",
                    timestamp=datetime_utc_now()
                )

            check = requests.post(
                "https://slack.com/api/auth.test",
                headers={"Authorization": f"Bearer {target}"},
                timeout=30,
            )
            data = check.json() if check.status_code == 200 else {}
            invalid_errors = {
                "account_inactive", "invalid_auth", "not_authed",
                "token_expired", "token_revoked",
            }
            if data.get("error") in invalid_errors:
                return RemediationResult(
                    action="revoke",
                    target=target,
                    success=True,
                    detail="Slack token revocation verified by auth.test",
                    verification_status="verified",
                    timestamp=datetime_utc_now(),
                )
            still_live = bool(data.get("ok"))
            return RemediationResult(
                action="revoke",
                target=target,
                success=False,
                detail=(
                    "Slack token is still active after revocation" if still_live
                    else "Slack post-action verification was inconclusive"
                ),
                verification_status="failed" if still_live else "unverified",
                timestamp=datetime_utc_now(),
            )
        except Exception as e:
            return RemediationResult(
                action="revoke",
                target=target,
                success=False,
                detail=str(e),
                error=type(e).__name__,
                verification_status="unverified",
                timestamp=datetime_utc_now()
            )


class StripeKeyRemediator(BaseRemediator):
    """Revoke Stripe API keys."""

    def __init__(self, admin_key: str | None = None):
        self.admin_key = admin_key or os.getenv("STRIPE_ADMIN_KEY", "")

    def execute(self, target: str, context: dict[str, Any] | None = None) -> RemediationResult:
        # Stripe does not offer arbitrary secret-key revocation through this API.
        # Never turn this manual workflow into a claimed successful rotation.
        return RemediationResult(
            action="rotate",
            target=target,
            success=False,
            detail="Stripe key rotation requires manual dashboard action and independent verification",
            verification_status="manual_required",
            timestamp=datetime_utc_now())


class WebhookRemediator(BaseRemediator):
    """Send remediation requests to a generic webhook (SOAR, ticketing, etc.)."""

    def __init__(self, webhook_url: str, secret: str | None = None):
        self.webhook_url = webhook_url
        self.secret = secret or os.getenv("REMEDIATION_WEBHOOK_SECRET", "")

    def execute(self, target: str, context: dict[str, Any] | None = None) -> RemediationResult:
        if not self.webhook_url:
            return RemediationResult(
                action="webhook",
                target=target,
                success=False,
                detail="Remediation webhook URL is not configured",
                error="Missing webhook URL",
                verification_status="not_attempted",
                timestamp=datetime_utc_now(),
            )
        import hmac
        import hashlib

        try:
            import requests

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
                success=False,
                detail="Webhook accepted the request; credential remediation remains unverified",
                verification_status="unverified",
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
                verification_status="not_applicable",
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
    """Orchestrate provider-specific remediation with explicit approval gates."""

    _CREDENTIAL_MUTATIONS = {"revoke", "rotate", "deactivate", "invalidate"}
    _TARGET_ALIASES = {
        "aws": "aws_key",
        "github": "github_token",
        "slack": "slack_token",
        "stripe": "stripe_key",
        "generic_bearer": "generic",
    }

    def __init__(self):
        self.actions: list[RemediationAction] = []
        self.results: list[RemediationResult] = []
        self.remediators: dict[tuple[str, str], BaseRemediator] = {}

    @classmethod
    def _key(cls, target_type: str, action_type: str) -> tuple[str, str]:
        target = str(target_type).strip().lower()
        return cls._TARGET_ALIASES.get(target, target), str(action_type).strip().lower()

    def register_remediator(
        self,
        target_type: str,
        action_type: str,
        remediator: BaseRemediator,
    ) -> None:
        """Register one remediator for a provider/target and action pair."""
        key = self._key(target_type, action_type)
        if not all(key):
            raise ValueError("target_type and action_type are required")
        if key in self.remediators:
            raise ValueError(f"A remediator is already registered for {key[0]}:{key[1]}")
        self.remediators[key] = remediator

    def queue_action(self, action: RemediationAction) -> None:
        """Queue a remediation action."""
        self.actions.append(action)

    @staticmethod
    def _is_approved(action: RemediationAction) -> bool:
        return action.approved and bool(str(action.approver or "").strip())

    def execute_action(self, action: RemediationAction) -> RemediationResult:
        """Execute an action only after any required explicit approval.

        For credential mutations, ``success=True`` also requires the remediator
        to return ``verification_status='verified'``.  A successful API request
        alone is not proof that the credential was revoked or rotated.
        """
        if action.requires_approval and not self._is_approved(action):
            return RemediationResult(
                action=action.action_type,
                target=action.target_identifier,
                success=False,
                detail="Explicit named approval is required before execution",
                verification_status="not_attempted",
                timestamp=datetime_utc_now()
            )

        key = self._key(action.target_type, action.action_type)
        remediator = self.remediators.get(key)
        if not remediator:
            return RemediationResult(
                action=action.action_type,
                target=action.target_identifier,
                success=False,
                detail=f"No remediator registered for provider/action: {key[0]}:{key[1]}",
                verification_status="not_attempted",
                timestamp=datetime_utc_now()
            )

        try:
            result = remediator.execute(action.target_identifier, action.context)
        except Exception as exc:
            result = RemediationResult(
                action=action.action_type,
                target=action.target_identifier,
                success=False,
                detail="Remediator raised an exception",
                error=f"{type(exc).__name__}: {exc}",
                verification_status="unverified",
                timestamp=datetime_utc_now(),
            )
        result.approver = action.approver or result.approver
        if action.action_type.lower() in self._CREDENTIAL_MUTATIONS and result.success:
            if result.verification_status != "verified":
                result.success = False
                result.error = result.error or "Post-action verification did not confirm remediation"
                result.detail = f"{result.detail}; post-action verification is required"
        self.results.append(result)
        return result

    def execute_all_pending(self) -> list[RemediationResult]:
        """Execute auto-execute actions, skipping any still awaiting approval."""
        results: list[RemediationResult] = []
        for action in self.actions:
            if action.auto_execute and (
                not action.requires_approval or self._is_approved(action)
            ):
                results.append(self.execute_action(action))
        return results

    def get_pending_approvals(self) -> list[RemediationAction]:
        """Get actions requiring manual approval, including auto-execute ones."""
        return [
            action for action in self.actions
            if action.requires_approval and not self._is_approved(action)
        ]

    def approve_and_execute(self, action_index: int, approver: str) -> RemediationResult | None:
        """Record a named approval, execute the pending action, and return its result."""
        if not str(approver or "").strip():
            raise ValueError("approver is required")
        pending = self.get_pending_approvals()
        if 0 <= action_index < len(pending):
            action = pending[action_index]
            action.approved = True
            action.approver = str(approver).strip()
            return self.execute_action(action)
        return None


def datetime_utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def create_default_engine() -> RemediationEngine:
    """Create a RemediationEngine with default remediators."""
    engine = RemediationEngine()

    # Provider/target + action keys prevent the three revoke implementations
    # from overwriting one another.
    engine.register_remediator("aws_key", "revoke", AWSKeyRemediator())
    engine.register_remediator("github_token", "revoke", GitHubTokenRemediator())
    engine.register_remediator("slack_token", "revoke", SlackTokenRemediator())
    engine.register_remediator("stripe_key", "rotate", StripeKeyRemediator())
    engine.register_remediator("generic", "webhook", WebhookRemediator(
        webhook_url=os.getenv("REMEDIATION_WEBHOOK_URL", "")
    ))
    engine.register_remediator("generic", "ticket", TicketRemediator(system="jira"))

    return engine
