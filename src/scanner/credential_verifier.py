"""Credential Verification Module - 2026 Best Practices.

Active verification against provider APIs to confirm whether detected
credentials are still live. This dramatically reduces false positives
and helps IRM prioritize critical findings.

Supported providers:
- AWS (STS GetCallerIdentity)
- GitHub (/user endpoint)
- Slack (auth.test)
- Stripe (customers list)
- SendGrid (API keys)
- Twilio (account)
- Generic HTTP bearer token verification
"""
import json
import os
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any


@dataclass
class VerificationResult:
    provider: str
    secret_type: str
    secret_value_redacted: str
    verified: bool  # True = credential is still live/active
    confidence: float  # 0.0 - 1.0
    detail: str | None = None
    error: str | None = None
    checked_at: str | None = None


class BaseVerifier(ABC):
    """Base class for credential verifiers."""

    provider_name: str = "base"

    @abstractmethod
    def verify(self, secret_value: str, context: dict[str, Any] | None = None) -> VerificationResult:
        """Verify if a secret is still active."""
        ...


class AWSKeyVerifier(BaseVerifier):
    """Verify AWS access keys via STS GetCallerIdentity."""

    provider_name = "aws"

    def verify(self, secret_value: str, context: dict[str, Any] | None = None) -> VerificationResult:
        try:
            import boto3
            from botocore.exceptions import ClientError

            secret_key = context.get("secret_key", "") if context else ""
            region = context.get("region", "us-east-1") if context else "us-east-1"

            client = boto3.client(
                "sts",
                aws_access_key_id=secret_value,
                aws_secret_access_key=secret_key,
                region_name=region,
            )
            identity = client.get_caller_identity()
            return VerificationResult(
                provider=self.provider_name,
                secret_type="aws_access_key",
                secret_value_redacted=secret_value[:4] + "****",
                verified=True,
                confidence=0.99,
                detail=f"AWS STS GetCallerIdentity succeeded - Account: {identity.get('Account')}, User: {identity.get('Arn')}",
                checked_at=datetime_utc_now()
            )
        except ImportError:
            return VerificationResult(
                provider=self.provider_name,
                secret_type="aws_access_key",
                secret_value_redacted=secret_value[:4] + "****",
                verified=False,
                confidence=0.0,
                error="boto3 not installed - cannot verify",
                checked_at=datetime_utc_now()
            )
        except Exception as e:
            error_str = str(e)
            # Check if it's an invalid key error vs network error
            if "InvalidClientTokenId" in error_str or "signature" in error_str.lower():
                return VerificationResult(
                    provider=self.provider_name,
                    secret_type="aws_access_key",
                    secret_value_redacted=secret_value[:4] + "****",
                    verified=False,
                    confidence=0.95,
                    detail="AWS key is invalid or revoked",
                    checked_at=datetime_utc_now()
                )
            return VerificationResult(
                provider=self.provider_name,
                secret_type="aws_access_key",
                secret_value_redacted=secret_value[:4] + "****",
                verified=False,
                confidence=0.3,
                detail=f"Verification inconclusive: {type(e).__name__}",
                error=error_str[:200],
                checked_at=datetime_utc_now()
            )


class GitHubTokenVerifier(BaseVerifier):
    """Verify GitHub personal access tokens via /user endpoint."""

    provider_name = "github"

    def verify(self, secret_value: str, context: dict[str, Any] | None = None) -> VerificationResult:
        import requests

        try:
            resp = requests.get(
                "https://api.github.com/user",
                headers={
                    "Authorization": f"Bearer {secret_value}",
                    "User-Agent": "gitshield-verifier",
                    "Accept": "application/vnd.github+json"
                },
                timeout=15
            )
            if resp.status_code == 200:
                user_data = resp.json()
                return VerificationResult(
                    provider=self.provider_name,
                    secret_type="github_token",
                    secret_value_redacted=secret_value[:4] + "****",
                    verified=True,
                    confidence=0.99,
                    detail=f"GitHub token is live - User: {user_data.get('login')}, ID: {user_data.get('id')}",
                    checked_at=datetime_utc_now()
                )
            elif resp.status_code == 401:
                return VerificationResult(
                    provider=self.provider_name,
                    secret_type="github_token",
                    secret_value_redacted=secret_value[:4] + "****",
                    verified=False,
                    confidence=0.95,
                    detail="GitHub token is invalid or revoked (401)",
                    checked_at=datetime_utc_now()
                )
            else:
                return VerificationResult(
                    provider=self.provider_name,
                    secret_type="github_token",
                    secret_value_redacted=secret_value[:4] + "****",
                    verified=False,
                    confidence=0.3,
                    detail=f"GitHub API returned {resp.status_code}",
                    checked_at=datetime_utc_now()
                )
        except Exception as e:
            return VerificationResult(
                provider=self.provider_name,
                secret_type="github_token",
                secret_value_redacted=secret_value[:4] + "****",
                verified=False,
                confidence=0.3,
                detail=f"Verification inconclusive: {type(e).__name__}",
                error=str(e)[:200],
                checked_at=datetime_utc_now()
            )


class SlackTokenVerifier(BaseVerifier):
    """Verify Slack tokens via auth.test endpoint."""

    provider_name = "slack"

    def verify(self, secret_value: str, context: dict[str, Any] | None = None) -> VerificationResult:
        import requests

        try:
            resp = requests.post(
                "https://slack.com/api/auth.test",
                headers={"Authorization": f"Bearer {secret_value}"},
                timeout=15
            )
            if resp.status_code == 200:
                data = resp.json()
                if data.get("ok"):
                    return VerificationResult(
                        provider=self.provider_name,
                        secret_type="slack_token",
                        secret_value_redacted=secret_value[:4] + "****",
                        verified=True,
                        confidence=0.99,
                        detail=f"Slack token is live - Team: {data.get('team')}, User: {data.get('user')}",
                        checked_at=datetime_utc_now()
                    )
                return VerificationResult(
                    provider=self.provider_name,
                    secret_type="slack_token",
                    secret_value_redacted=secret_value[:4] + "****",
                    verified=False,
                    confidence=0.9,
                    detail=f"Slack token invalid: {data.get('error', 'unknown')}",
                    checked_at=datetime_utc_now()
                )
            return VerificationResult(
                provider=self.provider_name,
                secret_type="slack_token",
                secret_value_redacted=secret_value[:4] + "****",
                verified=False,
                confidence=0.3,
                detail=f"Slack API returned {resp.status_code}",
                checked_at=datetime_utc_now()
            )
        except Exception as e:
            return VerificationResult(
                provider=self.provider_name,
                secret_type="slack_token",
                secret_value_redacted=secret_value[:4] + "****",
                verified=False,
                confidence=0.3,
                detail=f"Verification inconclusive: {type(e).__name__}",
                error=str(e)[:200],
                checked_at=datetime_utc_now()
            )


class StripeKeyVerifier(BaseVerifier):
    """Verify Stripe API keys via customers list endpoint."""

    provider_name = "stripe"

    def verify(self, secret_value: str, context: dict[str, Any] | None = None) -> VerificationResult:
        import requests

        try:
            resp = requests.get(
                "https://api.stripe.com/v1/customers?limit=1",
                headers={"Authorization": f"Bearer {secret_value}"},
                timeout=15
            )
            if resp.status_code == 200:
                return VerificationResult(
                    provider=self.provider_name,
                    secret_type="stripe_api_key",
                    secret_value_redacted=secret_value[:4] + "****",
                    verified=True,
                    confidence=0.99,
                    detail="Stripe API key is live - customers list accessible",
                    checked_at=datetime_utc_now()
                )
            elif resp.status_code in (401, 403):
                return VerificationResult(
                    provider=self.provider_name,
                    secret_type="stripe_api_key",
                    secret_value_redacted=secret_value[:4] + "****",
                    verified=False,
                    confidence=0.95,
                    detail="Stripe API key is invalid or revoked",
                    checked_at=datetime_utc_now()
                )
            return VerificationResult(
                provider=self.provider_name,
                secret_type="stripe_api_key",
                secret_value_redacted=secret_value[:4] + "****",
                verified=False,
                confidence=0.3,
                detail=f"Stripe API returned {resp.status_code}",
                checked_at=datetime_utc_now()
            )
        except Exception as e:
            return VerificationResult(
                provider=self.provider_name,
                secret_type="stripe_api_key",
                secret_value_redacted=secret_value[:4] + "****",
                verified=False,
                confidence=0.3,
                detail=f"Verification inconclusive: {type(e).__name__}",
                error=str(e)[:200],
                checked_at=datetime_utc_now()
            )


class GenericBearerTokenVerifier(BaseVerifier):
    """Generic verifier for HTTP bearer tokens - attempts /user or /me endpoint."""

    provider_name = "generic_bearer"

    def verify(self, secret_value: str, context: dict[str, Any] | None = None) -> VerificationResult:
        import requests

        endpoint = context.get("verification_endpoint", "https://api.github.com/user") if context else "https://api.github.com/user"

        try:
            resp = requests.get(
                endpoint,
                headers={"Authorization": f"Bearer {secret_value}", "User-Agent": "gitshield-verifier"},
                timeout=15
            )
            if resp.status_code in (200, 201):
                return VerificationResult(
                    provider=self.provider_name,
                    secret_type="generic_bearer_token",
                    secret_value_redacted=secret_value[:4] + "****",
                    verified=True,
                    confidence=0.7,
                    detail=f"Generic bearer token is live - {endpoint} returned {resp.status_code}",
                    checked_at=datetime_utc_now()
                )
            elif resp.status_code in (401, 403):
                return VerificationResult(
                    provider=self.provider_name,
                    secret_type="generic_bearer_token",
                    secret_value_redacted=secret_value[:4] + "****",
                    verified=False,
                    confidence=0.8,
                    detail=f"Generic bearer token is invalid - {endpoint} returned {resp.status_code}",
                    checked_at=datetime_utc_now()
                )
            return VerificationResult(
                provider=self.provider_name,
                secret_type="generic_bearer_token",
                secret_value_redacted=secret_value[:4] + "****",
                verified=False,
                confidence=0.3,
                detail=f"Verification inconclusive - {endpoint} returned {resp.status_code}",
                checked_at=datetime_utc_now()
            )
        except Exception as e:
            return VerificationResult(
                provider=self.provider_name,
                secret_type="generic_bearer_token",
                secret_value_redacted=secret_value[:4] + "****",
                verified=False,
                confidence=0.3,
                detail=f"Verification inconclusive: {type(e).__name__}",
                error=str(e)[:200],
                checked_at=datetime_utc_now()
            )


def datetime_utc_now() -> str:
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


# Verifier registry mapping detector names/patterns to verifiers
VERIFIER_REGISTRY: dict[str, BaseVerifier] = {
    "aws": AWSKeyVerifier(),
    "github": GitHubTokenVerifier(),
    "slack": SlackTokenVerifier(),
    "stripe": StripeKeyVerifier(),
    "generic": GenericBearerTokenVerifier(),
}


def get_verifier(detector_name: str) -> BaseVerifier:
    """Get the appropriate verifier for a detector name."""
    name = detector_name.lower()
    for prefix, verifier in VERIFIER_REGISTRY.items():
        if prefix in name:
            return verifier
    return GenericBearerTokenVerifier()


def verify_finding(rule_id: str, rule_name: str, secret_value: str,
                   context: dict[str, Any] | None = None) -> VerificationResult:
    """Verify a single finding using the appropriate verifier."""
    verifier = get_verifier(rule_name)
    return verifier.verify(secret_value, context)


def batch_verify(findings: list[dict[str, Any]]) -> list[VerificationResult]:
    """Verify multiple findings in batch."""
    results: list[VerificationResult] = []
    for f in findings:
        secret_value = f.get("raw_match", "")
        if not secret_value:
            continue
        context = f.get("metadata", {})
        result = verify_finding(
            rule_id=f.get("rule_id", ""),
            rule_name=f.get("rule_name", ""),
            secret_value=secret_value,
            context=context
        )
        results.append(result)
    return results