"""Credential verification against provider APIs.

2026 best practice: TruffleHog and Kingfisher verify secrets by calling the
issuing API (e.g., AWS GetCallerIdentity) to confirm the credential is still live.
This module provides a pluggable verification framework.
"""
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any


@dataclass
class VerificationResult:
    secret_type: str
    secret_value_redacted: str
    verified: bool
    provider: str
    detail: str | None = None
    error: str | None = None


class SecretVerifier(ABC):
    """Base class for secret verifiers."""

    @abstractmethod
    def verify(self,
               secret_value: str,
               context: dict[str,
                             Any] | None = None) -> VerificationResult:
        ...


class AWSKeyVerifier(SecretVerifier):
    """Verify AWS access keys via STS GetCallerIdentity.

    Requires AWS credentials configured (boto3) or temporary credentials.
    In production, assume a limited role and call GetCallerIdentity with the
    leaked key to check if it's still valid.
    """

    provider = "aws"

    def verify(self,
               secret_value: str,
               context: dict[str,
                             Any] | None = None) -> VerificationResult:
        try:
            import boto3

            client = boto3.client(
                "sts",
                aws_access_key_id=secret_value,
                aws_secret_access_key=context.get("secret_key", "") if context else "",
                region_name="us-east-1",
            )
            client.get_caller_identity()
            return VerificationResult(
                secret_type="aws_access_key",
                secret_value_redacted=secret_value[:4] + "****",
                verified=True,
                provider=self.provider,
                detail="AWS STS GetCallerIdentity succeeded - key is live",
            )
        except ImportError:
            return VerificationResult(
                secret_type="aws_access_key",
                secret_value_redacted=secret_value[:4] + "****",
                verified=False,
                provider=self.provider,
                error="boto3 not installed - cannot verify",
            )
        except Exception as e:  # ClientError or other
            return VerificationResult(
                secret_type="aws_access_key",
                secret_value_redacted=secret_value[:4] + "****",
                verified=False,
                provider=self.provider,
                detail=f"Verification failed: {type(e).__name__}",
            )


class GitHubTokenVerifier(SecretVerifier):
    """Verify GitHub personal access tokens via GitHub API /user endpoint."""

    provider = "github"

    def verify(self,
               secret_value: str,
               context: dict[str,
                             Any] | None = None) -> VerificationResult:
        import requests

        try:
            resp = requests.get(
                "https://api.github.com/user",
                headers={"Authorization": f"Bearer {secret_value}",
                         "User-Agent": "gitshield-verifier"},
                timeout=10,
            )
            if resp.status_code == 200:
                return VerificationResult(
                    secret_type="github_token",
                    secret_value_redacted=secret_value[:4] + "****",
                    verified=True,
                    provider=self.provider,
                    detail="GitHub API /user returned 200 - token is live",
                )
            return VerificationResult(
                secret_type="github_token",
                secret_value_redacted=secret_value[:4] + "****",
                verified=False,
                provider=self.provider,
                detail=f"GitHub API returned {resp.status_code}",
            )
        except Exception as e:
            return VerificationResult(
                secret_type="github_token",
                secret_value_redacted=secret_value[:4] + "****",
                verified=False,
                provider=self.provider,
                error=str(e),
            )


class GenericVerifier(SecretVerifier):
    """Fallback verifier that marks unverifiable secrets as unverified."""

    provider = "generic"

    def verify(self,
               secret_value: str,
               context: dict[str,
                             Any] | None = None) -> VerificationResult:
        return VerificationResult(
            secret_type="unknown",
            secret_value_redacted=secret_value[:4] + "****",
            verified=False,
            provider=self.provider,
            detail="No verifier available for this secret type",
        )


# Registry mapping detector names to verifiers
VERIFIER_REGISTRY: dict[str, SecretVerifier] = {
    "aws": AWSKeyVerifier(),
    "github": GitHubTokenVerifier(),
}


def get_verifier(detector_name: str) -> SecretVerifier:
    key = detector_name.lower()
    for prefix, verifier in VERIFIER_REGISTRY.items():
        if prefix in key:
            return verifier
    return GenericVerifier()


def verify_finding(external_finding) -> VerificationResult:
    """Verify a single external finding using the appropriate verifier."""
    verifier = get_verifier(external_finding.detector_name)
    # Reconstruct a plausible secret value from raw data if available
    raw = external_finding.raw
    secret_value = (
        raw.get("Raw")
        or raw.get("Secret")
        or raw.get("match")
        or external_finding.evidence_redacted
    )
    context = {
        "file": external_finding.file_path,
        "commit": external_finding.commit_sha,
        "repo": external_finding.repo,
    }
    return verifier.verify(secret_value, context)
