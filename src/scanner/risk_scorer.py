"""Risk Scoring Engine - 2026 Best Practices.

Calculates risk scores (0-100) for findings based on multiple factors:
- Severity (critical/high/medium/low)
- Exposure time (how long the secret has been public)
- Credential type (AWS key, GitHub token, etc.)
- Verification status (is the credential still live?)
- Dark web correlation (is it on threat intel feeds?)
- NHI criticality (is it a critical machine credential?)
- File sensitivity (production vs test files)
- Repository visibility (public vs private)
"""
from dataclasses import dataclass
from datetime import datetime, timezone, timedelta
from typing import Any


@dataclass
class RiskScore:
    total_score: int  # 0-100
    risk_level: str  # low, medium, high, critical
    factors: dict[str, int]  # individual factor scores
    breakdown: dict[str, str]  # human-readable explanations


class RiskScorer:
    """Calculates risk scores for findings."""

    # Severity weights
    SEVERITY_WEIGHTS = {
        "critical": 40,
        "high": 30,
        "medium": 20,
        "low": 10
    }

    # Credential type weights
    CREDENTIAL_WEIGHTS = {
        "aws_access_key": 25,
        "github_token": 25,
        "private_key": 25,
        "database_password": 20,
        "api_key": 20,
        "oauth_token": 15,
        "slack_webhook": 15,
        "stripe_key": 20,
        "sendgrid_key": 15,
        "session_cookie": 20,
        "generic_secret": 10,
        "pii_email": 5,
        "customer_id": 10,
        "internal_domain": 5
    }

    # File sensitivity weights
    FILE_SENSITIVITY_WEIGHTS = {
        "production": 20,
        "staging": 15,
        "development": 10,
        "test": 0,
        "documentation": 5,
        "config": 15
    }

    def __init__(self):
        pass

    def score_finding(self, finding: dict[str, Any],
                      context: dict[str, Any] | None = None) -> RiskScore:
        """Calculate risk score for a single finding."""
        context = context or {}

        # Base severity score
        severity = finding.get("severity", "medium").lower()
        severity_score = self.SEVERITY_WEIGHTS.get(severity, 20)

        # Credential type score
        credential_type = finding.get("rule_name", "").lower()
        credential_score = self._get_credential_score(credential_type)

        # Exposure time score (how long since first seen)
        exposure_score = self._get_exposure_score(finding)

        # Verification status (is credential still live?)
        verification_score = self._get_verification_score(finding)

        # Dark web correlation
        darkweb_score = self._get_darkweb_score(finding)

        # NHI criticality
        nhi_score = self._get_nhi_score(finding)

        # File sensitivity
        file_score = self._get_file_sensitivity_score(finding)

        # Calculate weighted total
        weights = {
            "severity": 0.25,
            "credential": 0.20,
            "exposure": 0.15,
            "verification": 0.15,
            "darkweb": 0.10,
            "nhi": 0.10,
            "file": 0.05
        }

        total = int(
            severity_score * weights["severity"] +
            credential_score * weights["credential"] +
            exposure_score * weights["exposure"] +
            verification_score * weights["verification"] +
            darkweb_score * weights["darkweb"] +
            nhi_score * weights["nhi"] +
            file_score * weights["file"]
        )

        total = max(0, min(100, total))
        risk_level = self._score_to_level(total)

        factors = {
            "severity": severity_score,
            "credential": credential_score,
            "exposure": exposure_score,
            "verification": verification_score,
            "darkweb": darkweb_score,
            "nhi": nhi_score,
            "file": file_score
        }

        breakdown = {
            "severity": f"Severity: {severity} ({severity_score}/40)",
            "credential": f"Credential type: {credential_score}/25",
            "exposure": f"Exposure time: {exposure_score}/25",
            "verification": f"Live credential: {verification_score}/25",
            "darkweb": f"Dark web: {darkweb_score}/25",
            "nhi": f"NHI criticality: {nhi_score}/25",
            "file": f"File sensitivity: {file_score}/20"
        }

        return RiskScore(
            total_score=total,
            risk_level=risk_level,
            factors=factors,
            breakdown=breakdown
        )

    def _get_credential_score(self, rule_name: str) -> int:
        for key, weight in self.CREDENTIAL_WEIGHTS.items():
            if key in rule_name:
                return weight
        return 10  # default

    def _get_exposure_score(self, finding: dict[str, Any]) -> int:
        """Score based on how long the finding has existed."""
        first_seen = finding.get("first_seen_at")
        if not first_seen:
            return 15  # unknown exposure = medium risk

        try:
            first_date = datetime.fromisoformat(first_seen.replace("Z", "+00:00"))
            days_exposed = (datetime.now(timezone.utc) - first_date).days
            if days_exposed > 30:
                return 25
            elif days_exposed > 7:
                return 20
            elif days_exposed > 1:
                return 15
            else:
                return 10
        except Exception:
            return 15

    def _get_verification_score(self, finding: dict[str, Any]) -> int:
        """Score based on whether the credential is verified as live."""
        if finding.get("verified") is True:
            return 25
        if finding.get("verified") is False:
            return 5  # confirmed dead = low risk
        return 15  # unknown = medium

    def _get_darkweb_score(self, finding: dict[str, Any]) -> int:
        """Score based on dark web correlation."""
        if finding.get("darkweb_correlated") is True:
            return 25
        return 0

    def _get_nhi_score(self, finding: dict[str, Any]) -> int:
        """Score based on NHI criticality."""
        nhi_criticality = finding.get("nhi_criticality", "medium").lower()
        nhi_map = {"critical": 25, "high": 20, "medium": 15, "low": 10}
        return nhi_map.get(nhi_criticality, 15)

    def _get_file_sensitivity_score(self, finding: dict[str, Any]) -> int:
        """Score based on file path sensitivity."""
        file_path = finding.get("file_path", "").lower()
        if any(p in file_path for p in ["production", "prod", "live"]):
            return 20
        if any(p in file_path for p in ["staging", "stage"]):
            return 15
        if any(p in file_path for p in ["config", "settings", ".env"]):
            return 15
        if any(p in file_path for p in ["test", "spec", "example", "mock", "fixture"]):
            return 0
        return 10  # default

    def _score_to_level(self, score: int) -> str:
        if score >= 80:
            return "critical"
        elif score >= 60:
            return "high"
        elif score >= 40:
            return "medium"
        else:
            return "low"

    def score_batch(self, findings: list[dict[str, Any]],
                    context: dict[str, Any] | None = None) -> list[tuple[dict[str, Any], RiskScore]]:
        """Score multiple findings and return pairs."""
        return [(f, self.score_finding(f, context)) for f in findings]


def datetime_utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")