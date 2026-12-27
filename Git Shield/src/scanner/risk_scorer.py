"""Calibrated, deterministic 0-100 risk scoring for findings.

Factor values are additive point contributions (not percentages) and their
maxima sum to 100. Risk bands are low 0-24, medium 25-49, high 50-74 and
critical 75-100. Finding data is enriched by the optional ``context``
argument, including nested dark-web and NHI context.
"""
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any


@dataclass
class RiskScore:
    total_score: int  # 0-100
    risk_level: str  # low, medium, high, critical
    factors: dict[str, int]  # additive point contributions
    breakdown: dict[str, str]  # human-readable explanations


_UNSET = object()


class RiskScorer:
    """Calculate calibrated risk scores without external services.

    ``now`` is optional and exists to make exposure-boundary tests and other
    time-sensitive callers deterministic. Existing ``RiskScorer()`` callers
    retain the current-time behavior.
    """

    # Additive maxima: 35 + 20 + 10 + 15 + 10 + 5 + 5 = 100.
    SEVERITY_WEIGHTS = {
        "critical": 35,
        "high": 25,
        "medium": 15,
        "low": 0,
        "informational": 0,
        "info": 0,
        "none": 0,
    }

    CREDENTIAL_WEIGHTS = {
        "aws_access_key": 20,
        "github_token": 20,
        "private_key": 20,
        "database_password": 16,
        "session_cookie": 16,
        "stripe_key": 16,
        "api_key": 16,
        "oauth_token": 12,
        "slack_webhook": 12,
        "sendgrid_key": 12,
        "generic_secret": 10,
        "customer_id": 4,
        "pii_email": 0,
        "internal_domain": 0,
    }

    FILE_SENSITIVITY_WEIGHTS = {
        "production": 5,
        "staging": 3,
        "development": 2,
        "test": 0,
        "documentation": 1,
        "config": 4,
    }

    MAX_FACTOR_SCORES = {
        "severity": 35,
        "credential": 20,
        "exposure": 10,
        "verification": 15,
        "darkweb": 10,
        "nhi": 5,
        "file": 5,
    }

    def __init__(self, now: datetime | None = None):
        self._now = now

    @staticmethod
    def _normalize_rule(value: Any) -> str:
        """Normalize IDs and display names to one comparable vocabulary."""
        return re.sub(
            r"[^a-z0-9]+", "_", str(value or "").strip().lower()
        ).strip("_")

    def score_finding(
        self,
        finding: dict[str, Any],
        context: dict[str, Any] | None = None,
    ) -> RiskScore:
        """Calculate a 0-100 score for one finding.

        Top-level context values override finding fields. Nested/per-finding
        dark-web and NHI context is also consumed by the relevant scorers.
        """
        finding = dict(finding)
        context = dict(context or {})
        merged = dict(finding)
        merged.update(context)

        severity = self._normalize_rule(merged.get("severity", "medium"))
        severity_score = self.SEVERITY_WEIGHTS.get(severity, 15)
        rule_text = " ".join(str(merged.get(key) or "") for key in (
            "rule_id", "rule_name", "credential_type", "category"
        ))
        credential_score = self._get_credential_score(rule_text)
        exposure_score = self._get_exposure_score(merged)
        verification_score = self._get_verification_score(merged)
        darkweb_score = self._get_darkweb_score_with_context(finding, context)
        nhi_score = self._get_nhi_score_with_context(finding, context)
        file_score = self._get_file_sensitivity_score(merged)

        factors = {
            "severity": severity_score,
            "credential": credential_score,
            "exposure": exposure_score,
            "verification": verification_score,
            "darkweb": darkweb_score,
            "nhi": nhi_score,
            "file": file_score,
        }
        total = max(0, min(100, sum(factors.values())))
        risk_level = self._score_to_level(total)

        breakdown = {
            "severity": f"Severity {severity or 'unknown'}: {severity_score}/35 points",
            "credential": f"Normalized rule/credential type: {credential_score}/20 points",
            "exposure": f"Exposure time: {exposure_score}/10 points",
            "verification": f"Credential verification: {verification_score}/15 points",
            "darkweb": f"Dark-web correlation: {darkweb_score}/10 points",
            "nhi": f"NHI criticality: {nhi_score}/5 points",
            "file": f"File sensitivity: {file_score}/5 points",
        }
        return RiskScore(
            total_score=total,
            risk_level=risk_level,
            factors=factors,
            breakdown=breakdown,
        )

    def _get_credential_score(self, rule_name: str) -> int:
        normalized = self._normalize_rule(rule_name)
        if not normalized:
            return 8

        # Handle common names whose IDs alone (for example SEC-001) do not
        # describe the credential. All separators/case forms normalize alike.
        if "aws" in normalized and (
            "access_key" in normalized or "secret_key" in normalized
        ):
            return 20
        if "private_key" in normalized:
            return 20
        if "database" in normalized and any(term in normalized for term in (
            "password", "connection_string", "connection_url"
        )):
            return 16
        if "generic" in normalized and "secret" in normalized:
            return 10
        if "high_entropy" in normalized:
            return 10
        if "email" in normalized and any(term in normalized for term in (
            "pii", "personal", "customer"
        )):
            return 0

        # Longest-first avoids classifying "github_token" as a generic token
        # if more aliases are added in the future.
        for key in sorted(self.CREDENTIAL_WEIGHTS, key=len, reverse=True):
            if key in normalized:
                return self.CREDENTIAL_WEIGHTS[key]
        if "token" in normalized:
            return 12
        if "secret" in normalized or "credential" in normalized:
            return 10
        return 8

    def _get_exposure_score(self, finding: dict[str, Any]) -> int:
        """Score exposure as 0, 3, 6 or 10 points (unknown = 5)."""
        first_seen = (
            finding.get("first_seen_at")
            or finding.get("first_seen")
            or finding.get("created_at")
        )
        if not first_seen:
            return 5

        try:
            if isinstance(first_seen, datetime):
                first_date = first_seen
            else:
                first_date = datetime.fromisoformat(
                    str(first_seen).strip().replace("Z", "+00:00")
                )
            if first_date.tzinfo is None:
                first_date = first_date.replace(tzinfo=timezone.utc)
            now = self._now or datetime.now(timezone.utc)
            if now.tzinfo is None:
                now = now.replace(tzinfo=timezone.utc)
            age = now - first_date.astimezone(timezone.utc)
            if age <= timedelta(days=1):
                return 0
            if age <= timedelta(days=7):
                return 3
            if age <= timedelta(days=30):
                return 6
            return 10
        except (TypeError, ValueError, OverflowError):
            return 5

    @staticmethod
    def _boolean(value: Any) -> bool | None:
        if isinstance(value, bool):
            return value
        if isinstance(value, int) and value in (0, 1):
            return bool(value)
        if isinstance(value, str):
            normalized = value.strip().lower()
            if normalized in {"true", "yes", "1", "live", "valid", "verified"}:
                return True
            if normalized in {"false", "no", "0", "dead", "invalid", "revoked"}:
                return False
        return None

    def _get_verification_score(self, finding: dict[str, Any]) -> int:
        """Use verified_live, with not_checked distinguished from dead."""
        status = self._normalize_rule(finding.get("verification_status"))
        live_value = self._boolean(finding.get("verified_live"))
        if live_value is True:
            return 15
        if status in {
            "live", "valid", "verified", "verified_live", "active", "success"
        }:
            return 15
        if status in {
            "dead", "invalid", "revoked", "expired", "rotated", "inactive",
            "not_live", "verification_failed", "failed",
        }:
            return 0

        # Legacy boolean field remains supported when present.
        legacy_value = self._boolean(finding.get("verified"))
        if legacy_value is not None:
            return 15 if legacy_value else 0

        # Real database rows default verified_live to 0 even before a check.
        if status in {"not_checked", "unknown", "pending", "error", "not_applicable"}:
            return 7
        if live_value is False:
            return 0
        return 7

    @staticmethod
    def _finding_identities(finding: dict[str, Any]) -> list[str]:
        identities: list[str] = []
        for key in ("finding_fingerprint", "id", "finding_id"):
            value = finding.get(key)
            if value is not None and str(value):
                identities.append(str(value))
        return identities

    def _finding_specific_value(self, value: Any, finding: dict[str, Any]) -> Any:
        """Resolve optional context mappings keyed by finding fingerprint/ID."""
        if not isinstance(value, dict):
            return value

        for identity in self._finding_identities(finding):
            if identity in value:
                return value[identity]
        nested_findings = value.get("findings")
        if isinstance(nested_findings, dict):
            for identity in self._finding_identities(finding):
                if identity in nested_findings:
                    return nested_findings[identity]

        global_keys = {
            "correlated", "darkweb_correlated", "dark_web_correlated", "matched",
            "matches", "match_count", "matches_count", "count", "total", "alerts",
            "correlations", "criticality", "nhi_criticality", "is_nhi", "registered",
            "status", "provider", "owner_service", "owner_team",
        }
        if global_keys.intersection(value):
            return value
        # A mapping whose values are themselves context objects is considered
        # per-finding; an unrelated finding must not inherit another's risk.
        if value and all(isinstance(item, (dict, list, bool)) for item in value.values()):
            return _UNSET
        return value

    def _dark_web_points(self, value: Any) -> int | None:
        if value is None or value is _UNSET:
            return None
        boolean = self._boolean(value)
        if boolean is not None:
            return 10 if boolean else 0
        if isinstance(value, (int, float)):
            return 10 if value > 0 else 0
        if isinstance(value, (list, tuple, set)):
            return 10 if value else 0
        if isinstance(value, dict):
            for key in (
                "correlated", "darkweb_correlated", "dark_web_correlated", "matched",
                "match_count", "matches_count", "count", "total",
            ):
                if key in value:
                    points = self._dark_web_points(value[key])
                    if points is not None:
                        return points
            for key in ("matches", "alerts", "correlations"):
                if key in value:
                    return self._dark_web_points(value[key])
            # A provider/status object itself represents threat-intel context.
            if any(key in value for key in ("provider", "source", "status")):
                return 10
            return None
        if isinstance(value, str):
            normalized = self._normalize_rule(value)
            if normalized in {"correlated", "found", "confirmed", "present", "match"}:
                return 10
            if normalized in {"not_correlated", "none", "not_found", "clear"}:
                return 0
        return None

    def _get_darkweb_score_with_context(
        self, finding: dict[str, Any], context: dict[str, Any]
    ) -> int:
        keys = (
            "dark_web", "darkweb", "dark_web_context", "dark_web_correlations",
            "threat_intel", "darkweb_correlated", "dark_web_correlated",
            "dark_web_matches", "threat_intel_matches",
        )
        points: list[int] = []
        # Positive evidence in either source is retained; context can enrich a
        # finding without requiring callers to duplicate all finding fields.
        for source in (finding, context):
            for key in keys:
                if key not in source:
                    continue
                value = self._finding_specific_value(source[key], finding)
                score = self._dark_web_points(value)
                if score is not None:
                    points.append(score)
        return max(points, default=0)

    def _get_darkweb_score(self, finding: dict[str, Any]) -> int:
        """Backward-compatible helper for direct callers."""
        return self._get_darkweb_score_with_context(finding, {})

    def _nhi_points(self, value: Any) -> int | None:
        if value is None or value is _UNSET:
            return None
        if isinstance(value, bool):
            return 2 if value else 0
        if isinstance(value, dict):
            for key in ("criticality", "nhi_criticality", "risk_level"):
                if key in value:
                    return self._nhi_points(value[key])
            if "is_nhi" in value:
                is_nhi = self._boolean(value["is_nhi"])
                if is_nhi is not None:
                    return 2 if is_nhi else 0
            if "registered" in value:
                registered = self._boolean(value["registered"])
                if registered is not None:
                    return 2 if registered else 0
            return None
        criticality = self._normalize_rule(value)
        return {
            "critical": 5,
            "high": 4,
            "medium": 2,
            "moderate": 2,
            "low": 1,
            "none": 0,
            "not_nhi": 0,
        }.get(criticality)

    def _get_nhi_score_with_context(
        self, finding: dict[str, Any], context: dict[str, Any]
    ) -> int:
        keys = (
            "nhi", "nhi_context", "nhi_credential", "nhi_credentials",
            "machine_identity", "nhi_criticality",
        )
        points: list[int] = []
        for source in (finding, context):
            for key in keys:
                if key not in source:
                    continue
                value = self._finding_specific_value(source[key], finding)
                score = self._nhi_points(value)
                if score is not None:
                    points.append(score)
        return max(points, default=0)

    def _get_nhi_score(self, finding: dict[str, Any]) -> int:
        """Backward-compatible helper for direct callers."""
        return self._get_nhi_score_with_context(finding, {})

    def _get_file_sensitivity_score(self, finding: dict[str, Any]) -> int:
        explicit = self._normalize_rule(finding.get("file_sensitivity"))
        if explicit in self.FILE_SENSITIVITY_WEIGHTS:
            return self.FILE_SENSITIVITY_WEIGHTS[explicit]

        file_path = self._normalize_rule(finding.get("file_path"))
        environment = self._normalize_rule(
            finding.get("environment") or finding.get("repo_environment")
        )
        searchable = f"{file_path}_{environment}"
        if any(part in searchable for part in ("production", "prod", "live")):
            return 5
        if any(part in searchable for part in ("staging", "stage")):
            return 3
        if any(part in searchable for part in ("config", "settings", "env")):
            return 4
        if any(part in searchable for part in (
            "test", "spec", "example", "mock", "fixture"
        )):
            return 0
        if any(part in searchable for part in ("development", "dev")):
            return 2
        if any(part in searchable for part in ("documentation", "docs", "readme")):
            return 1
        return 2

    @staticmethod
    def _score_to_level(score: int) -> str:
        if score >= 75:
            return "critical"
        if score >= 50:
            return "high"
        if score >= 25:
            return "medium"
        return "low"

    def score_batch(
        self,
        findings: list[dict[str, Any]],
        context: dict[str, Any] | None = None,
    ) -> list[tuple[dict[str, Any], RiskScore]]:
        """Score multiple findings, applying context to every item."""
        return [(finding, self.score_finding(finding, context)) for finding in findings]


def datetime_utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
