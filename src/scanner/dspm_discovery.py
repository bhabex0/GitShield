"""
GitShield DSPM (Data Security Posture Management) - Phase 4
Automated discovery of sensitive data across repositories,
classification, and risk assessment.
"""

import hashlib
import re
from dataclasses import dataclass
from typing import Any


@dataclass
class DataAsset:
    """Discovered data asset."""
    asset_id: str
    asset_type: str  # database, config_file, source_code, documentation, backup
    data_type: str  # customer_data, financial, credentials, intellectual_property, pii
    sensitivity: str  # low, medium, high, critical
    file_path: str
    repo_name: str
    file_hash_sha256: str
    first_seen: str
    last_seen: str
    exposure_score: int  # 0-100
    compliance_tags: list[str]  # gdpr, hipaa, soc2, pci_dss
    metadata: dict[str, Any]


class DSPMDiscovery:
    """
    Data Security Posture Management (DSPM) engine.
    Automatically discovers sensitive data across repositories,
    classifies data types, assigns sensitivity levels, and tracks exposure.
    """

    # Data type patterns
    DATA_TYPE_PATTERNS = {
        "customer_data": [
            r"customer_",
            r"client_",
            r"account_",
            r"user_",
            r"client_id",
            r"customer_id",
            r"account_number",
        ],
        "financial": [
            r"credit_card",
            r"creditcard",
            r"cc_number",
            r"pan_",
            r"bank_account",
            r"routing_number",
            r"swift",
            r"iban",
        ],
        "pii": [
            r"ssn",
            r"social_security",
            r"passport",
            r"driver_license",
            r"birth_date",
            r"date_of_birth",
            r"personal_info",
        ],
        "credentials": [
            r"password",
            r"passwd",
            r"pwd",
            r"secret",
            r"api_key",
            r"token",
            r"private_key",
            r"access_key",
            r"secret_key",
        ],
        "intellectual_property": [
            r"proprietary",
            r"confidential",
            r"trade_secret",
            r"internal_only",
            r"confidential",
        ],
        "health_data": [
            r"medical",
            r"health",
            r"patient",
            r"diagnosis",
            r"prescription",
            r"phi",
            r"hipaa",
        ],
    }

    # Sensitivity scoring
    SENSITIVITY_SCORES = {
        "credentials": 90,
        "financial": 85,
        "pii": 80,
        "health_data": 85,
        "customer_data": 70,
        "intellectual_property": 75,
        "generic": 30,
    }

    # Compliance tags by data type
    COMPLIANCE_TAGS = {
        "customer_data": ["gdpr", "ccpa"],
        "financial": ["pci_dss", "sox"],
        "pii": ["gdpr", "ccpa", "hipaa"],
        "health_data": ["hipaa", "gdpr"],
        "credentials": ["soc2", "iso27001"],
        "intellectual_property": ["trade_secret"],
    }

    def __init__(self):
        self.assets: dict[str, DataAsset] = {}

    def _hash_value(self, value: str) -> str:
        """Create SHA-256 hash of a value."""
        return hashlib.sha256(value.encode()).hexdigest()

    def _classify_data_type(self, content: str, file_path: str) -> str:
        """Classify data type based on content and file path."""
        content_lower = content.lower()
        path_lower = file_path.lower()

        # Check file path first (stronger signal)
        for dtype, patterns in self.DATA_TYPE_PATTERNS.items():
            for pattern in patterns:
                if re.search(pattern, path_lower):
                    return dtype

        # Check content
        for dtype, patterns in self.DATA_TYPE_PATTERNS.items():
            for pattern in patterns:
                if re.search(pattern, content_lower):
                    return dtype

        return "generic"

    def _calculate_sensitivity(self, data_type: str, file_path: str, content: str) -> str:
        """Calculate sensitivity level based on data type and context."""
        base_score = self.SENSITIVITY_SCORES.get(data_type, 30)

        # Boost for production files
        if any(p in file_path.lower() for p in ["prod", "production", "live"]):
            base_score += 15

        # Boost for config files (likely contain secrets)
        if any(
            p in file_path.lower() for p in [
                ".env",
                "config",
                "settings",
                ".yaml",
                ".yml",
                ".json"]):
            base_score += 10

        # Boost for backup files
        if any(p in file_path.lower() for p in ["backup", "bak", "old", "archive"]):
            base_score += 10

        # Cap at 100
        base_score = min(base_score, 100)

        if base_score >= 80:
            return "critical"
        elif base_score >= 65:
            return "high"
        elif base_score >= 40:
            return "medium"
        else:
            return "low"

    def _get_compliance_tags(self, data_type: str) -> list[str]:
        """Get compliance tags for data type."""
        return self.COMPLIANCE_TAGS.get(data_type, [])

    def scan_content(
        self,
        content: str,
        file_path: str,
        repo_name: str,
        file_hash_sha256: str,
        first_seen: str | None = None,
    ) -> DataAsset | None:
        """
        Scan a file for sensitive data and create a data asset if found.
        Returns DataAsset if sensitive data found, None otherwise.
        """
        data_type = self._classify_data_type(content, file_path)

        if data_type == "generic":
            return None  # No sensitive data detected

        sensitivity = self._calculate_sensitivity(data_type, file_path, content)
        compliance_tags = self._get_compliance_tags(data_type)

        asset_id = hashlib.sha256(
            f"{repo_name}:{file_path}:{file_hash_sha256}".encode()
        ).hexdigest()[:16]

        asset = DataAsset(
            asset_id=asset_id,
            asset_type=self._determine_asset_type(file_path),
            data_type=data_type,
            sensitivity=sensitivity,
            file_path=file_path,
            repo_name=repo_name,
            file_hash_sha256=file_hash_sha256,
            first_seen=first_seen or "",
            last_seen=first_seen or "",
            exposure_score=self._calculate_exposure_score(sensitivity, data_type, file_path),
            compliance_tags=compliance_tags,
            metadata={},
        )

        self.assets[asset_id] = asset
        return asset

    def _determine_asset_type(self, file_path: str) -> str:
        """Determine asset type from file path."""
        path_lower = file_path.lower()

        if any(
            p in path_lower for p in [
                ".env",
                "config",
                "settings",
                ".yaml",
                ".yml",
                ".json",
                ".toml",
                ".ini"]):
            return "config_file"
        if any(p in path_lower for p in [".sql", ".db", ".sqlite", ".dump", ".bak"]):
            return "database"
        if any(
            p in path_lower for p in [
                ".py",
                ".js",
                ".ts",
                ".java",
                ".go",
                ".rb",
                ".php",
                ".cs"]):
            return "source_code"
        if any(p in path_lower for p in [".md", ".txt", ".rst", ".doc", ".pdf"]):
            return "documentation"
        if any(p in path_lower for p in ["backup", "bak", "old", "archive", "tmp"]):
            return "backup"
        return "source_code"

    def _calculate_exposure_score(
        self,
        sensitivity: str,
        category: str,
        file_path: str,
    ) -> int:
        """Calculate exposure score (0-100)."""
        score = 0

        # Base score from sensitivity
        sensitivity_scores = {"critical": 40, "high": 30, "medium": 20, "low": 10}
        score += sensitivity_scores.get(sensitivity, 20)

        # Category bonus
        category_scores = {
            "credentials": 30,
            "financial": 25,
            "pii": 25,
            "health_data": 25,
            "customer_data": 20,
            "intellectual_property": 20,
            "generic": 5,
        }
        score += category_scores.get(category, 5)

        # File path risk
        path_lower = file_path.lower()
        if any(p in path_lower for p in ["prod", "production", "live"]):
            score += 15
        if any(p in path_lower for p in ["public", "www", "static"]):
            score += 10
        if any(p in path_lower for p in ["test", "test", "dev", "development"]):
            score += 5

        return min(score, 100)

    def get_all_assets(self) -> list[dict[str, Any]]:
        """Get all discovered data assets."""
        return [
            {
                "asset_id": a.asset_id,
                "asset_type": a.asset_type,
                "data_type": a.data_type,
                "sensitivity": a.sensitivity,
                "file_path": a.file_path,
                "repo_name": a.repo_name,
                "file_hash_sha256": a.file_hash_sha256,
                "first_seen": a.first_seen,
                "last_seen": a.last_seen,
                "exposure_score": a.exposure_score,
                "compliance_tags": a.compliance_tags,
                "metadata": a.metadata,
            }
            for a in self.assets.values()
        ]

    def get_critical_assets(self) -> list[dict[str, Any]]:
        """Get critical sensitivity assets."""
        return [
            a for a in self.get_all_assets()
            if a["sensitivity"] == "critical"
        ]

    def get_summary(self) -> dict[str, Any]:
        """Get DSPM summary statistics."""
        assets = self.get_all_assets()
        total = len(assets)
        if total == 0:
            return {
                "total_assets": 0,
                "by_sensitivity": {},
                "by_data_type": {},
                "by_asset_type": {},
                "compliance_coverage": {},
                "average_exposure_score": 0,
            }

        by_sensitivity = {}
        by_data_type = {}
        by_asset_type = {}
        compliance_counts = {}
        total_exposure = 0

        for a in assets:
            by_sensitivity[a["sensitivity"]] = by_sensitivity.get(a["sensitivity"], 0) + 1
            by_data_type[a["data_type"]] = by_data_type.get(a["data_type"], 0) + 1
            by_asset_type[a["asset_type"]] = by_asset_type.get(a["asset_type"], 0) + 1
            total_exposure += a["exposure_score"]

            for tag in a.get("compliance_tags", []):
                compliance_counts[tag] = compliance_counts.get(tag, 0) + 1

        return {
            "total_assets": total,
            "by_sensitivity": by_sensitivity,
            "by_data_type": by_data_type,
            "by_asset_type": by_asset_type,
            "compliance_coverage": compliance_counts,
            "average_exposure_score": round(total_exposure / total, 2) if total > 0 else 0,
        }


# Convenience function
def create_dspm_discovery() -> DSPMDiscovery:
    """Create a DSPMDiscovery instance."""
    return DSPMDiscovery()


def quick_scan_content(
    content: str,
    file_path: str,
    repo_name: str,
    file_hash_sha256: str,
    first_seen: str | None = None,
) -> dict[str, Any] | None:
    """Quick scan content for sensitive data."""
    dspm = DSPMDiscovery()
    asset = dspm.scan_content(content, file_path, repo_name, file_hash_sha256, first_seen)
    if asset:
        return {
            "asset_id": asset.asset_id,
            "asset_type": asset.asset_type,
            "data_type": asset.data_type,
            "sensitivity": asset.sensitivity,
            "file_path": asset.file_path,
            "repo_name": asset.repo_name,
            "file_hash_sha256": asset.file_hash_sha256,
            "first_seen": asset.first_seen,
            "last_seen": asset.last_seen,
            "exposure_score": asset.exposure_score,
            "compliance_tags": asset.compliance_tags,
        }
    return None
