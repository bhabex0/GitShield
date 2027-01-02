"""
GitShield DSPM (Data Security Posture Management) - Phase 4
Automated discovery of sensitive data across repositories,
classification, and risk assessment.
"""

import hashlib
import logging
import os
import re
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from .hasher import sha256_text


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


# ---------------------------------------------------------------------------
# Incremental discovery driver (2027-01-02)
# ---------------------------------------------------------------------------
# The pre-fix DSPM phase re-downloaded EVERY file of EVERY repo on every scan
# (no caching - the old code comment admitted "in production, we'd cache file
# content"). On an inventory with two 40k+ file exploit repos that was a
# ~29-hour tail per scan, it found 0 assets (exploit code is not customer
# data), and it is exactly where the 2026-12-31 scan worker died: a long run
# on a process whose DNS resolution had staled, grinding on a dead connection.
#
# discover_assets fixes all three:
#   1. INCREMENTAL - files already scanned with identical content (repo, path,
#      blob_sha) are skipped via dspm_scanned_files, so repeat scans fetch only
#      new/changed files. Progress is committed in batches, so an interrupted
#      run RESUMES where it left off instead of restarting from zero.
#   2. CONSECUTIVE-FAILURE BREAKER - abort the phase after N straight blob
#      fetch failures (dead connection) instead of grinding forever.
#   3. WALL-CLOCK PHASE BUDGET - cap the phase per run (default 6h). This also
#      keeps each scan worker process SHORT, which avoids the long-run DNS
#      degradation that killed the 56h worker, and bounds a hung fetch.
# Aborting is honest: the summary says so, the scan's core work (walk,
# findings, risk scoring) is already persisted, and the next run resumes DSPM
# coverage from where it stopped.

_DSPM_SCANNED_DDL = """CREATE TABLE IF NOT EXISTS dspm_scanned_files (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    repo_full_name TEXT NOT NULL,
    file_path TEXT NOT NULL,
    blob_sha TEXT NOT NULL,
    file_hash_sha256 TEXT,
    assets_found INTEGER NOT NULL DEFAULT 0,
    scanned_at TEXT NOT NULL,
    UNIQUE(repo_full_name, file_path, blob_sha)
)"""


def _ensure_scanned_table(conn) -> None:
    """Idempotent schema for the incremental-scan tracker (additive-only)."""
    conn.execute(_DSPM_SCANNED_DDL)
    conn.execute("CREATE INDEX IF NOT EXISTS idx_dspm_scanned_repo "
                 "ON dspm_scanned_files(repo_full_name)")
    conn.commit()


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def discover_assets(conn, gh, users, config, max_bytes, should_ignore_fn,
                    phase_max_hours=None, max_consecutive_failures=None,
                    log=None, commit_batch_size=500):
    """Run incremental DSPM data discovery across every repo of every user.

    ``gh`` is any object exposing list_public_repos / get_default_branch_sha /
    list_tree / get_blob_text (the real GitHubClient or a test double).
    ``should_ignore_fn(path, config) -> bool` is injected to avoid a circular
    import with the scanner's main module.

    Returns an honest summary dict:
      assets, critical_assets, errors{repo_list,tree,blob_fetch},
      skipped_already_scanned, scanned_this_run, repos_scanned,
      aborted (bool), abort_reason ("consecutive_failures"|"phase_budget"|None).
    """
    _log = log if log is not None else logging.getLogger(
        "gitshield.scanner.dspm")

    if phase_max_hours is None:
        try:
            phase_max_hours = float(os.getenv("DSPM_PHASE_MAX_HOURS", "6"))
        except ValueError:
            phase_max_hours = 6.0
    if max_consecutive_failures is None:
        try:
            max_consecutive_failures = int(
                os.getenv("DSPM_MAX_CONSECUTIVE_FAILURES", "50"))
        except ValueError:
            max_consecutive_failures = 50

    _ensure_scanned_table(conn)

    dspm = DSPMDiscovery()
    assets_found = []
    errors = {"repo_list": 0, "tree": 0, "blob_fetch": 0}
    skipped = 0
    scanned_this_run = 0
    repos_scanned = 0
    aborted = False
    abort_reason = None
    consecutive_failures = 0
    uncommitted = 0
    deadline = time.monotonic() + max(phase_max_hours, 0.0) * 3600.0

    for user in users:
        if aborted:
            break
        username = user.get("github_username")
        if not username:
            continue
        try:
            repos = gh.list_public_repos(username)
        except Exception as exc:  # honest per-user error, keep going
            errors["repo_list"] += 1
            _log.warning("DSPM: repo listing failed for %s: %s", username, exc)
            continue
        for repo in repos:
            if aborted:
                break
            if time.monotonic() >= deadline:
                aborted = True
                abort_reason = "phase_budget"
                _log.warning(
                    "DSPM phase budget (%.2fh) reached - stopping; coverage "
                    "resumes next run (already-scanned files are skipped)",
                    phase_max_hours)
                break
            full_name = repo.get("full_name")
            if not full_name:
                continue
            branch = repo.get("default_branch") or "main"
            try:
                branch_sha = gh.get_default_branch_sha(full_name, branch)
                tree = gh.list_tree(full_name, branch_sha or "")
            except Exception as exc:  # honest per-repo error, keep going
                errors["tree"] += 1
                _log.warning("DSPM: tree fetch failed for %s: %s",
                             full_name, exc)
                continue
            # Already-scanned (path, blob_sha) for THIS repo -> skip set.
            scanned_set = set()
            for r in conn.execute(
                    "SELECT file_path, blob_sha FROM dspm_scanned_files "
                    "WHERE repo_full_name=?", (full_name,)):
                scanned_set.add((r[0], r[1]))
            repos_scanned += 1
            for item in tree:
                if item.get("type") != "blob":
                    continue
                path = item.get("path", "")
                try:
                    size = int(item.get("size") or 0)
                except (TypeError, ValueError):
                    size = 0
                if should_ignore_fn(path, config) or size > max_bytes:
                    continue
                blob_sha = item.get("sha") or ""
                if blob_sha and (path, blob_sha) in scanned_set:
                    skipped += 1
                    continue
                if time.monotonic() >= deadline:
                    aborted = True
                    abort_reason = "phase_budget"
                    _log.warning(
                        "DSPM phase budget (%.2fh) reached mid-repo - "
                        "stopping; coverage resumes next run", phase_max_hours)
                    break
                try:
                    text = gh.get_blob_text(full_name, blob_sha)
                except Exception as exc:
                    errors["blob_fetch"] += 1
                    consecutive_failures += 1
                    _log.warning("DSPM: blob fetch failed for %s/%s: %s",
                                 full_name, path, exc)
                    if consecutive_failures >= max_consecutive_failures:
                        aborted = True
                        abort_reason = "consecutive_failures"
                        _log.error(
                            "DSPM ABORTED after %d consecutive blob-fetch "
                            "failures (network/DNS degraded?) - stopping to "
                            "avoid an endless grind; the scan's core work is "
                            "already persisted and DSPM coverage resumes next "
                            "run", consecutive_failures)
                        break
                    continue
                consecutive_failures = 0
                if text is None:
                    continue
                file_hash = sha256_text(text)
                asset = dspm.scan_content(text, path, full_name, file_hash,
                                          _utc_now_iso())
                if asset:
                    assets_found.append(asset)
                conn.execute(
                    """INSERT INTO dspm_scanned_files
                           (repo_full_name, file_path, blob_sha,
                            file_hash_sha256, assets_found, scanned_at)
                       VALUES (?,?,?,?,?,?)
                       ON CONFLICT(repo_full_name, file_path, blob_sha)
                       DO UPDATE SET
                           file_hash_sha256=excluded.file_hash_sha256,
                           assets_found=excluded.assets_found,
                           scanned_at=excluded.scanned_at""",
                    (full_name, path, blob_sha, file_hash,
                     1 if asset else 0, _utc_now_iso()))
                uncommitted += 1
                scanned_this_run += 1
                scanned_set.add((path, blob_sha))
                if uncommitted >= commit_batch_size:
                    conn.commit()
                    uncommitted = 0
    if uncommitted:
        conn.commit()

    critical = dspm.get_critical_assets()
    return {
        "assets": len(assets_found),
        "critical_assets": len(critical),
        "errors": errors,
        "skipped_already_scanned": skipped,
        "scanned_this_run": scanned_this_run,
        "repos_scanned": repos_scanned,
        "aborted": aborted,
        "abort_reason": abort_reason,
    }
