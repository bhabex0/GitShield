"""Dark web monitoring facade over the consolidated threat-intel store.

This module is kept for backwards compatibility: older call sites use
:class:`DarkWebMonitor` with a small JSON-style interface. Internally every
store, importer and correlator is delegated to :mod:`scanner.threat_intel`,
so there is exactly one SQLite store (``.db``) and no JSON shadow file.

Plaintext indicator values are never stored; raw SHA-256 file indicators are
kept as the canonical hex digest so they can be matched directly.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .threat_intel import (
    CustomTICollector,
    DarkWebCorrelationEngine,
    MISPImporter,
    ThreatIndicator,
    ThreatIntelDatabase,
)


@dataclass
class DarkWebAlert:
    """Dark web threat alert (kept for backwards compatibility)."""

    alert_id: str
    provider: str
    indicator_type: str  # email, domain, file_hash, api_key, password
    indicator_value_redacted: str
    indicator_value_hash: str  # SHA-256 of actual value
    confidence: str  # low, medium, high
    severity: str
    source: str
    first_seen: str
    raw_metadata: dict[str, Any]


class DarkWebMonitor:
    """Correlates findings against imported threat intelligence indicators.

    All persistence goes through the shared :class:`ThreatIntelDatabase`
    SQLite store so import and correlation are idempotent and consistent
    across every facade (dashboard, CLI and tests).
    """

    def __init__(self, ti_db_path: str = "data/threat_intel.db"):
        self.ti_db_path = Path(ti_db_path)
        self.ti_db = ThreatIntelDatabase(str(self.ti_db_path))
        self._importer = MISPImporter(self.ti_db)
        self._collector = CustomTICollector(self.ti_db)
        self._correlator = DarkWebCorrelationEngine(self.ti_db)

    # -- compat views ---------------------------------------------------

    @property
    def indicators(self) -> dict[str, dict[str, Any]]:
        """Read-only snapshot of stored indicators, keyed by indicator ID."""
        return {
            indicator.indicator_id: {
                "indicator_id": indicator.indicator_id,
                "indicator_type": indicator.indicator_type,
                "indicator_value_hash": indicator.indicator_value_hash,
                "source": indicator.source,
                "provider": indicator.source,
                "source_ref": indicator.source_ref,
                "confidence": indicator.confidence,
                "first_seen": indicator.first_seen,
                "last_seen": indicator.last_seen,
                "tags": list(indicator.tags),
                "metadata": dict(indicator.metadata),
            }
            for indicator in self.ti_db.get_all_indicators()
        }

    @staticmethod
    def hash_value(value: str) -> str:
        """Create SHA-256 hash of a value for matching."""
        return hashlib.sha256(value.encode("utf-8")).hexdigest()

    # -- writes ---------------------------------------------------------

    def add_indicator(
        self,
        indicator_type: str,
        indicator_value: str,
        provider: str,
        source_ref: str | None = None,
        confidence: str = "medium",
        metadata: dict[str, Any] | None = None,
    ) -> str:
        """Add a threat intelligence indicator (never stores plaintext)."""
        normalized_type = self.ti_db.normalize_indicator_type(indicator_type)
        value_hash = self.ti_db.normalize_value_hash(indicator_value, normalized_type)
        # Deterministic ID: repeated adds of the same value are idempotent.
        indicator_id = hashlib.sha256(
            f"{provider}:{normalized_type}:{value_hash}".encode("utf-8")
        ).hexdigest()[:16]
        indicator = ThreatIndicator(
            indicator_id=indicator_id,
            indicator_type=normalized_type,
            indicator_value=value_hash[:8] + "****",
            indicator_value_hash=value_hash,
            source=provider,
            source_ref=source_ref,
            confidence=confidence,
            metadata=metadata or {},
        )
        self.ti_db.add_indicator(indicator)
        return indicator_id

    def import_from_misp(self, misp_json: dict[str, Any] | list[Any]) -> int:
        """Import indicators from MISP event JSON."""
        return self._importer.import_from_json(misp_json)

    def import_from_csv(self, filepath: str) -> int:
        """Import indicators from CSV file."""
        return self._collector.import_csv(filepath)

    def import_from_stix(self, filepath: str) -> int:
        """Import indicators from STIX 2.1 JSON."""
        return self._collector.import_stix_21(filepath)

    # -- correlation -----------------------------------------------------

    def correlate_finding(self, finding: dict[str, Any]):
        """Correlate a finding against stored indicators."""
        return self._correlator.correlate_finding(finding)

    def correlate_all_findings(
        self,
        findings: list[dict[str, Any]],
    ) -> dict[str, list[Any]]:
        """Correlate findings; return dict keyed by fingerprint/ID."""
        return self._correlator.correlate_all_findings(findings)

    # -- queries ----------------------------------------------------------

    def get_indicator_count(self) -> int:
        """Return number of stored indicators."""
        return self.ti_db.count_indicators()

    def get_indicators_by_type(self, indicator_type: str) -> list[dict[str, Any]]:
        """Get indicators by type (dict snapshots, for compatibility)."""
        normalized = self.ti_db.normalize_indicator_type(indicator_type)
        return [
            {
                "indicator_id": indicator.indicator_id,
                "indicator_type": indicator.indicator_type,
                "indicator_value_hash": indicator.indicator_value_hash,
                "source": indicator.source,
                "provider": indicator.source,
                "source_ref": indicator.source_ref,
                "confidence": indicator.confidence,
                "first_seen": indicator.first_seen,
                "last_seen": indicator.last_seen,
                "tags": list(indicator.tags),
                "metadata": dict(indicator.metadata),
            }
            for indicator in self.ti_db.get_all_indicators()
            if indicator.indicator_type == normalized
        ]


# Convenience functions
def create_dark_web_monitor(db_path: str = "data/threat_intel.db") -> DarkWebMonitor:
    """Create a DarkWebMonitor instance."""
    return DarkWebMonitor(ti_db_path=db_path)


def import_misp_file(monitor: DarkWebMonitor, filepath: str) -> int:
    """Import MISP JSON file into monitor."""
    with open(filepath, "r", encoding="utf-8") as f:
        data = json.load(f)
    return monitor.import_from_misp(data)


def import_csv_file(monitor: DarkWebMonitor, filepath: str) -> int:
    """Import CSV file into monitor."""
    return monitor.import_from_csv(filepath)


def import_stix_file(monitor: DarkWebMonitor, filepath: str) -> int:
    """Import STIX 2.1 file into monitor."""
    return monitor.import_from_stix(filepath)
