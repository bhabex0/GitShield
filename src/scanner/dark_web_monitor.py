"""
GitShield Dark Web Monitoring - Phase 3
Monitors threat intelligence feeds and dark web sources for leaked credentials
and company data references.
"""

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass
class DarkWebAlert:
    """Dark web threat alert."""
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
    """
    Dark Web Monitoring Engine.
    Correlates findings against imported threat intelligence indicators
    from approved providers (MISP, STIX, CSV imports).
    """

    def __init__(self, ti_db_path: str = "data/threat_intel.db"):
        self.ti_db_path = Path(ti_db_path)
        self.ti_db_path.parent.mkdir(parents=True, exist_ok=True)
        self.indicators: dict[str, dict[str, Any]] = {}
        self._load_indicators()

    def _load_indicators(self):
        """Load indicators from storage."""
        if self.ti_db_path.exists():
            try:
                with open(self.ti_db_path, "r", encoding="utf-8") as f:
                    self.indicators = json.load(f)
            except Exception:
                self.indicators = {}

    def _save_indicators(self):
        """Save indicators to storage."""
        self.ti_db_path.parent.mkdir(parents=True, exist_ok=True)
        with open(self.ti_db_path, "w", encoding="utf-8") as f:
            json.dump(self.indicators, f, indent=2)

    def add_indicator(
        self,
        indicator_type: str,
        indicator_value: str,
        provider: str,
        source_ref: str | None = None,
        confidence: str = "medium",
        metadata: dict[str, Any] | None = None,
    ) -> str:
        """
        Add a threat intelligence indicator.
        Stores SHA-256 hash of the value for matching (never plaintext).
        """
        indicator_id = hashlib.sha256(
            f"{provider}:{indicator_type}:{indicator_value}".encode()
        ).hexdigest()[:16]
        value_hash = hashlib.sha256(indicator_value.encode()).hexdigest()

        self.indicators[indicator_id] = {
            "indicator_id": indicator_id,
            "indicator_type": indicator_type,
            "indicator_value_hash": value_hash,
            "provider": provider,
            "source_ref": source_ref,
            "confidence": confidence,
            "first_seen": None,
            "last_seen": None,
            "metadata": metadata or {},
        }
        self._save_indicators()
        return indicator_id

    def import_from_misp(self, misp_json: dict[str, Any]) -> int:
        """Import indicators from MISP event JSON."""
        count = 0
        events = misp_json if isinstance(misp_json, list) else [misp_json]

        for event in events:
            attributes = event.get("Event", {}).get("Attribute", []) if isinstance(event, dict) else []
            for attr in attributes:
                attr_type = attr.get("type", "")
                value = attr.get("value", "")

                type_map = {
                    "md5": "file_hash",
                    "sha1": "file_hash",
                    "sha256": "file_hash",
                    "domain": "domain",
                    "hostname": "domain",
                    "email": "email",
                    "email-dst": "email",
                    "email-src": "email",
                    "ip-dst": "ip",
                    "ip-src": "ip",
                    "url": "url",
                    "text": "api_key",
                }

                indicator_type = type_map.get(attr_type)
                if not indicator_type:
                    continue

                self.add_indicator(
                    indicator_type=indicator_type,
                    indicator_value=value,
                    provider="misp",
                    source_ref=f"misp_event_{attr.get('id', 'unknown')}",
                    confidence=attr.get("confidence", "medium"),
                    metadata={"misp_attribute_id": attr.get("id")},
                )
                count += 1

        return count

    def import_from_csv(self, filepath: str) -> int:
        """Import indicators from CSV file."""
        import csv

        count = 0
        with open(filepath, "r", encoding="utf-8", newline="") as f:
            reader = csv.DictReader(f)
            for row in reader:
                value = row.get("indicator_value", "")
                if not value:
                    continue

                self.add_indicator(
                    indicator_type=row.get("indicator_type", "unknown"),
                    indicator_value=value,
                    provider=row.get("source", "custom_import"),
                    source_ref=row.get("source_ref"),
                    confidence=row.get("confidence", "medium"),
                    metadata={"import_source": filepath},
                )
                count += 1

        return count

    def import_from_stix(self, filepath: str) -> int:
        """Import indicators from STIX 2.1 JSON."""
        import re

        count = 0
        with open(filepath, "r", encoding="utf-8") as f:
            data = json.load(f)

        objects = data.get("objects", []) if isinstance(data, dict) else []

        for obj in objects:
            if obj.get("type") != "indicator":
                continue

            pattern = obj.get("pattern", "")
            hash_match = re.search(r"SHA-256'\s*=\s*'([a-fA-F0-9]{64})'", pattern)
            domain_match = re.search(r"domain-name:value\s*=\s*'([^']+)'", pattern)
            email_match = re.search(r"email-addr:value\s*=\s*'([^']+)'", pattern)

            value = None
            indicator_type = "unknown"
            if hash_match:
                value = hash_match.group(1)
                indicator_type = "file_hash"
            elif domain_match:
                value = domain_match.group(1)
                indicator_type = "domain"
            elif email_match:
                value = email_match.group(1)
                indicator_type = "email"

            if not value:
                continue

            self.add_indicator(
                indicator_type=indicator_type,
                indicator_value=value,
                provider="stix_import",
                source_ref=obj.get("id"),
                confidence=obj.get("confidence", "medium"),
                metadata={"stix_id": obj.get("id"), "pattern": pattern},
            )
            count += 1

        return count

    def hash_value(self, value: str) -> str:
        """Create SHA-256 hash of a value for matching."""
        return hashlib.sha256(value.encode()).hexdigest()

    def correlate_finding(self, finding: dict[str, Any]) -> list[dict[str, Any]]:
        """
        Correlate a finding against stored threat intelligence indicators.
        Returns list of matches.
        """
        matches = []

        # Check file hash
        file_hash = finding.get("file_hash_sha256", "")
        if file_hash:
            for indicator in self.indicators.values():
                if indicator.get("indicator_value_hash") == file_hash:
                    matches.append({
                        "indicator_id": indicator["indicator_id"],
                        "indicator_type": indicator["indicator_type"],
                        "match_type": "file_hash",
                        "confidence": indicator.get("confidence", "medium"),
                        "source": indicator.get("provider", "unknown"),
                        "source_ref": indicator.get("source_ref"),
                    })

        # Check domain from file URL
        file_url = finding.get("file_url", "")
        file_path = finding.get("file_path", "")
        import re

        domain_match = re.search(r"https?://([^/\s]+)", file_url or "")
        if domain_match:
            domain = domain_match.group(1)
            domain_hash = self.hash_value(domain)
            for indicator in self.indicators.values():
                if indicator.get("indicator_value_hash") == domain_hash and indicator.get("indicator_type") == "domain":
                    matches.append({
                        "indicator_id": indicator["indicator_id"],
                        "indicator_type": "domain",
                        "match_type": "domain",
                        "confidence": indicator.get("confidence", "medium"),
                        "source": indicator.get("provider", "unknown"),
                        "source_ref": indicator.get("source_ref"),
                    })

        # Check email addresses in evidence
        evidence = finding.get("evidence_redacted", "")
        email_matches = re.findall(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", evidence)
        for email in email_matches:
            email_hash = self.hash_value(email)
            for indicator in self.indicators.values():
                if indicator.get("indicator_value_hash") == email_hash and indicator.get("indicator_type") == "email":
                    matches.append({
                        "indicator_id": indicator["indicator_id"],
                        "indicator_type": "email",
                        "match_type": "email",
                        "confidence": indicator.get("confidence", "medium"),
                        "source": indicator.get("provider", "unknown"),
                        "source_ref": indicator.get("source_ref"),
                    })

        return matches

    def correlate_all_findings(
        self,
        findings: list[dict[str, Any]],
    ) -> dict[str, list[dict[str, Any]]]:
        """
        Correlate all findings against threat intelligence.
        Returns dict mapping finding_fingerprint to list of matches.
        """
        results = {}
        for f in findings:
            fingerprint = f.get("finding_fingerprint", "")
            matches = self.correlate_finding(f)
            if matches:
                results[fingerprint] = matches
        return results

    def get_indicator_count(self) -> int:
        """Return number of loaded indicators."""
        return len(self.indicators)

    def get_indicators_by_type(self, indicator_type: str) -> list[dict[str, Any]]:
        """Get indicators by type."""
        return [
            ind for ind in self.indicators.values()
            if ind.get("indicator_type") == indicator_type
        ]


# Convenience functions
def create_dark_web_monitor(db_path: str = "data/threat_intel.db") -> DarkWebMonitor:
    """Create a DarkWebMonitor instance."""
    return DarkWebMonitor(db_path=db_path)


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