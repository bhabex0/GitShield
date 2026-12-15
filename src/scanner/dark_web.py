"""Dark web / threat-intel integration stubs.

IMPORTANT: Use only approved threat-intelligence providers and legal processes.
Do NOT implement unauthorized crawling or access to illicit marketplaces.
"""
from dataclasses import dataclass
from typing import Any


@dataclass
class ThreatIntelAlert:
    provider: str
    alert_id: str
    indicator_type: str
    indicator_value_redacted: str
    confidence: str
    raw_metadata: dict[str, Any]


class ThreatIntelProvider:
    """Interface for approved providers (Recorded Future, Flare, SpyCloud, etc.)."""

    name = "base"

    def fetch_alerts(self) -> list[ThreatIntelAlert]:
        raise NotImplementedError

    def normalize(self, raw: dict[str, Any]) -> ThreatIntelAlert:
        raise NotImplementedError


class ManualImportProvider(ThreatIntelProvider):
    """MVP placeholder: import pre-approved alerts from JSON/CSV export provided by security team."""

    name = "manual-import"

    def __init__(self, alerts: list[dict[str, Any]] | None = None):
        self.alerts = alerts or []

    def fetch_alerts(self) -> list[ThreatIntelAlert]:
        return [self.normalize(a) for a in self.alerts]

    def normalize(self, raw: dict[str, Any]) -> ThreatIntelAlert:
        return ThreatIntelAlert(
            provider=str(raw.get("provider", self.name)),
            alert_id=str(raw.get("alert_id", "")),
            indicator_type=str(raw.get("indicator_type", "unknown")),
            indicator_value_redacted=str(raw.get("indicator_value_redacted", "***")),
            confidence=str(raw.get("confidence", "unknown")),
            raw_metadata=raw,
        )


def correlate_alerts(alerts: list[ThreatIntelAlert],
                     findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Simple MVP correlation placeholder. Extend with approved indicator matching."""
    correlations = []
    for alert in alerts:
        for f in findings:
            # Example placeholder: correlate by exact hash indicator if provider supplies file hash.
            indicator = alert.raw_metadata.get("file_hash_sha256")
            if indicator and indicator == f.get("file_hash_sha256"):
                correlations.append({
                    "alert_id": alert.alert_id,
                    "provider": alert.provider,
                    "finding_fingerprint": f.get("finding_fingerprint"),
                    "reason": "file_hash_match",
                })
    return correlations
