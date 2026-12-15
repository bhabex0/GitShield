"""Dark web / threat intelligence provider adapters.

2026 providers (per research):
- ZeroFox: Dark Ops operatives, 15M+ posts/month, SIEM/SOAR integration
- Recorded Future: Threat Intelligence Cloud, AI-powered, 9 modules
- SpyCloud: Identity threat protection, automated remediation, session cookie invalidation
- Flare: NHI, API keys, OAuth tokens monitoring across Telegram/code repos/paste sites

IMPORTANT: Use only approved providers with valid API credentials. No unauthorized
crawling or access to illicit marketplaces.
"""
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any
import requests


@dataclass
class ThreatIntelFinding:
    provider: str
    alert_id: str
    indicator_type: str  # domain, email, credential, file_hash, api_key, session_cookie
    indicator_value_redacted: str
    confidence: str
    severity: str
    source: str | None = None
    first_seen: str | None = None
    raw_metadata: dict[str, Any] = field(default_factory=dict)


class ThreatIntelProvider(ABC):
    """Base class for approved threat intelligence providers."""

    name: str = "base"

    @abstractmethod
    def fetch_alerts(self) -> list[ThreatIntelFinding]:
        ...


class ZeroFoxProvider(ThreatIntelProvider):
    """ZeroFox Dark Web Intelligence adapter.

    Uses ZeroFox CTI API to fetch dark web alerts, credential exposures,
    access broker listings, and threat actor chatter.
    """

    name = "zerofox"

    def __init__(self, api_key: str, base_url: str = "https://api.zerofox.com"):
        self.api_key = api_key
        self.base_url = base_url

    def fetch_alerts(self) -> list[ThreatIntelFinding]:
        try:
            resp = requests.get(
                f"{self.base_url}/intelligence/alerts",
                headers={"Authorization": f"Token {self.api_key}", "Accept": "application/json"},
                params={"status": "open", "limit": 100},
                timeout=30,
            )
            if resp.status_code >= 400:
                return []
            data = resp.json()
        except Exception:
            return []

        findings: list[ThreatIntelFinding] = []
        for item in data.get("results", data if isinstance(data, list) else []):
            findings.append(
                ThreatIntelFinding(
                    provider=self.name,
                    alert_id=str(item.get("id", "")),
                    indicator_type=str(item.get("indicator_type", "unknown")),
                    indicator_value_redacted=str(item.get("indicator_value", "***"))[:20] + "****",
                    confidence=str(item.get("confidence", "medium")),
                    severity=str(item.get("severity", "medium")),
                    source=str(item.get("source", "dark_web")),
                    first_seen=str(item.get("first_seen", "")),
                    raw_metadata=item,
                )
            )
        return findings


class RecordedFutureProvider(ThreatIntelProvider):
    """Recorded Future Intelligence Cloud adapter.

    Uses Recorded Future API to fetch darknet chatter, credential exposures,
    and threat intelligence linked to monitored entities.
    """

    name = "recorded_future"

    def __init__(self, api_token: str, base_url: str = "https://api.recordedfuture.com"):
        self.api_token = api_token
        self.base_url = base_url

    def fetch_alerts(self) -> list[ThreatIntelFinding]:
        try:
            resp = requests.get(
                f"{self.base_url}/v2/alert/alert",
                headers={"X-RFToken": self.api_token, "Accept": "application/json"},
                params={"limit": 100},
                timeout=30,
            )
            if resp.status_code >= 400:
                return []
            data = resp.json()
        except Exception:
            return []

        findings: list[ThreatIntelFinding] = []
        for item in data.get("results", []):
            findings.append(
                ThreatIntelFinding(
                    provider=self.name,
                    alert_id=str(item.get("id", "")),
                    indicator_type=str(item.get("type", "threat")),
                    indicator_value_redacted=str(item.get("title", "***"))[:20] + "****",
                    confidence=str(item.get("confidence", "medium")),
                    severity=str(item.get("severity", "medium")),
                    source=str(item.get("source", "darknet")),
                    first_seen=str(item.get("timestamps", {}).get("firstSeen", "")),
                    raw_metadata=item,
                )
            )
        return findings


class SpyCloudProvider(ThreatIntelProvider):
    """SpyCloud Identity Threat Protection adapter.

    Focuses on identity exposures, session cookies, infostealer logs, and
    automated remediation data.
    """

    name = "spycloud"

    def __init__(self, api_key: str, base_url: str = "https://api.spycloud.com"):
        self.api_key = api_key
        self.base_url = base_url

    def fetch_alerts(self) -> list[ThreatIntelFinding]:
        try:
            resp = requests.get(
                f"{self.base_url}/v2/exposures",
                headers={"Authorization": f"Bearer {self.api_key}", "Accept": "application/json"},
                params={"limit": 100},
                timeout=30,
            )
            if resp.status_code >= 400:
                return []
            data = resp.json()
        except Exception:
            return []

        findings: list[ThreatIntelFinding] = []
        for item in data.get("results", data if isinstance(data, list) else []):
            findings.append(
                ThreatIntelFinding(
                    provider=self.name,
                    alert_id=str(item.get("exposure_id", "")),
                    indicator_type="credential",
                    indicator_value_redacted="****",
                    confidence=str(item.get("confidence", "high")),
                    severity="high",
                    source="infostealer_log",
                    first_seen=str(item.get("timestamp", "")),
                    raw_metadata=item,
                )
            )
        return findings


class FlareProvider(ThreatIntelProvider):
    """Flare adapter.

    Monitors non-human identities (NHI), API keys, OAuth tokens across
    Telegram, code repositories, and paste sites.
    """

    name = "flare"

    def __init__(self, api_key: str, base_url: str = "https://api.flare.com"):
        self.api_key = api_key
        self.base_url = base_url

    def fetch_alerts(self) -> list[ThreatIntelFinding]:
        try:
            resp = requests.get(
                f"{self.base_url}/v1/alerts",
                headers={"Authorization": f"Bearer {self.api_key}", "Accept": "application/json"},
                params={"status": "active", "limit": 100},
                timeout=30,
            )
            if resp.status_code >= 400:
                return []
            data = resp.json()
        except Exception:
            return []

        findings: list[ThreatIntelFinding] = []
        for item in data.get("results", []):
            findings.append(
                ThreatIntelFinding(
                    provider=self.name,
                    alert_id=str(item.get("id", "")),
                    indicator_type=str(item.get("indicator_type", "unknown")),
                    indicator_value_redacted=str(item.get("indicator_value", "***"))[:20] + "****",
                    confidence=str(item.get("confidence", "medium")),
                    severity=str(item.get("severity", "medium")),
                    source=str(item.get("source", "unknown")),
                    first_seen=str(item.get("created_at", "")),
                    raw_metadata=item,
                )
            )
        return findings


def get_provider(provider_name: str, **kwargs) -> ThreatIntelProvider:
    providers = {
        "zerofox": ZeroFoxProvider,
        "recorded_future": RecordedFutureProvider,
        "spycloud": SpyCloudProvider,
        "flare": FlareProvider,
    }
    cls = providers.get(provider_name.lower())
    if not cls:
        raise ValueError(f"Unknown provider: {provider_name}")
    return cls(**kwargs)
