"""Dark web source monitoring - paste sites, Telegram channels, leak databases.

This module provides async scanners for common dark/clearnet sources where
leaked credentials and data dumps are posted. All sources are open/approved.

Sources:
- paste: Public paste sites (pastebin, ghostbin, etc.)
- telegram: Public Telegram channels (via bot API or public previews)
- leak: Public leak database mirrors (haveibeenpwned, etc.)
- all: All of the above
"""

import hashlib
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

import aiohttp

from .threat_intel import ThreatIntelDatabase, ThreatIndicator, CustomTICollector


@dataclass
class DarkWebFinding:
    """A finding from a dark web source."""
    source: str  # paste|telegram|leak
    source_url: str
    indicator_type: str  # email, domain, file_hash, api_key, password, credit_card
    indicator_value: str  # raw value (will be hashed)
    indicator_value_hash: str  # SHA-256
    confidence: str  # low, medium, high
    severity: str  # low, medium, high, critical
    metadata: dict[str, Any]
    collected_at: str


class PasteSiteScanner:
    """Scans public paste sites for leaked credentials."""

    PASTE_SITES = [
        "https://pastebin.com/archive",
        "https://ghostbin.com/pastes",
        "https://paste.ee/r",
    ]

    CREDENTIAL_PATTERNS = [
        (r"AKIA[0-9A-Z]{16}", "aws_access_key", "critical"),
        (r"gh[pousr]_[A-Za-z0-9_]{36,}", "github_token", "high"),
        (r"glpat-[A-Za-z0-9_-]{20,}", "gitlab_token", "high"),
        (r"xox[baprs]-[A-Za-z0-9-]{10,}", "slack_token", "high"),
        (r"sk_(live|test)_[A-Za-z0-9]{24,}", "stripe_key", "critical"),
        (r"eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+", "jwt_token", "high"),
        (r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", "email", "medium"),
        (r"\b\d{3}-\d{2}-\d{4}\b", "ssn", "critical"),
        (r"\b(?:\d{4}[-\s]?){3}\d{4}\b", "credit_card", "critical"),
    ]

    def __init__(self, session: aiohttp.ClientSession, ti_db: ThreatIntelDatabase):
        self.session = session
        self.ti_db = ti_db
        self.collector = CustomTICollector(ti_db)

    async def scan_pastebin(self) -> list[DarkWebFinding]:
        """Scan Pastebin archive for recent pastes."""
        findings: list[DarkWebFinding] = []
        try:
            async with self.session.get("https://pastebin.com/archive", timeout=aiohttp.ClientTimeout(total=30)) as resp:
                if resp.status != 200:
                    return findings
                html = await resp.text()
                # Parse paste links from archive page
                paste_links = re.findall(r'href="/([a-zA-Z0-9]{8})"', html)
                for paste_id in paste_links[:20]:  # Limit to 20 most recent
                    paste_findings = await self._scan_paste(paste_id, "pastebin")
                    findings.extend(paste_findings)
        except Exception:
            pass
        return findings

    async def _scan_paste(self, paste_id: str, site: str) -> list[DarkWebFinding]:
        """Scan a single paste for credentials."""
        findings: list[DarkWebFinding] = []
        urls = {
            "pastebin": f"https://pastebin.com/raw/{paste_id}",
            "ghostbin": f"https://ghostbin.com/paste/{paste_id}/raw",
        }
        url = urls.get(site)
        if not url:
            return findings

        try:
            async with self.session.get(url, timeout=aiohttp.ClientTimeout(total=15)) as resp:
                if resp.status != 200:
                    return findings
                content = await resp.text()
        except Exception:
            return findings

        for pattern, ind_type, severity in self.CREDENTIAL_PATTERNS:
            for match in re.finditer(pattern, content, re.IGNORECASE):
                value = match.group(0)
                value_hash = hashlib.sha256(value.encode()).hexdigest()
                findings.append(DarkWebFinding(
                    source=site,
                    source_url=url,
                    indicator_type=ind_type,
                    indicator_value=value,
                    indicator_value_hash=value_hash,
                    confidence="medium",
                    severity=severity,
                    metadata={"paste_id": paste_id, "pattern": pattern},
                    collected_at=datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
                ))
        return findings


class TelegramScanner:
    """Monitors public Telegram channels for leaks."""

    def __init__(self, session: aiohttp.ClientSession, ti_db: ThreatIntelDatabase, bot_token: str | None = None):
        self.session = session
        self.ti_db = ti_db
        self.bot_token = bot_token
        self.collector = CustomTICollector(ti_db)

    async def scan_channels(self, channel_usernames: list[str]) -> list[DarkWebFinding]:
        """Scan public Telegram channels via web preview."""
        findings: list[DarkWebFinding] = []
        if not self.bot_token:
            # Fallback to public web previews (limited)
            for username in channel_usernames:
                findings.extend(await self._scan_web_preview(username))
        else:
            # Use Bot API for full access
            findings.extend(await self._scan_via_api(channel_usernames))
        return findings

    async def _scan_web_preview(self, username: str) -> list[DarkWebFinding]:
        """Scan public channel web preview."""
        findings: list[DarkWebFinding] = []
        url = f"https://t.me/s/{username}"
        try:
            async with self.session.get(url, timeout=aiohttp.ClientTimeout(total=15)) as resp:
                if resp.status != 200:
                    return findings
                html = await resp.text()
        except Exception:
            return findings

        # Extract message text from preview
        messages = re.findall(r'<div class="tgme_widget_message_text">(.*?)</div>', html, re.DOTALL)
        for msg_html in messages:
            msg_text = re.sub(r'<[^>]+>', '', msg_html)
            findings.extend(self._extract_indicators(msg_text, f"https://t.me/{username}"))
        return findings

    async def _scan_via_api(self, usernames: list[str]) -> list[DarkWebFinding]:
        """Scan channels via Bot API."""
        findings: list[DarkWebFinding] = []
        for username in usernames:
            try:
                url = f"https://api.telegram.org/bot{self.bot_token}/getChatHistory"
                async with self.session.post(url, json={"chat_id": f"@{username}", "limit": 100}, timeout=aiohttp.ClientTimeout(total=30)) as resp:
                    if resp.status != 200:
                        continue
                    data = await resp.json()
                    for msg in data.get("result", []):
                        text = msg.get("text", "")
                        findings.extend(self._extract_indicators(text, f"https://t.me/{username}"))
            except Exception:
                pass
        return findings

    def _extract_indicators(self, text: str, source_url: str) -> list[DarkWebFinding]:
        """Extract credential indicators from text."""
        findings = []
        patterns = [
            (r"AKIA[0-9A-Z]{16}", "aws_access_key", "critical"),
            (r"gh[pousr]_[A-Za-z0-9_]{36,}", "github_token", "high"),
            (r"xox[baprs]-[A-Za-z0-9-]{10,}", "slack_token", "high"),
            (r"sk_(live|test)_[A-Za-z0-9]{24,}", "stripe_key", "critical"),
            (r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", "email", "medium"),
        ]
        for pattern, ind_type, severity in patterns:
            for match in re.finditer(pattern, text, re.IGNORECASE):
                value = match.group(0)
                value_hash = hashlib.sha256(value.encode()).hexdigest()
                findings.append(DarkWebFinding(
                    source="telegram",
                    source_url=source_url,
                    indicator_type=ind_type,
                    indicator_value=value,
                    indicator_value_hash=value_hash,
                    confidence="medium",
                    severity=severity,
                    metadata={"channel": source_url},
                    collected_at=datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
                ))
        return findings


class LeakDatabaseScanner:
    """Checks public leak databases (HIBP mirrors, etc.)."""

    def __init__(self, session: aiohttp.ClientSession, ti_db: ThreatIntelDatabase):
        self.session = session
        self.ti_db = ti_db
        self.collector = CustomTICollector(ti_db)

    async def check_email(self, email: str) -> list[DarkWebFinding]:
        """Check if email appears in known leaks."""
        findings = []
        # Use HaveIBeenPwned API (requires API key for full access)
        # For now, use public domain search
        domain = email.split("@")[1] if "@" in email else ""
        if domain:
            findings.extend(await self._check_domain(domain))
        return findings

    async def _check_domain(self, domain: str) -> list[DarkWebFinding]:
        """Check domain against leak databases."""
        findings: list[DarkWebFinding] = []
        # In production, integrate with HIBP API or similar
        # For now, return empty - this is a placeholder for approved sources
        return findings


class DarkWebScanner:
    """Main orchestrator for dark web scanning."""

    def __init__(self, ti_db_path: str = "data/threat_intel.db",
                 telegram_bot_token: str | None = None,
                 session: aiohttp.ClientSession | None = None):
        self.ti_db = ThreatIntelDatabase(ti_db_path)
        self._owned_session = session is None
        self._session = session
        self.telegram_bot_token = telegram_bot_token

        # Scanners will be initialized when session is available
        self.paste_scanner: PasteSiteScanner | None = None
        self.telegram_scanner: TelegramScanner | None = None
        self.leak_scanner: LeakDatabaseScanner | None = None

    def _ensure_session(self):
        if self._session is None:
            self._session = aiohttp.ClientSession()
            self._owned_session = True
            self.paste_scanner = PasteSiteScanner(self._session, self.ti_db)
            self.telegram_scanner = TelegramScanner(self._session, self.ti_db, self.telegram_bot_token)
            self.leak_scanner = LeakDatabaseScanner(self._session, self.ti_db)

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc_val, exc_tb):
        if self._owned_session and self._session:
            await self._session.close()

    async def scan(self, sources: list[str]) -> dict[str, int]:
        """Run scans for specified sources.

        Args:
            sources: List of "paste", "telegram", "leak", or "all"

        Returns:
            Dict with counts per source
        """
        self._ensure_session()
        if "all" in sources:
            sources = ["paste", "telegram", "leak"]

        results = {"paste": 0, "telegram": 0, "leak": 0, "total": 0}

        if "paste" in sources:
            count = await self._scan_paste()
            results["paste"] = count
            results["total"] += count

        if "telegram" in sources:
            count = await self._scan_telegram()
            results["telegram"] = count
            results["total"] += count

        if "leak" in sources:
            count = await self._scan_leak()
            results["leak"] = count
            results["total"] += count

        return results

    async def _scan_paste(self) -> int:
        """Scan paste sites and import findings as threat intel."""
        self._ensure_session()
        assert self.paste_scanner is not None
        findings: list[DarkWebFinding] = await self.paste_scanner.scan_pastebin()
        imported = 0
        for f in findings:
            indicator = ThreatIndicator(
                indicator_id=f"dw-paste-{f.indicator_value_hash[:12]}",
                indicator_type=f.indicator_type,
                indicator_value=f.indicator_value[:8] + "****",
                indicator_value_hash=f.indicator_value_hash,
                source=f.source,
                source_ref=f.source_url,
                confidence=f.confidence,
                metadata=f.metadata,
            )
            self.ti_db.add_indicator(indicator)
            imported += 1
        return imported

    async def _scan_telegram(self) -> int:
        """Scan Telegram channels."""
        # Default channels to monitor - in production load from config
        channels = ["darkweb_leaks", "credential_dumps", "infosec_news"]
        assert self.telegram_scanner is not None
        findings = await self.telegram_scanner.scan_channels(channels)
        imported = 0
        for f in findings:
            indicator = ThreatIndicator(
                indicator_id=f"dw-telegram-{f.indicator_value_hash[:12]}",
                indicator_type=f.indicator_type,
                indicator_value=f.indicator_value[:8] + "****",
                indicator_value_hash=f.indicator_value_hash,
                source=f.source,
                source_ref=f.source_url,
                confidence=f.confidence,
                metadata=f.metadata,
            )
            self.ti_db.add_indicator(indicator)
            imported += 1
        return imported

    async def _scan_leak(self) -> int:
        """Scan leak databases - placeholder for approved sources."""
        # In production, integrate with HIBP, DeHashed, etc. with proper API keys
        return 0


def create_darkweb_scanner(ti_db_path: str = "data/threat_intel.db",
                           telegram_bot_token: str | None = None) -> DarkWebScanner:
    """Factory function to create a DarkWebScanner."""
    return DarkWebScanner(ti_db_path=ti_db_path, telegram_bot_token=telegram_bot_token)
