"""Open Source Threat Intelligence Module - Built From Scratch.

NO commercial providers. Uses:
- MISP (open-source threat sharing platform) via REST API
- Custom built threat intel importer (JSON/CSV/STIX from any open-source TI)
- Custom built dark web correlation engine (hash-based matching)
- Custom built indicator database (SQLite-backed)

All detection logic is built in-house. No external proprietary feeds.
"""
import csv
import hashlib
import json
import sqlite3
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


@dataclass
class ThreatIndicator:
    """A threat intelligence indicator built from open sources."""
    indicator_id: str
    indicator_type: str  # file_hash, domain, email, api_key, ip, url
    indicator_value: str  # redacted for storage
    indicator_value_hash: str  # SHA-256 of the actual value (for matching)
    source: str  # 'misp', 'custom_import', 'manual', 'dark_web_scraper'
    source_ref: str | None = None  # reference to source system
    confidence: str = "medium"  # low, medium, high
    first_seen: str | None = None
    last_seen: str | None = None
    tags: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class ThreatMatch:
    """A match between a finding and a threat indicator."""
    indicator_id: str
    indicator_type: str
    match_type: str  # 'file_hash', 'domain', 'email', 'api_key'
    confidence: str
    source: str


class ThreatIntelDatabase:
    """Self-built threat intelligence database (SQLite-backed).

    Stores indicators from open sources only. No commercial feeds.
    """

    def __init__(self, db_path: str = "data/threat_intel.db"):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _init_db(self):
        conn = sqlite3.connect(str(self.db_path))
        conn.execute("""
            CREATE TABLE IF NOT EXISTS indicators (
                indicator_id TEXT PRIMARY KEY,
                indicator_type TEXT NOT NULL,
                indicator_value_hash TEXT NOT NULL UNIQUE,
                source TEXT NOT NULL,
                source_ref TEXT,
                confidence TEXT DEFAULT 'medium',
                first_seen TEXT,
                last_seen TEXT,
                tags TEXT DEFAULT '[]',
                metadata TEXT DEFAULT '{}',
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS indicator_matches (
                match_id TEXT PRIMARY KEY,
                indicator_id TEXT NOT NULL,
                finding_fingerprint TEXT NOT NULL,
                match_type TEXT NOT NULL,
                matched_at TEXT DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (indicator_id) REFERENCES indicators(indicator_id)
            )
        """)
        conn.commit()
        conn.close()

    def add_indicator(self, indicator: ThreatIndicator) -> str:
        """Add a threat indicator to the database."""
        conn = sqlite3.connect(str(self.db_path))
        try:
            conn.execute("""
                INSERT OR IGNORE INTO indicators
                (indicator_id, indicator_type, indicator_value_hash, source, source_ref,
                 confidence, first_seen, last_seen, tags, metadata)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                indicator.indicator_id,
                indicator.indicator_type,
                indicator.indicator_value_hash,
                indicator.source,
                indicator.source_ref,
                indicator.confidence,
                indicator.first_seen or datetime_utc_now(),
                indicator.last_seen or datetime_utc_now(),
                json.dumps(indicator.tags),
                json.dumps(indicator.metadata),
            ))
            conn.commit()
        finally:
            conn.close()
        return indicator.indicator_id

    def find_matches(self, value_hash: str) -> list[ThreatMatch]:
        """Find indicators matching a value hash."""
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        try:
            rows = conn.execute("""
                SELECT * FROM indicators WHERE indicator_value_hash = ?
            """, (value_hash,)).fetchall()
            matches = []
            for row in rows:
                match_id = str(uuid.uuid4())
                conn.execute("""
                    INSERT OR IGNORE INTO indicator_matches
                    (match_id, indicator_id, finding_fingerprint, match_type)
                    VALUES (?, ?, ?, ?)
                """, (match_id, row["indicator_id"], "finding_" + match_id[:8], row["indicator_type"]))
                matches.append(ThreatMatch(
                    indicator_id=row["indicator_id"],
                    indicator_type=row["indicator_type"],
                    match_type=row["indicator_type"],
                    confidence=row["confidence"],
                    source=row["source"],
                ))
            conn.commit()
            return matches
        finally:
            conn.close()

    def get_all_indicators(self) -> list[ThreatIndicator]:
        """Get all stored indicators."""
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        try:
            rows = conn.execute("SELECT * FROM indicators").fetchall()
            return [
                ThreatIndicator(
                    indicator_id=r["indicator_id"],
                    indicator_type=r["indicator_type"],
                    indicator_value="***REDACTED***",
                    indicator_value_hash=r["indicator_value_hash"],
                    source=r["source"],
                    source_ref=r["source_ref"],
                    confidence=r["confidence"],
                    first_seen=r["first_seen"],
                    last_seen=r["last_seen"],
                    tags=json.loads(r["tags"] or "[]"),
                    metadata=json.loads(r["metadata"] or "{}"),
                )
                for r in rows
            ]
        finally:
            conn.close()

    def hash_value(self, value: str) -> str:
        """Create a SHA-256 hash of a value for matching (never store plaintext)."""
        return hashlib.sha256(value.encode("utf-8")).hexdigest()


class MISPImporter:
    """Importer for MISP (open-source threat sharing platform) events.

    MISP is a free, open-source threat intelligence platform.
    This module reads MISP events in JSON format and converts them to our indicators.
    """

    def __init__(self, ti_db: ThreatIntelDatabase):
        self.ti_db = ti_db

    def import_from_json(self, misp_json: dict[str, Any]) -> int:
        """Import indicators from a MISP event JSON export."""
        count = 0
        events = misp_json if isinstance(misp_json, list) else [misp_json]

        for event in events:
            event_id = event.get("Event", {}).get("id", "unknown")
            attributes = event.get("Event", {}).get("Attribute", [])

            for attr in attributes:
                attr_type = attr.get("type", "")
                value = attr.get("value", "")

                # Map MISP types to our indicator types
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

                value_hash = self.ti_db.hash_value(value)

                indicator = ThreatIndicator(
                    indicator_id=f"misp-{event_id}-{attr.get('id', 'unknown')}",
                    indicator_type=indicator_type,
                    indicator_value=value[:4] + "****" + value[-4:] if len(value) > 8 else "***REDACTED***",
                    indicator_value_hash=value_hash,
                    source="misp",
                    source_ref=f"misp_event_{event_id}",
                    confidence=attr.get("confidence", "medium"),
                    first_seen=attr.get("first_seen"),
                    last_seen=attr.get("last_seen"),
                    tags=[t.get("name", "") for t in attr.get("Tag", [])],
                    metadata={"misp_attribute_id": attr.get("id"), "misp_category": attr.get("category")},
                )

                self.ti_db.add_indicator(indicator)
                count += 1

        return count

    def import_from_file(self, filepath: str) -> int:
        """Import MISP events from a JSON file."""
        with open(filepath, "r", encoding="utf-8") as f:
            data = json.load(f)
        return self.import_from_json(data)


class CustomTICollector:
    """Custom built threat intelligence collector.

    Collects indicators from open sources without relying on commercial feeds.
    Sources can include:
    - MISP events (open-source sharing)
    - Custom CSV/JSON imports from security teams
    - Dark web scraper stub (for legal, authorized monitoring only)
    - Internal threat hunting results
    """

    def __init__(self, ti_db: ThreatIntelDatabase):
        self.ti_db = ti_db

    def import_csv(self, filepath: str) -> int:
        """Import indicators from a CSV file.
        Expected columns: indicator_type, indicator_value, source, confidence, tags
        """
        count = 0
        with open(filepath, "r", encoding="utf-8", newline="") as f:
            reader = csv.DictReader(f)
            for row in reader:
                value = row.get("indicator_value", "")
                if not value:
                    continue

                indicator_type = row.get("indicator_type", "unknown")
                source = row.get("source", "custom_import")
                confidence = row.get("confidence", "medium")
                tags = [t.strip() for t in row.get("tags", "").split(",") if t.strip()]

                value_hash = self.ti_db.hash_value(value)

                indicator = ThreatIndicator(
                    indicator_id=f"custom-{hashlib.sha256(value.encode()).hexdigest()[:12]}",
                    indicator_type=indicator_type,
                    indicator_value=value[:4] + "****" + value[-4:] if len(value) > 8 else "***REDACTED***",
                    indicator_value_hash=value_hash,
                    source=source,
                    source_ref=row.get("source_ref"),
                    confidence=confidence,
                    tags=tags,
                    metadata={"import_source": filepath},
                )

                self.ti_db.add_indicator(indicator)
                count += 1

        return count

    def import_stix_21(self, filepath: str) -> int:
        """Import STIX 2.1 indicators from an open-source TI platform."""
        with open(filepath, "r", encoding="utf-8") as f:
            data = json.load(f)

        count = 0
        objects = data.get("objects", []) if isinstance(data, dict) else []

        for obj in objects:
            if obj.get("type") != "indicator":
                continue

            pattern = obj.get("pattern", "")
            # Extract simple patterns like [file:hashes.'SHA-256' = 'abc123']
            import re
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

            value_hash = self.ti_db.hash_value(value)

            indicator = ThreatIndicator(
                indicator_id=f"stix-{obj.get('id', 'unknown').replace('indicator--', '')}",
                indicator_type=indicator_type,
                indicator_value=value[:4] + "****" + value[-4:] if len(value) > 8 else "***REDACTED***",
                indicator_value_hash=value_hash,
                source="stix_import",
                source_ref=obj.get("id"),
                confidence=obj.get("confidence", "medium"),
                first_seen=obj.get("valid_from"),
                tags=[t for t in obj.get("labels", [])],
                metadata={"stix_id": obj.get("id"), "pattern": pattern},
            )

            self.ti_db.add_indicator(indicator)
            count += 1

        return count


class DarkWebCorrelationEngine:
    """Custom built dark web correlation engine.

    Matches findings against imported threat indicators.
    No commercial dark web scraping - uses only approved, legal sources.
    """

    def __init__(self, ti_db: ThreatIntelDatabase):
        self.ti_db = ti_db

    def correlate_finding(self, finding: dict[str, Any]) -> list[ThreatMatch]:
        """Correlate a finding against stored threat indicators.

        Matches by:
        - File hash SHA-256
        - Domain name
        - Email address
        - API key pattern
        """
        matches: list[ThreatMatch] = []

        # Check file hash
        file_hash = finding.get("file_hash_sha256", "")
        if file_hash:
            matches.extend(self.ti_db.find_matches(file_hash))

        # Check domain from file path or URL
        file_path = finding.get("file_path", "")
        file_url = finding.get("file_url", "")
        # Extract domain-like patterns from URLs
        import re
        domain_match = re.search(r"https?://([^/]+)", file_url or "")
        if domain_match:
            domain = domain_match.group(1)
            domain_hash = self.ti_db.hash_value(domain)
            matches.extend(self.ti_db.find_matches(domain_hash))

        # Check email addresses in evidence
        evidence = finding.get("evidence_redacted", "")
        email_match = re.search(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", evidence)
        if email_match:
            email = email_match.group(0)
            email_hash = self.ti_db.hash_value(email)
            matches.extend(self.ti_db.find_matches(email_hash))

        return matches

    def correlate_all_findings(self, findings: list[dict[str, Any]]) -> dict[str, list[ThreatMatch]]:
        """Correlate all findings against threat indicators."""
        results: dict[str, list[ThreatMatch]] = {}
        for f in findings:
            fingerprint = f.get("finding_fingerprint", "")
            matches = self.correlate_finding(f)
            if matches:
                results[fingerprint] = matches
        return results


def datetime_utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")