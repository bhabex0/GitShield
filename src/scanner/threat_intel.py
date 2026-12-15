"""SQLite-backed open-source threat intelligence and finding correlation.

Only approved/open threat-intelligence sources are imported (MISP, CSV and
STIX 2.1). Plaintext indicator values are never stored. SHA-256 file
indicators are stored as their canonical hexadecimal digest, rather than as
a SHA-256 hash of the digest text.
"""
import csv
import hashlib
import json
import re
import sqlite3
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_SQLITE_HEADER = b"SQLite format 3\x00"


@dataclass
class ThreatIndicator:
    """A threat intelligence indicator built from open sources."""
    indicator_id: str
    indicator_type: str  # file_hash, domain, email, api_key, ip, url
    indicator_value: str  # redacted for storage/display
    indicator_value_hash: str  # SHA-256 digest used for matching
    source: str  # 'misp', 'custom_import', 'manual', 'dark_web_scraper'
    source_ref: str | None = None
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
    source_ref: str | None = None
    match_id: str | None = None
    finding_fingerprint: str | None = None
    finding_id: str | None = None


class ThreatIntelDatabase:
    """The single SQLite store used by importers and dark-web monitoring.

    Older versions of :class:`DarkWebMonitor` wrote JSON directly to the
    ``.db`` path. A valid legacy JSON object or array is renamed to a
    timestamped ``.legacy-json-*.bak`` file before SQLite initialization and
    then imported on a best-effort basis. The backup is never deleted.
    ``legacy_backup_path``, ``legacy_migration_count`` and
    ``legacy_migration_errors`` describe that process to callers.
    """

    def __init__(self, db_path: str = "data/threat_intel.db"):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.legacy_backup_path: Path | None = None
        self.legacy_migration_count = 0
        self.legacy_migration_errors: list[str] = []
        legacy_records = self._prepare_legacy_storage()
        self._init_db()
        if legacy_records:
            self._migrate_legacy_indicators(legacy_records)

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=30)
        conn.execute("PRAGMA busy_timeout = 30000")
        return conn

    def _prepare_legacy_storage(self) -> list[dict[str, Any]]:
        """Return legacy records after safely moving a JSON store aside.

        An unrecognized non-SQLite file is left untouched and raises a clear
        error instead of being silently replaced.
        """
        if not self.db_path.exists() or self.db_path.stat().st_size == 0:
            return []

        with self.db_path.open("rb") as file:
            if file.read(len(_SQLITE_HEADER)) == _SQLITE_HEADER:
                return []

        try:
            with self.db_path.open("r", encoding="utf-8") as file:
                payload = json.load(file)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError(
                f"Threat-intel store {self.db_path} is neither SQLite nor "
                "supported legacy JSON; the file was left unchanged"
            ) from exc

        if not isinstance(payload, (dict, list)):
            raise ValueError(
                f"Legacy threat-intel store {self.db_path} must contain a "
                "JSON object or array; the file was left unchanged"
            )

        records = self._legacy_records(payload)
        timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
        backup = self.db_path.with_name(
            f"{self.db_path.name}.legacy-json-{timestamp}.bak"
        )
        suffix = 1
        while backup.exists():
            backup = self.db_path.with_name(
                f"{self.db_path.name}.legacy-json-{timestamp}-{suffix}.bak"
            )
            suffix += 1
        self.db_path.rename(backup)
        self.legacy_backup_path = backup
        return records

    def _legacy_records(self, payload: dict[str, Any] | list[Any]) -> list[dict[str, Any]]:
        """Support both the old ID-to-indicator object and JSON arrays."""
        if isinstance(payload, list):
            return [dict(item) for item in payload if isinstance(item, dict)]

        if "indicators" in payload:
            indicators = payload["indicators"]
            if isinstance(indicators, (dict, list)):
                return self._legacy_records(indicators)

        if any(key in payload for key in ("indicator_value_hash", "indicator_value")):
            return [dict(payload)]

        records: list[dict[str, Any]] = []
        for indicator_id, value in payload.items():
            if not isinstance(value, dict):
                continue
            record = dict(value)
            record.setdefault("indicator_id", str(indicator_id))
            records.append(record)
        return records

    def _migrate_legacy_indicators(self, records: list[dict[str, Any]]) -> None:
        for position, record in enumerate(records):
            try:
                indicator_type = self.normalize_indicator_type(
                    str(record.get("indicator_type", "unknown"))
                )
                stored_hash = str(record.get("indicator_value_hash", "")).strip()
                raw_value = record.get("indicator_value")
                if isinstance(
                        raw_value,
                        str) and raw_value and "****" not in raw_value and raw_value != "***REDACTED***":
                    # Prefer available plaintext so old hash-of-hash file
                    # indicators can be canonicalized during migration.
                    value_hash = self.normalize_value_hash(raw_value, indicator_type)
                elif SHA256_RE.fullmatch(stored_hash):
                    # A hash-only legacy value cannot be reversed. Preserve it
                    # as-is rather than discarding the user's indicator.
                    value_hash = stored_hash.lower()
                else:
                    raise ValueError("indicator has no usable value or SHA-256 hash")

                source = str(record.get("source") or record.get("provider") or "legacy_import")
                value_hash_id = hashlib.sha256(
                    f"{source}:{indicator_type}:{value_hash}".encode("utf-8")
                ).hexdigest()[:16]
                metadata = record.get("metadata")
                tags = record.get("tags")
                indicator = ThreatIndicator(
                    indicator_id=str(record.get("indicator_id") or f"legacy-{value_hash_id}"),
                    indicator_type=indicator_type,
                    indicator_value=str(record.get("indicator_value_redacted") or "***REDACTED***"),
                    indicator_value_hash=value_hash,
                    source=source,
                    source_ref=record.get("source_ref"),
                    confidence=str(record.get("confidence") or "medium"),
                    first_seen=record.get("first_seen"),
                    last_seen=record.get("last_seen"),
                    tags=tags if isinstance(tags, list) else [],
                    metadata=metadata if isinstance(metadata, dict) else {},
                )
                self.add_indicator(indicator)
                self.legacy_migration_count += 1
            except (TypeError, ValueError, sqlite3.Error) as exc:
                # The complete original JSON remains in the backup.
                self.legacy_migration_errors.append(
                    f"record {position}: {exc}"
                )

    def _init_db(self) -> None:
        conn = self._connect()
        try:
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
                    finding_fingerprint TEXT NOT NULL DEFAULT '',
                    finding_id TEXT NOT NULL DEFAULT '',
                    match_type TEXT NOT NULL,
                    matched_at TEXT DEFAULT CURRENT_TIMESTAMP,
                    FOREIGN KEY (indicator_id) REFERENCES indicators(indicator_id)
                )
            """)
            # Upgrade databases created by the original schema without
            # rebuilding the table or discarding existing match records.
            match_columns = {
                row[1] for row in conn.execute("PRAGMA table_info(indicator_matches)")
            }
            if "finding_id" not in match_columns:
                conn.execute(
                    "ALTER TABLE indicator_matches "
                    "ADD COLUMN finding_id TEXT NOT NULL DEFAULT ''"
                )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_indicator_matches_finding "
                "ON indicator_matches(finding_fingerprint, finding_id)"
            )
            conn.commit()
        finally:
            conn.close()

    @staticmethod
    def normalize_indicator_type(indicator_type: str) -> str:
        normalized = re.sub(
            r"[^a-z0-9]+", "_", str(indicator_type or "unknown").strip().lower()
        ).strip("_")
        aliases = {
            "sha256": "file_hash",
            "sha_256": "file_hash",
            "file_hash_sha256": "file_hash",
            "file_hash_sha_256": "file_hash",
            "hash_sha256": "file_hash",
            "hostname": "domain",
        }
        return aliases.get(normalized, normalized or "unknown")

    def normalize_value_hash(self, value: str, indicator_type: str) -> str:
        """Return the canonical matching digest for an indicator value.

        A raw SHA-256 file indicator already *is* the matching digest. Other
        values, including MD5/SHA-1 file indicators, are hashed for private
        storage as before.
        """
        normalized_type = self.normalize_indicator_type(indicator_type)
        normalized_value = str(value).strip()
        if normalized_type == "file_hash" and SHA256_RE.fullmatch(normalized_value):
            return normalized_value.lower()
        if normalized_type == "domain":
            normalized_value = normalized_value.lower().rstrip(".")
        elif normalized_type == "email":
            normalized_value = normalized_value.lower()
        return self.hash_value(normalized_value)

    def add_indicator(self, indicator: ThreatIndicator) -> str:
        """Add an indicator idempotently and return its supplied ID."""
        indicator_type = self.normalize_indicator_type(indicator.indicator_type)
        supplied_hash = str(indicator.indicator_value_hash).strip()
        if indicator_type == "file_hash" and SHA256_RE.fullmatch(supplied_hash):
            value_hash = supplied_hash.lower()
        elif SHA256_RE.fullmatch(supplied_hash):
            value_hash = supplied_hash.lower()
        else:
            value_hash = self.normalize_value_hash(supplied_hash, indicator_type)

        conn = self._connect()
        try:
            conn.execute("""
                INSERT OR IGNORE INTO indicators
                (indicator_id, indicator_type, indicator_value_hash, source, source_ref,
                 confidence, first_seen, last_seen, tags, metadata)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                indicator.indicator_id,
                indicator_type,
                value_hash,
                indicator.source,
                indicator.source_ref,
                str(indicator.confidence),
                indicator.first_seen or datetime_utc_now(),
                indicator.last_seen or datetime_utc_now(),
                json.dumps(indicator.tags),
                json.dumps(indicator.metadata),
            ))
            conn.commit()
        finally:
            conn.close()
        return indicator.indicator_id

    def find_matches(
        self,
        value_hash: str,
        finding_fingerprint: str | None = None,
        finding_id: str | int | None = None,
        indicator_type: str | None = None,
        match_type: str | None = None,
    ) -> list[ThreatMatch]:
        """Find a digest and optionally persist its real finding identity.

        Persistence is idempotent per indicator, finding and match type. If
        no fingerprint or ID is supplied, matches are returned but no record
        with a fabricated finding identity is written.
        """
        lookup_hash = str(value_hash or "").strip()
        if SHA256_RE.fullmatch(lookup_hash):
            lookup_hash = lookup_hash.lower()
        if not lookup_hash:
            return []

        fingerprint = str(finding_fingerprint or "").strip()
        real_finding_id = str(finding_id or "").strip()
        normalized_type = (
            self.normalize_indicator_type(indicator_type) if indicator_type else None
        )

        conn = self._connect()
        conn.row_factory = sqlite3.Row
        try:
            query = "SELECT * FROM indicators WHERE indicator_value_hash = ?"
            params: list[Any] = [lookup_hash]
            if normalized_type:
                query += " AND indicator_type = ?"
                params.append(normalized_type)
            rows = conn.execute(query + " ORDER BY indicator_id", params).fetchall()
            matches: list[ThreatMatch] = []
            for row in rows:
                actual_match_type = match_type or row["indicator_type"]
                match_id: str | None = None
                if fingerprint or real_finding_id:
                    # Prefer the stable fingerprint when both identifiers are
                    # present, while still storing the actual database ID.
                    identity = (
                        f"fingerprint:{fingerprint}"
                        if fingerprint else f"id:{real_finding_id}"
                    )
                    match_id = str(uuid.uuid5(
                        uuid.NAMESPACE_URL,
                        f"gitshield:{row['indicator_id']}:{identity}:{actual_match_type}",
                    ))
                    conn.execute("""
                        INSERT OR IGNORE INTO indicator_matches
                        (match_id, indicator_id, finding_fingerprint, finding_id, match_type)
                        VALUES (?, ?, ?, ?, ?)
                    """, (
                        match_id,
                        row["indicator_id"],
                        fingerprint,
                        real_finding_id,
                        actual_match_type,
                    ))
                matches.append(ThreatMatch(
                    indicator_id=row["indicator_id"],
                    indicator_type=row["indicator_type"],
                    match_type=actual_match_type,
                    confidence=row["confidence"],
                    source=row["source"],
                    source_ref=row["source_ref"],
                    match_id=match_id,
                    finding_fingerprint=fingerprint or None,
                    finding_id=real_finding_id or None,
                ))
            conn.commit()
            return matches
        finally:
            conn.close()

    def get_all_indicators(self) -> list[ThreatIndicator]:
        """Get all stored indicators, ordered deterministically."""
        conn = self._connect()
        conn.row_factory = sqlite3.Row
        try:
            rows = conn.execute(
                "SELECT * FROM indicators ORDER BY created_at, indicator_id"
            ).fetchall()
            return [
                ThreatIndicator(
                    indicator_id=row["indicator_id"],
                    indicator_type=row["indicator_type"],
                    indicator_value="***REDACTED***",
                    indicator_value_hash=row["indicator_value_hash"],
                    source=row["source"],
                    source_ref=row["source_ref"],
                    confidence=row["confidence"],
                    first_seen=row["first_seen"],
                    last_seen=row["last_seen"],
                    tags=json.loads(row["tags"] or "[]"),
                    metadata=json.loads(row["metadata"] or "{}"),
                )
                for row in rows
            ]
        finally:
            conn.close()

    def count_indicators(self) -> int:
        conn = self._connect()
        try:
            return int(conn.execute("SELECT COUNT(*) FROM indicators").fetchone()[0])
        finally:
            conn.close()

    @staticmethod
    def hash_value(value: str) -> str:
        """Create a SHA-256 hash of a value (never store plaintext)."""
        return hashlib.sha256(value.encode("utf-8")).hexdigest()


class MISPImporter:
    """Importer for MISP open-source threat-sharing event exports."""

    TYPE_MAP = {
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

    def __init__(self, ti_db: ThreatIntelDatabase):
        self.ti_db = ti_db

    def import_from_json(self, misp_json: dict[str, Any] | list[Any]) -> int:
        """Import indicators from a MISP event JSON export."""
        count = 0
        events = misp_json if isinstance(misp_json, list) else [misp_json]

        for event in events:
            if not isinstance(event, dict):
                continue
            event_data = event.get("Event", {})
            if not isinstance(event_data, dict):
                continue
            event_id = event_data.get("id", "unknown")
            attributes = event_data.get("Attribute", [])
            if not isinstance(attributes, list):
                continue

            for attr in attributes:
                if not isinstance(attr, dict):
                    continue
                indicator_type = self.TYPE_MAP.get(str(attr.get("type", "")).lower())
                value = str(attr.get("value", "")).strip()
                if not indicator_type or not value:
                    continue

                value_hash = self.ti_db.normalize_value_hash(value, indicator_type)
                attribute_id = attr.get("id") or value_hash[:12]
                indicator = ThreatIndicator(
                    indicator_id=f"misp-{event_id}-{attribute_id}",
                    indicator_type=indicator_type,
                    indicator_value=redact_value(value),
                    indicator_value_hash=value_hash,
                    source="misp",
                    source_ref=f"misp_event_{event_id}",
                    confidence=str(attr.get("confidence", "medium")),
                    first_seen=attr.get("first_seen"),
                    last_seen=attr.get("last_seen"),
                    tags=[
                        str(tag.get("name", ""))
                        for tag in attr.get("Tag", [])
                        if isinstance(tag, dict)
                    ],
                    metadata={
                        "misp_attribute_id": attr.get("id"),
                        "misp_category": attr.get("category"),
                    },
                )
                self.ti_db.add_indicator(indicator)
                count += 1

        return count

    def import_from_file(self, filepath: str) -> int:
        """Import MISP events from a JSON file."""
        with open(filepath, "r", encoding="utf-8") as file:
            data = json.load(file)
        return self.import_from_json(data)


class CustomTICollector:
    """Importer for approved custom CSV and STIX 2.1 indicators."""

    def __init__(self, ti_db: ThreatIntelDatabase):
        self.ti_db = ti_db

    def import_csv(self, filepath: str) -> int:
        """Import CSV columns type/value/source/confidence/tags/source_ref."""
        count = 0
        with open(filepath, "r", encoding="utf-8", newline="") as file:
            reader = csv.DictReader(file)
            for row in reader:
                value = str(row.get("indicator_value", "")).strip()
                if not value:
                    continue

                indicator_type = self.ti_db.normalize_indicator_type(
                    row.get("indicator_type", "unknown")
                )
                value_hash = self.ti_db.normalize_value_hash(value, indicator_type)
                indicator = ThreatIndicator(
                    indicator_id=f"custom-{value_hash[:12]}",
                    indicator_type=indicator_type,
                    indicator_value=redact_value(value),
                    indicator_value_hash=value_hash,
                    source=row.get("source") or "custom_import",
                    source_ref=row.get("source_ref"),
                    confidence=row.get("confidence") or "medium",
                    tags=[
                        tag.strip()
                        for tag in (row.get("tags") or "").split(",")
                        if tag.strip()
                    ],
                    metadata={"import_source": str(filepath)},
                )
                self.ti_db.add_indicator(indicator)
                count += 1

        return count

    def import_stix_21(self, filepath: str) -> int:
        """Import simple STIX 2.1 hash, domain and email patterns."""
        with open(filepath, "r", encoding="utf-8") as file:
            data = json.load(file)

        count = 0
        objects = data.get("objects", []) if isinstance(data, dict) else []
        for obj in objects:
            if not isinstance(obj, dict) or obj.get("type") != "indicator":
                continue

            pattern = str(obj.get("pattern", ""))
            hash_match = re.search(
                r"(?:SHA-256|SHA256)'\s*=\s*'([a-fA-F0-9]{64})'",
                pattern,
                re.IGNORECASE,
            )
            domain_match = re.search(
                r"domain-name:value\s*=\s*'([^']+)'", pattern, re.IGNORECASE
            )
            email_match = re.search(
                r"email-addr:value\s*=\s*'([^']+)'", pattern, re.IGNORECASE
            )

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

            value_hash = self.ti_db.normalize_value_hash(value, indicator_type)
            stix_id = str(obj.get("id", "unknown"))
            indicator = ThreatIndicator(
                indicator_id=f"stix-{stix_id.replace('indicator--', '')}",
                indicator_type=indicator_type,
                indicator_value=redact_value(value),
                indicator_value_hash=value_hash,
                source="stix_import",
                source_ref=obj.get("id"),
                confidence=str(obj.get("confidence", "medium")),
                first_seen=obj.get("valid_from"),
                tags=[str(label) for label in obj.get("labels", [])],
                metadata={"stix_id": obj.get("id"), "pattern": pattern},
            )
            self.ti_db.add_indicator(indicator)
            count += 1

        return count


class DarkWebCorrelationEngine:
    """Match findings against the shared threat-intelligence SQLite store."""

    def __init__(self, ti_db: ThreatIntelDatabase):
        self.ti_db = ti_db

    def correlate_finding(self, finding: dict[str, Any]) -> list[ThreatMatch]:
        """Correlate file SHA-256, URL domain and evidence email addresses."""
        fingerprint = str(finding.get("finding_fingerprint") or "").strip()
        finding_id = finding.get("id", finding.get("finding_id"))
        matches: list[ThreatMatch] = []

        file_hash = str(finding.get("file_hash_sha256") or "").strip()
        if file_hash:
            matches.extend(self.ti_db.find_matches(
                file_hash,
                finding_fingerprint=fingerprint,
                finding_id=finding_id,
                indicator_type="file_hash",
                match_type="file_hash",
            ))

        file_url = str(finding.get("file_url") or "")
        domain_match = re.search(r"https?://([^/\s]+)", file_url, re.IGNORECASE)
        if domain_match:
            domain = domain_match.group(1).lower().rstrip(".")
            domain_hash = self.ti_db.normalize_value_hash(domain, "domain")
            matches.extend(self.ti_db.find_matches(
                domain_hash,
                finding_fingerprint=fingerprint,
                finding_id=finding_id,
                indicator_type="domain",
                match_type="domain",
            ))

        evidence = str(finding.get("evidence_redacted") or "")
        email_matches = re.findall(
            r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", evidence
        )
        for email in email_matches:
            email_hash = self.ti_db.normalize_value_hash(email, "email")
            matches.extend(self.ti_db.find_matches(
                email_hash,
                finding_fingerprint=fingerprint,
                finding_id=finding_id,
                indicator_type="email",
                match_type="email",
            ))

        # Repeated evidence values must not produce duplicate returned matches.
        unique: dict[tuple[str, str], ThreatMatch] = {}
        for match in matches:
            unique.setdefault((match.indicator_id, match.match_type), match)
        return list(unique.values())

    def correlate_all_findings(
        self, findings: list[dict[str, Any]]
    ) -> dict[str, list[ThreatMatch]]:
        """Correlate findings and key results by fingerprint (or real ID)."""
        results: dict[str, list[ThreatMatch]] = {}
        for finding in findings:
            fingerprint = str(
                finding.get("finding_fingerprint")
                or finding.get("id")
                or finding.get("finding_id")
                or ""
            )
            matches = self.correlate_finding(finding)
            if matches:
                results[fingerprint] = matches
        return results


def redact_value(value: str) -> str:
    if len(value) > 8:
        return value[:4] + "****" + value[-4:]
    return "***REDACTED***"


def datetime_utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
