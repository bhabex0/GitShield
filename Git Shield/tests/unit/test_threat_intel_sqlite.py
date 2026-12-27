"""Regression tests for the consolidated SQLite threat-intel store."""
import hashlib
import json
import sqlite3

import pytest

from scanner.dark_web_monitor import DarkWebMonitor
from scanner.threat_intel import (
    CustomTICollector,
    DarkWebCorrelationEngine,
    MISPImporter,
    ThreatIntelDatabase,
)


KNOWN_SHA256 = hashlib.sha256(b"known leaked file").hexdigest()
FINDING = {
    "id": 73,
    "finding_fingerprint": "finding-fingerprint-73",
    "file_hash_sha256": KNOWN_SHA256,
}


def _stored_hash(db_path):
    with sqlite3.connect(db_path) as conn:
        return conn.execute(
            "SELECT indicator_value_hash FROM indicators"
        ).fetchone()[0]


def test_misp_raw_sha256_roundtrip_persists_real_identity_idempotently(tmp_path):
    db_path = tmp_path / "threat-intel.db"
    ti_db = ThreatIntelDatabase(str(db_path))
    imported = MISPImporter(ti_db).import_from_json({
        "Event": {
            "id": "misp-event-1",
            "Attribute": [{
                "id": "attribute-1",
                "type": "sha256",
                "value": KNOWN_SHA256.upper(),
                "confidence": "high",
            }],
        }
    })

    assert imported == 1
    assert _stored_hash(db_path) == KNOWN_SHA256
    assert _stored_hash(db_path) != hashlib.sha256(
        KNOWN_SHA256.encode("utf-8")
    ).hexdigest()

    correlator = DarkWebCorrelationEngine(ti_db)
    first = correlator.correlate_finding(FINDING)
    second = correlator.correlate_finding(FINDING)

    assert len(first) == len(second) == 1
    assert first[0].match_id == second[0].match_id
    assert first[0].finding_fingerprint == FINDING["finding_fingerprint"]
    assert first[0].finding_id == "73"
    with sqlite3.connect(db_path) as conn:
        rows = conn.execute(
            """SELECT indicator_id, finding_fingerprint, finding_id, match_type
               FROM indicator_matches"""
        ).fetchall()
    assert rows == [(
        "misp-misp-event-1-attribute-1",
        "finding-fingerprint-73",
        "73",
        "file_hash",
    )]


def test_find_matches_without_finding_identity_does_not_invent_one(tmp_path):
    db_path = tmp_path / "threat-intel.db"
    monitor = DarkWebMonitor(str(db_path))
    monitor.add_indicator("sha256", KNOWN_SHA256, "manual")

    matches = monitor.ti_db.find_matches(KNOWN_SHA256)

    assert len(matches) == 1
    assert matches[0].match_id is None
    assert matches[0].finding_fingerprint is None
    with sqlite3.connect(db_path) as conn:
        assert conn.execute("SELECT COUNT(*) FROM indicator_matches").fetchone()[0] == 0


@pytest.mark.parametrize("source_type", ["csv", "stix"])
def test_csv_and_stix_known_hash_roundtrip_through_shared_monitor_store(
    tmp_path, source_type
):
    db_path = tmp_path / f"{source_type}-threat-intel.db"
    monitor = DarkWebMonitor(str(db_path))

    if source_type == "csv":
        feed_path = tmp_path / "indicators.csv"
        feed_path.write_text(
            "indicator_type,indicator_value,source,confidence\n"
            f"sha256,{KNOWN_SHA256.upper()},csv-test,high\n",
            encoding="utf-8",
        )
        assert monitor.import_from_csv(str(feed_path)) == 1
    else:
        feed_path = tmp_path / "indicators.json"
        feed_path.write_text(json.dumps({
            "type": "bundle",
            "objects": [{
                "type": "indicator",
                "id": "indicator--12345678-1234-1234-1234-123456789abc",
                "pattern": f"[file:hashes.'SHA-256' = '{KNOWN_SHA256.upper()}']",
                "confidence": "high",
            }],
        }), encoding="utf-8")
        assert monitor.import_from_stix(str(feed_path)) == 1

    # The file is SQLite, and a separate direct API instance sees the same
    # indicator: there is no monitor-specific JSON shadow store.
    assert db_path.read_bytes().startswith(b"SQLite format 3\x00")
    assert _stored_hash(db_path) == KNOWN_SHA256
    direct_db = ThreatIntelDatabase(str(db_path))
    matches = DarkWebCorrelationEngine(direct_db).correlate_finding(FINDING)
    assert len(matches) == 1
    assert matches[0].match_type == "file_hash"

    # The original monitor API sees it too and repeated correlation remains
    # idempotent even across the two public facades.
    assert len(monitor.correlate_finding(FINDING)) == 1
    assert len(monitor.correlate_finding(FINDING)) == 1
    with sqlite3.connect(db_path) as conn:
        assert conn.execute("SELECT COUNT(*) FROM indicator_matches").fetchone()[0] == 1


def test_direct_collector_raw_sha256_is_normalized(tmp_path):
    db_path = tmp_path / "collector.db"
    ti_db = ThreatIntelDatabase(str(db_path))
    csv_path = tmp_path / "indicator.csv"
    csv_path.write_text(
        "indicator_type,indicator_value\n"
        f"file_hash_sha256,{KNOWN_SHA256}\n",
        encoding="utf-8",
    )

    assert CustomTICollector(ti_db).import_csv(str(csv_path)) == 1
    assert DarkWebCorrelationEngine(ti_db).correlate_finding(FINDING)


def test_empty_legacy_json_object_is_backed_up_before_sqlite_init(tmp_path):
    db_path = tmp_path / "legacy.db"
    db_path.write_text("{}", encoding="utf-8")

    ti_db = ThreatIntelDatabase(str(db_path))

    assert ti_db.get_all_indicators() == []
    assert ti_db.legacy_migration_count == 0
    assert ti_db.legacy_migration_errors == []
    assert ti_db.legacy_backup_path is not None
    assert ti_db.legacy_backup_path.exists()
    assert json.loads(ti_db.legacy_backup_path.read_text(encoding="utf-8")) == {}
    assert db_path.read_bytes().startswith(b"SQLite format 3\x00")


def test_legacy_json_array_is_preserved_and_migrated(tmp_path):
    db_path = tmp_path / "legacy-array.db"
    legacy = [{
        "indicator_id": "legacy-known-sha256",
        "indicator_type": "sha256",
        "indicator_value": KNOWN_SHA256.upper(),
        # Simulate the old hash-of-hash behavior. Available plaintext lets
        # migration recover the canonical digest without deleting the backup.
        "indicator_value_hash": hashlib.sha256(
            KNOWN_SHA256.encode("utf-8")
        ).hexdigest(),
        "provider": "legacy-provider",
        "confidence": "high",
        "metadata": {"original": True},
    }]
    db_path.write_text(json.dumps(legacy), encoding="utf-8")

    ti_db = ThreatIntelDatabase(str(db_path))

    assert ti_db.legacy_migration_count == 1
    assert ti_db.legacy_migration_errors == []
    assert ti_db.legacy_backup_path is not None
    assert json.loads(ti_db.legacy_backup_path.read_text(encoding="utf-8")) == legacy
    indicators = ti_db.get_all_indicators()
    assert len(indicators) == 1
    assert indicators[0].indicator_id == "legacy-known-sha256"
    assert indicators[0].indicator_value_hash == KNOWN_SHA256
    assert indicators[0].metadata == {"original": True}
    assert DarkWebCorrelationEngine(ti_db).correlate_finding(FINDING)
