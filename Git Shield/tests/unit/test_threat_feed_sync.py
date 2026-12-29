"""Threat-feed sync engine unit tests (2026-12-29).

REAL-FEED ENGINE, TEST-ONLY FIXTURES: every IP/domain here is an RFC 5737
documentation address (TEST-NET) or example domain - clearly test data,
never presented as real intelligence. All feed fetching is monkeypatched:
these tests make ZERO network calls.

Covers: parsers (drop/blocklist/feodo/threatfox/urlhaus), dedup-upsert
semantics, registry honesty (ok / error / skipped_no_key), schema
self-healing, and geoip honest-not-configured behaviour.
"""
import sqlite3
from pathlib import Path

import pytest

from src.scanner import geoip, threat_feed_sync as tfs

SCHEMA = (Path(__file__).parents[2] / "sql" / "schema.sql").read_text(encoding="utf-8")

# RFC 5737 TEST-NET documentation ranges + example domains: TEST FIXTURES ONLY.
DROP_FIXTURE = """; Spamhaus DROP List (TEST FIXTURE - not real data)
; Expires: Tue, 29 Dec 2026 07:26:44 GMT
192.0.2.0/24 ; SBL999999
198.51.100.0/24 ; SBL888888
not-a-cidr-line ; SBL777777
"""

BLOCKLIST_FIXTURE = """203.0.113.10
203.0.113.11
garbage-not-an-ip
# comment line
"""

FEODO_FIXTURE = ('"first_seen_utc","dst_ip","dst_port","c2_status","last_online","malware"\n'
                 '"2026-12-01 10:00:00","203.0.113.50","8080","online","2026-12-28","TestBot"\n'
                 '"2022-01-01 00:00:00","192.0.2.50","443","offline","2026-03-07","Emotet"\n')

THREATFOX_FIXTURE = {
    "query_status": "ok",
    "data": [
        {
            "id": "test-1", "malware": "testbot", "malware_printable": "TestBot",
            "threat_type": "payload", "confidencelevel": 100,
            "first_seen_submitted": "2026-12-27", "last_seen_submitted": "2026-12-28",
            "iocs": [
                {"ioc_type": "ip:port", "ioc_value": "203.0.113.50:8080",
                 "first_seen": "2026-12-27", "last_seen": "2026-12-28"},
                {"ioc_type": "domain", "ioc_value": "bad.example",
                 "first_seen": "2026-12-27", "last_seen": "2026-12-28"},
                {"ioc_type": "md5", "ioc_value": "d41d8cd98f00b204e9800998ecf8427e",
                 "first_seen": "2026-12-27", "last_seen": "2026-12-28"},
            ],
        },
        {"query_status": "ignored", "iocs": []},
    ],
}

URLHAUS_FIXTURE = {
    "query_status": "ok",
    "urls": [
        {"url": "http://203.0.113.99/malware.exe", "url_status": "online",
         "threat": "executed", "tags": ["Executed"], "date_added": "2026-12-28 10:00:00"},
    ],
}

# Test fixture hashes: sha256("") and md5("") - well-known values, TEST ONLY.
SHA256_EMPTY = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
MD5_EMPTY = "d41d8cd98f00b204e9800998ecf8427e"


@pytest.fixture
def db(tmp_path, monkeypatch):
    # Hermetic geo environment: the real machine may have GeoLite2 files and
    # the self-hosted geo_own_db (built 2026-12-29) - tests must never see
    # them (they would flip configured=True and pollute lookups).
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    monkeypatch.setenv("GEOLITE2_CITY_PATH", str(tmp_path / "absent-city.mmdb"))
    monkeypatch.setenv("GEOLOCATION_OWN_DB_PATH", str(tmp_path / "absent-own.db"))
    geoip._geo_status_cache = None
    geoip._geo_status_at = 0.0
    try:
        from src.scanner import geo_own_db
        geo_own_db._status_cache = None
        geo_own_db._status_at = 0.0
    except ImportError:
        pass
    path = tmp_path / "intel.db"
    conn = sqlite3.connect(path)
    conn.executescript(SCHEMA)
    conn.commit()
    conn.close()
    return path


def _mock_fetch(payloads):
    """Replace tfs._fetch with a fixture dispatcher (no network, ever)."""
    import json as _json

    def fake(url, max_bytes, auth_key=None, method="GET", json_body=None):
        for key, payload in payloads.items():
            if key in url:
                if callable(payload):
                    return payload()
                if isinstance(payload, (dict, list)):
                    return _json.dumps(payload)
                return payload
        raise AssertionError(f"unexpected feed URL in test: {url}")

    return fake


ALL_FIXTURES = {
    "spamhaus.org/drop": DROP_FIXTURE,
    "blocklist.de": BLOCKLIST_FIXTURE,
    "feodotracker": FEODO_FIXTURE,
    "threatfox-api": THREATFOX_FIXTURE,
    "urlhaus-api": URLHAUS_FIXTURE,
}


# ---------------------------------------------------------------- parsers

def test_parse_drop_validates_cidrs_and_skips_garbage():
    out = tfs.parse_drop(DROP_FIXTURE)
    assert len(out) == 2
    assert out[0]["type"] == "cidr" and out[0]["value"] == "192.0.2.0/24"
    assert "ref:SBL999999" in out[0]["tags"]
    assert all(i["source"] == "Spamhaus DROP" for i in out)


def test_parse_ip_list_rejects_non_ips():
    out = tfs.parse_ip_list(BLOCKLIST_FIXTURE, "blocklist.de (test)", "bruteforce-login")
    assert [i["value"] for i in out] == ["203.0.113.10", "203.0.113.11"]
    assert all("blocklist:bruteforce-login" in i["tags"] for i in out)


def test_parse_feodo_maps_status_malware_port():
    out = tfs.parse_feodo(FEODO_FIXTURE)
    assert len(out) == 2
    online = next(i for i in out if i["value"] == "203.0.113.50")
    assert "status:online" in online["tags"]
    assert "malware:TestBot" in online["tags"]
    assert "port:8080" in online["tags"]
    assert online["first_seen"] == "2026-12-01 10:00:00"


def test_parse_feodo_unknown_header_bails_honestly():
    assert tfs.parse_feodo("wrong,header\n1,2\n") == []


def test_parse_threatfox_splits_ioc_types():
    out = tfs.parse_threatfox(THREATFOX_FIXTURE)
    types = {i["type"]: i["value"] for i in out}
    assert types["ipv4"] == "203.0.113.50"
    assert types["domain"] == "bad.example"
    assert types["md5"] == "d41d8cd98f00b204e9800998ecf8427e"
    ip_row = next(i for i in out if i["type"] == "ipv4")
    assert "port:8080" in ip_row["tags"]
    assert "malware:TestBot" in ip_row["tags"]
    assert ip_row["confidence"] == "100"


def test_parse_threatfox_error_status_raises():
    with pytest.raises(ValueError):
        tfs.parse_threatfox({"query_status": "no_results"})


# 2026 flat API format (verified live 2026-12-29: one IOC per item,
# 'ioc'/'ioc_type'/'confidence_level' at top level). TEST-NET fixtures.
THREATFOX_FLAT_FIXTURE = {
    "query_status": "ok",
    "data": [
        {"id": "f-1", "ioc": "203.0.113.77:443", "ioc_type": "ip:port",
         "malware_printable": "FlatBot", "malware": "flatbot",
         "confidence_level": 100, "first_seen": "2026-12-27", "last_seen": "2026-12-28",
         "threat_type": "payload", "is_compromised": 0},
        {"id": "f-2", "ioc": "flat.example", "ioc_type": "domain",
         "malware": "flatbot", "confidence_level": 75,
         "first_seen": "2026-12-27", "last_seen": "2026-12-28"},
        {"id": "f-3", "ioc": SHA256_EMPTY, "ioc_type": "sha256",
         "malware": "flatbot", "first_seen": "2026-12-27", "last_seen": "2026-12-28"},
        {"id": "f-4", "ioc": "", "ioc_type": "domain", "malware": "flatbot"},
    ],
}


def test_parse_threatfox_flat_2026_format():
    out = tfs.parse_threatfox(THREATFOX_FLAT_FIXTURE)
    by_value = {i["value"]: i for i in out}
    assert "203.0.113.77" in by_value          # ip:port split
    ip_row = by_value["203.0.113.77"]
    assert ip_row["type"] == "ipv4"
    assert "port:443" in ip_row["tags"]
    assert "malware:FlatBot" in ip_row["tags"]
    assert "threat_type:payload" in ip_row["tags"]
    assert ip_row["confidence"] == "100"
    assert by_value["flat.example"]["type"] == "domain"
    assert by_value["flat.example"]["confidence"] == "75"  # confidence_level field
    assert SHA256_EMPTY in by_value and by_value[SHA256_EMPTY]["type"] == "sha256"
    assert "" not in by_value                  # empty ioc skipped


def test_parse_threatfox_nested_format_still_works():
    # backward compat: the legacy nested shape must keep parsing
    out = tfs.parse_threatfox(THREATFOX_FIXTURE)
    types = {i["type"]: i["value"] for i in out}
    assert types["ipv4"] == "203.0.113.50"
    assert types["domain"] == "bad.example"


def test_parse_urlhaus_extracts_host_and_tags():
    out = tfs.parse_urlhaus(URLHAUS_FIXTURE)
    assert len(out) == 1
    row = out[0]
    assert row["type"] == "url" and row["value"] == "http://203.0.113.99/malware.exe"
    assert "host:203.0.113.99" in row["tags"]
    assert "status:online" in row["tags"]
    assert "threat:executed" in row["tags"]


def test_parse_urlhaus_error_status_raises():
    with pytest.raises(ValueError):
        tfs.parse_urlhaus({"query_status": "error"})


# ---------------------------------------------------------------- upsert

def test_upsert_dedups_and_merges_tags(tmp_path):
    conn = sqlite3.connect(tmp_path / "u.db")
    conn.executescript(SCHEMA)
    ind = [tfs._ind("ipv4", "203.0.113.10", "src-a", ["tag1"], first_seen="2026-01-01", last_seen="2026-01-02")]
    r1 = tfs.upsert_indicators(conn, ind)
    assert (r1["new"], r1["updated"], r1["seen"]) == (1, 0, 1)
    # same value again with a new tag + later last_seen
    ind2 = [tfs._ind("ipv4", "203.0.113.10", "src-a", ["tag2"], first_seen="2026-01-01", last_seen="2026-01-05")]
    r2 = tfs.upsert_indicators(conn, ind2)
    assert (r2["new"], r2["updated"]) == (0, 1)
    row = conn.execute("SELECT tags, first_seen, last_seen FROM iocs").fetchone()
    assert "tag1" in row[0] and "tag2" in row[0]
    assert row[1] == "2026-01-01"  # first_seen preserved
    assert row[2] == "2026-01-05"  # last_seen advanced
    # duplicates within one batch collapse
    r3 = tfs.upsert_indicators(conn, [ind[0], dict(ind[0])])
    assert r3["seen"] == 1
    conn.close()


def test_ensure_intel_schema_adds_geo_columns_to_legacy_iocs(tmp_path):
    conn = sqlite3.connect(tmp_path / "legacy.db")
    # legacy-shaped iocs table (no geo columns, no sync registry)
    conn.execute("""CREATE TABLE iocs (
        id INTEGER PRIMARY KEY AUTOINCREMENT, type TEXT NOT NULL, value TEXT NOT NULL,
        value_hash TEXT, source TEXT, confidence TEXT, tags TEXT,
        first_seen TEXT, last_seen TEXT, UNIQUE(type, value))""")
    conn.commit()
    tfs.ensure_intel_schema(conn)
    cols = {r[1] for r in conn.execute("PRAGMA table_info(iocs)")}
    assert {"geo_country", "geo_city", "geo_lat", "geo_lon"} <= cols
    tables = {r[0] for r in conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table'")}
    assert "threat_feed_syncs" in tables
    conn.close()


# ---------------------------------------------------------------- sync_all

def test_sync_all_stores_real_shape_fixtures_and_registry(db, monkeypatch):
    monkeypatch.setenv("ABUSE_CH_API_KEY", "test-key-not-real")
    monkeypatch.setattr(tfs, "_fetch", _mock_fetch(ALL_FIXTURES))
    result = tfs.sync_all(db_path=db)
    totals = result["totals"]
    assert totals["feeds_ok"] == 5 and totals["feeds_error"] == 0
    assert totals["new"] >= 8  # 2 drop + 2 blocklist + 2 feodo + 3 threatfox + 1 urlhaus
    conn = sqlite3.connect(db)
    types = dict(conn.execute("SELECT type, COUNT(*) FROM iocs GROUP BY type"))
    assert types.get("cidr") == 2 and types.get("ipv4") >= 4
    assert types.get("md5") == 1 and types.get("url") == 1 and types.get("domain") == 1
    statuses = dict(conn.execute("SELECT feed_name, last_status FROM threat_feed_syncs"))
    assert all(s == "ok" for s in statuses.values()) and len(statuses) == 5
    conn.close()


def test_sync_all_idempotent_second_run_updates_not_duplicates(db, monkeypatch):
    monkeypatch.setenv("ABUSE_CH_API_KEY", "test-key-not-real")
    monkeypatch.setattr(tfs, "_fetch", _mock_fetch(ALL_FIXTURES))
    tfs.sync_all(db_path=db)
    result2 = tfs.sync_all(db_path=db)
    assert result2["totals"]["new"] == 0
    assert result2["totals"]["updated"] > 0
    conn = sqlite3.connect(db)
    dupes = conn.execute(
        "SELECT COUNT(*) FROM (SELECT value_hash FROM iocs GROUP BY value_hash HAVING COUNT(*)>1)"
    ).fetchone()[0]
    assert dupes == 0
    conn.close()


def test_sync_skips_keyed_feeds_honestly_without_key(db, monkeypatch):
    monkeypatch.delenv("ABUSE_CH_API_KEY", raising=False)
    # keyed feeds must NOT be fetched at all - no key, no call, no fake data
    calls = []

    def spy(url, max_bytes, auth_key=None, method="GET", json_body=None):
        calls.append(url)
        return _mock_fetch(ALL_FIXTURES)(url, max_bytes, auth_key, method, json_body)

    monkeypatch.setattr(tfs, "_fetch", spy)
    result = tfs.sync_all(db_path=db)
    assert result["totals"]["feeds_skipped"] == 2
    assert not any("threatfox" in u or "urlhaus" in u for u in calls)
    conn = sqlite3.connect(db)
    skipped = dict(conn.execute(
        "SELECT feed_name, last_status FROM threat_feed_syncs "
        "WHERE feed_name IN ('threatfox','urlhaus')"))
    assert skipped == {"threatfox": "skipped_no_key", "urlhaus": "skipped_no_key"}
    err = conn.execute("SELECT error FROM threat_feed_syncs WHERE feed_name='threatfox'").fetchone()[0]
    assert "ABUSE_CH_API_KEY" in err  # actionable honest message
    conn.close()


def test_feed_error_recorded_honestly(db, monkeypatch):
    def boom(url, max_bytes, auth_key=None, method="GET", json_body=None):
        if "spamhaus" in url:
            raise ConnectionError("network down (test)")
        return _mock_fetch(ALL_FIXTURES)(url, max_bytes, auth_key, method, json_body)

    monkeypatch.delenv("ABUSE_CH_API_KEY", raising=False)
    monkeypatch.setattr(tfs, "_fetch", boom)
    result = tfs.sync_all(db_path=db, feed_names=["spamhaus_drop"])
    row = result["results"][0]
    assert row["status"] == "error" and "network down" in row["error"]
    conn = sqlite3.connect(db)
    rec = conn.execute("SELECT last_status, error FROM threat_feed_syncs WHERE feed_name='spamhaus_drop'").fetchone()
    assert rec[0] == "error"
    conn.close()


def test_feed_status_reports_all_feeds_with_key_state(db, monkeypatch):
    monkeypatch.delenv("ABUSE_CH_API_KEY", raising=False)
    conn = sqlite3.connect(db)
    tfs.ensure_intel_schema(conn)
    status = tfs.feed_status(conn)
    assert len(status) == len(tfs.FEEDS) == 5
    by_name = {s["feed_name"]: s for s in status}
    assert by_name["threatfox"]["key_required"] is True
    assert by_name["threatfox"]["key_configured"] is False
    assert by_name["spamhaus_drop"]["key_required"] is False
    assert by_name["spamhaus_drop"]["last_status"] == "never_synced"
    conn.close()


# ------------------------------------------------- user-intel import mirroring

MISP_FIXTURE = {"Event": {"id": "4242", "Attribute": [
    {"type": "ip-dst", "value": "203.0.113.77", "confidence": "75",
     "Tag": [{"name": "c2"}]},
    {"type": "domain", "value": "evil.example"},
    {"type": "md5", "value": "d41d8cd98f00b204e9800998ecf8427e"},
    {"type": "ip-dst", "value": "not-an-ip"},          # invalid -> skipped
    {"type": "regex", "value": "whatever"},             # unknown type -> skipped
]}}

CSV_FIXTURE = ("indicator_value,indicator_type,source,confidence,tags\n"
               "203.0.113.88,ipv4,My Provider,high,\"tag1,tag2\"\n"
               "bad.example,domain,,,,\n"
               f"{MD5_EMPTY},file_hash,,,,\n"
               f"{SHA256_EMPTY},file_hash,,,,\n")

STIX_FIXTURE = {"objects": [
    {"type": "indicator", "id": "indicator--abc", "created": "2026-12-20",
     "modified": "2026-12-28",
     "pattern": f"[file:hash.'SHA-256' = '{SHA256_EMPTY}']"},
    {"type": "indicator", "id": "indicator--def",
     "pattern": "[domain-name:value = 'evil2.example']"},
    {"type": "indicator", "id": "indicator--ghi",
     "pattern": "[ipv4-addr:value = '203.0.113.99']"},
    {"type": "indicator", "id": "indicator--jkl",
     "pattern": "[unsupported:type = 'x']"},           # unsupported -> skipped
    {"type": "indicator", "id": "indicator--mno",
     # claims SHA-256 but value is 32 chars -> honestly skipped
     "pattern": f"[file:hash.'SHA-256' = '{MD5_EMPTY}']"},
]}


def test_indicators_from_misp_validates_and_tags():
    out = tfs.indicators_from_misp(MISP_FIXTURE)
    values = {i["value"]: i for i in out}
    assert set(values) == {"203.0.113.77", "evil.example",
                           "d41d8cd98f00b204e9800998ecf8427e"}
    ip_row = values["203.0.113.77"]
    assert ip_row["type"] == "ipv4" and ip_row["confidence"] == "75"
    assert "misp_event:4242" in ip_row["tags"] and "tag:c2" in ip_row["tags"]


def test_indicators_from_csv_mirrors_documented_columns():
    out = tfs.indicators_from_csv_text(CSV_FIXTURE)
    by_value = {i["value"]: i for i in out}
    assert by_value["203.0.113.88"]["source"] == "My Provider"
    assert "tag:tag1" in by_value["203.0.113.88"]["tags"]
    assert by_value["bad.example"]["type"] == "domain"
    # file_hash classified by actual length - honest, never guessed
    assert by_value[MD5_EMPTY]["type"] == "md5"
    assert by_value[SHA256_EMPTY]["type"] == "sha256"


def test_indicators_from_stix_patterns():
    out = tfs.indicators_from_stix(STIX_FIXTURE)
    types = {i["value"]: i["type"] for i in out}
    assert types[SHA256_EMPTY] == "sha256"
    assert types["evil2.example"] == "domain"
    assert types["203.0.113.99"] == "ipv4"
    # unsupported pattern AND length-mismatched hash both skipped (2 of 5)
    assert len(out) == 3
    assert out[0]["first_seen"] == "2026-12-20"


# ---------------------------------------------------------------- geoip honesty

def test_geo_status_unconfigured_is_honest(tmp_path, monkeypatch):
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    monkeypatch.delenv("GEOLITE2_CITY_PATH", raising=False)
    monkeypatch.delenv("GEOLITE2_ACCOUNT_ID", raising=False)
    monkeypatch.delenv("GEOLITE2_LICENSE_KEY", raising=False)
    # The self-hosted own DB (geo_own_db) must also be absent - it is an
    # alternative real geolocation source added 2026-12-29.
    monkeypatch.setenv("GEOLOCATION_OWN_DB_PATH", str(tmp_path / "absent-own.db"))
    geoip._geo_status_cache = None  # reset cache
    geoip._geo_status_at = 0.0
    try:
        from src.scanner import geo_own_db
        geo_own_db._status_cache = None
        geo_own_db._status_at = 0.0
    except ImportError:
        pass
    status = geoip.geo_status()
    assert status["configured"] is False
    assert status["db_exists"] is False
    assert "GeoLite2" in status["hint"]  # actionable honest hint
    assert geoip.lookup_ip("203.0.113.10") is None  # never guesses coordinates


def test_geoip_reader_missing_returns_none(tmp_path, monkeypatch):
    monkeypatch.setenv("GEOLITE2_CITY_PATH", str(tmp_path / "nonexistent.mmdb"))
    monkeypatch.setenv("GEOLOCATION_OWN_DB_PATH", str(tmp_path / "absent-own.db"))
    monkeypatch.delenv("GEOLITE2_ACCOUNT_ID", raising=False)
    monkeypatch.delenv("GEOLITE2_LICENSE_KEY", raising=False)
    assert geoip.get_reader() is None
    assert geoip.lookup_ip("8.8.8.8") is None  # no own DB, no mmdb -> None