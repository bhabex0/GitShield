"""Threat-intel API integration tests (2026-12-29).

Bare FastAPI app + the threat-intel router against a temp DB (same pattern
as test_response_extras). Feed fetching is monkeypatched - ZERO network.
Fixtures use RFC 5737 TEST-NET documentation IPs: TEST DATA, never real
intelligence presented as real.

Covers: status honesty, indicator listing/search, detail + correlation,
map-nodes geo gating (no GeoLite2 -> no plotted pins), sync RBAC + audit.
"""
import sqlite3
from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from src.dashboard import threat_intel_api
from src.scanner import threat_feed_sync as tfs

SCHEMA = (Path(__file__).parents[2] / "sql" / "schema.sql").read_text(encoding="utf-8")

HEADERS_ADMIN = {"Authorization": "Bearer irm-super-admin-token"}
HEADERS_VIEWER = {"Authorization": "Bearer irm-viewer-token"}


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("DEMO_MODE", "true")
    monkeypatch.delenv("ABUSE_CH_API_KEY", raising=False)
    monkeypatch.setenv("GEOLITE2_CITY_PATH", str(tmp_path / "absent.mmdb"))
    monkeypatch.delenv("GEOLITE2_ACCOUNT_ID", raising=False)
    monkeypatch.delenv("GEOLITE2_LICENSE_KEY", raising=False)
    # Hermetic geo: the real machine's own DB / mmdb must never leak in.
    monkeypatch.setenv("GEOLOCATION_OWN_DB_PATH", str(tmp_path / "absent-own.db"))
    from src.scanner import geoip
    geoip._geo_status_cache = None
    geoip._geo_status_at = 0.0
    try:
        from src.scanner import geo_own_db
        geo_own_db._status_cache = None
        geo_own_db._status_at = 0.0
    except ImportError:
        pass

    db_path = tmp_path / "ti.db"
    conn = sqlite3.connect(db_path)
    conn.executescript(SCHEMA)
    # one real-shaped fixture actor + one TEST-NET indicator (seeded directly)
    conn.execute(
        "INSERT INTO threat_actors (id, name, origin, confidence, tracked) "
        "VALUES (1, 'TestActor', 'Testland', 'high', 1)")
    tfs.ensure_intel_schema(conn)
    tfs.upsert_indicators(conn, [
        tfs._ind("cidr", "192.0.2.0/24", "Spamhaus DROP (test fixture)",
                 ["spamhaus-drop", "ref:SBL999999"]),
        tfs._ind("ipv4", "203.0.113.50", "abuse.ch Feodo Tracker (test fixture)",
                 ["c2", "status:online", "malware:TestBot", "port:8080"],
                 first_seen="2026-12-01 10:00:00", last_seen="2026-12-28"),
        tfs._ind("domain", "bad.example", "test fixture", ["malware:TestBot"]),
    ])
    conn.commit()
    conn.close()

    def factory():
        c = sqlite3.connect(db_path)
        c.row_factory = sqlite3.Row
        return c

    monkeypatch.setattr(threat_intel_api, "_conn", factory)

    app = FastAPI()
    app.include_router(threat_intel_api.router)
    with TestClient(app) as client:
        yield client, db_path


def test_status_reports_feeds_geo_and_counts_honestly(env):
    client, _ = env
    r = client.get("/api/threat-feed/status", headers=HEADERS_VIEWER)
    assert r.status_code == 200
    data = r.json()
    assert len(data["feeds"]) == 5
    by_name = {f["feed_name"]: f for f in data["feeds"]}
    assert by_name["threatfox"]["key_configured"] is False
    assert by_name["threatfox"]["last_status"] == "never_synced"  # honest: not synced yet
    assert data["indicators"]["total"] == 3
    assert data["indicators"]["by_type"]["cidr"] == 1
    assert data["geo"]["configured"] is False  # no GeoLite2 -> honest
    assert data["geo"]["hint"]
    # the UI note renders this - the advertised schedule must be the real one
    assert data["sync_interval_hours"] == 6.0


def test_indicators_list_filter_and_search(env):
    client, _ = env
    r = client.get("/api/threat-feed/indicators", headers=HEADERS_VIEWER)
    assert r.status_code == 200
    assert r.json()["total"] == 3
    r2 = client.get("/api/threat-feed/indicators?type=cidr", headers=HEADERS_VIEWER)
    assert r2.json()["total"] == 1
    r3 = client.get("/api/threat-feed/indicators?search=203.0.113", headers=HEADERS_VIEWER)
    assert r3.json()["total"] == 1
    r4 = client.get("/api/threat-feed/indicators?search=nothing-match", headers=HEADERS_VIEWER)
    assert r4.json()["total"] == 0 and r4.json()["items"] == []


def test_indicator_detail_with_honest_geo_and_correlation(env):
    client, db_path = env
    conn = sqlite3.connect(db_path)
    iid = conn.execute("SELECT id FROM iocs WHERE value='203.0.113.50'").fetchone()[0]
    conn.close()
    r = client.get(f"/api/threat-feed/indicators/{iid}", headers=HEADERS_VIEWER)
    assert r.status_code == 200
    d = r.json()
    assert d["value"] == "203.0.113.50"
    assert "c2" in d["tags"] and "malware:TestBot" in d["tags"]
    # no GeoLite2 -> geo fields null, UI must say "not configured" (never guessed)
    assert d["geo_city"] is None and d["geo_lat"] is None
    assert d["correlation_note"]  # honest explanation of what correlation means
    assert d["findings_correlations"] == []  # no matching findings seeded
    r404 = client.get("/api/threat-feed/indicators/999999", headers=HEADERS_VIEWER)
    assert r404.status_code == 404


def test_map_nodes_actor_present_ioc_absent_without_geo(env):
    client, _ = env
    r = client.get("/api/threat-feed/map-nodes", headers=HEADERS_VIEWER)
    assert r.status_code == 200
    data = r.json()
    assert len(data["actors"]) == 1
    assert data["actors"][0]["name"] == "TestActor"
    # NO GeoLite2 configured -> zero plotted indicator pins (never invented coords)
    assert data["indicator_nodes"] == []


def test_sync_requires_analyst_and_audits(env, monkeypatch):
    client, db_path = env
    # viewer -> 403 (read-only role)
    r = client.post("/api/threat-feed/sync", json={}, headers=HEADERS_VIEWER)
    assert r.status_code == 403

    # analyst+ with mocked fetch (no network): honest registry updates
    import json as _json

    def fake(url, max_bytes, auth_key=None, method="GET", json_body=None):
        if "spamhaus" in url:
            return "; fixture\n192.0.2.0/25 ; SBL1\n"
        if "blocklist" in url:
            return "203.0.113.200\n"
        if "feodo" in url:
            return ('"first_seen_utc","dst_ip","dst_port","c2_status","last_online","malware"\n'
                    '"2026-12-01","198.51.100.7","80","online","2026-12-28","TestBot"\n')
        raise AssertionError("keyed feeds must not be fetched without a key: " + url)

    monkeypatch.setattr(tfs, "_fetch", fake)
    monkeypatch.setattr(tfs, "resolve_db_path", lambda: db_path)
    r2 = client.post("/api/threat-feed/sync", json={}, headers=HEADERS_ADMIN)
    assert r2.status_code == 200
    data = r2.json()
    assert data["totals"]["feeds_ok"] == 3
    assert data["totals"]["feeds_skipped"] == 2  # threatfox/urlhaus: no key
    # audited as a sensitive action
    conn = sqlite3.connect(db_path)
    events = [r[0] for r in conn.execute(
        "SELECT event_type FROM audit_log WHERE event_type='threat_feed_sync'")]
    conn.close()
    assert events == ["threat_feed_sync"]
    # invalid feed name -> honest 400
    r3 = client.post("/api/threat-feed/sync", json={"feeds": ["not-a-feed"]},
                     headers=HEADERS_ADMIN)
    assert r3.status_code == 400


def test_anonymous_access_model(env):
    client, _ = env
    # The platform's documented auth model (auth.py): DEMO_MODE=true permits
    # anonymous READ-ONLY access (demo-viewer); mutating routes still refuse.
    # This test pins that contract for the threat-intel endpoints.
    r = client.get("/api/threat-feed/status")
    assert r.status_code == 200          # read allowed (demo viewer, loopback)
    r2 = client.post("/api/threat-feed/sync", json={})
    assert r2.status_code == 403         # mutate denied (requires analyst+)