"""Threat-intel integration layer tests (2026-12-29).

Covers export formats (MISP/STIX/CSV/JSON/Elastic), SIEM/SOAR webhook push
(RBAC + honest unconfigured state + audit), enrichment, and hunt pivots.
ALL feed/network calls are stubbed; indicator fixtures use RFC 5737
TEST-NET documentation addresses and example domains - TEST DATA only,
never presented as real intelligence.
"""
import json
import sqlite3
from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from src.dashboard import intel_exports
from src.scanner import threat_feed_sync as tfs

SCHEMA = (Path(__file__).parents[2] / "sql" / "schema.sql").read_text(encoding="utf-8")

HEADERS_ADMIN = {"Authorization": "Bearer irm-super-admin-token"}
HEADERS_VIEWER = {"Authorization": "Bearer irm-viewer-token"}

SHA256_EMPTY = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("DEMO_MODE", "true")
    monkeypatch.setenv("GEOLITE2_CITY_PATH", str(tmp_path / "absent.mmdb"))
    monkeypatch.delenv("GEOLITE2_ACCOUNT_ID", raising=False)
    monkeypatch.delenv("GEOLITE2_LICENSE_KEY", raising=False)
    monkeypatch.delenv("SIEM_WEBHOOK_URL", raising=False)
    monkeypatch.delenv("SOAR_WEBHOOK_URL", raising=False)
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
    # minimal org context (for hunt/enrich finding matches)
    conn.execute(
        """INSERT INTO monitored_users (id, company_user_id, github_username, status,
                                        approved_by, approved_at)
           VALUES (1, 'EMP-1', 'test-user', 'active', 'owner', '2026-01-01')""")
    conn.execute(
        """INSERT INTO repositories (id, monitored_user_id, repo_full_name, html_url)
           VALUES (1, 1, 'test-user/webapp', 'https://github.com/test-user/webapp')""")
    conn.execute(
        """INSERT INTO findings
           (id, finding_fingerprint, scan_id, repository_id, monitored_user_id,
            rule_id, rule_name, category, severity, file_path, file_url,
            evidence_redacted, status, risk_score,
            first_seen_at, last_seen_at, detected_at, updated_at)
           VALUES (1, 'fp-test-0001', 1, 1, 1, 'c2-config', 'C2 config exposed',
                   'secret', 'high', 'config/c2.env',
                   'https://github.com/test-user/webapp/blob/main/config/c2.env',
                   'http://203.0.113.50:8443/beacon', 'triaged', 77,
                   '2026-12-20T10:00:00Z', '2026-12-28T10:00:00Z',
                   '2026-12-28T10:00:00Z', '2026-12-28T10:00:00Z')""")
    tfs.ensure_intel_schema(conn)
    # TEST-NET indicator fixtures (never real intelligence)
    tfs.upsert_indicators(conn, [
        tfs._ind("cidr", "192.0.2.0/24", "Spamhaus DROP (test)",
                 ["spamhaus-drop", "ref:SBL999999"]),
        tfs._ind("ipv4", "203.0.113.50", "abuse.ch Feodo Tracker (test)",
                 ["c2", "status:online", "malware:TestBot", "port:8080"],
                 first_seen="2026-12-01 10:00:00", last_seen="2026-12-28T10:00:00Z"),
        tfs._ind("domain", "bad.example", "test fixture", ["malware:TestBot"]),
        tfs._ind("url", "http://203.0.113.99/malware.exe", "abuse.ch URLhaus (test)",
                 ["urlhaus", "status:online", "host:203.0.113.99"]),
        tfs._ind("sha256", SHA256_EMPTY, "test fixture", ["malware:TestBot"]),
        tfs._ind("hash", "deadbeef", "test fixture", []),  # generic -> STIX skip
    ])
    conn.commit()
    conn.close()

    def factory():
        c = sqlite3.connect(db_path)
        c.row_factory = sqlite3.Row
        return c

    monkeypatch.setattr(intel_exports, "_conn", factory)

    app = FastAPI()
    app.include_router(intel_exports.router)
    with TestClient(app) as client:
        yield client, db_path


# ---------------------------------------------------------------- exports

def test_export_json_has_provenance_and_honesty(env):
    client, _ = env
    r = client.get("/api/threat-feed/export?format=json", headers=HEADERS_VIEWER)
    assert r.status_code == 200
    data = r.json()
    assert data["count"] == 6
    assert data["honesty"]
    assert len(data["feeds"]) == 5  # feed registry travels with the export


def test_export_csv_round_trips_through_import(env):
    client, _ = env
    r = client.get("/api/threat-feed/export?format=csv", headers=HEADERS_VIEWER)
    assert r.status_code == 200
    assert "text/csv" in r.headers["content-type"]
    # re-import the exported CSV through the sync engine's CSV parser
    inds = tfs.indicators_from_csv_text(r.text)
    values = {i["value"] for i in inds}
    assert "192.0.2.0/24" in values          # cidr survives (type kept)
    assert "203.0.113.50" in values
    assert "bad.example" in values
    cidr_row = next(i for i in inds if i["value"] == "192.0.2.0/24")
    assert cidr_row["type"] == "cidr"


def test_export_misp_maps_types_and_comments(env):
    client, _ = env
    r = client.get("/api/threat-feed/export?format=misp", headers=HEADERS_VIEWER)
    assert r.status_code == 200
    event = r.json()["Event"]
    attrs = {a["value"]: a for a in event["Attribute"]}
    assert attrs["203.0.113.50"]["type"] == "ip-dst"
    assert attrs["bad.example"]["type"] == "domain"
    assert attrs["http://203.0.113.99/malware.exe"]["type"] == "url"
    assert attrs[SHA256_EMPTY]["type"] == "sha256"
    # CIDR has no MISP attribute type -> honestly "other" with provenance
    assert attrs["192.0.2.0/24"]["type"] == "other"
    assert "gitshield_type:cidr" in attrs["192.0.2.0/24"]["comment"]
    assert "source:Spamhaus DROP (test)" in attrs["192.0.2.0/24"]["comment"]
    # malware family in the provenance comment
    assert "malware:TestBot" in attrs["203.0.113.50"]["comment"]
    # tags sanitized for MISP (no colons)
    for a in event["Attribute"]:
        for t in a["Tag"]:
            assert ":" not in t["name"]


def test_export_stix_deterministic_and_skips_generic_hash(env):
    client, _ = env
    r1 = client.get("/api/threat-feed/export?format=stix", headers=HEADERS_VIEWER)
    r2 = client.get("/api/threat-feed/export?format=stix", headers=HEADERS_VIEWER)
    b1, b2 = r1.json(), r2.json()
    assert b1["type"] == "bundle"
    ids1 = sorted(o["id"] for o in b1["objects"])
    ids2 = sorted(o["id"] for o in b2["objects"])
    assert ids1 == ids2 and len(ids1) == 5      # generic "hash" row skipped
    assert b1["extensions"]["gitshield-skipped"]["counts"].get("hash") == 1
    patterns = {o["pattern"] for o in b1["objects"]}
    assert "[ipv4-addr:value = '203.0.113.50']" in patterns
    assert any(p.startswith("[gitshield:block:value = '192.0.2.0/24']") for p in patterns)
    for o in b1["objects"]:
        assert o["spec_version"] == "2.1"
        assert o["pattern_type"] == "stix"
        assert o["indicator_types"] == ["malicious-activity"]


def test_export_elastic_bulk_ndjson(env):
    client, _ = env
    r = client.get("/api/threat-feed/export?format=elastic", headers=HEADERS_VIEWER)
    assert r.status_code == 200
    lines = [ln for ln in r.text.splitlines() if ln.strip()]
    assert len(lines) % 2 == 0                  # action + doc pairs
    for i in range(0, len(lines), 2):
        action = json.loads(lines[i])
        doc = json.loads(lines[i + 1])
        assert action["index"]["_index"].startswith("gitshield-indicators-")
        assert doc["gitshield"]["source"]
    # the C2 ip doc carries ECS-ish ip + geo/asn slots + malware family
    docs = [json.loads(lines[i + 1]) for i in range(0, len(lines), 2)]
    c2 = next(d for d in docs if d.get("ip") == "203.0.113.50")
    assert c2["gitshield"]["malware_family"] == "TestBot"
    assert c2["labels"]


def test_export_rejects_bad_format_and_empty_is_honest(env):
    client, _ = env
    r = client.get("/api/threat-feed/export?format=pdf", headers=HEADERS_VIEWER)
    assert r.status_code == 400
    r2 = client.get("/api/threat-feed/export?format=json&type=nonexistent",
                    headers=HEADERS_VIEWER)
    assert r2.status_code == 200
    assert r2.json()["status"] == "empty"       # honest empty, never fabricated


# ---------------------------------------------------------------- push

def test_push_unconfigured_is_honest_400(env):
    client, _ = env
    r = client.post("/api/threat-feed/export/push", json={"target": "siem"},
                    headers=HEADERS_ADMIN)
    assert r.status_code == 400
    assert "SIEM_WEBHOOK_URL" in r.json()["detail"]
    assert "Nothing was sent" in r.json()["detail"]


def test_push_requires_analyst(env):
    client, _ = env
    r = client.post("/api/threat-feed/export/push", json={}, headers=HEADERS_VIEWER)
    assert r.status_code == 403


def test_push_delivers_and_audits(env, monkeypatch):
    client, db_path = env
    monkeypatch.setenv("SIEM_WEBHOOK_URL", "https://siem.example.test/collect")
    sent = {}

    class Resp:
        status_code = 200
        ok = True
        text = ""

    def fake_post(url, json=None, timeout=None, headers=None):
        sent["url"] = url
        sent["payload"] = json
        return Resp()

    monkeypatch.setattr(intel_exports.requests, "post", fake_post)
    r = client.post("/api/threat-feed/export/push",
                    json={"target": "siem", "limit": 100}, headers=HEADERS_ADMIN)
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "pushed" and body["count"] == 6
    assert sent["url"] == "https://siem.example.test/collect"
    assert sent["payload"]["event_type"] == "gitshield_indicator_batch"
    conn = sqlite3.connect(db_path)
    events = [x[0] for x in conn.execute(
        "SELECT event_type FROM audit_log WHERE event_type='threat_intel_pushed'")]
    conn.close()
    assert events == ["threat_intel_pushed"]


def test_push_http_failure_reported_honestly(env, monkeypatch):
    client, _ = env
    monkeypatch.setenv("SOAR_WEBHOOK_URL", "https://soar.example.test/hook")

    class Resp:
        status_code = 500
        ok = False
        text = "collector exploded (test)"

    monkeypatch.setattr(intel_exports.requests, "post",
                        lambda *a, **k: Resp())
    r = client.post("/api/threat-feed/export/push",
                    json={"target": "soar"}, headers=HEADERS_ADMIN)
    body = r.json()
    assert body["status"] == "failed"
    assert body["http_status"] == 500
    assert "exploded" in body["error"]


# ---------------------------------------------------------------- enrich

def test_enrich_store_reputation_and_honest_geo(env):
    client, _ = env
    r = client.get("/api/threat-feed/enrich?value=203.0.113.50", headers=HEADERS_VIEWER)
    assert r.status_code == 200
    d = r.json()
    assert d["known_to_store"] is True
    assert d["store_matches"][0]["type"] == "ipv4"
    # no GeoLite2 in tests -> honest nulls, never guessed
    assert d["geo"] is None and d["asn"] is None
    assert d["geo_status"]["configured"] is False
    # the C2 ip appears in the seeded finding's evidence -> related finding
    assert any(f["id"] == 1 for f in d["related_findings"])


def test_enrich_non_ip_has_no_geo_note(env):
    client, _ = env
    r = client.get("/api/threat-feed/enrich?value=bad.example", headers=HEADERS_VIEWER)
    d = r.json()
    assert d["geo"] is None
    assert "not an IP address" in d["geo_note"]


def test_enrich_unknown_value_is_honest(env):
    client, _ = env
    r = client.get("/api/threat-feed/enrich?value=198.51.100.77", headers=HEADERS_VIEWER)
    d = r.json()
    assert d["known_to_store"] is False
    assert d["store_matches"] == []


# ---------------------------------------------------------------- hunt

def test_hunt_pivots_across_stores(env):
    client, _ = env
    r = client.get("/api/threat-feed/hunt?q=203.0.113", headers=HEADERS_VIEWER)
    assert r.status_code == 200
    d = r.json()
    assert d["indicators"]["total"] >= 2      # .50 and .99
    assert d["findings"]["total"] == 1        # evidence contains 203.0.113.5
    assert d["honesty"]


def test_hunt_no_matches_is_honest(env):
    client, _ = env
    r = client.get("/api/threat-feed/hunt?q=zzz-no-such-thing", headers=HEADERS_VIEWER)
    d = r.json()
    assert d["indicators"]["total"] == 0
    assert d["findings"]["total"] == 0
    assert d["actors"]["total"] == 0
    assert d["campaigns"]["total"] == 0


def test_hunt_requires_min_query(env):
    client, _ = env
    r = client.get("/api/threat-feed/hunt?q=x", headers=HEADERS_VIEWER)
    assert r.status_code == 422  # min_length=2