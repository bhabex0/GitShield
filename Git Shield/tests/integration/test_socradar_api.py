"""SocRadar module endpoint smoke tests (2026-12-29).

The four scanner modules (vuln_intel / attack_surface / digital_risk /
threat_hunt) store in the main DB (CWD-relative data/gitshield.db,
self-created tables). Tests run hermetic: CWD switched to a temp dir with
an empty data/ folder, so NOTHING touches the real database.

Covers: honest empty states for every list endpoint + RBAC on mutations.
Network-dependent detections (typosquatting/KEV sync/NVD enrich) are NOT
exercised here - they make real external calls by design.
"""
import sqlite3
from pathlib import Path

import pytest
from fastapi.testclient import TestClient


@pytest.fixture
def client_env(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "data").mkdir()
    db_path = tmp_path / "data" / "gitshield.db"
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_path.as_posix()}")
    monkeypatch.setenv("DEMO_MODE", "true")
    monkeypatch.setenv("SCAN_SCHEDULER_DISABLED", "1")
    conn = sqlite3.connect(db_path)
    schema = Path(__file__).resolve().parents[2] / "sql" / "schema.sql"
    conn.executescript(schema.read_text(encoding="utf-8"))
    conn.commit()
    conn.close()

    from src.dashboard.app import app
    headers_viewer = {"Authorization": "Bearer irm-viewer-token"}
    headers_analyst = {"Authorization": "Bearer irm-analyst-token"}
    with TestClient(app) as c:
        yield c, headers_viewer, headers_analyst


GET_ENDPOINTS = [
    ("/api/vuln/records", "records"),
    ("/api/asm/domains", "domains"),
    ("/api/asm/assets", "assets"),
    ("/api/drp/brands", "brands"),
    ("/api/drp/alerts", "alerts"),
    ("/api/hunt/rules", "rules"),
    ("/api/hunt/results", "results"),
]


@pytest.mark.parametrize("path,key", GET_ENDPOINTS)
def test_list_endpoints_honest_empty(client_env, path, key):
    client, headers_viewer, _ = client_env
    r = client.get(path, headers=headers_viewer)
    assert r.status_code == 200, f"{path} -> {r.status_code}: {r.text[:200]}"
    data = r.json()
    # Honest empty state: real (empty) module store, nothing fabricated.
    assert data[key] == [], f"{path} should be empty in a fresh DB"


def test_mutations_require_analyst(client_env):
    client, headers_viewer, _ = client_env
    r = client.post("/api/asm/domains", json={"domain": "example.com"},
                    headers=headers_viewer)
    assert r.status_code == 403  # viewer cannot mutate
    r2 = client.post("/api/drp/brands", json={"name": "X", "domain": "x.example"},
                     headers=headers_viewer)
    assert r2.status_code == 403
    r3 = client.post("/api/hunt/rules",
                     json={"name": "r", "kind": "ioc", "expression": "203.0.113.1"},
                     headers=headers_viewer)
    assert r3.status_code == 403


def test_asm_add_domain_analyst_roundtrip(client_env):
    client, _, headers_analyst = client_env
    r = client.post("/api/asm/domains", json={"domain": "testcompany.example"},
                    headers=headers_analyst)
    assert r.status_code == 200
    assert r.json()["status"] == "ok"
    r2 = client.get("/api/asm/domains", headers=headers_analyst)
    domains = r2.json()["domains"]
    assert any(d["domain"] == "testcompany.example" for d in domains)


def test_hunt_rule_crud_roundtrip(client_env):
    client, _, headers_analyst = client_env
    r = client.post("/api/hunt/rules",
                    json={"name": "test-ioc-rule", "kind": "ioc",
                          "expression": "203.0.113.1", "severity": "high"},
                    headers=headers_analyst)
    assert r.status_code == 200
    rule_id = r.json()["rule_id"]
    r2 = client.get("/api/hunt/rules", headers=headers_analyst)
    rules = r2.json()["rules"]
    assert any(x["rule_id"] == rule_id and x["name"] == "test-ioc-rule" for x in rules)
    r3 = client.delete(f"/api/hunt/rules/{rule_id}", headers=headers_analyst)
    assert r3.status_code == 200
    r4 = client.get("/api/hunt/rules", headers=headers_analyst)
    assert all(x["rule_id"] != rule_id for x in r4.json()["rules"])