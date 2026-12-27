"""API-level smoke tests for the git-shield backend.

Run from the git-shield directory:  python -m pytest backend/tests -q
"""
from __future__ import annotations

import hashlib
import hmac
import json

import pytest
from fastapi.testclient import TestClient

from backend import detection
from backend.main import app


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("GIT_SHIELD_DB", str(tmp_path / "test.db"))
    monkeypatch.setenv("GIT_SHIELD_SEED", "0")
    detection.reset_windows()
    with TestClient(app) as c:
        yield c
    detection.reset_windows()


def _regular_push():
    return {
        "action": "push",
        "actor": {"login": "alice", "id": 1001},
        "repo": {"full_name": "acme/app", "name": "app", "private": True, "owner": {"login": "acme"}},
        "ref": "refs/heads/feature/x",
        "files_changed": 2,
        "ip_address": "10.0.0.5",
        "files": [{"filename": "src/a.ts", "patch": "+ console.log('hi')"}],
    }


def _force_push():
    payload = _regular_push()
    payload.update(
        {
            "action": "force_push",
            "forced": True,
            "ref": "refs/heads/main",
            "branch_protection": True,
            "actor": {"login": "eve", "id": 2002},
            "files_changed": 4,
        }
    )
    return payload


def test_health(client):
    res = client.get("/api/health")
    assert res.status_code == 200
    assert res.json()["status"] == "ok"


def test_rules_seeded_and_crud(client):
    rules = client.get("/api/rules").json()
    assert len(rules) >= 15
    names = {r["name"] for r in rules}
    assert {"force_push_protected", "secret_exposure", "clone_rate"} <= names

    created = client.post(
        "/api/rules",
        json={"name": "tmp_rule", "description": "t", "condition": "clone_rate", "threshold": 3, "window_seconds": 60, "severity": "MED"},
    )
    assert created.status_code == 201
    assert client.post("/api/rules", json={"name": "tmp_rule", "condition": "clone_rate"}).status_code == 409

    updated = client.put("/api/rules/tmp_rule", json={"threshold": 9, "severity": "HIGH"})
    assert updated.status_code == 200
    assert updated.json()["threshold"] == 9
    assert updated.json()["severity"] == "HIGH"

    assert client.delete("/api/rules/tmp_rule").status_code == 200
    assert client.delete("/api/rules/tmp_rule").status_code == 404


def test_ingest_detection_alert_ack_flow(client):
    benign = client.post("/api/ingest", json=_regular_push())
    assert benign.status_code == 200
    assert benign.json()["alerts_generated"] == 0

    res = client.post("/api/ingest", json=_force_push())
    assert res.status_code == 200
    body = res.json()
    assert body["alerts_generated"] >= 1
    assert body["alerts"][0]["rule_name"] == "force_push_protected"
    assert body["alerts"][0]["severity"] == "CRIT"

    event_id = body["event_id"]
    event = client.get(f"/api/events/{event_id}").json()
    assert event["forced"] is True
    assert event["actor"]["login"] == "eve"

    listing = client.get("/api/events", params={"action": "force_push", "page_size": 5}).json()
    assert listing["total"] == 1
    assert listing["data"][0]["id"] == event_id

    alerts = client.get("/api/alerts", params={"acknowledged": "false"}).json()
    assert alerts["total"] >= 1
    first = alerts["data"][0]
    assert first["actor_login"] == "eve"
    assert first["repo_full_name"] == "acme/app"

    ack = client.post(f"/api/alerts/{first['id']}/acknowledge", json={"user": "analyst"})
    assert ack.status_code == 200
    assert ack.json()["acknowledged"] is True
    assert ack.json()["acknowledged_by"] == "analyst"

    assert client.get("/api/events/evt_missing").status_code == 404
    assert client.get("/api/alerts/alt_missing").status_code == 404


def test_config_update_and_coercion(client):
    cfg = client.get("/api/config").json()
    assert cfg["email_port"] == 587
    assert isinstance(cfg["allowlist"], list)

    saved = client.put(
        "/api/config",
        json={
            "email_port": "2525",
            "allowlist": "bot-a, bot-b",
            "ai_autopilot.enabled": True,
            "ai_autopilot.confidence_threshold": "90",
        },
    )
    assert saved.status_code == 200
    data = saved.json()
    assert data["email_port"] == 2525
    assert data["allowlist"] == ["bot-a", "bot-b"]
    assert data["ai_autopilot"]["enabled"] is True
    assert data["ai_autopilot"]["confidence_threshold"] == 90

    # out-of-range values are clamped
    clamped = client.put("/api/config", json={"ai_autopilot.confidence_threshold": 500, "quiet_start": 99}).json()
    assert clamped["ai_autopilot"]["confidence_threshold"] == 100
    assert clamped["quiet_start"] == 23


def test_test_webhook_unconfigured_fails(client):
    res = client.post("/api/test-webhook", json={"type": "slack"})
    assert res.status_code == 400
    ok = client.post("/api/test-webhook", json={"type": "all"})
    assert ok.status_code == 200 and ok.json()["success"] is True


def test_github_webhook_signature_verification(client):
    secret = "topsecret"
    assert client.put("/api/config", json={"webhook_secret": secret}).status_code == 200

    payload = {
        "ref": "refs/heads/main",
        "forced": True,
        "repository": {"full_name": "acme/app", "name": "app", "private": True, "owner": {"login": "acme"}},
        "sender": {"login": "mallory", "id": 3003},
        "commits": [{"id": "a" * 40, "added": ["x.py"], "modified": [], "removed": [], "message": "rewrite"}],
    }
    raw = json.dumps(payload).encode()

    assert client.post("/api/webhook/github", content=raw, headers={"X-GitHub-Event": "push"}).status_code == 401
    assert (
        client.post(
            "/api/webhook/github",
            content=raw,
            headers={"X-GitHub-Event": "push", "X-Hub-Signature-256": "sha256=" + "0" * 64},
        ).status_code
        == 401
    )

    sig = "sha256=" + hmac.new(secret.encode(), raw, hashlib.sha256).hexdigest()
    ok = client.post(
        "/api/webhook/github",
        content=raw,
        headers={"X-GitHub-Event": "push", "X-Hub-Signature-256": sig, "X-GitHub-Delivery": "abc-123"},
    )
    assert ok.status_code == 200
    assert ok.json()["alerts_generated"] >= 1


def test_websocket_receives_stats_and_live_alert(client):
    with client.websocket_connect("/ws") as ws:
        first = ws.receive_json()
        assert first["type"] == "stats"
        assert "total_events" in first["payload"]

        res = client.post("/api/ingest", json=_force_push())
        assert res.status_code == 200

        types = []
        for _ in range(3):
            msg = ws.receive_json()
            types.append(msg["type"])
            if msg["type"] == "alert":
                assert msg["payload"]["rule_name"] == "force_push_protected"
                assert msg["payload"]["actor_login"] == "eve"
        assert "event" in types and "alert" in types
