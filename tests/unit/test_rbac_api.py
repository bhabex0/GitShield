"""Negative and positive RBAC contract tests for the operational dashboard."""
import sqlite3
from pathlib import Path

import pytest
from fastapi.testclient import TestClient


@pytest.fixture
def secure_client(tmp_path, monkeypatch):
    db_path = tmp_path / "rbac.db"
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_path.as_posix()}")
    monkeypatch.setenv("DEMO_MODE", "false")
    monkeypatch.setenv("GITSHIELD_ANALYST_TOKEN", "test-analyst-token")
    monkeypatch.setenv("GITSHIELD_VIEWER_TOKEN", "test-viewer-token")
    monkeypatch.setenv("GITSHIELD_API_TOKEN", "test-api-token")
    monkeypatch.setenv("GITSHIELD_ADMIN_TOKEN", "test-admin-token")
    conn = sqlite3.connect(db_path)
    conn.executescript((Path(__file__).parents[2] / "sql" / "schema.sql").read_text(encoding="utf-8"))
    conn.close()
    from src.dashboard.app import app

    with TestClient(app) as client:
        yield client


def _headers(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def test_production_rejects_missing_unknown_and_prefix_forged_tokens(secure_client):
    assert secure_client.get("/api/findings").status_code == 401
    assert secure_client.get("/api/findings", headers=_headers("unknown")).status_code == 401
    assert secure_client.get("/api/findings", headers=_headers("test-analyst-token-forged")).status_code == 401


def test_viewer_and_api_roles_cannot_mutate_or_register_admin(secure_client):
    for token in ("test-viewer-token", "test-api-token"):
        assert secure_client.post(
            "/api/findings/1/triage", headers=_headers(token), json={"status": "triaged"}
        ).status_code == 403
        assert secure_client.post(
            "/api/users/register", headers=_headers(token), json={"username": "attacker", "role": "admin"}
        ).status_code == 403


def test_admin_registration_is_audited_and_new_token_is_exact(secure_client):
    response = secure_client.post(
        "/api/users/register",
        headers=_headers("test-admin-token"),
        json={"username": "new-analyst", "role": "analyst"},
    )
    assert response.status_code == 200
    token = response.json()["token"]
    assert secure_client.get("/api/findings", headers=_headers(token)).status_code == 200
    assert secure_client.get("/api/findings", headers=_headers(token + "-forged")).status_code == 401

    database_url = __import__("os").environ["DATABASE_URL"]
    conn = sqlite3.connect(database_url.removeprefix("sqlite:///"))
    stored = conn.execute("SELECT api_token FROM user_roles WHERE username='new-analyst'").fetchone()[0]
    audit = conn.execute("SELECT event_type FROM audit_log WHERE entity_id='new-analyst'").fetchone()
    conn.close()
    assert stored != token
    assert len(stored) == 64
    assert audit[0] == "dashboard_user_registered"


def test_demo_mode_is_anonymous_read_only(secure_client, monkeypatch):
    monkeypatch.setenv("DEMO_MODE", "true")
    assert secure_client.get("/api/findings").status_code == 200
    assert secure_client.post("/api/findings/1/triage", json={"status": "triaged"}).status_code == 403
    assert secure_client.post(
        "/api/users/register", json={"username": "self-admin", "role": "admin"}
    ).status_code == 403
