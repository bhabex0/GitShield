import sqlite3

import pytest
from fastapi.testclient import TestClient


@pytest.fixture
def dashboard_client(tmp_path, monkeypatch):
    db_path = tmp_path / "gitshield-test.db"
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_path.as_posix()}")
    monkeypatch.setenv("DEMO_MODE", "false")
    monkeypatch.setenv("GITSHIELD_ANALYST_TOKEN", "test-analyst-token")

    from pathlib import Path

    conn = sqlite3.connect(db_path)
    schema = Path(__file__).resolve().parents[2] / "sql" / "schema.sql"
    conn.executescript(schema.read_text(encoding="utf-8"))
    conn.close()

    from src.dashboard.app import app

    with TestClient(app) as client:
        yield client, db_path


def test_monitored_user_lifecycle_and_audit(dashboard_client):
    client, db_path = dashboard_client
    headers = {"Authorization": "Bearer test-analyst-token"}

    added = client.post(
        "/api/monitored-users",
        headers=headers,
        json={
            "github_username": "Example-User",
            "company_user_id": "EMP-100",
            "department": "Security",
        },
    )
    assert added.status_code == 200

    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    user = conn.execute(
        "SELECT id, github_username, status FROM monitored_users WHERE github_username = 'example-user'"
    ).fetchone()
    assert user is not None

    offboarded = client.post(
        f"/api/users/{user['id']}/offboard",
        headers=headers,
        json={"action": "offboard"},
    )
    assert offboarded.status_code == 200
    assert offboarded.json()["new_status"] == "offboarded"

    reactivated = client.post(
        f"/api/users/{user['id']}/offboard",
        headers=headers,
        json={"action": "reactivate"},
    )
    assert reactivated.status_code == 200
    assert reactivated.json()["new_status"] == "active"

    audit = conn.execute(
        "SELECT event_type FROM audit_log WHERE entity_id = ? ORDER BY id",
        (str(user["id"]),),
    ).fetchall()
    assert [row["event_type"] for row in audit][-2:] == [
        "monitored_user_offboard",
        "monitored_user_reactivate",
    ]
    conn.close()


def test_monitored_user_lifecycle_rejects_invalid_action(dashboard_client):
    client, db_path = dashboard_client
    headers = {"Authorization": "Bearer test-analyst-token"}

    response = client.post(
        "/api/users/999/offboard",
        headers=headers,
        json={"action": "unknown"},
    )
    assert response.status_code == 400


def test_monitored_user_lifecycle_returns_not_found(dashboard_client):
    client, db_path = dashboard_client
    headers = {"Authorization": "Bearer test-analyst-token"}

    response = client.post(
        "/api/users/999/offboard",
        headers=headers,
        json={"action": "offboard"},
    )
    assert response.status_code == 404
