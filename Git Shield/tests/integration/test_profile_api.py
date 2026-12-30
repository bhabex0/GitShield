"""Client Monitoring Profile API integration tests (2026-12-30).

Hermetic like test_traffic_api: temp CWD + throwaway DB + DEMO_MODE + NO
GITHUB_TOKEN (so discovery must report skipped_no_token honestly - nothing
reaches the network).

Why this file exists: the phase-1 create-profile INSERT shipped with a
column/value count mismatch (9 columns, 8 values -> HTTP 500) that the
engine-level unit tests could not see, because they never execute the API
statements. These tests exercise every endpoint's SQL through the real
routing stack.

Covers: profile CRUD + the regression INSERT, identifier add/validation/
dedupe, roster import (JSON + CSV) + admin-only reads, the honest
no-token discovery path, triage -> alert delivery log (skipped_disabled
when alerting is not configured), settings toggle, and RBAC.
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
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    # Clear every alert transport env var: a developer machine with a real
    # SMTP/Teams/Slack webhook configured must NOT receive test alerts. The
    # hermetic delivery path then deterministically reports honest failures.
    for var in ("SMTP_HOST", "SMTP_PORT", "SMTP_USER", "SMTP_PASSWORD",
                "SMTP_FROM", "EMAIL_ENABLED", "IRM_EMAIL_TO", "ALERT_EMAILS",
                "TEAMS_WEBHOOK_URL", "SLACK_WEBHOOK_URL", "WEBHOOK_URL"):
        monkeypatch.delenv(var, raising=False)
    conn = sqlite3.connect(db_path)
    schema = Path(__file__).resolve().parents[2] / "sql" / "schema.sql"
    conn.executescript(schema.read_text(encoding="utf-8"))
    conn.commit()
    conn.close()

    from src.dashboard.app import app
    headers = {
        "viewer": {"Authorization": "Bearer irm-viewer-token"},
        "analyst": {"Authorization": "Bearer irm-analyst-token"},
        "admin": {"Authorization": "Bearer irm-admin-token"},
        "super": {"Authorization": "Bearer irm-super-admin-token"},
    }
    with TestClient(app) as c:
        yield c, headers, db_path


def _create_profile(c, headers, key="acme", **over):
    body = {"profile_key": key, "client_name": "Acme Corp",
            "description": "test"}
    body.update(over)
    return c.post("/api/profiles", json=body, headers=headers["admin"])


# --------------------------------------------------------------------------
# Profiles + the regression INSERT
# --------------------------------------------------------------------------

def test_create_profile_insert_works(client_env):
    """REGRESSION: the phase-1 INSERT had 9 columns vs 8 values -> HTTP 500
    on the very first live create. This test is why that cannot ship again."""
    c, headers, _ = client_env
    r = _create_profile(c, headers)
    assert r.status_code == 201, r.text
    d = r.json()
    assert d["profile_key"] == "acme"
    assert d["client_name"] == "Acme Corp"
    assert d["status"] == "active"
    assert d["auto_alert_verified"] == 1  # default on


def test_profile_list_and_detail(client_env):
    c, headers, _ = client_env
    _create_profile(c, headers)
    r = c.get("/api/profiles", headers=headers["viewer"])
    assert r.status_code == 200
    assert r.json()["total"] == 1
    r2 = c.get("/api/profiles/acme", headers=headers["viewer"])
    assert r2.status_code == 200
    assert r2.json()["counts"]["identifiers_active"] == 0


def test_create_profile_validation_and_dedupe(client_env):
    c, headers, _ = client_env
    assert c.post("/api/profiles", json={"profile_key": "BAD KEY!",
                                         "client_name": "X"},
                  headers=headers["admin"]).status_code == 400
    assert c.post("/api/profiles", json={"profile_key": "ok-key",
                                         "client_name": "  "},
                  headers=headers["admin"]).status_code == 400
    assert _create_profile(c, headers).status_code == 201
    assert _create_profile(c, headers).status_code == 409  # duplicate key


def test_create_requires_admin(client_env):
    c, headers, _ = client_env
    assert c.post("/api/profiles",
                  json={"profile_key": "x1", "client_name": "X"},
                  headers=headers["viewer"]).status_code == 403
    assert c.post("/api/profiles",
                  json={"profile_key": "x2", "client_name": "X"},
                  headers=headers["analyst"]).status_code == 403


# --------------------------------------------------------------------------
# Identifiers
# --------------------------------------------------------------------------

def test_identifier_add_validate_dedupe(client_env):
    c, headers, _ = client_env
    _create_profile(c, headers)
    ok = c.post("/api/profiles/acme/identifiers",
                json={"id_type": "email", "value": "Dev@Acme.com"},
                headers=headers["admin"])
    assert ok.status_code == 201, ok.text
    assert ok.json()["normalized_value"] == "dev@acme.com"
    # invalid value -> honest 400
    bad = c.post("/api/profiles/acme/identifiers",
                 json={"id_type": "file_hash", "value": "nope"},
                 headers=headers["admin"])
    assert bad.status_code == 400
    # duplicate -> 409
    dup = c.post("/api/profiles/acme/identifiers",
                 json={"id_type": "email", "value": "DEV@ACME.COM"},
                 headers=headers["admin"])
    assert dup.status_code == 409
    lst = c.get("/api/profiles/acme/identifiers", headers=headers["viewer"])
    assert lst.status_code == 200
    assert lst.json()["total"] == 1


def test_identifier_remove_and_rbac(client_env):
    c, headers, _ = client_env
    _create_profile(c, headers)
    r = c.post("/api/profiles/acme/identifiers",
               json={"id_type": "keyword", "value": "acme dump"},
               headers=headers["admin"])
    ident_id = r.json()["id"]
    assert c.delete(f"/api/profiles/acme/identifiers/{ident_id}",
                    headers=headers["viewer"]).status_code == 403
    assert c.delete(f"/api/profiles/acme/identifiers/{ident_id}",
                    headers=headers["admin"]).status_code == 200
    lst = c.get("/api/profiles/acme/identifiers", headers=headers["viewer"])
    assert lst.json()["identifiers"][0]["active"] == 0  # soft-removed


# --------------------------------------------------------------------------
# Roster
# --------------------------------------------------------------------------

def test_roster_import_json_csv_and_admin_only(client_env):
    c, headers, _ = client_env
    _create_profile(c, headers)
    r = c.post("/api/profiles/acme/roster/import",
               json={"users": [{"company_user_id": "u-1",
                                "full_name": "Eve Star",
                                "email": "dev@acme.com"}]},
               headers=headers["admin"])
    assert r.status_code == 200
    assert r.json()["imported"] == 1
    csv_body = "company_user_id,full_name,email,department\nu-2,Ann,A@acme.com,Sec\n"
    r2 = c.post("/api/profiles/acme/roster/import",
                json={"csv": csv_body}, headers=headers["admin"])
    assert r2.json()["imported"] == 1
    # roster is personal data -> admin only
    assert c.get("/api/profiles/acme/roster",
                 headers=headers["analyst"]).status_code == 403
    lst = c.get("/api/profiles/acme/roster", headers=headers["admin"])
    assert lst.json()["total"] == 2


# --------------------------------------------------------------------------
# Discovery: the honesty contract through the real endpoints
# --------------------------------------------------------------------------

def test_discovery_without_token_is_honest_noop(client_env):
    c, headers, _ = client_env
    _create_profile(c, headers)
    c.post("/api/profiles/acme/identifiers",
           json={"id_type": "email", "value": "dev@acme.com"},
           headers=headers["admin"])
    r = c.post("/api/profiles/acme/discover", headers=headers["analyst"])
    assert r.status_code == 200
    d = r.json()
    assert d["new_discoveries"] == 0
    assert d["by_type"]["email"]["status"] == "skipped_no_token"
    assert d["auto_alerted"] == 0
    # empty discoveries list, honest
    lst = c.get("/api/profiles/acme/discoveries", headers=headers["viewer"])
    assert lst.json()["total"] == 0


def test_discovery_requires_analyst(client_env):
    c, headers, _ = client_env
    _create_profile(c, headers)
    assert c.post("/api/profiles/acme/discover",
                  headers=headers["viewer"]).status_code == 403


# --------------------------------------------------------------------------
# Triage -> alert delivery log (skipped_disabled when alerting unconfigured)
# --------------------------------------------------------------------------

def _seed_confirmed_flow(c, headers, db_path):
    """Create profile + identifier + a discovery row + roster match, so
    triage has something real to confirm."""
    _create_profile(c, headers)
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    pid = conn.execute("SELECT id FROM monitoring_profiles "
                       "WHERE profile_key='acme'").fetchone()["id"]
    conn.execute(
        """INSERT INTO profile_user_roster
               (profile_id, company_user_id, full_name, email, active,
                created_at, updated_at)
           VALUES (?, 'u-1', 'Eve Star', 'dev@acme.com', 1,
                   '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')""", (pid,))
    conn.execute(
        """INSERT INTO profile_discoveries
               (profile_id, discovery_fingerprint, id_type, matched_identifier,
                source_repo, source_file, source_url, author_email,
                author_login, evidence_redacted, evidence_sha256, confidence,
                confidence_band, verification_method, status,
                matched_roster_user_id, notes, first_seen_at, last_seen_at,
                updated_at)
           VALUES (?, 'fp-1', 'email', 'dev@acme.com', 'evil/repo', 'cfg.py',
                   'https://github.com/evil/repo/blob/main/cfg.py',
                   'dev@acme.com', 'eve', 'cfg.****.py', ?, 0.9, 'high',
                   'search_candidate', 'new', 1, NULL,
                   '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z',
                   '2026-01-01T00:00:00Z')""",
        (pid, "c" * 64))
    conn.commit()
    did = conn.execute("SELECT id FROM profile_discoveries").fetchone()["id"]
    conn.close()
    return did


def test_triage_confirm_logs_alert_delivery(client_env):
    c, headers, db_path = client_env
    did = _seed_confirmed_flow(c, headers, db_path)
    r = c.post(f"/api/profiles/acme/discoveries/{did}/triage",
               json={"status": "confirmed", "notes": "real leak"},
               headers=headers["analyst"])
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "confirmed"
    # Hermetic env: alerting is ENABLED in the sample config but transports
    # are unconfigured (no SMTP host, no webhook URLs - fixture cleared them)
    # -> honest per-channel FAILED results with config errors. Never a fake
    # "sent", never a silent drop.
    alerts = r.json().get("alerts", [])
    assert alerts, "confirm must attempt delivery and report the outcome"
    for a in alerts:
        assert a["status"] in {"failed", "skipped_disabled"}, a
        if a["status"] == "failed":
            assert a.get("error"), "failed delivery must carry the reason"
    # the delivery log shows the attempts (viewer-readable)
    log = c.get("/api/profiles/acme/alerts", headers=headers["viewer"])
    assert log.status_code == 200
    assert log.json()["total"] >= 1
    for row in log.json()["alerts"]:
        assert row["status"] in {"failed", "skipped_disabled"}
    # re-confirming re-attempts: failed alerts are retryable (nothing sent)
    r2 = c.post(f"/api/profiles/acme/discoveries/{did}/triage",
                json={"status": "confirmed"}, headers=headers["analyst"])
    assert r2.status_code == 200


def test_triage_validation(client_env):
    c, headers, db_path = client_env
    did = _seed_confirmed_flow(c, headers, db_path)
    r = c.post(f"/api/profiles/acme/discoveries/{did}/triage",
               json={"status": "bogus"}, headers=headers["analyst"])
    assert r.status_code == 400
    assert c.post("/api/profiles/acme/discoveries/999999/triage",
                  json={"status": "confirmed"},
                  headers=headers["analyst"]).status_code == 404


# --------------------------------------------------------------------------
# Settings
# --------------------------------------------------------------------------

def test_settings_toggle_auto_alert(client_env):
    c, headers, _ = client_env
    _create_profile(c, headers)
    r = c.post("/api/profiles/acme/settings",
               json={"auto_alert_verified": False}, headers=headers["admin"])
    assert r.status_code == 200
    assert r.json()["auto_alert_verified"] == 0
    assert c.post("/api/profiles/acme/settings", json={},
                  headers=headers["admin"]).status_code == 400
    assert c.post("/api/profiles/acme/settings",
                  json={"auto_alert_verified": True},
                  headers=headers["viewer"]).status_code == 403
