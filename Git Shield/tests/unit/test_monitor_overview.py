"""Monitor map overview endpoint tests (2026-12-29).

/api/monitor/overview serves REAL profile-location data for the map's
findings layer. These tests stub requests.get entirely (ZERO network) and
pin the honesty contract: geocoded coords only when both the GitHub profile
location AND Nominatim resolve; otherwise nulls + an explanatory note.
Fixtures use fake place names / coordinates - TEST DATA only.
"""
import sqlite3
from pathlib import Path

import pytest
import requests
from fastapi.testclient import TestClient


GITHUB_URL = "https://api.github.com/users/test-user"
NOMINATIM_URL = "https://nominatim.openstreetmap.org/search"


@pytest.fixture
def dashboard_client(tmp_path, monkeypatch):
    db_path = tmp_path / "gitshield-test.db"
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_path.as_posix()}")
    monkeypatch.setenv("DEMO_MODE", "false")
    monkeypatch.setenv("GITSHIELD_ANALYST_TOKEN", "test-analyst-token")
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)

    conn = sqlite3.connect(db_path)
    schema = Path(__file__).resolve().parents[2] / "sql" / "schema.sql"
    conn.executescript(schema.read_text(encoding="utf-8"))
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
            rule_id, rule_name, category, severity, file_path, status,
            risk_score, credential_provider, evidence_redacted, file_hash_sha256,
            first_seen_at, last_seen_at, detected_at, updated_at)
           VALUES (1, 'fp-test-0001', 1, 1, 1, 'aws-access-key', 'AWS key exposed',
                   'secret', 'critical', 'config/prod.env', 'triaged', 90, 'AWS',
                   'AKIA########', 'abc', '2026-12-20T10:00:00Z',
                   '2026-12-20T10:00:00Z', '2026-12-20T10:00:00Z',
                   '2026-12-20T10:00:00Z')""")
    conn.commit()
    conn.close()

    from src.dashboard.app import app

    with TestClient(app) as client:
        yield client, db_path


class FakeNet:
    """Dispatch stub for requests.get; counts calls to prove caching."""

    def __init__(self, github_json=None, github_status=200,
                 nominatim_json=None, nominatim_error=None):
        self.github_json = github_json
        self.github_status = github_status
        self.nominatim_json = nominatim_json
        self.nominatim_error = nominatim_error
        self.calls = []

    def __call__(self, url, **kwargs):
        self.calls.append(url)

        class Resp:
            status_code = 200

            def __init__(self, payload, status=200):
                self._payload = payload
                self.status_code = status

            def json(self):
                return self._payload

        if url.startswith("https://api.github.com/"):
            return Resp(self.github_json, self.github_status)
        if url.startswith("https://nominatim.openstreetmap.org/"):
            if self.nominatim_error:
                raise self.nominatim_error
            return Resp(self.nominatim_json)
        raise AssertionError(f"unexpected URL in test: {url}")


def test_overview_geocodes_real_chain_and_caches(dashboard_client, monkeypatch):
    client, db_path = dashboard_client
    net = FakeNet(
        github_json={"location": "Testville"},
        nominatim_json=[{"lat": "35.123", "lon": "33.987"}],
    )
    monkeypatch.setattr(requests, "get", net)

    r = client.get("/api/monitor/overview",
                   headers={"Authorization": "Bearer test-analyst-token"})
    assert r.status_code == 200
    acct = r.json()["accounts"][0]
    assert acct["username"] == "test-user"
    assert acct["location"] == "Testville"
    assert acct["lat"] == pytest.approx(35.123)
    assert acct["lon"] == pytest.approx(33.987)
    assert acct["geocode"] == "OpenStreetMap Nominatim"
    assert acct["findings_total"] == 1
    assert "SELF-DECLARED" in acct["note"]
    assert len(net.calls) == 2  # one GitHub + one Nominatim

    # cached: second call makes NO new network requests
    r2 = client.get("/api/monitor/overview",
                    headers={"Authorization": "Bearer test-analyst-token"})
    assert r2.status_code == 200
    assert len(net.calls) == 2  # unchanged

    # cache persisted in the DB
    conn = sqlite3.connect(db_path)
    row = conn.execute(
        "SELECT location, lat, lon FROM profile_geo_cache WHERE username='test-user'"
    ).fetchone()
    conn.close()
    assert row == ("Testville", pytest.approx(35.123), pytest.approx(33.987))


def test_overview_honest_without_profile_location(dashboard_client, monkeypatch):
    client, _ = dashboard_client
    net = FakeNet(github_json={"location": None})  # profile has no location field
    monkeypatch.setattr(requests, "get", net)

    r = client.get("/api/monitor/overview",
                   headers={"Authorization": "Bearer test-analyst-token"})
    acct = r.json()["accounts"][0]
    assert acct["location"] is None
    assert acct["lat"] is None and acct["lon"] is None  # no pin, nothing invented
    assert "no pin plotted" in acct["note"]
    assert not any("nominatim" in u for u in net.calls)  # geocode never attempted


def test_overview_geocode_failure_keeps_string_no_coords(dashboard_client, monkeypatch):
    client, _ = dashboard_client
    net = FakeNet(
        github_json={"location": "Nowhereville"},
        nominatim_error=ConnectionError("nominatim down (test)"),
    )
    monkeypatch.setattr(requests, "get", net)

    r = client.get("/api/monitor/overview",
                   headers={"Authorization": "Bearer test-analyst-token"})
    acct = r.json()["accounts"][0]
    assert acct["location"] == "Nowhereville"   # real string from the profile
    assert acct["lat"] is None and acct["lon"] is None  # coords never guessed
    assert acct["geocode"] is None
    assert "not estimated" in acct["note"] or "never estimated" in acct["note"]


def test_overview_requires_auth(dashboard_client):
    client, _ = dashboard_client
    # DEMO_MODE=false here: anonymous read is refused (fail-closed)
    r = client.get("/api/monitor/overview")
    assert r.status_code in (401, 403)