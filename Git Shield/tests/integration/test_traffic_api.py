"""Anonymous usage & leak-tracking API tests (2026-12-30).

Hermetic like test_socradar_api: CWD switched to a temp dir with an empty
data/ folder, DATABASE_URL pointed at a throwaway SQLite file. NOTHING
touches the real database and NOTHING reaches the network (no GITHUB_TOKEN
in the hermetic env -> refresh must report skipped_no_token honestly).

Covers: honest empty states, RBAC (viewer/analyst), per-repo skipped
status, snapshot aggregation from seeded rows, canary-hit surfacing.
"""
import json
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
    conn = sqlite3.connect(db_path)
    schema = Path(__file__).resolve().parents[2] / "sql" / "schema.sql"
    conn.executescript(schema.read_text(encoding="utf-8"))
    conn.commit()
    conn.close()

    from src.dashboard.app import app
    headers_viewer = {"Authorization": "Bearer irm-viewer-token"}
    headers_analyst = {"Authorization": "Bearer irm-analyst-token"}
    with TestClient(app) as c:
        yield c, headers_viewer, headers_analyst, db_path, tmp_path


def test_overview_honest_empty(client_env):
    c, viewer, _, _, _ = client_env
    r = c.get("/api/traffic/overview", headers=viewer)
    assert r.status_code == 200
    d = r.json()
    assert d["snapshots"] == 0
    assert d["totals_14d"] == {"clones": 0, "clones_unique": 0,
                               "views": 0, "views_unique": 0}
    assert "Fetch latest traffic" in d["note"]
    assert "identities" in d["note"].lower() or "anonymized" in d["note"].lower()


def test_history_empty(client_env):
    c, viewer, _, _, _ = client_env
    r = c.get("/api/traffic/history", headers=viewer)
    assert r.status_code == 200
    assert r.json()["items"] == []


def test_leak_timeline_honest_sources(client_env):
    c, viewer, _, _, _ = client_env
    r = c.get("/api/traffic/leak-timeline", headers=viewer)
    assert r.status_code == 200
    d = r.json()
    assert d["sources"]["findings"] == "ok"  # table exists (schema.sql)
    assert "dark_web" in d["sources"] and "drp" in d["sources"]


def test_canary_hits_requires_analyst(client_env):
    c, viewer, analyst, _, _ = client_env
    assert c.get("/api/traffic/canary-hits", headers=viewer).status_code == 403
    r = c.get("/api/traffic/canary-hits", headers=analyst)
    assert r.status_code == 200
    assert r.json()["hits"] == []


def test_refresh_requires_analyst(client_env):
    c, viewer, analyst, _, _ = client_env
    assert c.post("/api/traffic/refresh", headers=viewer).status_code == 403
    assert c.post("/api/traffic/refresh", headers=analyst).status_code == 200


def test_refresh_without_token_reports_skipped_no_token(client_env):
    """No GITHUB_TOKEN in the hermetic env -> refresh must NOT touch the
    network and must report skipped_no_token per repo (honesty contract)."""
    c, _, analyst, db_path, _ = client_env
    conn = sqlite3.connect(db_path)
    conn.execute(
        "INSERT INTO monitored_users (company_user_id, github_username, email,"
        " department, status, approved_by, approved_at)"
        " VALUES ('EMP-1', 'u1', 'u1@example.invalid', 'Security', 'active',"
        " 'test', '2026-01-01T00:00:00Z')")
    uid = conn.execute("SELECT id FROM monitored_users").fetchone()[0]
    conn.execute(
        "INSERT INTO repositories (monitored_user_id, repo_full_name, html_url,"
        " default_branch, visibility, created_at, updated_at)"
        " VALUES (?, 'u1/repo-a', 'https://example.invalid/u1/repo-a', 'main',"
        " 'public', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')", (uid,))
    conn.commit()
    conn.close()

    r = c.post("/api/traffic/refresh", headers=analyst)
    assert r.status_code == 200
    d = r.json()
    assert d["repos"] == 1
    assert d["skipped_no_token"] == 1
    assert d["ok"] == 0 and d["error"] == 0

    ov = c.get("/api/traffic/overview", headers=analyst).json()
    assert ov["counts"]["skipped_no_token"] == 1
    assert ov["repos"][0]["status"] == "skipped_no_token"


def test_overview_aggregates_latest_snapshot_per_repo(client_env):
    c, viewer, _, db_path, _ = client_env
    # First call creates the table.
    c.get("/api/traffic/overview", headers=viewer)
    conn = sqlite3.connect(db_path)
    rows = [
        # repo-a: two days - the NEWER day must win
        ("u/r-a", "2026-12-28", "2026-12-28T03:00:00Z", 10, 4, 50, 9,
         json.dumps([{"referrer": "google.com", "count": 7, "uniques": 3}]),
         json.dumps([{"path": "/README.md", "title": "R", "count": 5, "uniques": 2}]),
         "ok", None),
        ("u/r-a", "2026-12-29", "2026-12-29T03:00:00Z", 20, 8, 90, 15,
         json.dumps([{"referrer": "google.com", "count": 9, "uniques": 5}]),
         json.dumps([{"path": "/README.md", "title": "R", "count": 8, "uniques": 4}]),
         "ok", None),
        # repo-b: only an error snapshot
        ("u/r-b", "2026-12-29", "2026-12-29T03:05:00Z", None, None, None, None,
         "[]", "[]", "error", "GitHub API 403 for https://example.invalid"),
    ]
    conn.executemany(
        f"INSERT OR REPLACE INTO repo_traffic_snapshots (repo_full_name,"
        f" captured_day, captured_at, clones, clones_unique, views,"
        f" views_unique, referrers_json, paths_json, status, error)"
        f" VALUES (?,?,?,?,?,?,?,?,?,?,?)", rows)
    conn.commit()
    conn.close()

    d = c.get("/api/traffic/overview", headers=viewer).json()
    # totals come from the LATEST ok snapshot per repo (repo-a 12-29 only)
    assert d["totals_14d"] == {"clones": 20, "clones_unique": 8,
                               "views": 90, "views_unique": 15}
    assert d["counts"] == {"ok": 1, "error": 1, "skipped_no_token": 0}
    assert d["top_referrers"][0] == {"referrer": "google.com",
                                     "count": 9, "uniques": 5}
    assert d["top_paths"][0]["path"] == "/README.md"
    assert d["top_paths"][0]["count"] == 8
    by_repo = {r["repo"]: r for r in d["repos"]}
    assert by_repo["u/r-a"]["clones"] == 20
    assert by_repo["u/r-b"]["status"] == "error"


def test_canary_hits_surfaces_recorded_downloads(client_env):
    c, _, analyst, _, tmp_path = client_env
    tracking = tmp_path / "data" / "download_tracking"
    tracking.mkdir(parents=True)
    (tracking / "canary-1.json").write_text(json.dumps({
        "id": "canary-1",
        "name": "prod-env canary",
        "repo_url": "https://example.invalid/u/r",
        "honeytoken": "SUPER-SECRET-TOKEN-VALUE",
        "downloads": [
            {"timestamp": "2026-12-29T10:00:00Z", "ip": "203.0.113.9",
             "user_agent": "curl/8.0", "referrer": None},
            {"timestamp": "2026-12-30T01:00:00Z", "ip": "198.51.100.4",
             "user_agent": "Mozilla/5.0", "referrer": "https://github.com"},
        ],
    }), encoding="utf-8")

    d = c.get("/api/traffic/canary-hits", headers=analyst).json()
    assert d["total"] == 2
    assert d["hits"][0]["timestamp"] == "2026-12-30T01:00:00Z"  # newest first
    assert d["hits"][0]["ip"] == "198.51.100.4"
    # the raw honeytoken value must NEVER be served
    blob = json.dumps(d)
    assert "SUPER-SECRET-TOKEN-VALUE" not in blob
