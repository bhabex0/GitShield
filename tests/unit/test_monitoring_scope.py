"""Approved-account scope and offboarding regression tests."""
import sqlite3
from pathlib import Path

from src.main import load_users
from src.scanner.db import upsert_user


def _database(tmp_path, monkeypatch):
    path = tmp_path / "scope.db"
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{path.as_posix()}")
    conn = sqlite3.connect(path)
    conn.executescript((Path(__file__).parents[2] / "sql" / "schema.sql").read_text(encoding="utf-8"))
    conn.close()
    return path


def _approved(username="employee", department="Config"):
    return {
        "company_user_id": "EMP-1",
        "github_username": username,
        "department": department,
        "approved_by": "manager",
        "approved_at": "2026-01-01",
        "status": "active",
    }


def test_yaml_cannot_reactivate_offboarded_user(tmp_path, monkeypatch):
    path = _database(tmp_path, monkeypatch)
    conn = sqlite3.connect(path)
    conn.execute(
        """INSERT INTO monitored_users
           (company_user_id, github_username, status, approved_by, approved_at, created_at, updated_at)
           VALUES ('EMP-1', 'employee', 'offboarded', 'manager', '2026-01-01', '2026-01-01', '2026-01-01')"""
    )
    conn.commit()
    conn.close()

    assert load_users({"monitoring": {"users": [_approved()]}}, tmp_path / "config.yaml") == []

    # Even a direct scanner upsert preserves the authoritative lifecycle state.
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    upsert_user(conn, _approved())
    status = conn.execute("SELECT status FROM monitored_users WHERE github_username='employee'").fetchone()[0]
    conn.close()
    assert status == "offboarded"


def test_database_scope_wins_and_unapproved_config_is_skipped(tmp_path, monkeypatch):
    path = _database(tmp_path, monkeypatch)
    conn = sqlite3.connect(path)
    conn.execute(
        """INSERT INTO monitored_users
           (company_user_id, github_username, department, status, approved_by, approved_at, created_at, updated_at)
           VALUES ('EMP-1', 'employee', 'Database Security', 'active', 'db-manager', '2026-02-01', '2026-01-01', '2026-01-01')"""
    )
    conn.commit()
    conn.close()

    config = {"monitoring": {"users": [dict(_approved("new-user"), approved_by="", approved_at="")]}}
    assert load_users(config, tmp_path / "config.yaml") == []

    scoped = load_users({"monitoring": {"users": [_approved()]}}, tmp_path / "config.yaml")
    assert len(scoped) == 1
    assert scoped[0]["department"] == "Database Security"
    assert scoped[0]["approved_by"] == "db-manager"
