"""Incremental-scan guard tests (audit 2026-12-30 resilience/perf package).

The scan loop skips a repo when GitHub's HEAD sha equals the sha stored
from its last COMPLETE walk (set_repo_scan_state); partial walks never
advance the sha, so failed scans are retried next cycle. These tests
cover the two pure pieces: the skip decision (_repo_unchanged) and the
DB state writer.
"""
import sqlite3
from pathlib import Path

from src.main import _repo_unchanged
from src.scanner.db import set_repo_scan_state


def _conn_with_repo() -> tuple[sqlite3.Connection, int]:
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    schema = Path(__file__).resolve().parents[2] / "sql" / "schema.sql"
    conn.executescript(schema.read_text(encoding="utf-8"))
    conn.execute(
        "INSERT INTO repositories (monitored_user_id, repo_full_name, html_url,"
        " default_branch, visibility, created_at, updated_at)"
        " VALUES (1, 'u/r', 'https://example.invalid/u/r', 'main', 'public',"
        " '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')")
    repo_id = conn.execute(
        "SELECT id FROM repositories WHERE repo_full_name='u/r'").fetchone()["id"]
    return conn, repo_id


def test_unchanged_guard_truth_table():
    assert _repo_unchanged("abc123", "abc123") is True
    assert _repo_unchanged("abc123", "def456") is False
    # missing sha on either side -> NEVER skip blindly
    assert _repo_unchanged(None, "abc123") is False
    assert _repo_unchanged("abc123", None) is False
    assert _repo_unchanged("", "abc123") is False
    assert _repo_unchanged(None, None) is False


def test_complete_walk_advances_sha():
    conn, repo_id = _conn_with_repo()
    set_repo_scan_state(conn, repo_id, "sha123", complete=True)
    row = conn.execute(
        "SELECT last_commit_sha, last_scanned_at FROM repositories WHERE id=?",
        (repo_id,)).fetchone()
    assert row["last_commit_sha"] == "sha123"
    assert row["last_scanned_at"]


def test_partial_walk_never_advances_sha():
    conn, repo_id = _conn_with_repo()
    set_repo_scan_state(conn, repo_id, "old-sha", complete=True)
    # partial walk: even when a new sha is passed, it must NOT be stored
    set_repo_scan_state(conn, repo_id, "new-sha", complete=False)
    row = conn.execute(
        "SELECT last_commit_sha, last_scanned_at FROM repositories WHERE id=?",
        (repo_id,)).fetchone()
    assert row["last_commit_sha"] == "old-sha"
    assert row["last_scanned_at"]  # the attempt timestamp still advances


def test_first_scan_has_no_sha_so_repo_is_scanned():
    conn, repo_id = _conn_with_repo()
    row = conn.execute(
        "SELECT last_commit_sha FROM repositories WHERE id=?",
        (repo_id,)).fetchone()
    assert row["last_commit_sha"] is None
    assert _repo_unchanged(row["last_commit_sha"], "anything") is False
