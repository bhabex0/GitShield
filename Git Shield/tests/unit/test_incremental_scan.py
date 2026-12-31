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


def test_detection_state_is_per_database(tmp_path, monkeypatch):
    """REGRESSION (2026-12-31): the detection state file used to be GLOBAL
    (DATA_DIR/detection_state.json) - a scan against a DIFFERENT database (a
    diagnostic run with its own DATABASE_URL) overwrote the production
    fingerprint and silently defeated rule-change invalidation for the real
    DB. State is now derived from each connection's DB file, so databases
    isolate their own state."""
    import src.main as m

    # keep the legacy fallback out of the way: if any code path still used
    # it, the test would fail loudly
    monkeypatch.setattr(m, "_DETECTION_STATE_PATH",
                        tmp_path / "global_fallback.json")

    def make_db(name: str):
        p = tmp_path / name
        c = sqlite3.connect(str(p))
        c.execute("CREATE TABLE repositories "
                  "(id INTEGER PRIMARY KEY, last_commit_sha TEXT)")
        c.execute("INSERT INTO repositories (id, last_commit_sha) "
                  "VALUES (1, 'sha-1')")
        c.commit()
        return p, c

    pa, ca = make_db("db_a.db")
    pb, cb = make_db("db_b.db")
    try:
        m._invalidate_stale_shas(ca, "fp-A1")   # db A first run: record
        m._invalidate_stale_shas(cb, "fp-B1")   # db B first run: record

        # separate state files, one per database, next to each DB file
        assert (tmp_path / "detection_state_db_a.json").exists()
        assert (tmp_path / "detection_state_db_b.json").exists()
        assert not (tmp_path / "global_fallback.json").exists()

        # db A's fingerprint changes -> only db A's shas clear
        m._invalidate_stale_shas(ca, "fp-A2")
        assert ca.execute("SELECT last_commit_sha FROM repositories "
                          "WHERE id=1").fetchone()[0] is None
        # db B is untouched by db A's config change
        assert cb.execute("SELECT last_commit_sha FROM repositories "
                          "WHERE id=1").fetchone()[0] == "sha-1"

        # and db B's own change clears only db B
        m._invalidate_stale_shas(cb, "fp-B2")
        assert cb.execute("SELECT last_commit_sha FROM repositories "
                          "WHERE id=1").fetchone()[0] is None
    finally:
        ca.close()
        cb.close()


def test_detection_state_in_memory_falls_back(tmp_path, monkeypatch):
    """In-memory DBs have no file path - the legacy global path (or whatever
    it is monkeypatched to) remains the fallback, so existing callers/tests
    that patch _DETECTION_STATE_PATH keep working."""
    import src.main as m

    sentinel = tmp_path / "patched_state.json"
    monkeypatch.setattr(m, "_DETECTION_STATE_PATH", sentinel)
    conn = sqlite3.connect(":memory:")
    try:
        conn.execute("CREATE TABLE repositories "
                     "(id INTEGER PRIMARY KEY, last_commit_sha TEXT)")
        m._invalidate_stale_shas(conn, "fp-mem")
        assert sentinel.exists()
        assert m._detection_state_path(conn) == sentinel
    finally:
        conn.close()
