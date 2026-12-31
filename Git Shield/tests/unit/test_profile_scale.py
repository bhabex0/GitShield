"""10k+ scale tests for monitoring-profile discovery (2026-12-31).

The original requirement: protect 10k+ client users' data. A single-run query
budget cannot cover a 10k-identifier watchlist, so discovery processes
TIERED POOLS:
  * tier 1 (email, username): high-precision signals, scanned EVERY run, up
    to half the budget;
  * tier 2 (the other searchable types): rotated via persisted cursors with
    the remaining budget - full coverage over successive runs instead of the
    same head-of-list identifiers starving the tail;
  * file_hash rides the verification/audit passes (not the search pools);
  * small watchlists (< budget) are fully scanned every run, unchanged.

These tests lock the rotation math with a recording fake (no network).
"""
import sqlite3
from pathlib import Path

import pytest

from src.scanner import profile_discovery as pd
from src.scanner.profile_discovery import (
    ensure_profile_tables,
    normalize_identifier,
    run_profile_discovery,
)


@pytest.fixture(autouse=True)
def _no_sleep(monkeypatch):
    monkeypatch.setattr(pd, "_SEARCH_SLEEP_SECONDS", 0)


@pytest.fixture
def conn():
    c = sqlite3.connect(":memory:")
    c.row_factory = sqlite3.Row
    schema = Path(__file__).resolve().parents[2] / "sql" / "schema.sql"
    c.executescript(schema.read_text(encoding="utf-8"))
    ensure_profile_tables(c)
    yield c
    c.close()


class RecordingGH:
    """Records which identifiers were queried, returns no discoveries."""

    def __init__(self):
        self.commit_queries = []
        self.code_queries = []
        self.user_queries = []

    def search_commits(self, query, max_pages=1, **kw):
        self.commit_queries.append(query.replace("author-email:", ""))
        return []

    def search_code(self, query, max_pages=1, per_page=100, **kw):
        self.code_queries.append(query)
        return []

    def search_users_and_orgs(self, query, limit=30, **kw):
        self.user_queries.append(query)
        return []

    def search_repos(self, query, per_page=30, max_pages=1, **kw):
        return []

    def get_blob_text(self, repo, blob_sha):
        return None


def _profile(c, key="acme"):
    c.execute(
        """INSERT INTO monitoring_profiles
               (profile_key, client_name, status, created_at, updated_at)
           VALUES (?, 'Acme Corp', 'active', '2026-01-01T00:00:00Z',
                   '2026-01-01T00:00:00Z')""", (key,))
    c.commit()
    return int(c.execute(
        "SELECT id FROM monitoring_profiles WHERE profile_key=?",
        (key,)).fetchone()["id"])


def _add(c, pid, id_type, value):
    c.execute(
        """INSERT INTO profile_identifiers
               (profile_id, id_type, value, normalized_value,
                confidence_weight, active, created_at)
           VALUES (?,?,?,?,1.0,1,'2026-01-01T00:00:00Z')""",
        (pid, id_type, value, normalize_identifier(id_type, value)))
    c.commit()


def _cursor(c, pid):
    row = c.execute(
        "SELECT discovery_cursor_a, discovery_cursor_b "
        "FROM monitoring_profiles WHERE id=?", (pid,)).fetchone()
    return row["discovery_cursor_a"], row["discovery_cursor_b"]


# --------------------------------------------------------------------------

def test_small_watchlist_fully_scanned_every_run(conn):
    """REGRESSION: pools must not change behavior for watchlists that fit
    the budget - everything is scanned every run, as before."""
    pid = _profile(conn)
    _add(conn, pid, "email", "dev@acme.com")
    _add(conn, pid, "keyword", "acme dump")
    gh = RecordingGH()
    summary = run_profile_discovery(conn, gh, pid, max_queries=40,
                                    token="fake")
    assert gh.commit_queries == ["dev@acme.com"]
    assert gh.code_queries == ['"acme dump"']
    cov = summary["coverage"]
    assert cov["tier1_total"] == 1 and cov["tier1_scanned"] == 1
    assert cov["tier2_total"] == 1 and cov["tier2_scanned"] == 1
    assert _cursor(conn, pid) == (0, 0)  # nothing left to rotate


def test_tier1_capped_at_half_budget_with_dynamic_split(conn):
    """30 emails + 10 keywords, budget 20: tier 1 takes its 10-share, tier 2
    gets the REMAINING 10 (not a wasted half)."""
    pid = _profile(conn)
    for i in range(30):
        _add(conn, pid, "email", f"emp{i:02d}@acme.com")
    for i in range(10):
        _add(conn, pid, "keyword", f"kw-{i:02d}")
    gh = RecordingGH()
    summary = run_profile_discovery(conn, gh, pid, max_queries=20,
                                    token="fake")
    assert gh.commit_queries == [f"emp{i:02d}@acme.com" for i in range(10)]
    assert gh.code_queries == [f'"kw-{i:02d}"' for i in range(10)]
    cov = summary["coverage"]
    assert cov["tier1_total"] == 30 and cov["tier1_scanned"] == 10
    assert cov["tier2_total"] == 10 and cov["tier2_scanned"] == 10
    assert cov["queries_left"] == 0


def test_tier1_cursor_rotates_and_wraps(conn):
    """30 emails, budget 20 (tier-1 share = 10/run): three runs cover the
    pool and wrap the cursor."""
    pid = _profile(conn)
    emails = [f"emp{i:02d}@acme.com" for i in range(30)]
    for e in emails:
        _add(conn, pid, "email", e)
    gh = RecordingGH()
    run_profile_discovery(conn, gh, pid, max_queries=20, token="fake")
    assert gh.commit_queries == emails[0:10]
    assert _cursor(conn, pid) == (10, 0)

    gh2 = RecordingGH()
    run_profile_discovery(conn, gh2, pid, max_queries=20, token="fake")
    assert gh2.commit_queries == emails[10:20]
    assert _cursor(conn, pid) == (20, 0)

    gh3 = RecordingGH()
    run_profile_discovery(conn, gh3, pid, max_queries=20, token="fake")
    assert gh3.commit_queries == emails[20:30]
    assert _cursor(conn, pid) == (0, 0)  # wrapped


def test_tier2_cursor_rotates_with_budget_exhaustion(conn):
    """50 keywords, budget 20, no tier 1: runs cover kw[0:20], kw[20:40],
    then kw[40:50] + wrap kw[0:10]."""
    pid = _profile(conn)
    kws = [f"kw-{i:02d}" for i in range(50)]
    for k in kws:
        _add(conn, pid, "keyword", k)
    gh = RecordingGH()
    run_profile_discovery(conn, gh, pid, max_queries=20, token="fake")
    assert gh.code_queries == [f'"{k}"' for k in kws[0:20]]
    assert _cursor(conn, pid) == (0, 20)

    gh2 = RecordingGH()
    run_profile_discovery(conn, gh2, pid, max_queries=20, token="fake")
    assert gh2.code_queries == [f'"{k}"' for k in kws[20:40]]
    assert _cursor(conn, pid) == (0, 40)

    gh3 = RecordingGH()
    run_profile_discovery(conn, gh3, pid, max_queries=20, token="fake")
    assert gh3.code_queries == [f'"{k}"' for k in kws[40:50] + kws[0:10]]
    assert _cursor(conn, pid) == (0, 10)  # wrapped mid-pool


def test_file_hash_rides_verification_not_pools(conn):
    """file_hash identifiers never consume search-pool budget/queries - they
    ride the hash-verification + audit passes."""
    pid = _profile(conn)
    _add(conn, pid, "file_hash", "a" * 64)
    _add(conn, pid, "keyword", "acme dump")
    gh = RecordingGH()
    summary = run_profile_discovery(conn, gh, pid, max_queries=40,
                                    token="fake")
    # the keyword hit the search pools; the hash VALUE is never searched
    assert '"acme dump"' in gh.code_queries
    assert not any("a" * 64 in q for q in gh.code_queries)
    # note: the hash-verification pass re-searches keyword identifiers to
    # collect candidate blobs (existing behavior) - a second occurrence of
    # the keyword query is expected and is NOT pool traffic.
    cov = summary["coverage"]
    assert cov["tier2_total"] == 1  # file_hash excluded from tier 2
    assert summary["by_type"]["file_hash"]["status"] == "ok"


def test_data_pattern_stays_deferred_and_unpooled(conn):
    pid = _profile(conn)
    _add(conn, pid, "data_pattern", "INSERT INTO customers")
    gh = RecordingGH()
    summary = run_profile_discovery(conn, gh, pid, max_queries=40,
                                    token="fake")
    assert summary["by_type"]["data_pattern"]["status"] == "deferred"
    assert summary["coverage"]["tier1_total"] == 0
    assert summary["coverage"]["tier2_total"] == 0
    assert gh.commit_queries == [] and gh.code_queries == []


def test_budget_exhaustion_note_and_coverage(conn):
    """When the budget runs out mid-rotation, the summary says so honestly
    and the coverage block shows where the rotation resumes."""
    pid = _profile(conn)
    for i in range(60):
        _add(conn, pid, "keyword", f"kw-{i:02d}")
    gh = RecordingGH()
    summary = run_profile_discovery(conn, gh, pid, max_queries=10,
                                    token="fake")
    assert summary["coverage"]["tier2_scanned"] == 10
    assert summary["coverage"]["queries_left"] == 0
    assert any("budget exhausted" in n for n in summary["notes"])
    assert _cursor(conn, pid) == (0, 10)
