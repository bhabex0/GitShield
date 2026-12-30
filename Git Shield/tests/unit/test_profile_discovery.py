"""Client Monitoring Profile discovery engine tests (2026-12-30).

Hermetic - a fake GitHub client stands in for the network, so these run
without a token and never touch GitHub. Covers:
  * identifier normalization (valid + honest rejection of invalid values)
  * confidence banding
  * email / keyword / username discovery paths
  * file-hash verification (exact match = high-confidence true positive;
    mismatch = no discovery)
  * roster attribution (the client's own users matched against leak sources)
  * de-duplication across re-runs
  * the honesty contract: no token => skipped_no_token, nothing simulated
  * data_pattern is honestly reported as deferred (phase 2)
"""
import sqlite3
from pathlib import Path

import pytest

from src.scanner.hasher import sha256_text
from src.scanner.profile_discovery import (
    attribute_to_roster,
    confidence_band,
    ensure_profile_tables,
    normalize_identifier,
    run_profile_discovery,
)


# --------------------------------------------------------------------------
# Fixtures / helpers
# --------------------------------------------------------------------------

@pytest.fixture(autouse=True)
def _no_sleep(monkeypatch):
    import src.scanner.profile_discovery as pd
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


def _profile(c, key="acme", client="Acme Corp"):
    c.execute(
        """INSERT INTO monitoring_profiles
               (profile_key, client_name, status, created_at, updated_at)
           VALUES (?,?,'active','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z')""",
        (key, client))
    c.commit()
    return int(c.execute(
        "SELECT id FROM monitoring_profiles WHERE profile_key=?",
        (key,)).fetchone()["id"])


def _add_id(c, pid, id_type, value, weight=1.0):
    norm = normalize_identifier(id_type, value)
    c.execute(
        """INSERT INTO profile_identifiers
               (profile_id, id_type, value, normalized_value,
                confidence_weight, active, created_at)
           VALUES (?,?,?,?,?,1,'2026-01-01T00:00:00Z')""",
        (pid, id_type, value, norm, weight))
    c.commit()


def _add_roster(c, pid, company_user_id, full_name=None, email=None):
    c.execute(
        """INSERT INTO profile_user_roster
               (profile_id, company_user_id, full_name, email, active,
                created_at, updated_at)
           VALUES (?,?,?,?,1,'2026-01-01T00:00:00Z','2026-01-01T00:00:00Z')""",
        (pid, company_user_id, full_name, email))
    c.commit()


class FakeGitHub:
    """Duck-typed stand-in for GitHubClient - returns canned data, counts
    queries, never touches the network."""

    def __init__(self, commits=None, code=None, users=None, repos=None,
                 blobs=None):
        self._commits = commits or []
        self._code = code or []
        self._users = users or []
        self._repos = repos or []
        self._blobs = blobs or {}
        self.queries = 0

    def search_commits(self, query, max_pages=1, per_page=50, **kw):
        self.queries += 1
        return list(self._commits)

    def search_code(self, query, max_pages=1, per_page=100, **kw):
        self.queries += 1
        return list(self._code)

    def search_users_and_orgs(self, query, limit=30, **kw):
        self.queries += 1
        return list(self._users)

    def search_repos(self, query, per_page=30, max_pages=1, **kw):
        self.queries += 1
        return list(self._repos)

    def get_blob_text(self, repo, blob_sha):
        return self._blobs.get((repo, blob_sha))


def _discoveries(c, pid):
    return [dict(r) for r in c.execute(
        "SELECT * FROM profile_discoveries WHERE profile_id=? ORDER BY id",
        (pid,)).fetchall()]


# --------------------------------------------------------------------------
# Normalization + banding
# --------------------------------------------------------------------------

def test_normalize_identifier_valid_and_invalid():
    assert normalize_identifier("email", "  Dev@Acme.COM ") == "dev@acme.com"
    assert normalize_identifier("email_domain", "https://x@Sub.ACME.com") \
        == "sub.acme.com"
    assert normalize_identifier("username", "@Eve") == "eve"
    assert normalize_identifier("name", "  Eve   Star ") == "eve star"
    assert normalize_identifier("keyword", "Acme  Dump") == "acme dump"
    assert normalize_identifier("file_path", "Data\\Export.SQL") \
        == "data/export.sql"
    h = "A" * 64
    assert normalize_identifier("file_hash", h) == h.lower()
    # honest rejection
    with pytest.raises(ValueError):
        normalize_identifier("email", "no-at-sign")
    with pytest.raises(ValueError):
        normalize_identifier("file_hash", "not-a-hash")
    with pytest.raises(ValueError):
        normalize_identifier("email", "")
    with pytest.raises(ValueError):
        normalize_identifier("bogus_type", "x")


def test_confidence_bands():
    assert confidence_band(0.95) == "high"
    assert confidence_band(0.80) == "high"
    assert confidence_band(0.60) == "medium"
    assert confidence_band(0.50) == "medium"
    assert confidence_band(0.40) == "low"


def test_attribute_to_roster_pure():
    index = {"email::dev@acme.com": 7, "name::eve star": 9}
    assert attribute_to_roster(index, "Dev@Acme.com") == 7
    assert attribute_to_roster(index, None, "Eve  Star") == 9
    assert attribute_to_roster(index, "x@other.com") is None
    assert attribute_to_roster(index, None, None) is None


# --------------------------------------------------------------------------
# Discovery paths
# --------------------------------------------------------------------------

def test_email_discovery_high_confidence_and_redaction(conn):
    pid = _profile(conn)
    _add_id(conn, pid, "email", "dev@acme.com")
    commit = {
        "sha": "abc123", "html_url": "https://github.com/evil/repo/commit/abc123",
        "repo_full_name": "evil/repo", "author_name": "Eve",
        "author_email": "dev@acme.com", "author_login": "eve",
        "message": "committed the customer export by accident - very sorry",
        "date": "2026-12-30T00:00:00Z",
    }
    gh = FakeGitHub(commits=[commit])
    summary = run_profile_discovery(conn, gh, pid, token="fake-token")

    assert summary["new_discoveries"] == 1
    assert summary["by_confidence"]["high"] == 1
    disc = _discoveries(conn, pid)[0]
    assert disc["id_type"] == "email"
    assert disc["confidence_band"] == "high"
    assert disc["author_email"] == "dev@acme.com"
    assert disc["source_repo"] == "evil/repo"
    assert disc["verification_method"] == "search_candidate"
    # evidence is redacted (raw message not stored whole) + hashed
    assert commit["message"] not in (disc["evidence_redacted"] or "")
    assert len(disc["evidence_sha256"] or "") == 64


def test_keyword_discovery_medium_confidence(conn):
    pid = _profile(conn)
    _add_id(conn, pid, "keyword", "acme-customer-export")
    gh = FakeGitHub(code=[{
        "name": "export.sql", "path": "data/export.sql", "sha": "blob1",
        "html_url": "https://github.com/x/y/blob/main/data/export.sql",
        "repo_full_name": "x/y", "repo_owner": "x",
    }])
    summary = run_profile_discovery(conn, gh, pid, token="fake-token")
    assert summary["new_discoveries"] == 1
    disc = _discoveries(conn, pid)[0]
    assert disc["id_type"] == "keyword"
    assert disc["confidence_band"] == "medium"
    assert disc["source_file"] == "data/export.sql"


def test_username_discovery(conn):
    pid = _profile(conn)
    _add_id(conn, pid, "username", "eve")
    gh = FakeGitHub(users=[{
        "login": "eve", "type": "User",
        "html_url": "https://github.com/eve", "public_repos": 5,
    }])
    summary = run_profile_discovery(conn, gh, pid, token="fake-token")
    assert summary["new_discoveries"] == 1
    disc = _discoveries(conn, pid)[0]
    assert disc["id_type"] == "username"
    assert disc["author_login"] == "eve"
    assert disc["confidence_band"] == "medium"


# --------------------------------------------------------------------------
# File-hash verification (the true-positive anchor)
# --------------------------------------------------------------------------

def test_file_hash_verification_exact_match(conn):
    pid = _profile(conn)
    content = "customer_id,full_name,email\n1,Alice,alice@acme.com\n"
    expected = sha256_text(content)
    _add_id(conn, pid, "file_hash", expected)
    _add_id(conn, pid, "keyword", "acme-customer-export")  # candidate source
    gh = FakeGitHub(
        code=[{
            "name": "export.sql", "path": "data/export.sql", "sha": "blob1",
            "html_url": "https://github.com/evil/repo/blob/main/data/export.sql",
            "repo_full_name": "evil/repo", "repo_owner": "evil",
        }],
        blobs={("evil/repo", "blob1"): content},
    )
    summary = run_profile_discovery(conn, gh, pid, token="fake-token")

    hash_discs = [d for d in _discoveries(conn, pid)
                  if d["id_type"] == "file_hash"]
    assert len(hash_discs) == 1
    assert hash_discs[0]["verification_method"] == "hash_verified"
    assert hash_discs[0]["confidence_band"] == "high"
    assert hash_discs[0]["matched_identifier"] == expected


def test_file_hash_verification_mismatch_no_discovery(conn):
    pid = _profile(conn)
    _add_id(conn, pid, "file_hash", sha256_text("expected-content"))
    _add_id(conn, pid, "keyword", "acme-customer-export")
    gh = FakeGitHub(
        code=[{
            "name": "other.sql", "path": "other.sql", "sha": "blob1",
            "html_url": "https://github.com/evil/repo/blob/main/other.sql",
            "repo_full_name": "evil/repo", "repo_owner": "evil",
        }],
        blobs={("evil/repo", "blob1"): "totally-different-content"},
    )
    run_profile_discovery(conn, gh, pid, token="fake-token")
    hash_discs = [d for d in _discoveries(conn, pid)
                  if d["id_type"] == "file_hash"]
    assert hash_discs == []


# --------------------------------------------------------------------------
# Roster attribution
# --------------------------------------------------------------------------

def test_roster_attribution_links_discovery(conn):
    pid = _profile(conn)
    _add_roster(conn, pid, "u-101", full_name="Eve Star", email="dev@acme.com")
    _add_id(conn, pid, "email", "dev@acme.com")
    commit = {
        "sha": "abc123", "html_url": "https://github.com/evil/repo/commit/abc123",
        "repo_full_name": "evil/repo", "author_name": "Eve Star",
        "author_email": "dev@acme.com", "author_login": "eve",
        "message": "pushed internal config with credentials included",
        "date": "2026-12-30T00:00:00Z",
    }
    gh = FakeGitHub(commits=[commit])
    summary = run_profile_discovery(conn, gh, pid, token="fake-token")
    assert summary["roster_matched"] == 1
    disc = _discoveries(conn, pid)[0]
    assert disc["matched_roster_user_id"] is not None
    roster = conn.execute(
        "SELECT company_user_id FROM profile_user_roster WHERE id=?",
        (disc["matched_roster_user_id"],)).fetchone()
    assert roster["company_user_id"] == "u-101"


# --------------------------------------------------------------------------
# Honesty contract + de-duplication
# --------------------------------------------------------------------------

def test_rerun_dedupes(conn):
    pid = _profile(conn)
    _add_id(conn, pid, "email", "dev@acme.com")
    commit = {
        "sha": "abc123", "html_url": "https://github.com/evil/repo/commit/abc123",
        "repo_full_name": "evil/repo", "author_name": "Eve",
        "author_email": "dev@acme.com", "author_login": "eve",
        "message": "leaked the customer table here", "date": "2026-12-30T00:00:00Z",
    }
    gh = FakeGitHub(commits=[commit])
    first = run_profile_discovery(conn, gh, pid, token="fake-token")
    second = run_profile_discovery(conn, gh, pid, token="fake-token")
    assert first["new_discoveries"] == 1
    assert second["new_discoveries"] == 0
    assert second["refreshed_discoveries"] == 1
    assert len(_discoveries(conn, pid)) == 1


def test_no_token_honest_noop(conn):
    pid = _profile(conn)
    _add_id(conn, pid, "email", "dev@acme.com")
    summary = run_profile_discovery(conn, None, pid, token=None)
    assert summary["new_discoveries"] == 0
    assert summary["by_type"]["email"]["status"] == "skipped_no_token"
    assert any("nothing is simulated" in n for n in summary["notes"])
    assert _discoveries(conn, pid) == []


def test_data_pattern_deferred(conn):
    pid = _profile(conn)
    _add_id(conn, pid, "data_pattern", "INSERT INTO customers")
    gh = FakeGitHub()
    summary = run_profile_discovery(conn, gh, pid, token="fake-token")
    assert summary["by_type"]["data_pattern"]["status"] == "deferred"
    assert summary["new_discoveries"] == 0


def test_empty_profile_honest(conn):
    pid = _profile(conn)
    summary = run_profile_discovery(conn, FakeGitHub(), pid, token="fake-token")
    assert summary["identifiers_total"] == 0
    assert any("nothing to hunt" in n for n in summary["notes"])
