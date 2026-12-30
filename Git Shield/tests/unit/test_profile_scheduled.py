"""Phase-2 scheduled discovery + direct-repo audit tests (2026-12-31).

Hermetic (fake GitHub client, in-memory DB). Covers:
  * audit exact match - the strongest true-positive path (hash_verified,
    high confidence, no candidate source needed)
  * audit honesty: oversize skip (never fetched), content-addressed blob
    dedup (fetch once, discovery per repo), truncated-tree reporting,
    per-repo errors that don't stop the loop, no-hashes no-op
  * the scheduled runner: delta tracking (last_discovery_*), no-token
    honesty, empty-profile idle
  * auto-alert integration through the scheduled path (audit match ->
    hash_verified -> auto-alerted exactly once)
"""
import sqlite3
from pathlib import Path

import pytest

from src.scanner.hasher import sha256_text
from src.scanner.profile_discovery import (
    audit_profile_repos,
    ensure_profile_tables,
    normalize_identifier,
    run_scheduled_discovery,
)


class FakeGH:
    """Duck-typed GitHub double: search surface empty by default, audit
    surface driven by canned repos/blobs. Records blob fetches."""

    def __init__(self, repos=None, blobs=None):
        self.repos = repos or {}
        self.blobs = blobs or {}
        self.blob_fetches = []

    def search_commits(self, query, max_pages=1, **kw):
        return []

    def search_code(self, query, max_pages=1, per_page=100, **kw):
        return []

    def search_users_and_orgs(self, query, limit=30, **kw):
        return []

    def search_repos(self, query, per_page=30, max_pages=1, **kw):
        return []

    def get_repo_details(self, full_name):
        r = self.repos.get(full_name)
        if r is None:
            raise RuntimeError(f"404 repo not found: {full_name}")
        return {"default_branch": r.get("branch", "main")}

    def get_default_branch_sha(self, full_name, branch):
        r = self.repos.get(full_name)
        return r.get("sha") if r else None

    def list_tree_full(self, full_name, sha):
        r = self.repos.get(full_name) or {}
        return r.get("tree", []), r.get("truncated", False)

    def get_blob_text(self, repo, blob_sha):
        self.blob_fetches.append((repo, blob_sha))
        return self.blobs.get((repo, blob_sha))


class FakeNotifier:
    def __init__(self):
        self.sent = []

    def is_enabled(self):
        return True

    def send(self, payload):
        self.sent.append(payload)
        return [{"channel": "email", "target": "soc@test.local",
                 "status": "sent", "error": None}]


@pytest.fixture
def conn():
    c = sqlite3.connect(":memory:")
    c.row_factory = sqlite3.Row
    schema = Path(__file__).resolve().parents[2] / "sql" / "schema.sql"
    c.executescript(schema.read_text(encoding="utf-8"))
    ensure_profile_tables(c)
    yield c
    c.close()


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


def _add_hash(c, pid, content):
    h = sha256_text(content)
    c.execute(
        """INSERT INTO profile_identifiers
               (profile_id, id_type, value, normalized_value,
                confidence_weight, active, created_at)
           VALUES (?, 'file_hash', ?, ?, 1.0, 1, '2026-01-01T00:00:00Z')""",
        (pid, h, h))
    c.commit()
    return h


def _add_keyword(c, pid, keyword):
    c.execute(
        """INSERT INTO profile_identifiers
               (profile_id, id_type, value, normalized_value,
                confidence_weight, active, created_at)
           VALUES (?, 'keyword', ?, ?, 1.0, 1, '2026-01-01T00:00:00Z')""",
        (pid, keyword, normalize_identifier("keyword", keyword)))
    c.commit()


def _add_audit_repo(c, pid, repo):
    c.execute(
        """INSERT INTO profile_audit_repos
               (profile_id, repo_full_name, active, created_at)
           VALUES (?, ?, 1, '2026-01-01T00:00:00Z')""", (pid, repo))
    c.commit()


def _discoveries(c, pid):
    return [dict(r) for r in c.execute(
        "SELECT * FROM profile_discoveries WHERE profile_id=? ORDER BY id",
        (pid,)).fetchall()]


# --------------------------------------------------------------------------
# Direct-repo audit
# --------------------------------------------------------------------------

def test_audit_exact_match(conn):
    pid = _profile(conn)
    content = "customer_id,name\n1,Alice\n"
    h = _add_hash(conn, pid, content)
    _add_audit_repo(conn, pid, "evil/exfil")
    gh = FakeGH(
        repos={"evil/exfil": {"sha": "head1", "tree": [
            {"type": "blob", "path": "dump.sql", "sha": "blob1", "size": 100}]}},
        blobs={("evil/exfil", "blob1"): content})
    summary = audit_profile_repos(conn, gh, pid)
    assert summary["status"] == "ok"
    assert summary["matches"] == 1
    assert summary["new_matches"] == 1
    disc = _discoveries(conn, pid)[0]
    assert disc["id_type"] == "file_hash"
    assert disc["verification_method"] == "hash_verified"
    assert disc["confidence_band"] == "high"
    assert disc["matched_identifier"] == h
    assert disc["source_repo"] == "evil/exfil"
    # audit timestamp recorded
    row = conn.execute(
        "SELECT last_audited_at FROM profile_audit_repos WHERE profile_id=?",
        (pid,)).fetchone()
    assert row["last_audited_at"]


def test_audit_oversize_never_fetched(conn):
    pid = _profile(conn)
    _add_hash(conn, pid, "x" * 50)
    _add_audit_repo(conn, pid, "evil/big")
    gh = FakeGH(
        repos={"evil/big": {"sha": "h", "tree": [
            {"type": "blob", "path": "huge.bin", "sha": "b1",
             "size": 5_000_000}]}},
        blobs={("evil/big", "b1"): "x" * 50})
    summary = audit_profile_repos(conn, gh, pid, max_file_kb=1024)
    assert summary["blobs_skipped_oversize"] == 1
    assert summary["blobs_scanned"] == 0
    assert summary["matches"] == 0
    assert gh.blob_fetches == []  # oversized blobs are never fetched


def test_audit_blob_dedup_fetch_once_discover_per_repo(conn):
    pid = _profile(conn)
    content = "shared=leaked"
    _add_hash(conn, pid, content)
    _add_audit_repo(conn, pid, "repo-a/shared")
    _add_audit_repo(conn, pid, "repo-b/shared")
    gh = FakeGH(
        repos={
            "repo-a/shared": {"sha": "h1", "tree": [
                {"type": "blob", "path": "f.txt", "sha": "sameblob",
                 "size": 5}]},
            "repo-b/shared": {"sha": "h2", "tree": [
                {"type": "blob", "path": "f.txt", "sha": "sameblob",
                 "size": 5}]},
        },
        blobs={("repo-a/shared", "sameblob"): content,
               ("repo-b/shared", "sameblob"): content})
    summary = audit_profile_repos(conn, gh, pid)
    # content-addressed dedup: fetched once...
    assert summary["blobs_scanned"] == 1
    assert summary["blobs_deduped"] == 1
    assert len(gh.blob_fetches) == 1
    # ...but BOTH repos get their own discovery (two leaks, not one)
    assert summary["matches"] == 2
    repos = {d["source_repo"] for d in _discoveries(conn, pid)}
    assert repos == {"repo-a/shared", "repo-b/shared"}


def test_audit_truncated_tree_reported(conn):
    pid = _profile(conn)
    _add_hash(conn, pid, "content")
    _add_audit_repo(conn, pid, "evil/huge")
    gh = FakeGH(
        repos={"evil/huge": {"sha": "h", "truncated": True, "tree": [
            {"type": "blob", "path": "a.txt", "sha": "b1", "size": 5}]}},
        blobs={("evil/huge", "b1"): "other"})
    summary = audit_profile_repos(conn, gh, pid)
    assert summary["truncated_repos"] == 1
    assert summary["repos"][0]["truncated"] is True
    assert any("truncated" in n for n in summary["notes"])


def test_audit_no_hashes_honest_noop(conn):
    pid = _profile(conn)
    _add_audit_repo(conn, pid, "evil/x")
    summary = audit_profile_repos(conn, FakeGH(), pid)
    assert summary["status"] == "no_file_hashes"
    assert summary["notes"]  # honest explanation, not a silent zero


def test_audit_repo_error_does_not_stop_loop(conn):
    pid = _profile(conn)
    content = "matchme"
    _add_hash(conn, pid, content)
    _add_audit_repo(conn, pid, "ghost/repo")  # absent from FakeGH -> error
    _add_audit_repo(conn, pid, "real/repo")
    gh = FakeGH(repos={"real/repo": {
        "sha": "h", "tree": [{"type": "blob", "path": "f", "sha": "b",
                              "size": 3}]}},
        blobs={("real/repo", "b"): content})
    summary = audit_profile_repos(conn, gh, pid)
    by_repo = {r["repo"]: r for r in summary["repos"]}
    assert by_repo["ghost/repo"]["status"] == "error"
    assert by_repo["real/repo"]["status"] == "ok"
    assert summary["matches"] == 1  # the loop continued after the error


# --------------------------------------------------------------------------
# Scheduled runner
# --------------------------------------------------------------------------

def test_scheduled_runs_and_tracks_delta(conn):
    pid = _profile(conn)
    _add_keyword(conn, pid, "acme dump")
    results = run_scheduled_discovery(conn, FakeGH(), token="fake")
    assert len(results) == 1
    assert results[0]["profile_key"] == "acme"
    assert results[0]["status"] == "ok"
    row = conn.execute(
        "SELECT * FROM monitoring_profiles WHERE id=?", (pid,)).fetchone()
    assert row["last_discovery_at"]
    assert row["last_discovery_status"] == "ok"
    assert row["last_discovery_new"] == 0


def test_scheduled_no_token_is_honest(conn):
    pid = _profile(conn)
    _add_keyword(conn, pid, "acme dump")
    results = run_scheduled_discovery(conn, None, token=None)
    assert results[0]["status"] == "skipped_no_token"
    row = conn.execute(
        "SELECT last_discovery_status FROM monitoring_profiles WHERE id=?",
        (pid,)).fetchone()
    assert row["last_discovery_status"] == "skipped_no_token"


def test_scheduled_skips_empty_profiles(conn):
    _profile(conn, "empty")  # no identifiers, no audit repos
    pid2 = _profile(conn, "busy")
    _add_keyword(conn, pid2, "acme dump")
    results = run_scheduled_discovery(conn, FakeGH(), token="fake")
    keys = [r["profile_key"] for r in results]
    assert "busy" in keys
    assert "empty" not in keys  # honest idle, not a fake run


def test_audit_only_profile_still_runs(conn):
    """A profile with ONLY audit repos (no search identifiers) must not be
    skipped by the 'nothing to hunt' early return."""
    pid = _profile(conn)
    content = "audit-only secret"
    _add_hash(conn, pid, content)
    _add_audit_repo(conn, pid, "evil/exfil")
    gh = FakeGH(repos={"evil/exfil": {
        "sha": "h", "tree": [{"type": "blob", "path": "d.sql", "sha": "b",
                              "size": 10}]}},
        blobs={("evil/exfil", "b"): content})
    results = run_scheduled_discovery(conn, gh, token="fake")
    assert results[0]["status"] == "ok"
    assert results[0]["new_discoveries"] >= 1


def test_scheduled_auto_alerts_audit_match(conn):
    pid = _profile(conn)
    content = "secret dump content"
    _add_hash(conn, pid, content)
    _add_audit_repo(conn, pid, "evil/exfil")
    gh = FakeGH(repos={"evil/exfil": {
        "sha": "h", "tree": [{"type": "blob", "path": "dump.sql", "sha": "b",
                              "size": 10}]}},
        blobs={("evil/exfil", "b"): content})
    notifier = FakeNotifier()
    results = run_scheduled_discovery(
        conn, gh, token="fake", notifier_factory=lambda: notifier)
    assert results[0]["new_discoveries"] >= 1
    assert results[0]["auto_alerted"] == 1
    assert len(notifier.sent) == 1
    alerts = conn.execute(
        "SELECT * FROM profile_discovery_alerts").fetchall()
    assert len(alerts) >= 1
    assert any(a["status"] == "sent" for a in alerts)
    # a second scheduled cycle must NOT re-alert the same discovery
    results2 = run_scheduled_discovery(
        conn, gh, token="fake", notifier_factory=lambda: notifier)
    assert results2[0]["auto_alerted"] == 0
    assert len(notifier.sent) == 1
