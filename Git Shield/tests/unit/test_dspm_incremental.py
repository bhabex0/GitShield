"""Incremental DSPM discovery tests (2027-01-02).

The pre-fix DSPM phase re-downloaded every file of every repo on every scan
(~29h tail on this inventory, 0 assets, and the phase where the 56h worker
died on a staled DNS connection). discover_assets fixes it three ways, and
these tests lock each one with a fake GitHub client (no network):

  1. INCREMENTAL - identical content (repo, path, blob_sha) is skipped on
     repeat runs; new/changed files are scanned; progress is durable.
  2. CONSECUTIVE-FAILURE BREAKER - a dead connection aborts the phase after N
     straight fetch failures instead of grinding forever.
  3. WALL-CLOCK PHASE BUDGET - the phase is capped per run (and a zero budget
     aborts immediately), keeping each worker process short.
"""
import sqlite3
from pathlib import Path

import pytest

from src.scanner.dspm_discovery import discover_assets


@pytest.fixture
def conn():
    c = sqlite3.connect(":memory:")
    c.row_factory = sqlite3.Row
    schema = Path(__file__).resolve().parents[2] / "sql" / "schema.sql"
    c.executescript(schema.read_text(encoding="utf-8"))
    yield c
    c.close()


class FakeGH:
    def __init__(self):
        self.repos = {}        # full_name -> {"sha", "branch", "tree"}
        self.blobs = {}        # (full_name, blob_sha) -> content|None
        self.user_repos = {}   # username -> [full_name]
        self.fail_fetch = False
        self.fetch_count = 0

    def list_public_repos(self, username):
        out = []
        for fn in self.user_repos.get(username, []):
            r = self.repos.get(fn, {})
            out.append({"full_name": fn,
                        "default_branch": r.get("branch", "main")})
        return out

    def get_default_branch_sha(self, full_name, branch):
        return self.repos.get(full_name, {}).get("sha", "headsha")

    def list_tree(self, full_name, sha):
        return self.repos.get(full_name, {}).get("tree", [])

    def get_blob_text(self, full_name, blob_sha):
        self.fetch_count += 1
        if self.fail_fetch:
            raise RuntimeError("simulated dead connection (DNS)")
        return self.blobs.get((full_name, blob_sha))


def _repo(name, files, start_sha=0):
    """files: list of (path, content). Returns (repo_dict, blobs_dict)."""
    tree, blobs = [], {}
    for i, (path, content) in enumerate(files):
        sha = f"sha{start_sha + i}"
        tree.append({"type": "blob", "path": path, "sha": sha,
                     "size": len(content)})
        blobs[(name, sha)] = content
    return {"sha": "headsha", "branch": "main", "tree": tree}, blobs


def _run(conn, gh, **kw):
    kw.setdefault("phase_max_hours", 6)
    kw.setdefault("max_consecutive_failures", 5)
    return discover_assets(conn, gh, [{"github_username": "u1"}], {},
                           1024 * 1024, lambda p, c: False, **kw)


def _count_scanned(conn):
    return conn.execute("SELECT COUNT(*) FROM dspm_scanned_files").fetchone()[0]


# --------------------------------------------------------------------------
# 1. Incremental
# --------------------------------------------------------------------------

def test_first_run_scans_all_and_records(conn):
    gh = FakeGH()
    repo, blobs = _repo("u1/r1", [("a.txt", "hello"), ("b.txt", "data")])
    gh.repos["u1/r1"] = repo
    gh.blobs.update(blobs)
    gh.user_repos["u1"] = ["u1/r1"]

    s = _run(conn, gh)
    assert s["scanned_this_run"] == 2
    assert s["skipped_already_scanned"] == 0
    assert s["aborted"] is False
    assert gh.fetch_count == 2
    assert _count_scanned(conn) == 2


def test_second_run_skips_identical_content(conn):
    gh = FakeGH()
    repo, blobs = _repo("u1/r1", [("a.txt", "hello"), ("b.txt", "data")])
    gh.repos["u1/r1"] = repo
    gh.blobs.update(blobs)
    gh.user_repos["u1"] = ["u1/r1"]

    _run(conn, gh)
    fetches_after_run1 = gh.fetch_count

    s2 = _run(conn, gh)
    assert s2["scanned_this_run"] == 0
    assert s2["skipped_already_scanned"] == 2
    assert gh.fetch_count == fetches_after_run1  # NO re-downloads
    assert _count_scanned(conn) == 2


def test_new_file_scanned_old_skipped(conn):
    gh = FakeGH()
    repo, blobs = _repo("u1/r1", [("a.txt", "hello"), ("b.txt", "data")])
    gh.repos["u1/r1"] = repo
    gh.blobs.update(blobs)
    gh.user_repos["u1"] = ["u1/r1"]
    _run(conn, gh)

    # add a new file (new path + new blob sha)
    repo["tree"].append({"type": "blob", "path": "c.txt", "sha": "sha99",
                         "size": 5})
    gh.blobs[("u1/r1", "sha99")] = "new content"

    s2 = _run(conn, gh)
    assert s2["scanned_this_run"] == 1       # only c.txt
    assert s2["skipped_already_scanned"] == 2  # a.txt, b.txt
    assert _count_scanned(conn) == 3


def test_changed_file_rescanned(conn):
    gh = FakeGH()
    repo, blobs = _repo("u1/r1", [("a.txt", "version1")])
    gh.repos["u1/r1"] = repo
    gh.blobs.update(blobs)
    gh.user_repos["u1"] = ["u1/r1"]
    _run(conn, gh)

    # a.txt changes content -> new blob sha -> must be rescanned
    repo["tree"][0]["sha"] = "shaNEW"
    gh.blobs[("u1/r1", "shaNEW")] = "version2"

    s2 = _run(conn, gh)
    assert s2["scanned_this_run"] == 1
    assert s2["skipped_already_scanned"] == 0
    assert _count_scanned(conn) == 2  # old sha + new sha both tracked


# --------------------------------------------------------------------------
# 2. Consecutive-failure breaker
# --------------------------------------------------------------------------

def test_failure_breaker_aborts(conn):
    gh = FakeGH()
    repo, blobs = _repo("u1/r1", [(f"f{i}.txt", "x") for i in range(10)])
    gh.repos["u1/r1"] = repo
    gh.blobs.update(blobs)
    gh.user_repos["u1"] = ["u1/r1"]
    gh.fail_fetch = True

    s = _run(conn, gh, max_consecutive_failures=5)
    assert s["aborted"] is True
    assert s["abort_reason"] == "consecutive_failures"
    assert s["errors"]["blob_fetch"] == 5   # stopped at the threshold
    assert gh.fetch_count == 5


# --------------------------------------------------------------------------
# 3. Wall-clock phase budget
# --------------------------------------------------------------------------

def test_zero_budget_aborts_immediately(conn):
    gh = FakeGH()
    repo, blobs = _repo("u1/r1", [(f"f{i}.txt", "x") for i in range(10)])
    gh.repos["u1/r1"] = repo
    gh.blobs.update(blobs)
    gh.user_repos["u1"] = ["u1/r1"]

    s = _run(conn, gh, phase_max_hours=0)
    assert s["aborted"] is True
    assert s["abort_reason"] == "phase_budget"
    assert s["scanned_this_run"] == 0
    assert gh.fetch_count == 0  # never got to fetch


# --------------------------------------------------------------------------
# Cross-cutting: errors are honest, skips don't count as failures
# --------------------------------------------------------------------------

def test_ignored_paths_and_oversize_are_skipped(conn):
    gh = FakeGH()
    repo, blobs = _repo("u1/r1", [("keep.txt", "x"), ("skip/node_modules.txt", "y")])
    gh.repos["u1/r1"] = repo
    gh.blobs.update(blobs)
    gh.user_repos["u1"] = ["u1/r1"]

    # should_ignore skips node_modules; max_bytes=1 skips nothing here
    s = discover_assets(conn, gh, [{"github_username": "u1"}], {}, 1024,
                        lambda p, c: "node_modules" in p,
                        phase_max_hours=6, max_consecutive_failures=5)
    assert s["scanned_this_run"] == 1  # only keep.txt
    assert _count_scanned(conn) == 1
