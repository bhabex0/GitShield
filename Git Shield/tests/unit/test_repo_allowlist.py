"""Repo-level allowlist tests (2026-12-30).

Repo allowlist entries suppress a WHOLE repository from scanning - used for
known-good noise sources (e.g. the operator's own repo, whose test fixtures
trip the customer-data rules). Also locks the fingerprint interaction:
adding a repo entry must NOT invalidate the incremental-scan state (it does
not change detection outcomes for other repos), while detection-level
allowlist changes still do.
"""
from datetime import datetime, timedelta, timezone

import pytest

from src.scanner.detector import is_allowlisted, is_repo_allowlisted

NOW = datetime(2026, 12, 30, 12, 0, 0, tzinfo=timezone.utc)


def test_exact_match():
    al = [{"repo": "bhabex0/GitShield"}]
    assert is_repo_allowlisted("bhabex0/GitShield", al, now=NOW) is True
    assert is_repo_allowlisted("bhabex0/other", al, now=NOW) is False


def test_wildcard_owner():
    al = [{"repo": "evil/*"}]
    assert is_repo_allowlisted("evil/repo-a", al, now=NOW) is True
    assert is_repo_allowlisted("evilx/repo", al, now=NOW) is False
    assert is_repo_allowlisted("other/repo", al, now=NOW) is False


def test_case_insensitive():
    al = [{"repo": "BhAbEx0/GitShield"}]
    assert is_repo_allowlisted("bhabex0/gitshield", al, now=NOW) is True


def test_expiry_honoured():
    future = (NOW + timedelta(days=1)).isoformat()
    past = (NOW - timedelta(days=1)).isoformat()
    assert is_repo_allowlisted(
        "o/r", [{"repo": "o/r", "expires_at": future}], now=NOW) is True
    assert is_repo_allowlisted(
        "o/r", [{"repo": "o/r", "expires_at": past}], now=NOW) is False


def test_malformed_expiry_fails_toward_scanning():
    """A typo'd expiry must NOT silently hide a repo: the entry is invalid,
    so the repo is NOT allowlisted (returns False = still scanned) - same
    fail direction as the detection-level allowlist."""
    assert is_repo_allowlisted(
        "o/r", [{"repo": "o/r", "expires_at": "not-a-date"}], now=NOW) is False


def test_entries_without_repo_key_ignored():
    """Detection-level entries (rule/path/evidence) must not match here -
    they are a different mechanism."""
    al = [{"rule_id": "X", "file_path_contains": "secret"}, "garbage", None]
    assert is_repo_allowlisted("o/r", al, now=NOW) is False


def test_empty_inputs():
    assert is_repo_allowlisted("", None) is False
    assert is_repo_allowlisted(None, [{"repo": "o/r"}]) is False
    assert is_repo_allowlisted("o/r", []) is False


def test_repo_entry_never_suppresses_detection_level():
    """REGRESSION (2026-12-31): a repo-level entry must be invisible to
    is_allowlisted. Without the guard, an unconstrained repo entry matched
    EVERY finding and silently zeroed all detection (the webhook integration
    test caught it: findings_count 0 instead of >=1)."""
    repo_entry = {"repo": "bhabex0/GitShield", "notes": "operator's own repo"}
    assert is_allowlisted(
        "SEC-001", "config/prod.env", "AKIAIOSFODNN7EXAMPLE",
        [repo_entry], now=NOW) is False
    # detection entries still work alongside a repo entry
    mixed = [repo_entry,
             {"rule_id": "SEC-001", "file_path_contains": "tests/"}]
    assert is_allowlisted("SEC-001", "config/prod.env", "x", mixed,
                          now=NOW) is False
    assert is_allowlisted("SEC-001", "tests/x.py", "x", mixed, now=NOW) is True
    # and the repo mechanism still recognises its own entry
    assert is_repo_allowlisted("bhabex0/gitshield", [repo_entry], now=NOW) is True


# --------------------------------------------------------------------------
# Fingerprint interaction (incremental-scan state)
# --------------------------------------------------------------------------

def _fingerprint(entries):
    from src.main import _rules_fingerprint
    return _rules_fingerprint({"detection": {"allowlist": entries,
                                             "rules": [{"id": "R1"}]}})


def test_repo_entry_does_not_change_fingerprint():
    """Adding/removing a repo-level entry must NOT invalidate seeded shas
    (other repos' detection outcomes are unchanged) - no costly full re-walk."""
    base = _fingerprint([])
    with_repo = _fingerprint([{"repo": "bhabex0/GitShield", "notes": "n"}])
    assert base == with_repo


def test_detection_entry_still_changes_fingerprint():
    """Detection-level allowlist changes MUST still invalidate (they change
    outcomes for every repo)."""
    base = _fingerprint([])
    with_entry = _fingerprint([{"rule_id": "CD-PII-001",
                                "file_path_contains": "test_"}])
    assert base != with_entry
    # and the detection mechanism itself still works alongside
    assert is_allowlisted("CD-PII-001", "tests/x.py", "123-45-6789",
                          [{"rule_id": "CD-PII-001",
                            "file_path_contains": "tests/"}], now=NOW) is True
