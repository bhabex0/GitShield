"""History scope and persistence tests using isolated SQLite databases."""
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from src.scanner import db as scanner_db
from src.scanner.history_scanner import HistoryFinding, HistoryScanner, HistoryScanResult


REPOSITORY = "octo/example"


def _finding() -> HistoryFinding:
    return HistoryFinding(
        rule_id="SEC-GITHUB-001",
        rule_name="GitHub token",
        category="secret",
        severity="critical",
        evidence_redacted="ghp_****oken",
        match_count=1,
        repository=REPOSITORY,
        file_path=".env",
        commit_sha="a" * 40,
        committed_at="2026-01-01T00:00:00Z",
        commit_url=f"https://github.com/{REPOSITORY}/commit/{'a' * 40}",
        author_login="octo",
        file_hash_sha256="b" * 64,
        file_url=f"https://github.com/{REPOSITORY}/commit/{'a' * 40}",
    )


@pytest.fixture
def history_db(tmp_path):
    schema = Path(__file__).resolve().parents[2] / "sql" / "schema.sql"
    conn = scanner_db.connect(f"sqlite:///{(tmp_path / 'history.db').as_posix()}")
    scanner_db.init_db(conn, schema)
    user_id = scanner_db.upsert_user(
        conn,
        {
            "company_user_id": "EMP-HISTORY",
            "github_username": "octo",
            "approved_by": "security-manager",
            "approved_at": "2026-01-01T00:00:00Z",
        },
    )
    repo_id = scanner_db.upsert_repo(
        conn,
        user_id,
        {
            "full_name": REPOSITORY,
            "html_url": f"https://github.com/{REPOSITORY}",
            "default_branch": "main",
        },
    )
    scan_id = scanner_db.create_scan(conn, "history-scan-1")
    yield conn, user_id, repo_id, scan_id
    conn.close()


def test_persist_requires_a_scan_id(history_db):
    conn, user_id, repo_id, _scan_id = history_db
    scanner = HistoryScanner(SimpleNamespace())

    with pytest.raises(TypeError, match="scan_id"):
        scanner.persist(
            conn,
            HistoryScanResult(repository=REPOSITORY),
            monitored_user_id=user_id,
            repository_id=repo_id,
        )


def test_persist_rejects_nonexistent_scan_id(history_db):
    conn, user_id, repo_id, _scan_id = history_db
    scanner = HistoryScanner(SimpleNamespace())

    with pytest.raises(ValueError, match="scan_id 999"):
        scanner.persist(
            conn,
            HistoryScanResult(repository=REPOSITORY),
            scan_id=999,
            monitored_user_id=user_id,
            repository_id=repo_id,
        )


def test_persist_writes_real_ids_and_redacted_evidence(history_db):
    conn, user_id, repo_id, scan_id = history_db
    scanner = HistoryScanner(SimpleNamespace())
    result = HistoryScanResult(repository=REPOSITORY, findings=[_finding()])

    assert scanner.persist(
        conn,
        result,
        scan_id=scan_id,
        monitored_user_id=user_id,
        repository_id=repo_id,
    ) == 1

    row = conn.execute(
        """SELECT scan_id, monitored_user_id, repository_id, evidence_redacted
           FROM findings"""
    ).fetchone()
    assert row["scan_id"] == scan_id
    assert row["monitored_user_id"] == user_id
    assert row["repository_id"] == repo_id
    assert row["evidence_redacted"] == "ghp_****oken"
    assert "raw-secret" not in repr(dict(row))


@pytest.mark.parametrize("scope_change", ["private", "unapproved", "inactive"])
def test_persist_enforces_public_active_approved_scope(history_db, scope_change):
    conn, user_id, repo_id, scan_id = history_db
    if scope_change == "private":
        conn.execute("UPDATE repositories SET visibility='private' WHERE id=?", (repo_id,))
    elif scope_change == "unapproved":
        conn.execute(
            "UPDATE monitored_users SET approved_by=NULL, approved_at=NULL WHERE id=?",
            (user_id,),
        )
    else:
        conn.execute("UPDATE monitored_users SET status='inactive' WHERE id=?", (user_id,))
    conn.commit()
    scanner = HistoryScanner(SimpleNamespace())

    with pytest.raises(PermissionError):
        scanner.persist(
            conn,
            HistoryScanResult(repository=REPOSITORY, findings=[_finding()]),
            scan_id=scan_id,
            monitored_user_id=user_id,
            repository_id=repo_id,
        )
    assert conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0] == 0


def test_persist_rejects_user_repository_mismatch(history_db):
    conn, _user_id, repo_id, scan_id = history_db
    other_user_id = scanner_db.upsert_user(
        conn,
        {
            "company_user_id": "EMP-OTHER",
            "github_username": "other",
            "approved_by": "security-manager",
            "approved_at": "2026-01-01T00:00:00Z",
        },
    )

    with pytest.raises(ValueError, match="does not own"):
        HistoryScanner(SimpleNamespace()).persist(
            conn,
            HistoryScanResult(repository=REPOSITORY),
            scan_id=scan_id,
            monitored_user_id=other_user_id,
            repository_id=repo_id,
        )


def test_persistence_errors_are_not_silently_dropped(history_db, monkeypatch):
    conn, user_id, repo_id, scan_id = history_db
    sqlite_error = RuntimeError("database is read-only")
    monkeypatch.setattr(
        scanner_db,
        "upsert_finding",
        Mock(side_effect=sqlite_error),
    )

    with pytest.raises(RuntimeError, match="read-only") as caught:
        HistoryScanner(SimpleNamespace()).persist(
            conn,
            HistoryScanResult(repository=REPOSITORY, findings=[_finding()]),
            scan_id=scan_id,
            monitored_user_id=user_id,
            repository_id=repo_id,
        )
    assert caught.value is sqlite_error


def test_scan_requires_scope_before_any_github_call():
    gh = SimpleNamespace(list_commits=Mock(return_value=[]))
    scanner = HistoryScanner(gh)

    with pytest.raises(PermissionError):
        scanner.scan_repository(REPOSITORY)
    with pytest.raises(ValueError, match="owner/name"):
        scanner.scan_repository(
            "https://github.com/octo/example",
            repository_visibility="public",
            approved=True,
        )
    gh.list_commits.assert_not_called()


def test_scan_surfaces_file_fetch_errors():
    gh = SimpleNamespace(
        list_commits=Mock(return_value=[{"sha": "c" * 40}]),
        get_commit_files=Mock(return_value=[{"filename": ".env", "status": "modified"}]),
        get_file_at_ref=Mock(side_effect=RuntimeError("provider unavailable")),
    )
    scanner = HistoryScanner(gh, enable_entropy=False)

    result = scanner.scan_repository(
        REPOSITORY,
        repository_visibility="public",
        approved=True,
    )

    assert result.finished_at is not None
    assert len(result.errors) == 1
    assert ".env" in result.errors[0]
    assert "provider unavailable" in result.errors[0]
