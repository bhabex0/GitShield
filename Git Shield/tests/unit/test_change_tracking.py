"""Repository-wide SHA-256 change tracking tests."""
from pathlib import Path

from src.scanner.change_tracker import classify_file_changes
from src.scanner.db import (
    connect,
    create_scan,
    init_db,
    record_repository_snapshots,
    upsert_repo,
    upsert_user,
)


def _file(path: str, content_hash: str) -> dict:
    return {
        "file_path": path,
        "file_hash_sha256": content_hash,
        "blob_sha": f"blob-{content_hash}",
        "file_size": 42,
    }


def test_rename_requires_source_to_disappear():
    previous = [_file("old.env", "same-hash")]
    current = [_file("old.env", "same-hash"), _file("copy.env", "same-hash")]

    changes = classify_file_changes(previous, current, previous)

    assert {row["file_path"]: row["status"] for row in changes} == {
        "old.env": "unchanged",
        "copy.env": "new",
    }


def test_rename_links_new_path_and_tombstones_source_once():
    previous = [_file("old.env", "same-hash")]
    current = [_file("config/new.env", "same-hash")]

    first = classify_file_changes(previous, current, previous)
    renamed = next(row for row in first if row["file_path"] == "config/new.env")
    deleted = next(row for row in first if row["file_path"] == "old.env")
    assert renamed["status"] == "renamed"
    assert renamed["previous_path"] == "old.env"
    assert deleted["status"] == "deleted"
    assert deleted["previous_path"] == "config/new.env"

    latest = [renamed, deleted]
    second = classify_file_changes(latest, current, latest)
    assert len(second) == 1
    assert second[0]["status"] == "unchanged"


def test_reupload_after_deletion_is_not_reported_as_new():
    previous = [_file("secrets.env", "known-hash")]
    deleted = classify_file_changes(previous, [], previous)
    latest = classify_file_changes(deleted, [_file("secrets.env", "known-hash")], previous + deleted)

    assert len(latest) == 1
    assert latest[0]["status"] == "reuploaded"
    assert latest[0]["previous_path"] == "secrets.env"


def test_database_records_modified_renamed_deleted_and_reuploaded(tmp_path):
    schema = Path(__file__).resolve().parents[2] / "sql" / "schema.sql"
    conn = connect(f"sqlite:///{(tmp_path / 'changes.db').as_posix()}")
    try:
        init_db(conn, schema)
        user_id = upsert_user(conn, {"company_user_id": "EMP-1", "github_username": "example"})
        repo_id = upsert_repo(
            conn,
            user_id,
            {"full_name": "example/repo", "html_url": "https://github.com/example/repo", "default_branch": "main"},
        )

        scan1 = create_scan(conn, "scan-1")
        assert record_repository_snapshots(
            conn, scan_id=scan1, repository_id=repo_id,
            current_files=[_file("old.env", "hash-a"), _file("modified.env", "hash-b")],
            commit_sha="commit-1",
        ) == {"new": 2, "unchanged": 0, "modified": 0, "deleted": 0, "renamed": 0, "reuploaded": 0}

        scan2 = create_scan(conn, "scan-2")
        summary2 = record_repository_snapshots(
            conn, scan_id=scan2, repository_id=repo_id,
            current_files=[_file("renamed.env", "hash-a"), _file("modified.env", "hash-c")],
            commit_sha="commit-2",
        )
        assert summary2["renamed"] == 1
        assert summary2["deleted"] == 1
        assert summary2["modified"] == 1

        scan3 = create_scan(conn, "scan-3")
        summary3 = record_repository_snapshots(
            conn, scan_id=scan3, repository_id=repo_id,
            current_files=[_file("renamed.env", "hash-a")], commit_sha="commit-3",
        )
        assert summary3["deleted"] == 1  # modified.env was removed
        assert summary3["unchanged"] == 1

        scan4 = create_scan(conn, "scan-4")
        summary4 = record_repository_snapshots(
            conn, scan_id=scan4, repository_id=repo_id,
            current_files=[_file("renamed.env", "hash-a"), _file("modified.env", "hash-c")],
            commit_sha="commit-4",
        )
        assert summary4["reuploaded"] == 1
        assert summary4["unchanged"] == 1

        latest = conn.execute(
            """SELECT file_path, status, previous_path FROM file_snapshots
               WHERE scan_id=? ORDER BY file_path""",
            (scan4,),
        ).fetchall()
        assert [dict(row) for row in latest] == [
            {"file_path": "modified.env", "status": "reuploaded", "previous_path": "modified.env"},
            {"file_path": "renamed.env", "status": "unchanged", "previous_path": None},
        ]
    finally:
        conn.close()
