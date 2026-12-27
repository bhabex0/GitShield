"""Repository-wide SHA-256 file change classification.

The scanner supplies the latest snapshot for each previously seen path and the
files present in the current repository tree.  Comparing the whole repository,
rather than one path at a time, is what allows GitShield to distinguish a rename
from an unrelated new file and a deleted file.
"""
from __future__ import annotations

from collections import defaultdict
from typing import Any, Iterable


def _path(row: dict[str, Any]) -> str:
    return str(row.get("file_path") or "")


def _hash(row: dict[str, Any]) -> str:
    return str(row.get("file_hash_sha256") or "")


def classify_file_changes(
    previous_files: Iterable[dict[str, Any]],
    current_files: Iterable[dict[str, Any]],
    historical_files: Iterable[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Return current and deleted snapshots with their change states.

    ``previous_files`` must contain at most one latest row per path.  Deleted
    rows are retained as tombstones so a later file with the same content can be
    labelled ``reuploaded``.  A rename emits a ``renamed`` row for the new path
    and a ``deleted`` tombstone for the old path, linked by ``previous_path``.
    This prevents the old path from being reported as deleted again on the next
    scan.
    """
    previous_by_path = {_path(row): dict(row) for row in previous_files if _path(row)}
    current_by_path = {_path(row): dict(row) for row in current_files if _path(row)}
    history = list(historical_files if historical_files is not None else previous_by_path.values())
    historical_hashes = {_hash(row) for row in history if _hash(row)}

    active_hash_paths: dict[str, set[str]] = defaultdict(set)
    for path, row in previous_by_path.items():
        if row.get("status") != "deleted" and _hash(row):
            active_hash_paths[_hash(row)].add(path)

    changes: list[dict[str, Any]] = []
    consumed_previous: dict[str, str] = {}

    for path, current in current_by_path.items():
        content_hash = _hash(current)
        previous = previous_by_path.get(path)
        change = dict(current)
        change["previous_path"] = None

        if previous is not None and previous.get("status") != "deleted":
            change["status"] = "unchanged" if _hash(previous) == content_hash else "modified"
            consumed_previous[path] = path
        elif previous is not None:
            change["status"] = "reuploaded" if content_hash in historical_hashes else "new"
            change["previous_path"] = path
            consumed_previous[path] = path
        else:
            # A rename requires the source to have existed in the immediately
            # preceding repository state and to be absent from the current one.
            # If the source still exists, this is a copy/new file, not a rename.
            candidates = sorted(
                candidate
                for candidate in active_hash_paths.get(content_hash, set())
                if candidate not in current_by_path and candidate not in consumed_previous
            )
            if candidates:
                source = candidates[0]
                change["status"] = "renamed"
                change["previous_path"] = source
                consumed_previous[source] = path
            elif content_hash in historical_hashes and not active_hash_paths.get(content_hash):
                change["status"] = "reuploaded"
            else:
                # Identical content at another still-active path is a copy,
                # not a deletion/re-upload event.
                change["status"] = "new"

        changes.append(change)

    # Missing active paths are deleted.  Rename sources are tombstoned here as
    # well; previous_path points to their destination for traceability.
    for path, previous in previous_by_path.items():
        if path in current_by_path or previous.get("status") == "deleted":
            continue
        deleted = dict(previous)
        deleted.update(
            {
                "file_path": path,
                "status": "deleted",
                "previous_path": consumed_previous.get(path),
                "blob_sha": None,
            }
        )
        changes.append(deleted)

    return changes


def summarize_changes(changes: Iterable[dict[str, Any]]) -> dict[str, int]:
    """Count change states for scan logs and API responses."""
    summary = {name: 0 for name in ("new", "unchanged", "modified",
                                    "deleted", "renamed", "reuploaded")}
    for change in changes:
        status = str(change.get("status") or "")
        if status in summary:
            summary[status] += 1
    return summary
