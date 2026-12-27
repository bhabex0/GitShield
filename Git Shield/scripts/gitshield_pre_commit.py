#!/usr/bin/env python3
"""Offline GitShield pre-commit scan of content in Git's staging area."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
from typing import Any

import yaml


SCRIPT_ROOT = Path(__file__).resolve().parents[1]
if str(SCRIPT_ROOT) not in sys.path:
    sys.path.insert(0, str(SCRIPT_ROOT))

from src.scanner.ml_detector import MLSecretDetector  # noqa: E402
from src.scanner.push_protection import PreCommitHook  # noqa: E402


MAX_FILES = 500
MAX_FILE_BYTES = 512 * 1024
MAX_TOTAL_BYTES = 4 * 1024 * 1024
CONFIG_PATH = SCRIPT_ROOT / "src" / "config.example.yaml"


class HookError(RuntimeError):
    """A scan safety or Git index error that must block the commit."""


def _git(repo_root: Path, *args: str) -> bytes:
    try:
        completed = subprocess.run(
            ["git", *args],
            cwd=repo_root,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
    except OSError as exc:
        raise HookError(f"Unable to execute Git: {exc}") from exc
    if completed.returncode:
        detail = completed.stderr.decode("utf-8", errors="replace").strip()
        raise HookError(detail or f"git {args[0]} failed")
    return completed.stdout


def repository_root() -> Path:
    output = _git(Path.cwd(), "rev-parse", "--show-toplevel")
    return Path(output.decode("utf-8", errors="strict").strip())


def staged_file_paths(repo_root: Path) -> list[str]:
    output = _git(
        repo_root,
        "diff",
        "--cached",
        "--name-only",
        "--diff-filter=ACMR",
        "-z",
    )
    return [
        os.fsdecode(path)
        for path in output.split(b"\0")
        if path
    ]


def read_staged_files(repo_root: Path) -> list[dict[str, Any]]:
    """Read index blobs, never working-tree files, with fail-closed size limits."""
    paths = staged_file_paths(repo_root)
    if len(paths) > MAX_FILES:
        raise HookError(f"Too many staged files ({len(paths)}); limit is {MAX_FILES}")

    staged: list[dict[str, Any]] = []
    total_bytes = 0
    actual_total_bytes = 0
    for file_path in paths:
        blob = f":{file_path}"
        size_output = _git(repo_root, "cat-file", "-s", blob)
        try:
            size = int(size_output.strip())
        except ValueError as exc:
            raise HookError(f"Invalid staged blob size for {file_path!r}") from exc
        if size > MAX_FILE_BYTES:
            raise HookError(
                f"Staged file {file_path!r} is {size} bytes; "
                f"the per-file scan limit is {MAX_FILE_BYTES}"
            )
        total_bytes += size
        if total_bytes > MAX_TOTAL_BYTES:
            raise HookError(f"Staged content exceeds the {MAX_TOTAL_BYTES}-byte scan limit")

        content = _git(repo_root, "cat-file", "blob", blob)
        # Recheck after reading so an index change between Git calls cannot bypass limits.
        if len(content) > MAX_FILE_BYTES:
            raise HookError(f"Staged file {file_path!r} changed beyond the scan size limit")
        actual_total_bytes += len(content)
        if actual_total_bytes > MAX_TOTAL_BYTES:
            raise HookError(f"Read staged content exceeds the {MAX_TOTAL_BYTES}-byte scan limit")
        if b"\0" in content[:8192]:
            continue
        staged.append({
            "file_path": file_path,
            "content": content.decode("utf-8", errors="replace"),
        })
    return staged


def load_detection_config() -> tuple[list[dict[str, Any]], list[dict[str, Any]], float]:
    try:
        config = yaml.safe_load(CONFIG_PATH.read_text(encoding="utf-8")) or {}
        detection = config.get("detection", {})
        rules = detection.get("rules", [])
        allowlist = detection.get("allowlist", [])
        if not isinstance(rules, list) or not isinstance(allowlist, list):
            raise HookError("Detection rules and allowlist must be lists")
        threshold = float(detection.get("entropy_threshold", 3.5))
        return rules, allowlist, threshold
    except (OSError, ValueError, TypeError, yaml.YAMLError) as exc:
        raise HookError(f"Unable to load local detection configuration: {exc}") from exc


def main() -> int:
    try:
        repo_root = repository_root()
        staged_files = read_staged_files(repo_root)
        rules, allowlist, threshold = load_detection_config()
        detector = MLSecretDetector(entropy_threshold=threshold)
        result = PreCommitHook(detector, rules, allowlist).scan_staged_files(staged_files)
    except HookError as exc:
        print(f"GitShield pre-commit blocked the commit: {exc}", file=sys.stderr)
        return 2

    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 1 if result["blocked"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
