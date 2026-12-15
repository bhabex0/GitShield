"""Baseline/allowlist management (detect-secrets style).

2026 best practice: Maintain a baseline file of known secrets so new commits
only generate findings for NEW secrets, not pre-existing ones. This enables
incremental adoption in legacy repositories.
"""
import hashlib
import json
from pathlib import Path
from typing import Any


def fingerprint_finding(rule_id: str, file_path: str, line: int | None, secret_hash: str) -> str:
    """Create a stable fingerprint for a finding."""
    payload = json.dumps(
        {"rule_id": rule_id, "file_path": file_path, "line": line, "secret_hash": secret_hash},
        sort_keys=True,
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


class Baseline:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.entries: dict[str, dict[str, Any]] = {}
        if self.path.exists():
            self._load()

    def _load(self):
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            self.entries = data.get("baseline", {})
        except Exception:
            self.entries = {}

    def save(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(
            json.dumps({"baseline": self.entries}, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )

    def is_baselined(self, fingerprint: str) -> bool:
        return fingerprint in self.entries

    def add(self, fingerprint: str, metadata: dict[str, Any]):
        self.entries[fingerprint] = metadata
        self.save()

    def remove(self, fingerprint: str):
        self.entries.pop(fingerprint, None)
        self.save()
