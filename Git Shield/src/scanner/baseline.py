"""Baseline/allowlist management (detect-secrets style).

2026 best practice: Maintain a baseline file of known secrets so new commits
only generate findings for NEW secrets, not pre-existing ones. This enables
incremental adoption in legacy repositories.
"""
import hashlib
import json
import logging
import os
from pathlib import Path
from typing import Any

_logger = logging.getLogger("gitshield.scanner.baseline")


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
            entries = data.get("baseline", {})
            if not isinstance(entries, dict):
                raise ValueError("baseline payload is not a JSON object")
            self.entries = entries
        except Exception as exc:
            # H29 (2026-12-26 audit): a corrupt baseline used to reset to {}
            # SILENTLY - every legacy secret then re-fired as new (alert
            # flood) with zero signal. Quarantine the corrupt file for
            # recovery and warn loudly instead.
            _logger.error(
                "Baseline file %s is corrupt (%s) - quarantined as %s; "
                "starting empty. Review the quarantine before re-baselining "
                "to avoid an alert flood of pre-existing secrets.",
                self.path, exc, str(self.path) + ".corrupt")
            try:
                os.replace(self.path, Path(str(self.path) + ".corrupt"))
            except OSError:
                pass
            self.entries = {}

    def save(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps({"baseline": self.entries}, indent=2, ensure_ascii=False)
        # H29: atomic save - temp file + os.replace means a crash mid-write
        # can never leave a half-written (corrupt) baseline behind.
        tmp = Path(str(self.path) + ".tmp")
        tmp.write_text(payload, encoding="utf-8")
        os.replace(tmp, self.path)

    def is_baselined(self, fingerprint: str) -> bool:
        return fingerprint in self.entries

    def add(self, fingerprint: str, metadata: dict[str, Any]):
        self.entries[fingerprint] = metadata
        self.save()

    def remove(self, fingerprint: str):
        self.entries.pop(fingerprint, None)
        self.save()
