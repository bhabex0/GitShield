"""Built-in detection rules shipped with GitShield.

Rules live in ``src/config.example.yaml`` so operators can version them
with the rest of the scanner configuration. This module is the stable
import path used by the dashboard, CLI, and tests.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

DEFAULT_CONFIG = Path(__file__).resolve().parents[1] / "config.example.yaml"


def builtin_rules(config_path: str | Path | None = None) -> list[dict[str, Any]]:
    """Load the versioned regex rule catalog."""
    path = Path(config_path) if config_path else DEFAULT_CONFIG
    if not path.exists():
        return []
    config = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    rules = config.get("detection", {}).get("rules", [])
    return [rule for rule in rules if isinstance(
        rule, dict) and rule.get("id") and rule.get("pattern")]
