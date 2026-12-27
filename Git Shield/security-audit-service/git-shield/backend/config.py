"""Configuration defaults, env loading and coercion helpers."""
from __future__ import annotations

import copy
import os
from typing import Any


def _csv(value: str) -> list[str]:
    return [item.strip() for item in (value or "").split(",") if item.strip()]


def default_config() -> dict[str, Any]:
    return {
        "webhook_secret": os.getenv("WEBHOOK_SECRET", ""),
        "slack_webhook": os.getenv("SLACK_WEBHOOK", os.getenv("SLACK_WEBHOOK_URL", "")),
        "teams_webhook": os.getenv("TEAMS_WEBHOOK", os.getenv("TEAMS_WEBHOOK_URL", "")),
        "email_smtp": os.getenv("EMAIL_SMTP", os.getenv("SMTP_HOST", "")),
        "email_port": int(os.getenv("EMAIL_PORT", "587") or 587),
        "email_user": os.getenv("EMAIL_USER", os.getenv("SMTP_USERNAME", "")),
        "email_pass": os.getenv("EMAIL_PASS", os.getenv("SMTP_PASSWORD", "")),
        "email_to": _csv(os.getenv("EMAIL_TO", "")),
        "twilio_sid": os.getenv("TWILIO_SID", ""),
        "twilio_token": os.getenv("TWILIO_TOKEN", ""),
        "twilio_from": os.getenv("TWILIO_FROM", ""),
        "twilio_to": _csv(os.getenv("TWILIO_TO", "")),
        "ipinfo_token": os.getenv("IPINFO_TOKEN", ""),
        "allowlist": _csv(os.getenv("ALLOWLIST", "github-actions[bot],dependabot[bot],renovate[bot]")),
        "quiet_start": int(os.getenv("QUIET_START", "0") or 0),
        "quiet_end": int(os.getenv("QUIET_END", "7") or 7),
        "ai_autopilot": {
            "enabled": False,
            "confidence_threshold": 85,
            "allowed_actions": ["block_ip", "revoke_token", "notify_only"],
            "severity_threshold": "HIGH",
            "require_approval_above": "HIGH",
            "max_actions_per_hour": 10,
            "excluded_repos": [],
            "excluded_actors": [],
            "notification_on_action": True,
        },
    }


LIST_FIELDS = {"email_to", "twilio_to", "allowlist"}
INT_FIELDS = {"email_port", "quiet_start", "quiet_end"}
AI_LIST_FIELDS = {"allowed_actions", "excluded_repos", "excluded_actors"}
AI_INT_FIELDS = {"confidence_threshold", "max_actions_per_hour"}
AI_BOOL_FIELDS = {"enabled", "notification_on_action"}
AI_SEVERITY_FIELDS = {"severity_threshold", "require_approval_above"}
VALID_SEVERITIES = {"LOW", "MED", "HIGH", "CRIT"}


def _coerce_value(key: str, value: Any, list_fields: set[str], int_fields: set[str]) -> Any:
    if key in list_fields:
        if isinstance(value, str):
            return _csv(value)
        if isinstance(value, (list, tuple)):
            return [str(v).strip() for v in value if str(v).strip()]
        return []
    if key in int_fields:
        try:
            return int(value)
        except (TypeError, ValueError):
            return 0
    return value


def sanitize_config(config: dict[str, Any]) -> dict[str, Any]:
    """Clamp / coerce a full config dict to valid shapes."""
    base = default_config()
    base.update({k: v for k, v in config.items() if k in base and k != "ai_autopilot"})
    base["email_port"] = max(1, min(65535, int(base.get("email_port") or 587)))
    base["quiet_start"] = max(0, min(23, int(base.get("quiet_start") or 0)))
    base["quiet_end"] = max(0, min(23, int(base.get("quiet_end") or 7)))

    ai_in = config.get("ai_autopilot") if isinstance(config.get("ai_autopilot"), dict) else {}
    ai = copy.deepcopy(default_config()["ai_autopilot"])
    ai.update(ai_in)
    try:
        ai["confidence_threshold"] = max(50, min(100, int(ai.get("confidence_threshold") or 85)))
    except (TypeError, ValueError):
        ai["confidence_threshold"] = 85
    try:
        ai["max_actions_per_hour"] = max(1, min(100, int(ai.get("max_actions_per_hour") or 10)))
    except (TypeError, ValueError):
        ai["max_actions_per_hour"] = 10
    for key in AI_SEVERITY_FIELDS:
        if ai.get(key) not in VALID_SEVERITIES:
            ai[key] = "HIGH"
    base["ai_autopilot"] = ai
    return base


def apply_config_patch(current: dict[str, Any], patch: dict[str, Any]) -> dict[str, Any]:
    """Apply a (possibly flat-dotted, partial, string-typed) update to config."""
    merged = copy.deepcopy(current)
    for raw_key, value in (patch or {}).items():
        if raw_key.startswith("ai_autopilot."):
            sub = raw_key.split(".", 1)[1]
            merged.setdefault("ai_autopilot", {})[sub] = _coerce_value(sub, value, AI_LIST_FIELDS, AI_INT_FIELDS)
            continue
        if raw_key == "ai_autopilot" and isinstance(value, dict):
            merged.setdefault("ai_autopilot", {}).update(value)
            continue
        if raw_key in merged or raw_key in LIST_FIELDS or raw_key in INT_FIELDS:
            merged[raw_key] = _coerce_value(raw_key, value, LIST_FIELDS, INT_FIELDS)
    # Drop unknown keys, normalize everything
    cleaned = sanitize_config(merged)
    return cleaned
