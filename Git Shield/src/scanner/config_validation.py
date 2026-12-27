import re
from typing import Any


class ConfigError(ValueError):
    pass


def validate_config(config: dict[str, Any]) -> list[str]:
    """Validate config structure. Returns list of warning messages (non-fatal)."""
    warnings: list[str] = []

    monitoring = config.get("monitoring", {})
    users = monitoring.get("users", [])
    if not users:
        warnings.append("No monitoring users configured.")

    for i, user in enumerate(users):
        if not user.get("github_username"):
            raise ConfigError(f"monitoring.users[{i}] missing github_username")
        if not user.get("company_user_id"):
            warnings.append(f"monitoring.users[{i}] missing company_user_id")
        if not user.get("email"):
            warnings.append(f"monitoring.users[{i}] missing email")

    detection = config.get("detection", {})
    rules = detection.get("rules", [])
    for i, rule in enumerate(rules):
        if not rule.get("id"):
            raise ConfigError(f"detection.rules[{i}] missing id")
        if not rule.get("pattern"):
            raise ConfigError(f"detection.rules[{i}] missing pattern")
        try:
            re.compile(rule["pattern"], re.IGNORECASE | re.MULTILINE)
        except re.error as e:
            raise ConfigError(f"detection.rules[{i}] pattern '{rule['pattern']}' is invalid: {e}")
        if rule.get("severity") not in ("low", "medium", "high", "critical"):
            warnings.append(f"detection.rules[{i}] severity '{rule.get('severity')}' not standard")

    alerting = config.get("alerting", {})
    if alerting.get("enabled"):
        channels = alerting.get("channels", {})
        enabled_channels = [k for k, v in channels.items() if v.get("enabled")]
        if not enabled_channels:
            warnings.append("Alerting enabled but no channels configured")

    return warnings
