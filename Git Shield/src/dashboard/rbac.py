"""Role and feature based access control for the Super Admin control plane.

The Super Admin is the only place where access is decided:

* **Roles** give a baseline (``viewer`` < ``analyst``/``editor`` < ``admin``,
  plus a read-only ``api`` service role).
* **Feature grants** are per user overrides.  A user may be granted a feature
  their role does not include (``allow``) or have one removed even though the
  role includes it (``deny``).
* **Master switches** turn a feature off for every non-admin account.

Everything is persisted locally: users live in the ``rbac_users`` table of the
GitShield SQLite database, master switches in ``data/feature_settings.json``.
Tokens are stored as SHA-256 digests, never in clear text.
"""
from __future__ import annotations

import hashlib
import json
import os
import secrets
import sqlite3
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Optional

BASE_DIR = Path(__file__).resolve().parent.parent.parent
DATA_DIR = Path(os.getenv("GITSHIELD_DATA_DIR") or (BASE_DIR / "data"))
FEATURE_SETTINGS_FILE = DATA_DIR / "feature_settings.json"

# --------------------------------------------------------------------------
# roles
# --------------------------------------------------------------------------

ROLE_ALIASES = {
    "editor": "analyst",
    "writer": "analyst",
    "operator": "analyst",
    "reader": "viewer",
    "readonly": "viewer",
    "read-only": "viewer",
    # Review item H4: the underscore variant was missing, so a raw
    # "super_admin" role fell through normalize_role() to "viewer" - the
    # privilege depended on which code path resolved it. All super-admin
    # spellings now canonicalize to "admin" (RBAC's four-role model);
    # ADMIN_ROLES/is_admin_role keep raw-value checks working too.
    "super_admin": "admin",
    "superadmin": "admin",
    "super-admin": "admin",
    "administrator": "admin",
    "service": "api",
    "api-service": "api",
}

ROLE_LEVELS = {"viewer": 0, "api": 0, "analyst": 1, "admin": 2}

# Raw role values that carry full administrative (break-glass) privileges.
# These are checked before normalizing to the four canonical RBAC roles so
# ``super_admin`` tokens are not mistaken for viewers by feature resolution.
ADMIN_ROLES = {"admin", "super_admin", "superadmin", "super-admin", "administrator"}


def is_admin_role(role: Any) -> bool:
    """True for admin and super-admin aliases (raw or canonical)."""
    if hasattr(role, "value"):
        role = role.value
    return str(role or "").strip().lower() in ADMIN_ROLES


ROLE_DEFINITIONS: list[dict[str, Any]] = [
    {
        "key": "viewer",
        "label": "Viewer",
        "level": 0,
        "description": "Read-only access to the dashboards, findings and reports.",
    },
    {
        "key": "analyst",
        "label": "Analyst / Editor",
        "level": 1,
        "description": "Everything a viewer can do, plus triage, scans, policy and user actions.",
        "aliases": ["editor"],
    },
    {
        "key": "admin",
        "label": "Admin",
        "level": 2,
        "description": "Full control: service registry, settings, HA actions and RBAC user management.",
    },
    {
        "key": "api",
        "label": "API Service",
        "level": 0,
        "description": "Machine identity for read-only automation.",
    },
]

# Roles that receive every read-only feature by default.
_READ_ROLES = ("viewer", "analyst", "admin", "api")


def normalize_role(role: Any) -> str:
    """Map a role value (including aliases such as ``editor``) to a canonical role."""
    if hasattr(role, "value"):
        role = role.value
    value = str(role or "viewer").strip().lower()
    value = ROLE_ALIASES.get(value, value)
    return value if value in ROLE_LEVELS else "viewer"


def role_definitions() -> list[dict[str, Any]]:
    """Role catalogue including the default feature grants of each role."""
    catalogue = feature_catalogue()
    result = []
    for definition in ROLE_DEFINITIONS:
        role = definition["key"]
        defaults = sorted(
            feature["key"] for feature in catalogue if role in feature["default_roles"]
        )
        result.append({**definition, "default_features": defaults})
    return result


# --------------------------------------------------------------------------
# feature catalogue
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class Feature:
    key: str
    label: str
    category: str
    description: str
    default_roles: tuple[str, ...] = _READ_ROLES
    service_key: str = ""


_VIEW_FEATURES: list[Feature] = [
    Feature("dashboard.view", "Overview dashboard", "Dashboards",
            "Summary cards, trends and recent activity."),
    Feature("findings.view", "Findings", "Dashboards",
            "Leak findings list, detail pages and triage history."),
    Feature("scans.view", "Scan history", "Dashboards",
            "Scan runs, durations, status and downloadable reports."),
    Feature("repositories.view", "Repositories", "Dashboards",
            "Monitored repositories, branches and clone URLs."),
    Feature("users.view", "Monitored users", "Dashboards",
            "Approved GitHub accounts that are monitored for leaks."),
    Feature("compliance.view", "Compliance", "Dashboards",
            "GDPR / SOC2 / HIPAA / PCI DSS posture and reports."),
    Feature("supplychain.view", "Supply chain", "Dashboards",
            "SBOM, dependency and container posture."),
    Feature("llmsecurity.view", "LLM security", "Dashboards",
            "Prompt-injection and model usage findings."),
    Feature("attackpaths.view", "Attack paths", "Dashboards",
            "Graph based attack path analysis."),
    Feature("aspm.view", "ASPM", "Dashboards",
            "Application security posture management."),
    Feature("remediation.view", "Remediation", "Dashboards",
            "Automated and manual remediation plans."),
    Feature("enterprise.view", "Enterprise", "Dashboards",
            "Enterprise overview, HA status and cluster details."),
    Feature("ha.view", "HA / DR", "Dashboards",
            "High availability health, replicas and backups."),
    Feature("dast.view", "DAST", "Dashboards",
            "Dynamic application security testing runs."),
    Feature("policy.view", "Policy engine", "Dashboards",
            "Policy inventory and evaluation results."),
    Feature("audit.view", "Audit trail", "Dashboards",
            "Immutable audit log of every sensitive action."),
    Feature("settings.view", "Settings", "Dashboards",
            "Detection, alerting and integration settings."),
]

_ACTION_FEATURES: list[Feature] = [
    Feature("findings.manage", "Triage & manage findings", "Actions",
            "Triage, escalate, remediate, bulk update and delete findings.",
            ("analyst",)),
    Feature("scans.manage", "Run & manage scans", "Actions",
            "Trigger, cancel, retry and delete scans and download scan reports.",
            ("analyst",)),
    Feature("repositories.manage", "Manage repositories", "Actions",
            "Start repository scans and remove repositories from the inventory.",
            ("analyst",)),
    Feature("users.manage", "Manage monitored users", "Actions",
            "Invite, update and offboard monitored GitHub accounts.",
            ("analyst",)),
    Feature("policy.manage", "Manage policies", "Actions",
            "Create, evaluate and delete policy rules.",
            ("analyst",)),
    Feature("compliance.manage", "Assess compliance controls", "Actions",
            "Assess individual controls and whole compliance frameworks.",
            ("analyst",)),
    Feature("compliance.export", "Export compliance evidence", "Actions",
            "Download compliance reports and evidence bundles.",
            ("analyst",)),
    Feature("supplychain.manage", "Run supply-chain actions", "Actions",
            "Start supply-chain scans and remove supply-chain policies.",
            ("analyst",)),
    Feature("llmsecurity.manage", "Run LLM security actions", "Actions",
            "Start LLM scans and rescan stored interactions.",
            ("analyst",)),
    Feature("attackpaths.manage", "Run attack-path analysis", "Actions",
            "Compute attack paths for entry points and crown jewels.",
            ("analyst",)),
    Feature("aspm.manage", "Run ASPM actions", "Actions",
            "Trigger application security scans.",
            ("analyst",)),
    Feature("remediation.manage", "Execute remediation", "Actions",
            "Execute, approve, retry and roll back remediation plans.",
            ("analyst",)),
    Feature("dast.manage", "Run DAST scans", "Actions",
            "Start and stop dynamic application security tests.",
            ("analyst",)),
    Feature("settings.manage", "Change settings", "Actions",
            "Save alerting, detection and compliance settings.",
            ("analyst",)),
    Feature("ha.manage", "HA / DR actions", "Actions",
            "Replica sync, failover and backup runs.",
            ("admin",)),
    Feature("gateway.configure", "Configure gateway services", "Control plane",
            "Change ports, subdomains and enabled services.",
            ("admin",)),
    Feature("rbac.manage", "Manage RBAC users", "Control plane",
            "Create users, assign roles and grant or deny features.",
            ("admin",)),
]


def service_feature_key(service_key: str) -> str:
    return f"service:{str(service_key or '').strip().lower()}"


def _service_features(service_keys: Iterable[str]) -> list[Feature]:
    features = []
    for key in service_keys:
        clean = str(key or "").strip().lower()
        if not clean:
            continue
        features.append(Feature(
            service_feature_key(clean),
            f"Dashboard access: {clean}",
            "Dashboards",
            f"Open and use the '{clean}' dashboard through the gateway.",
            _READ_ROLES,
            service_key=clean,
        ))
    return features


def feature_catalogue(service_keys: Iterable[str] = ()) -> list[dict[str, Any]]:
    """Full feature catalogue (static features + one entry per gateway service)."""
    features = list(_VIEW_FEATURES) + list(_ACTION_FEATURES) + _service_features(service_keys)
    return [
        {
            "key": feature.key,
            "label": feature.label,
            "category": feature.category,
            "description": feature.description,
            "default_roles": list(feature.default_roles),
            "service_key": feature.service_key,
        }
        for feature in features
    ]


# --------------------------------------------------------------------------
# master switches
# --------------------------------------------------------------------------


def _read_feature_settings() -> dict[str, Any]:
    if not FEATURE_SETTINGS_FILE.exists():
        return {"disabled": []}
    try:
        raw = json.loads(FEATURE_SETTINGS_FILE.read_text(encoding="utf-8"))
    except Exception:
        return {"disabled": []}
    if not isinstance(raw, dict):
        return {"disabled": []}
    disabled = raw.get("disabled")
    return {"disabled": [str(item) for item in disabled] if isinstance(disabled, list) else []}


def global_disabled_features() -> set[str]:
    """Features switched off for every non-admin account."""
    return set(_read_feature_settings().get("disabled") or [])


def set_global_feature(feature_key: str, enabled: bool) -> set[str]:
    """Enable or disable a feature for every non-admin account."""
    key = str(feature_key or "").strip()
    if not key:
        raise ValueError("feature key is required")
    settings = _read_feature_settings()
    disabled = set(settings.get("disabled") or [])
    if enabled:
        disabled.discard(key)
    else:
        disabled.add(key)
    try:
        FEATURE_SETTINGS_FILE.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "disabled": sorted(disabled),
            "updated_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
            "note": "Master switches apply to every non-admin account. Admins keep access.",
        }
        tmp = FEATURE_SETTINGS_FILE.with_suffix(".tmp")
        tmp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        tmp.replace(FEATURE_SETTINGS_FILE)
    except Exception:
        pass
    return disabled


# --------------------------------------------------------------------------
# permission resolution
# --------------------------------------------------------------------------


def effective_features(user: Optional[dict[str, Any]],
                       service_keys: Iterable[str] = ()) -> dict[str, bool]:
    """Resolve the effective feature map for a user.

    Admins keep every feature (break-glass).  For every other role the role
    defaults are combined with the per-user ``allow``/``deny`` overrides and
    finally with the master switches.
    """
    catalogue = feature_catalogue(service_keys)
    raw_role = (user or {}).get("role")
    role = normalize_role(raw_role)
    grants = set((user or {}).get("features") or [])
    denies = set((user or {}).get("restrictions") or [])
    disabled = global_disabled_features()

    resolved: dict[str, bool] = {}
    for feature in catalogue:
        key = feature["key"]
        if is_admin_role(raw_role) or role == "admin":
            resolved[key] = True
            continue
        allowed = role in feature["default_roles"] or key in grants
        if key in denies:
            allowed = False
        if key in disabled:
            allowed = False
        resolved[key] = allowed
    return resolved


def has_feature(user: Optional[dict[str, Any]], feature_key: str) -> bool:
    """True when the user may use ``feature_key`` right now."""
    if not user:
        return False
    role = normalize_role(user.get("role"))
    if is_admin_role(user.get("role")) or role == "admin":
        return True
    key = str(feature_key or "").strip()
    if not key:
        return False
    if key in global_disabled_features():
        return False
    if key.startswith("service:"):
        # dashboard access features are created per registered gateway service
        allowed_by_role = role in _READ_ROLES
    else:
        catalogue = {feature["key"]: feature for feature in feature_catalogue()}
        feature = catalogue.get(key)
        if feature is None:
            return False
        allowed_by_role = role in feature["default_roles"]
    allowed = allowed_by_role or key in set(user.get("features") or [])
    if key in set(user.get("restrictions") or []):
        allowed = False
    return allowed


def service_access_allowed(user: Optional[dict[str, Any]], service_key: str) -> bool:
    """Gate a gateway dashboard by its ``service:<key>`` feature."""
    if not user:
        return True  # anonymous / unknown token keeps the public dashboard behaviour
    return has_feature(user, service_feature_key(service_key))


# --------------------------------------------------------------------------
# persistence
# --------------------------------------------------------------------------


def _db_path() -> Optional[Path]:
    db_url = os.getenv("DATABASE_URL", "sqlite:///./data/gitshield.db")
    if not db_url.startswith("sqlite:///"):
        return None
    db_path = Path(db_url[len("sqlite:///"):])
    if not db_path.is_absolute():
        db_path = BASE_DIR / db_path
    return db_path


def _connect() -> Optional[sqlite3.Connection]:
    db_path = _db_path()
    if db_path is None:
        return None
    try:
        db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(db_path))
        conn.row_factory = sqlite3.Row
        return conn
    except sqlite3.Error:
        return None


def ensure_schema(conn: sqlite3.Connection) -> None:
    conn.execute(
        """CREATE TABLE IF NOT EXISTS rbac_users (
               id TEXT PRIMARY KEY,
               username TEXT NOT NULL UNIQUE,
               name TEXT,
               email TEXT,
               role TEXT NOT NULL DEFAULT 'viewer',
               features_json TEXT NOT NULL DEFAULT '[]',
               restrictions_json TEXT NOT NULL DEFAULT '[]',
               status TEXT NOT NULL DEFAULT 'active',
               token_hash TEXT UNIQUE,
               created_at TEXT,
               updated_at TEXT,
               last_login TEXT,
               created_by TEXT
           )"""
    )


def _now() -> str:
    # Timezone-aware UTC on purpose: auth.resolve_token() and the feature gate
    # compare these timestamps against datetime.now(timezone.utc). The old
    # naive value raised TypeError inside those comparisons (not caught by
    # their ValueError/AttributeError handlers), silently disabling login
    # expiry checks, per-user feature gating and gateway service access
    # (code review item C1).
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S+00:00")


def _row_to_user(row: sqlite3.Row) -> dict[str, Any]:
    def _list(value: Any) -> list[str]:
        try:
            parsed = json.loads(value or "[]")
        except Exception:
            parsed = []
        return [str(item) for item in parsed] if isinstance(parsed, list) else []

    role = normalize_role(row["role"])
    return {
        "id": row["id"],
        "username": row["username"],
        "name": row["name"] or row["username"],
        "email": row["email"] or "",
        "role": role,
        "role_label": next(
            (definition["label"] for definition in ROLE_DEFINITIONS if definition["key"] == role),
            role,
        ),
        "features": _list(row["features_json"]),
        "restrictions": _list(row["restrictions_json"]),
        "status": row["status"] or "active",
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
        "last_login": row["last_login"],
        "created_by": row["created_by"] or "",
        "source": "rbac",
        "has_token": bool(row["token_hash"]),
    }


def list_users() -> list[dict[str, Any]]:
    """All RBAC users plus the legacy registered users (read-only view)."""
    conn = _connect()
    if conn is None:
        return []
    try:
        ensure_schema(conn)
        rows = conn.execute("SELECT * FROM rbac_users ORDER BY username").fetchall()
        users = [_row_to_user(row) for row in rows]
        known = {user["username"] for user in users}
        try:
            legacy = conn.execute(
                "SELECT username, role, created_at, updated_at FROM user_roles ORDER BY username"
            ).fetchall()
        except sqlite3.Error:
            legacy = []
        for row in legacy:
            username = str(row["username"])
            if username in known:
                continue
            role = normalize_role(row["role"])
            users.append({
                "id": username,
                "username": username,
                "name": username,
                "email": "",
                "role": role,
                "role_label": next(
                    (definition["label"] for definition in ROLE_DEFINITIONS if definition["key"] == role),
                    role,
                ),
                "features": [],
                "restrictions": [],
                "status": "active",
                "created_at": row["created_at"],
                "updated_at": row["updated_at"],
                "last_login": None,
                "created_by": "",
                "source": "legacy",
                "has_token": True,
            })
        return users
    except sqlite3.Error:
        return []
    finally:
        conn.close()


def get_user(user_id: str) -> Optional[dict[str, Any]]:
    target = str(user_id or "").strip().lower()
    for user in list_users():
        if user["id"].lower() == target or user["username"].lower() == target:
            return user
    return None


def create_user(username: str, role: str = "viewer", name: str = "", email: str = "",
                features: Iterable[str] = (), restrictions: Iterable[str] = (),
                created_by: str = "") -> tuple[dict[str, Any], str]:
    """Create an RBAC user and return ``(user, token)`` - the token is shown once."""
    clean_username = str(username or "").strip().lower()
    if len(clean_username) < 3 or len(clean_username) > 64:
        raise ValueError("Username must be 3-64 characters")
    if not clean_username.replace("-", "").replace("_", "").replace(".", "").isalnum():
        raise ValueError("Username may only contain letters, numbers, dots, dashes and underscores")
    canonical_role = normalize_role(role)
    if canonical_role not in ROLE_LEVELS:
        raise ValueError("Unknown role")

    prefix = {"viewer": "irm-viewer", "analyst": "irm-analyst", "admin": "irm-admin", "api": "irm-api"}[canonical_role]
    token = f"{prefix}-{secrets.token_hex(16)}"
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()

    conn = _connect()
    if conn is None:
        raise RuntimeError("RBAC storage is unavailable (no SQLite database configured)")
    try:
        ensure_schema(conn)
        now = _now()
        conn.execute(
            """INSERT INTO rbac_users
                   (id, username, name, email, role, features_json, restrictions_json,
                    status, token_hash, created_at, updated_at, created_by)
               VALUES (?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, ?, ?)""",
            (
                clean_username,
                clean_username,
                str(name or clean_username)[:120],
                str(email or "")[:200],
                canonical_role,
                json.dumps(sorted({str(item) for item in features})),
                json.dumps(sorted({str(item) for item in restrictions})),
                token_hash,
                now,
                now,
                str(created_by or "")[:120],
            ),
        )
        conn.commit()
    except sqlite3.IntegrityError as exc:
        raise ValueError("Username already exists") from exc
    finally:
        conn.close()

    user = get_user(clean_username)
    if user is None:
        raise RuntimeError("User was created but could not be read back")
    return user, token


def update_user(user_id: str, changes: dict[str, Any]) -> Optional[dict[str, Any]]:
    """Update role, name, email, feature grants, restrictions or status."""
    target = str(user_id or "").strip()
    if not target:
        return None
    conn = _connect()
    if conn is None:
        return None
    try:
        ensure_schema(conn)
        row = conn.execute(
            "SELECT * FROM rbac_users WHERE id = ? OR username = ? LIMIT 1",
            (target, target.lower()),
        ).fetchone()
        if row is None:
            return None
        current = _row_to_user(row)
        updates: dict[str, Any] = {}
        if "role" in changes and changes["role"] is not None:
            role = normalize_role(changes["role"])
            if role not in ROLE_LEVELS:
                raise ValueError("Unknown role")
            updates["role"] = role
        if "name" in changes and changes["name"] is not None:
            updates["name"] = str(changes["name"])[:120]
        if "email" in changes and changes["email"] is not None:
            updates["email"] = str(changes["email"])[:200]
        if "features" in changes and changes["features"] is not None:
            updates["features_json"] = json.dumps(sorted({str(item) for item in changes["features"]}))
        if "restrictions" in changes and changes["restrictions"] is not None:
            updates["restrictions_json"] = json.dumps(sorted({str(item) for item in changes["restrictions"]}))
        if "status" in changes and changes["status"] is not None:
            status = str(changes["status"]).strip().lower()
            if status not in {"active", "disabled"}:
                raise ValueError("status must be active or disabled")
            updates["status"] = status
        if not updates:
            return current
        assignments = ", ".join(f"{column} = ?" for column in updates)
        values = list(updates.values()) + [_now(), current["id"]]
        conn.execute(f"UPDATE rbac_users SET {assignments}, updated_at = ? WHERE id = ?", values)
        conn.commit()
    finally:
        conn.close()
    return get_user(current["id"])


def delete_user(user_id: str, purge: bool = False) -> bool:
    """Disable a user (default) or purge the record entirely."""
    target = str(user_id or "").strip()
    conn = _connect()
    if conn is None:
        return False
    try:
        ensure_schema(conn)
        row = conn.execute(
            "SELECT id FROM rbac_users WHERE id = ? OR username = ? LIMIT 1",
            (target, target.lower()),
        ).fetchone()
        if row is None:
            return False
        if purge:
            conn.execute("DELETE FROM rbac_users WHERE id = ?", (row["id"],))
        else:
            conn.execute(
                "UPDATE rbac_users SET status = 'disabled', token_hash = NULL, updated_at = ? WHERE id = ?",
                (_now(), row["id"]),
            )
        conn.commit()
        return True
    finally:
        conn.close()


def rotate_token(user_id: str) -> Optional[tuple[dict[str, Any], str]]:
    """Issue a fresh token for a user (the old one stops working)."""
    target = str(user_id or "").strip()
    conn = _connect()
    if conn is None:
        return None
    try:
        ensure_schema(conn)
        row = conn.execute(
            "SELECT * FROM rbac_users WHERE id = ? OR username = ? LIMIT 1",
            (target, target.lower()),
        ).fetchone()
        if row is None:
            return None
        user = _row_to_user(row)
        prefix = {"viewer": "irm-viewer", "analyst": "irm-analyst", "admin": "irm-admin", "api": "irm-api"}[user["role"]]
        token = f"{prefix}-{secrets.token_hex(16)}"
        token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
        conn.execute(
            "UPDATE rbac_users SET token_hash = ?, updated_at = ? WHERE id = ?",
            (token_hash, _now(), user["id"]),
        )
        conn.commit()
    finally:
        conn.close()
    refreshed = get_user(user["id"])
    return (refreshed, token) if refreshed else None


def user_by_token(token: str) -> Optional[dict[str, Any]]:
    """Resolve a bearer token to an RBAC user (digest lookup only)."""
    clean = str(token or "").strip()
    if not clean:
        return None
    token_hash = hashlib.sha256(clean.encode("utf-8")).hexdigest()
    conn = _connect()
    if conn is None:
        return None
    try:
        ensure_schema(conn)
        row = conn.execute(
            "SELECT * FROM rbac_users WHERE token_hash = ? AND status = 'active' LIMIT 1",
            (token_hash,),
        ).fetchone()
    except sqlite3.Error:
        return None
    finally:
        conn.close()
    if row is None:
        return None
    return _row_to_user(row)


def record_login(user_id: str) -> None:
    conn = _connect()
    if conn is None:
        return
    try:
        ensure_schema(conn)
        conn.execute(
            "UPDATE rbac_users SET last_login = ? WHERE id = ? OR username = ?",
            (_now(), user_id, str(user_id).lower()),
        )
        conn.commit()
    except sqlite3.Error:
        pass
    finally:
        conn.close()
