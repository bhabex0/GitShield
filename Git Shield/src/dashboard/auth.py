"""Fail-closed bearer authentication and role-based authorization.

Development demo mode permits anonymous *read-only* access.  Mutating routes
still require an authenticated analyst/admin.  Production tokens come from the
registered-user database or explicit environment variables; no known demo token
is accepted automatically when ``DEMO_MODE=false``.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import sqlite3
from enum import Enum
from pathlib import Path
from typing import Any

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

security = HTTPBearer(auto_error=False)


class Role(str, Enum):
    VIEWER = "viewer"
    ANALYST = "analyst"
    ADMIN = "admin"
    SUPER_ADMIN = "super_admin"
    API = "api"


_DEMO_USERS = {
    "irm-analyst-token": {"id": "irm-analyst", "role": Role.ANALYST, "name": "IRM Analyst"},
    "irm-viewer-token": {"id": "irm-viewer", "role": Role.VIEWER, "name": "IRM Viewer"},
    "api-service-token": {"id": "api-service", "role": Role.API, "name": "API Service"},
    "irm-admin-token": {"id": "irm-admin", "role": Role.ADMIN, "name": "IRM Administrator"},
    "irm-super-admin-token": {"id": "irm-super-admin", "role": Role.SUPER_ADMIN, "name": "IRM Super Administrator"},
}


def _demo_mode() -> bool:
    return os.getenv("DEMO_MODE", "false").strip().lower() in {"true", "1", "yes"}


def _environment_users() -> dict[str, dict[str, Any]]:
    configured = {}
    for environment, user_id, role, name in (
        ("GITSHIELD_ANALYST_TOKEN", "irm-analyst", Role.ANALYST, "IRM Analyst"),
        ("GITSHIELD_VIEWER_TOKEN", "irm-viewer", Role.VIEWER, "IRM Viewer"),
        ("GITSHIELD_API_TOKEN", "api-service", Role.API, "API Service"),
        ("GITSHIELD_ADMIN_TOKEN", "irm-admin", Role.ADMIN, "IRM Administrator"),
    ):
        token = os.getenv(environment, "").strip()
        if token:
            configured[token] = {"id": user_id, "role": role, "name": name}
    if _demo_mode():
        for token, user in _DEMO_USERS.items():
            configured.setdefault(token, dict(user))
    # every identity carries explicit (possibly empty) grant lists so the
    # Super Admin can override the role defaults per user.
    for user in configured.values():
        user.setdefault("username", user["id"])
        user.setdefault("features", [])
        user.setdefault("restrictions", [])
        user.setdefault("source", "environment")
    return configured


def _find_environment_user(token: str) -> dict[str, Any] | None:
    # compare_digest avoids token-prefix matching and timing leaks through the
    # direct Python string comparison operation.
    for expected, user in _environment_users().items():
        if hmac.compare_digest(expected, token):
            return dict(user)
    return None


def _find_rbac_user(token: str) -> dict[str, Any] | None:
    """Look up a Super Admin managed RBAC user by its SHA-256 token digest."""
    try:
        from . import rbac
    except Exception:  # pragma: no cover - defensive
        return None
    user = rbac.user_by_token(token)
    if user is None:
        return None
    return {
        "id": user.get("username") or user.get("id"),
        "username": user.get("username") or user.get("id"),
        "name": user.get("name") or user.get("username"),
        "email": user.get("email") or "",
        "role": Role(normalize_rbac_role(user.get("role"))),
        "features": list(user.get("features") or []),
        "restrictions": list(user.get("restrictions") or []),
        "created_at": user.get("created_at"),
        "last_login": user.get("last_login"),
        "source": "rbac",
    }


def normalize_rbac_role(role: Any) -> str:
    """Canonical RBAC role name (kept here so auth does not import rbac eagerly)."""
    try:
        from . import rbac
        return rbac.normalize_role(role)
    except Exception:  # pragma: no cover - defensive
        value = str(getattr(role, "value", role) or "viewer").strip().lower()
        return value if value in {"viewer", "analyst", "admin", "super_admin", "api"} else "viewer"


def _find_registered_user(token: str) -> dict[str, Any] | None:
    """Look up a registered dashboard user by its SHA-256 token digest."""
    rbac_user = _find_rbac_user(token)
    if rbac_user is not None:
        return rbac_user
    db_url = os.getenv("DATABASE_URL", "sqlite:///./data/gitshield.db")
    if not db_url.startswith("sqlite:///"):
        return None
    db_path = Path(db_url[len("sqlite:///"):])
    if not db_path.is_absolute():
        db_path = Path(__file__).resolve().parent.parent.parent / db_path
    if not db_path.exists():
        return None

    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        row = conn.execute(
            "SELECT username, role FROM user_roles WHERE api_token = ? LIMIT 1",
            (token_hash,),
        ).fetchone()
    except sqlite3.Error:
        return None
    finally:
        conn.close()
    if row is None:
        return None
    try:
        role = Role(row["role"])
    except ValueError:
        return None
    return {"id": row["username"], "role": role, "name": row["username"]}


def resolve_token(token: str) -> dict[str, Any] | None:
    """Resolve a bearer token against environment users and registered users."""
    token = (token or "").strip()
    if not token:
        return None
    user = _find_environment_user(token)
    if user is None:
        user = _find_registered_user(token)
    if user is None:
        return None
    # Check token expiry against the issuance timestamp (created_at).
    # Legacy rows store naive timestamps; treat them as UTC. A TypeError from
    # naive-vs-aware comparison must never escape here - it used to 500 the
    # login route and silently bypass feature gating (review item C1).
    issued_at = user.get("created_at")
    if issued_at:
        try:
            from datetime import datetime, timezone, timedelta
            issued = datetime.fromisoformat(str(issued_at).replace("Z", "+00:00"))
            if issued.tzinfo is None:
                issued = issued.replace(tzinfo=timezone.utc)
            expiry = issued + timedelta(seconds=TOKEN_EXPIRY_SECONDS)
            if datetime.now(timezone.utc) > expiry:
                return None  # Token expired
        except (ValueError, AttributeError, TypeError):
            pass  # If we can't parse, don't expire
    return user


# API service identities are read-only, not superusers.
_ROLE_LEVEL = {Role.VIEWER: 0, Role.API: 0, Role.ANALYST: 1, Role.ADMIN: 2, Role.SUPER_ADMIN: 3}

# Token expiry window (seconds) measured from token issuance. Configurable so
# operators can tune rotation policy: 30 days balances security against
# operational reality (a 24h window would force daily rotation); tokens are
# rotated on demand via the Super Admin UI ("Rotate token").
TOKEN_EXPIRY_SECONDS = int(os.getenv("TOKEN_EXPIRY_SECONDS", str(30 * 24 * 60 * 60)))





def require_role(required: Role):
    def dependency(credentials: HTTPAuthorizationCredentials | None = Depends(security)):
        user = None
        if credentials is not None and credentials.credentials:
            # resolve_token() performs the same lookups as the direct helpers
            # but ALSO enforces token expiry. The old path skipped expiry
            # entirely, so "expired" tokens kept working on every route
            # (review item H3).
            user = resolve_token(credentials.credentials)
            if user is None:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Invalid bearer token",
                )
        elif _demo_mode():
            user = {"id": "demo-viewer", "role": Role.VIEWER, "name": "Demo Viewer"}
        else:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Authentication required",
            )

        if _ROLE_LEVEL[user["role"]] < _ROLE_LEVEL[required]:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Role {required.value} required",
            )
        return user

    return dependency


require_viewer = require_role(Role.VIEWER)
require_analyst = require_role(Role.ANALYST)
require_admin = require_role(Role.ADMIN)
require_super_admin = require_role(Role.SUPER_ADMIN)


def require_feature(feature_key: str):
    """Dependency that additionally requires a granted feature.

    The role check still applies (a viewer can never pass a feature check that
    only analysts have), but the Super Admin may grant a single feature to a
    user whose role does not include it by default.
    """

    def dependency(current_user: dict = Depends(require_viewer)):
        try:
            from . import rbac
            allowed = rbac.has_feature(current_user, feature_key)
        except Exception:  # pragma: no cover - defensive
            allowed = False
        if not allowed:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Feature '{feature_key}' is not granted to this account",
            )
        return current_user

    return dependency
