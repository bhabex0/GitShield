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
    API = "api"


_DEMO_USERS = {
    "irm-analyst-token": {"id": "irm-analyst", "role": Role.ANALYST, "name": "IRM Analyst"},
    "irm-viewer-token": {"id": "irm-viewer", "role": Role.VIEWER, "name": "IRM Viewer"},
    "api-service-token": {"id": "api-service", "role": Role.API, "name": "API Service"},
    "irm-admin-token": {"id": "irm-admin", "role": Role.ADMIN, "name": "IRM Administrator"},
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
    return configured


def _find_environment_user(token: str) -> dict[str, Any] | None:
    # compare_digest avoids token-prefix matching and timing leaks through the
    # direct Python string comparison operation.
    for expected, user in _environment_users().items():
        if hmac.compare_digest(expected, token):
            return dict(user)
    return None


def _find_registered_user(token: str) -> dict[str, Any] | None:
    """Look up a registered dashboard user by its SHA-256 token digest."""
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


# API service identities are read-only, not superusers.
_ROLE_LEVEL = {Role.VIEWER: 0, Role.API: 0, Role.ANALYST: 1, Role.ADMIN: 2}


def require_role(required: Role):
    def dependency(credentials: HTTPAuthorizationCredentials | None = Depends(security)):
        user = None
        if credentials is not None and credentials.credentials:
            user = _find_environment_user(credentials.credentials)
            if user is None:
                user = _find_registered_user(credentials.credentials)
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
