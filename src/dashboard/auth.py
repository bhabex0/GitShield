"""Dashboard authentication & RBAC.

2026 best practice: OAuth2 / OIDC (Okta, Azure AD Entra ID, Google, GitHub)
with role-based access control. IRM team members get analyst role; executives
get viewer role; service accounts get api role.

For demo/development, set DEMO_MODE=true to allow unauthenticated access.
"""
import os
from enum import Enum
from typing import Any

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials

security = HTTPBearer(auto_error=False)


class Role(str, Enum):
    VIEWER = "viewer"
    ANALYST = "analyst"
    ADMIN = "admin"
    API = "api"


# In-memory user store for MVP. Production: use a database + OIDC provider.
# Demo credentials (bearer token prefix maps to user):
#   Token "irm-analyst-token"  -> IRM Analyst (can triage findings)
#   Token "irm-viewer-token"   -> IRM Viewer (read-only)
#   Token "api-service-token"  -> API Service (read-only, API access)
USERS: dict[str, dict[str, Any]] = {
    "irm-analyst": {"role": Role.ANALYST, "name": "IRM Analyst"},
    "irm-viewer": {"role": Role.VIEWER, "name": "IRM Viewer"},
    "api-service": {"role": Role.API, "name": "API Service"},
}


def _demo_mode() -> bool:
    return os.getenv("DEMO_MODE", "false").lower() in ("true", "1", "yes")


def require_role(required: Role):
    def dependency(credentials: HTTPAuthorizationCredentials | None = Depends(security)):
        # Demo mode: allow unauthenticated access as viewer (no login needed)
        if _demo_mode():
            return {"id": "demo-viewer", "role": Role.VIEWER, "name": "Demo Viewer"}

        # MVP: accept any bearer token and map to a demo user by token prefix.
        # Production: validate JWT/OIDC token and extract roles.
        if credentials is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Authentication required",
            )
        token = credentials.credentials
        user = None
        for uid, info in USERS.items():
            if token.startswith(uid):
                user = {"id": uid, **info}
                break
        if user is None:
            # Fallback: treat unknown token as viewer (read-only)
            user = {"id": "anonymous", "role": Role.VIEWER, "name": "Anonymous"}

        role_hierarchy = {Role.VIEWER: 0, Role.ANALYST: 1, Role.ADMIN: 2, Role.API: 3}
        if role_hierarchy.get(user["role"], 0) < role_hierarchy.get(required, 0):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Role {required.value} required",
            )
        return user

    return dependency


require_viewer = require_role(Role.VIEWER)
require_analyst = require_role(Role.ANALYST)
require_admin = require_role(Role.ADMIN)