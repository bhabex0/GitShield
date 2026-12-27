"""Path based feature gate.

The Super Admin grants features per user.  Read endpoints are protected here
so a denied feature cannot be used through the API either - the UI only hides
the entry points, this middleware is the enforcement.

Rules:

* the ``admin`` role always passes (break-glass);
* an anonymous request keeps the demo behaviour (read-only viewer);
* a feature that is not granted for the path prefix answers ``403`` with the
  feature key that is missing.
"""
from __future__ import annotations

import re
from typing import Any, Callable, Optional

from fastapi import Request
from fastapi.responses import JSONResponse

from . import rbac
from .auth import resolve_token

# Longest prefix first: the first match wins.
PATH_FEATURES: list[tuple[str, str]] = [
    ("/api/compliance-report", "compliance.view"),
    ("/api/compliance", "compliance.view"),
    ("/api/supply-chain", "supplychain.view"),
    ("/api/llm-security", "llmsecurity.view"),
    ("/api/attack-paths", "attackpaths.view"),
    ("/api/graph", "attackpaths.view"),
    ("/api/aspm", "aspm.view"),
    ("/api/remediation", "remediation.view"),
    ("/api/enterprise", "enterprise.view"),
    ("/api/ha", "ha.view"),
    ("/api/dast", "dast.view"),
    ("/api/policy", "policy.view"),
    ("/api/policies", "policy.view"),
    ("/api/audit", "audit.view"),
    ("/api/findings", "findings.view"),
    ("/api/scans", "scans.view"),
    ("/api/scan", "scans.view"),
    ("/api/repositories", "repositories.view"),
    ("/api/repository", "repositories.view"),
    ("/api/monitored-users", "users.view"),
    ("/api/users", "users.view"),
    ("/api/settings", "settings.view"),
    ("/api/stats", "dashboard.view"),
    ("/api/metrics", "dashboard.view"),
    ("/api/dashboard", "dashboard.view"),
]

# Endpoints that are never feature gated (identity, control plane, health).
EXEMPT_PREFIXES = (
    "/api/auth",
    "/api/health",
    "/api/version",
    "/api/features",
    "/api/rbac",
    "/api/gateway",
    "/api/workspace",
    "/static",
    "/docs",
    "/openapi",
    "/super-admin",
)


def feature_for_path(path: str) -> Optional[str]:
    """Feature key that protects a request path (or ``None``)."""
    clean = (path or "").split("?")[0].rstrip("/") or "/"
    for prefix in EXEMPT_PREFIXES:
        if clean == prefix or clean.startswith(prefix + "/"):
            return None
    for prefix, feature in PATH_FEATURES:
        if clean == prefix or clean.startswith(prefix + "/"):
            return feature
    return None


def _token_from_request(request: Request) -> str:
    header = request.headers.get("authorization") or ""
    if header.lower().startswith("bearer "):
        return header[7:].strip()
    return ""


async def feature_gate_middleware(request: Request, call_next: Callable):
    """Reject API calls whose feature was not granted to the caller."""
    feature = feature_for_path(request.url.path)
    if feature:
        token = _token_from_request(request)
        user: Optional[dict[str, Any]] = None
        if token:
            try:
                user = resolve_token(token)
            except Exception:
                user = None
        if user is not None:
            try:
                allowed = rbac.has_feature(user, feature)
            except Exception:
                allowed = False
            if not allowed:
                return JSONResponse(
                    {
                        "detail": f"Feature '{feature}' is not granted to this account",
                        "feature": feature,
                    },
                    status_code=403,
                )
    return await call_next(request)
