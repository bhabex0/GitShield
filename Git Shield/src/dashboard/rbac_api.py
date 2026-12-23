"""RBAC + feature management API.

Role separation:

* ``admin`` (IRM Administrator): can view users / roles / features and manage
  platform settings.  CANNOT create, modify, or delete user accounts.
* ``super_admin`` (IRM Super Administrator): full CRUD over every user account
  (create / edit / disable / purge / rotate token) plus feature master
  switches.

Everything the Super Admin can decide about access lives here:

* users (create / edit / disable / purge / rotate token)  -> require_super_admin
* roles and their default feature grants                    -> require_admin (read)
* per-user feature overrides (``allow`` / ``deny``)         -> require_super_admin
* master switches that turn a feature off for every non-admin account -> require_super_admin
* the product feature catalogue (``/api/features``)         -> require_admin (read)
"""
from __future__ import annotations

import json
import sqlite3
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request

from . import rbac
from .audit import write_audit
from .auth import require_admin, require_super_admin

try:
    from .gateway import ServiceRegistry
except Exception:  # pragma: no cover - gateway is optional
    ServiceRegistry = None  # type: ignore


def _service_keys() -> list[str]:
    if ServiceRegistry is None:
        return []
    try:
        return [service.key for service in ServiceRegistry().all()]
    except Exception:
        return []


def _audit(conn: sqlite3.Connection, actor: str, event_type: str, entity_id: str,
           details: dict[str, Any]) -> None:
    try:
        write_audit(conn, actor or "system", event_type, "rbac_user", entity_id, details)
    except sqlite3.Error:
        pass


def _public_user(user: dict[str, Any], service_keys: list[str]) -> dict[str, Any]:
    effective = rbac.effective_features(user, service_keys)
    return {
        **user,
        "effective_features": effective,
        "granted_features": sorted(key for key, value in effective.items() if value),
        "denied_features": sorted(key for key, value in effective.items() if not value),
    }


def register_rbac_api(app) -> None:
    """Register the RBAC / feature management routes."""

    @app.get("/api/rbac/users", tags=["rbac"])
    async def rbac_users(current_user: dict = Depends(require_admin)):
        service_keys = _service_keys()
        users = [_public_user(user, service_keys) for user in rbac.list_users()]
        return {
            "users": users,
            "data": users,
            "total": len(users),
            "roles": rbac.role_definitions(),
        }

    @app.post("/api/rbac/users", tags=["rbac"])
    async def rbac_create_user(payload: dict[str, Any],
                               current_user: dict = Depends(require_super_admin)):
        body = payload or {}
        username = str(body.get("username") or "").strip().lower()
        role = str(body.get("role") or "viewer").strip().lower()
        features = [str(item) for item in (body.get("features") or [])]
        restrictions = [str(item) for item in (body.get("restrictions") or [])]
        try:
            user, token = rbac.create_user(
                username=username,
                role=role,
                name=str(body.get("name") or ""),
                email=str(body.get("email") or ""),
                features=features,
                restrictions=restrictions,
                created_by=str(current_user.get("id") or "super-admin"),
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        except RuntimeError as exc:
            raise HTTPException(status_code=503, detail=str(exc))

        conn = rbac._connect()
        if conn is not None:
            try:
                _audit(conn, str(current_user.get("id") or "super-admin"),
                       "rbac_user_created", user["id"],
                       {"username": user["username"], "role": user["role"],
                        "features": user["features"], "restrictions": user["restrictions"]})
            finally:
                conn.close()

        return {
            "status": "created",
            "user": _public_user(user, _service_keys()),
            "token": token,
            "message": "User created. Copy the token now - it is not shown again.",
        }

    @app.patch("/api/rbac/users/{user_id}", tags=["rbac"])
    async def rbac_update_user(user_id: str, payload: dict[str, Any],
                               current_user: dict = Depends(require_super_admin)):
        body = payload or {}
        changes: dict[str, Any] = {}
        for field in ("name", "email", "role", "status", "features", "restrictions"):
            if field in body:
                changes[field] = body[field]
        try:
            user = rbac.update_user(user_id, changes)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        if user is None:
            raise HTTPException(status_code=404, detail="unknown user")
        conn = rbac._connect()
        if conn is not None:
            try:
                _audit(conn, str(current_user.get("id") or "super-admin"),
                       "rbac_user_updated", user["id"], changes)
            finally:
                conn.close()
        return {"status": "updated", "user": _public_user(user, _service_keys())}

    @app.delete("/api/rbac/users/{user_id}", tags=["rbac"])
    async def rbac_delete_user(user_id: str, payload: dict[str, Any] | None = None,
                               current_user: dict = Depends(require_super_admin)):
        body = payload or {}
        purge = bool(body.get("purge"))
        removed = rbac.delete_user(user_id, purge=purge)
        if not removed:
            raise HTTPException(status_code=404, detail="unknown user")
        conn = rbac._connect()
        if conn is not None:
            try:
                _audit(conn, str(current_user.get("id") or "super-admin"),
                       "rbac_user_purged" if purge else "rbac_user_disabled", user_id,
                       {"purge": purge})
            finally:
                conn.close()
        return {"status": "purged" if purge else "disabled", "user_id": user_id}

    @app.post("/api/rbac/users/{user_id}/token", tags=["rbac"])
    async def rbac_rotate_token(user_id: str,
                                current_user: dict = Depends(require_super_admin)):
        result = rbac.rotate_token(user_id)
        if result is None:
            raise HTTPException(status_code=404, detail="unknown user")
        user, token = result
        conn = rbac._connect()
        if conn is not None:
            try:
                _audit(conn, str(current_user.get("id") or "super-admin"),
                       "rbac_token_rotated", user["id"], {"username": user["username"]})
            finally:
                conn.close()
        return {
            "status": "rotated",
            "user": _public_user(user, _service_keys()),
            "token": token,
            "message": "New token issued. The previous token no longer works.",
        }

    @app.get("/api/rbac/roles", tags=["rbac"])
    async def rbac_roles(current_user: dict = Depends(require_admin)):
        users = rbac.list_users()
        definitions = rbac.role_definitions()
        for definition in definitions:
            definition["user_count"] = sum(
                1 for user in users
                if user["role"] == definition["key"] and user["status"] == "active"
            )
        return {"roles": definitions, "total": len(definitions)}

    @app.get("/api/rbac/features", tags=["rbac"])
    async def rbac_features(request: Request, current_user: dict = Depends(require_admin)):
        service_keys = _service_keys()
        catalogue = rbac.feature_catalogue(service_keys)
        disabled = rbac.global_disabled_features()
        effective = rbac.effective_features(current_user, service_keys)
        payload = {
            "features": [
                {**feature, "enabled": feature["key"] not in disabled}
                for feature in catalogue
            ],
            "categories": sorted({feature["category"] for feature in catalogue}),
            "disabled": sorted(disabled),
            "total": len(catalogue),
            "role": (getattr(current_user.get("role"), "value", None)
                     or str(current_user.get("role") or rbac.normalize_role(current_user.get("role")))),
            "effective": effective,
            "granted": sorted(key for key, value in effective.items() if value),
        }
        if rbac.is_admin_role(current_user.get("role")) or rbac.normalize_role(current_user.get("role")) == "admin":
            payload["users"] = [
                {
                    "id": user["id"],
                    "username": user["username"],
                    "role": user["role"],
                    "status": user["status"],
                    "features": user["features"],
                    "restrictions": user["restrictions"],
                }
                for user in rbac.list_users()
            ]
        return payload

    @app.post("/api/rbac/features", tags=["rbac"])
    async def rbac_update_feature(payload: dict[str, Any],
                                  current_user: dict = Depends(require_super_admin)):
        body = payload or {}
        key = str(body.get("key") or "").strip()
        if not key:
            raise HTTPException(status_code=400, detail="feature key is required")
        enabled = body.get("enabled")
        if enabled is None:
            raise HTTPException(status_code=400, detail="'enabled' is required")
        catalogue = {feature["key"] for feature in rbac.feature_catalogue(_service_keys())}
        if key not in catalogue:
            raise HTTPException(status_code=404, detail="unknown feature")
        disabled = rbac.set_global_feature(key, bool(enabled))
        conn = rbac._connect()
        if conn is not None:
            try:
                _audit(conn, str(current_user.get("id") or "super-admin"),
                       "rbac_feature_switch", key, {"enabled": bool(enabled)})
            finally:
                conn.close()
        return {
            "status": "updated",
            "key": key,
            "enabled": bool(enabled),
            "disabled": sorted(disabled),
            "note": "Master switches apply to every non-admin account.",
        }
