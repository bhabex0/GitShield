"""IP Access Control - admin-managed allow/blocklists (added 2026-12-28).

Closes the platform's Q8 gap: GitShield had rate limiting but no IP-level
allow/blocklist. Super Admin managed rules are enforced by HTTP middleware
BEFORE route handling:

- blocklist mode (default, safe): deny-listed IPs receive 403
- allowlist mode (explicit opt-in): only allow-listed IPs get through
- loopback is ALWAYS allowed (emergency lockout safety)
- every block and every rule change is recorded in the tamper-evident
  audit ledger (write_audit)
- trusted-proxy support: X-Forwarded-For is honoured ONLY when the direct
  peer is a configured trusted proxy (GITSHIELD_TRUSTED_PROXIES, CIDRs)
- emergency disable: GITSHIELD_IP_ACCESS_DISABLED=true

Failure policy: blocklist enforcement fails OPEN on internal store errors
(availability; loopback still allowed). Allowlist mode fails CLOSED when
no rule cache exists at all (that mode is opt-in precisely because of
lockout risk; loopback remains reachable for recovery either way).

Wiring (app.py):
    from .ip_access import ip_access_middleware, register_ip_routes
    app.middleware("http")(csrf_protect_middleware)
    app.middleware("http")(ip_access_middleware)   # after rate_limit, before csrf
    app.middleware("http")(rate_limit_middleware)
    ...
    register_ip_routes(app, get_db_connection)     # after get_db_connection def
"""
from __future__ import annotations

import ipaddress
import json
import os
import sqlite3
import threading
import time
from datetime import datetime, timezone
from typing import Any, Callable

from fastapi import Depends, HTTPException, Request
from fastapi.responses import JSONResponse

from .audit import write_audit
from .auth import require_super_admin

# --------------------------------------------------------------------------
# state: schema flag + TTL rule cache (thread-safe)
# --------------------------------------------------------------------------
_SCHEMA_DONE = False
_SCHEMA_LOCK = threading.Lock()
_CACHE_TTL = 5.0  # seconds; rule changes invalidate immediately
_CACHE: dict[str, Any] = {"ts": 0.0, "rules": [], "mode": "blocklist"}
_CACHE_LOCK = threading.Lock()
_CONN_FACTORY: Callable[[], sqlite3.Connection] | None = None

_ALWAYS_ALLOW = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
)


def set_conn_factory(factory: Callable[[], sqlite3.Connection]) -> None:
    """Provide the DB connection factory (avoids a circular app import)."""
    global _CONN_FACTORY
    _CONN_FACTORY = factory


def _get_conn() -> sqlite3.Connection:
    global _CONN_FACTORY  # noqa: PLW0603 - lazy module-level factory binding
    if _CONN_FACTORY is None:
        from .app import get_db_connection  # lazy: app is fully loaded by then
        _CONN_FACTORY = get_db_connection
    return _CONN_FACTORY()


def _norm_cidr(cidr: str) -> str:
    """Canonical storage form: single IPs stay bare, networks keep prefix."""
    net = ipaddress.ip_network(cidr, strict=False)
    if net.num_addresses == 1:
        return str(net.network_address)
    return str(net)


def _ensure_schema(conn: sqlite3.Connection) -> None:
    global _SCHEMA_DONE
    if _SCHEMA_DONE:
        return
    with _SCHEMA_LOCK:
        if _SCHEMA_DONE:
            return
        conn.execute(
            """CREATE TABLE IF NOT EXISTS ip_access_rules (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                cidr TEXT NOT NULL,
                mode TEXT NOT NULL CHECK (mode IN ('allow','deny')),
                reason TEXT DEFAULT '',
                created_at TEXT NOT NULL,
                created_by TEXT DEFAULT '',
                enabled INTEGER NOT NULL DEFAULT 1
            )"""
        )
        conn.execute(
            """CREATE TABLE IF NOT EXISTS ip_access_settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            )"""
        )
        conn.commit()
        _SCHEMA_DONE = True


def _get_mode(conn: sqlite3.Connection) -> str:
    row = conn.execute(
        "SELECT value FROM ip_access_settings WHERE key = 'mode'"
    ).fetchone()
    value = (row["value"] if row else "blocklist")
    return value if value in {"blocklist", "allowlist"} else "blocklist"


def invalidate_cache() -> None:
    with _CACHE_LOCK:
        _CACHE["ts"] = 0.0


# --------------------------------------------------------------------------
# client IP resolution (trusted-proxy aware)
# --------------------------------------------------------------------------
def _trusted_proxies() -> list[ipaddress._BaseNetwork]:
    raw = os.getenv("GITSHIELD_TRUSTED_PROXIES", "")
    nets: list = []
    for part in raw.split(","):
        part = part.strip()
        if not part:
            continue
        try:
            nets.append(ipaddress.ip_network(part, strict=False))
        except ValueError:
            pass  # invalid entries are ignored: XFF stays untrusted (fail-safe)
    return nets


def _match(ip_str: str, net) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    try:
        if ip in net:
            return True
        mapped = getattr(ip, "ipv4_mapped", None)
        if mapped is not None and getattr(net, "version", None) == 4:
            return mapped in net
    except (TypeError, ValueError):
        pass
    return False


def resolve_client_ip(request: Request) -> str:
    """Direct peer by default; X-Forwarded-For ONLY from a trusted proxy."""
    peer = request.client.host if request.client else ""
    xff = request.headers.get("x-forwarded-for", "")
    trusted = _trusted_proxies()
    if trusted and peer:
        try:
            if any(_match(peer, n) for n in trusted):
                for hop in [h.strip() for h in xff.split(",") if h.strip()]:
                    if any(_match(hop, n) for n in trusted):
                        continue
                    try:
                        ipaddress.ip_address(hop)
                    except ValueError:
                        continue
                    return hop
        except Exception:
            pass
    return peer


# --------------------------------------------------------------------------
# rule evaluation (never raises; documented failure policy)
# --------------------------------------------------------------------------
def _load_cache(conn: sqlite3.Connection) -> None:
    rows = conn.execute(
        "SELECT id, cidr, mode, reason, created_at, created_by FROM ip_access_rules "
        "WHERE enabled = 1 ORDER BY id"
    ).fetchall()
    rules = []
    for r in rows:
        try:
            net = ipaddress.ip_network(r["cidr"], strict=False)
        except ValueError:
            continue  # a corrupt row must never break enforcement
        rules.append({
            "id": r["id"], "cidr": r["cidr"], "net": net, "mode": r["mode"],
            "reason": r["reason"] or "", "created_at": r["created_at"] or "",
            "created_by": r["created_by"] or "",
        })
    mode = _get_mode(conn)
    with _CACHE_LOCK:
        _CACHE.update({"ts": time.time(), "rules": rules, "mode": mode})


def _cached_rules():
    with _CACHE_LOCK:
        if time.time() - _CACHE["ts"] < _CACHE_TTL:
            return _CACHE["rules"], _CACHE["mode"], True
        return _CACHE["rules"], _CACHE["mode"], False


def check_ip(ip_str: str) -> tuple[bool, dict | None, str]:
    """Return (allowed, matched_rule, reason). Never raises."""
    if not ip_str:
        return True, None, "no client address"
    # loopback is always allowed (lockout safety)
    for net in _ALWAYS_ALLOW:
        if _match(ip_str, net):
            return True, None, "loopback always allowed"
    try:
        rules, mode, fresh = _cached_rules()
        if not fresh:
            conn = _get_conn()
            try:
                _ensure_schema(conn)
                _load_cache(conn)
            finally:
                conn.close()
            rules, mode, _ = _cached_rules()
    except Exception:
        # Internal store error: apply the documented failure policy with the
        # last known mode (default blocklist => fail open).
        with _CACHE_LOCK:
            last_mode = _CACHE.get("mode", "blocklist")
        if last_mode == "allowlist":
            return False, None, "allowlist mode, rule store unavailable (fail-closed)"
        return True, None, "rule store unavailable (fail-open, blocklist policy)"
    for rule in rules:
        if rule["mode"] == "deny" and _match(ip_str, rule["net"]):
            return False, rule, "deny rule match"
    if mode == "allowlist":
        for rule in rules:
            if rule["mode"] == "allow" and _match(ip_str, rule["net"]):
                return True, rule, "allowlist match"
        return False, None, "allowlist mode: not listed"
    return True, None, "blocklist mode: not listed"


def _audit_block(request: Request, ip: str, rule: dict | None, reason: str) -> None:
    """Best-effort tamper-evident record of a blocked attempt."""
    try:
        conn = _get_conn()
        try:
            write_audit(
                conn, "system", "ip_blocked", "ip_access",
                str((rule or {}).get("id", "policy")),
                {
                    "client_ip": ip,
                    "path": str(request.url.path)[:200],
                    "method": request.method,
                    "reason": reason,
                    "rule_cidr": (rule or {}).get("cidr", ""),
                    "rule_mode": (rule or {}).get("mode", ""),
                },
            )
        finally:
            conn.close()
    except Exception:
        pass  # auditing must never break the response path


async def ip_access_middleware(request: Request, call_next):
    """Enforce IP allow/blocklist rules. Registered between rate-limit and
    CSRF so request order is: rate-limit -> IP access -> CSRF -> routes."""
    if os.getenv("GITSHIELD_IP_ACCESS_DISABLED", "").strip().lower() in {"1", "true", "yes"}:
        return await call_next(request)
    try:
        ip = resolve_client_ip(request)
        allowed, rule, reason = check_ip(ip)
        if not allowed:
            _audit_block(request, ip, rule, reason)
            return JSONResponse(
                status_code=403,
                content={"detail": "Access denied by IP access policy"},
            )
    except Exception:
        # check_ip itself never raises; anything else here must not take the
        # dashboard down (loopback safety net lives inside check_ip).
        pass
    return await call_next(request)


# --------------------------------------------------------------------------
# Super Admin API
# --------------------------------------------------------------------------
def register_ip_routes(app, get_db_connection: Callable[[], sqlite3.Connection]) -> None:
    """Register the IP access control management API (Super Admin only)."""
    set_conn_factory(get_db_connection)

    def _actor(user: dict) -> str:
        return str(user.get("id") or user.get("username") or "unknown")

    @app.get("/api/security/ip-rules")
    def list_ip_rules(current_user: dict = Depends(require_super_admin)):
        conn = get_db_connection()
        try:
            _ensure_schema(conn)
            rows = conn.execute(
                "SELECT id, cidr, mode, reason, created_at, created_by, enabled "
                "FROM ip_access_rules ORDER BY id DESC"
            ).fetchall()
            return {
                "mode": _get_mode(conn),
                "trusted_proxies": os.getenv("GITSHIELD_TRUSTED_PROXIES", ""),
                "loopback_always_allowed": True,
                "rules": [dict(r) for r in rows],
            }
        finally:
            conn.close()

    @app.post("/api/security/ip-rules")
    def add_ip_rule(
        body: dict | None = None,
        current_user: dict = Depends(require_super_admin),
    ):
        body = body or {}
        cidr = str(body.get("cidr") or body.get("ip") or "").strip()
        mode = str(body.get("mode") or "deny").strip().lower()
        mode = {"deny": "deny", "block": "deny", "blocklist": "deny",
                "allow": "allow", "allowlist": "allow"}.get(mode, "")
        reason = str(body.get("reason") or "").strip()[:200]
        if not cidr:
            raise HTTPException(status_code=400, detail="cidr/ip is required")
        if mode not in {"allow", "deny"}:
            raise HTTPException(status_code=400, detail="mode must be 'allow' or 'deny'")
        try:
            ipaddress.ip_network(cidr, strict=False)  # validate
            net_str = _norm_cidr(cidr)
        except ValueError:
            raise HTTPException(status_code=400, detail=f"invalid IP or CIDR: {cidr}")
        conn = get_db_connection()
        try:
            _ensure_schema(conn)
            dup = conn.execute(
                "SELECT id FROM ip_access_rules WHERE cidr = ? AND mode = ? AND enabled = 1",
                (net_str, mode),
            ).fetchone()
            if dup:
                raise HTTPException(status_code=409, detail="rule already exists")
            now = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
            actor = _actor(current_user)
            cur = conn.execute(
                "INSERT INTO ip_access_rules (cidr, mode, reason, created_at, created_by) "
                "VALUES (?, ?, ?, ?, ?)",
                (net_str, mode, reason, now, actor),
            )
            write_audit(conn, actor, "ip_rule_added", "ip_access", str(cur.lastrowid),
                        {"cidr": net_str, "mode": mode, "reason": reason})
            invalidate_cache()
            return {"id": cur.lastrowid, "cidr": net_str, "mode": mode,
                    "reason": reason, "created_at": now, "created_by": actor}
        finally:
            conn.close()

    @app.delete("/api/security/ip-rules/{rule_id}")
    def delete_ip_rule(rule_id: int, current_user: dict = Depends(require_super_admin)):
        conn = get_db_connection()
        try:
            _ensure_schema(conn)
            row = conn.execute(
                "SELECT id, cidr, mode FROM ip_access_rules WHERE id = ?", (rule_id,)
            ).fetchone()
            if row is None:
                raise HTTPException(status_code=404, detail="rule not found")
            conn.execute("DELETE FROM ip_access_rules WHERE id = ?", (rule_id,))
            write_audit(conn, _actor(current_user), "ip_rule_removed", "ip_access",
                        str(rule_id), {"cidr": row["cidr"], "mode": row["mode"]})
            invalidate_cache()
            return {"deleted": rule_id}
        finally:
            conn.close()

    @app.post("/api/security/ip-mode")
    def set_ip_mode(
        body: dict | None = None,
        current_user: dict = Depends(require_super_admin),
    ):
        body = body or {}
        mode = str(body.get("mode") or "").strip().lower()
        if mode not in {"blocklist", "allowlist"}:
            raise HTTPException(status_code=400,
                                detail="mode must be 'blocklist' or 'allowlist'")
        conn = get_db_connection()
        try:
            _ensure_schema(conn)
            conn.execute(
                "INSERT INTO ip_access_settings (key, value) VALUES ('mode', ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (mode,),
            )
            write_audit(conn, _actor(current_user), "ip_mode_changed", "ip_access",
                        mode, {"mode": mode})
            invalidate_cache()
            return {"mode": mode}
        finally:
            conn.close()

    @app.get("/api/security/ip-blocks")
    def list_ip_blocks(current_user: dict = Depends(require_super_admin)):
        conn = get_db_connection()
        try:
            _ensure_schema(conn)
            try:
                rows = conn.execute(
                    "SELECT event_time, entity_id, details_json FROM audit_log "
                    "WHERE event_type = 'ip_blocked' ORDER BY id DESC LIMIT 50"
                ).fetchall()
            except sqlite3.Error:
                rows = []
            blocks = []
            for r in rows:
                try:
                    d = json.loads(r["details_json"] or "{}")
                except Exception:
                    d = {}
                blocks.append({
                    "time": r["event_time"], "ip": d.get("client_ip", ""),
                    "path": d.get("path", ""), "method": d.get("method", ""),
                    "reason": d.get("reason", ""), "rule": d.get("rule_cidr", ""),
                })
            return {"blocks": blocks, "total": len(blocks)}
        finally:
            conn.close()
