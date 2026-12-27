"""Super Admin gateway: one port, many subdomains.

The GitShield dashboard process doubles as a small reverse-proxy gateway so
that every locally running dashboard can be reached through a single port:

    http://admin.localhost:8102/super-admin   -> Super Admin control plane
    http://gitshield.localhost:8102/          -> GitShield IRM dashboard (this app)
    http://audit.localhost:8102/              -> Security Audit Service dashboard
    http://app.localhost:8102/                -> GitShield React dashboard
    http://monitor.localhost:8102/            -> GitShield Global Threat Map

Nothing existing is removed: the gateway only adds host based routing and a
Super Admin page.  Services that are not running are reported honestly as
``down`` instead of being faked.
"""
from __future__ import annotations

import asyncio
import json
import os
import socket
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Optional

from fastapi import APIRouter, Depends, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, JSONResponse, Response

from .auth import require_admin, resolve_token
from .rbac import normalize_role as _normalize_rbac_role
from .rbac import service_access_allowed, service_feature_key

try:  # httpx is used for upstream proxying (already a FastAPI dependency)
    import httpx
except Exception:  # pragma: no cover - httpx missing means proxying is disabled
    httpx = None  # type: ignore

try:
    import websockets  # type: ignore
except Exception:  # pragma: no cover - optional websocket support
    websockets = None  # type: ignore

# websockets >= 14 renamed the header argument; support both spellings.
try:
    _WS_MAJOR = int(str(websockets.__version__).split(".")[0]) if websockets else 0
except Exception:  # pragma: no cover
    _WS_MAJOR = 0
_WS_HEADER_KW = "additional_headers" if _WS_MAJOR >= 14 else "extra_headers"


BASE_DIR = Path(__file__).resolve().parent.parent.parent
DATA_DIR = Path(os.getenv("GITSHIELD_DATA_DIR") or (BASE_DIR / "data"))
STATIC_DIR = Path(__file__).resolve().parent / "static"
REGISTRY_FILE = DATA_DIR / "gateway_services.json"

ADMIN_HOST_LABELS = {"admin", "super-admin", "superadmin", "control", "hub"}


@dataclass
class GatewayService:
    """A locally running dashboard exposed through the gateway."""

    key: str
    label: str
    description: str = ""
    subdomain: str = ""
    host: str = "127.0.0.1"
    port: int = 0
    self_hosted: bool = False
    # when true, /api/* requests for this subdomain are answered by the
    # GitShield backend in this process instead of the upstream dev server
    gateway_api: bool = False
    enabled: bool = True
    health_path: str = "/"
    # path opened by the "Open subdomain" / "Direct port" links
    landing_path: str = "/"
    icon: str = "server"
    tags: list[str] = field(default_factory=list)

    @property
    def upstream(self) -> str:
        return f"{self.host}:{self.port}" if self.port else self.host


def _default_services() -> list[GatewayService]:
    return [
        GatewayService(
            key="gitshield",
            label="GitShield IRM Dashboard",
            description="Main GitShield data-leakage monitoring dashboard (this service).",
            subdomain="gitshield",
            self_hosted=True,
            port=0,
            icon="shield",
            tags=["core", "irm"],
        ),
        GatewayService(
            key="react",
            label="GitShield React Dashboard",
            description="Vite/React frontend in frontend/ (npm run dev).",
            subdomain="app",
            host="localhost",
            port=3001,
            gateway_api=True,
            icon="layout",
            tags=["frontend"],
        ),
        GatewayService(
            key="audit",
            label="Security Audit Service API",
            description="git-shield webhook audit & alerting backend (FastAPI).",
            subdomain="audit",
            host="localhost",
            port=8080,
            health_path="/api/health",
            landing_path="/docs",
            icon="radar",
            tags=["security-audit-service", "api"],
        ),
        GatewayService(
            key="audit-ui",
            label="Security Audit Dashboard UI",
            description="git-shield React dashboard (security-audit-service/git-shield/frontend).",
            subdomain="audit-ui",
            host="localhost",
            port=3000,
            icon="radar",
            tags=["security-audit-service", "frontend"],
        ),
        GatewayService(
            key="monitor",
            label="GitShield Global Threat Map",
            description="Global threat map + live security telemetry, served by this process (monitor.localhost).",
            subdomain="monitor",
            self_hosted=True,
            port=0,
            icon="radar",
            tags=["threat-map", "core"],
        ),
    ]


class ServiceRegistry:
    """Persisted registry of gateway services (ports + subdomains)."""

    def __init__(self, path: Path = REGISTRY_FILE):
        self.path = path
        self._services: dict[str, GatewayService] = {}
        self._lock = asyncio.Lock()
        self._load()

    # ------------------------------------------------------------------ load
    def _load(self) -> None:
        services = _default_services()
        if self.path.exists():
            try:
                raw = json.loads(self.path.read_text(encoding="utf-8"))
                saved = raw.get("services") if isinstance(raw, dict) else raw
                if isinstance(saved, list):
                    merged: dict[str, GatewayService] = {s.key: s for s in services}
                    for item in saved:
                        if not isinstance(item, dict):
                            continue
                        key = str(item.get("key") or "").strip()
                        if not key:
                            continue
                        base = merged.get(key)
                        if base is None:
                            try:
                                base = GatewayService(
                                    key=key,
                                    label=str(item.get("label") or key),
                                )
                            except Exception:
                                continue
                        for field_name in (
                            "label",
                            "description",
                            "subdomain",
                            "host",
                            "icon",
                            "health_path",
                            "landing_path",
                        ):
                            if item.get(field_name) is not None:
                                setattr(base, field_name, str(item[field_name]))
                        if item.get("port") is not None:
                            try:
                                base.port = int(item["port"])
                            except (TypeError, ValueError):
                                pass
                        if item.get("enabled") is not None:
                            base.enabled = bool(item["enabled"])
                        if item.get("gateway_api") is not None:
                            base.gateway_api = bool(item["gateway_api"])
                        if item.get("tags"):
                            base.tags = [str(t) for t in item["tags"]]
                        merged[key] = base
                    services = list(merged.values())
            except Exception:
                services = _default_services()
        self._services = {s.key: s for s in services}

    def _save(self) -> None:
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            payload = {
                "updated_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
                "services": [asdict(s) for s in self._services.values()],
            }
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
            tmp.replace(self.path)
        except Exception:
            pass

    # ------------------------------------------------------------------ api
    def all(self) -> list[GatewayService]:
        return list(self._services.values())

    def get(self, key: str) -> Optional[GatewayService]:
        return self._services.get(key)

    def by_subdomain(self, label: str) -> Optional[GatewayService]:
        label = (label or "").strip().lower()
        if not label:
            return None
        for service in self._services.values():
            if not service.enabled:
                continue
            if service.subdomain.lower() == label:
                return service
        return None

    def update(self, key: str, changes: dict[str, Any]) -> Optional[GatewayService]:
        service = self._services.get(key)
        if service is None:
            return None
        if "label" in changes and changes["label"]:
            service.label = str(changes["label"])[:120]
        if "description" in changes and changes["description"] is not None:
            service.description = str(changes["description"])[:400]
        if "subdomain" in changes and changes["subdomain"] is not None:
            subdomain = str(changes["subdomain"]).strip().lower()
            subdomain = subdomain.replace("http://", "").replace("https://", "").split("/")[0]
            subdomain = subdomain.split(".")[0]
            service.subdomain = subdomain if subdomain.isalnum() or "-" in subdomain else service.subdomain
        if "host" in changes and changes["host"]:
            service.host = str(changes["host"]).strip()[:120]
        if "port" in changes and changes["port"] is not None:
            try:
                port = int(changes["port"])
            except (TypeError, ValueError):
                raise HTTPException(status_code=400, detail="port must be an integer")
            if not (0 < port < 65536):
                raise HTTPException(status_code=400, detail="port must be between 1 and 65535")
            service.port = port
        if "enabled" in changes and changes["enabled"] is not None:
            service.enabled = bool(changes["enabled"])
        if "health_path" in changes and changes["health_path"]:
            health_path = str(changes["health_path"])
            service.health_path = health_path if health_path.startswith("/") else "/" + health_path
        if "landing_path" in changes and changes["landing_path"] is not None:
            landing_path = str(changes["landing_path"]).strip()
            service.landing_path = landing_path if landing_path.startswith("/") else "/" + landing_path
        self._save()
        return service


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def _host_label(request: Request) -> str:
    raw_host = request.headers.get("x-forwarded-host") or request.headers.get("host") or ""
    hostname = raw_host.split(",")[0].strip().split(":")[0].lower()
    if hostname.endswith(".localhost"):
        return hostname.split(".")[0]
    if hostname.count(".") >= 2 and not hostname.endswith(".local"):
        # allow gitshield.local.test style hosts too
        return hostname.split(".")[0]
    return ""


def _scope_host_label(scope) -> str:
    """Extract the subdomain label from an ASGI scope (http + websocket)."""
    headers = scope.get("headers") or []
    raw_host = ""
    for key, value in headers:
        if key.lower() == b"host":
            raw_host = value.decode("latin-1")
            break
        if key.lower() == b"x-forwarded-host":
            raw_host = value.decode("latin-1")
            break
    hostname = raw_host.split(",")[0].strip().split(":")[0].lower()
    if hostname.endswith(".localhost"):
        return hostname.split(".")[0]
    if hostname.count(".") >= 2 and not hostname.endswith(".local"):
        return hostname.split(".")[0]
    return ""


def _ws_host_label(websocket: WebSocket) -> str:
    raw_host = websocket.headers.get("x-forwarded-host") or websocket.headers.get("host") or ""
    hostname = raw_host.split(",")[0].strip().split(":")[0].lower()
    if hostname.endswith(".localhost"):
        return hostname.split(".")[0]
    if hostname.count(".") >= 2 and not hostname.endswith(".local"):
        return hostname.split(".")[0]
    return ""


def _request_base(request: Request) -> str:
    scheme = request.headers.get("x-forwarded-proto") or request.url.scheme or "http"
    host = request.headers.get("x-forwarded-host") or request.headers.get("host") or "127.0.0.1"
    return f"{scheme}://{host}"


def _role_name(user: dict) -> str:
    """Normalize a role value (plain string or Enum) to 'admin'/'analyst'/'viewer'."""
    role = (user or {}).get("role")
    if hasattr(role, "value"):
        role = role.value
    return str(role or "viewer").strip().lower()


def _scope_token(scope) -> str:
    """Read the bearer token from an ASGI scope (http + websocket)."""
    for key, value in scope.get("headers") or []:
        if key.lower() == b"authorization":
            raw = value.decode("latin-1").strip()
            if raw.lower().startswith("bearer "):
                return raw[7:].strip()
            return raw
    return ""


def _scope_user(scope) -> Optional[dict]:
    """Resolve the caller of a request, or ``None`` for anonymous/unknown tokens."""
    token = _scope_token(scope)
    if not token:
        return None
    try:
        return resolve_token(token)
    except Exception:
        return None


async def _send_forbidden(scope, receive, send, service: "GatewayService") -> None:
    """Answer with an honest 403 when the caller's grants exclude this dashboard."""
    response = JSONResponse(
        {
            "detail": (
                f"Access to the '{service.label}' dashboard is not granted to this account. "
                "Ask the Super Admin for the "
                f"'{service_feature_key(service.key)}' feature."
            ),
            "feature": service_feature_key(service.key),
            "service": service.key,
        },
        status_code=403,
    )
    await response(scope, receive, send)


def _tcp_open(host: str, port: int, timeout: float = 0.6) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


async def _probe_service(service: GatewayService, request: Request,
                         user: Optional[dict] = None) -> dict[str, Any]:
    """Health probe - reports reality, never fabricates availability."""
    result: dict[str, Any] = {
        "key": service.key,
        "label": service.label,
        "description": service.description,
        "subdomain": service.subdomain,
        "host": service.host,
        "port": service.port,
        "self_hosted": service.self_hosted,
        "enabled": service.enabled,
        "icon": service.icon,
        "tags": service.tags,
        "status": "unknown",
        "latency_ms": None,
        "detail": "",
        "access_feature": service_feature_key(service.key),
        "accessible": service_access_allowed(user, service.key) if user is not None else True,
    }
    base = _request_base(request)
    landing = service.landing_path or "/"
    result["subdomain_url"] = f"http://{service.subdomain}.localhost:{request.url.port or 80}{landing}" if service.subdomain else base + landing
    result["direct_url"] = f"http://{service.host}:{service.port}{landing}" if service.port else base + landing
    if not service.enabled:
        result["status"] = "disabled"
        result["detail"] = "disabled in gateway registry"
        return result
    if service.self_hosted:
        result["status"] = "online"
        result["detail"] = "served by this GitShield process"
        return result
    if not service.port:
        result["status"] = "not_configured"
        result["detail"] = "no port configured"
        return result
    if httpx is None:
        result["status"] = "unavailable"
        result["detail"] = "httpx is not installed - proxying disabled"
        return result
    started = time.perf_counter()
    try:
        url = f"http://{service.host}:{service.port}{service.health_path or '/'}"
        async with httpx.AsyncClient(timeout=2.0, follow_redirects=True) as client:
            response = await client.get(url, headers={"User-Agent": "GitShield-Gateway/1.0"})
        elapsed = (time.perf_counter() - started) * 1000
        result["latency_ms"] = round(elapsed, 1)
        if response.status_code < 500:
            result["status"] = "online"
            result["detail"] = (
                "HTTP 404 on / (API-only service)"
                if response.status_code == 404
                else f"HTTP {response.status_code}"
            )
        else:
            result["status"] = "degraded"
            result["detail"] = f"HTTP {response.status_code}"
    except Exception as exc:
        result["status"] = "offline" if not _tcp_open(service.host, service.port) else "degraded"
        result["detail"] = type(exc).__name__
    return result


# ---------------------------------------------------------------------------
# registration
# ---------------------------------------------------------------------------

class GatewayHostRouterMiddleware:
    """Host based routing for both HTTP and WebSocket scopes.

    ``admin.localhost`` -> Super Admin control plane
    ``<service>.localhost`` -> reverse proxy to that service's port
    """

    def __init__(self, app, registry: ServiceRegistry):
        self.app = app
        self.registry = registry

    async def __call__(self, scope, receive, send):
        if scope.get("type") in ("http", "websocket"):
            label = _scope_host_label(scope)
            path = scope.get("path", "")
            state = scope.setdefault("state", {})
            if label:
                if label in ADMIN_HOST_LABELS and path in ("", "/", "/super-admin", "/super-admin/"):
                    scope["path"] = "/super-admin"
                    scope["raw_path"] = b"/super-admin"
                    state["gateway_original_path"] = path
                else:
                    service = self.registry.by_subdomain(label)
                    if service and service.enabled:
                        # The Super Admin decides which dashboards a user may open.
                        user = _scope_user(scope)
                        if user is not None and not service_access_allowed(user, service.key):
                            await _send_forbidden(scope, receive, send, service)
                            return
                        if not service.self_hosted and service.port:
                            # Frontends that talk to the GitShield API are served the
                            # API from this process so one port serves everything.
                            if service.gateway_api and (path == "/api" or path.startswith("/api/")):
                                state["gateway_service"] = service.key
                                state["gateway_original_path"] = path
                                state["gateway_local_api"] = True
                            else:
                                scope["path"] = f"/__gw/{service.key}{path}"
                                scope["raw_path"] = scope["path"].encode("utf-8")
                                state["gateway_service"] = service.key
                                state["gateway_original_path"] = path
                                state["gateway_proxy"] = True
        await self.app(scope, receive, send)


def register_gateway(app) -> None:
    """Attach the Super Admin gateway (host routing + proxy + control API)."""
    registry = ServiceRegistry()

    # ----------------------------------------------------------- host router
    app.add_middleware(GatewayHostRouterMiddleware, registry=registry)

    # ------------------------------------------------------------ super admin
    @app.get("/super-admin", include_in_schema=False)
    async def super_admin_page():
        page = STATIC_DIR / "super_admin.html"
        if page.exists():
            return FileResponse(page)
        return JSONResponse({"error": "super admin page missing"}, status_code=500)

    @app.get("/api/gateway/config", tags=["gateway"])
    async def gateway_config(request: Request, current_user: dict = Depends(require_admin)):
        base = _request_base(request)
        port = request.url.port
        try:
            from . import rbac
            service_keys = [service.key for service in registry.all()]
            effective = rbac.effective_features(current_user, service_keys)
        except Exception:
            effective = {}
        return {
            "base_url": base,
            "super_admin_path": "/super-admin",
            "super_admin_url": f"{base}/super-admin",
            "subdomain_super_admin_url": f"http://admin.localhost:{port}/super-admin" if port else base + "/super-admin",
            "admin_host_labels": sorted(ADMIN_HOST_LABELS),
            "role": _role_name(current_user),
            "features": effective,
            "services": [asdict(s) for s in registry.all()],
        }

    @app.get("/api/gateway/services", tags=["gateway"])
    async def gateway_services(request: Request, current_user: dict = Depends(require_admin)):
        services = await asyncio.gather(
            *(_probe_service(s, request, current_user) for s in registry.all())
        )
        return {
            "services": list(services),
            "total": len(services),
            "online": sum(1 for s in services if s["status"] == "online"),
            "offline": sum(1 for s in services if s["status"] in {"offline", "unavailable"}),
            "role": _role_name(current_user),
            "proxy_enabled": httpx is not None,
            "websocket_enabled": websockets is not None,
            "accessible": sum(1 for s in services if s.get("accessible", True)),
        }

    @app.post("/api/gateway/services/{service_key}", tags=["gateway"])
    async def gateway_update_service(
        service_key: str,
        payload: dict[str, Any],
        current_user: dict = Depends(require_admin),
    ):
        service = registry.update(service_key, payload or {})
        if service is None:
            raise HTTPException(status_code=404, detail="unknown service")
        return {"status": "updated", "service": asdict(service)}

    # --------------------------------------------------------------- proxying
    HOP_BY_HOP = {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailers",
        "transfer-encoding",
        "upgrade",
        "content-length",
        "content-encoding",
    }

    @app.api_route(
        "/__gw/{service_key}/{upstream_path:path}",
        methods=["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"],
        include_in_schema=False,
    )
    async def gateway_proxy(service_key: str, upstream_path: str, request: Request):
        service = registry.get(service_key)
        if service is None or not service.enabled:
            raise HTTPException(status_code=404, detail="unknown gateway service")
        # In-proxy auth (review item C11): the host-middleware grant check only
        # runs for subdomain-hosted requests - a DIRECT /__gw/... request used
        # to be proxied with zero access control while forwarding the caller's
        # Authorization/Cookie headers to internal services (SSRF pivot).
        caller = _scope_user(request.scope)
        raw_token = _scope_token(request.scope)
        demo = os.getenv("DEMO_MODE", "").lower() in {"1", "true", "yes"}
        if raw_token and caller is None:
            raise HTTPException(status_code=401, detail="Invalid bearer token")
        if not raw_token and not demo:
            raise HTTPException(status_code=401, detail="Authentication required")
        if caller is not None and not service_access_allowed(caller, service.key):
            raise HTTPException(
                status_code=403,
                detail=(
                    f"Access to the '{service.label}' service is not granted "
                    f"to this account (needs '{service_feature_key(service.key)}')"
                ),
            )
        if service.self_hosted:
            raise HTTPException(status_code=400, detail="self-hosted service is served directly")
        if httpx is None:
            raise HTTPException(status_code=503, detail="proxy unavailable (httpx not installed)")
        if not service.port:
            raise HTTPException(status_code=503, detail="no upstream port configured")
        target = f"http://{service.host}:{service.port}/{upstream_path}"
        if request.url.query:
            target += "?" + request.url.query
        headers = {
            key: value
            for key, value in request.headers.items()
            if key.lower() not in HOP_BY_HOP and key.lower() not in {"host", "content-security-policy", "x-frame-options"}
        }
        headers["host"] = f"{service.host}:{service.port}"
        body = await request.body()
        try:
            async with httpx.AsyncClient(timeout=30.0, follow_redirects=False) as client:
                upstream = await client.request(
                    request.method,
                    target,
                    headers=headers,
                    content=body if body else None,
                )
        except Exception as exc:
            return JSONResponse(
                {
                    "error": "upstream_unreachable",
                    "detail": f"{service.label} ({service.upstream}) is not reachable",
                    "type": type(exc).__name__,
                },
                status_code=502,
            )
        response_headers = {
            key: value
            for key, value in upstream.headers.items()
            if key.lower() not in HOP_BY_HOP and key.lower() not in {"x-frame-options"}
        }
        return Response(
            content=upstream.content,
            status_code=upstream.status_code,
            headers=response_headers,
        )

    @app.websocket("/__gw/{service_key}/{upstream_path:path}")
    async def gateway_proxy_ws(websocket: WebSocket, service_key: str, upstream_path: str):
        service = registry.get(service_key)
        if service is None or not service.enabled or service.self_hosted or not service.port:
            await websocket.close(code=4404)
            return
        # In-proxy WS auth (review item C11). Browsers cannot set Authorization
        # headers on a WebSocket handshake, so the bearer token is passed as a
        # ?token= query parameter (or a normal Authorization header when the
        # client can set one).
        from urllib.parse import parse_qs
        qs = parse_qs(websocket.url.query or "")
        ws_token = (qs.get("token") or [""])[0] or _scope_token(websocket.scope)
        ws_caller = None
        if ws_token:
            try:
                ws_caller = resolve_token(ws_token)
            except Exception:
                ws_caller = None
        _demo = os.getenv("DEMO_MODE", "").lower() in {"1", "true", "yes"}
        if ws_token and ws_caller is None:
            await websocket.close(code=4401)  # invalid/expired token
            return
        if not ws_token and not _demo:
            await websocket.close(code=4401)  # auth required outside demo mode
            return
        if ws_caller is not None and not service_access_allowed(ws_caller, service.key):
            await websocket.close(code=4403)
            return
        if websockets is None:
            await websocket.close(code=1011)
            return
        query = websocket.url.query
        target = f"ws://{service.host}:{service.port}/{upstream_path}"
        if query:
            target += "?" + query
        subprotocols = []
        requested = websocket.headers.get("sec-websocket-protocol")
        if requested:
            subprotocols = [p.strip() for p in requested.split(",") if p.strip()]
        try:
            connect_kwargs: dict[str, Any] = {
                "subprotocols": subprotocols or None,
                "open_timeout": 10,
                _WS_HEADER_KW: {
                    "Host": f"{service.host}:{service.port}",
                    # upstream origin checks expect the upstream origin, not the
                    # gateway subdomain that the browser used
                    "Origin": f"http://{service.host}:{service.port}",
                },
            }
            async with websockets.connect(target, **connect_kwargs) as upstream_ws:
                # accept with the subprotocol negotiated upstream (e.g. vite-hmr),
                # otherwise the browser rejects the handshake
                negotiated = getattr(upstream_ws, "subprotocol", None)
                await websocket.accept(subprotocol=negotiated or None)
                await _relay_websocket(websocket, upstream_ws)
        except WebSocketDisconnect:
            pass
        except Exception:
            try:
                await websocket.close(code=1011)
            except Exception:
                pass


async def _relay_websocket(websocket: WebSocket, upstream_ws) -> None:
    """Relay frames in both directions between browser and upstream socket."""

    async def client_to_upstream():
        while True:
            message = await websocket.receive_text()
            await upstream_ws.send(message)

    async def upstream_to_client():
        async for message in upstream_ws:
            if isinstance(message, bytes):
                await websocket.send_bytes(message)
            else:
                await websocket.send_text(message)

    await asyncio.gather(client_to_upstream(), upstream_to_client())
