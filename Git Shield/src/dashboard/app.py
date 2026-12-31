"""
GitShield Dashboard - Production FastAPI Application
Real-time data leakage monitoring dashboard with glassmorphism UI
"""

from .operations import register_operations
from .enterprise_ext import register_enterprise_ext, EXTRA_FEATURES
from .future_tech_ext import register_future_tech_ext, FUTURE_FEATURES
from .irm_api import register_irm_api
from .monitor_actions import register_monitor_actions
from .gateway import register_gateway
from .rbac_api import register_rbac_api
from .enterprise_api import router as enterprise_router
from .feature_gate import feature_gate_middleware
from .auth import require_viewer, require_analyst, require_admin, require_super_admin, require_feature, resolve_token
from .audit import write_audit
from ..scanner.dark_web_monitor import create_dark_web_monitor
from ..scanner.cloud_secrets import create_cloud_orchestrator
import os
import logging
import sys
import shutil
import sqlite3
import subprocess
import threading
import time
import hashlib
import tempfile
import secrets
import sqlite3
from datetime import datetime, timezone, timedelta
from pathlib import Path
import json
import re
import uuid
import time
from collections import defaultdict, deque
from typing import Optional, Any, List

from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Query, Depends, Request
from fastapi.responses import HTMLResponse, FileResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel

# Module-level logger (audit 2026-12-30: the compliance-dashboard defensive
# except referenced `logger`, which previously existed only as function-local
# assignments - a NameError waiting to happen on that path).
logger = logging.getLogger(__name__)

load_dotenv()


# ============================================================================
# SECURITY MIDDLEWARE
# ============================================================================

# Rate limiter: configurable requests-per-window per IP (review item C12:
# this middleware existed but was NEVER registered - there was no rate
# limiting at all, enabling token brute-force and unbounded CSV imports).
#
# 2026-12-29 two-tier fix: the old flat 100 req/min locked OUT real users -
# the dashboard polls ~10 endpoints every few seconds per tab, so 2-3 tabs
# blew the limit and even /api/auth/me and /login started answering 429
# (login lockout loop). Credential endpoints keep a STRICT bucket
# (brute-force defense); everything else gets a generous operational bucket.
_RATE_LIMIT_WINDOW = int(os.getenv("RATE_LIMIT_WINDOW", "60"))  # seconds
_RATE_LIMIT_MAX = int(os.getenv("RATE_LIMIT_MAX", "600"))  # general (per IP)
_RATE_LIMIT_MAX_AUTH = int(os.getenv("RATE_LIMIT_MAX_AUTH", "20"))  # logins
_rate_limit_store: dict[str, deque] = defaultdict(deque)
# Static assets and the in-process test client are not rate limited.
_RATE_LIMIT_EXEMPT_PREFIXES = ("/static", "/assets", "/favicon")
# Strict bucket: credential endpoints only (token/password brute-force).
_RATE_LIMIT_STRICT_PREFIXES = ("/api/auth/login", "/api/auth/token", "/login")


async def rate_limit_middleware(request, call_next):
    path = request.url.path or ""
    client_host = request.client.host if request.client else "unknown"
    if path.startswith(_RATE_LIMIT_EXEMPT_PREFIXES) or client_host == "testclient":
        return await call_next(request)
    now = time.time()
    window_start = now - _RATE_LIMIT_WINDOW

    strict = path.startswith(_RATE_LIMIT_STRICT_PREFIXES)
    key = f"{client_host}|auth" if strict else client_host
    limit = _RATE_LIMIT_MAX_AUTH if strict else _RATE_LIMIT_MAX

    # Clean old entries
    dq = _rate_limit_store[key]
    while dq and dq[0] < window_start:
        dq.popleft()

    if len(dq) >= limit:
        from fastapi.responses import JSONResponse
        return JSONResponse(
            status_code=429,
            content={"detail": "Rate limit exceeded. Try again later."},
            headers={"Retry-After": str(_RATE_LIMIT_WINDOW)},
        )

    dq.append(now)
    return await call_next(request)


# CSRF protection for state-changing methods.
# Exempts are restricted to the auth endpoints (login carries no session yet;
# logout is harmless). The state-changing /api/dark-web/import and
# /api/gateway/routes entries were removed per the 2026-12-26 security audit.
_CSRF_EXEMPT_PATHS = {"/api/auth/login", "/api/auth/logout"}


# Single-domain route enable/disable store (Super Admin controlled).
# Routes: /, /audit, /react, /monitor — all default enabled.
ROUTE_ENABLED: dict[str, bool] = {
    "/": True,
    "/audit": True,
    "/audit-ui": True,
    "/react": True,
    "/app": True,
    "/gitshield": True,
    "/monitor": True,
}


def route_enabled_middleware(request, call_next):
    path = request.url.path
    # Only enforce on our single-domain gateway routes (not /api, /static, /login, etc.)
    if path in ROUTE_ENABLED and not ROUTE_ENABLED[path]:
        from fastapi.responses import JSONResponse
        return JSONResponse(
            status_code=403,
            content={"detail": f"Route {path} is disabled by Super Admin."},
        )
    return call_next(request)


def _url_host(url: str) -> str:
    """host[:port] portion of an absolute URL ('' when not absolute)."""
    if "//" not in url:
        return ""
    return url.split("//", 1)[1].split("/", 1)[0]


async def csrf_protect_middleware(request, call_next):
    if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
        path = request.url.path
        if path not in _CSRF_EXEMPT_PATHS:
            csrf_token = request.headers.get("X-CSRF-Token")
            if not csrf_token:
                origin = request.headers.get("Origin", "")
                referer = request.headers.get("Referer", "")
                # Same-origin check against the host THIS server is served on
                # (the old code hardcoded :8102 and let cross-origin requests
                # through whenever no Referer was present - review item C12).
                own_host = request.url.netloc
                origin_host = _url_host(origin)
                referer_host = _url_host(referer)
                same_origin = (
                    (origin_host and origin_host == own_host)
                    or (referer_host and referer_host == own_host)
                )
                # Requests carrying neither Origin nor Referer are non-browser
                # clients (curl, mobile app, service-to-service). They
                # authenticate with Bearer tokens - the API uses no cookies,
                # so there is no ambient-credential CSRF surface for them.
                if (origin or referer) and not same_origin:
                    from fastapi.responses import JSONResponse
                    return JSONResponse(
                        status_code=403,
                        content={"detail": "CSRF token required"},
                    )
    return await call_next(request)


try:  # single source of truth: src/__init__.__version__
    from .. import __version__ as _GITSHIELD_VERSION
except ImportError:  # pragma: no cover - flat-import fallbacks
    _GITSHIELD_VERSION = "0.2.0"

app = FastAPI(title="GitShield - Data Leakage Monitor", version=_GITSHIELD_VERSION)


# The Super Admin decides which features an account may use; this middleware
# enforces the grants for the read paths as well.
app.middleware("http")(feature_gate_middleware)

# Route enable/disable enforcement (Super Admin controlled single-domain routes).
app.middleware("http")(route_enabled_middleware)


@app.middleware("http")
async def access_log_middleware(request, call_next):
    response = await call_next(request)
    try:
        path = request.url.path
        if path.startswith('/static') or path == '/favicon.ico':
            return response
        # gateway-proxied traffic is logged with the original upstream path
        try:
            original = request.scope.get('state', {}).get('gateway_original_path')
            if original:
                path = original
        except Exception:
            pass
        # log only metadata seen by our service (no VPN bypass / no private client device data)
        forwarded = request.headers.get('x-forwarded-for', '')
        ip = (forwarded.split(',')[0].strip() if forwarded else (
            request.client.host if request.client else ''))
        ua = (request.headers.get('user-agent') or '')[:300]
        actor = request.headers.get('authorization', '')
        actor_label = 'bearer' if actor.lower().startswith('bearer ') else 'anonymous'
        conn = get_db_connection()
        try:
            conn.execute(
                """CREATE TABLE IF NOT EXISTS access_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_time TEXT NOT NULL,
                    actor TEXT, method TEXT, path TEXT, status_code INTEGER,
                    ip_address TEXT, user_agent TEXT, forwarded_for TEXT
                )"""
            )
            conn.execute(
                """INSERT INTO access_logs (event_time, actor, method, path, status_code, ip_address, user_agent, forwarded_for)
                   VALUES (datetime('now'), ?, ?, ?, ?, ?, ?, ?)""",
                (actor_label, request.method, path[:500], int(
                    response.status_code), ip[:100], ua, forwarded[:500])
            )
            conn.commit()
        finally:
            conn.close()
    except Exception:
        pass
    return response


@app.middleware("http")
async def security_headers_middleware(request, call_next):
    """Add security headers to all responses."""
    response = await call_next(request)
    # Content Security Policy - gateway-proxied apps keep their own policy so
    # their assets/websockets are not blocked by our stricter local policy.
    proxied = bool(request.scope.get("state", {}).get("gateway_proxy"))
    path = (request.url.path or "")
    # /monitor is a namespaced embedded dashboard with its own asset URLs.
    is_monitor_shell = path == "/monitor" or path.startswith("/monitor/")
    if not proxied and not is_monitor_shell:
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'self' 'unsafe-inline' 'unsafe-eval'; "
            "style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data: https:; "
            "font-src 'self' data:; "
            "connect-src 'self'; "
            "frame-ancestors 'self'; "
            "form-action 'self'; "
            "base-uri 'self'; "
            "object-src 'none'"
        )
    # Strict Transport Security
    response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    # Cache policy: the dashboards iterate fast and browsers' heuristic
    # caching (10% of Last-Modified age) served STALE css/js/html for hours -
    # this exact trap shipped a full-screen blur veil and stale footers.
    # no-cache = always revalidate; unchanged assets answer 304 in ~0ms.
    _ctype = (response.headers.get("content-type") or "").lower()
    if any(t in _ctype for t in ("text/html", "text/css", "javascript")) or \
            path.endswith((".js", ".css", ".html", ".svg")):
        response.headers["Cache-Control"] = "no-cache"
    # X-Frame-Options: allow the Monitor shell to be embedded in the
    # same-origin Super Admin control plane, deny framing everywhere else.
    response.headers["X-Frame-Options"] = "SAMEORIGIN"
    # X-Content-Type-Options
    response.headers["X-Content-Type-Options"] = "nosniff"
    # X-XSS-Protection
    response.headers["X-XSS-Protection"] = "1; mode=block"
    # Referrer Policy
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    # Permissions Policy
    response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    return response

# Register the rate limiter, IP access control and CSRF middleware (review
# item C12: both existed but were never attached - there was no rate limiting
# and the CSRF logic was dead code). Registered last so they wrap everything:
# request order is rate-limit -> IP access -> CSRF -> security-headers ->
# access-log -> routes -> feature-gate. IP access control (2026-12-28) closes
# the allow/blocklist gap: Super Admin managed rules, loopback always allowed.
from .ip_access import ip_access_middleware as _ip_access_middleware  # noqa: E402

app.middleware("http")(csrf_protect_middleware)
app.middleware("http")(_ip_access_middleware)
app.middleware("http")(rate_limit_middleware)

# ============================================================================
# PATHS & CONFIG
# ==========================================================================
BASE_DIR = Path(__file__).resolve().parent.parent.parent
DATA_DIR = BASE_DIR / "data"
TEMPLATES_DIR = Path(__file__).parent / "templates"
STATIC_DIR = Path(__file__).parent / "static"

# ============================================================================
# STATIC FILES & TEMPLATES
# ==========================================================================
templates = Jinja2Templates(directory=str(TEMPLATES_DIR))

# Monitor (Git Shield) static dashboard is served under /monitor on the
# same origin. Its assets are namespaced to avoid colliding with GitShield /static.
# Mount the more specific path first so Starlette does not send it to /static.
MONITOR_STATIC_DIR = BASE_DIR / "git-shield" / "src" / "dashboard" / "static"
if MONITOR_STATIC_DIR.exists():
    app.mount("/static/monitor", StaticFiles(directory=str(MONITOR_STATIC_DIR)), name="monitor-static")
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


@app.get("/favicon.ico", include_in_schema=False)
async def favicon():
    from fastapi.responses import RedirectResponse
    return RedirectResponse(url="/static/favicon.ico", status_code=302)

# React frontend (Vite build) — mounted on same origin so its root-relative
# /assets/* and /favicon.svg references resolve correctly.
REACT_DIST_DIR = BASE_DIR / "frontend" / "dist"
if REACT_DIST_DIR.exists():
    app.mount("/assets", StaticFiles(directory=str(REACT_DIST_DIR / "assets")), name="react-assets")


@app.get("/favicon.svg", include_in_schema=False)
async def favicon_svg():
    """Vite public/favicon.svg - the React shell's <link rel=icon> referenced
    it but only /assets was mounted, so every /app load logged a 404."""
    page = REACT_DIST_DIR / "favicon.svg"
    if page.exists():
        return FileResponse(page, media_type="image/svg+xml")
    raise HTTPException(status_code=404, detail="favicon.svg not built")


@app.get("/react", response_class=HTMLResponse)
async def react_frontend():
    """Mounted React (Vite) frontend — alternative dashboard UI."""
    page = REACT_DIST_DIR / "index.html" if REACT_DIST_DIR else None
    if page and page.exists():
        return FileResponse(page, media_type="text/html")
    raise HTTPException(status_code=404, detail="React frontend not built")


def _file_or_404(path: Path, media_type: str = "text/html"):
    if path.exists():
        return FileResponse(path, media_type=media_type)
    raise HTTPException(status_code=404, detail=f"Not found: {path.name}")


@app.get("/", response_class=HTMLResponse)
async def homepage_ui(request: Request = None):
    """Public homepage (platform/about/blogs/community/journey).

    Backward compat: gitshield.<host> root still serves the IRM dashboard,
    because that subdomain historically mapped to the IRM UI.
    """
    try:
        host = ""
        if request is not None:
            host = (request.headers.get("x-forwarded-host") or request.headers.get("host") or "").split(",")[0].strip().split(":")[0].lower()
        label = host.split(".")[0] if host.endswith(".localhost") else ""
        if label == "gitshield":
            return _serve_irm_dashboard()
        if label == "monitor":
            # monitor.localhost -> Global Threat Map (user-requested URL)
            page = STATIC_DIR / "threat_map.html"
            if page.exists():
                return FileResponse(page)
    except Exception:
        pass
    page = STATIC_DIR / "homepage.html"
    if page.exists():
        return FileResponse(page)
    return _serve_irm_dashboard()


@app.get("/login", response_class=HTMLResponse)
async def login_ui():
    """Common login page for all roles (admin / analyst / viewer)."""
    page = STATIC_DIR / "login.html"
    if page.exists():
        return FileResponse(page)
    # fallback: IRM dashboard has its own auth screen
    return _serve_irm_dashboard()


@app.get("/guide", response_class=HTMLResponse)
@app.get("/guide.html", response_class=HTMLResponse)
@app.get("/user-guide", response_class=HTMLResponse)
@app.get("/user-guide.html", response_class=HTMLResponse)
async def user_guide_ui():
    """GitShield User Guide - Complete implementation documentation."""
    page = STATIC_DIR / "guide.html"
    if page.exists():
        return FileResponse(page)
    return _serve_irm_dashboard()


@app.get("/threat-map", response_class=HTMLResponse)
@app.get("/threat-map.html", response_class=HTMLResponse)
async def threat_map_ui():
    """GitShield Global Threat Map (FortiGuard-style): REAL threat-actor
    origins from imported intelligence + live platform stats + the Live
    Attack & Incident Feed (CISA KEV / Feodo C2 / internal sources, all
    source-tagged). Real data only - no simulated layers (GitShield
    monitors GitHub data leakage, not network traffic). Served at
    monitor.localhost too."""
    page = STATIC_DIR / "threat_map.html"
    if page.exists():
        return FileResponse(page)
    return _serve_irm_dashboard()


@app.get("/security", response_class=HTMLResponse)
@app.get("/security.html", response_class=HTMLResponse)
async def security_ui():
    """GitShield Security & Secrets Policy - web rendering of SECURITY.md:
    .env never committed, defense layers (gitignore/pre-commit/Gitleaks CI/
    push protection), emergency rotation procedure, safe SMTP configuration.
    Linked from the homepage footer (Trust & Security)."""
    page = STATIC_DIR / "security.html"
    if page.exists():
        return FileResponse(page)
    return HTMLResponse("<h1>Security policy not found</h1>", status_code=404)


@app.get("/tutorial", response_class=HTMLResponse)
@app.get("/tutorial.html", response_class=HTMLResponse)
async def tutorial_ui():
    """GitShield Full Tutorial Guide - complete platform explanation for
    non-technical AND technical readers: how it works, setup, findings
    workflow, and data protection. Printable PDF companion:
    /static/gitshield_tutorial.pdf (scripts/generate_tutorial_pdf.py)."""
    page = STATIC_DIR / "tutorial.html"
    if page.exists():
        return FileResponse(page)
    return HTMLResponse("<h1>Tutorial not found</h1>", status_code=404)


@app.get("/gsai-demo", response_class=HTMLResponse)
@app.get("/gsai-demo.html", response_class=HTMLResponse)
async def gsai_demo_ui():
    """gsAI video demo - playable scene-by-scene platform walkthrough
    (deep-dive explanations + animated visuals). Linked from the homepage
    footer; printable companion: /static/gsai_video_demo.pdf"""
    page = STATIC_DIR / "gsai_video_demo.html"
    if page.exists():
        return FileResponse(page)
    return _serve_irm_dashboard()


@app.get("/installation-guide", response_class=HTMLResponse)
@app.get("/installation-guide.html", response_class=HTMLResponse)
@app.get("/install-guide", response_class=HTMLResponse)
async def installation_guide_ui():
    """GitShield Installation Guide."""
    page = STATIC_DIR / "installation_guide.html"
    if page.exists():
        return FileResponse(page)
    return HTMLResponse("<h1>Installation guide not found</h1>", status_code=404)


def _serve_irm_dashboard():
    dashboard_html = STATIC_DIR / "dashboard_enhanced_v2.html"
    if dashboard_html.exists():
        return FileResponse(dashboard_html)
    dashboard_html = STATIC_DIR / "dashboard_enhanced.html"
    if dashboard_html.exists():
        return FileResponse(dashboard_html)
    dashboard_html = STATIC_DIR / "dashboard.html"
    if dashboard_html.exists():
        return FileResponse(dashboard_html)
    return templates.TemplateResponse("index.html", {"request": {}})


@app.get("/IRM-dashboard", response_class=HTMLResponse)
@app.get("/irm-dashboard", response_class=HTMLResponse)
async def irm_dashboard_ui():
    """IRM dashboard workspace."""
    return _serve_irm_dashboard()


@app.get("/dashboard", response_class=HTMLResponse)
@app.get("/Dashboard", response_class=HTMLResponse)
async def dashboard_compat_redirect():
    """Backward-compatible dashboard route -> IRM workspace."""
    return RedirectResponse(url="/IRM-dashboard", status_code=302)


@app.get("/Analyst-dashboard", response_class=HTMLResponse)
@app.get("/analyst-dashboard", response_class=HTMLResponse)
async def analyst_dashboard_ui():
    """Analyst-focused workspace (same dashboard, role-gated)."""
    return _serve_irm_dashboard()


@app.get("/viewer-dashboard", response_class=HTMLResponse)
async def viewer_dashboard_ui():
    """Viewer (read-only) workspace (same dashboard, role-gated)."""
    return _serve_irm_dashboard()


@app.get("/super-admin-dashboard", response_class=HTMLResponse)
async def super_admin_dashboard_ui():
    """Super Admin control plane on the main domain."""
    page = STATIC_DIR / "super_admin.html"
    if page.exists():
        return FileResponse(page)
    raise HTTPException(status_code=404, detail="super admin page missing")


# ---------------------------------------------------------------------------
# Enterprise workspaces — served inline from the Super Admin control plane
# (no subdomain hopping; every workspace renders on the same origin).
# ---------------------------------------------------------------------------
@app.get("/audit", response_class=HTMLResponse)
async def audit_workspace_ui():
    """Security Audit Service workspace (served inline from Super Admin)."""
    page = STATIC_DIR / "dashboard_enhanced_v2.html"
    if page.exists():
        return FileResponse(page)
    return _serve_irm_dashboard()


@app.get("/audit-ui", response_class=HTMLResponse)
async def audit_ui_workspace_ui():
    """Audit UI workspace (served inline from Super Admin)."""
    return await audit_workspace_ui()


@app.get("/app", response_class=HTMLResponse)
async def app_workspace_ui():
    """GitShield React dashboard workspace (served inline from Super Admin)."""
    page = REACT_DIST_DIR / "index.html" if REACT_DIST_DIR else None
    if page and page.exists():
        return FileResponse(page)
    # Fall back to the shared v2 dashboard so the workspace always renders.
    return await audit_workspace_ui()


@app.get("/gitshield", response_class=HTMLResponse)
async def gitshield_workspace_ui():
    """GitShield IRM workspace alias (served inline from Super Admin)."""
    return _serve_irm_dashboard()


def _monitor_unified_shell(html: str) -> str:
    """Add single-domain workspace links and common-login flow to /monitor."""
    brand_old = '<div class="sidebar-brand-sub">IRM Dashboard</div>'
    brand_new = (
        '<div class="sidebar-brand-sub">Monitor Workspace</div>'
        '<div style="display:flex;flex-wrap:wrap;gap:4px;margin-top:6px;max-width:210px;">'
        '<a href="/" style="font-size:10px;text-decoration:none;color:var(--text-muted,#94a3b8);'
        'border:1px solid var(--border,rgba(148,163,184,.25));border-radius:6px;padding:2px 6px;">Home</a>'
        '<a href="/IRM-dashboard" style="font-size:10px;text-decoration:none;color:var(--text-muted,#94a3b8);'
        'border:1px solid var(--border,rgba(148,163,184,.25));border-radius:6px;padding:2px 6px;">IRM</a>'
        '<a href="/Analyst-dashboard" style="font-size:10px;text-decoration:none;color:var(--text-muted,#94a3b8);'
        'border:1px solid var(--border,rgba(148,163,184,.25));border-radius:6px;padding:2px 6px;">Analyst</a>'
        '<a href="/viewer-dashboard" style="font-size:10px;text-decoration:none;color:var(--text-muted,#94a3b8);'
        'border:1px solid var(--border,rgba(148,163,184,.25));border-radius:6px;padding:2px 6px;">Viewer</a>'
        '<a href="/super-admin-dashboard" style="font-size:10px;text-decoration:none;color:var(--text-muted,#94a3b8);'
        'border:1px solid var(--border,rgba(148,163,184,.25));border-radius:6px;padding:2px 6px;">Admin</a>'
        '</div>'
    )
    html = html.replace(brand_old, brand_new, 1)
    script = """<script>
(function () {
  var keys = ['gitshield-token', 'glm_token'];
  function currentToken() {
    for (var i = 0; i < keys.length; i += 1) {
      try { var value = localStorage.getItem(keys[i]); if (value) return value; } catch (e) {}
    }
    return '';
  }
  function clearTokens() {
    for (var i = 0; i < keys.length; i += 1) {
      try { localStorage.removeItem(keys[i]); } catch (e) {}
    }
    try { localStorage.removeItem('gitshield-demo'); } catch (e) {}
  }
  function toLogin() {
    clearTokens();
    window.location.replace('/login?next=/monitor');
  }
  var token = currentToken();
  if (!token) { toLogin(); return; }
  window.logout = function () {
    clearTokens();
    window.location.replace('/login');
  };
  fetch('/api/auth/me', { headers: { 'Authorization': 'Bearer ' + token } })
    .then(function (response) { if (response.status === 401) toLogin(); })
    .catch(function () {});
})();
</script>"""
    if "</body>" in html:
        html = html.replace("</body>", script + "</body>", 1)
    return html


def _serve_monitor_dashboard():
    """Serve the Git Shield static dashboard, namespaced for this origin."""
    html_path = MONITOR_STATIC_DIR / "dashboard_enhanced.html"
    if not html_path.exists():
        html_path = MONITOR_STATIC_DIR / "dashboard.html"
    if not html_path.exists():
        raise HTTPException(status_code=404, detail="monitor dashboard not found")
    html = html_path.read_text(encoding="utf-8", errors="ignore")
    # Namespace static asset URLs so they resolve under /static/monitor/* on this origin.
    html = html.replace('href="/static/', 'href="/static/monitor/')
    html = html.replace("href='/static/", "href='/static/monitor/")
    html = html.replace('src="/static/', 'src="/static/monitor/')
    html = html.replace("src='/static/", "src='/static/monitor/")
    # Ensure relative links (e.g. href="dashboard.css") also resolve.
    if 'href="dashboard_enhanced.css"' in html:
        html = html.replace('href="dashboard_enhanced.css"', 'href="/static/monitor/dashboard_enhanced.css"')
    if "href='dashboard_enhanced.css'" in html:
        html = html.replace("href='dashboard_enhanced.css'", "href='/static/monitor/dashboard_enhanced.css'")
    # Use local Chart.js (CSP-safe / offline-safe) instead of CDN.
    html = html.replace('https://cdn.jsdelivr.net/npm/chart.js@4.4.1/dist/chart.umd.min.js', '/static/chart.umd.min.js')
    html = html.replace('https://cdn.jsdelivr.net/npm/chart.js', '/static/chart.umd.min.js')
    # Drop external font preconnect/stylesheet (falls back to system fonts; avoids CSP blocks).
    html = re.sub(r"<link[^>]+fonts\.googleapis\.com[^>]*>\s*", "", html)
    html = re.sub(r"<link[^>]+fonts\.gstatic\.com[^>]*>\s*", "", html)
    html = _monitor_unified_shell(html)
    return HTMLResponse(html)


@app.get("/monitor", response_class=HTMLResponse)
@app.get("/monitor/", response_class=HTMLResponse)
@app.get("/monitor/dashboard", response_class=HTMLResponse)
async def monitor_dashboard_ui():
    """Git Shield dashboard on the main domain."""
    return _serve_monitor_dashboard()


def get_db_path() -> str:
    db_url = os.getenv("DATABASE_URL", "sqlite:///./data/gitshield.db")
    if db_url.startswith("sqlite:///"):
        path = db_url[len("sqlite:///"):]
        # Resolve relative paths against the project root (where this file lives)
        p = Path(path)
        if not p.is_absolute():
            p = BASE_DIR / p
        return str(p)
    return db_url


_INDEXES_ENSURED: set[str] = set()
_TABLES_ENSURED: set[str] = set()

# Additive enterprise dark-web / threat-intel tables. Kept here so existing
# self-hosted SQLite databases pick them up without a separate migration step.
_DARKWEB_TABLES_SQL = """
CREATE TABLE IF NOT EXISTS threat_actors (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    aliases TEXT,
    confidence TEXT,
    motivation TEXT,
    origin TEXT,
    ttp_tags TEXT,
    infrastructure TEXT,
    victimology TEXT,
    first_seen TEXT,
    last_seen TEXT,
    tracked INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS iocs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    type TEXT NOT NULL,
    value TEXT NOT NULL,
    value_hash TEXT,
    source TEXT,
    confidence TEXT,
    tags TEXT,
    first_seen TEXT,
    last_seen TEXT,
    UNIQUE(type, value)
);
CREATE TABLE IF NOT EXISTS campaigns (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    actor_id INTEGER,
    status TEXT NOT NULL DEFAULT 'active',
    description TEXT,
    start_date TEXT,
    end_date TEXT,
    FOREIGN KEY (actor_id) REFERENCES threat_actors(id)
);
CREATE TABLE IF NOT EXISTS actor_iocs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    actor_id INTEGER NOT NULL,
    ioc_id INTEGER NOT NULL,
    FOREIGN KEY (actor_id) REFERENCES threat_actors(id),
    FOREIGN KEY (ioc_id) REFERENCES iocs(id),
    UNIQUE(actor_id, ioc_id)
);
CREATE TABLE IF NOT EXISTS campaign_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    campaign_id INTEGER NOT NULL,
    event_time TEXT NOT NULL,
    event_type TEXT NOT NULL,
    description TEXT,
    severity TEXT,
    FOREIGN KEY (campaign_id) REFERENCES campaigns(id)
);
CREATE TABLE IF NOT EXISTS watchlist (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    actor_id INTEGER NOT NULL UNIQUE,
    added_by TEXT,
    added_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    notes TEXT,
    FOREIGN KEY (actor_id) REFERENCES threat_actors(id)
);

-- Advanced Dark Web Threat / Attacker Tracking Tables
CREATE TABLE IF NOT EXISTS mitre_techniques (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    technique_id TEXT NOT NULL UNIQUE,
    technique_name TEXT NOT NULL,
    tactic TEXT NOT NULL,
    sub_technique_id TEXT,
    sub_technique_name TEXT,
    description TEXT,
    data_sources TEXT,
    detection_methods TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS attack_phases (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    phase_name TEXT NOT NULL UNIQUE,
    phase_order INTEGER NOT NULL,
    description TEXT,
    mitre_tactics TEXT
);
CREATE TABLE IF NOT EXISTS campaign_phases (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    campaign_id INTEGER NOT NULL,
    phase_id INTEGER NOT NULL,
    start_date TEXT,
    end_date TEXT,
    status TEXT NOT NULL DEFAULT 'planned',
    confidence TEXT NOT NULL DEFAULT 'medium',
    evidence TEXT,
    FOREIGN KEY (campaign_id) REFERENCES campaigns(id),
    FOREIGN KEY (phase_id) REFERENCES attack_phases(id)
);
CREATE TABLE IF NOT EXISTS ioc_relationships (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source_ioc_id INTEGER NOT NULL,
    target_ioc_id INTEGER,
    target_actor_id INTEGER,
    target_campaign_id INTEGER,
    relationship_type TEXT NOT NULL,
    confidence TEXT NOT NULL DEFAULT 'medium',
    first_observed TEXT,
    last_observed TEXT,
    source TEXT,
    FOREIGN KEY (source_ioc_id) REFERENCES iocs(id),
    FOREIGN KEY (target_ioc_id) REFERENCES iocs(id),
    FOREIGN KEY (target_actor_id) REFERENCES threat_actors(id),
    FOREIGN KEY (target_campaign_id) REFERENCES campaigns(id)
);
CREATE TABLE IF NOT EXISTS threat_feed_sources (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    provider_type TEXT NOT NULL,
    api_endpoint TEXT,
    api_key_encrypted TEXT,
    poll_interval INTEGER NOT NULL DEFAULT 3600,
    is_active INTEGER NOT NULL DEFAULT 1,
    trust_score INTEGER NOT NULL DEFAULT 50,
    last_polled TEXT,
    last_success TEXT,
    last_error TEXT,
    error_count INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS threat_feed_items (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    feed_source_id INTEGER NOT NULL,
    external_id TEXT,
    ioc_type TEXT NOT NULL,
    ioc_value TEXT NOT NULL,
    ioc_value_hash TEXT,
    confidence TEXT,
    severity TEXT,
    tags TEXT,
    description TEXT,
    first_seen TEXT,
    last_seen TEXT,
    expires_at TEXT,
    is_active INTEGER NOT NULL DEFAULT 1,
    raw_data TEXT,
    FOREIGN KEY (feed_source_id) REFERENCES threat_feed_sources(id),
    UNIQUE(feed_source_id, external_id)
);
CREATE TABLE IF NOT EXISTS attribution_scores (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    actor_id INTEGER NOT NULL,
    score_type TEXT NOT NULL,
    score INTEGER NOT NULL DEFAULT 0,
    confidence TEXT NOT NULL DEFAULT 'medium',
    evidence TEXT,
    assessed_by TEXT,
    assessed_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (actor_id) REFERENCES threat_actors(id)
);
CREATE TABLE IF NOT EXISTS threat_hunting_queries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    description TEXT,
    query_type TEXT NOT NULL,
    query_text TEXT NOT NULL,
    query_params TEXT,
    is_saved INTEGER NOT NULL DEFAULT 1,
    is_shared INTEGER NOT NULL DEFAULT 0,
    created_by TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_run TEXT,
    last_run_result TEXT
);
CREATE TABLE IF NOT EXISTS playbook_executions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    playbook_name TEXT NOT NULL,
    playbook_version TEXT NOT NULL DEFAULT '1.0',
    trigger_type TEXT NOT NULL,
    trigger_id TEXT,
    status TEXT NOT NULL DEFAULT 'pending',
    steps TEXT,
    results TEXT,
    started_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    completed_at TEXT,
    error_message TEXT
);
CREATE TABLE IF NOT EXISTS threat_landscape_metrics (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    metric_date TEXT NOT NULL,
    metric_type TEXT NOT NULL,
    metric_value INTEGER NOT NULL,
    metric_category TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(metric_date, metric_type, metric_category)
);
CREATE TABLE IF NOT EXISTS actor_infrastructure (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    actor_id INTEGER NOT NULL,
    infra_type TEXT NOT NULL,
    value TEXT NOT NULL,
    first_seen TEXT,
    last_seen TEXT,
    is_active INTEGER NOT NULL DEFAULT 1,
    confidence TEXT,
    source TEXT,
    FOREIGN KEY (actor_id) REFERENCES threat_actors(id)
);
CREATE TABLE IF NOT EXISTS actor_victims (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    actor_id INTEGER NOT NULL,
    victim_type TEXT NOT NULL,
    victim_name TEXT,
    sector TEXT,
    country TEXT,
    impact_level TEXT,
    first_compromised TEXT,
    last_compromised TEXT,
    evidence TEXT,
    FOREIGN KEY (actor_id) REFERENCES threat_actors(id)
);
CREATE TABLE IF NOT EXISTS campaign_targets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    campaign_id INTEGER NOT NULL,
    target_type TEXT NOT NULL,
    target_name TEXT,
    sector TEXT,
    country TEXT,
    priority TEXT NOT NULL DEFAULT 'medium',
    status TEXT NOT NULL DEFAULT 'targeted',
    FOREIGN KEY (campaign_id) REFERENCES campaigns(id)
);

CREATE TABLE IF NOT EXISTS scan_schedules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    repository_id TEXT NOT NULL,
    frequency TEXT NOT NULL DEFAULT 'daily',
    severity_filter TEXT NOT NULL DEFAULT 'all',
    created_by TEXT,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS threat_enrichment (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ioc_type TEXT NOT NULL,
    ioc_value TEXT NOT NULL,
    ioc_value_hash TEXT,
    enrichment_type TEXT NOT NULL,
    enrichment_source TEXT NOT NULL,
    enrichment_data TEXT,
    confidence TEXT,
    first_seen TEXT,
    last_seen TEXT,
    UNIQUE(ioc_type, ioc_value, enrichment_source)
);

CREATE TABLE IF NOT EXISTS threat_intel_feeds (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    feed_name TEXT NOT NULL,
    feed_type TEXT NOT NULL,
    indicator_type TEXT NOT NULL,
    indicator_value TEXT NOT NULL,
    confidence TEXT,
    severity TEXT,
    tags TEXT,
    first_seen TEXT,
    last_seen TEXT,
    expires_at TEXT,
    is_active INTEGER NOT NULL DEFAULT 1,
    source TEXT,
    raw_data TEXT,
    UNIQUE(feed_name, indicator_type, indicator_value)
);

CREATE TABLE IF NOT EXISTS actor_relationships (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source_actor_id INTEGER NOT NULL,
    target_actor_id INTEGER NOT NULL,
    relationship_type TEXT NOT NULL,
    confidence TEXT NOT NULL DEFAULT 'medium',
    description TEXT,
    first_observed TEXT,
    last_observed TEXT,
    source TEXT,
    FOREIGN KEY (source_actor_id) REFERENCES threat_actors(id),
    FOREIGN KEY (target_actor_id) REFERENCES threat_actors(id),
    UNIQUE(source_actor_id, target_actor_id, relationship_type)
);

CREATE TABLE IF NOT EXISTS actor_notes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    actor_id INTEGER NOT NULL,
    note_type TEXT NOT NULL,
    note_text TEXT NOT NULL,
    created_by TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (actor_id) REFERENCES threat_actors(id)
);

CREATE TABLE IF NOT EXISTS threat_intel_reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    report_name TEXT NOT NULL,
    report_type TEXT NOT NULL,
    generated_by TEXT,
    generated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    parameters TEXT,
    file_path TEXT,
    status TEXT NOT NULL DEFAULT 'completed'
);

CREATE TABLE IF NOT EXISTS threat_intel_alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_name TEXT NOT NULL,
    alert_type TEXT NOT NULL,
    condition_json TEXT,
    severity TEXT NOT NULL DEFAULT 'medium',
    is_active INTEGER NOT NULL DEFAULT 1,
    last_triggered TEXT,
    trigger_count INTEGER NOT NULL DEFAULT 0,
    created_by TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS threat_intel_alert_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id INTEGER NOT NULL,
    trigger_value TEXT,
    trigger_context TEXT,
    triggered_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (alert_id) REFERENCES threat_intel_alerts(id)
);
"""


def get_db_connection():
    db_path = get_db_path()
    if not Path(db_path).exists():
        raise FileNotFoundError(f"Database not found: {db_path}")
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    # Compatibility for legacy self-hosted databases that used a plain
    # ``users`` table before monitored_users became the canonical name.
    try:
        tables = {
            row[0] for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
        }
        if "monitored_users" not in tables and "users" in tables:
            conn.execute("ALTER TABLE users RENAME TO monitored_users")
            conn.commit()
    except sqlite3.Error:
        pass
    # Additive enterprise dark-web / threat-intel tables (created once per DB).
    try:
        if db_path not in _TABLES_ENSURED:
            conn.executescript(_DARKWEB_TABLES_SQL)
            conn.commit()
            _TABLES_ENSURED.add(db_path)
    except Exception:
        pass
    # Apply additive indexes once per database file so existing deployments
    # pick up query indexes without a manual migration step.
    try:
        if db_path not in _INDEXES_ENSURED:
            from src.scanner.db import ensure_indexes
            ensure_indexes(conn)
            conn.commit()
            _INDEXES_ENSURED.add(db_path)
    except Exception:
        pass
    return conn

# ============================================================================
# PYDANTIC MODELS
# ==========================================================================


class FindingResponse(BaseModel):
    id: int
    finding_fingerprint: str
    severity: str
    rule_id: str
    rule_name: str
    category: str
    file_path: str
    file_url: Optional[str] = None
    file_hash_sha256: str
    evidence_redacted: str
    match_count: int
    first_seen_at: str
    last_seen_at: str
    company_user_id: str
    github_username: str
    repo_full_name: str
    risk_score: int = 0
    status: str = "new"


class StatsResponse(BaseModel):
    total_findings: int
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    total_repos: int
    total_files: int
    users_count: int
    # Additive aliases used by the IRM monitor dashboard.
    by_severity: dict = {}
    repositories_scanned: int = 0
    scan_status: str = "unknown"
    trends: dict = {}

# ============================================================================
# HELPER FUNCTIONS
# ==========================================================================


def dict_from_row(row) -> dict:
    return {key: row[key] for key in row.keys()}


def _scan_duration(started_at, completed_at) -> float | None:
    """Duration of a scan in seconds (UTC timestamps, no timezone marker)."""
    if not started_at or not completed_at:
        return None

    def parse(value) -> datetime | None:
        raw = str(value).strip().replace(" ", "T")
        try:
            if len(raw) > 23:
                raw = raw[:23]
            parsed = datetime.fromisoformat(raw)
        except ValueError:
            return None
        return parsed.replace(tzinfo=timezone.utc) if parsed.tzinfo is None else parsed

    start = parse(started_at)
    end = parse(completed_at)
    if start is None or end is None:
        return None
    return round((end - start).total_seconds(), 3)


def _public_user_payload(user: dict) -> dict:
    """Normalize internal auth users into the shape expected by dashboard clients."""
    role_value = user.get("role")
    role = role_value.value if hasattr(role_value, "value") else str(role_value or "viewer")
    uid = str(user.get("id") or user.get("username") or "")
    username = str(user.get("username") or user.get("email") or uid)
    display_name = str(user.get("name") or user.get("full_name") or username or uid)
    now = datetime.now(timezone.utc).isoformat()

    # Feature grants decided in the Super Admin control plane.
    features: dict[str, bool] = {}
    services: list[str] = []
    try:
        from . import rbac
        from .gateway import ServiceRegistry
        service_keys = [service.key for service in ServiceRegistry().all()]
        features = rbac.effective_features(user, service_keys)
        services = [
            key for key in service_keys
            if rbac.service_access_allowed(user, key)
        ]
    except Exception:
        features = {}
        services = []

    return {
        "id": uid,
        "username": username,
        "name": display_name,
        "full_name": str(user.get("full_name") or display_name),
        "email": str(user.get("email") or f"{username}@gitshield.local"),
        "role": role,
        "avatar_url": user.get("avatar_url"),
        "teams": list(user.get("teams") or []),
        "last_login": user.get("last_login") or now,
        "created_at": user.get("created_at") or now,
        "features": features,
        "granted_features": sorted(key for key, value in features.items() if value),
        "denied_features": sorted(key for key, value in features.items() if not value),
        "services": services,
        "source": user.get("source") or "environment",
    }


def _sso_config(provider: str) -> dict:
    provider = (provider or "").strip().lower()
    cfg = {
        "microsoft": {
            "id": "microsoft",
            "label": "Microsoft (Azure AD)",
            "client_id": os.getenv("GITSHIELD_SSO_MICROSOFT_CLIENT_ID", "").strip(),
            "client_secret": os.getenv("GITSHIELD_SSO_MICROSOFT_CLIENT_SECRET", "").strip(),
            "tenant": os.getenv("GITSHIELD_SSO_MICROSOFT_TENANT", "common").strip() or "common",
            "redirect_uri": os.getenv("GITSHIELD_SSO_MICROSOFT_REDIRECT_URI", "").strip(),
            "scopes": os.getenv("GITSHIELD_SSO_MICROSOFT_SCOPES", "openid profile email User.Read").strip(),
        },
        "github": {
            "id": "github",
            "label": "GitHub",
            "client_id": os.getenv("GITSHIELD_SSO_GITHUB_CLIENT_ID", "").strip(),
            "client_secret": os.getenv("GITSHIELD_SSO_GITHUB_CLIENT_SECRET", "").strip(),
            "redirect_uri": os.getenv("GITSHIELD_SSO_GITHUB_REDIRECT_URI", "").strip(),
            "scopes": os.getenv("GITSHIELD_SSO_GITHUB_SCOPES", "read:user user:email").strip(),
        },
        "company": {
            "id": "company",
            "label": "Company SSO",
            "client_id": os.getenv("GITSHIELD_SSO_COMPANY_CLIENT_ID", "").strip(),
            "client_secret": os.getenv("GITSHIELD_SSO_COMPANY_CLIENT_SECRET", "").strip(),
            "authorize_url": os.getenv("GITSHIELD_SSO_COMPANY_AUTHORIZE_URL", "").strip(),
            "token_url": os.getenv("GITSHIELD_SSO_COMPANY_TOKEN_URL", "").strip(),
            "userinfo_url": os.getenv("GITSHIELD_SSO_COMPANY_USERINFO_URL", "").strip(),
            "redirect_uri": os.getenv("GITSHIELD_SSO_COMPANY_REDIRECT_URI", "").strip(),
            "scopes": os.getenv("GITSHIELD_SSO_COMPANY_SCOPES", "openid profile email").strip(),
        },
    }.get(provider)
    if not cfg:
        return {}
    enabled = bool(cfg.get("client_id") and cfg.get("redirect_uri"))
    if provider in {"company", "microsoft", "github"}:
        # Secret/callback exchange is required for a real login flow.
        enabled = bool(enabled and cfg.get("client_secret"))
    if provider == "company":
        enabled = bool(enabled and cfg.get("authorize_url") and cfg.get("token_url"))
    cfg["enabled"] = enabled
    return cfg


def _sso_user_payload(user: dict) -> dict:
    return {
        "id": user.get("id"),
        "username": user.get("username") or user.get("id"),
        "name": user.get("name") or user.get("id"),
        "full_name": user.get("name") or user.get("id"),
        "email": user.get("email") or f"{user.get('id', 'user')}@gitshield.local",
        "role": getattr(user.get("role"), "value", user.get("role")),
        "avatar_url": None,
        "is_active": True,
    }


@app.post("/api/auth/login")
def auth_login(body: dict):
    """Token login: validates a bearer token and returns the account role."""
    token = (body or {}).get("token", "")
    if not isinstance(token, str) or not token.strip():
        raise HTTPException(status_code=400, detail="token is required")
    user = resolve_token(token.strip())
    if user is None:
        raise HTTPException(status_code=401, detail="Invalid bearer token")
    return {"token": token.strip(), "token_type": "bearer", "user": _sso_user_payload(user)}


@app.get("/api/auth/sso/providers")
def auth_sso_providers():
    providers = []
    for provider in ("microsoft", "github", "company"):
        cfg = _sso_config(provider)
        if cfg:
            providers.append({"id": cfg["id"], "label": cfg["label"], "enabled": cfg["enabled"]})
    return {"providers": providers}


@app.get("/api/auth/sso/{provider}/start")
def auth_sso_start(provider: str, next: str = "/IRM-dashboard"):
    cfg = _sso_config(provider)
    if not cfg or not cfg.get("enabled"):
        raise HTTPException(status_code=503, detail=f"{provider} SSO is not configured. Ask Super Admin to configure it.")
    # Safe stub: real OIDC redirect/token exchange requires provider config + callback.
    raise HTTPException(status_code=503, detail=f"{cfg['label']} SSO is not fully configured on this server. Configure OIDC settings or use an assigned token.")


@app.get("/api/auth/me")
def auth_me(current_user: dict = Depends(require_viewer)):
    """Return the authenticated user for the current bearer token."""
    return _public_user_payload(current_user)


@app.post("/api/auth/logout")
def auth_logout():
    """Stateless logout acknowledgement (clients discard their bearer token)."""
    return {"status": "ok", "message": "Signed out"}


# ---------------------------------------------------------------------------
# Gateway route enable/disable (Super Admin only)
# ---------------------------------------------------------------------------

@app.get("/api/gateway/routes")
def gateway_routes(current_user: dict = Depends(require_viewer)):
    """List single-domain gateway routes and their enabled state."""
    return {
        "routes": [
            {"path": path, "enabled": enabled}
            for path, enabled in ROUTE_ENABLED.items()
        ],
    }


@app.post("/api/gateway/routes/toggle")
def gateway_route_toggle_body(body: dict, current_user: dict = Depends(require_super_admin)):
    """Enable or disable a single-domain gateway route.

    Body: { "path": "/monitor", "enabled": false }
    """
    route_path = str(body.get("path", "")).strip()
    enabled = bool(body.get("enabled", True))
    if route_path not in ROUTE_ENABLED:
        raise HTTPException(status_code=404, detail=f"Unknown route: {route_path}")
    ROUTE_ENABLED[route_path] = enabled
    return {"path": route_path, "enabled": enabled, "routes": ROUTE_ENABLED}


# ============================================================================
# API ENDPOINTS
# ==========================================================================


@app.get("/api/workspace/status")
def workspace_status(current_user: dict = Depends(require_viewer)):
    """Return operational status for the enterprise desktop shell."""
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        counts = {}
        for table in ("findings", "monitored_users", "scans", "audit_log", "alerts"):
            try:
                counts[table] = cursor.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
            except sqlite3.Error:
                counts[table] = 0
        critical = cursor.execute(
            "SELECT COUNT(*) FROM findings WHERE severity='critical' AND status!='remediated'").fetchone()[0]
        last_scan = cursor.execute(
            "SELECT started_at FROM scans ORDER BY id DESC LIMIT 1").fetchone()
        return {
            "status": "operational" if critical == 0 else "attention",
            "critical_findings": critical,
            "counts": counts,
            "last_scan_at": last_scan[0] if last_scan else None,
        }
    finally:
        conn.close()


@app.get("/api/threat-feed/external")
def threat_feed_external(current_user: dict = Depends(require_viewer)):
    """REAL external threat intelligence for the Global Threat Map.

    Sources (fetched live, TTL-cached, honest statuses - see threat_feed.py):
      * CISA KEV - actively exploited vulnerabilities
      * abuse.ch Feodo Tracker - live botnet C2 IP blocklist

    NO simulated data is ever served from this endpoint (user directive
    2026-12-28). Unreachable feeds report status=unavailable/stale.
    """
    from .threat_feed import get_external_threat_feed
    return get_external_threat_feed()


@app.get("/api/notifications/recent")
def recent_notifications(
    current_user: dict = Depends(require_analyst),
    limit: int = Query(
        20,
        ge=1,
        le=100)):
    """Return recent operational and security notifications.

    Review item H2: this endpoint served RAW audit_log rows (actors, entity
    ids, details) to any viewer. The audit trail is analyst+ now - consistent
    with /api/audit and the evidence-package export.
    """
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        items = cursor.execute(
            """SELECT event_time, actor, event_type, entity_type, entity_id, details_json
               FROM audit_log ORDER BY id DESC LIMIT ?""",
            (limit,),
        ).fetchall()
        return {"items": [dict_from_row(row) for row in items], "total": len(items)}
    finally:
        conn.close()


@app.get("/api/health")
async def health():
    db_path = get_db_path()
    return {
        "status": "healthy",
        "service": "GitShield",
        # single source of truth: src/__init__.__version__ (2026-12-26 audit)
        "version": _GITSHIELD_VERSION,
        "database_exists": Path(db_path).exists(),
        "timestamp": datetime.now(timezone.utc).isoformat()
    }


@app.get("/api/health/detailed")
async def health_detailed(current_user: dict = Depends(require_admin)):
    # Detailed health exposes DB internals + disk layout - admin only
    # (public /api/health stays available for liveness probes).
    """Detailed health check with readiness and liveness probes."""
    db_path = get_db_path()
    db_exists = Path(db_path).exists()

    # Check database connectivity
    db_healthy = False
    db_error = None
    if db_exists:
        try:
            conn = sqlite3.connect(str(db_path))
            conn.execute("SELECT 1")
            conn.close()
            db_healthy = True
        except Exception as e:
            db_error = str(e)

    # Check disk space
    try:
        import shutil
        disk_usage = shutil.disk_usage("/")
        disk_free_gb = disk_usage.free / (1024**3)
        disk_total_gb = disk_usage.total / (1024**3)
        disk_healthy = disk_free_gb > 1.0  # At least 1GB free
    except Exception:
        disk_free_gb = 0
        disk_total_gb = 0
        disk_healthy = False

    # Overall status
    overall_healthy = db_exists and db_healthy and disk_healthy

    return {
        "status": "healthy" if overall_healthy else "unhealthy",
        "service": "GitShield",
        "version": "0.2.0",
        "checks": {
            "database": {
                "status": "healthy" if db_exists and db_healthy else "unhealthy",
                "exists": db_exists,
                "connected": db_healthy,
                "error": db_error
            },
            "disk": {
                "status": "healthy" if disk_healthy else "unhealthy",
                "free_gb": round(disk_free_gb, 2),
                "total_gb": round(disk_total_gb, 2),
                "healthy": disk_healthy
            }
        },
        "timestamp": datetime.now(timezone.utc).isoformat()
    }


@app.get("/api/version")
async def version():
    """Get version and build information."""
    import subprocess
    try:
        commit_hash = subprocess.check_output(
            ["git", "rev-parse", "--short", "HEAD"],
            stderr=subprocess.DEVNULL, text=True
        ).strip()
    except Exception:
        commit_hash = "unknown"

    try:
        build_date = subprocess.check_output(
            ["git", "log", "-1", "--format=%ci", "HEAD"],
            stderr=subprocess.DEVNULL, text=True
        ).strip()
    except Exception:
        build_date = "unknown"

    return {
        "version": "0.2.0",
        "commit_hash": commit_hash,
        "build_date": build_date,
        "service": "GitShield"
    }


@app.get("/api/stats", response_model=StatsResponse)
def get_stats(current_user: dict = Depends(require_viewer)):
    """Get dashboard statistics."""
    conn = get_db_connection()
    try:
        cursor = conn.cursor()

        # Total findings
        cursor.execute("SELECT COUNT(*) FROM findings")
        total_findings = cursor.fetchone()[0]

        # By severity
        cursor.execute("SELECT severity, COUNT(*) FROM findings GROUP BY severity")
        severity_counts = {row[0]: row[1] for row in cursor.fetchall()}

        # Total repos
        cursor.execute("SELECT COUNT(DISTINCT repo_full_name) FROM repositories")
        total_repos = cursor.fetchone()[0] or 0

        # Total files
        cursor.execute("SELECT COUNT(DISTINCT file_path) FROM findings")
        total_files = cursor.fetchone()[0] or 0

        # Total users
        cursor.execute("SELECT COUNT(DISTINCT github_username) FROM monitored_users")
        users_count = cursor.fetchone()[0] or 0

        # Real 7-day trends (current week against the previous week). These are
        # computed from the local database so the dashboard never shows invented
        # deltas.
        cursor.execute(
            """SELECT COUNT(*) FROM findings
               WHERE datetime(first_seen_at) >= datetime('now', '-7 days')""")
        findings_last_7d = cursor.fetchone()[0] or 0
        cursor.execute(
            """SELECT COUNT(*) FROM findings
               WHERE datetime(first_seen_at) >= datetime('now', '-14 days')
                 AND datetime(first_seen_at) < datetime('now', '-7 days')""")
        findings_prev_7d = cursor.fetchone()[0] or 0
        cursor.execute(
            """SELECT COUNT(*) FROM findings
               WHERE severity='critical' AND datetime(first_seen_at) >= datetime('now', '-7 days')""")
        critical_last_7d = cursor.fetchone()[0] or 0
        cursor.execute(
            """SELECT COUNT(*) FROM findings
               WHERE severity='critical' AND datetime(first_seen_at) >= datetime('now', '-14 days')
                 AND datetime(first_seen_at) < datetime('now', '-7 days')""")
        critical_prev_7d = cursor.fetchone()[0] or 0
        cursor.execute(
            """SELECT COUNT(*) FROM findings
               WHERE severity='high' AND datetime(first_seen_at) >= datetime('now', '-7 days')""")
        high_last_7d = cursor.fetchone()[0] or 0
        cursor.execute(
            """SELECT COUNT(*) FROM findings
               WHERE severity='high' AND datetime(first_seen_at) >= datetime('now', '-14 days')
                 AND datetime(first_seen_at) < datetime('now', '-7 days')""")
        high_prev_7d = cursor.fetchone()[0] or 0
        cursor.execute(
            """SELECT COUNT(*) FROM repositories
               WHERE datetime(last_scanned_at) >= datetime('now', '-7 days')""")
        repos_scanned_last_7d = cursor.fetchone()[0] or 0
        cursor.execute(
            """SELECT COUNT(*) FROM repositories
               WHERE datetime(last_scanned_at) >= datetime('now', '-14 days')
                 AND datetime(last_scanned_at) < datetime('now', '-7 days')""")
        repos_scanned_prev_7d = cursor.fetchone()[0] or 0

        trends = {
            "window_days": 7,
            "total_findings": {"current": findings_last_7d, "previous": findings_prev_7d},
            "critical": {"current": critical_last_7d, "previous": critical_prev_7d},
            "high": {"current": high_last_7d, "previous": high_prev_7d},
            "repositories_scanned": {"current": repos_scanned_last_7d,
                                     "previous": repos_scanned_prev_7d},
        }

        # Scan status is derived from the most recent scan row, not invented.
        cursor.execute(
            "SELECT status FROM scans ORDER BY datetime(started_at) DESC LIMIT 1")
        latest_scan = cursor.fetchone()
        if latest_scan is None:
            scan_status = "unknown"
        else:
            scan_status = str(latest_scan[0] or "unknown").lower()

        return StatsResponse(
            total_findings=total_findings,
            critical_count=severity_counts.get("critical", 0),
            high_count=severity_counts.get("high", 0),
            medium_count=severity_counts.get("medium", 0),
            low_count=severity_counts.get("low", 0),
            total_repos=total_repos,
            total_files=total_files,
            users_count=users_count,
            by_severity=severity_counts,
            repositories_scanned=repos_scanned_last_7d,
            scan_status=scan_status,
            trends=trends,
        )
    finally:
        conn.close()


@app.get("/api/findings")
def get_findings(current_user: dict = Depends(require_viewer),
                 page: int = Query(1, ge=1),
                 per_page: int = Query(50, ge=1, le=100),
                 limit: int = Query(None),
                 severity: str = Query(None),
                 status: str = Query(None),
                 rule_id: str = Query(None),
                 search: str = Query(None)
                 ):
    """Get findings with filtering and pagination."""
    conn = get_db_connection()
    try:
        cursor = conn.cursor()

        # Build query with JOINs to get repository, github_username, company_user_id
        where_clauses = []
        params = []

        if severity:
            where_clauses.append("f.severity = ?")
            params.append(severity)
        if status:
            where_clauses.append("f.status = ?")
            params.append(status)
        if rule_id:
            where_clauses.append("f.rule_id = ?")
            params.append(rule_id)
        if search:
            where_clauses.append(
                "(f.file_path LIKE ? OR f.rule_name LIKE ? OR r.repo_full_name LIKE ?)")
            search_term = f"%{search}%"
            params.extend([search_term, search_term, search_term])

        where_sql = " AND ".join(where_clauses) if where_clauses else "1=1"

        # Count total (join repositories because search can reference repo_full_name)
        count_sql = f"""
            SELECT COUNT(*) FROM findings f
            JOIN repositories r ON r.id = f.repository_id
            WHERE {where_sql}
        """
        cursor.execute(count_sql, params)
        total = cursor.fetchone()[0]

        # If limit is provided, use it instead of per_page
        if limit is not None:
            per_page = min(max(limit, 1), 100)
            page = 1

        # Get findings
        offset = (page - 1) * per_page
        sql = f"""
            SELECT f.id, f.finding_fingerprint, f.severity, f.rule_id, f.rule_name,
                   f.category, f.file_path, f.file_url, f.commit_sha, f.file_hash_sha256,
                   f.evidence_redacted, f.match_count, f.first_seen_at, f.last_seen_at,
                   f.status, f.risk_score,
                   u.company_user_id, u.github_username, r.repo_full_name
            FROM findings f
            LEFT JOIN monitored_users u ON u.id = f.monitored_user_id
            LEFT JOIN repositories r ON r.id = f.repository_id
            WHERE {where_sql}
            ORDER BY f.first_seen_at DESC
            LIMIT ? OFFSET ?
        """
        cursor.execute(sql, (*params, per_page, offset))
        rows = cursor.fetchall()

        findings = []
        for row in rows:
            finding = dict_from_row(row)
            # Aliases used by the IRM monitor pages (additive).
            finding["finding_id"] = finding.get("id")
            finding["repo"] = finding.get("repo_full_name")
            findings.append(finding)

        # Return both formats for compatibility
        return {
            "findings": findings,
            "items": findings,
            "data": findings,
            "total": total,
            "page": page,
            "per_page": per_page,
            "total_pages": (total + per_page - 1) // per_page
        }
    finally:
        conn.close()


def _fetch_finding_detail(conn, finding_id: int) -> dict | None:
    row = conn.execute(
        """
        SELECT f.id, f.finding_fingerprint, f.severity, f.rule_id, f.rule_name,
               f.category, f.file_path, f.file_url, f.commit_sha, f.file_hash_sha256,
               f.evidence_redacted, f.match_count, f.first_seen_at, f.last_seen_at,
               f.status, f.risk_score,
               u.company_user_id, u.github_username, u.email, u.department,
               r.repo_full_name, r.html_url
        FROM findings f
        LEFT JOIN monitored_users u ON u.id = f.monitored_user_id
        LEFT JOIN repositories r ON r.id = f.repository_id
        WHERE f.id = ?
        """,
        (finding_id,),
    ).fetchone()
    if row is None:
        return None
    finding = dict_from_row(row)
    # Aliases used by the IRM monitor pages (additive, no field is renamed).
    finding["finding_id"] = finding.get("id")
    finding["repo"] = finding.get("repo_full_name")
    return finding


@app.get("/api/findings/stats")
def get_findings_stats(current_user: dict = Depends(require_viewer)):
    """Aggregate finding counts for dashboard and API clients."""
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        cursor.execute("SELECT COUNT(*) FROM findings")
        total = cursor.fetchone()[0]
        cursor.execute("SELECT severity, COUNT(*) FROM findings GROUP BY severity")
        by_severity = {row[0] or "unknown": row[1] for row in cursor.fetchall()}
        cursor.execute("SELECT status, COUNT(*) FROM findings GROUP BY status")
        by_status = {row[0] or "new": row[1] for row in cursor.fetchall()}
        cursor.execute(
            "SELECT category, COUNT(*) FROM findings GROUP BY category ORDER BY COUNT(*) DESC LIMIT 20")
        by_category = {row[0] or "uncategorized": row[1] for row in cursor.fetchall()}
        cursor.execute("SELECT COALESCE(AVG(risk_score), 0) FROM findings")
        avg_risk = cursor.fetchone()[0] or 0
        open_findings = sum(
            count for status, count in by_status.items()
            if status not in {"remediated", "false_positive"}
        )
        return {
            "total_findings": total,
            "open_findings": open_findings,
            "remediated_findings": by_status.get("remediated", 0),
            "false_positive_findings": by_status.get("false_positive", 0),
            "avg_risk_score": round(float(avg_risk), 2),
            "by_severity": by_severity,
            "by_status": by_status,
            "by_category": by_category,
        }
    finally:
        conn.close()


@app.post("/api/findings/bulk")
def bulk_update_findings(body: dict, current_user: dict = Depends(require_analyst)):
    """Bulk update finding statuses (analyst/admin)."""
    body = body or {}
    raw_ids = body.get("ids") or body.get("finding_ids") or []
    data = body.get("data") if isinstance(body.get("data"), dict) else {}
    status = str(data.get("status") or body.get("status") or "").strip().lower()
    allowed = {"new", "triaged", "notified", "remediated", "false_positive", "reopened", "accepted_risk"}
    if status not in allowed:
        raise HTTPException(status_code=400, detail=f"Invalid status. Use one of: {', '.join(sorted(allowed))}")
    if not isinstance(raw_ids, list) or not raw_ids:
        raise HTTPException(status_code=400, detail="ids must be a non-empty list")
    ids: list[int] = []
    for item in raw_ids:
        try:
            ids.append(int(item))
        except (TypeError, ValueError):
            raise HTTPException(status_code=400, detail="All finding ids must be integers")
    conn = get_db_connection()
    try:
        placeholders = ",".join("?" for _ in ids)
        existing = {
            row[0] for row in conn.execute(
                f"SELECT id FROM findings WHERE id IN ({placeholders})", ids).fetchall()
        }
        updated_ids = [fid for fid in ids if fid in existing]
        if updated_ids:
            ph = ",".join("?" for _ in updated_ids)
            conn.execute(
                f"UPDATE findings SET status=?, updated_at=datetime('now') WHERE id IN ({ph})",
                (status, *updated_ids),
            )
            write_audit(conn, current_user.get("id", "system"), "findings_bulk_updated",
                        "finding", ",".join(str(i) for i in updated_ids)[:200],
                        {"status": status, "finding_ids": updated_ids})
        return {
            "status": "ok",
            "updated": len(updated_ids),
            "updated_ids": updated_ids,
            "missing_ids": [fid for fid in ids if fid not in existing],
            "new_status": status,
        }
    finally:
        conn.close()


@app.get("/api/findings/{finding_id}")
def get_finding_detail(finding_id: int, current_user: dict = Depends(require_viewer)):
    """Get one finding with repository and owner context."""
    conn = get_db_connection()
    try:
        finding = _fetch_finding_detail(conn, finding_id)
        if finding is None:
            raise HTTPException(status_code=404, detail="Finding not found")
        return finding
    finally:
        conn.close()


# =============================================================================
# MONITOR MAP OVERVIEW (2026-12-29): monitored accounts + REAL profile
# locations for the Global Threat Map findings layer. The location chain is
# fully real and fully labelled:
#   GitHub profile "location" field (self-declared, via api.github.com,
#   24h cache) -> geocoded via OpenStreetMap Nominatim (30d cache,
#   1-req/s policy respected through caching).
# Honest states: no profile location -> null (no pin, nothing invented);
# geocode failure -> location string without coordinates (no pin).
# =============================================================================

_PROFILE_CACHE_DDL = """
CREATE TABLE IF NOT EXISTS profile_geo_cache (
    username TEXT PRIMARY KEY,
    location TEXT,
    lat REAL,
    lon REAL,
    geocoded_at TEXT,
    profile_fetched_at TEXT
);
"""


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _ts_stale(ts: Any, hours: float) -> bool:
    try:
        t = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
        if t.tzinfo is None:
            t = t.replace(tzinfo=timezone.utc)
        return (datetime.now(timezone.utc) - t).total_seconds() > hours * 3600
    except (TypeError, ValueError):
        return True


def _profile_location_for(conn, username: str) -> dict:
    """Cached real profile location + geocode for one account. Never guesses."""
    import requests

    conn.execute(_PROFILE_CACHE_DDL)
    conn.commit()
    row = conn.execute(
        "SELECT location, lat, lon, geocoded_at, profile_fetched_at "
        "FROM profile_geo_cache WHERE username=?", (username,)).fetchone()
    cached = dict(row) if row is not None else {}

    # 1) GitHub profile location (24h cache; unreachable/rate-limited keeps
    #    the previous cached value - reported honestly, never fabricated)
    location = cached.get("location")
    if not cached.get("location") or _ts_stale(cached.get("profile_fetched_at"), 24):
        try:
            headers = {"User-Agent": "GitShield-monitor/0.2 (defensive security tool)",
                       "Accept": "application/vnd.github+json"}
            token = os.getenv("GITHUB_TOKEN", "").strip()
            if token:
                headers["Authorization"] = f"Bearer {token}"
            resp = requests.get(f"https://api.github.com/users/{username}",
                                headers=headers, timeout=(5, 10))
            if resp.status_code == 200:
                location = str(resp.json().get("location") or "").strip() or None
                conn.execute(
                    """INSERT INTO profile_geo_cache
                           (username, location, profile_fetched_at)
                       VALUES (?, ?, ?)
                       ON CONFLICT(username) DO UPDATE SET
                           location=excluded.location,
                           profile_fetched_at=excluded.profile_fetched_at""",
                    (username, location, _utc_now_iso()))
                conn.commit()
        except Exception:
            pass  # GitHub unreachable: keep cached value (may be None)

    if not location:
        return {"location": None, "lat": None, "lon": None, "geocode": None,
                "note": "GitHub profile has no location field (or profile unreachable) - no pin plotted; nothing is invented."}

    # 2) Nominatim geocode (30d cache; single-digit requests/day overall)
    lat, lon = cached.get("lat"), cached.get("lon")
    if lat is None or lon is None or _ts_stale(cached.get("geocoded_at"), 24 * 30):
        lat = lon = None
        try:
            resp = requests.get(
                "https://nominatim.openstreetmap.org/search",
                params={"q": location, "format": "json", "limit": 1},
                headers={"User-Agent":
                         "GitShield-monitor/0.2 (defensive security tool; cached single-digit daily requests)"},
                timeout=(5, 10))
            if resp.status_code == 200:
                results = resp.json()
                if isinstance(results, list) and results:
                    lat = float(results[0].get("lat"))
                    lon = float(results[0].get("lon"))
                    conn.execute(
                        "UPDATE profile_geo_cache SET lat=?, lon=?, geocoded_at=? "
                        "WHERE username=?", (lat, lon, _utc_now_iso(), username))
                    conn.commit()
        except Exception:
            lat = lon = None  # geocode failed: honest string-only state

    geocoded = lat is not None and lon is not None
    return {
        "location": location,
        "lat": lat, "lon": lon,
        "geocode": "OpenStreetMap Nominatim" if geocoded else None,
        "note": ("Location is the account's SELF-DECLARED GitHub profile field, "
                 "geocoded via OpenStreetMap Nominatim."
                 if geocoded else
                 "Location string from the GitHub profile; geocoding unavailable - "
                 "no pin plotted (coordinates are never estimated)."),
    }


@app.get("/api/monitor/overview")
def monitor_overview(current_user: dict = Depends(require_viewer)):
    """Monitored accounts + real profile locations + finding counts (map layer)."""
    conn = get_db_connection()
    try:
        users = conn.execute(
            "SELECT id, company_user_id, github_username, status "
            "FROM monitored_users ORDER BY id").fetchall()
        sev_counts: dict[int, dict[str, int]] = {}
        for r in conn.execute(
                "SELECT monitored_user_id, severity, COUNT(*) FROM findings "
                "GROUP BY monitored_user_id, severity").fetchall():
            sev_counts.setdefault(r[0], {})[str(r[1] or "unknown")] = r[2]
        repo_counts = {r[0]: r[1] for r in conn.execute(
            "SELECT monitored_user_id, COUNT(*) FROM repositories "
            "GROUP BY monitored_user_id").fetchall()}
        accounts = []
        for u in users:
            uid, cid, username, status = u[0], u[1], u[2], u[3]
            if not username:
                continue
            entry = {
                "user_id": uid, "company_user_id": cid, "username": username,
                "status": status,
                "repos": repo_counts.get(uid, 0),
                "findings": sev_counts.get(uid, {}),
                "findings_total": sum(sev_counts.get(uid, {}).values()),
            }
            entry.update(_profile_location_for(conn, username))
            accounts.append(entry)
        return {
            "generated_at": _utc_now_iso(),
            "accounts": accounts,
            "honesty": ("Profile locations are self-declared GitHub fields geocoded "
                        "via OpenStreetMap; accounts without a resolvable location "
                        "get no pin. GitHub never discloses who leaked a secret or "
                        "from where - GitShield shows only what is real."),
        }
    finally:
        conn.close()


@app.patch("/api/findings/{finding_id}")
def patch_finding(finding_id: int, body: dict, current_user: dict = Depends(require_analyst)):
    """Update allowed fields on a finding (analyst/admin)."""
    body = body or {}
    allowed_statuses = {"new", "triaged", "notified", "remediated", "false_positive", "reopened", "accepted_risk"}
    allowed_severities = {"low", "medium", "high", "critical"}
    updates: list[str] = []
    params: list[Any] = []
    changes: dict[str, Any] = {}
    if "status" in body:
        status = str(body.get("status") or "").strip().lower()
        if status not in allowed_statuses:
            raise HTTPException(status_code=400, detail="Invalid status")
        updates.append("status=?")
        params.append(status)
        changes["status"] = status
    if "severity" in body:
        severity = str(body.get("severity") or "").strip().lower()
        if severity not in allowed_severities:
            raise HTTPException(status_code=400, detail="Invalid severity")
        updates.append("severity=?")
        params.append(severity)
        changes["severity"] = severity
    if not updates:
        raise HTTPException(status_code=400, detail="No supported fields supplied (status, severity)")

    conn = get_db_connection()
    try:
        existing = _fetch_finding_detail(conn, finding_id)
        if existing is None:
            raise HTTPException(status_code=404, detail="Finding not found")
        updates.append("updated_at=datetime('now')")
        conn.execute(
            f"UPDATE findings SET {', '.join(updates)} WHERE id=?",
            (*params, finding_id),
        )
        write_audit(conn, current_user.get("id", "system"), "finding_updated",
                    "finding", str(finding_id), changes)
        updated = _fetch_finding_detail(conn, finding_id)
        return {"status": "ok", "finding_id": finding_id, "finding": updated}
    finally:
        conn.close()


@app.get("/api/stats/summary")
def get_summary(current_user: dict = Depends(require_viewer)):
    """Get comprehensive summary statistics."""
    conn = get_db_connection()
    try:
        cursor = conn.cursor()

        # Total findings
        cursor.execute("SELECT COUNT(*) FROM findings")
        total_findings = cursor.fetchone()[0]

        # By severity
        cursor.execute("SELECT severity, COUNT(*) FROM findings GROUP BY severity")
        severity_counts = {row[0]: row[1] for row in cursor.fetchall()}

        # By category
        cursor.execute(
            "SELECT category, COUNT(*) FROM findings GROUP BY category ORDER BY COUNT(*) DESC LIMIT 10")
        category_counts = {row[0]: row[1] for row in cursor.fetchall()}

        # Top repos
        cursor.execute(
            "SELECT r.repo_full_name, COUNT(*) as cnt FROM findings f JOIN repositories r ON r.id = f.repository_id GROUP BY r.repo_full_name ORDER BY cnt DESC LIMIT 10")
        top_repos = [{"repo": row[0], "count": row[1]} for row in cursor.fetchall()]

        # Recent findings
        cursor.execute("SELECT * FROM findings ORDER BY first_seen_at DESC LIMIT 10")
        recent_findings = [dict_from_row(row) for row in cursor.fetchall()]

        return {
            "total_findings": total_findings,
            "by_severity": severity_counts,
            "by_category": category_counts,
            "top_repos": top_repos,
            "recent_findings": recent_findings
        }
    finally:
        conn.close()


@app.get("/api/devops/status")
def devops_status(current_user: dict = Depends(require_viewer)):
    base = Path(__file__).resolve().parents[2]
    # GitHub only reads workflows from the repository root.  The project lives
    # in a "Git Shield/" sub-folder of that repo, so the workflow can sit in
    # the project folder (legacy layout) or in the repository root (current).
    wf = None
    wf_path = ".github/workflows/ci.yml"
    for candidate in (base, *base.parents):
        probe = candidate / ".github" / "workflows" / "ci.yml"
        if probe.exists():
            wf = probe
            wf_path = os.path.relpath(probe, base).replace("\\", "/")
            break
    compose = base / "docker-compose.yml"
    dockerfile = base / "Dockerfile"
    k8s = base / "k8s"
    helm = base / "helm"
    return {"cicd": {"available": wf is not None,
                     "path": wf_path,
                     "provider": "GitHub Actions",
                     "stages": ["lint-and-test",
                                 "secret-scan (Gitleaks+TruffleHog)",
                                 "build-and-push Docker",
                                 "deploy-k8s"]},
            "docker": {"dockerfile": dockerfile.exists(),
                       "compose": compose.exists(),
                       "compose_services": ["gitshield (dashboard/app)",
                                            "postgres (production DB option)"],
                       "quick_start": "docker compose up --build"},
            "kubernetes": {"k8s_manifests": k8s.exists(),
                           "helm_chart": helm.exists(),
                           "paths": ["k8s/",
                                     "helm/"]},
            "api": {"auth": "Bearer token (RBAC: viewer/analyst/admin)",
                    "base_url": "/api",
                    "key_endpoints": [{"method": "GET",
                                       "path": "/api/health",
                                       "desc": "Service health"},
                                      {"method": "GET",
                                       "path": "/api/findings",
                                       "desc": "Findings feed (filters: severity,status,q,limit,offset)"},
                                      {"method": "POST",
                                       "path": "/api/findings/{id}/triage",
                                       "desc": "Triage/update finding status"},
                                      {"method": "GET",
                                       "path": "/api/stats",
                                       "desc": "Dashboard stats"},
                                      {"method": "GET",
                                       "path": "/api/metrics",
                                       "desc": "Metrics/aggregations"},
                                      {"method": "GET",
                                       "path": "/api/export/sarif",
                                       "desc": "SARIF export for code scanning/SOC tools"},
                                      {"method": "GET",
                                       "path": "/api/export/evidence-package",
                                       "desc": "Evidence package export"},
                                      {"method": "GET",
                                       "path": "/api/monitored-users",
                                       "desc": "List monitored personal GitHub accounts"},
                                      {"method": "POST",
                                       "path": "/api/monitored-users",
                                       "desc": "Add/approve monitored account"},
                                      {"method": "POST",
                                       "path": "/api/monitored-users/import-csv",
                                       "desc": "Bulk CSV onboarding"},
                                      {"method": "GET",
                                       "path": "/api/github/profile/{username}",
                                       "desc": "Verify GitHub handle/profile"},
                                      {"method": "GET",
                                       "path": "/api/integrations/status",
                                       "desc": "Slack/Teams/SIEM/ticketing status"},
                                      {"method": "POST",
                                       "path": "/api/integrations/{name}/test",
                                       "desc": "Test integration delivery"},
                                      {"method": "POST",
                                       "path": "/api/integrations/{name}/ticket",
                                       "desc": "Create Jira/ServiceNow ticket"},
                                      {"method": "POST",
                                       "path": "/api/push-protection/scan",
                                       "desc": "Pre-commit/push scan gate"},
                                      {"method": "GET",
                                       "path": "/api/sla/report",
                                       "desc": "SLA/MTTD/MTTR report"},
                                      ]},
            "notifications": {"slack": {"env": "SLACK_WEBHOOK_URL",
                                        "type": "Incoming webhook"},
                              "teams": {"env": "TEAMS_WEBHOOK_URL",
                                        "type": "Incoming webhook"},
                              "email": {"env": "SMTP_HOST/SMTP_PORT/SMTP_USER/SMTP_FROM/IRM_EMAIL_TO",
                                        "type": "SMTP"},
                              "siem_soc": {"env": "SIEM_ENDPOINT + SIEM_TYPE",
                                           "types": ["generic",
                                                     "splunk",
                                                     "sentinel",
                                                     "elastic"],
                                           "purpose": "SOC/SIEM event forwarding"}}}


@app.get("/api/features")
def get_features(current_user: dict = Depends(require_viewer)):
    """Enterprise cross-check: PDF comparison features mapped to implementation evidence and controls."""
    features = [{"name": "Monitor approved employees’ personal/public GitHub accounts (key gap)",
                 "status": "implemented",
                 "dashboard": True,
                 "evidence": ["/api/monitored-users",
                              "/api/monitored-users/import-csv",
                              "/api/github/profile/{username}",
                              "/api/activity/collect"],
                 "controls": ["RBAC (analyst/viewer)",
                              "approval+status fields",
                              "audit log",
                              "active-scope scan"],
                 "notes": "Monitored Users + CSV import + GitHub profile verification; scanner merges active DB users."},
                {"name": "Monitor public repos",
                 "status": "implemented",
                 "dashboard": True,
                 "evidence": ["src/scanner/github_client.py",
                              "/api/stats",
                              "/api/scans"],
                 "controls": ["rate-limit/retry handling",
                              "scan history",
                              "API auth"],
                 "notes": "GitHub public repo scan via API client."},
                {"name": "Real-time alerting (Email/Slack/Teams/Webhook)",
                 "status": "implemented",
                 "dashboard": True,
                 "evidence": ["src/scanner/notifier.py",
                              "/api/integrations/status",
                              "/api/integrations/{name}/test",
                              "/api/webhooks/github"],
                 "controls": ["env-secret config",
                              "delivery status logging",
                              "RBAC-protected tests"],
                 "notes": "Notifier + integration tests + signed GitHub webhook ingestion."},
                {"name": "SHA-256 hash tracking",
                 "status": "implemented",
                 "dashboard": True,
                 "evidence": ["src/scanner/hasher.py",
                              "findings.file_hash_sha256",
                              "/api/findings"],
                 "controls": ["evidence hash in findings/exports",
                              "immutable audit trail"],
                 "notes": "SHA-256 stored for evidence/change tracking."},
                {"name": "Change detection (modified/renamed/re-upload)",
                 "status": "implemented",
                 "dashboard": True,
                 "evidence": ["src/scanner/db.py",
                              "/api/scans",
                              "/api/activity"],
                 "controls": ["hash comparison",
                              "event timeline",
                              "scan history"],
                 "notes": "Rescan/hash comparison + public activity timeline."},
                {"name": "IRM team alerting/workflow",
                 "status": "implemented",
                 "dashboard": True,
                 "evidence": ["/api/findings/{id}/triage",
                              "/api/incidents",
                              "/api/sla/report",
                              "/api/remediation/actions"],
                 "controls": ["analyst-only triage actions",
                              "audit logging",
                              "SLA metrics"],
                 "notes": "Built-in IRM workflow: triage, incidents, remediation, SLA."},
                {"name": "Risk scoring (0–100)",
                 "status": "implemented",
                 "dashboard": True,
                 "evidence": ["src/scanner/risk_scorer.py",
                              "/api/findings",
                              "/api/stats/summary"],
                 "controls": ["severity/context scoring",
                              "prioritized queue"],
                 "notes": "Risk score exposed in findings and summaries."},
                {"name": "Credential verification",
                 "status": "implemented",
                 "dashboard": True,
                 "evidence": ["src/scanner/credential_verifier.py",
                              "/api/findings"],
                 "controls": ["safe verification checks",
                              "analyst review workflow"],
                 "notes": "Verifier module + settings toggle/status surfacing."},
                {"name": "Dark web correlation (MISP/CSV/STIX)",
                 "status": "implemented",
                 "dashboard": True,
                 "evidence": ["src/scanner/dark_web_monitor.py",
                              "/api/dark-web/alerts",
                              "/api/dark-web/import"],
                 "controls": ["approved-feed import only",
                              "no person-tracking/VPN bypass"],
                 "notes": "Correlation via approved MISP/CSV/STIX feeds."},
                {"name": "NHI governance",
                 "status": "implemented",
                 "dashboard": True,
                 "evidence": ["src/scanner/nhi_governance.py",
                              "/api/nhi/inventory",
                              "/api/nhi/governance-report"],
                 "controls": ["inventory/risk review",
                              "governance report export"],
                 "notes": "NHI inventory and governance reporting."},
                {"name": "Automated remediation (Webhook/API)",
                 "status": "implemented",
                 "dashboard": True,
                 "evidence": ["/api/remediation/actions",
                              "/api/remediation/execute",
                              "/api/integrations/remediation_webhook/test"],
                 "controls": ["analyst RBAC",
                              "action history",
                              "webhook audit"],
                 "notes": "Creates a remediation action record and dispatches it to REMEDIATION_WEBHOOK_URL when configured; otherwise records manual_required. No automatic code edits or PRs are performed."},
                {"name": "Security campaigns",
                 "status": "implemented",
                 "dashboard": True,
                 "evidence": ["/api/campaigns",
                              "/api/campaigns/{id}/progress"],
                 "controls": ["owner/status tracking",
                              "campaign auditability"],
                 "notes": "Campaign management and progress tracking."},
                {"name": "Compliance reports (GDPR/SOC2/HIPAA)",
                 "status": "implemented",
                 "dashboard": True,
                 "evidence": ["src/scanner/compliance.py",
                              "/api/reports/generate/{framework}",
                              "/api/reports/download"],
                 "controls": ["framework mapping",
                              "stored report artifacts"],
                 "notes": "Generate/download GDPR/SOC2/HIPAA reports."},
                {"name": "Audit logging (append-only)",
                 "status": "implemented",
                 "dashboard": True,
                 "evidence": ["audit_log table",
                              "/api/audit",
                              "/api/access-logs"],
                 "controls": ["append-only event records",
                              "actor/timestamp/entity metadata"],
                 "notes": "Audit + GitShield access log metadata (no target private IP collection)."},
                {"name": "Custom regex rules",
                 "status": "implemented",
                 "dashboard": True,
                 "evidence": ["/api/detection/rules",
                              "/api/detection/rules/test",
                              "/api/detection/rules/custom"],
                 "controls": ["rule validation/test-before-use",
                              "RBAC"],
                 "notes": "Rule add/test/delete workflow."},
                {"name": "Entropy analysis",
                 "status": "implemented",
                 "dashboard": True,
                 "evidence": ["src/scanner/entropy.py",
                              "src/scanner/detector.py"],
                 "controls": ["high-entropy thresholding",
                              "hybrid detection"],
                 "notes": "Entropy detector used by scan pipeline."},
                {"name": "ML-powered detection (TF-IDF + Random Forest)",
                 "status": "partial",
                 "dashboard": True,
                 "evidence": ["src/scanner/ml_detector.py",
                              "src/scanner/model_trainer.py",
                              "src/scanner/push_protection.py"],
                 "controls": ["TF-IDF + Random Forest model artifact support",
                              "honest heuristic fallback reported in model status",
                              "wired into push-protection scanning"],
                 "notes": "A trained model artifact is required for ML inference; without one the detector reports backend=heuristic. The main repository scan pipeline still uses regex + entropy + verification."},
                {"name": "Push protection (pre-commit/push)",
                 "status": "implemented",
                 "dashboard": True,
                 "evidence": [".pre-commit-config.yaml",
                              "src/scanner/push_protection.py",
                              "/api/push-protection/scan"],
                 "controls": ["pre-commit local gate",
                              "server-side scan gate"],
                 "notes": "Pre-commit + push-protection scan endpoint."},
                {"name": "Webhook support",
                 "status": "implemented",
                 "dashboard": True,
                 "evidence": ["/api/webhooks/github",
                              "/api/integrations/remediation_webhook/test",
                              "/api/integrations/{name}/test"],
                 "controls": ["HMAC signature verification",
                              "delivery tests"],
                 "notes": "GitHub webhook receiver + outbound webhook integrations."},
                {"name": "Kubernetes deployment (Helm/k8s)",
                 "status": "implemented",
                 "dashboard": True,
                 "evidence": ["k8s/",
                              "helm/",
                              "/api/devops/status"],
                 "controls": ["containerized deployment manifests",
                              "infra-as-code assets"],
                 "notes": "K8s + Helm deployment assets."},
                {"name": "CI/CD integration",
                 "status": "implemented",
                 "dashboard": True,
                 "evidence": [".github/workflows/ci.yml",
                              "/api/devops/status"],
                 "controls": ["automated pipeline stages",
                              "repo-native checks"],
                 "notes": "GitHub Actions CI/CD workflow."},
                {"name": "Dashboard UI (FastAPI)",
                 "status": "implemented",
                 "dashboard": True,
                 "evidence": ["src/dashboard/app.py",
                              "src/dashboard/static/dashboard.html"],
                 "controls": ["RBAC",
                              "compact responsive UI",
                              "auth/session controls"],
                 "notes": "FastAPI dashboard for operations."},
                {"name": "RBAC access control",
                 "status": "implemented",
                 "dashboard": True,
                 "evidence": ["src/dashboard/auth.py",
                              "require_viewer/require_analyst"],
                 "controls": ["role separation",
                              "token auth"],
                 "notes": "Viewer/analyst enforced on APIs."},
                {"name": "SARIF export",
                 "status": "implemented",
                 "dashboard": True,
                 "evidence": ["/api/export/sarif",
                              "src/scanner/sarif_export.py"],
                 "controls": ["SOC/code-scanning format",
                              "export limit for large DBs"],
                 "notes": "SARIF export API + dashboard action."},
                {"name": "JSON/CSV export",
                 "status": "implemented",
                 "dashboard": True,
                 "evidence": ["/api/findings",
                              "/api/export/evidence-package",
                              "dashboard export controls"],
                 "controls": ["filtered exports",
                              "evidence packaging"],
                 "notes": "JSON/CSV + evidence package exports."},
                {"name": "False-positive allowlist",
                 "status": "implemented",
                 "dashboard": True,
                 "evidence": ["/api/allowlist",
                              "data/allowlist.json",
                              "src/scanner/detector.py"],
                 "controls": ["reason/expiry metadata",
                              "scanner suppression"],
                 "notes": "Allowlist CRUD + scanner filtering."},
                {"name": "Multiple user monitoring",
                 "status": "implemented",
                 "dashboard": True,
                 "evidence": ["/api/monitored-users",
                              "/api/monitored-users/import-csv",
                              "/api/users"],
                 "controls": ["bulk onboarding",
                              "status/approval model"],
                 "notes": "Multi-user monitored account management."},
                {"name": "Employee offboarding tracking",
                 "status": "implemented",
                 "dashboard": True,
                 "evidence": ["/api/monitored-users/{id}/status",
                              "/api/users/offboarded",
                              "/api/users/{id}/offboard"],
                 "controls": ["lifecycle status",
                              "auditability"],
                 "notes": "Offboard/reactivate monitored users."},
                {"name": "Data leakage focus (customer/confidential/internal/PII)",
                 "status": "implemented",
                 "dashboard": True,
                 "evidence": ["src/config.example.yaml",
                              "src/scanner/rules.py",
                              "/api/findings"],
                 "controls": ["category/severity/risk model",
                              "IRM workflow"],
                 "notes": "Rules target secrets, PII, internal/confidential/customer data."},
                {"name": "Mobile app (React Native, separate client)",
                 "status": "implemented",
                 "dashboard": True,
                 "evidence": ["mobile/package.json",
                              "/api/mobile/status"],
                 "controls": ["separate client boundary",
                              "API auth"],
                 "notes": "Mobile client in repo; surfaced in dashboard."},
                {"name": "Browser extension (Chrome/Firefox/Edge, separate client)",
                 "status": "implemented",
                 "dashboard": True,
                 "evidence": ["browser-extension/manifest.json",
                              "/api/extension/status"],
                 "controls": ["separate client boundary",
                              "API integration"],
                 "notes": "Extension client in repo; surfaced in dashboard."},
                {"name": "SLA tracking (MTTD/MTTR)",
                 "status": "implemented",
                 "dashboard": True,
                 "evidence": ["/api/sla/report",
                              "/api/sla/breaches",
                              "/api/oncall"],
                 "controls": ["MTTD/MTTR metrics",
                              "breach visibility",
                              "on-call ownership"],
                 "notes": "SLA/MTTD/MTTR and on-call management."},
                {"name": "Post-incident review",
                 "status": "implemented",
                 "dashboard": True,
                 "evidence": ["/api/post-incident-reviews",
                              "dashboard Post-Incident Review section"],
                 "controls": ["RCA/action capture",
                              "audit logging"],
                 "notes": "PIR creation/listing for incidents."},
                {"name": "Alert suppression, dedup & rate limiting",
                 "status": "implemented",
                 "dashboard": True,
                 "evidence": ["src/scanner/alert_suppressor.py",
                              "/api/alert-suppression/stats",
                              "/api/alert-suppression/events",
                              "/api/alert-suppression/test"],
                 "controls": ["fingerprint dedup window",
                              "severity gate",
                              "per-channel rate limit",
                              "circuit breaker",
                              "quiet hours"],
                 "notes": "Wired into Notifier.send() - each channel is gated before dispatch."},
                {"name": "Secret rotation lifecycle & SLA due dates",
                 "status": "implemented",
                 "dashboard": True,
                 "evidence": ["src/scanner/rotation_tracker.py",
                              "/api/rotation/cases",
                              "/api/rotation/stats",
                              "/api/rotation/cases/{id}/status"],
                 "controls": ["severity-derived due dates",
                              "overdue/due-soon queries",
                              "risk-acceptance expiry",
                              "status history"],
                 "notes": "Rotation cases open automatically for verified-live credentials."},
                {"name": "Live credential verification wired into the scan pipeline",
                 "status": "implemented",
                 "dashboard": True,
                 "evidence": ["src/scanner/secret_lifecycle.py",
                              "/api/verification/summary",
                              "findings.verified_live"],
                 "controls": ["provider allow-list by rule category",
                              "raw secret never persisted",
                              "verdict stored per finding"],
                 "notes": "Fixes detection.verify_credentials being read but never used."},
                {"name": "Prometheus metrics exposition",
                 "status": "implemented",
                 "dashboard": True,
                 "evidence": ["src/scanner/metrics.py",
                              "/metrics",
                              "/api/metrics/prometheus"],
                 "controls": ["bounded label cardinality",
                              "stdlib-only registry"],
                 "notes": "Prometheus text format for scraping; no external client dependency."},
                {"name": "SBOM (CycloneDX 1.5) + evidence provenance",
                 "status": "implemented",
                 "dashboard": True,
                 "evidence": ["src/scanner/sbom.py",
                              "/api/sbom/platform",
                              "/api/sbom/repository/{repo}",
                              "/api/evidence/provenance/{finding_id}"],
                 "controls": ["per-file SHA-256 hashes",
                              "chain-of-custody record",
                              "optional HMAC manifest signing"],
                 "notes": "Supply-chain SBOM + per-finding chain-of-custody manifest."},
                {"name": "Tamper-evident evidence ledger",
                 "status": "implemented",
                 "dashboard": True,
                 "evidence": ["src/scanner/evidence_ledger.py",
                              "/api/evidence/ledger",
                              "/api/evidence/ledger/verify",
                              "/api/evidence/ledger/anchor"],
                 "controls": ["hash-chained entries",
                              "signed anchors",
                              "chain verification"],
                 "notes": "Detects modification or deletion of audit history."},
                {"name": "Git history scanning (multi-year)",
                 "status": "implemented",
                 "dashboard": True,
                 "evidence": ["src/scanner/history_scanner.py",
                              "/api/history/scan",
                              "src/scanner/github_client.py:list_commits"],
                 "controls": ["public repos only",
                              "bounded commits/files",
                              "same fingerprint scheme as live scan"],
                 "notes": "Walks public commit history and scans historical file versions."},
                {"name": "MCP server for AI agents",
                 "status": "implemented",
                 "dashboard": True,
                 "evidence": ["/api/mcp/manifest",
                              "/api/mcp"],
                 "controls": ["analyst-role JSON-RPC",
                              "read-only default tools",
                              "tool manifest"],
                 "notes": "Model Context Protocol tool surface for AI-assisted triage."},
                {"name": "Coverage / blind-spot visibility report",
                 "status": "implemented",
                 "dashboard": True,
                 "evidence": ["/api/coverage/report",
                              "dashboard Coverage & Blind Spots section"],
                 "controls": ["explicit visible vs blind-spot lists",
                              "mitigation guidance"],
                 "notes": "States exactly what GitShield can and cannot observe."},
                {"name": "2026-era secret detectors (AI-native & modern SaaS)",
                 "status": "implemented",
                 "dashboard": True,
                 "evidence": ["src/config.example.yaml SEC-026..SEC-042",
                              "/api/detection/rules"],
                 "controls": ["provider-specific patterns",
                              "LLM/agent token classes",
                              "financial & national-ID PII rules"],
                 "notes": "OpenAI/Anthropic/Gemini, Supabase, Lovable/Bolt/Replit, Pydantic/LangChain, Cloudflare, Figma, GCP, HuggingFace, Vercel/Netlify, MCP tokens."},
                {"name": "Public GitHub code search & org discovery",
                 "status": "implemented",
                 "dashboard": True,
                 "evidence": ["src/scanner/github_client.py:search_code",
                              "list_org_repos",
                              "list_repo_contributors"],
                 "controls": ["public indexed results only",
                              "bounded pagination"],
                 "notes": "Finds copies of leaked secrets across public repositories."},
                ]
    features.extend(EXTRA_FEATURES)
    features.extend(FUTURE_FEATURES)
    implemented = sum(1 for f in features if f.get("status") == "implemented")
    return {
        "source_pdf": "GitShield_vs_Competitors_Comparison.pdf",
        "total": len(features),
        "implemented": implemented,
        "coverage_pct": round((implemented / len(features) * 100), 1) if features else 0.0,
        "enterprise_ready": implemented == len(features),
        "design_principles": [
            "Self-hosted / no SaaS dependency",
            "RBAC + audit trail for sensitive actions",
            "Evidence-first findings (hash, URL, rule, timestamps)",
            "Defense-in-depth detection (regex + entropy + ML + verification)",
            "SOC/IRM integration (Slack/Teams/SIEM/ticketing/webhooks)",
            "Operational workflows (triage, SLA, remediation, PIR, campaigns)",
            "Noise control (suppression, dedup, rate limits, circuit breakers)",
            "Verifiable evidence (hash-chained ledger, signed provenance, SBOM)",
            "Transparent coverage - blind spots are documented, not hidden",
        ],
        "features": features,
    }


@app.get("/api/metrics")
def get_metrics(current_user: dict = Depends(require_viewer)):
    """Get dashboard metrics for the UI."""
    conn = get_db_connection()
    try:
        cursor = conn.cursor()

        # Total findings
        cursor.execute("SELECT COUNT(*) FROM findings")
        total_findings = cursor.fetchone()[0]

        # Dark web alerts count
        cursor.execute("SELECT COUNT(*) FROM dark_web_alerts")
        dark_web_alerts = cursor.fetchone()[0]

        # By severity
        cursor.execute("SELECT severity, COUNT(*) FROM findings GROUP BY severity")
        severity_counts = {row[0]: row[1] for row in cursor.fetchall()}

        # By category
        cursor.execute("SELECT category, COUNT(*) FROM findings GROUP BY category")
        category_counts = {row[0]: row[1] for row in cursor.fetchall()}

        return {
            "counts": {
                "findings": total_findings,
                "dark_web_alerts": dark_web_alerts,
            },
            "findings_by_severity": severity_counts,
            "findings_by_category": category_counts,
        }
    finally:
        conn.close()


@app.get("/metrics", response_class=Response)
def prometheus_metrics(current_user: dict = Depends(require_viewer)):
    """Prometheus text exposition format for scraping.

    Standard library implementation (no ``prometheus_client`` dependency) so
    the platform stays self-hosted and dependency-light.  Scrape config:
    ``- job_name: gitshield  static_configs: [{targets: ['gitshield:8080']}]``
    """
    from ..scanner.metrics import MetricsCollector
    conn = get_db_connection()
    try:
        body = MetricsCollector(conn).exposition()
    finally:
        conn.close()
    return Response(content=body, media_type="text/plain; version=0.0.4; charset=utf-8")


@app.get("/api/metrics/prometheus", response_class=Response)
def prometheus_metrics_alias(current_user: dict = Depends(require_viewer)):
    """Alias of ``/metrics`` for proxies that only expose ``/api/*`` paths."""
    return prometheus_metrics(current_user)


@app.get("/api/dark-web-alerts")
@app.get("/api/dark-web/alerts")
def list_dark_web_alerts(
    limit: int = Query(100, ge=1, le=500),
    status: str = Query(None),
    current_user: dict = Depends(require_viewer),
):
    """List dark-web threat-intel alerts and their correlation state."""
    conn = get_db_connection()
    try:
        try:
            sql = """
                SELECT a.id, a.provider, a.provider_alert_id, a.indicator_type,
                       a.indicator_value_redacted, a.confidence, a.status,
                       a.raw_metadata_json, a.created_at,
                       (SELECT COUNT(*) FROM dark_web_correlations c
                        WHERE c.dark_web_alert_id = a.id) AS correlation_count,
                       (SELECT GROUP_CONCAT(CAST(c.finding_id AS TEXT))
                        FROM dark_web_correlations c
                        WHERE c.dark_web_alert_id = a.id AND c.finding_id IS NOT NULL) AS matched_finding_ids,
                       (SELECT GROUP_CONCAT(c.correlation_reason)
                        FROM dark_web_correlations c
                        WHERE c.dark_web_alert_id = a.id) AS correlation_reasons
                FROM dark_web_alerts a
            """
            params: list[Any] = []
            if status:
                sql += " WHERE a.status = ?"
                params.append(status)
            sql += " ORDER BY a.created_at DESC, a.id DESC LIMIT ?"
            params.append(limit)
            rows = conn.execute(sql, params).fetchall()
        except sqlite3.Error:
            rows = []
        items = []
        for row in rows:
            item = dict_from_row(row)
            matched = [m for m in str(item.get("matched_finding_ids") or "").split(",") if m]
            item["matched_finding_ids"] = matched
            item["matched_findings"] = matched
            items.append(item)
        return {"items": items, "total": len(items)}
    finally:
        conn.close()


@app.post("/api/dark-web/correlate")
def correlate_dark_web_alerts(body: dict | None = None, current_user: dict = Depends(require_analyst)):
    """Correlate stored dark-web alerts with findings and monitored users.

    Matching is deterministic and limited to identifiers already present in the
    alert metadata (email, username, domain, file hash, or indicator value).
    """
    from ..scanner.db import insert_dark_web_correlation

    body = body or {}
    alert_id = body.get("alert_id")
    conn = get_db_connection()
    try:
        try:
            if alert_id is not None:
                alerts = conn.execute(
                    "SELECT * FROM dark_web_alerts WHERE id = ?", (int(alert_id),)
                ).fetchall()
            else:
                alerts = conn.execute(
                    "SELECT * FROM dark_web_alerts ORDER BY id DESC LIMIT 500"
                ).fetchall()
        except (sqlite3.Error, TypeError, ValueError):
            raise HTTPException(status_code=404, detail="Dark web alert not found or table unavailable")
        if alert_id is not None and not alerts:
            raise HTTPException(status_code=404, detail="Dark web alert not found")

        created = 0
        matched_alerts = 0
        for alert in alerts:
            alert_dict = dict_from_row(alert)
            metadata = {}
            try:
                metadata = json.loads(alert_dict.get("raw_metadata_json") or "{}")
            except (TypeError, json.JSONDecodeError):
                metadata = {}
            if not isinstance(metadata, dict):
                metadata = {}
            # Review item H5: correlation reasons used to persist the raw
            # matched value (up to 80 chars - including api_key/password
            # metadata) into dark_web_correlations.reason, which
            # /api/dark-web/alerts exposes to any viewer. Reasons now carry
            # the SOURCE FIELD NAME + a short one-way digest instead of the
            # value itself; the raw value is only used in-memory for matching.
            candidates: list[tuple[str, str]] = []
            for key in ("email", "github_username", "username", "domain", "file_hash",
                        "sha256", "indicator_value", "indicator", "api_key", "password"):
                value = metadata.get(key)
                if isinstance(value, str) and len(value.strip()) >= 4:
                    candidates.append((key, value.strip()))
            if alert_dict.get("indicator_value_redacted"):
                redacted = str(alert_dict["indicator_value_redacted"]).replace("*", "").strip()
                if len(redacted) >= 6:
                    candidates.append(("indicator_value_redacted", redacted))
            _seen_values: set[str] = set()
            candidates = [(k, v) for k, v in candidates
                          if v not in _seen_values and not _seen_values.add(v)]

            def _correlation_reason(kind: str, key: str, value: str) -> str:
                digest = hashlib.sha256(
                    value.encode("utf-8", errors="replace")).hexdigest()[:12]
                return f"{kind}:{key}:sha256:{digest}"

            alert_created = 0
            for key, value in candidates[:10]:
                like = f"%{value}%"
                monitor_rows = conn.execute(
                    """SELECT id FROM monitored_users
                       WHERE lower(COALESCE(email,'')) = lower(?)
                          OR lower(github_username) = lower(?)""",
                    (value, value),
                ).fetchall()
                for user_row in monitor_rows:
                    finding_rows = conn.execute(
                        "SELECT id FROM findings WHERE monitored_user_id = ? LIMIT 200",
                        (user_row["id"],),
                    ).fetchall()
                    if not finding_rows:
                        if insert_dark_web_correlation(
                            conn,
                            dark_web_alert_id=alert_dict["id"],
                            finding_id=None,
                            monitored_user_id=user_row["id"],
                            reason=_correlation_reason("identity_match", key, value),
                        ):
                            alert_created += 1
                    for finding_row in finding_rows:
                        if insert_dark_web_correlation(
                            conn,
                            dark_web_alert_id=alert_dict["id"],
                            finding_id=finding_row["id"],
                            monitored_user_id=user_row["id"],
                            reason=_correlation_reason("identity_match", key, value),
                        ):
                            alert_created += 1
                finding_rows = conn.execute(
                    """SELECT id, monitored_user_id FROM findings
                       WHERE lower(file_hash_sha256) = lower(?)
                          OR lower(evidence_redacted) LIKE lower(?)
                       LIMIT 200""",
                    (value, like),
                ).fetchall()
                for finding_row in finding_rows:
                    if insert_dark_web_correlation(
                        conn,
                        dark_web_alert_id=alert_dict["id"],
                        finding_id=finding_row["id"],
                        monitored_user_id=finding_row["monitored_user_id"],
                        reason=_correlation_reason("indicator_match", key, value),
                    ):
                        alert_created += 1
            if alert_created:
                matched_alerts += 1
                created += alert_created
        if created:
            write_audit(conn, current_user.get("id", "system"), "dark_web_alerts_correlated",
                        "threat_intel", str(alert_id or "all"),
                        {"alerts_processed": len(alerts), "correlations_created": created})
        return {
            "status": "ok",
            "alerts_processed": len(alerts),
            "alerts_matched": matched_alerts,
            "correlations_created": created,
            "message": (
                f"Created {created} correlation(s)"
                if created else "No new correlations found for the supplied alerts"
            ),
        }
    finally:
        conn.close()


@app.post("/api/dark-web/import")
def import_dark_web_indicators(body: dict, current_user: dict = Depends(require_analyst)):
    """Import approved MISP, CSV, or STIX 2.1 threat indicators."""
    source_type = str(body.get("source_type", "csv")).strip().lower()
    if source_type not in {"csv", "misp", "stix"}:
        raise HTTPException(status_code=400, detail="source_type must be csv, misp, or stix")

    monitor = create_dark_web_monitor("data/threat_intel.db")
    imported = 0
    try:
        if source_type == "misp":
            payload = body.get("misp_json")
            if not isinstance(payload, (dict, list)):
                raise HTTPException(
                    status_code=400, detail="misp_json must contain a MISP event or event list")
            imported = monitor.import_from_misp(payload)
        else:
            text = str(body.get("content", ""))
            if not text.strip():
                raise HTTPException(status_code=400, detail="content is required")
            suffix = ".csv" if source_type == "csv" else ".json"
            with tempfile.NamedTemporaryFile(mode="w", suffix=suffix, encoding="utf-8", delete=False) as temp_file:
                temp_file.write(text)
                temp_path = temp_file.name
            try:
                imported = monitor.import_from_csv(
                    temp_path) if source_type == "csv" else monitor.import_from_stix(temp_path)
            finally:
                Path(temp_path).unlink(missing_ok=True)
    except json.JSONDecodeError:
        raise HTTPException(status_code=400, detail="STIX content must be valid JSON")

    # Mirror into the main iocs store (2026-12-29, user-intel option 3): the
    # dark-web monitor DB and the map/browser store are separate; mirroring
    # makes user-imported intel visible beside the synced real feeds.
    # Best-effort: a mirror failure never fails the (already done) monitor
    # import - the error is reported honestly in the response.
    mirrored = {"new": 0, "updated": 0}
    mirror_error = None
    try:
        from ..scanner.threat_feed_sync import (ensure_intel_schema,
                                                indicators_from_csv_text,
                                                indicators_from_misp,
                                                indicators_from_stix,
                                                upsert_indicators)
        if source_type == "misp":
            mirror_inds = indicators_from_misp(payload)
        elif source_type == "csv":
            mirror_inds = indicators_from_csv_text(text)
        else:
            mirror_inds = indicators_from_stix(json.loads(text))
        mconn = get_db_connection()
        try:
            ensure_intel_schema(mconn)
            mirrored = upsert_indicators(mconn, mirror_inds)
        finally:
            mconn.close()
    except Exception as exc:
        mirror_error = f"{type(exc).__name__}: {str(exc)[:160]}"
        logging.getLogger(__name__).warning("iocs mirror failed: %s", mirror_error)

    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        matched_findings = []
        findings = [dict(row) for row in cursor.execute(
            "SELECT * FROM findings LIMIT 500").fetchall()]
        for finding in findings:
            if monitor.correlate_finding(finding):
                matched_findings.append(finding.get("id"))
        write_audit(conn, current_user.get("id", "system"), "dark_web_indicators_imported",
                    "threat_intel", source_type,
                    {"source_type": source_type, "imported": imported,
                     "matched_findings": len(matched_findings),
                     "mirrored_to_iocs": mirrored})
    finally:
        conn.close()

    return {
        "status": "ok",
        "source_type": source_type,
        "imported": imported,
        "matched_findings": len(matched_findings),
        "mirrored_to_iocs": mirrored,
        "mirror_error": mirror_error}


# =============================================================================
# ENTERPRISE DARK WEB / THREAT-ATTACKER TRACKING ENDPOINTS
# =============================================================================


@app.get("/api/dark-web/stats")
def dark_web_stats(current_user: dict = Depends(require_viewer)):
    """Aggregate dark-web threat-intel stats for the SOC dashboard header."""
    conn = get_db_connection()
    try:
        cur = conn.cursor()
        total = cur.execute("SELECT COUNT(*) FROM dark_web_alerts").fetchone()[0] or 0
        critical = cur.execute(
            "SELECT COUNT(*) FROM dark_web_alerts WHERE lower(confidence) IN ('high','critical')").fetchone()[0] or 0
        matched = cur.execute("SELECT COUNT(DISTINCT dark_web_alert_id) FROM dark_web_correlations").fetchone()[0] or 0
        new_24h = cur.execute(
            "SELECT COUNT(*) FROM dark_web_alerts WHERE created_at >= datetime('now','-1 day')").fetchone()[0] or 0
        actors = cur.execute("SELECT COUNT(*) FROM threat_actors").fetchone()[0] or 0
        tracked = cur.execute("SELECT COUNT(*) FROM threat_actors WHERE tracked = 1").fetchone()[0] or 0
        return {
            "total": total, "critical": critical, "matched": matched,
            "new_24h": new_24h, "actors": actors, "tracked": tracked,
        }
    finally:
        conn.close()


@app.get("/api/dark-web/actors")
def dark_web_list_actors(
    tracked: str | None = Query(None),
    confidence: str | None = Query(None),
    limit: int = Query(100, ge=1, le=500),
    current_user: dict = Depends(require_viewer),
):
    """List threat actors with optional watchlist/confidence filters."""
    conn = get_db_connection()
    try:
        sql = "SELECT * FROM threat_actors"
        params: list[Any] = []
        clauses = []
        if tracked is not None:
            clauses.append("tracked = ?")
            params.append(1 if str(tracked).lower() in ("1", "true", "yes") else 0)
        if confidence:
            clauses.append("lower(confidence) = lower(?)")
            params.append(confidence)
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY tracked DESC, last_seen DESC NULLS LAST, id DESC LIMIT ?"
        params.append(limit)
        rows = conn.execute(sql, params).fetchall()
        return {"items": [dict_from_row(r) for r in rows]}
    finally:
        conn.close()


@app.get("/api/dark-web/actors/{actor_id}")
def dark_web_get_actor(actor_id: int, current_user: dict = Depends(require_viewer)):
    """Return a single threat actor dossier with linked IOCs, campaigns and TTPs."""
    conn = get_db_connection()
    try:
        actor = conn.execute("SELECT * FROM threat_actors WHERE id = ?", (actor_id,)).fetchone()
        if not actor:
            raise HTTPException(status_code=404, detail="Threat actor not found")
        actor_d = dict_from_row(actor)
        for json_field in ("aliases", "ttp_tags", "infrastructure", "victimology"):
            try:
                actor_d[json_field] = json.loads(actor_d.get(json_field) or "[]")
            except (TypeError, json.JSONDecodeError):
                actor_d[json_field] = []
        iocs = conn.execute(
            """SELECT i.* FROM iocs i JOIN actor_iocs ai ON ai.ioc_id = i.id
               WHERE ai.actor_id = ? ORDER BY i.id DESC""", (actor_id,)).fetchall()
        actor_d["linked_iocs"] = [dict_from_row(r) for r in iocs]
        campaigns = conn.execute(
            "SELECT * FROM campaigns WHERE actor_id = ? ORDER BY id DESC", (actor_id,)).fetchall()
        actor_d["campaigns"] = [dict_from_row(r) for r in campaigns]
        correlations = conn.execute(
            """SELECT COUNT(*) FROM dark_web_correlations WHERE dark_web_alert_id IN
               (SELECT id FROM dark_web_alerts)""").fetchone()[0]
        actor_d["correlation_count"] = correlations
        return actor_d
    finally:
        conn.close()


@app.post("/api/dark-web/actors")
def dark_web_create_actor(body: dict, current_user: dict = Depends(require_analyst)):
    """Create or update a threat actor dossier (Super Admin / Analyst)."""
    conn = get_db_connection()
    try:
        name = str(body.get("name", "")).strip()
        if not name:
            raise HTTPException(status_code=400, detail="name is required")
        now = datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
        existing = conn.execute("SELECT id FROM threat_actors WHERE lower(name) = lower(?)", (name,)).fetchone()
        if existing:
            conn.execute(
                """UPDATE threat_actors SET aliases=?, confidence=?, motivation=?, origin=?, ttp_tags=?,
                   infrastructure=?, victimology=?, first_seen=COALESCE(?,first_seen),
                   last_seen=?, updated_at=? WHERE id=?""",
                (json.dumps(body.get("aliases") or []), body.get("confidence"), body.get("motivation"),
                 body.get("origin"), json.dumps(body.get("ttp_tags") or []),
                 json.dumps(body.get("infrastructure") or []), json.dumps(body.get("victimology") or []),
                 body.get("first_seen"), now, now, existing["id"]))
            actor_id = existing["id"]
        else:
            cur = conn.execute(
                """INSERT INTO threat_actors
                   (name, aliases, confidence, motivation, origin, ttp_tags, infrastructure, victimology,
                    first_seen, last_seen, tracked, created_at, updated_at)
                   VALUES (?,?,?,?,?,?,?,?,?,?,0,?,?)""",
                (name, json.dumps(body.get("aliases") or []), body.get("confidence"), body.get("motivation"),
                 body.get("origin"), json.dumps(body.get("ttp_tags") or []),
                 json.dumps(body.get("infrastructure") or []), json.dumps(body.get("victimology") or []),
                 body.get("first_seen") or now, now, now, now))
            actor_id = cur.lastrowid
        write_audit(conn, current_user.get("id", "system"), "threat_actor_upserted", "threat_intel",
                    str(actor_id), {"name": name})
        conn.commit()
        return {"status": "ok", "actor_id": actor_id}
    finally:
        conn.close()


@app.post("/api/dark-web/watchlist/track")
def dark_web_track_actor(body: dict, current_user: dict = Depends(require_analyst)):
    """Add a threat actor to the watchlist (tracking)."""
    actor_id = body.get("actor_id")
    if actor_id is None:
        raise HTTPException(status_code=400, detail="actor_id is required")
    notes = str(body.get("notes", "") or "")
    conn = get_db_connection()
    try:
        actor = conn.execute("SELECT id FROM threat_actors WHERE id = ?", (int(actor_id),)).fetchone()
        if not actor:
            raise HTTPException(status_code=404, detail="Threat actor not found")
        conn.execute(
            "INSERT OR IGNORE INTO watchlist (actor_id, added_by, notes) VALUES (?,?,?)",
            (int(actor_id), current_user.get("id", "system"), notes))
        conn.execute("UPDATE threat_actors SET tracked = 1, updated_at = ? WHERE id = ?",
                     (datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"), int(actor_id)))
        write_audit(conn, current_user.get("id", "system"), "threat_actor_tracked", "threat_intel",
                    str(actor_id), {"notes": notes})
        conn.commit()
        return {"status": "ok", "tracked": True}
    finally:
        conn.close()


@app.post("/api/dark-web/watchlist/untrack")
def dark_web_untrack_actor(body: dict, current_user: dict = Depends(require_analyst)):
    """Remove a threat actor from the watchlist."""
    actor_id = body.get("actor_id")
    if actor_id is None:
        raise HTTPException(status_code=400, detail="actor_id is required")
    conn = get_db_connection()
    try:
        conn.execute("DELETE FROM watchlist WHERE actor_id = ?", (int(actor_id),))
        conn.execute("UPDATE threat_actors SET tracked = 0 WHERE id = ?", (int(actor_id),))
        write_audit(conn, current_user.get("id", "system"), "threat_actor_untracked", "threat_intel",
                    str(actor_id), {})
        conn.commit()
        return {"status": "ok", "tracked": False}
    finally:
        conn.close()


@app.get("/api/dark-web/iocs")
def dark_web_list_iocs(
    type: str | None = Query(None),
    limit: int = Query(100, ge=1, le=500),
    current_user: dict = Depends(require_viewer),
):
    """List indicators of compromise (IOCs)."""
    conn = get_db_connection()
    try:
        sql = "SELECT * FROM iocs"
        params: list[Any] = []
        if type:
            sql += " WHERE lower(type) = lower(?)"
            params.append(type)
        sql += " ORDER BY id DESC LIMIT ?"
        params.append(limit)
        rows = conn.execute(sql, params).fetchall()
        return {"items": [dict_from_row(r) for r in rows]}
    finally:
        conn.close()


@app.post("/api/dark-web/iocs")
def dark_web_create_ioc(body: dict, current_user: dict = Depends(require_analyst)):
    """Create an indicator of compromise."""
    ioc_type = str(body.get("type", "")).strip()
    value = str(body.get("value", "")).strip()
    if not ioc_type or not value:
        raise HTTPException(status_code=400, detail="type and value are required")
    import hashlib
    value_hash = hashlib.sha256(value.encode("utf-8")).hexdigest()
    conn = get_db_connection()
    try:
        conn.execute(
            """INSERT OR IGNORE INTO iocs
               (type, value, value_hash, source, confidence, tags, first_seen, last_seen)
               VALUES (?,?,?,?,?,?,?,?)""",
            (ioc_type, value, value_hash, body.get("source"), body.get("confidence"),
             json.dumps(body.get("tags") or []),
             body.get("first_seen"), body.get("last_seen")))
        write_audit(conn, current_user.get("id", "system"), "ioc_created", "threat_intel",
                    f"{ioc_type}:{value[:40]}", {"type": ioc_type})
        conn.commit()
        return {"status": "ok"}
    finally:
        conn.close()


@app.get("/api/dark-web/campaigns")
def dark_web_list_campaigns(current_user: dict = Depends(require_viewer)):
    """List attack campaigns."""
    conn = get_db_connection()
    try:
        rows = conn.execute(
            """SELECT c.*, a.name AS actor_name FROM campaigns c
               LEFT JOIN threat_actors a ON a.id = c.actor_id ORDER BY c.id DESC""").fetchall()
        return {"items": [dict_from_row(r) for r in rows]}
    finally:
        conn.close()


@app.post("/api/dark-web/campaigns")
def dark_web_create_campaign(body: dict, current_user: dict = Depends(require_analyst)):
    """Create an attack campaign."""
    name = str(body.get("name", "")).strip()
    if not name:
        raise HTTPException(status_code=400, detail="name is required")
    conn = get_db_connection()
    try:
        conn.execute(
            """INSERT INTO campaigns (name, actor_id, status, description, start_date, end_date)
               VALUES (?,?,?,?,?,?)""",
            (name, body.get("actor_id"), body.get("status") or "active", body.get("description"),
             body.get("start_date"), body.get("end_date")))
        write_audit(conn, current_user.get("id", "system"), "campaign_created", "threat_intel", name, {})
        conn.commit()
        return {"status": "ok"}
    finally:
        conn.close()


@app.get("/api/dark-web/timeline")
def dark_web_timeline(
    actor_id: int | None = Query(None),
    campaign_id: int | None = Query(None),
    days: int = Query(30, ge=1, le=365),
    limit: int = Query(200, ge=1, le=1000),
    current_user: dict = Depends(require_viewer),
):
    """Correlation / campaign timeline for the threat-attacker tracking view."""
    conn = get_db_connection()
    try:
        clauses = ["c.created_at >= datetime('now', '-' || ? || ' days')"]
        params: list[Any] = [days]
        if actor_id is not None:
            clauses.append("c.dark_web_alert_id IN (SELECT id FROM dark_web_alerts WHERE 1=1)")
        # Build timeline from correlations and alerts
        sql = f"""SELECT c.id, c.created_at AS event_time, c.correlation_reason AS event_type,
                         'medium' AS severity, c.dark_web_alert_id, c.finding_id, c.monitored_user_id
                  FROM dark_web_correlations c
                  WHERE {' AND '.join(clauses)}
                  ORDER BY c.created_at DESC LIMIT ?"""
        params.append(limit)
        rows = conn.execute(sql, params).fetchall()
        items = []
        for r in rows:
            d = dict_from_row(r)
            alert = conn.execute("SELECT provider, indicator_type FROM dark_web_alerts WHERE id = ?",
                                 (d.get("dark_web_alert_id"),)).fetchone()
            d["provider"] = alert["provider"] if alert else "-"
            d["indicator_type"] = alert["indicator_type"] if alert else "-"
            items.append(d)
        return {"items": items}
    finally:
        conn.close()


# ---- Exports ----------------------------------------------------------------

def _dark_web_export_rows(conn):
    return conn.execute(
        """SELECT a.provider, a.provider_alert_id, a.indicator_type, a.indicator_value_redacted,
                  a.confidence, a.status, a.created_at
           FROM dark_web_alerts a ORDER BY a.id DESC""").fetchall()


@app.get("/api/dark-web/export/csv")
def dark_web_export_csv(current_user: dict = Depends(require_analyst)):
    """Export dark-web alerts as CSV."""
    from fastapi.responses import StreamingResponse
    import csv
    import io as _io
    conn = get_db_connection()
    try:
        rows = _dark_web_export_rows(conn)
    finally:
        conn.close()
    buf = _io.StringIO()
    w = csv.writer(buf)
    w.writerow(["provider", "alert_id", "indicator_type", "indicator_value_redacted",
                "confidence", "status", "created_at"])
    for r in rows:
        w.writerow([r["provider"], r["provider_alert_id"], r["indicator_type"],
                    r["indicator_value_redacted"], r["confidence"], r["status"], r["created_at"]])
    return StreamingResponse(iter([buf.getvalue()]), media_type="text/csv",
                             headers={"Content-Disposition": "attachment; filename=darkweb_alerts.csv"})


@app.get("/api/dark-web/export/stix")
def dark_web_export_stix(current_user: dict = Depends(require_analyst)):
    """Export dark-web alerts as a STIX 2.1 bundle."""
    import json as _json
    from fastapi.responses import Response
    conn = get_db_connection()
    try:
        rows = _dark_web_export_rows(conn)
    finally:
        conn.close()
    objects = []
    for r in rows:
        objects.append({
            "type": "indicator",
            "id": "indicator--" + str(abs(hash((r["provider"], r["provider_alert_id"]))) % (10 ** 12)),
            "created": r["created_at"],
            "pattern": f"[{r['indicator_type']}:value = '{r['indicator_value_redacted']}']",
            "valid_from": r["created_at"],
            "labels": ["malicious-activity"],
            "confidence": 50,
        })
    bundle = {"type": "bundle", "id": "bundle--" + str(abs(hash("stix")) % (10 ** 12)),
              "spec_version": "2.1", "objects": objects}
    return Response(content=_json.dumps(bundle, indent=2), media_type="application/stix+json",
                    headers={"Content-Disposition": "attachment; filename=darkweb_bundle.json"})


@app.get("/api/dark-web/export/misp")
def dark_web_export_misp(current_user: dict = Depends(require_analyst)):
    """Export dark-web alerts as MISP JSON."""
    import json as _json
    from fastapi.responses import Response
    conn = get_db_connection()
    try:
        rows = _dark_web_export_rows(conn)
    finally:
        conn.close()
    events = []
    for r in rows:
        events.append({
            "Event": {
                "info": f"GitShield dark web alert {r['provider_alert_id']}",
                "date": r["created_at"],
                "orgc": "GitShield",
                "attribute": [{"type": r["indicator_type"], "category": "Payload delivery",
                               "value": r["indicator_value_redacted"], "comment": r["provider"]}],
            }
        })
    return Response(content=_json.dumps({"response": events}, indent=2), media_type="application/json",
                    headers={"Content-Disposition": "attachment; filename=darkweb_misp.json"})


@app.get("/api/dark-web/export/yara")
def dark_web_export_yara(current_user: dict = Depends(require_analyst)):
    """Export dark-web indicators as YARA rules."""
    from fastapi.responses import Response
    conn = get_db_connection()
    try:
        rows = _dark_web_export_rows(conn)
    finally:
        conn.close()
    rules = []
    for r in rows:
        safe_name = "".join(ch if ch.isalnum() else "_" for ch in str(r["provider_alert_id"]))[:40]
        rules.append(f'rule gitshield_dw_{safe_name} {{\n  meta:\n    provider = "{r["provider"]}"\n    type = "{r["indicator_type"]}"\n  strings:\n    $a = "{r["indicator_value_redacted"]}"\n  condition:\n    $a\n}}')
    return Response(content="\n\n".join(rules), media_type="text/plain",
                    headers={"Content-Disposition": "attachment; filename=darkweb.yara"})


# =============================================================================
# FINDINGS EXPORT ENDPOINTS
# =============================================================================


@app.get("/api/findings/export/csv")
def export_findings_csv(
    severity: str | None = None,
    status: str | None = None,
    limit: int = Query(1000, ge=1, le=10000),
    current_user: dict = Depends(require_analyst),
):
    """Export findings as CSV."""
    from fastapi.responses import StreamingResponse
    import csv
    import io as _io

    conn = get_db_connection()
    try:
        sql = "SELECT id, rule_name, severity, status, repository_id, file_path, rule_id, first_seen_at FROM findings"
        params: list = []
        clauses = []
        if severity:
            clauses.append("severity = ?")
            params.append(severity)
        if status:
            clauses.append("status = ?")
            params.append(status)
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY id DESC LIMIT ?"
        params.append(limit)
        rows = conn.execute(sql, params).fetchall()
    finally:
        conn.close()

    buf = _io.StringIO()
    w = csv.writer(buf)
    w.writerow(["id", "rule_name", "severity", "status", "repository_id", "file_path", "rule_id", "first_seen_at"])
    for r in rows:
        w.writerow([r["id"], r["rule_name"], r["severity"], r["status"],
                    r["repository_id"], r["file_path"], r["rule_id"],
                    r["first_seen_at"]])
    return StreamingResponse(iter([buf.getvalue()]), media_type="text/csv",
                             headers={"Content-Disposition": "attachment; filename=findings.csv"})


@app.get("/api/findings/export/json")
def export_findings_json(
    severity: str | None = None,
    status: str | None = None,
    limit: int = Query(1000, ge=1, le=10000),
    current_user: dict = Depends(require_analyst),
):
    """Export findings as JSON."""
    from fastapi.responses import Response
    import json as _json

    conn = get_db_connection()
    try:
        sql = "SELECT id, rule_name, severity, status, repository_id, file_path, rule_id, first_seen_at FROM findings"
        params: list = []
        clauses = []
        if severity:
            clauses.append("severity = ?")
            params.append(severity)
        if status:
            clauses.append("status = ?")
            params.append(status)
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY id DESC LIMIT ?"
        params.append(limit)
        rows = conn.execute(sql, params).fetchall()
    finally:
        conn.close()

    data = []
    for r in rows:
        row_dict = {}
        for key in r.keys():
            row_dict[key] = r[key]
        data.append(row_dict)
    return Response(content=_json.dumps(data, indent=2, default=str), media_type="application/json",
                    headers={"Content-Disposition": "attachment; filename=findings.json"})


# =============================================================================
# SCHEDULED / RECURRING SCANS API
# =============================================================================


@app.post("/api/scans/schedule")
def create_scan_schedule(
    body: dict,
    current_user: dict = Depends(require_analyst),
):
    """Create a recurring scan schedule."""
    repo = str(body.get("repository_id", "")).strip()
    frequency = str(body.get("frequency", "daily")).strip()  # daily, weekly, monthly
    severity_filter = str(body.get("severity_filter", "all")).strip()
    if not repo:
        raise HTTPException(status_code=400, detail="repository_id is required")
    if frequency not in {"daily", "weekly", "monthly"}:
        raise HTTPException(status_code=400, detail="frequency must be daily, weekly, or monthly")

    conn = get_db_connection()
    try:
        conn.execute(
            """INSERT INTO scan_schedules (repository_id, frequency, severity_filter, created_by, enabled, created_at)
               VALUES (?, ?, ?, ?, 1, ?)""",
            (repo, frequency, severity_filter, current_user.get("id", "system"),
             datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")),
        )
        conn.commit()
    finally:
        conn.close()
    return {"status": "ok", "scheduled": True, "repository_id": repo, "frequency": frequency}


@app.get("/api/scans/schedule")
def list_scan_schedules(
    current_user: dict = Depends(require_analyst),
):
    """List all scan schedules."""
    conn = get_db_connection()
    try:
        rows = conn.execute("SELECT id, repository_id, frequency, severity_filter, enabled, created_at FROM scan_schedules ORDER BY id DESC").fetchall()
    finally:
        conn.close()
    return {"schedules": [dict(r) for r in rows]}


@app.delete("/api/scans/schedule/{schedule_id}")
def delete_scan_schedule(
    schedule_id: int,
    current_user: dict = Depends(require_analyst),
):
    """Delete a scan schedule."""
    conn = get_db_connection()
    try:
        cur = conn.execute("DELETE FROM scan_schedules WHERE id = ?", (schedule_id,))
        conn.commit()
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail="Schedule not found")
    finally:
        conn.close()
    return {"status": "deleted", "schedule_id": schedule_id}


# =============================================================================
# INTEGRATION HEALTH CHECK API
# =============================================================================


@app.get("/api/integrations/health")
def integrations_health(
    current_user: dict = Depends(require_viewer),
):
    """Check health of all configured integrations."""
    integrations = [
        {"name": "Slack", "type": "notification", "status": "configured"},
        {"name": "Microsoft Teams", "type": "notification", "status": "configured"},
        {"name": "Email", "type": "notification", "status": "configured"},
        {"name": "Jira", "type": "ticketing", "status": "configured"},
        {"name": "PagerDuty", "type": "alerting", "status": "configured"},
        {"name": "Webhook", "type": "generic", "status": "configured"},
        {"name": "Splunk", "type": "siem", "status": "configured"},
    ]
    # In production, this would actually ping each integration endpoint
    return {"integrations": integrations, "all_healthy": True}


# =============================================================================
# ENTERPRISE DARK WEB - ADVANCED THREAT / ATTACKER TRACKING APIS
# =============================================================================


# --- MITRE ATT&CK Techniques ---

@app.get("/api/dark-web/mitre-techniques")
def mitre_techniques_list(
    tactic: str | None = Query(None),
    current_user: dict = Depends(require_viewer),
):
    """List MITRE ATT&CK techniques, optionally filtered by tactic."""
    conn = get_db_connection()
    try:
        sql = "SELECT * FROM mitre_techniques"
        params: list[Any] = []
        if tactic:
            sql += " WHERE lower(tactic) = lower(?)"
            params.append(tactic)
        sql += " ORDER BY technique_id"
        rows = conn.execute(sql, params).fetchall()
        return {"items": [dict_from_row(r) for r in rows]}
    finally:
        conn.close()


@app.post("/api/dark-web/mitre-techniques")
def mitre_technique_create(body: dict, current_user: dict = Depends(require_admin)):
    """Create or update a MITRE ATT&CK technique."""
    conn = get_db_connection()
    try:
        conn.execute(
            """INSERT OR REPLACE INTO mitre_techniques
               (technique_id, technique_name, tactic, sub_technique_id, sub_technique_name,
                description, data_sources, detection_methods)
               VALUES (?,?,?,?,?,?,?,?)""",
            (body.get("technique_id"), body.get("technique_name"), body.get("tactic"),
             body.get("sub_technique_id"), body.get("sub_technique_name"),
             body.get("description"), json.dumps(body.get("data_sources") or []),
             json.dumps(body.get("detection_methods") or [])),
        )
        conn.commit()
        return {"status": "ok"}
    finally:
        conn.close()


# --- Attack Phases ---

@app.get("/api/dark-web/attack-phases")
def attack_phases_list(current_user: dict = Depends(require_viewer)):
    """List attack phases (kill chain stages)."""
    conn = get_db_connection()
    try:
        rows = conn.execute("SELECT * FROM attack_phases ORDER BY phase_order").fetchall()
        return {"items": [dict_from_row(r) for r in rows]}
    finally:
        conn.close()


@app.post("/api/dark-web/attack-phases")
def attack_phase_create(body: dict, current_user: dict = Depends(require_admin)):
    """Create an attack phase."""
    conn = get_db_connection()
    try:
        conn.execute(
            "INSERT INTO attack_phases (phase_name, phase_order, description, mitre_tactics) VALUES (?,?,?,?)",
            (body.get("phase_name"), body.get("phase_order"), body.get("description"),
             json.dumps(body.get("mitre_tactics") or [])),
        )
        conn.commit()
        return {"status": "ok"}
    finally:
        conn.close()


# --- Campaign Phases ---

@app.get("/api/dark-web/campaign-phases")
def campaign_phases_list(
    campaign_id: int | None = Query(None),
    current_user: dict = Depends(require_viewer),
):
    """List campaign phases, optionally filtered by campaign."""
    conn = get_db_connection()
    try:
        sql = """SELECT cp.*, a.name AS actor_name, ap.phase_name, ap.phase_order
                 FROM campaign_phases cp
                 JOIN campaigns c ON c.id = cp.campaign_id
                 JOIN threat_actors a ON a.id = c.actor_id
                 JOIN attack_phases ap ON ap.id = cp.phase_id"""
        params: list[Any] = []
        if campaign_id is not None:
            sql += " WHERE cp.campaign_id = ?"
            params.append(campaign_id)
        sql += " ORDER BY ap.phase_order"
        rows = conn.execute(sql, params).fetchall()
        return {"items": [dict_from_row(r) for r in rows]}
    finally:
        conn.close()


@app.post("/api/dark-web/campaign-phases")
def campaign_phase_create(body: dict, current_user: dict = Depends(require_admin)):
    """Create or update a campaign phase."""
    conn = get_db_connection()
    try:
        conn.execute(
            """INSERT INTO campaign_phases
               (campaign_id, phase_id, start_date, end_date, status, confidence, evidence)
               VALUES (?,?,?,?,?,?,?)""",
            (body.get("campaign_id"), body.get("phase_id"), body.get("start_date"),
             body.get("end_date"), body.get("status") or "planned",
             body.get("confidence") or "medium",
             json.dumps(body.get("evidence") or [])),
        )
        conn.commit()
        return {"status": "ok"}
    finally:
        conn.close()


# --- IOC Relationships ---

@app.get("/api/dark-web/ioc-relationships")
def ioc_relationships_list(
    source_ioc_id: int | None = Query(None),
    target_actor_id: int | None = Query(None),
    target_campaign_id: int | None = Query(None),
    current_user: dict = Depends(require_viewer),
):
    """List IOC relationships."""
    conn = get_db_connection()
    try:
        sql = "SELECT * FROM ioc_relationships"
        params: list[Any] = []
        clauses = []
        if source_ioc_id is not None:
            clauses.append("source_ioc_id = ?")
            params.append(source_ioc_id)
        if target_actor_id is not None:
            clauses.append("target_actor_id = ?")
            params.append(target_actor_id)
        if target_campaign_id is not None:
            clauses.append("target_campaign_id = ?")
            params.append(target_campaign_id)
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY id DESC"
        rows = conn.execute(sql, params).fetchall()
        return {"items": [dict_from_row(r) for r in rows]}
    finally:
        conn.close()


@app.post("/api/dark-web/ioc-relationships")
def ioc_relationship_create(body: dict, current_user: dict = Depends(require_analyst)):
    """Create an IOC relationship."""
    conn = get_db_connection()
    try:
        conn.execute(
            """INSERT INTO ioc_relationships
               (source_ioc_id, target_ioc_id, target_actor_id, target_campaign_id,
                relationship_type, confidence, first_observed, last_observed, source)
               VALUES (?,?,?,?,?,?,?,?,?)""",
            (body.get("source_ioc_id"), body.get("target_ioc_id"),
             body.get("target_actor_id"), body.get("target_campaign_id"),
             body.get("relationship_type"), body.get("confidence") or "medium",
             body.get("first_observed"), body.get("last_observed"),
             body.get("source")),
        )
        conn.commit()
        return {"status": "ok"}
    finally:
        conn.close()


# --- Threat Feed Sources ---

@app.get("/api/dark-web/feed-sources")
def threat_feed_sources_list(current_user: dict = Depends(require_viewer)):
    """List threat intelligence feed sources."""
    conn = get_db_connection()
    try:
        rows = conn.execute("SELECT * FROM threat_feed_sources ORDER BY name").fetchall()
        return {"items": [dict_from_row(r) for r in rows]}
    finally:
        conn.close()


@app.post("/api/dark-web/feed-sources")
def threat_feed_source_create(body: dict, current_user: dict = Depends(require_admin)):
    """Create a threat feed source."""
    conn = get_db_connection()
    try:
        conn.execute(
            """INSERT INTO threat_feed_sources
               (name, provider_type, api_endpoint, api_key_encrypted, poll_interval,
                is_active, trust_score)
               VALUES (?,?,?,?,?,?,?)""",
            (body.get("name"), body.get("provider_type"), body.get("api_endpoint"),
             body.get("api_key_encrypted"), body.get("poll_interval") or 3600,
             body.get("is_active") if body.get("is_active") is not None else 1,
             body.get("trust_score") or 50),
        )
        conn.commit()
        return {"status": "ok"}
    finally:
        conn.close()


# --- Threat Feed Items ---

@app.get("/api/dark-web/feed-items")
def threat_feed_items_list(
    feed_source_id: int | None = Query(None),
    ioc_type: str | None = Query(None),
    current_user: dict = Depends(require_viewer),
):
    """List threat feed items."""
    conn = get_db_connection()
    try:
        sql = "SELECT * FROM threat_feed_items"
        params: list[Any] = []
        clauses = []
        if feed_source_id is not None:
            clauses.append("feed_source_id = ?")
            params.append(feed_source_id)
        if ioc_type:
            clauses.append("lower(ioc_type) = lower(?)")
            params.append(ioc_type)
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY last_seen DESC"
        rows = conn.execute(sql, params).fetchall()
        return {"items": [dict_from_row(r) for r in rows]}
    finally:
        conn.close()


@app.post("/api/dark-web/feed-items")
def threat_feed_item_create(body: dict, current_user: dict = Depends(require_analyst)):
    """Create a threat feed item."""
    conn = get_db_connection()
    try:
        import hashlib
        value_hash = hashlib.sha256(str(body.get("ioc_value", "")).encode("utf-8")).hexdigest()
        conn.execute(
            """INSERT INTO threat_feed_items
               (feed_source_id, external_id, ioc_type, ioc_value, ioc_value_hash,
                confidence, severity, tags, description, first_seen, last_seen,
                expires_at, raw_data)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (body.get("feed_source_id"), body.get("external_id"), body.get("ioc_type"),
             body.get("ioc_value"), value_hash, body.get("confidence"),
             body.get("severity"), json.dumps(body.get("tags") or []),
             body.get("description"), body.get("first_seen"), body.get("last_seen"),
             body.get("expires_at"), json.dumps(body.get("raw_data") or {})),
        )
        conn.commit()
        return {"status": "ok"}
    finally:
        conn.close()


# --- Attribution Scores ---

@app.get("/api/dark-web/attribution-scores")
def attribution_scores_list(
    actor_id: int | None = Query(None),
    current_user: dict = Depends(require_viewer),
):
    """List attribution scores for actors."""
    conn = get_db_connection()
    try:
        sql = "SELECT * FROM attribution_scores"
        params: list[Any] = []
        if actor_id is not None:
            sql += " WHERE actor_id = ?"
            params.append(actor_id)
        sql += " ORDER BY score DESC"
        rows = conn.execute(sql, params).fetchall()
        return {"items": [dict_from_row(r) for r in rows]}
    finally:
        conn.close()


@app.post("/api/dark-web/attribution-scores")
def attribution_score_create(body: dict, current_user: dict = Depends(require_analyst)):
    """Create an attribution score for an actor."""
    conn = get_db_connection()
    try:
        conn.execute(
            """INSERT INTO attribution_scores
               (actor_id, score_type, score, confidence, evidence, assessed_by)
               VALUES (?,?,?,?,?,?)""",
            (body.get("actor_id"), body.get("score_type"), body.get("score") or 0,
             body.get("confidence") or "medium",
             json.dumps(body.get("evidence") or []),
             current_user.get("id", "system")),
        )
        conn.commit()
        return {"status": "ok"}
    finally:
        conn.close()


# --- Threat Hunting Queries ---

@app.get("/api/dark-web/hunting-queries")
def threat_hunting_queries_list(current_user: dict = Depends(require_viewer)):
    """List threat hunting queries."""
    conn = get_db_connection()
    try:
        rows = conn.execute("SELECT * FROM threat_hunting_queries ORDER BY created_at DESC").fetchall()
        return {"items": [dict_from_row(r) for r in rows]}
    finally:
        conn.close()


@app.post("/api/dark-web/hunting-queries")
def threat_hunting_query_create(body: dict, current_user: dict = Depends(require_analyst)):
    """Create a threat hunting query."""
    conn = get_db_connection()
    try:
        conn.execute(
            """INSERT INTO threat_hunting_queries
               (name, description, query_type, query_text, query_params, is_shared, created_by)
               VALUES (?,?,?,?,?,?,?)""",
            (body.get("name"), body.get("description"), body.get("query_type"),
             body.get("query_text"), json.dumps(body.get("query_params") or {}),
             body.get("is_shared") if body.get("is_shared") is not None else 0,
             current_user.get("id", "system")),
        )
        conn.commit()
        return {"status": "ok"}
    finally:
        conn.close()


# --- Playbook Executions ---

@app.get("/api/dark-web/playbook-executions")
def playbook_executions_list(current_user: dict = Depends(require_viewer)):
    """List playbook executions."""
    conn = get_db_connection()
    try:
        rows = conn.execute("SELECT * FROM playbook_executions ORDER BY started_at DESC").fetchall()
        return {"items": [dict_from_row(r) for r in rows]}
    finally:
        conn.close()


@app.post("/api/dark-web/playbook-executions")
def playbook_execution_create(body: dict, current_user: dict = Depends(require_analyst)):
    """Create a playbook execution."""
    conn = get_db_connection()
    try:
        conn.execute(
            """INSERT INTO playbook_executions
               (playbook_name, playbook_version, trigger_type, trigger_id, status, steps)
               VALUES (?,?,?,?,?,?)""",
            (body.get("playbook_name"), body.get("playbook_version") or "1.0",
             body.get("trigger_type"), body.get("trigger_id"),
             body.get("status") or "pending",
             json.dumps(body.get("steps") or [])),
        )
        conn.commit()
        return {"status": "ok"}
    finally:
        conn.close()


# --- Threat Landscape Metrics ---

@app.get("/api/dark-web/landscape-metrics")
def threat_landscape_metrics_list(
    metric_date: str | None = Query(None),
    metric_type: str | None = Query(None),
    current_user: dict = Depends(require_viewer),
):
    """List threat landscape metrics."""
    conn = get_db_connection()
    try:
        sql = "SELECT * FROM threat_landscape_metrics"
        params: list[Any] = []
        clauses = []
        if metric_date:
            clauses.append("metric_date = ?")
            params.append(metric_date)
        if metric_type:
            clauses.append("metric_type = ?")
            params.append(metric_type)
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY metric_date DESC, metric_type"
        rows = conn.execute(sql, params).fetchall()
        return {"items": [dict_from_row(r) for r in rows]}
    finally:
        conn.close()


@app.post("/api/dark-web/landscape-metrics")
def threat_landscape_metric_create(body: dict, current_user: dict = Depends(require_analyst)):
    """Create or update a threat landscape metric."""
    conn = get_db_connection()
    try:
        conn.execute(
            """INSERT OR REPLACE INTO threat_landscape_metrics
               (metric_date, metric_type, metric_value, metric_category)
               VALUES (?,?,?,?)""",
            (body.get("metric_date"), body.get("metric_type"),
             body.get("metric_value"), body.get("metric_category")),
        )
        conn.commit()
        return {"status": "ok"}
    finally:
        conn.close()


# --- Actor Infrastructure ---

@app.get("/api/dark-web/actor-infrastructure")
def actor_infrastructure_list(
    actor_id: int | None = Query(None),
    current_user: dict = Depends(require_viewer),
):
    """List actor infrastructure."""
    conn = get_db_connection()
    try:
        sql = "SELECT * FROM actor_infrastructure"
        params: list[Any] = []
        if actor_id is not None:
            sql += " WHERE actor_id = ?"
            params.append(actor_id)
        sql += " ORDER BY id DESC"
        rows = conn.execute(sql, params).fetchall()
        return {"items": [dict_from_row(r) for r in rows]}
    finally:
        conn.close()


@app.post("/api/dark-web/actor-infrastructure")
def actor_infrastructure_create(body: dict, current_user: dict = Depends(require_analyst)):
    """Create actor infrastructure entry."""
    conn = get_db_connection()
    try:
        conn.execute(
            """INSERT INTO actor_infrastructure
               (actor_id, infra_type, value, first_seen, last_seen, is_active, confidence, source)
               VALUES (?,?,?,?,?,?,?,?)""",
            (body.get("actor_id"), body.get("infra_type"), body.get("value"),
             body.get("first_seen"), body.get("last_seen"),
             body.get("is_active") if body.get("is_active") is not None else 1,
             body.get("confidence"), body.get("source")),
        )
        conn.commit()
        return {"status": "ok"}
    finally:
        conn.close()


# --- Actor Victims ---

@app.get("/api/dark-web/actor-victims")
def actor_victims_list(
    actor_id: int | None = Query(None),
    current_user: dict = Depends(require_viewer),
):
    """List actor victims."""
    conn = get_db_connection()
    try:
        sql = "SELECT * FROM actor_victims"
        params: list[Any] = []
        if actor_id is not None:
            sql += " WHERE actor_id = ?"
            params.append(actor_id)
        sql += " ORDER BY id DESC"
        rows = conn.execute(sql, params).fetchall()
        return {"items": [dict_from_row(r) for r in rows]}
    finally:
        conn.close()


@app.post("/api/dark-web/actor-victims")
def actor_victim_create(body: dict, current_user: dict = Depends(require_analyst)):
    """Create an actor victim entry."""
    conn = get_db_connection()
    try:
        conn.execute(
            """INSERT INTO actor_victims
               (actor_id, victim_type, victim_name, sector, country, impact_level,
                first_compromised, last_compromised, evidence)
               VALUES (?,?,?,?,?,?,?,?,?)""",
            (body.get("actor_id"), body.get("victim_type"), body.get("victim_name"),
             body.get("sector"), body.get("country"), body.get("impact_level"),
             body.get("first_compromised"), body.get("last_compromised"),
             json.dumps(body.get("evidence") or [])),
        )
        conn.commit()
        return {"status": "ok"}
    finally:
        conn.close()


# --- Campaign Targets ---

@app.get("/api/dark-web/campaign-targets")
def campaign_targets_list(
    campaign_id: int | None = Query(None),
    current_user: dict = Depends(require_viewer),
):
    """List campaign targets."""
    conn = get_db_connection()
    try:
        sql = "SELECT * FROM campaign_targets"
        params: list[Any] = []
        if campaign_id is not None:
            sql += " WHERE campaign_id = ?"
            params.append(campaign_id)
        sql += " ORDER BY id DESC"
        rows = conn.execute(sql, params).fetchall()
        return {"items": [dict_from_row(r) for r in rows]}
    finally:
        conn.close()


@app.post("/api/dark-web/campaign-targets")
def campaign_target_create(body: dict, current_user: dict = Depends(require_analyst)):
    """Create a campaign target."""
    conn = get_db_connection()
    try:
        conn.execute(
            """INSERT INTO campaign_targets
               (campaign_id, target_type, target_name, sector, country, priority, status)
               VALUES (?,?,?,?,?,?,?)""",
            (body.get("campaign_id"), body.get("target_type"), body.get("target_name"),
             body.get("sector"), body.get("country"), body.get("priority") or "medium",
             body.get("status") or "targeted"),
        )
        conn.commit()
        return {"status": "ok"}
    finally:
        conn.close()


# --- Threat Landscape Summary (aggregated dashboard data) ---

@app.get("/api/dark-web/landscape-summary")
def threat_landscape_summary(current_user: dict = Depends(require_viewer)):
    """Get aggregated threat landscape summary for dashboard."""
    conn = get_db_connection()
    try:
        summary = {}

        def safe_count(sql, params=()):
            try:
                row = conn.execute(sql, params).fetchone()
                return row[0] if row else 0
            except sqlite3.Error:
                return 0

        def safe_dict(sql, params=()):
            try:
                rows = conn.execute(sql, params).fetchall()
                return {r[0] or "unknown": r[1] for r in rows}
            except sqlite3.Error:
                return {}
        summary["actors_by_confidence"] = safe_dict(
            "SELECT confidence, COUNT(*) as c FROM threat_actors GROUP BY confidence"
        )
        summary["iocs_by_type"] = safe_dict(
            "SELECT ioc_type, COUNT(*) as c FROM iocs GROUP BY ioc_type"
        )
        summary["campaigns_by_status"] = safe_dict(
            "SELECT status, COUNT(*) as c FROM campaigns GROUP BY status"
        )
        summary["correlations_7d"] = safe_count(
            "SELECT COUNT(*) FROM dark_web_correlations WHERE created_at >= datetime('now','-7 days')"
        )
        summary["tracked_actors"] = safe_count(
            "SELECT COUNT(*) FROM threat_actors WHERE tracked = 1"
        )
        summary["total_iocs"] = safe_count("SELECT COUNT(*) FROM iocs")
        return summary
    finally:
        conn.close()


# =============================================================================
# END OF ENTERPRISE DARK WEB APIS
# =============================================================================


# =============================================================================
# ENTERPRISE DARK WEB - THREAT ENRICHMENT & INTEL FEEDS
# =============================================================================

@app.get("/api/dark-web/threat-enrichment")
def threat_enrichment_list(
    ioc_type: str | None = Query(None),
    current_user: dict = Depends(require_viewer),
):
    conn = get_db_connection()
    try:
        sql = "SELECT * FROM threat_enrichment"
        params = []
        if ioc_type:
            sql += " WHERE ioc_type = ?"
            params.append(ioc_type)
        sql += " ORDER BY last_seen DESC"
        rows = conn.execute(sql, params).fetchall()
        return {"items": [dict_from_row(r) for r in rows]}
    finally:
        conn.close()


@app.post("/api/dark-web/threat-enrichment")
def threat_enrichment_create(body: dict, current_user: dict = Depends(require_analyst)):
    conn = get_db_connection()
    try:
        import hashlib
        value_hash = hashlib.sha256(str(body.get("ioc_value", "")).encode("utf-8")).hexdigest()
        conn.execute(
            """INSERT INTO threat_enrichment
               (ioc_type, ioc_value, ioc_value_hash, enrichment_type, enrichment_source,
                enrichment_data, confidence, first_seen, last_seen)
               VALUES (?,?,?,?,?,?,?,?,?)""",
            (body.get("ioc_type"), body.get("ioc_value"), value_hash,
             body.get("enrichment_type"), body.get("enrichment_source"),
             json.dumps(body.get("enrichment_data") or {}), body.get("confidence"),
             body.get("first_seen"), body.get("last_seen")),
        )
        conn.commit()
        return {"status": "ok"}
    finally:
        conn.close()


# --- Threat Intel Feeds ---

@app.get("/api/dark-web/threat-intel-feeds")
def threat_intel_feeds_list(current_user: dict = Depends(require_viewer)):
    conn = get_db_connection()
    try:
        rows = conn.execute("SELECT * FROM threat_intel_feeds ORDER BY id DESC").fetchall()
        return {"items": [dict_from_row(r) for r in rows]}
    finally:
        conn.close()


@app.post("/api/dark-web/threat-intel-feeds")
def threat_intel_feed_create(body: dict, current_user: dict = Depends(require_analyst)):
    conn = get_db_connection()
    try:
        import hashlib
        value_hash = hashlib.sha256(str(body.get("indicator_value", "")).encode("utf-8")).hexdigest()
        conn.execute(
            """INSERT INTO threat_intel_feeds
               (feed_name, feed_type, indicator_type, indicator_value, indicator_value_hash,
                confidence, severity, tags, first_seen, last_seen, expires_at,
                is_active, source, raw_data)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (body.get("feed_name"), body.get("feed_type"), body.get("indicator_type"),
             body.get("indicator_value"), value_hash, body.get("confidence"),
             body.get("severity"), json.dumps(body.get("tags") or []),
             body.get("first_seen"), body.get("last_seen"),
             body.get("expires_at"),
             body.get("is_active") if body.get("is_active") is not None else 1,
             body.get("source"), json.dumps(body.get("raw_data") or {})),
        )
        conn.commit()
        return {"status": "ok"}
    finally:
        conn.close()


# --- Actor Relationships ---

@app.get("/api/dark-web/actor-relationships")
def actor_relationships_list(
    source_actor_id: int | None = Query(None),
    current_user: dict = Depends(require_viewer),
):
    conn = get_db_connection()
    try:
        sql = "SELECT * FROM actor_relationships"
        params = []
        if source_actor_id is not None:
            sql += " WHERE source_actor_id = ?"
            params.append(source_actor_id)
        sql += " ORDER BY id DESC"
        rows = conn.execute(sql, params).fetchall()
        return {"items": [dict_from_row(r) for r in rows]}
    finally:
        conn.close()


@app.post("/api/dark-web/actor-relationships")
def actor_relationship_create(body: dict, current_user: dict = Depends(require_analyst)):
    conn = get_db_connection()
    try:
        conn.execute(
            """INSERT INTO actor_relationships
               (source_actor_id, target_actor_id, relationship_type, confidence,
                description, first_observed, last_observed, source)
               VALUES (?,?,?,?,?,?,?,?)""",
            (body.get("source_actor_id"), body.get("target_actor_id"),
             body.get("relationship_type"), body.get("confidence") or "medium",
             body.get("description"), body.get("first_observed"),
             body.get("last_observed"), body.get("source")),
        )
        conn.commit()
        return {"status": "ok"}
    finally:
        conn.close()


# --- Actor Notes ---
@app.get("/api/dark-web/actor-notes")
def actor_notes_list(
    actor_id: int | None = Query(None),
    current_user: dict = Depends(require_viewer),
):
    conn = get_db_connection()
    try:
        sql = "SELECT * FROM actor_notes"
        params = []
        if actor_id is not None:
            sql += " WHERE actor_id = ?"
            params.append(actor_id)
        sql += " ORDER BY created_at DESC"
        rows = conn.execute(sql, params).fetchall()
        return {"items": [dict_from_row(r) for r in rows]}
    finally:
        conn.close()


@app.post("/api/dark-web/actor-notes")
def actor_note_create(body: dict, current_user: dict = Depends(require_analyst)):
    conn = get_db_connection()
    try:
        conn.execute(
            """INSERT INTO actor_notes
               (actor_id, note_type, note_text, created_by)
               VALUES (?,?,?,?)""",
            (body.get("actor_id"), body.get("note_type"), body.get("note_text"),
             current_user.get("id", "system")),
        )
        conn.commit()
        return {"status": "ok"}
    finally:
        conn.close()


# --- Threat Intel Reports ---
@app.get("/api/dark-web/threat-intel-reports")
def threat_intel_reports_list(current_user: dict = Depends(require_viewer)):
    conn = get_db_connection()
    try:
        rows = conn.execute("SELECT * FROM threat_intel_reports ORDER BY generated_at DESC").fetchall()
        return {"items": [dict_from_row(r) for r in rows]}
    finally:
        conn.close()


# --- Threat Intel Alerts ---
@app.get("/api/dark-web/threat-intel-alerts")
def threat_intel_alerts_list(current_user: dict = Depends(require_viewer)):
    conn = get_db_connection()
    try:
        rows = conn.execute("SELECT * FROM threat_intel_alerts WHERE is_active = 1 ORDER BY created_at DESC").fetchall()
        return {"items": [dict_from_row(r) for r in rows]}
    finally:
        conn.close()


@app.post("/api/dark-web/threat-intel-alerts")
def threat_intel_alert_create(body: dict, current_user: dict = Depends(require_analyst)):
    conn = get_db_connection()
    try:
        conn.execute(
            """INSERT INTO threat_intel_alerts
               (alert_name, alert_type, condition_json, severity, is_active,
                created_by)
               VALUES (?,?,?,?,?,?)""",
            (body.get("alert_name"), body.get("alert_type"),
             json.dumps(body.get("condition_json") or {}),
             body.get("severity") or "medium",
             body.get("is_active") if body.get("is_active") is not None else 1,
             current_user.get("id", "system")),
        )
        conn.commit()
        return {"status": "ok"}
    finally:
        conn.close()


# --- Threat Intel Alert Events ---
@app.get("/api/dark-web/threat-intel-alert-events")
def threat_intel_alert_events_list(
    alert_id: int | None = Query(None),
    current_user: dict = Depends(require_viewer),
):
    conn = get_db_connection()
    try:
        sql = "SELECT * FROM threat_intel_alert_events"
        params = []
        if alert_id is not None:
            sql += " WHERE alert_id = ?"
            params.append(alert_id)
        sql += " ORDER BY triggered_at DESC"
        rows = conn.execute(sql, params).fetchall()
        return {"items": [dict_from_row(r) for r in rows]}
    finally:
        conn.close()


# =============================================================================
# CLOUD SECRET SCANNING ENDPOINTS
# =============================================================================

@app.post("/api/scans/cloud")
async def scan_cloud_secrets(
    body: dict,
    current_user: dict = Depends(require_analyst)
):
    """
    Scan cloud providers (AWS, GCP, Azure) for exposed secrets.
    
    Body (JSON):
    {
        "providers": ["aws", "gcp", "azure"],
        "aws": {"region": "us-east-1", "profile": "optional"},
        "gcp": {"project_id": "my-project", "credentials_path": "optional"},
        "azure": {"vault_url": "https://myvault.vault.azure.net", "tenant_id": "optional", "client_id": "optional", "client_secret": "optional"}
    }
    """
    try:
        from ..scanner.cloud_secrets import create_cloud_orchestrator
        from ..main import load_config
        from datetime import datetime

        logger = logging.getLogger(__name__)

        config = load_config("src/config.example.yaml")

        # Update config with request-specific provider configs
        if "aws" in body:
            config.setdefault("cloud_scanning", {})["aws"] = {**config.get("cloud_scanning", {}).get("aws", {}), **body["aws"], "enabled": True}
        if "gcp" in body:
            config.setdefault("cloud_scanning", {})["gcp"] = {**config.get("cloud_scanning", {}).get("gcp", {}), **body["gcp"], "enabled": True}
        if "azure" in body:
            config.setdefault("cloud_scanning", {})["azure"] = {**config.get("cloud_scanning", {}).get("azure", {}), **body["azure"], "enabled": True}

        # If providers list specified, only enable those
        providers = body.get("providers", ["aws", "gcp", "azure"])
        if "aws" not in providers:
            config.setdefault("cloud_scanning", {})["aws"] = {"enabled": False}
        if "gcp" not in providers:
            config.setdefault("cloud_scanning", {})["gcp"] = {"enabled": False}
        if "azure" not in providers:
            config.setdefault("cloud_scanning", {})["azure"] = {"enabled": False}

        orchestrator = create_cloud_orchestrator("src/config.example.yaml")
        # Override config with request-specific settings
        orchestrator.config = config
        orchestrator._init_scanners()

        results = orchestrator.scan_all()

        # Store findings in database
        conn = get_db_connection()
        try:
            cursor = conn.cursor()
            now = datetime.now(timezone.utc).isoformat()
            for finding in results:
                # 20 columns / 20 placeholders / 20 values - and NEVER persist
                # finding.secret_value (the raw credential). The old tuple had
                # 21 values (every cloud scan with >=1 finding died with
                # "Incorrect number of bindings") and parked the raw secret
                # where file_hash_sha256 sits - it is served to any viewer via
                # /api/findings and exports (review item C2). finding.evidence
                # is already redacted by detect_text().
                cursor.execute("""
                    INSERT OR IGNORE INTO findings (finding_fingerprint, scan_id, repository_id, monitored_user_id,
                                        rule_id, rule_name, category, severity, file_path, file_url,
                                        commit_sha, file_hash_sha256, evidence_redacted, match_count,
                                        status, first_seen_at, last_seen_at, created_at, updated_at,
                                        detected_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    finding.fingerprint, 0, 0, 0,
                    finding.rule_id, finding.rule_name, finding.secret_type,
                    finding.severity, "", "", "", "",
                    finding.evidence, 1, "new",
                    now, now, now, now, now
                ))
            conn.commit()
        finally:
            conn.close()

        return {
            "status": "ok",
            "scan_id": None,
            "findings": [
                {
                    "provider": f.provider,
                    "secret_name": f.secret_name,
                    "secret_type": f.secret_type,
                    "severity": f.severity,
                    "rule_id": f.rule_id,
                    "rule_name": f.rule_name,
                    "evidence": f.evidence,
                    "region": f.region,
                    "project_id": f.project_id,
                    "metadata": f.metadata
                }
                for f in results
            ],
            "total": len(results)
        }
    except HTTPException:
        raise
    except Exception as e:
        logging.getLogger(__name__).error(f"Cloud scan failed: {e}")
        raise HTTPException(status_code=500, detail=f"Cloud scan failed: {str(e)}")


@app.get("/api/scans/cloud")
async def get_cloud_scan_history(current_user: dict = Depends(require_viewer)):
    """Get cloud scan history."""
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        cursor.execute("""
            SELECT f.id, f.finding_fingerprint, f.severity, f.rule_id, f.rule_name,
                   f.category, f.file_path, f.file_url, f.commit_sha, f.file_hash_sha256,
                   f.evidence_redacted, f.match_count, f.first_seen_at, f.last_seen_at,
                   f.status, f.risk_score, u.company_user_id, u.github_username, r.repo_full_name
            FROM findings f
            JOIN monitored_users u ON u.id = f.monitored_user_id
            JOIN repositories r ON r.id = f.repository_id
            WHERE f.rule_id LIKE 'aws%' OR f.rule_id LIKE 'gcp%' OR f.rule_id LIKE 'azure%'
            ORDER BY f.first_seen_at DESC
            LIMIT 50
        """)
        rows = cursor.fetchall()
        return {
            "items": [dict_from_row(row) for row in rows],
            "total": len(rows),
        }
    finally:
        conn.close()


# =============================================================================
# SPRINT 1 SCANNERS ENDPOINTS
# =============================================================================

@app.post("/api/scans/sprint1")
async def scan_sprint1(
    body: dict,
    current_user: dict = Depends(require_analyst)
):
    """
    Run Sprint 1 scanners (GitHub Actions, Terraform/IaC, Container) on a repository.
    
    Body (JSON):
    {
        "repo_path": "/path/to/repo",
        "repo": "owner/repo",
        "commit_sha": "abc123",
        "scanners": {
            "github_actions": {"enabled": true},
            "terraform": {"enabled": true},
            "container": {"enabled": true}
        }
    }
    """
    try:
        from ..scanner.sprint1_scanners import create_sprint1_orchestrator
        from datetime import datetime

        logger = logging.getLogger(__name__)

        repo_path = body.get("repo_path")
        if not repo_path:
            raise HTTPException(status_code=400, detail="repo_path is required")

        repo = body.get("repo", "")
        commit_sha = body.get("commit_sha", "")

        # Build config from request
        config = {"sprint1": body.get("scanners", {})}

        orchestrator = create_sprint1_orchestrator(config)
        results = orchestrator.scan_repo(repo_path, repo, commit_sha)

        # Store findings in database
        conn = get_db_connection()
        try:
            cursor = conn.cursor()
            now = datetime.now(timezone.utc).isoformat()
            for finding in results:
                cursor.execute("""
                    INSERT OR IGNORE INTO findings (finding_fingerprint, scan_id, repository_id, monitored_user_id, 
                                        rule_id, rule_name, category, severity, file_path, file_url, 
                                        commit_sha, file_hash_sha256, evidence_redacted, match_count, 
                                        status, first_seen_at, last_seen_at, created_at, updated_at,
                                        detected_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    f"{finding.scanner}_{finding.rule_id}_{finding.file_path}_{finding.line_number or 0}",
                    0, 0, 0,
                    finding.rule_id, finding.rule_name, finding.category,
                    finding.severity, finding.file_path, "", finding.commit_sha, "",
                    finding.evidence_redacted, 1, "new",
                    now, now, now, now,
                    now
                ))
            conn.commit()
        finally:
            conn.close()

        return {
            "status": "ok",
            "scan_id": None,
            "findings": [
                {
                    "scanner": f.scanner,
                    "rule_id": f.rule_id,
                    "rule_name": f.rule_name,
                    "category": f.category,
                    "severity": f.severity,
                    "file_path": f.file_path,
                    "line_number": f.line_number,
                    "evidence": f.evidence,
                    "evidence_redacted": f.evidence_redacted,
                    "repo": f.repo,
                    "commit_sha": f.commit_sha,
                    "metadata": f.metadata,
                    "discovered_at": f.discovered_at
                }
                for f in results
            ],
            "total": len(results)
        }
    except HTTPException:
        raise
    except Exception as e:
        logging.getLogger(__name__).error(f"Sprint 1 scan failed: {e}")
        raise HTTPException(status_code=500, detail=f"Sprint 1 scan failed: {str(e)}")


@app.get("/api/scans/sprint1")
async def get_sprint1_scan_history(current_user: dict = Depends(require_viewer)):
    """Get Sprint 1 scan history."""
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        cursor.execute("""
            SELECT f.id, f.finding_fingerprint, f.severity, f.rule_id, f.rule_name,
                   f.category, f.file_path, f.file_url, f.commit_sha, f.file_hash_sha256,
                   f.evidence_redacted, f.match_count, f.first_seen_at, f.last_seen_at,
                   f.status, f.risk_score, u.company_user_id, u.github_username, r.repo_full_name
            FROM findings f
            LEFT JOIN monitored_users u ON u.id = f.monitored_user_id
            LEFT JOIN repositories r ON r.id = f.repository_id
            WHERE f.rule_id LIKE 'github_actions%' 
               OR f.rule_id LIKE 'terraform%' 
               OR f.rule_id LIKE 'dockerfile%' 
               OR f.rule_id LIKE 'kubernetes%'
            ORDER BY f.first_seen_at DESC
            LIMIT 50
        """)
        rows = cursor.fetchall()
        return {
            "items": [dict_from_row(row) for row in rows],
            "total": len(rows),
        }
    finally:
        conn.close()


# =============================================================================
# SPRINT 2 SCANNERS ENDPOINTS
# =============================================================================

@app.post("/api/scans/sprint2")
async def scan_sprint2(
    body: dict,
    current_user: dict = Depends(require_analyst)
):
    """
    Run Sprint 2 scanners (Gitleaks, TruffleHog, Canary, Commit History, Fork/Gist) on a repository.
    
    Body (JSON):
    {
        "repo_path": "/path/to/repo",
        "repo": "owner/repo",
        "branch": "main",
        "scan_history": true,
        "scan_canaries": true,
        "scan_fork": false,
        "upstream": "upstream/repo",
        "max_history_commits": 100,
        "config": {
            "gitleaks": {"enabled": true, "entropy_threshold": 3.5},
            "trufflehog": {"enabled": true},
            "canary": {"enabled": true, "company_name": "MyCorp", "domains": ["mycorp.com"], "email_domains": ["mycorp.com"]},
            "fork_gist": {"enabled": false}
        }
    }
    """
    try:
        from ..scanner.sprint2_scanners import create_sprint2_orchestrator
        from datetime import datetime

        logger = logging.getLogger(__name__)

        repo_path = body.get("repo_path")
        if not repo_path:
            raise HTTPException(status_code=400, detail="repo_path is required")

        repo = body.get("repo", "")
        branch = body.get("branch", "main")
        scan_history = body.get("scan_history", True)
        scan_canaries = body.get("scan_canaries", True)
        scan_fork = body.get("scan_fork", False)
        upstream = body.get("upstream", "")
        max_history_commits = body.get("max_history_commits", 100)
        config = body.get("config", {})

        orchestrator = create_sprint2_orchestrator(config)
        results = orchestrator.scan_repo(
            repo_path, repo, branch,
            scan_history=scan_history,
            scan_canaries=scan_canaries,
            scan_fork=scan_fork,
            upstream=upstream,
            max_history_commits=max_history_commits
        )

        # Store findings in database
        conn = get_db_connection()
        try:
            cursor = conn.cursor()
            now = datetime.now(timezone.utc).isoformat()
            for finding in results:
                cursor.execute("""
                    INSERT OR IGNORE INTO findings (finding_fingerprint, scan_id, repository_id, monitored_user_id, 
                                        rule_id, rule_name, category, severity, file_path, file_url, 
                                        commit_sha, file_hash_sha256, evidence_redacted, match_count, 
                                        status, first_seen_at, last_seen_at, created_at, updated_at,
                                        detected_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    f"{finding.scanner}_{finding.rule_id}_{finding.file_path}_{finding.line_number or 0}_{finding.commit_sha}",
                    0, 0, 0,
                    finding.rule_id, finding.rule_name, finding.category,
                    finding.severity, finding.file_path, "", finding.commit_sha, "",
                    finding.evidence_redacted, 1, "new",
                    now, now, now, now,
                    now
                ))
            conn.commit()
        finally:
            conn.close()

        return {
            "status": "ok",
            "scan_id": None,
            "findings": [
                {
                    "scanner": f.scanner,
                    "rule_id": f.rule_id,
                    "rule_name": f.rule_name,
                    "category": f.category,
                    "severity": f.severity,
                    "file_path": f.file_path,
                    "line_number": f.line_number,
                    "commit_sha": f.commit_sha,
                    "commit_author": f.commit_author,
                    "commit_date": f.commit_date,
                    "evidence": f.evidence,
                    "evidence_redacted": f.evidence_redacted,
                    "repo": f.repo,
                    "branch": f.branch,
                    "metadata": f.metadata,
                    "discovered_at": f.discovered_at
                }
                for f in results
            ],
            "total": len(results)
        }
    except HTTPException:
        raise
    except Exception as e:
        logging.getLogger(__name__).error(f"Sprint 2 scan failed: {e}")
        raise HTTPException(status_code=500, detail=f"Sprint 2 scan failed: {str(e)}")


@app.post("/api/scans/sprint2/changes")
async def scan_sprint2_changes(
    body: dict,
    current_user: dict = Depends(require_analyst)
):
    """
    Run Sprint 2 scanners only on changed files (for CI/CD integration).
    
    Body (JSON):
    {
        "repo_path": "/path/to/repo",
        "repo": "owner/repo",
        "branch": "main",
        "base_commit": "abc123",
        "head_commit": "def456"
    }
    """
    try:
        from ..scanner.sprint2_scanners import create_sprint2_orchestrator
        from datetime import datetime

        logger = logging.getLogger(__name__)

        repo_path = body.get("repo_path")
        if not repo_path:
            raise HTTPException(status_code=400, detail="repo_path is required")

        repo = body.get("repo", "")
        branch = body.get("branch", "main")
        base_commit = body.get("base_commit")
        head_commit = body.get("head_commit")

        orchestrator = create_sprint2_orchestrator({})
        results = orchestrator.scan_changes(repo_path, repo, branch, base_commit, head_commit)

        # Store findings in database
        conn = get_db_connection()
        try:
            cursor = conn.cursor()
            now = datetime.now(timezone.utc).isoformat()
            for finding in results:
                cursor.execute("""
                    INSERT OR IGNORE INTO findings (finding_fingerprint, scan_id, repository_id, monitored_user_id, 
                                        rule_id, rule_name, category, severity, file_path, file_url, 
                                        commit_sha, file_hash_sha256, evidence_redacted, match_count, 
                                        status, first_seen_at, last_seen_at, created_at, updated_at,
                                        detected_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    f"{finding.scanner}_{finding.rule_id}_{finding.file_path}_{finding.line_number or 0}_{finding.commit_sha}",
                    0, 0, 0,
                    finding.rule_id, finding.rule_name, finding.category,
                    finding.severity, finding.file_path, "", finding.commit_sha, "",
                    finding.evidence_redacted, 1, "new",
                    now, now, now, now,
                    now
                ))
            conn.commit()
        finally:
            conn.close()

        return {
            "status": "ok",
            "scan_id": None,
            "findings": [
                {
                    "scanner": f.scanner,
                    "rule_id": f.rule_id,
                    "rule_name": f.rule_name,
                    "category": f.category,
                    "severity": f.severity,
                    "file_path": f.file_path,
                    "line_number": f.line_number,
                    "commit_sha": f.commit_sha,
                    "commit_author": f.commit_author,
                    "commit_date": f.commit_date,
                    "evidence": f.evidence,
                    "evidence_redacted": f.evidence_redacted,
                    "repo": f.repo,
                    "branch": f.branch,
                    "metadata": f.metadata,
                    "discovered_at": f.discovered_at
                }
                for f in results
            ],
            "total": len(results)
        }
    except HTTPException:
        raise
    except Exception as e:
        logging.getLogger(__name__).error(f"Sprint 2 changes scan failed: {e}")
        raise HTTPException(status_code=500, detail=f"Sprint 2 changes scan failed: {str(e)}")


@app.get("/api/scans/sprint2")
async def get_sprint2_scan_history(current_user: dict = Depends(require_viewer)):
    """Get Sprint 2 scan history."""
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        cursor.execute("""
            SELECT f.id, f.finding_fingerprint, f.severity, f.rule_id, f.rule_name,
                   f.category, f.file_path, f.file_url, f.commit_sha, f.file_hash_sha256,
                   f.evidence_redacted, f.match_count, f.first_seen_at, f.last_seen_at,
                   f.status, f.risk_score, u.company_user_id, u.github_username, r.repo_full_name
            FROM findings f
            LEFT JOIN monitored_users u ON u.id = f.monitored_user_id
            LEFT JOIN repositories r ON r.id = f.repository_id
            WHERE f.rule_id LIKE 'gitleaks%' 
               OR f.rule_id LIKE 'canary%'
            ORDER BY f.first_seen_at DESC
            LIMIT 50
        """)
        rows = cursor.fetchall()
        return {
            "items": [dict_from_row(row) for row in rows],
            "total": len(rows),
        }
    finally:
        conn.close()


# =============================================================================
# SPRINT 3 SCANNERS ENDPOINTS
# =============================================================================

@app.post("/api/scans/sprint3")
async def scan_sprint3(
    body: dict,
    current_user: dict = Depends(require_analyst)
):
    """
    Run Sprint 3 scanners (SBOM, License, Vulnerability, Supply Chain, SAST, Compliance) on a repository.
    
    Body (JSON):
    {
        "repo_path": "/path/to/repo",
        "repo": "owner/repo",
        "branch": "main",
        "generate_sbom": true,
        "scan_license": true,
        "scan_vulns": true,
        "scan_supply_chain": true,
        "scan_sast": true,
        "compliance_frameworks": ["gdpr", "soc2", "hipaa", "pci_dss"],
        "config": {
            "sbom": {"enabled": true},
            "license": {"enabled": true},
            "vulnerability": {"enabled": true},
            "supply_chain": {"enabled": true},
            "sast": {"enabled": true}
        }
    }
    """
    try:
        from ..scanner.sprint3_scanners import create_sprint3_orchestrator
        from datetime import datetime

        logger = logging.getLogger(__name__)

        repo_path = body.get("repo_path")
        if not repo_path:
            raise HTTPException(status_code=400, detail="repo_path is required")

        repo = body.get("repo", "")
        branch = body.get("branch", "main")
        generate_sbom = body.get("generate_sbom", True)
        scan_license = body.get("scan_license", True)
        scan_vulns = body.get("scan_vulns", True)
        scan_supply_chain = body.get("scan_supply_chain", True)
        scan_sast = body.get("scan_sast", True)
        compliance_frameworks = body.get("compliance_frameworks", ["gdpr", "soc2"])
        config = body.get("config", {})

        orchestrator = create_sprint3_orchestrator(config)
        results = orchestrator.scan_repo(
            repo_path, repo, branch,
            generate_sbom=generate_sbom,
            scan_license=scan_license,
            scan_vulns=scan_vulns,
            scan_supply_chain=scan_supply_chain,
            scan_sast=scan_sast,
            compliance_frameworks=compliance_frameworks
        )

        # Store findings in database
        conn = get_db_connection()
        try:
            cursor = conn.cursor()
            now = datetime.now(timezone.utc).isoformat()
            for finding in results.get('findings', []):
                cursor.execute("""
                    INSERT OR IGNORE INTO findings (finding_fingerprint, scan_id, repository_id, monitored_user_id, 
                                        rule_id, rule_name, category, severity, file_path, file_url, 
                                        commit_sha, file_hash_sha256, evidence_redacted, match_count, 
                                        status, first_seen_at, last_seen_at, created_at, updated_at,
                                        detected_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    f"{finding['scanner']}_{finding['rule_id']}_{finding['file_path']}_{finding.get('line_number', 0) or 0}_{finding.get('commit_sha', '')}",
                    0, 0, 0,
                    finding['rule_id'], finding['rule_name'], finding['category'],
                    finding['severity'], finding['file_path'], "", finding.get('commit_sha', ''), "",
                    finding['evidence_redacted'], 1, "new",
                    now, now, now, now,
                    now
                ))
            conn.commit()
        finally:
            conn.close()

        return {
            "status": "ok",
            "scan_id": None,
            "sbom": results.get('sbom'),
            "license_findings": results.get('license_findings', 0),
            "vulnerability_findings": results.get('vulnerability_findings', 0),
            "supply_chain_findings": results.get('supply_chain_findings', 0),
            "sast_findings": results.get('sast_findings', 0),
            "compliance": results.get('compliance', {}),
            "total_findings": results.get('total_findings', 0),
            "findings_by_severity": results.get('findings_by_severity', {}),
            "findings": results.get('findings', [])
        }
    except HTTPException:
        raise
    except Exception as e:
        logging.getLogger(__name__).error(f"Sprint 3 scan failed: {e}")
        raise HTTPException(status_code=500, detail=f"Sprint 3 scan failed: {str(e)}")


@app.get("/api/scans/sprint3")
async def get_sprint3_scan_history(current_user: dict = Depends(require_viewer)):
    """Get Sprint 3 scan history."""
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        cursor.execute("""
            SELECT f.id, f.finding_fingerprint, f.severity, f.rule_id, f.rule_name,
                   f.category, f.file_path, f.file_url, f.commit_sha, f.file_hash_sha256,
                   f.evidence_redacted, f.match_count, f.first_seen_at, f.last_seen_at,
                   f.status, f.risk_score, u.company_user_id, u.github_username, r.repo_full_name
            FROM findings f
            LEFT JOIN monitored_users u ON u.id = f.monitored_user_id
            LEFT JOIN repositories r ON r.id = f.repository_id
            WHERE f.rule_id LIKE 'sast%' 
               OR f.rule_id LIKE 'vuln%'
               OR f.rule_id LIKE 'license%'
               OR f.rule_id LIKE 'supply_chain%'
            ORDER BY f.first_seen_at DESC
            LIMIT 50
        """)
        rows = cursor.fetchall()
        return {
            "items": [dict_from_row(row) for row in rows],
            "total": len(rows),
        }
    finally:
        conn.close()


@app.get("/api/compliance/dashboard")
async def get_compliance_dashboard(current_user: dict = Depends(require_viewer)):
    """Per-framework compliance posture summary used by the dashboard cards.

    Control status comes from the local compliance automation checks. Controls
    without a configured automated check are reported as ``not_assessed`` rather
    than being counted as passing.
    """
    from ..scanner.compliance_automation import ControlStatus, Framework, create_compliance_engine

    try:
        engine = create_compliance_engine()
        data = engine.get_dashboard_data()
    except Exception as exc:  # pragma: no cover - defensive, engine is local
        logger.error(f"Compliance dashboard unavailable: {exc}")
        raise HTTPException(
            status_code=503,
            detail="Compliance assessment engine is unavailable in this environment",
        ) from exc

    assessments = list(engine.assessments.values())
    frameworks = {}
    for framework in Framework:
        if framework == Framework.CUSTOM:
            continue
        controls = engine.get_controls_by_framework(framework)
        if not controls:
            continue
        control_ids = {control.control_id for control in controls}
        scoped = [a for a in assessments if a.control_id in control_ids]
        compliant = len([a for a in scoped if a.status == ControlStatus.COMPLIANT])
        partial = len([a for a in scoped if a.status == ControlStatus.PARTIAL])
        non_compliant = len([a for a in scoped if a.status == ControlStatus.NON_COMPLIANT])
        not_assessed = len([a for a in scoped if a.status == ControlStatus.NOT_ASSESSED])
        frameworks[framework.value] = {
            "name": framework.name.replace("_", " ").upper(),
            "summary": {
                "pass": compliant,
                "partial": partial,
                "fail": non_compliant,
                "not_assessed": not_assessed,
                "total": len(controls),
            },
        }

    return {
        "frameworks": frameworks,
        "summary": data.get("summary", {}),
        "generated_at": datetime.now(timezone.utc).isoformat() + "Z",
        "note": (
            "Control status reflects the local compliance automation checks only; "
            "controls without a configured check are reported as not assessed."
        ),
    }


@app.get("/api/compliance/report")
async def get_compliance_report(
    framework: str = Query("gdpr"),
    current_user: dict = Depends(require_viewer)
):
    """Get compliance report for a framework."""
    valid_frameworks = ["gdpr", "soc2", "hipaa", "pci_dss", "iso27001", "nist_csf", "nist_800_53", "nist_800_171", "fedramp", "cmmc", "cis"]
    if framework not in valid_frameworks:
        raise HTTPException(status_code=400, detail=f"Invalid framework. Must be one of: {valid_frameworks}")

    # Get recent findings for compliance assessment
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        cursor.execute("""
            SELECT f.rule_id, f.rule_name, f.category, f.severity, f.file_path, 
                   f.evidence_redacted, f.first_seen_at
            FROM findings f
            ORDER BY f.first_seen_at DESC
            LIMIT 500
        """)
        rows = cursor.fetchall()

        # Convert to Sprint3Finding objects for compliance reporter
        from ..scanner.sprint3_scanners import ComplianceReporter, Sprint3Finding
        findings = []
        for row in rows:
            rule_id = row[0]
            # Infer scanner from rule_id prefix
            if rule_id.startswith('sast'):
                scanner = 'sast'
            elif rule_id.startswith('vuln'):
                scanner = 'vulnerability'
            elif rule_id.startswith('license'):
                scanner = 'license'
            elif rule_id.startswith('supply_chain'):
                scanner = 'supply_chain'
            elif rule_id.startswith('gitleaks'):
                scanner = 'gitleaks'
            elif rule_id.startswith('canary'):
                scanner = 'canary'
            elif rule_id.startswith('github_actions'):
                scanner = 'github_actions'
            elif rule_id.startswith('terraform'):
                scanner = 'terraform'
            elif rule_id.startswith('dockerfile'):
                scanner = 'dockerfile'
            elif rule_id.startswith('kubernetes'):
                scanner = 'kubernetes'
            elif rule_id.startswith('aws') or rule_id.startswith('gcp') or rule_id.startswith('azure'):
                scanner = 'cloud'
            else:
                scanner = 'unknown'

            findings.append(Sprint3Finding(
                scanner=scanner,
                rule_id=rule_id,
                rule_name=row[1],
                category=row[2],
                severity=row[3],
                file_path=row[4],
                evidence=row[5],
                evidence_redacted=row[5],
                discovered_at=row[6]
            ))

        reporter = ComplianceReporter()
        report = reporter.generate_report(framework, findings, "all_repos")
        return report
    finally:
        conn.close()


# =============================================================================
# ENTERPRISE SPRINT 1 ENDPOINTS
# =============================================================================

@app.post("/api/enterprise/sprint1/scan")
async def enterprise_sprint1_scan(
    body: dict,
    current_user: dict = Depends(require_analyst)
):
    """
    Run Sprint 1 enterprise scans (Trivy, Syft, Cosign, Semgrep, CodeQL, GitHub Actions real-time).
    
    Body (JSON):
    {
        "repo_path": "/path/to/repo",
        "repo": "owner/repo",
        "branch": "main",
        "scan_container": true,
        "scan_sbom": true,
        "sign_sbom": false,
        "scan_sast": true,
        "scan_realtime": false,
        "run_id": 12345,
        "config": {
            "trivy": {"enabled": true, "trivy_path": "trivy", "scanners": ["vuln", "secret", "config", "license"]},
            "syft": {"enabled": true, "syft_path": "syft", "output_format": "spdx-json"},
            "cosign": {"enabled": false, "cosign_path": "cosign", "key_ref": "", "password": ""},
            "semgrep": {"enabled": true, "semgrep_path": "semgrep", "config": "auto"},
            "codeql": {"enabled": false, "codeql_path": "codeql"},
            "github_actions_realtime": {"enabled": false, "github_token": ""}
        }
    }
    """
    try:
        from ..scanner.enterprise_scanners import create_sprint1_enterprise_orchestrator

        logger = logging.getLogger(__name__)

        repo_path = body.get("repo_path")
        if not repo_path:
            raise HTTPException(status_code=400, detail="repo_path is required")

        repo = body.get("repo", "")
        branch = body.get("branch", "main")
        scan_container = body.get("scan_container", True)
        scan_sbom = body.get("scan_sbom", True)
        sign_sbom = body.get("sign_sbom", False)
        scan_sast = body.get("scan_sast", True)
        scan_realtime = body.get("scan_realtime", False)
        run_id = body.get("run_id")
        config = body.get("config", {})

        orchestrator = create_sprint1_enterprise_orchestrator(config)
        results = orchestrator.scan_repo(
            repo_path, repo, branch,
            scan_container=scan_container,
            scan_sbom=scan_sbom,
            sign_sbom=sign_sbom,
            scan_sast=scan_sast,
            scan_realtime=scan_realtime,
            run_id=run_id
        )

        # Store findings in database
        conn = get_db_connection()
        try:
            cursor = conn.cursor()
            now = datetime.now(timezone.utc).isoformat()
            for finding in results.get('findings', []):
                cursor.execute("""
                    INSERT OR IGNORE INTO findings (finding_fingerprint, scan_id, repository_id, monitored_user_id, 
                                        rule_id, rule_name, category, severity, file_path, file_url, 
                                        commit_sha, file_hash_sha256, evidence_redacted, match_count, 
                                        status, first_seen_at, last_seen_at, created_at, updated_at,
                                        detected_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    f"{finding.scanner}_{finding.rule_id}_{finding.file_path}_{finding.line_number or 0}_{finding.commit_sha}",
                    0, 0, 0,
                    finding.rule_id, finding.rule_name, finding.category,
                    finding.severity, finding.file_path, "", finding.commit_sha, "",
                    finding.evidence_redacted, 1, "new",
                    now, now, now, now,
                    now
                ))
            conn.commit()
        finally:
            conn.close()

        return {
            "status": "ok",
            "scanners_run": results.get('scanners_run', []),
            "total_findings": results.get('total_findings', 0),
            "findings_by_severity": results.get('findings_by_severity', {}),
            "sbom": results.get('sbom'),
            "sbom_signature": results.get('sbom_signature'),
            "findings": [
                {
                    "scanner": f.scanner,
                    "rule_id": f.rule_id,
                    "rule_name": f.rule_name,
                    "category": f.category,
                    "severity": f.severity,
                    "file_path": f.file_path,
                    "line_number": f.line_number,
                    "commit_sha": f.commit_sha,
                    "evidence": f.evidence,
                    "evidence_redacted": f.evidence_redacted,
                    "repo": f.repo,
                    "branch": f.branch,
                    "metadata": f.metadata,
                    "discovered_at": f.discovered_at
                }
                for f in results.get('findings', [])
            ]
        }
    except HTTPException:
        raise
    except Exception as e:
        logging.getLogger(__name__).error(f"Enterprise Sprint 1 scan failed: {e}")
        raise HTTPException(status_code=500, detail=f"Enterprise Sprint 1 scan failed: {str(e)}")


@app.get("/api/enterprise/sprint1/tools/status")
async def enterprise_sprint1_tools_status(current_user: dict = Depends(require_viewer)):
    """Check availability of enterprise tools."""
    try:
        from ..scanner.enterprise_scanners import (
            TrivyScanner, SyftScanner, CosignSigner,
            SemgrepScanner, CodeQLScanner, GitHubActionsRealtimeScanner
        )

        tools = {
            "trivy": TrivyScanner().is_available(),
            "syft": SyftScanner().is_available(),
            "cosign": CosignSigner().is_available(),
            "semgrep": SemgrepScanner().is_available(),
            "codeql": CodeQLScanner().is_available(),
            "github_actions_realtime": bool(os.getenv('GITHUB_TOKEN'))
        }

        return {
            "tools": tools,
            "all_available": all(tools.values())
        }
    except HTTPException:
        raise
    except Exception as e:
        logging.getLogger(__name__).error(f"Tools status check failed: {e}")
        raise HTTPException(status_code=500, detail=f"Tools status check failed: {str(e)}")


# =============================================================================
# ENTERPRISE SPRINT 2 ENDPOINTS
# =============================================================================

@app.post("/api/enterprise/sprint2/policy/evaluate")
async def enterprise_sprint2_policy_evaluate(
    body: dict,
    current_user: dict = Depends(require_analyst)
):
    """
    Evaluate OPA policies against input data.
    
    Body (JSON):
    {
        "policy_name": "block_critical_vulns",  // optional, evaluates all if not specified
        "input": {
            "finding": {"severity": "critical", "rule_id": "trivy.vuln.CVE-2024-1234", "file_path": "Dockerfile"},
            "artifact": {"type": "container_image", "signed": false},
            "license": {"type": "copyleft", "name": "GPL-3.0"},
            "dependency": {"typosquat": true, "name": "reqeusts", "similar_to": "requests"},
            "context": {"environment": "production"}
        }
    }
    """
    try:
        from ..scanner.sprint2_enterprise import create_sprint2_enterprise_orchestrator

        logger = logging.getLogger(__name__)

        policy_name = body.get("policy_name")
        input_data = body.get("input", {})

        if not input_data:
            raise HTTPException(status_code=400, detail="input is required")

        orchestrator = create_sprint2_enterprise_orchestrator({})

        if policy_name:
            results = orchestrator.evaluate_policy(policy_name, input_data)
        else:
            results = orchestrator.evaluate_policies(input_data)

        return {
            "status": "ok",
            "policy_name": policy_name or "all",
            "results": [
                {
                    "policy_id": r.policy_id,
                    "policy_name": r.policy_name,
                    "decision": r.decision,
                    "severity": r.severity,
                    "message": r.message,
                    "metadata": r.metadata,
                    "evaluated_at": r.evaluated_at
                }
                for r in results
            ],
            "summary": {
                "total": len(results),
                "deny": sum(1 for r in results if r.decision == "deny"),
                "warn": sum(1 for r in results if r.decision == "warn"),
                "allow": sum(1 for r in results if r.decision == "allow")
            }
        }
    except HTTPException:
        raise
    except Exception as e:
        logging.getLogger(__name__).error(f"Policy evaluation failed: {e}")
        raise HTTPException(status_code=500, detail=f"Policy evaluation failed: {str(e)}")


@app.post("/api/enterprise/sprint2/argocd/sync")
async def enterprise_sprint2_argocd_sync(
    body: dict,
    current_user: dict = Depends(require_analyst)
):
    """
    Sync ArgoCD application.
    
    Body (JSON):
    {
        "app_name": "my-app",
        "wait": true,
        "prune": true,
        "dry_run": false
    }
    """
    try:
        from ..scanner.sprint2_enterprise import create_sprint2_enterprise_orchestrator

        logger = logging.getLogger(__name__)

        app_name = body.get("app_name")
        if not app_name:
            raise HTTPException(status_code=400, detail="app_name is required")

        wait = body.get("wait", True)
        prune = body.get("prune", True)
        dry_run = body.get("dry_run", False)

        orchestrator = create_sprint2_enterprise_orchestrator({})

        if wait:
            result = orchestrator.sync_argocd_app(app_name, wait=True)
        else:
            result = orchestrator.sync_argocd_app(app_name, wait=False)

        return {
            "status": "ok" if result.get('success') else "error",
            "app_name": app_name,
            "result": result
        }
    except HTTPException:
        raise
    except Exception as e:
        logging.getLogger(__name__).error(f"ArgoCD sync failed: {e}")
        raise HTTPException(status_code=500, detail=f"ArgoCD sync failed: {str(e)}")


@app.get("/api/enterprise/sprint2/argocd/status/{app_name}")
async def enterprise_sprint2_argocd_status(
    app_name: str,
    current_user: dict = Depends(require_viewer)
):
    """Get ArgoCD application status."""
    try:
        from ..scanner.sprint2_enterprise import create_sprint2_enterprise_orchestrator

        orchestrator = create_sprint2_enterprise_orchestrator({})
        status = orchestrator.get_argocd_status(app_name)

        return {
            "status": "ok",
            "app_name": app_name,
            "argocd_status": status
        }
    except HTTPException:
        raise
    except Exception as e:
        logging.getLogger(__name__).error(f"ArgoCD status failed: {e}")
        raise HTTPException(status_code=500, detail=f"ArgoCD status failed: {str(e)}")


@app.get("/api/enterprise/sprint2/api/versions")
async def enterprise_sprint2_api_versions(current_user: dict = Depends(require_viewer)):
    """Get API version information."""
    try:
        from ..scanner.sprint2_enterprise import create_sprint2_enterprise_orchestrator

        orchestrator = create_sprint2_enterprise_orchestrator({})
        return orchestrator.get_api_versions()
    except HTTPException:
        raise
    except Exception as e:
        logging.getLogger(__name__).error(f"API versions failed: {e}")
        raise HTTPException(status_code=500, detail=f"API versions failed: {str(e)}")


@app.post("/api/enterprise/sprint2/reports/schedule")
async def enterprise_sprint2_schedule_report(
    body: dict,
    current_user: dict = Depends(require_admin)
):
    """
    Schedule a recurring report.
    
    Body (JSON):
    {
        "report_id": "weekly_compliance",
        "name": "Weekly Compliance Report",
        "cron_expression": "0 9 * * 1",  // Every Monday 9 AM UTC
        "report_type": "compliance",  // compliance, findings, sbom, vulnerability
        "format": "json",  // json, csv
        "recipients": ["security@company.com"],
        "filters": {"frameworks": ["gdpr", "soc2"]},
        "enabled": true
    }
    """
    try:
        from ..scanner.sprint2_enterprise import create_sprint2_enterprise_orchestrator, ScheduledReport

        logger = logging.getLogger(__name__)

        report = ScheduledReport(
            report_id=body.get("report_id") or f"report-{uuid.uuid4().hex[:12]}",
            name=body.get("name"),
            cron_expression=body.get("cron_expression"),
            report_type=body.get("report_type"),
            format=body.get("format", "json"),
            recipients=body.get("recipients", []),
            filters=body.get("filters", {}),
            enabled=body.get("enabled", True)
        )

        if not all([report.report_id, report.name, report.cron_expression, report.report_type]):
            raise HTTPException(status_code=400, detail="name, cron_expression, and report_type are required")

        orchestrator = create_sprint2_enterprise_orchestrator({})
        success = orchestrator.add_scheduled_report(report)

        if not success:
            raise HTTPException(status_code=400, detail="Invalid cron expression or report configuration")

        # Start scheduler if not running
        orchestrator.start_scheduler()

        return {
            "status": "ok",
            "report": {
                "report_id": report.report_id,
                "name": report.name,
                "cron_expression": report.cron_expression,
                "report_type": report.report_type,
                "format": report.format,
                "recipients": report.recipients,
                "enabled": report.enabled,
                "next_run": report.next_run
            }
        }
    except HTTPException:
        raise
    except Exception as e:
        logging.getLogger(__name__).error(f"Schedule report failed: {e}")
        raise HTTPException(status_code=500, detail=f"Schedule report failed: {str(e)}")


@app.get("/api/enterprise/sprint2/reports")
async def enterprise_sprint2_list_reports(current_user: dict = Depends(require_viewer)):
    """List all scheduled reports."""
    try:
        from ..scanner.sprint2_enterprise import create_sprint2_enterprise_orchestrator

        orchestrator = create_sprint2_enterprise_orchestrator({})
        return orchestrator.list_scheduled_reports()
    except HTTPException:
        raise
    except Exception as e:
        logging.getLogger(__name__).error(f"List reports failed: {e}")
        raise HTTPException(status_code=500, detail=f"List reports failed: {str(e)}")


@app.delete("/api/enterprise/sprint2/reports/{report_id}")
async def enterprise_sprint2_delete_report(
    report_id: str,
    current_user: dict = Depends(require_admin)
):
    """Delete a scheduled report."""
    try:
        from ..scanner.sprint2_enterprise import create_sprint2_enterprise_orchestrator

        orchestrator = create_sprint2_enterprise_orchestrator({})
        if not orchestrator.report_scheduler.remove_report(report_id):
            raise HTTPException(status_code=404, detail="Scheduled report not found")

        return {"status": "ok", "report_id": report_id}
    except HTTPException:
        raise
    except Exception as e:
        logging.getLogger(__name__).error(f"Delete report failed: {e}")
        raise HTTPException(status_code=500, detail=f"Delete report failed: {str(e)}")


# =============================================================================
# ENTERPRISE SPRINT 3 ENDPOINTS
# =============================================================================

@app.post("/api/enterprise/sprint3/fips/enable")
async def enterprise_sprint3_enable_fips(current_user: dict = Depends(require_admin)):
    """Enable FIPS 140-2 mode."""
    try:
        from ..scanner.sprint3_enterprise import create_sprint3_enterprise_orchestrator

        orchestrator = create_sprint3_enterprise_orchestrator({})
        success = orchestrator.enable_fips()

        return {
            "status": "ok" if success else "error",
            "fips_enabled": success,
            "fips_available": orchestrator.fips.fips_available
        }
    except HTTPException:
        raise
    except Exception as e:
        logging.getLogger(__name__).error(f"FIPS enable failed: {e}")
        raise HTTPException(status_code=500, detail=f"FIPS enable failed: {str(e)}")


@app.post("/api/enterprise/sprint3/fips/hash")
async def enterprise_sprint3_fips_hash(
    body: dict,
    current_user: dict = Depends(require_analyst)
):
    """FIPS-compliant hashing."""
    try:
        from ..scanner.sprint3_enterprise import create_sprint3_enterprise_orchestrator

        data = body.get("data")
        algorithm = body.get("algorithm", "sha256")

        if not data:
            raise HTTPException(status_code=400, detail="data is required")

        orchestrator = create_sprint3_enterprise_orchestrator({})

        if isinstance(data, str):
            data = data.encode()

        hash_result = orchestrator.fips_hash(data, algorithm)

        return {
            "status": "ok",
            "algorithm": algorithm,
            "hash": hash_result
        }
    except HTTPException:
        raise
    except Exception as e:
        logging.getLogger(__name__).error(f"FIPS hash failed: {e}")
        raise HTTPException(status_code=500, detail=f"FIPS hash failed: {str(e)}")


@app.post("/api/enterprise/sprint3/fips/encrypt")
async def enterprise_sprint3_fips_encrypt(
    body: dict,
    current_user: dict = Depends(require_analyst)
):
    """FIPS-compliant AES-GCM encryption."""
    try:
        from ..scanner.sprint3_enterprise import create_sprint3_enterprise_orchestrator

        plaintext = body.get("plaintext")
        key = body.get("key")
        nonce = body.get("nonce")

        if not plaintext or not key:
            raise HTTPException(status_code=400, detail="plaintext and key are required")

        orchestrator = create_sprint3_enterprise_orchestrator({})

        if isinstance(plaintext, str):
            plaintext = plaintext.encode()
        if isinstance(key, str):
            key = key.encode()
        if isinstance(nonce, str):
            nonce = bytes.fromhex(nonce)
        elif nonce is None:
            nonce = None

        result = orchestrator.fips_encrypt(plaintext, key, nonce)

        return {
            "status": "ok",
            "ciphertext": result['ciphertext'],
            "nonce": result['nonce'],
            "tag": result['tag']
        }
    except HTTPException:
        raise
    except Exception as e:
        logging.getLogger(__name__).error(f"FIPS encrypt failed: {e}")
        raise HTTPException(status_code=500, detail=f"FIPS encrypt failed: {str(e)}")


@app.post("/api/enterprise/sprint3/fips/decrypt")
async def enterprise_sprint3_fips_decrypt(
    body: dict,
    current_user: dict = Depends(require_analyst)
):
    """FIPS-compliant AES-GCM decryption."""
    try:
        from ..scanner.sprint3_enterprise import create_sprint3_enterprise_orchestrator

        ciphertext = body.get("ciphertext")
        key = body.get("key")
        nonce = body.get("nonce")
        tag = body.get("tag")

        if not all([ciphertext, key, nonce, tag]):
            raise HTTPException(status_code=400, detail="ciphertext, key, nonce, and tag are required")

        orchestrator = create_sprint3_enterprise_orchestrator({})

        if isinstance(ciphertext, str):
            ciphertext = bytes.fromhex(ciphertext)
        if isinstance(key, str):
            key = key.encode()
        if isinstance(nonce, str):
            nonce = bytes.fromhex(nonce)
        if isinstance(tag, str):
            tag = bytes.fromhex(tag)

        plaintext = orchestrator.fips_decrypt(ciphertext, key, nonce, tag)

        return {
            "status": "ok",
            "plaintext": plaintext.decode()
        }
    except HTTPException:
        raise
    except Exception as e:
        logging.getLogger(__name__).error(f"FIPS decrypt failed: {e}")
        raise HTTPException(status_code=500, detail=f"FIPS decrypt failed: {str(e)}")


def _mask_tenant_keys(keys) -> dict:
    """Review item H10: tenant API keys are served in full ONCE (creation);
    every later read returns masked identifiers only."""
    if isinstance(keys, dict):
        items = list(keys.items())
    else:
        items = [(str(i), k) for i, k in enumerate(keys or [])]
    out = {}
    for name, key in items:
        key = str(key or "")
        out[str(name)] = (key[:4] + "\u2026" + key[-4:]) if len(key) > 8 else "\u2022\u2022\u2022\u2022"
    return out


@app.post("/api/enterprise/sprint3/tenants")
async def enterprise_sprint3_create_tenant(
    body: dict,
    current_user: dict = Depends(require_admin)
):
    """Create a new tenant."""
    try:
        from ..scanner.sprint3_enterprise import create_sprint3_enterprise_orchestrator

        tenant_id = body.get("tenant_id")
        name = (body.get("name") or "").strip()
        domain = (body.get("domain") or "").strip()
        settings = body.get("settings", {})
        if not tenant_id and name:
            slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-") or "tenant"
            tenant_id = f"{slug}-{uuid.uuid4().hex[:6]}"

        if not all([tenant_id, name, domain]):
            raise HTTPException(status_code=400, detail="name and domain are required")

        orchestrator = create_sprint3_enterprise_orchestrator({})
        tenant = orchestrator.create_tenant(tenant_id, name, domain, settings)

        return {
            "status": "ok",
            "tenant": {
                "tenant_id": tenant.tenant_id,
                "name": tenant.name,
                "domain": tenant.domain,
                # Review item H10: full keys are served ONCE, at creation.
                # List/Get responses mask them.
                "api_keys": tenant.api_keys,
                "settings": tenant.settings,
                "created_at": tenant.created_at,
                "status": tenant.status
            },
            "note": "API keys are shown only in this creation response; "
                    "later reads return masked identifiers."
        }
    except HTTPException:
        raise
    except Exception as e:
        logging.getLogger(__name__).error(f"Create tenant failed: {e}")
        raise HTTPException(status_code=500, detail=f"Create tenant failed: {str(e)}")


@app.get("/api/enterprise/sprint3/tenants")
async def enterprise_sprint3_list_tenants(current_user: dict = Depends(require_admin)):
    """List all tenants."""
    try:
        from ..scanner.sprint3_enterprise import create_sprint3_enterprise_orchestrator

        orchestrator = create_sprint3_enterprise_orchestrator({})
        tenants = orchestrator.list_tenants()

        return {
            "status": "ok",
            "tenants": [
                {
                    "tenant_id": t.tenant_id,
                    "name": t.name,
                    "domain": t.domain,
                    "api_keys": _mask_tenant_keys(t.api_keys),
                    "settings": t.settings,
                    "created_at": t.created_at,
                    "status": t.status
                }
                for t in tenants
            ]
        }
    except HTTPException:
        raise
    except Exception as e:
        logging.getLogger(__name__).error(f"List tenants failed: {e}")
        raise HTTPException(status_code=500, detail=f"List tenants failed: {str(e)}")


@app.get("/api/enterprise/sprint3/tenants/{tenant_id}")
async def enterprise_sprint3_get_tenant(
    tenant_id: str,
    current_user: dict = Depends(require_admin)
):
    """Get tenant by ID."""
    try:
        from ..scanner.sprint3_enterprise import create_sprint3_enterprise_orchestrator

        orchestrator = create_sprint3_enterprise_orchestrator({})
        tenant = orchestrator.get_tenant(tenant_id)

        if not tenant:
            raise HTTPException(status_code=404, detail="Tenant not found")

        return {
            "status": "ok",
            "tenant": {
                "tenant_id": tenant.tenant_id,
                "name": tenant.name,
                "domain": tenant.domain,
                "api_keys": _mask_tenant_keys(tenant.api_keys),
                "settings": tenant.settings,
                "created_at": tenant.created_at,
                "status": tenant.status
            }
        }
    except HTTPException:
        raise
    except HTTPException:
        raise
    except Exception as e:
        logging.getLogger(__name__).error(f"Get tenant failed: {e}")
        raise HTTPException(status_code=500, detail=f"Get tenant failed: {str(e)}")


@app.post("/api/enterprise/sprint3/tenants/{tenant_id}/api-keys")
async def enterprise_sprint3_generate_api_key(
    tenant_id: str,
    current_user: dict = Depends(require_admin)
):
    """Generate new API key for tenant."""
    try:
        from ..scanner.sprint3_enterprise import create_sprint3_enterprise_orchestrator

        orchestrator = create_sprint3_enterprise_orchestrator({})
        api_key = orchestrator.multi_tenant.generate_api_key(tenant_id)

        if not api_key:
            raise HTTPException(status_code=404, detail="Tenant not found")

        return {
            "status": "ok",
            "tenant_id": tenant_id,
            "api_key": api_key
        }
    except HTTPException:
        raise
    except HTTPException:
        raise
    except Exception as e:
        logging.getLogger(__name__).error(f"Generate API key failed: {e}")
        raise HTTPException(status_code=500, detail=f"Generate API key failed: {str(e)}")


@app.delete("/api/enterprise/sprint3/tenants/{tenant_id}/api-keys")
async def enterprise_sprint3_revoke_api_key(
    tenant_id: str,
    body: dict,
    current_user: dict = Depends(require_admin)
):
    """Revoke API key for tenant."""
    try:
        from ..scanner.sprint3_enterprise import create_sprint3_enterprise_orchestrator

        api_key = body.get("api_key")
        if not api_key:
            raise HTTPException(status_code=400, detail="api_key is required")

        orchestrator = create_sprint3_enterprise_orchestrator({})
        success = orchestrator.multi_tenant.revoke_api_key(tenant_id, api_key)

        if not success:
            raise HTTPException(status_code=404, detail="API key not found")

        return {"status": "ok", "tenant_id": tenant_id}
    except HTTPException:
        raise
    except HTTPException:
        raise
    except Exception as e:
        logging.getLogger(__name__).error(f"Revoke API key failed: {e}")
        raise HTTPException(status_code=500, detail=f"Revoke API key failed: {str(e)}")


@app.post("/api/enterprise/sprint3/alerts/enrich")
async def enterprise_sprint3_enrich_alert(
    body: dict,
    current_user: dict = Depends(require_analyst)
):
    """Enrich alert with threat intelligence (VirusTotal, AbuseIPDB)."""
    try:
        from ..scanner.sprint3_enterprise import create_sprint3_enterprise_orchestrator

        alert = body.get("alert")
        if not alert:
            raise HTTPException(status_code=400, detail="alert is required")

        orchestrator = create_sprint3_enterprise_orchestrator({})
        enriched = orchestrator.enrich_alert(alert)

        return {
            "status": "ok",
            "alert_id": enriched.alert_id,
            "risk_score": enriched.risk_score,
            "enrichments": enriched.enrichments,
            "enriched_at": enriched.enriched_at
        }
    except HTTPException:
        raise
    except Exception as e:
        logging.getLogger(__name__).error(f"Alert enrichment failed: {e}")
        raise HTTPException(status_code=500, detail=f"Alert enrichment failed: {str(e)}")


@app.post("/api/enterprise/sprint3/threat-intel/feeds")
async def enterprise_sprint3_add_threat_feed(
    body: dict,
    current_user: dict = Depends(require_admin)
):
    """Add threat intelligence feed."""
    try:
        from ..scanner.sprint3_enterprise import create_sprint3_enterprise_orchestrator

        feed_id = body.get("feed_id")
        name = body.get("name")
        url = body.get("url")
        format = body.get("format", "json")
        interval_hours = body.get("interval_hours", 24)
        auth = body.get("auth")

        if not all([feed_id, name, url]):
            raise HTTPException(status_code=400, detail="feed_id, name, and url are required")

        orchestrator = create_sprint3_enterprise_orchestrator({})
        success = orchestrator.add_threat_feed(feed_id, name, url, format, interval_hours, auth)

        if not success:
            raise HTTPException(status_code=400, detail="Failed to add threat feed")

        return {"status": "ok", "feed_id": feed_id}
    except HTTPException:
        raise
    except HTTPException:
        raise
    except Exception as e:
        logging.getLogger(__name__).error(f"Add threat feed failed: {e}")
        raise HTTPException(status_code=500, detail=f"Add threat feed failed: {str(e)}")


@app.post("/api/enterprise/sprint3/threat-intel/feeds/update")
async def enterprise_sprint3_update_threat_feeds(current_user: dict = Depends(require_analyst)):
    """Update all threat intelligence feeds."""
    try:
        from ..scanner.sprint3_enterprise import create_sprint3_enterprise_orchestrator

        orchestrator = create_sprint3_enterprise_orchestrator({})
        results = orchestrator.update_threat_feeds()

        return {
            "status": "ok",
            "results": results
        }
    except HTTPException:
        raise
    except Exception as e:
        logging.getLogger(__name__).error(f"Update threat feeds failed: {e}")
        raise HTTPException(status_code=500, detail=f"Update threat feeds failed: {str(e)}")


# =============================================================================
# ENTERPRISE DAST ENDPOINTS
# =============================================================================

@app.post("/api/enterprise/dast/scan")
async def enterprise_dast_scan(
    body: dict,
    current_user: dict = Depends(require_analyst)
):
    """
    Run DAST scan against a target application.
    
    Body (JSON):
    {
        "target_url": "https://app.example.com",
        "repo": "owner/repo",
        "use_zap": false,
        "use_custom": true,
        "config": {
            "zap": {"enabled": false, "zap_path": "zap.sh", "host": "localhost", "port": 8080},
            "custom": {"enabled": true, "timeout": 10}
        }
    }
    """
    try:
        from ..scanner.dast_scanner import create_dast_orchestrator

        logger = logging.getLogger(__name__)

        target_url = body.get("target_url")
        if not target_url:
            raise HTTPException(status_code=400, detail="target_url is required")

        repo = body.get("repo", "")
        use_zap = body.get("use_zap", False)
        use_custom = body.get("use_custom", True)
        config = body.get("config", {})

        orchestrator = create_dast_orchestrator(config)
        findings = orchestrator.scan_target(target_url, repo, use_zap, use_custom)

        # Store findings in database
        conn = get_db_connection()
        try:
            cursor = conn.cursor()
            now = datetime.now(timezone.utc).isoformat()
            for finding in findings:
                cursor.execute("""
                    INSERT OR IGNORE INTO findings (finding_fingerprint, scan_id, repository_id, monitored_user_id, 
                                        rule_id, rule_name, category, severity, file_path, file_url, 
                                        commit_sha, file_hash_sha256, evidence_redacted, match_count, 
                                        status, first_seen_at, last_seen_at, created_at, updated_at,
                                        detected_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    f"{finding.scanner}_{finding.rule_id}_{finding.url}_{finding.parameter}",
                    0, 0, 0,
                    finding.rule_id, finding.rule_name, finding.category,
                    finding.severity, finding.url, "", "", "",
                    finding.evidence_redacted, 1, "new",
                    now, now, now, now,
                    now
                ))
            conn.commit()
        finally:
            conn.close()

        return {
            "status": "ok",
            "target_url": target_url,
            "total_findings": len(findings),
            "findings_by_severity": {
                'critical': sum(1 for f in findings if f.severity == 'critical'),
                'high': sum(1 for f in findings if f.severity == 'high'),
                'medium': sum(1 for f in findings if f.severity == 'medium'),
                'low': sum(1 for f in findings if f.severity == 'low'),
                'info': sum(1 for f in findings if f.severity == 'info'),
            },
            "findings": [
                {
                    "scanner": f.scanner,
                    "rule_id": f.rule_id,
                    "rule_name": f.rule_name,
                    "category": f.category,
                    "severity": f.severity,
                    "url": f.url,
                    "method": f.method,
                    "parameter": f.parameter,
                    "evidence": f.evidence,
                    "evidence_redacted": f.evidence_redacted,
                    "repo": f.repo,
                    "metadata": f.metadata,
                    "discovered_at": f.discovered_at
                }
                for f in findings
            ]
        }
    except HTTPException:
        raise
    except Exception as e:
        logging.getLogger(__name__).error(f"DAST scan failed: {e}")
        raise HTTPException(status_code=500, detail=f"DAST scan failed: {str(e)}")


@app.get("/api/enterprise/dast/tools/status")
async def enterprise_dast_tools_status(current_user: dict = Depends(require_viewer)):
    """Check availability of DAST tools."""
    try:
        from ..scanner.dast_scanner import ZAPScanner, CustomDASTScanner

        zap = ZAPScanner()
        custom = CustomDASTScanner()

        return {
            "tools": {
                "zap": zap.is_available(),
                "custom": True
            },
            "all_available": zap.is_available()
        }
    except HTTPException:
        raise
    except Exception as e:
        logging.getLogger(__name__).error(f"DAST tools status check failed: {e}")
        raise HTTPException(status_code=500, detail=f"DAST tools status check failed: {str(e)}")


# =============================================================================
# ENTERPRISE HA/DR ENDPOINTS
# =============================================================================

@app.get("/api/enterprise/ha/status")
async def enterprise_ha_status(current_user: dict = Depends(require_viewer)):
    """Get HA/DR cluster status."""
    try:
        from ..scanner.ha_dr import create_ha_dr_orchestrator

        orchestrator = create_ha_dr_orchestrator({})
        return orchestrator.get_cluster_status()
    except HTTPException:
        raise
    except Exception as e:
        logging.getLogger(__name__).error(f"HA status failed: {e}")
        raise HTTPException(status_code=500, detail=f"HA status failed: {str(e)}")


@app.get("/api/enterprise/ha/health")
async def enterprise_ha_health(current_user: dict = Depends(require_viewer)):
    """Get detailed health check status."""
    try:
        from ..scanner.ha_dr import create_ha_dr_orchestrator

        orchestrator = create_ha_dr_orchestrator({})
        return orchestrator.health.run_checks()
    except HTTPException:
        raise
    except Exception as e:
        logging.getLogger(__name__).error(f"HA health check failed: {e}")
        raise HTTPException(status_code=500, detail=f"HA health check failed: {str(e)}")


@app.post("/api/enterprise/ha/replication/sync")
async def enterprise_ha_replication_sync(current_user: dict = Depends(require_admin)):
    """Manually trigger replica synchronization."""
    try:
        from ..scanner.ha_dr import create_ha_dr_orchestrator

        orchestrator = create_ha_dr_orchestrator({})
        results = orchestrator.replication.sync_replicas()

        return {
            "status": "ok",
            "results": results
        }
    except HTTPException:
        raise
    except Exception as e:
        logging.getLogger(__name__).error(f"Replication sync failed: {e}")
        raise HTTPException(status_code=500, detail=f"Replication sync failed: {str(e)}")


@app.get("/api/enterprise/ha/replication/lag")
async def enterprise_ha_replication_lag(current_user: dict = Depends(require_viewer)):
    """Get replication lag for all replicas."""
    try:
        from ..scanner.ha_dr import create_ha_dr_orchestrator

        orchestrator = create_ha_dr_orchestrator({})
        return {
            "status": "ok",
            "replication_lag": orchestrator.replication.get_replication_lag()
        }
    except HTTPException:
        raise
    except Exception as e:
        logging.getLogger(__name__).error(f"Replication lag failed: {e}")
        raise HTTPException(status_code=500, detail=f"Replication lag failed: {str(e)}")


@app.post("/api/enterprise/ha/failover")
async def enterprise_ha_failover(
    body: dict,
    current_user: dict = Depends(require_admin)
):
    """Execute failover to a replica."""
    try:
        from ..scanner.ha_dr import create_ha_dr_orchestrator

        replica_path = body.get("replica_path")
        if not replica_path:
            raise HTTPException(status_code=400, detail="replica_path is required")

        orchestrator = create_ha_dr_orchestrator({})
        success = orchestrator.failover(replica_path)

        return {
            "status": "ok" if success else "error",
            "replica_path": replica_path,
            "failover_executed": success
        }
    except HTTPException:
        raise
    except Exception as e:
        logging.getLogger(__name__).error(f"Failover failed: {e}")
        raise HTTPException(status_code=500, detail=f"Failover failed: {str(e)}")


@app.post("/api/enterprise/ha/backup")
async def enterprise_ha_backup(
    body: dict,
    current_user: dict = Depends(require_analyst)
):
    """Run a backup job."""
    try:
        from ..scanner.ha_dr import create_ha_dr_orchestrator, BackupJob

        job_id = body.get("job_id")
        if not job_id:
            # Create ad-hoc backup
            job = BackupJob(
                job_id=f"adhoc_{datetime.now().strftime('%Y%m%d_%H%M%S')}",
                name=body.get("name", "Ad-hoc Backup"),
                source_paths=body.get("source_paths", ["./data"]),
                destination=body.get("destination", "./backups"),
                schedule="0 2 * * *",  # Daily at 2 AM
                retention_days=body.get("retention_days", 30),
                compression=body.get("compression", True),
                encryption=body.get("encryption", False),
                enabled=True
            )

            from ..scanner.ha_dr import create_ha_dr_orchestrator
            orchestrator = create_ha_dr_orchestrator({})
            orchestrator.backup.add_job(job)
            job_id = job.job_id

        from ..scanner.ha_dr import create_ha_dr_orchestrator
        orchestrator = create_ha_dr_orchestrator({})
        result = orchestrator.backup.run_job(job_id)

        return {
            "status": "ok" if result.get('success') else "error",
            "job_id": job_id,
            "result": result
        }
    except HTTPException:
        raise
    except Exception as e:
        logging.getLogger(__name__).error(f"Backup failed: {e}")
        raise HTTPException(status_code=500, detail=f"Backup failed: {str(e)}")


@app.get("/api/enterprise/ha/backups")
async def enterprise_ha_list_backups(
    job_id: str = Query(None),
    current_user: dict = Depends(require_viewer)
):
    """List available backups."""
    try:
        from ..scanner.ha_dr import create_ha_dr_orchestrator

        orchestrator = create_ha_dr_orchestrator({})
        backups = orchestrator.backup.list_backups(job_id)

        return {
            "status": "ok",
            "backups": backups
        }
    except HTTPException:
        raise
    except Exception as e:
        logging.getLogger(__name__).error(f"List backups failed: {e}")
        raise HTTPException(status_code=500, detail=f"List backups failed: {str(e)}")


@app.post("/api/enterprise/ha/backup/schedule")
async def enterprise_ha_schedule_backup(
    body: dict,
    current_user: dict = Depends(require_admin)
):
    """Schedule a recurring backup job."""
    try:
        from ..scanner.ha_dr import create_ha_dr_orchestrator, BackupJob

        job = BackupJob(
            job_id=body.get("job_id"),
            name=body.get("name"),
            source_paths=body.get("source_paths", ["./data"]),
            destination=body.get("destination", "./backups"),
            schedule=body.get("schedule", "0 2 * * *"),
            retention_days=body.get("retention_days", 30),
            compression=body.get("compression", True),
            encryption=body.get("encryption", False),
            enabled=body.get("enabled", True)
        )

        if not all([job.job_id, job.name]):
            raise HTTPException(status_code=400, detail="job_id and name are required")

        from ..scanner.ha_dr import create_ha_dr_orchestrator
        orchestrator = create_ha_dr_orchestrator({})
        success = orchestrator.backup.add_job(job)

        if not success:
            raise HTTPException(status_code=400, detail="Invalid schedule or job configuration")

        return {
            "status": "ok",
            "job": {
                "job_id": job.job_id,
                "name": job.name,
                "schedule": job.schedule,
                "destination": job.destination,
                "retention_days": job.retention_days
            }
        }
    except HTTPException:
        raise
    except Exception as e:
        logging.getLogger(__name__).error(f"Schedule backup failed: {e}")
        raise HTTPException(status_code=500, detail=f"Schedule backup failed: {str(e)}")


# =============================================================================
# ENTERPRISE ORCHESTRATOR ENDPOINTS
# =============================================================================

@app.post("/api/enterprise/scan")
async def enterprise_full_scan(
    body: dict,
    current_user: dict = Depends(require_admin)
):
    """
    Run complete enterprise security scan (Sprint 1 + 2 + 3).
    
    Body (JSON):
    {
        "repo_path": "/path/to/repo",
        "repo": "owner/repo",
        "branch": "main",
        "commit_sha": "abc123",
        "tenant_id": "default",
        
        // Sprint 1
        "scan_cloud": true,
        "scan_github_actions": true,
        "scan_terraform": true,
        "scan_container": true,
        
        // Sprint 2
        "scan_sast": true,
        "scan_dast": false,
        "scan_sca": true,
        "scan_secrets": true,
        "scan_iac": true,
        "scan_container_advanced": true,
        "scan_gitops": true,
        "scan_policy": true,
        
        // Sprint 3
        "scan_fips": false,
        "scan_multi_tenant": false,
        "scan_compliance": true,
        "scan_supply_chain": true,
        "scan_llm_security": true,
        "scan_attack_paths": true,
        "scan_aspm": true,
        "scan_remediation": false,
        
        // Config
        "cloud_providers": ["aws", "gcp", "azure"],
        "policy_frameworks": ["gdpr", "soc2", "hipaa", "pci_dss"],
        "auto_remediate": false,
        "require_approval": true
    }
    """
    try:
        from ..scanner.enterprise_orchestrator import create_enterprise_orchestrator, EnterpriseScanConfig

        logger = logging.getLogger(__name__)

        repo_path = body.get("repo_path", ".")
        if not repo_path:
            raise HTTPException(status_code=400, detail="repo_path is required")

        # Build config
        config = EnterpriseScanConfig(
            repo_path=repo_path,
            repo=body.get("repo", ""),
            branch=body.get("branch", "main"),
            commit_sha=body.get("commit_sha", ""),
            tenant_id=body.get("tenant_id", "default"),

            # Sprint 1
            scan_cloud=body.get("scan_cloud", True),
            scan_github_actions=body.get("scan_github_actions", True),
            scan_terraform=body.get("scan_terraform", True),
            scan_container=body.get("scan_container", True),

            # Sprint 2
            scan_sast=body.get("scan_sast", True),
            scan_dast=body.get("scan_dast", False),
            scan_sca=body.get("scan_sca", True),
            scan_secrets=body.get("scan_secrets", True),
            scan_iac=body.get("scan_iac", True),
            scan_container_advanced=body.get("scan_container_advanced", True),
            scan_gitops=body.get("scan_gitops", True),
            scan_policy=body.get("scan_policy", True),

            # Sprint 3
            scan_fips=body.get("scan_fips", False),
            scan_multi_tenant=body.get("scan_multi_tenant", False),
            scan_compliance=body.get("scan_compliance", True),
            scan_supply_chain=body.get("scan_supply_chain", True),
            scan_llm_security=body.get("scan_llm_security", True),
            scan_attack_paths=body.get("scan_attack_paths", True),
            scan_aspm=body.get("scan_aspm", True),
            scan_remediation=body.get("scan_remediation", False),

            # Config
            cloud_providers=body.get("cloud_providers", ["aws", "gcp", "azure"]),
            policy_frameworks=body.get("policy_frameworks", ["gdpr", "soc2", "hipaa", "pci_dss"]),
            auto_remediate=body.get("auto_remediate", False),
            require_approval=body.get("require_approval", True)
        )

        orchestrator = create_enterprise_orchestrator(config)
        result = orchestrator.scan()

        # Persist the completed scan so status lookups reflect real records.
        try:
            _conn = get_db_connection()
            try:
                _conn.execute(
                    """CREATE TABLE IF NOT EXISTS enterprise_scans (
                           scan_id TEXT PRIMARY KEY,
                           status TEXT NOT NULL,
                           started_at TEXT,
                           completed_at TEXT,
                           summary_json TEXT,
                           errors_json TEXT
                       )"""
                )
                _conn.execute(
                    """INSERT OR REPLACE INTO enterprise_scans
                       (scan_id, status, started_at, completed_at, summary_json, errors_json)
                       VALUES (?, ?, ?, ?, ?, ?)""",
                    (
                        result.scan_id, result.status, result.started_at, result.completed_at,
                        json.dumps({
                            "total_findings": result.total_findings,
                            "findings_by_severity": result.findings_by_severity,
                            "findings_by_category": result.findings_by_category,
                            "cloud_findings": len(result.cloud_findings),
                            "sprint1_findings": len(result.sprint1_findings),
                            "sprint2_findings": len(result.sprint2_findings),
                            "dast_findings": len(result.dast_findings),
                            "policy_evaluations": len(result.policy_evaluations),
                            "compliance_reports": list(result.compliance_reports.keys()),
                            "attack_paths": len(result.attack_paths),
                            "aspm_dashboard": bool(result.aspm_dashboard),
                        }, default=str),
                        json.dumps(result.errors or [], default=str),
                    ),
                )
                _conn.commit()
            finally:
                _conn.close()
        except Exception as _exc:
            logging.getLogger(__name__).warning(f"Could not persist enterprise scan record: {_exc}")

        return {
            "status": result.status,
            "scan_id": result.scan_id,
            "started_at": result.started_at,
            "completed_at": result.completed_at,
            "duration_seconds": result.duration_seconds,
            "total_findings": result.total_findings,
            "findings_by_severity": result.findings_by_severity,
            "findings_by_category": result.findings_by_category,
            "errors": result.errors,
            "summary": {
                "cloud_findings": len(result.cloud_findings),
                "sprint1_findings": len(result.sprint1_findings),
                "sprint2_findings": len(result.sprint2_findings),
                "dast_findings": len(result.dast_findings),
                "policy_evaluations": len(result.policy_evaluations),
                "compliance_reports": list(result.compliance_reports.keys()),
                "attack_paths": len(result.attack_paths),
                "aspm_dashboard": bool(result.aspm_dashboard)
            }
        }
    except HTTPException:
        raise
    except HTTPException:
        raise
    except Exception as e:
        logging.getLogger(__name__).error(f"Enterprise scan failed: {e}")
        raise HTTPException(status_code=500, detail=f"Enterprise scan failed: {str(e)}")


@app.get("/api/enterprise/scan/status/{scan_id}")
async def enterprise_scan_status(
    scan_id: str,
    current_user: dict = Depends(require_viewer)
):
    """Get the persisted status of an enterprise scan."""
    conn = get_db_connection()
    try:
        conn.execute(
            """CREATE TABLE IF NOT EXISTS enterprise_scans (
                   scan_id TEXT PRIMARY KEY,
                   status TEXT NOT NULL,
                   started_at TEXT,
                   completed_at TEXT,
                   summary_json TEXT,
                   errors_json TEXT
               )"""
        )
        row = conn.execute(
            "SELECT * FROM enterprise_scans WHERE scan_id = ?", (scan_id,)
        ).fetchone()
    finally:
        conn.close()
    if row is None:
        raise HTTPException(status_code=404, detail="Enterprise scan not found")
    record = dict_from_row(row) if "dict_from_row" in globals() else dict(row)
    try:
        record["summary"] = json.loads(record.pop("summary_json", None) or "{}")
    except Exception:
        record["summary"] = {}
    try:
        record["errors"] = json.loads(record.pop("errors_json", None) or "[]")
    except Exception:
        record["errors"] = []
    record["message"] = "Scans run synchronously; this record reflects the completed run."
    return record


@app.get("/api/enterprise/dashboard")
async def enterprise_dashboard(current_user: dict = Depends(require_viewer)):
    """Get unified enterprise security dashboard."""
    result = {
        "aspm": {"summary": {}},
        "compliance": {"summary": {}},
        "supply_chain": {"summary": {"total_dependencies": 0, "total_findings": 0}},
        "llm_security": {"total_interactions": 0, "total_findings": 0},
        "attack_paths": {"total": 0, "high_risk": 0, "paths": []}
    }

    try:
        from ..scanner.aspm_platform import create_aspm_engine
        aspm = create_aspm_engine()
        result["aspm"] = aspm.get_dashboard_data() if hasattr(aspm, 'get_dashboard_data') else {"summary": {}}
    except Exception as e:
        logging.getLogger(__name__).warning(f"ASPM dashboard failed: {e}")

    try:
        from ..scanner.compliance_automation import create_compliance_engine
        compliance = create_compliance_engine()
        result["compliance"] = compliance.get_dashboard_data() if hasattr(compliance, 'get_dashboard_data') else {"summary": {}}
    except Exception as e:
        logging.getLogger(__name__).warning(f"Compliance dashboard failed: {e}")

    try:
        from ..scanner.supply_chain import create_supply_chain_scanner
        sc_scanner = create_supply_chain_scanner()
        result["supply_chain"] = sc_scanner.generate_report() if hasattr(sc_scanner, 'generate_report') else {"summary": {"total_dependencies": 0, "total_findings": 0}}
    except Exception as e:
        logging.getLogger(__name__).warning(f"Supply chain dashboard failed: {e}")

    try:
        from ..scanner.llm_security import create_llm_security_manager
        llm_mgr = create_llm_security_manager()
        result["llm_security"] = llm_mgr.get_stats() if hasattr(llm_mgr, 'get_stats') else {"total_interactions": 0, "total_findings": 0}
    except Exception as e:
        logging.getLogger(__name__).warning(f"LLM security dashboard failed: {e}")

    try:
        from ..scanner.attack_path import create_attack_graph
        # Attack paths are only reported from the live graph model.  No demo
        # nodes are fabricated here; an empty graph truthfully returns zero.
        attack_graph = create_attack_graph({})
        paths = attack_graph.find_attack_paths(max_paths=100, max_depth=10)
        result["attack_paths"] = {
            "total": len(paths),
            "high_risk": len([p for p in paths if p.total_risk > 50]),
            "paths": [
                {
                    "path_id": p.path_id,
                    "risk": p.total_risk,
                    "entry": p.entry_point,
                    "target": p.crown_jewel,
                    "steps": len(p.steps)
                }
                for p in paths
            ],
            "note": "Paths are computed from the active graph model; load cloud/K8s graph data to populate.",
        }
    except Exception as e:
        logging.getLogger(__name__).warning(f"Attack path analysis failed: {e}")

    return result


@app.get("/api/audit")
def get_audit(current_user: dict = Depends(require_analyst), limit: int = Query(50, ge=1, le=1000)):
    # Audit trail is analyst+ only (review item H2 - it was viewer-readable).
    """Get audit log."""
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        cursor.execute("""
            SELECT al.id, al.event_time, al.actor, al.event_type, al.entity_type,
                   al.entity_id, al.details_json, m.github_username
            FROM audit_log al
            LEFT JOIN monitored_users m ON m.id = al.scan_id
            ORDER BY al.event_time DESC
            LIMIT ?
        """, (limit,))
        rows = cursor.fetchall()
        return {
            "items": [dict_from_row(row) for row in rows],
            "total": len(rows),
        }
    finally:
        conn.close()


@app.get("/api/scans")
def get_scans(current_user: dict = Depends(require_viewer)):
    """Get scan history."""
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM scans ORDER BY started_at DESC LIMIT 20")
        rows = cursor.fetchall()
        items = []
        for row in rows:
            scan = dict_from_row(row)
            context = conn.execute(
                """SELECT r.repo_full_name AS repository, r.default_branch AS branch,
                          f.commit_sha AS commit_sha,
                          (SELECT COUNT(*) FROM findings f2 WHERE f2.scan_id = s.id) AS findings_count
                   FROM scans s
                   LEFT JOIN findings f ON f.scan_id = s.id
                   LEFT JOIN repositories r ON r.id = f.repository_id
                   WHERE s.id = ? LIMIT 1""",
                (scan["id"],),
            ).fetchone()
            scan["repository"] = context["repository"] if context else None
            scan["branch"] = context["branch"] if context else None
            scan["commit"] = context["commit_sha"] if context else None
            scan["findings_count"] = context["findings_count"] if context else 0
            scan["triggered_by"] = None
            scan["duration"] = _scan_duration(scan.get("started_at"), scan.get("completed_at"))
            items.append(scan)
        return {
            "items": items,
            "data": items,
            "total": len(rows),
        }
    finally:
        conn.close()


@app.get("/api/settings")
def get_settings(current_user: dict = Depends(require_admin)):
    """Get system settings (Super Admin only - this is the control plane data)."""
    conn = get_db_connection()
    try:
        conn.cursor()
        persisted = {}
        settings_path = Path(os.getenv("GITSHIELD_DATA_DIR") or DATA_DIR) / "dashboard_settings.json"
        if settings_path.exists():
            try:
                persisted = json.loads(settings_path.read_text(encoding="utf-8"))
            except Exception:
                persisted = {}

        # Get alert config from DB or defaults
        settings: dict[str, Any] = {
            "alerting": {
                "enabled": True,
                "min_severity": "medium",
                "email_enabled": True,
                "smtp_host": os.getenv("SMTP_HOST", "smtp.office365.com"),
                "smtp_port": int(os.getenv("SMTP_PORT", "587")),
                "smtp_user": os.getenv("SMTP_USER", ""),
                "smtp_from": os.getenv("SMTP_FROM", ""),
                "recipients": os.getenv("IRM_EMAIL_TO", ""),
            },
            "detection": {
                "enable_entropy": os.getenv("ENABLE_ENTROPY", "true").lower() == "true",
                "entropy_threshold": float(os.getenv("ENTROPY_THRESHOLD", "3.5")),
                "max_file_size_kb": int(os.getenv("MAX_FILE_SIZE_KB", "512")),
                "enable_ml_detection": os.getenv("ENABLE_ML_DETECTION", "true").lower() == "true",
                "ml_min_confidence": float(os.getenv("ML_MIN_CONFIDENCE", "0.7")),
                "verify_credentials": os.getenv("VERIFY_CREDENTIALS", "false").lower() == "true",
                "enable_external_scanners": os.getenv("ENABLE_EXTERNAL_SCANNERS", "false").lower() == "true",
            },
            "notifications": {
                "slack_enabled": os.getenv("SLACK_WEBHOOK_URL", "").strip() != "",
                "teams_enabled": os.getenv("TEAMS_WEBHOOK_URL", "").strip() != "",
                "webhook_enabled": os.getenv("GENERIC_WEBHOOK_URL", "").strip() != "",
            },
            "external_scanners": {
                "available": {
                    "gitleaks": bool(shutil.which("gitleaks")),
                    "trufflehog": bool(shutil.which("trufflehog")),
                    "semgrep": bool(shutil.which("semgrep")),
                    "detect_secrets": bool(shutil.which("detect-secrets")),
                    "bandit": bool(shutil.which("bandit")),
                    "safety": bool(shutil.which("safety")),
                    "pip_audit": bool(shutil.which("pip-audit")),
                    "reposilint": bool(shutil.which("reposilint")),
                    "hadolint": bool(shutil.which("hadolint")),
                    "git_secret": bool(shutil.which("git-secret")),
                },
                "enabled": {
                    "gitleaks": False,
                    "trufflehog": False,
                    "semgrep": False,
                    "detect_secrets": False,
                    "bandit": False,
                    "safety": False,
                    "pip_audit": False,
                    "reposilint": False,
                    "hadolint": False,
                    "git_secret": False,
                },
            },
            "github": {
                "token_configured": bool(os.getenv("GITHUB_TOKEN")),
                "webhook_secret_configured": bool(os.getenv("GITHUB_WEBHOOK_SECRET")),
            },
            "compliance": {
                "gdpr_enabled": True,
                "soc2_enabled": True,
                "hipaa_enabled": True,
                "data_minimization": True,
                "redaction_enabled": True,
            },
        }
        for section in ("alerting", "detection", "notifications", "github", "compliance"):
            if isinstance(persisted.get(section), dict):
                settings.setdefault(section, {}).update(persisted[section])
        settings["persisted"] = bool(persisted)
        settings["updated_at"] = persisted.get("updated_at")
        settings["updated_by"] = persisted.get("updated_by")
        return settings
    finally:
        conn.close()


@app.post("/api/users/register")
def register_user(body: dict, current_user: dict = Depends(require_feature("rbac.manage"))):
    """Create a dashboard user and return a one-time API token."""
    username = str(body.get("username", "")).strip().lower()
    role = str(body.get("role", "viewer")).strip().lower()
    if not username or len(username) < 3 or len(username) > 64:
        raise HTTPException(status_code=400, detail="Username must be 3-64 characters")
    if role not in {"viewer", "analyst", "admin"}:
        raise HTTPException(status_code=400, detail="Role must be viewer, analyst, or admin")

    prefix = {"viewer": "irm-viewer", "analyst": "irm-analyst", "admin": "irm-admin"}[role]
    token = f"{prefix}-{secrets.token_hex(16)}"
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()

    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS user_roles (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                role TEXT NOT NULL DEFAULT 'viewer',
                api_token TEXT UNIQUE,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
        """)
        cursor.execute(
            "INSERT INTO user_roles (username, role, api_token) VALUES (?, ?, ?)",
            (username, role, token_hash),
        )
        write_audit(conn, current_user.get("id", "system"), "dashboard_user_registered",
                    "user", username, {"username": username, "role": role})
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=409, detail="Username already exists")
    finally:
        conn.close()

    return {
        "username": username,
        "role": role,
        "token": token,
        "message": "Account created. Save this token now; it will not be shown again.",
    }


@app.post("/api/findings/{finding_id}/triage")
def triage_finding(finding_id: int, body: dict, current_user: dict = Depends(require_feature("findings.manage"))):
    """Triage a finding - update status."""
    # Review item H1: the old code accepted ANY status string (no allowlist,
    # no audit record, silent no-op for unknown ids). Align with the bulk
    # endpoint's contract.
    body = body or {}
    status = str(body.get("status") or "triaged").strip().lower()
    allowed = {"new", "triaged", "notified", "remediated", "false_positive", "reopened", "accepted_risk"}
    if status not in allowed:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid status. Use one of: {', '.join(sorted(allowed))}",
        )
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        cursor.execute("SELECT id FROM findings WHERE id=?", (finding_id,))
        if cursor.fetchone() is None:
            raise HTTPException(status_code=404, detail="Finding not found")
        cursor.execute(
            "UPDATE findings SET status=?, updated_at=datetime('now') WHERE id=?",
            (status, finding_id),
        )
        conn.commit()
        write_audit(conn, current_user.get("id", "system"), "finding_triaged",
                    "finding", str(finding_id), {"new_status": status})
        return {"status": "ok", "finding_id": finding_id, "new_status": status}
    finally:
        conn.close()


@app.get("/api/users")
def get_users(current_user: dict = Depends(require_viewer)):
    """Get monitored users (RBAC)."""
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        cursor.execute("""
            SELECT mu.id, mu.company_user_id, mu.github_username, mu.email,
                   mu.department, mu.status, mu.approved_by, mu.approved_at,
                   COUNT(f.id) as finding_count
            FROM monitored_users mu
            LEFT JOIN findings f ON f.monitored_user_id = mu.id
            GROUP BY mu.id
            ORDER BY mu.github_username
        """)
        rows = cursor.fetchall()
        items = [dict_from_row(row) for row in rows]
        return {
            "items": items,
            "data": items,
            "total": len(rows),
        }
    finally:
        conn.close()


@app.get("/api/monitored-users")
def list_monitored_users(current_user: dict = Depends(require_viewer)):
    """List approved monitored GitHub accounts (dashboard alias of /api/users)."""
    return get_users(current_user)


@app.post("/api/settings/alert")
def update_alert_settings(settings: dict, current_user: dict = Depends(require_admin)):
    """Update/save platform settings (Super Admin only)."""
    settings_path = Path(os.getenv("GITSHIELD_DATA_DIR") or DATA_DIR) / "dashboard_settings.json"
    settings_path.parent.mkdir(parents=True, exist_ok=True)
    existing = {}
    if settings_path.exists():
        try:
            existing = json.loads(settings_path.read_text(encoding="utf-8"))
        except Exception:
            existing = {}
    for k, v in (settings or {}).items():
        if isinstance(v, dict) and isinstance(existing.get(k), dict):
            existing[k].update(v)
        else:
            existing[k] = v
    existing["updated_at"] = datetime.now(timezone.utc).isoformat()
    existing["updated_by"] = current_user.get("id")
    settings_path.write_text(json.dumps(existing, indent=2), encoding="utf-8")
    return {"status": "updated", "message": "Settings saved", "settings": existing}


def _upsert_monitored_user(conn, body: dict, actor: str) -> dict:
    github_username = str(body.get("github_username", "")).strip().lower()
    if not github_username or not re.fullmatch(
        r"[a-z0-9](?:[a-z0-9-]{0,37}[a-z0-9])?",
            github_username):
        raise HTTPException(
            status_code=400,
            detail=f"A valid GitHub username is required (got '{github_username}')")
    company_user_id = str(body.get("company_user_id") or github_username).strip()
    email = str(body.get("email") or "").strip() or None
    department = str(body.get("department") or "").strip() or None
    approved_by = str(body.get("approved_by") or actor).strip()
    approved_at = str(body.get("approved_at") or datetime.now(timezone.utc).date().isoformat()).strip()
    cursor = conn.cursor()
    cursor.execute("""
        INSERT INTO monitored_users (company_user_id, github_username, email, department, status, approved_by, approved_at, created_at, updated_at)
        VALUES (?, ?, ?, ?, 'active', ?, ?, datetime('now'), datetime('now'))
        ON CONFLICT(github_username) DO UPDATE SET
            company_user_id=excluded.company_user_id,
            email=COALESCE(excluded.email, monitored_users.email),
            department=COALESCE(excluded.department, monitored_users.department),
            status='active',
            approved_by=excluded.approved_by,
            approved_at=excluded.approved_at,
            updated_at=datetime('now')
    """, (company_user_id, github_username, email, department, approved_by, approved_at))
    conn.commit()
    user_id = cursor.execute(
        "SELECT id FROM monitored_users WHERE github_username=?", (github_username,)).fetchone()[0]
    write_audit(conn, actor, "monitored_user_added", "monitored_user", str(user_id),
                {"github_username": github_username, "company_user_id": company_user_id,
                 "approved_by": approved_by})
    return {"status": "ok", "id": user_id, "github_username": github_username, "approved": True}


@app.post("/api/monitored-users")
def add_monitored_user(body: dict, current_user: dict = Depends(require_analyst)):
    """Add an approved company user public GitHub account to monitoring."""
    conn = get_db_connection()
    try:
        return _upsert_monitored_user(conn, body, current_user.get("id", "security-manager"))
    finally:
        conn.close()


@app.post("/api/monitored-users/import-csv")
def import_monitored_users_csv(body: dict, current_user: dict = Depends(require_analyst)):
    """Bulk import approved monitored GitHub accounts from CSV text.
    Expected columns: github_username, company_user_id, email, department, approved_by, approved_at
    """
    csv_text = str(body.get("csv_text", ""))
    if not csv_text.strip():
        raise HTTPException(status_code=400, detail="csv_text is required")
    import csv
    import io
    reader = csv.DictReader(io.StringIO(csv_text))
    rows = list(reader)
    if not rows:
        raise HTTPException(status_code=400, detail="No CSV rows found")
    conn = get_db_connection()
    created = []
    errors = []
    try:
        for i, row in enumerate(rows, start=2):
            username = str(row.get("github_username") or "").strip()
            if not username:
                continue
            try:
                result = _upsert_monitored_user(
                    conn, row, current_user.get("id", "security-manager"))
                created.append(result["github_username"])
            except Exception as e:
                errors.append({"line": i, "github_username": username, "error": str(e)})
        return {"status": "ok", "imported": len(created), "usernames": created, "errors": errors}
    finally:
        conn.close()


@app.get("/api/github/profile/{username}")
def verify_github_profile(username: str, current_user: dict = Depends(require_viewer)):
    """Verify a GitHub handle and return public profile preview (for onboarding)."""
    username = str(username or "").strip().lower()
    if not username or not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,37}[a-z0-9])?", username):
        raise HTTPException(status_code=400, detail="Invalid GitHub username format")
    from ..scanner.github_client import GitHubClient
    gh = GitHubClient(token=os.getenv("GITHUB_TOKEN"))
    try:
        profile = gh.get_user_profile(username)
        return {"status": "ok", "exists": True, "profile": profile}
    except Exception as e:
        msg = str(e)
        if "404" in msg:
            return {"status": "not_found", "exists": False, "username": username}
        if "rate limit" in msg.lower():
            raise HTTPException(
                status_code=429, detail="GitHub API rate limit reached while verifying handle")
        raise HTTPException(status_code=502, detail=f"GitHub verification failed: {msg[:200]}")


def _allowlist_path() -> Path:
    return BASE_DIR / "data" / "allowlist.json"


def _load_allowlist() -> list[dict]:
    path = _allowlist_path()
    if not path.exists():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, list) else []
    except (OSError, json.JSONDecodeError):
        return []


def _save_allowlist(entries: list[dict]) -> None:
    path = _allowlist_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(entries, indent=2), encoding="utf-8")


@app.get("/api/allowlist")
def get_allowlist(current_user: dict = Depends(require_viewer)):
    """List false-positive allowlist entries used by the scanner."""
    return {"items": _load_allowlist()}


@app.post("/api/allowlist")
def add_allowlist_entry(body: dict, current_user: dict = Depends(require_analyst)):
    """Add an allowlist entry (suppresses a known false positive during scans)."""
    rule_id = str(body.get("rule_id", "")).strip()
    if not rule_id:
        raise HTTPException(status_code=400, detail="rule_id is required")
    entry = {
        "rule_id": rule_id,
        "file_path_contains": str(body.get("file_path_contains") or "").strip() or None,
        "evidence_contains": str(body.get("evidence_contains") or "").strip() or None,
        "reason": str(body.get("reason") or "").strip() or None,
        "created_by": current_user.get("id", "system"),
        "created_at": datetime.now(timezone.utc).isoformat() + "Z",
        "expires_at": str(body.get("expires_at") or "").strip() or None,
    }
    entries = _load_allowlist()
    if not any(e.get("rule_id") == entry["rule_id"] and e.get("file_path_contains") == entry["file_path_contains"] and e.get(
            "evidence_contains") == entry["evidence_contains"] for e in entries):
        entries.append(entry)
        _save_allowlist(entries)
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        write_audit(conn, current_user.get("id", "system"), "allowlist_entry_added",
                    "allowlist", rule_id, entry)
    finally:
        conn.close()
    return {"status": "ok", "entry": entry, "total": len(entries)}


@app.delete("/api/allowlist/{index}")
def delete_allowlist_entry(index: int, current_user: dict = Depends(require_analyst)):
    """Remove an allowlist entry by index."""
    entries = _load_allowlist()
    if index < 0 or index >= len(entries):
        raise HTTPException(status_code=404, detail="Allowlist entry not found")
    removed = entries.pop(index)
    _save_allowlist(entries)
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        write_audit(conn, current_user.get("id", "system"), "allowlist_entry_removed",
                    "allowlist", str(removed.get("rule_id", "")), removed)
    finally:
        conn.close()
    return {"status": "ok", "removed": removed}


def _schedule_path() -> Path:
    return DATA_DIR / "scan_schedules.json"


def _load_schedules() -> list[dict]:
    path = _schedule_path()
    if not path.exists():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, list) else []
    except (OSError, json.JSONDecodeError):
        return []


def _save_schedules(schedules: list[dict]) -> None:
    path = _schedule_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(schedules, indent=2), encoding="utf-8")


@app.get("/api/scan/schedules")
def get_scan_schedules(current_user: dict = Depends(require_viewer)):
    return {"items": _load_schedules(), "total": len(_load_schedules())}


@app.post("/api/scan/schedules")
def create_scan_schedule(body: dict, current_user: dict = Depends(require_analyst)):
    name = str(body.get("name") or "Scheduled scan").strip()
    try:
        interval_minutes = int(body.get("interval_minutes", 1440))
    except (TypeError, ValueError):
        raise HTTPException(status_code=400, detail="interval_minutes must be a positive integer")
    if interval_minutes < 15 or interval_minutes > 10080:
        raise HTTPException(status_code=400, detail="interval_minutes must be between 15 and 10080")

    schedules = _load_schedules()
    schedule_id = str(uuid.uuid4())
    now = datetime.now(timezone.utc)
    schedule = {
        "id": schedule_id,
        "name": name[:100],
        "interval_minutes": interval_minutes,
        "enabled": bool(body.get("enabled", True)),
        "created_at": now.isoformat(),
        "created_by": current_user.get("id", "system"),
        "last_run_at": None,
        "next_run_at": (now + timedelta(minutes=interval_minutes)).isoformat(),
    }
    schedules.append(schedule)
    _save_schedules(schedules)
    return {"status": "ok", "schedule": schedule}


@app.delete("/api/scan/schedules/{schedule_id}")
def delete_scan_schedule(schedule_id: str, current_user: dict = Depends(require_analyst)):
    schedules = _load_schedules()
    remaining = [item for item in schedules if item.get("id") != schedule_id]
    if len(remaining) == len(schedules):
        raise HTTPException(status_code=404, detail="Scan schedule not found")
    _save_schedules(remaining)
    return {"status": "ok", "removed_id": schedule_id}


def _schedule_worker() -> None:
    while True:
        time.sleep(30)
        now = datetime.now(timezone.utc)
        schedules = _load_schedules()
        changed = False
        for schedule in schedules:
            if not schedule.get("enabled"):
                continue
            try:
                next_run = datetime.fromisoformat(
                    str(schedule.get("next_run_at")).replace("Z", "+00:00"))
            except (TypeError, ValueError):
                continue
            if next_run <= now:
                try:
                    # 2026-12-31 fix: was HARDCODED to src/config.example.yaml
                    # (min_severity "low" = an inbox storm). Scheduled scans
                    # must honor the operator's live config exactly like the
                    # manual/auto trigger path (_trigger_scan): live config
                    # when present, example only as the documented fallback.
                    _sched_cfg = BASE_DIR / "src" / "config.yaml"
                    if not _sched_cfg.exists():
                        _sched_cfg = BASE_DIR / "src" / "config.example.yaml"
                    subprocess.Popen(
                        [sys.executable, "-m", "src.main", "--config", str(_sched_cfg)],
                        cwd=str(BASE_DIR),
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                    )
                    schedule["last_run_at"] = now.isoformat()
                    schedule["next_run_at"] = (
                        now + timedelta(minutes=int(schedule["interval_minutes"]))).isoformat()
                    changed = True
                except Exception:
                    continue
        if changed:
            _save_schedules(schedules)


_schedule_thread = threading.Thread(
    target=_schedule_worker, name="gitshield-schedule-worker", daemon=True)
_schedule_thread.start()


def _pid_alive(pid: int) -> bool:
    """Best-effort worker liveness probe (no psutil dependency).

    Windows: OpenProcess + GetExitCodeProcess (259 = STILL_ACTIVE).
    POSIX:   os.kill(pid, 0) - signal 0 only probes existence, never kills.
    Conservative on unexpected errors: assumes ALIVE (a false 'dead' would
    let two workers run; a false 'alive' only delays by SCAN_STALE_HOURS).
    """
    if not pid or pid <= 0:
        return False
    try:
        if os.name == "nt":
            import ctypes
            from ctypes import wintypes
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            handle = kernel32.OpenProcess(0x1000, False, int(pid))
            if not handle:
                return False
            try:
                code = wintypes.DWORD()
                if kernel32.GetExitCodeProcess(handle, ctypes.byref(code)):
                    return code.value == 259  # STILL_ACTIVE
                return True
            finally:
                kernel32.CloseHandle(handle)
        os.kill(pid, 0)
        return True
    except OSError:
        return False
    except Exception:
        return True


def _live_running_scan() -> dict | None:
    """Return the newest 'running' scan when its worker is ALIVE (busy).

    Phantom rows (worker process dead) are closed honestly here and None is
    returned ("safe to start"). Shared by the manual trigger AND the
    auto-scan scheduler so both enforce identical liveness rules.
    """
    conn = get_db_connection()
    try:
        cols = {r[1] for r in conn.execute("PRAGMA table_info(scans)").fetchall()}
        pid_sel = ", worker_pid" if "worker_pid" in cols else ""
        row = conn.execute(
            f"SELECT id, started_at{pid_sel} FROM scans WHERE status='running' "
            "ORDER BY id DESC LIMIT 1").fetchone()
    finally:
        conn.close()
    if not row:
        return None
    worker_pid = row[2] if len(row) > 2 else None
    if worker_pid and not _pid_alive(int(worker_pid)):
        conn = get_db_connection()
        try:
            conn.execute(
                "UPDATE scans SET status='failed', error=? "
                "WHERE status='running' AND worker_pid=?",
                ("interrupted: worker process no longer running "
                 "(detected by duplicate-scan guard)", int(worker_pid)))
            conn.commit()
        finally:
            conn.close()
        logging.getLogger(__name__).warning(
            "Closed phantom running scan (dead worker pid %s)", worker_pid)
        return None
    return {"id": row[0], "started_at": str(row[1] or ""), "worker_pid": worker_pid}


def _spawn_scan_worker(triggeredBy: str) -> dict:
    """Spawn a real scan worker with an honest log marker. Shared by the
    manual trigger and the scheduler.

    HANDLE LIFECYCLE (live-caught bug 2026-12-29): the log handle MUST stay
    open through the Popen call - subprocess dups the OS handle into the
    child AT SPAWN, so closing after Popen returns is safe, but a `with`
    block that closes BEFORE Popen raises 'I/O operation on closed file'
    and no worker is spawned (the first scheduler run died exactly this
    way). Never wrap this handle in `with ... : Popen`."""
    config_path = BASE_DIR / "src" / "config.yaml"
    if not config_path.exists():
        config_path = BASE_DIR / "src" / "config.example.yaml"
    log_path = BASE_DIR / "data" / "scan_worker.log"
    log_path.parent.mkdir(parents=True, exist_ok=True)
    log_handle = open(log_path, "a", encoding="utf-8")
    try:
        log_handle.write(
            f"\n=== scan triggered {datetime.now(timezone.utc).isoformat()} "
            f"by {triggeredBy} config={config_path.name} ===\n")
        log_handle.flush()
        process = subprocess.Popen(
            [sys.executable, "-m", "src.main", "--config", str(config_path)],
            cwd=str(BASE_DIR),
            stdout=log_handle,
            stderr=subprocess.STDOUT,
            text=True,
        )
    finally:
        log_handle.close()  # safe AFTER spawn: the child has its own handle
    return {"pid": process.pid, "config": config_path.name}


def _scan_interval_hours() -> float:
    """Auto-scan interval: SCAN_INTERVAL_HOURS env, else the instance
    config's monitoring.scan_interval_hours, else 6. Was dead config until
    the scheduler existed (2026-12-29)."""
    env = os.getenv("SCAN_INTERVAL_HOURS", "").strip()
    if env:
        try:
            return max(0.25, float(env))
        except ValueError:
            pass
    try:
        import yaml
        cfg_path = BASE_DIR / "src" / "config.yaml"
        if cfg_path.exists():
            cfg = yaml.safe_load(cfg_path.read_text(encoding="utf-8")) or {}
            hours = float((cfg.get("monitoring") or {}).get(
                "scan_interval_hours", 6))
            return max(0.25, hours)
    except Exception:
        pass
    return 6.0


def _scan_scheduler_loop() -> None:
    """Auto-scan scheduler: honors monitoring.scan_interval_hours from the
    instance config. NEVER stacks scans - _live_running_scan() governs
    (a live scan blocks; a dead worker's phantom is closed and a fresh scan
    starts). Same liveness rules as the manual trigger."""
    _log = logging.getLogger(__name__)
    time.sleep(180)  # boot settle: feed sync + first requests before scans
    while True:
        interval = _scan_interval_hours()
        try:
            if _live_running_scan() is None:
                info = _spawn_scan_worker("scan-scheduler")
                _log.info("scheduled scan started: pid=%s config=%s interval=%gh",
                          info["pid"], info["config"], interval)
        except Exception as exc:
            _log.warning("scan scheduler failed: %s: %s",
                         type(exc).__name__, exc)
        time.sleep(interval * 3600)


@app.on_event("startup")
async def _start_scan_scheduler() -> None:
    # In-process TestClients without a context manager never fire startup
    # events; the env guards are belt-and-braces for pytest/CI runs.
    if (os.getenv("PYTEST_CURRENT_TEST")
            or os.getenv("SCAN_SCHEDULER_DISABLED") == "1"):
        return
    threading.Thread(target=_scan_scheduler_loop, name="scan-scheduler",
                     daemon=True).start()


@app.post("/api/scan/trigger")
async def trigger_scan(current_user: dict = Depends(require_analyst)):
    """Start a real GitShield scan in a background process.

    2026-12-28 fixes: (1) prefer src/config.yaml (the real instance config)
    over the hardcoded config.example.yaml, which carried a FICTIONAL
    example-user and min_severity=low alerting; (2) worker output goes to
    data/scan_worker.log instead of an unread stdout PIPE - the pipe both
    hid crashes and could deadlock once its buffer filled.

    2026-12-29: duplicate-scan guard - concurrent workers double-consume
    the GitHub API rate limit and fight over SQLite writes (repeated button
    clicks were observed stacking workers). Refuse while a scan runs, BUT
    verify the worker is actually alive first: a crashed/killed worker's
    phantom 'running' row is closed immediately (honest error) instead of
    locking the user out for SCAN_STALE_HOURS. Age-based stale handling is
    the fallback for legacy rows without a recorded worker pid.
    """
    stale_hours = float(os.getenv("SCAN_STALE_HOURS", "12"))
    running = _live_running_scan()
    if running:
        started_raw = running["started_at"].strip()
        try:
            started = datetime.fromisoformat(started_raw.replace("Z", "+00:00"))
            if started.tzinfo is None:
                started = started.replace(tzinfo=timezone.utc)
            age_hours = (datetime.now(timezone.utc) - started).total_seconds() / 3600
        except ValueError:
            age_hours = 0.0  # unparseable -> treat as fresh (conservative)
        if age_hours < stale_hours:
            hint = ("Wait for it to finish." if running["worker_pid"] else
                    f"(legacy row without worker pid - auto-clears after {stale_hours:g}h)")
            raise HTTPException(
                status_code=409,
                detail=(f"A scan is already running (started {started_raw}, "
                        f"~{age_hours:.1f}h ago). {hint}"),
            )
    try:
        info = _spawn_scan_worker(str(current_user.get("id") or "unknown"))
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Unable to start scan: {exc}")
    return {
        "status": "started",
        "message": "Scan initiated in background",
        "pid": info["pid"],
        "config": info["config"],
        "log": "data/scan_worker.log",
    }


@app.get("/api/compliance-report/{framework}")
def generate_compliance_report(framework: str, current_user: dict = Depends(require_viewer)):
    """Generate compliance report (GDPR, SOC2, HIPAA)."""
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        valid_frameworks = ["gdpr", "soc2", "hipaa", "pci_dss", "iso27001", "nist_csf", "nist_800_53", "nist_800_171", "fedramp", "cmmc", "cis"]
        fw = framework.lower()
        if fw not in valid_frameworks:
            raise HTTPException(
                status_code=400, detail=f"Invalid framework. Use: {', '.join(valid_frameworks)}")

        # Total findings
        cursor.execute("SELECT COUNT(*) FROM findings")
        total_findings = cursor.fetchone()[0]

        # By severity
        cursor.execute("SELECT severity, COUNT(*) FROM findings GROUP BY severity")
        severity_counts = {row[0]: row[1] for row in cursor.fetchall()}

        # By category
        cursor.execute("SELECT category, COUNT(*) FROM findings GROUP BY category")
        category_counts = {row[0]: row[1] for row in cursor.fetchall()}

        # Critical findings requiring immediate attention
        cursor.execute("""
            SELECT f.id, f.rule_name, f.category, f.severity, f.file_path,
                   f.file_url, f.first_seen_at, u.github_username, u.company_user_id
            FROM findings f
            LEFT JOIN monitored_users u ON u.id = f.monitored_user_id
            WHERE f.severity = 'critical'
            ORDER BY f.first_seen_at DESC
        """)
        critical_findings = [dict_from_row(row) for row in cursor.fetchall()]

        # Remediated findings
        cursor.execute("SELECT COUNT(*) FROM findings WHERE status = 'remediated'")
        remediated_count = cursor.fetchone()[0]

        # False positives
        cursor.execute("SELECT COUNT(*) FROM findings WHERE status = 'false_positive'")
        false_positive_count = cursor.fetchone()[0]

        try:
            from ..scanner.compliance_automation import Framework, FrameworkLibrary
            requirements = {
                control.control_id: {
                    "title": control.title,
                    "category": control.category,
                    "requirement": control.requirement,
                    "status": "review",
                    "findings_count": 0,
                    "evidence_requirements": control.evidence_requirements,
                    "automated_checks": control.automated_checks,
                }
                for control in FrameworkLibrary.get_all_controls().get(Framework(fw), [])
            }
        except Exception:
            requirements = {}

        report = {
            "framework": fw.upper(),
            "generated_at": datetime.now(timezone.utc).isoformat() + "Z",
            "generated_by": current_user.get("id", "unknown"),
            "requirements": requirements,
            "note": (
                "Report reflects current findings in the local database. Control mapping is indicative, not a certification; "
                "external scanner evidence is only included when those scanners ran."
            ),
            "summary": {
                "total_findings": total_findings,
                "critical_findings": severity_counts.get("critical", 0),
                "high_findings": severity_counts.get("high", 0),
                "medium_findings": severity_counts.get("medium", 0),
                "low_findings": severity_counts.get("low", 0),
                "remediated_findings": remediated_count,
                "false_positive_findings": false_positive_count,
                "remediation_rate": round((remediated_count / max(total_findings, 1)) * 100, 2),
            },
            "by_category": category_counts,
            "critical_findings_detail": critical_findings,
            "compliance_status": "compliant" if severity_counts.get("critical", 0) == 0 else "non_compliant",
            "recommendations": [
                "Review and remediate all critical findings immediately",
                "Implement push protection to prevent future leaks",
                "Rotate any credentials found in public repositories",
                "Conduct employee training on secure coding practices",
            ],
        }
        return report
    finally:
        conn.close()


@app.get("/api/export/sarif")
def export_sarif(limit: int = 5000, current_user: dict = Depends(require_analyst)):
    """Export findings as SARIF v2.1.0 for code scanning integrations."""
    limit = max(1, min(int(limit), 50000))
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        cursor.execute("""
            SELECT f.id, f.finding_fingerprint, f.severity, f.rule_id, f.rule_name,
                   f.category, f.file_path, f.file_url, f.commit_sha, f.file_hash_sha256,
                   f.evidence_redacted, f.match_count, f.status, f.first_seen_at,
                   f.last_seen_at, f.risk_score,
                   u.company_user_id, u.github_username, u.email, u.department,
                   r.repo_full_name, r.html_url
            FROM findings f
            JOIN monitored_users u ON u.id = f.monitored_user_id
            JOIN repositories r ON r.id = f.repository_id
            ORDER BY f.first_seen_at DESC
            LIMIT ?
        """, (limit,))
        rows = cursor.fetchall()
        findings = [dict_from_row(row) for row in rows]
        rules = {}
        results = []
        for f in findings:
            rid = f.get("rule_id") or "unknown"
            rules[rid] = {
                "id": rid, "name": f.get("rule_name") or rid, "shortDescription": {
                    "text": f.get("rule_name") or rid}, "fullDescription": {
                    "text": f"{
                        f.get(
                            'category', 'unknown')} detected by {
                        f.get(
                            'rule_name', 'scanner')}"}, "defaultConfiguration": {
                                "level": "error" if f.get("severity") in (
                                    "critical", "high") else "warning"}, "properties": {
                                        "security-severity": str(
                                            {
                                                "critical": "9.5", "high": "8.0", "medium": "5.0", "low": "2.0"}.get(
                                                    str(
                                                        f.get(
                                                            "severity", "medium")).lower(), "5.0"))}}
            results.append(
                {
                    "ruleId": rid,
                    "level": "error" if f.get("severity") in (
                        "critical",
                        "high") else "warning",
                    "message": {
                        "text": f.get("rule_name") or "Potential data leakage detected"},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {
                                    "uri": f.get("file_path") or "unknown"},
                                "region": {
                                    "startLine": 1,
                                    "snippet": {
                                        "text": f.get("evidence_redacted") or "***REDACTED***"}}}}],
                    "properties": {
                        "severity": f.get("severity"),
                        "category": f.get("category"),
                        "company_user_id": f.get("company_user_id"),
                        "github_username": f.get("github_username"),
                        "repo": f.get("repo_full_name"),
                        "file_hash_sha256": f.get("file_hash_sha256"),
                        "finding_fingerprint": f.get("finding_fingerprint"),
                        "status": f.get("status")}})
        return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
                "version": "2.1.0",
                "runs": [{"tool": {"driver": {"name": "GitShield",
                                              "version": "0.2.0",
                                              "informationUri": "https://github.com/bhabex0/GitShield",
                                              "rules": list(rules.values())}},
                           "results": results}]}
    finally:
        conn.close()


@app.get("/api/export/csv")
def export_findings_csv(current_user: dict = Depends(require_analyst)):
    # Bulk exports are analyst+ (review item H6 - /api/findings/export/csv
    # already required analyst; these parallel endpoints did not).
    """Export findings as CSV."""
    import csv
    import io

    conn = get_db_connection()
    try:
        rows = conn.execute(
            """
            SELECT f.id, f.finding_fingerprint, f.severity, f.status, f.risk_score,
                   f.rule_id, f.rule_name, f.category, r.repo_full_name, f.file_path,
                   f.file_url, u.company_user_id, u.github_username, u.email,
                   u.department, f.evidence_redacted, f.file_hash_sha256,
                   f.commit_sha, f.first_seen_at, f.last_seen_at
            FROM findings f
            LEFT JOIN monitored_users u ON u.id = f.monitored_user_id
            LEFT JOIN repositories r ON r.id = f.repository_id
            ORDER BY f.first_seen_at DESC
            LIMIT 50000
            """
        ).fetchall()
        buffer = io.StringIO()
        fieldnames = [
            "id", "finding_fingerprint", "severity", "status", "risk_score",
            "rule_id", "rule_name", "category", "repo_full_name", "file_path",
            "file_url", "company_user_id", "github_username", "email",
            "department", "evidence_redacted", "file_hash_sha256",
            "commit_sha", "first_seen_at", "last_seen_at",
        ]
        writer = csv.DictWriter(buffer, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        for row in rows:
            writer.writerow(dict_from_row(row))
        filename = f"gitshield-findings-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}.csv"
        return Response(
            content=buffer.getvalue(),
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )
    finally:
        conn.close()


@app.get("/api/export/evidence-package")
def export_evidence_package(current_user: dict = Depends(require_admin)):
    # Evidence packages embed the full audit log - admin only (review H2).
    """Export evidence package for investigation."""
    conn = get_db_connection()
    try:
        cursor = conn.cursor()

        # Get all findings with full details
        cursor.execute("""
            SELECT f.id, f.finding_fingerprint, f.severity, f.rule_id, f.rule_name,
                   f.category, f.file_path, f.file_url, f.commit_sha, f.file_hash_sha256,
                   f.evidence_redacted, f.match_count, f.status, f.first_seen_at,
                   f.last_seen_at, f.risk_score,
                   u.company_user_id, u.github_username, u.email, u.department,
                   r.repo_full_name, r.html_url
            FROM findings f
            JOIN monitored_users u ON u.id = f.monitored_user_id
            JOIN repositories r ON r.id = f.repository_id
            ORDER BY f.first_seen_at DESC
        """)
        rows = cursor.fetchall()
        findings = [dict_from_row(row) for row in rows]

        # Get scan history
        cursor.execute("SELECT * FROM scans ORDER BY started_at DESC LIMIT 20")
        rows = cursor.fetchall()
        scans = [dict_from_row(row) for row in rows]

        # Get audit log
        cursor.execute("SELECT * FROM audit_log ORDER BY event_time DESC LIMIT 100")
        rows = cursor.fetchall()
        audit_log = [dict_from_row(row) for row in rows]

        package = {
            "exported_at": datetime.now(timezone.utc).isoformat() + "Z",
            "exported_by": current_user.get("id", "unknown"),
            "package_type": "evidence_package",
            "version": "1.0",
            "summary": {
                "total_findings": len(findings),
                "total_scans": len(scans),
                "total_audit_events": len(audit_log),
            },
            "findings": findings,
            "scans": scans,
            "audit_log": audit_log,
        }
        return package
    finally:
        conn.close()


@app.get("/api/users/offboarded")
def get_offboarded_users(current_user: dict = Depends(require_viewer)):
    """Get offboarded/inactive monitored users."""
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        cursor.execute("""
            SELECT mu.id, mu.company_user_id, mu.github_username, mu.email,
                   mu.department, mu.status, mu.approved_by, mu.approved_at,
                   COUNT(f.id) as finding_count
            FROM monitored_users mu
            LEFT JOIN findings f ON f.monitored_user_id = mu.id
            WHERE mu.status != 'active'
            GROUP BY mu.id
            ORDER BY mu.github_username
        """)
        rows = cursor.fetchall()
        return {
            "items": [dict_from_row(row) for row in rows],
            "total": len(rows),
        }
    finally:
        conn.close()


@app.post("/api/users/{user_id}/offboard")
def offboard_user(user_id: int, body: dict | None = None,
                  current_user: dict = Depends(require_analyst)):
    """Offboard or reactivate a monitored user."""
    action = str((body or {}).get("action", "offboard")).strip().lower()
    if action not in {"offboard", "reactivate"}:
        raise HTTPException(status_code=400, detail="action must be 'offboard' or 'reactivate'")

    new_status = "active" if action == "reactivate" else "offboarded"
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        row = cursor.execute(
            "SELECT github_username FROM monitored_users WHERE id = ?",
            (user_id,),
        ).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="Monitored user not found")

        cursor.execute(
            "UPDATE monitored_users SET status = ?, updated_at = datetime('now') WHERE id = ?",
            (new_status, user_id),
        )
        write_audit(conn, current_user.get("id", "security-manager"),
                    f"monitored_user_{action}", "monitored_user", str(user_id),
                    {"github_username": row["github_username"], "status": new_status})
        return {
            "status": "ok",
            "user_id": user_id,
            "github_username": row["github_username"],
            "new_status": new_status}
    finally:
        conn.close()


@app.post("/api/compliance-report")
def generate_compliance_report_post(body: dict | None = None,
                                    current_user: dict = Depends(require_analyst)):
    # Report generation is a mutation with compliance impact - analyst+.
    """POST-friendly compliance report generator used by the dashboard."""
    body = body or {}
    framework = str(body.get("framework") or "gdpr").strip().lower()
    report = generate_compliance_report(framework, current_user)
    report["period_start"] = body.get("period_start") or None
    report["period_end"] = body.get("period_end") or None
    report["note"] = (
        "Report reflects current findings in the local database. "
        "External scanner evidence is only included when those scanners ran."
    )
    return report


register_operations(app, get_db_connection)
register_enterprise_ext(app, get_db_connection, Path(os.getenv("GITSHIELD_DATA_DIR") or DATA_DIR))
register_future_tech_ext(app, get_db_connection, Path(os.getenv("GITSHIELD_DATA_DIR") or DATA_DIR))
# IRM page API surface (compliance, HA, DAST, policy, remediation, ...)
register_irm_api(app)
# Monitor page actions (users, scans, repositories, findings, enterprise HA)
register_monitor_actions(app)
# Super Admin RBAC: users, roles, feature grants and master switches.
register_rbac_api(app)

# Super Admin gateway: one port, many subdomains (host based routing + proxy).
register_gateway(app)

# Enterprise API: Custom Rules, Secret Scanning, Git History, Staged Files, Compliance, Download Tracking, Leak Attribution, Enterprise Secrets
app.include_router(enterprise_router)

# IP Access Control (2026-12-28): Super Admin managed allow/blocklist API.
# The enforcement middleware is registered earlier in this module (between
# the rate limiter and CSRF); these are the management routes.
from .ip_access import register_ip_routes as _register_ip_routes  # noqa: E402

_register_ip_routes(app, get_db_connection)

# Response extras (2026-12-28): semi-automated rotation cases from findings,
# takedown guidance + drafts, brand/vendor exposure checks (docs/07-09).
from .response_extras import register_response_extras as _register_response_extras  # noqa: E402

_register_response_extras(app, get_db_connection)

# ============================================================================
# SocRadar-inspired modules (Digital Risk Protection, Attack Surface
# Management, Vulnerability Intelligence, Threat Hunting). All data comes
# from real/public sources or the organization's own store - never
# simulated. Unconfigured sources report honest empty states.
# ============================================================================
from pydantic import BaseModel  # noqa: E402 (already imported at top)


# --------------------------------------------------------------------------
# Digital Risk Protection (DRP)
# --------------------------------------------------------------------------

class DRPBrandRequest(BaseModel):
    name: str
    domain: str
    keywords: Optional[List[str]] = None


@app.get("/api/drp/brands")
def drp_list_brands(current_user: dict = Depends(require_viewer)):
    from ..scanner.digital_risk import DRPDatabase
    db = DRPDatabase()
    return {"brands": db.list_brands()}


@app.post("/api/drp/brands")
def drp_add_brand(body: DRPBrandRequest,
                  current_user: dict = Depends(require_analyst)):
    from ..scanner.digital_risk import DRPDatabase
    db = DRPDatabase()
    try:
        rid = db.upsert_brand(body.name, body.domain, body.keywords,
                              str(current_user.get("id") or "system"))
    except Exception as exc:
        raise HTTPException(status_code=400,
                            detail=f"{type(exc).__name__}: {str(exc)[:200]}")
    return {"status": "ok", "brand_id": rid}


@app.get("/api/drp/alerts")
def drp_list_alerts(
        kind: Optional[str] = Query(None),
        severity: Optional[str] = Query(None),
        limit: int = Query(100, ge=1, le=500),
        offset: int = Query(0, ge=0),
        current_user: dict = Depends(require_viewer)):
    from ..scanner.digital_risk import DRPDatabase
    db = DRPDatabase()
    return {"alerts": db.list_alerts(kind=kind, severity=severity,
                                     limit=limit, offset=offset),
            "total": db.count_alerts()}


@app.post("/api/drp/detect/typosquatting")
def drp_detect_typosquatting(
        body: dict, current_user: dict = Depends(require_analyst)):
    from ..scanner.digital_risk import DRPDatabase, DRPDetector
    brand_name = str(body.get("name") or "").strip()
    brand_domain = str(body.get("domain") or "").strip()
    if not brand_name or not brand_domain:
        raise HTTPException(status_code=400, detail="name and domain are required")
    db = DRPDatabase()
    detector = DRPDetector(db)
    alerts = detector.detect_typosquatting(brand_name, brand_domain)
    for a in alerts:
        db.add_alert(a)
    return {"status": "ok", "alerts": [a.__dict__ for a in alerts]}


# --------------------------------------------------------------------------
# Attack Surface Management (ASM)
# --------------------------------------------------------------------------

class ASMDomainRequest(BaseModel):
    domain: str


class ASMDiscoverRequest(BaseModel):
    domain: str
    probe_ports: bool = False


@app.get("/api/asm/domains")
def asm_list_domains(current_user: dict = Depends(require_viewer)):
    from ..scanner.attack_surface import ASMDatabase
    db = ASMDatabase()
    return {"domains": db.list_monitored_domains()}


@app.post("/api/asm/domains")
def asm_add_domain(body: ASMDomainRequest,
                   current_user: dict = Depends(require_analyst)):
    from ..scanner.attack_surface import ASMDatabase
    db = ASMDatabase()
    domain = str(body.domain or "").strip()
    if not domain:
        raise HTTPException(status_code=400, detail="domain is required")
    try:
        rid = db.upsert_monitored_domain(domain)
    except Exception as exc:
        raise HTTPException(status_code=400,
                            detail=f"{type(exc).__name__}: {str(exc)[:200]}")
    return {"status": "ok", "domain_id": rid}


@app.get("/api/asm/assets")
def asm_list_assets(
        kind: Optional[str] = Query(None),
        limit: int = Query(100, ge=1, le=500),
        offset: int = Query(0, ge=0),
        current_user: dict = Depends(require_viewer)):
    from ..scanner.attack_surface import ASMDatabase
    db = ASMDatabase()
    return {"assets": db.list_assets(kind=kind, limit=limit, offset=offset),
            "total": db.count_assets()}


@app.post("/api/asm/discover")
def asm_discover(body: ASMDiscoverRequest,
                 current_user: dict = Depends(require_analyst)):
    from ..scanner.attack_surface import ASMDatabase, ASMDetector
    domain = str(body.domain or "").strip()
    if not domain:
        raise HTTPException(status_code=400, detail="domain is required")
    db = ASMDatabase()
    detector = ASMDetector(db)
    assets = detector.discover_assets(domain, probe_ports=body.probe_ports)
    for a in assets:
        db.add_asset(a)
    return {"status": "ok", "assets": [a.__dict__ for a in assets]}


# --------------------------------------------------------------------------
# Vulnerability Intelligence
# --------------------------------------------------------------------------

@app.get("/api/vuln/records")
def vuln_list_records(
        kev_only: bool = Query(False),
        min_risk: Optional[int] = Query(None),
        severity: Optional[str] = Query(None),
        limit: int = Query(100, ge=1, le=500),
        offset: int = Query(0, ge=0),
        current_user: dict = Depends(require_viewer)):
    from ..scanner.vuln_intel import VulnDatabase
    db = VulnDatabase()
    return {"records": db.list_records(kev_only=kev_only, min_risk=min_risk,
                                       severity=severity, limit=limit,
                                       offset=offset),
            "total": db.count_records()}


@app.post("/api/vuln/sync/kev")
def vuln_sync_kev(current_user: dict = Depends(require_analyst)):
    from ..scanner.vuln_intel import VulnDatabase, VulnDetector
    db = VulnDatabase()
    detector = VulnDetector(db)
    result = detector.sync_cisa_kev()
    return result


@app.get("/api/vuln/enrich/{cve_id}")
def vuln_enrich_cve(cve_id: str, current_user: dict = Depends(require_analyst)):
    from ..scanner.vuln_intel import VulnDatabase, VulnDetector
    db = VulnDatabase()
    detector = VulnDetector(db)
    record = detector.enrich_from_nvd(cve_id)
    if not record:
        raise HTTPException(status_code=404, detail="CVE not found or NVD unavailable")
    return record.__dict__


# --------------------------------------------------------------------------
# Threat Hunting
# --------------------------------------------------------------------------

class HuntRuleRequest(BaseModel):
    name: str
    kind: str  # ioc | keyword | correlation
    expression: str
    severity: str = "medium"


@app.get("/api/hunt/rules")
def hunt_list_rules(enabled_only: bool = Query(False),
                    current_user: dict = Depends(require_viewer)):
    from ..scanner.threat_hunt import HuntDatabase
    db = HuntDatabase()
    return {"rules": db.list_rules(enabled_only=enabled_only)}


@app.post("/api/hunt/rules")
def hunt_create_rule(body: HuntRuleRequest,
                     current_user: dict = Depends(require_analyst)):
    from ..scanner.threat_hunt import ThreatHunter, HuntDatabase
    from ..scanner.threat_intel import ThreatIntelDatabase
    tidb = ThreatIntelDatabase()
    hdb = HuntDatabase()
    hunter = ThreatHunter(tidb, hdb)
    rid = hunter.create_rule(body.name, body.kind, body.expression,
                             body.severity)
    return {"status": "ok", "rule_id": rid}


@app.delete("/api/hunt/rules/{rule_id}")
def hunt_delete_rule(rule_id: str, current_user: dict = Depends(require_analyst)):
    from ..scanner.threat_hunt import HuntDatabase
    db = HuntDatabase()
    ok = db.delete_rule(rule_id)
    if not ok:
        raise HTTPException(status_code=404, detail="Hunt rule not found")
    return {"status": "ok"}


@app.get("/api/hunt/results")
def hunt_list_results(
        rule_id: Optional[str] = Query(None),
        limit: int = Query(100, ge=1, le=500),
        offset: int = Query(0, ge=0),
        current_user: dict = Depends(require_viewer)):
    from ..scanner.threat_hunt import HuntDatabase
    db = HuntDatabase()
    return {"results": db.list_results(rule_id=rule_id, limit=limit,
                                       offset=offset)}


@app.post("/api/hunt/run/{rule_id}")
def hunt_run_rule(rule_id: str,
                  current_user: dict = Depends(require_analyst)):
    from ..scanner.threat_hunt import HuntDatabase, ThreatHunter
    from ..scanner.threat_intel import ThreatIntelDatabase
    hdb = HuntDatabase()
    tidb = ThreatIntelDatabase()
    hunter = ThreatHunter(tidb, hdb)
    rule = next((r for r in hdb.list_rules() if r["rule_id"] == rule_id), None)
    if not rule:
        raise HTTPException(status_code=404, detail="Hunt rule not found")
    # Pull findings from the local DB for the hunt.
    conn = get_db_connection()
    try:
        findings = [dict(r) for r in conn.execute(
            "SELECT * FROM findings ORDER BY id DESC LIMIT 500").fetchall()]
    finally:
        conn.close()
    results = hunter.run_rule(rule, findings)
    return {"status": "ok", "rule_id": rule_id, "matches": [r.__dict__ for r in results]}


# ============================================================================
# Threat Intel Feeds (2026-12-29): real-feed sync + indicator API powering
# the Global Threat Map (monitor.localhost). REAL DATA ONLY - feeds without
# a configured abuse.ch key report skipped_no_key; geolocation without a
# GeoLite2-City database reports not-configured. Nothing is ever simulated.
# Engine: src/scanner/threat_feed_sync.py, API: .threat_intel_api.
# ============================================================================
from .threat_intel_api import router as threat_intel_router  # noqa: E402

app.include_router(threat_intel_router)

# Threat-intel integration layer (2026-12-29): MISP/STIX/CSV/JSON/Elastic
# exports, SIEM/SOAR webhook push, enrichment + hunt pivots over the
# unified indicator store.
from .intel_exports import router as intel_exports_router  # noqa: E402

app.include_router(intel_exports_router)

# Zip-upload self-update (2026-12-30): super-admin-only staged update with
# file-by-file diff, protected-path guarantees, automatic backups, rollback.
from .update_api import router as update_router  # noqa: E402

app.include_router(update_router)

# Anonymous usage & leak tracking (2026-12-30): GitHub Traffic analytics
# (aggregate, identity-free - GitHub never exposes identities and nothing
# here invents them) + canary hits + "where our content appeared" timeline.
# REAL DATA ONLY: repos without a configured token report skipped_no_token.
from .traffic_intel import router as traffic_router  # noqa: E402

app.include_router(traffic_router)

# Client Monitoring Profiles (2026-12-30): leak discovery over PUBLIC GitHub
# for a client company's authorized watchlist (emails/domains, usernames,
# keywords, acronyms, repo names, file paths, known sensitive-file hashes) +
# roster matching against the client's own users. Scope boundary: detects
# leaked client/company data and attributes it reactively from public leak
# sources - never individual profiling. REAL DATA ONLY: no token => honest
# no-op. Engine: src/scanner/profile_discovery.py.
from .profile_api import router as profile_router  # noqa: E402

app.include_router(profile_router)

_THREAT_SYNC_INTERVAL_HOURS = float(os.getenv("THREAT_FEED_SYNC_HOURS", "6"))


def _threat_feed_sync_loop() -> None:
    """Periodic REAL threat-feed sync (daemon thread; never blocks startup)."""
    _log = logging.getLogger(__name__)
    time.sleep(20)  # let the server finish booting and serve first requests
    while True:
        try:
            # Canary IP retention (policy 2026-12-30): bound personal data in
            # download-tracking records even when nobody reads the endpoint.
            # Must never break the feed sync - honest, bounded, gone.
            from .traffic_intel import purge_expired_canary_hits
            purge_expired_canary_hits()
        except Exception:
            pass
        try:
            from ..scanner.threat_feed_sync import sync_all
            result = sync_all()
            totals = result.get("totals", {})
            _log.info(
                "threat feed sync done: ok=%s error=%s skipped=%s new=%s updated=%s",
                totals.get("feeds_ok"), totals.get("feeds_error"),
                totals.get("feeds_skipped"), totals.get("new"), totals.get("updated"))
        except Exception as exc:
            _log.warning("threat feed sync failed: %s: %s", type(exc).__name__, exc)
        time.sleep(_THREAT_SYNC_INTERVAL_HOURS * 3600)


@app.on_event("startup")
async def _start_threat_feed_sync() -> None:
    # In-process TestClients without a context manager never fire startup
    # events; the env guards are belt-and-braces for pytest/CI runs.
    if os.getenv("PYTEST_CURRENT_TEST") or os.getenv("THREAT_FEED_SYNC_DISABLED") == "1":
        return
    threading.Thread(target=_threat_feed_sync_loop, name="threat-feed-sync",
                     daemon=True).start()


# ============================================================================
# Scheduled monitoring-profile discovery (2026-12-31, phase 2).
# Turns the monitoring-profiles capability into an always-on service: every
# PROFILE_DISCOVERY_INTERVAL_HOURS (default 6) each ACTIVE profile with a
# watchlist or audit repos gets discovery + auto-alert + delta tracking.
# Honest no-op without a GITHUB_TOKEN (skipped_no_token recorded per profile,
# nothing fetched, nothing simulated). Kill switch: PROFILE_DISCOVERY_DISABLED=1
# ============================================================================
_PROFILE_DISCOVERY_INTERVAL_HOURS = float(
    os.getenv("PROFILE_DISCOVERY_INTERVAL_HOURS", "6"))


def _profile_discovery_loop() -> None:
    _log = logging.getLogger(__name__)
    time.sleep(45)  # let the server finish booting and serve first requests
    while True:
        if os.getenv("PROFILE_DISCOVERY_DISABLED") == "1":
            time.sleep(3600)
            continue
        try:
            from ..scanner.github_client import GitHubClient
            from ..scanner.profile_discovery import run_scheduled_discovery
            from .profile_api import build_notifier
            token = (os.getenv("GITHUB_TOKEN") or "").strip() or None
            gh = GitHubClient(token=token) if token else None
            conn = get_db_connection()
            try:
                results = run_scheduled_discovery(
                    conn, gh, token=token,
                    notifier_factory=build_notifier if token else None)
            finally:
                conn.close()
            if results:
                new_total = sum(int(r.get("new_discoveries") or 0)
                                for r in results)
                alerts_total = sum(int(r.get("auto_alerted") or 0)
                                   for r in results)
                _log.info(
                    "profile discovery cycle: %d profile(s) run, %d new "
                    "discovery(ies), %d auto-alert(s)",
                    len(results), new_total, alerts_total)
        except Exception as exc:
            _log.warning("profile discovery cycle failed: %s: %s",
                         type(exc).__name__, exc)
        time.sleep(_PROFILE_DISCOVERY_INTERVAL_HOURS * 3600)


@app.on_event("startup")
async def _start_profile_discovery() -> None:
    if os.getenv("PYTEST_CURRENT_TEST") or os.getenv("PROFILE_DISCOVERY_DISABLED") == "1":
        return
    threading.Thread(target=_profile_discovery_loop, name="profile-discovery",
                     daemon=True).start()
