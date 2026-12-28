"""IP Access Control integration tests (2026-12-28).

Covers the Super Admin management API (rules CRUD, mode switching, audit),
the enforcement decision function (blocklist/allowlist/loopback safety),
the middleware (403 + audit on block, pass-through on allow) and the
trusted-proxy X-Forwarded-For resolution policy.
"""
import asyncio
import json
import sqlite3
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from starlette.responses import PlainTextResponse

import src.dashboard.ip_access as ip_access
from src.dashboard.ip_access import (
    check_ip,
    invalidate_cache,
    ip_access_middleware,
    register_ip_routes,
    resolve_client_ip,
    set_conn_factory,
)

SCHEMA = (Path(__file__).parents[2] / "sql" / "schema.sql").read_text(encoding="utf-8")


def _db_conn(db_path):
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    return conn


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("DEMO_MODE", "true")
    monkeypatch.delenv("GITSHIELD_IP_ACCESS_DISABLED", raising=False)
    monkeypatch.delenv("GITSHIELD_TRUSTED_PROXIES", raising=False)
    db_path = tmp_path / "ip_access.db"
    conn = sqlite3.connect(db_path)
    conn.executescript(SCHEMA)
    conn.commit()
    conn.close()

    def factory():
        return _db_conn(db_path)

    # reset module-level state between tests (schema flag + rule cache)
    ip_access._SCHEMA_DONE = False
    invalidate_cache()
    set_conn_factory(factory)

    app = FastAPI()
    register_ip_routes(app, factory)
    headers = {"Authorization": "Bearer irm-super-admin-token"}
    with TestClient(app) as client:
        yield client, headers, db_path
    invalidate_cache()
    ip_access._SCHEMA_DONE = False


def _request(host, path="/api/test", method="GET", xff=None):
    headers = {} if xff is None else {"x-forwarded-for": xff}
    return SimpleNamespace(
        client=SimpleNamespace(host=host),
        headers=headers,
        method=method,
        url=SimpleNamespace(path=path),
    )


def _run_middleware(request):
    called = []

    async def call_next(req):
        called.append(req)
        return PlainTextResponse("ok")

    response = asyncio.run(ip_access_middleware(request, call_next))
    return response.status_code, len(called)


def _audit_events(db_path, event_type):
    conn = _db_conn(db_path)
    try:
        rows = conn.execute(
            "SELECT details_json FROM audit_log WHERE event_type = ? ORDER BY id",
            (event_type,),
        ).fetchall()
        return [json.loads(r["details_json"] or "{}") for r in rows]
    finally:
        conn.close()


# ---------------------------------------------------------------- API: rules
def test_rule_crud_validation_and_audit(env):
    client, headers, db_path = env
    # add a valid deny rule
    r = client.post("/api/security/ip-rules", headers=headers,
                    json={"cidr": "203.0.113.7", "mode": "deny", "reason": "abuse"})
    assert r.status_code == 200, r.text
    rule_id = r.json()["id"]
    assert r.json()["cidr"] == "203.0.113.7"
    # appears in the list with mode + metadata
    listing = client.get("/api/security/ip-rules", headers=headers).json()
    assert listing["mode"] == "blocklist"
    assert listing["loopback_always_allowed"] is True
    assert any(x["id"] == rule_id and x["mode"] == "deny" for x in listing["rules"])
    # invalid IP rejected
    assert client.post("/api/security/ip-rules", headers=headers,
                       json={"cidr": "not-an-ip"}).status_code == 400
    # invalid mode rejected
    assert client.post("/api/security/ip-rules", headers=headers,
                       json={"cidr": "198.51.100.1", "mode": "maybe"}).status_code == 400
    # duplicate rejected
    r2 = client.post("/api/security/ip-rules", headers=headers,
                     json={"cidr": "203.0.113.7", "mode": "deny"})
    assert r2.status_code == 409
    # CIDR form normalises
    r3 = client.post("/api/security/ip-rules", headers=headers,
                     json={"cidr": "198.51.100.42", "mode": "deny"})
    assert r3.status_code == 200
    assert r3.json()["cidr"] == "198.51.100.42"
    # delete
    d = client.delete(f"/api/security/ip-rules/{rule_id}", headers=headers)
    assert d.status_code == 200 and d.json()["deleted"] == rule_id
    assert client.delete(f"/api/security/ip-rules/{rule_id}", headers=headers).status_code == 404
    # audit trail recorded both changes
    added = _audit_events(db_path, "ip_rule_added")
    removed = _audit_events(db_path, "ip_rule_removed")
    assert any(a.get("cidr") == "203.0.113.7" for a in added)
    assert any(a.get("cidr") == "203.0.113.7" for a in removed)


def test_mode_switching_and_audit(env):
    client, headers, db_path = env
    r = client.post("/api/security/ip-mode", headers=headers, json={"mode": "allowlist"})
    assert r.status_code == 200 and r.json()["mode"] == "allowlist"
    assert client.get("/api/security/ip-rules", headers=headers).json()["mode"] == "allowlist"
    assert client.post("/api/security/ip-mode", headers=headers,
                       json={"mode": "chaos"}).status_code == 400
    assert client.post("/api/security/ip-mode", headers=headers,
                       json={"mode": "blocklist"}).json()["mode"] == "blocklist"
    modes = _audit_events(db_path, "ip_mode_changed")
    assert any(m.get("mode") == "allowlist" for m in modes)


def test_endpoints_require_super_admin(env):
    client, headers, _ = env
    viewer = {"Authorization": "Bearer irm-viewer-token"}
    analyst = {"Authorization": "Bearer irm-analyst-token"}
    assert client.get("/api/security/ip-rules", headers=viewer).status_code == 403
    assert client.get("/api/security/ip-rules", headers=analyst).status_code == 403
    assert client.post("/api/security/ip-rules", headers=viewer,
                       json={"cidr": "1.2.3.4"}).status_code == 403
    assert client.post("/api/security/ip-mode", headers=viewer,
                       json={"mode": "allowlist"}).status_code == 403
    assert client.get("/api/security/ip-blocks", headers=viewer).status_code == 403


# ------------------------------------------------------------ enforcement
def test_check_ip_blocklist_denies_listed_allows_other(env):
    client, headers, db_path = env
    client.post("/api/security/ip-rules", headers=headers,
                json={"cidr": "203.0.113.0/24", "mode": "deny"})
    invalidate_cache()
    allowed, rule, reason = check_ip("203.0.113.5")
    assert allowed is False and rule is not None and rule["cidr"] == "203.0.113.0/24"
    assert check_ip("8.8.8.8")[0] is True          # not listed -> allowed
    assert check_ip("127.0.0.1")[0] is True        # loopback safety
    assert check_ip("::1")[0] is True              # loopback v6
    assert check_ip("203.0.113.255")[0] is False   # CIDR boundary


def test_check_ip_allowlist_mode(env):
    client, headers, db_path = env
    client.post("/api/security/ip-rules", headers=headers,
                json={"cidr": "198.51.100.9", "mode": "allow"})
    client.post("/api/security/ip-mode", headers=headers, json={"mode": "allowlist"})
    invalidate_cache()
    assert check_ip("198.51.100.9")[0] is True     # listed
    assert check_ip("8.8.8.8")[0] is False         # not listed -> blocked
    assert check_ip("127.0.0.1")[0] is True        # loopback still allowed
    assert "allowlist" in check_ip("8.8.8.8")[2]


def test_middleware_blocks_and_audits(env):
    client, headers, db_path = env
    client.post("/api/security/ip-rules", headers=headers,
                json={"cidr": "192.0.2.50", "mode": "deny"})
    invalidate_cache()
    status, called = _run_middleware(_request("192.0.2.50", path="/api/findings"))
    assert status == 403 and called == 0           # blocked before the route
    status2, called2 = _run_middleware(_request("127.0.0.1"))
    assert status2 == 200 and called2 == 1         # loopback passes
    status3, called3 = _run_middleware(_request("8.8.4.4"))
    assert status3 == 200 and called3 == 1         # others pass in blocklist mode
    blocked = _audit_events(db_path, "ip_blocked")
    assert any(b.get("client_ip") == "192.0.2.50" and b.get("path") == "/api/findings"
               for b in blocked)


def test_middleware_allowlist_mode_blocks_unlisted(env):
    client, headers, db_path = env
    client.post("/api/security/ip-rules", headers=headers,
                json={"cidr": "198.51.100.9", "mode": "allow"})
    client.post("/api/security/ip-mode", headers=headers, json={"mode": "allowlist"})
    invalidate_cache()
    status, called = _run_middleware(_request("8.8.8.8"))
    assert status == 403 and called == 0
    status2, called2 = _run_middleware(_request("198.51.100.9"))
    assert status2 == 200 and called2 == 1
    # loopback escape hatch keeps recovery possible
    status3, _ = _run_middleware(_request("127.0.0.1"))
    assert status3 == 200
    # restore for cleanliness
    client.post("/api/security/ip-mode", headers=headers, json={"mode": "blocklist"})
    invalidate_cache()


def test_blocks_endpoint_lists_history(env):
    client, headers, db_path = env
    client.post("/api/security/ip-rules", headers=headers,
                json={"cidr": "192.0.2.99", "mode": "deny"})
    invalidate_cache()
    _run_middleware(_request("192.0.2.99", path="/login"))
    data = client.get("/api/security/ip-blocks", headers=headers).json()
    assert data["total"] >= 1
    assert any(b["ip"] == "192.0.2.99" and b["path"] == "/login" for b in data["blocks"])


def test_emergency_disable_env(env, monkeypatch):
    client, headers, db_path = env
    client.post("/api/security/ip-rules", headers=headers,
                json={"cidr": "192.0.2.50", "mode": "deny"})
    invalidate_cache()
    assert _run_middleware(_request("192.0.2.50"))[0] == 403
    monkeypatch.setenv("GITSHIELD_IP_ACCESS_DISABLED", "true")
    status, called = _run_middleware(_request("192.0.2.50"))
    assert status == 200 and called == 1           # kill-switch honoured


# ------------------------------------------------------- trusted proxy policy
def test_trusted_proxy_xff_resolution(monkeypatch):
    monkeypatch.setenv("GITSHIELD_TRUSTED_PROXIES", "10.0.0.1, 10.0.0.0/8")
    # peer IS a trusted proxy -> first untrusted XFF hop wins
    req = _request("10.0.0.1", xff="8.8.8.8, 10.0.0.1")
    assert resolve_client_ip(req) == "8.8.8.8"
    # peer is NOT trusted -> XFF ignored entirely (spoof protection)
    req2 = _request("1.1.1.1", xff="8.8.8.8")
    assert resolve_client_ip(req2) == "1.1.1.1"
    # all hops trusted -> falls back to the peer
    req3 = _request("10.0.0.5", xff="10.0.0.1")
    assert resolve_client_ip(req3) == "10.0.0.5"


def test_untrusted_xff_ignored_by_default(monkeypatch):
    monkeypatch.delenv("GITSHIELD_TRUSTED_PROXIES", raising=False)
    req = _request("1.1.1.1", xff="8.8.8.8")
    assert resolve_client_ip(req) == "1.1.1.1"