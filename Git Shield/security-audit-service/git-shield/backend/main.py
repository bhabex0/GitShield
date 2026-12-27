"""git-shield FastAPI backend: REST API + WebSocket stream + webhook ingestion."""
from __future__ import annotations

import asyncio
import hashlib
import hmac
import logging
import os
import threading
from contextlib import asynccontextmanager
from typing import Any

from fastapi import Body, FastAPI, Header, HTTPException, Query, Request, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from . import db, notifications
from .config import apply_config_patch, sanitize_config
from .pipeline import normalize_event, process_event

VERSION = "1.0.0"

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
logger = logging.getLogger("git_shield")


class ConnectionManager:
    """Fan-out broadcaster for dashboard WebSocket clients."""

    def __init__(self) -> None:
        self.active: list[WebSocket] = []
        self._lock = asyncio.Lock()

    async def connect(self, ws: WebSocket) -> None:
        await ws.accept()
        async with self._lock:
            self.active.append(ws)

    async def disconnect(self, ws: WebSocket) -> None:
        async with self._lock:
            if ws in self.active:
                self.active.remove(ws)

    async def broadcast(self, message: dict[str, Any]) -> None:
        async with self._lock:
            targets = list(self.active)
        dead: list[WebSocket] = []
        for ws in targets:
            try:
                await ws.send_json(message)
            except Exception:  # noqa: BLE001
                dead.append(ws)
        if dead:
            async with self._lock:
                for ws in dead:
                    if ws in self.active:
                        self.active.remove(ws)


manager = ConnectionManager()


async def _stats_broadcaster() -> None:
    while True:
        try:
            await asyncio.sleep(15)
            if manager.active:
                await manager.broadcast({"type": "stats", "payload": db.stats(24)})
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001
            logger.warning("stats broadcaster error: %s", exc)


@asynccontextmanager
async def lifespan(app: FastAPI):
    db.init_db(seed=True)
    logger.info("git-shield backend ready (db=%s)", db.db_path())
    task = asyncio.create_task(_stats_broadcaster())
    try:
        yield
    finally:
        task.cancel()
        try:
            await task
        except (asyncio.CancelledError, Exception):  # noqa: BLE001
            pass


app = FastAPI(title="git-shield", version=VERSION, lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ---------------------------------------------------------------------------
# Health
# ---------------------------------------------------------------------------
@app.get("/api/health")
async def health() -> dict[str, Any]:
    return {"status": "ok", "version": VERSION}


# ---------------------------------------------------------------------------
# Stats
# ---------------------------------------------------------------------------
@app.get("/api/stats")
async def stats(hours: int = Query(default=24, ge=1, le=24 * 90)) -> dict[str, Any]:
    return db.stats(hours)


# ---------------------------------------------------------------------------
# Events
# ---------------------------------------------------------------------------
@app.get("/api/events")
async def events(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=10000),
    action: str | None = None,
    actor: str | None = None,
    severity: str | None = None,
    search: str | None = None,
    from_: str | None = Query(default=None, alias="from"),
    to: str | None = None,
) -> dict[str, Any]:
    return db.list_events(
        {
            "page": page,
            "page_size": page_size,
            "action": action,
            "actor": actor,
            "severity": severity,
            "search": search,
            "from": from_,
            "to": to,
        }
    )


@app.get("/api/events/{event_id}")
async def event_detail(event_id: str) -> dict[str, Any]:
    event = db.get_event(event_id)
    if not event:
        raise HTTPException(status_code=404, detail="Event not found")
    return event


# ---------------------------------------------------------------------------
# Alerts
# ---------------------------------------------------------------------------
@app.get("/api/alerts")
async def alerts(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=10000),
    severity: str | None = None,
    acknowledged: str | None = None,
    search: str | None = None,
    from_: str | None = Query(default=None, alias="from"),
    to: str | None = None,
) -> dict[str, Any]:
    return db.list_alerts(
        {
            "page": page,
            "page_size": page_size,
            "severity": severity,
            "acknowledged": acknowledged,
            "search": search,
            "from": from_,
            "to": to,
        }
    )


@app.get("/api/alerts/{alert_id}")
async def alert_detail(alert_id: str) -> dict[str, Any]:
    alert = db.get_alert(alert_id)
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    return alert


@app.post("/api/alerts/{alert_id}/acknowledge")
async def acknowledge_alert(
    alert_id: str,
    payload: dict[str, Any] | None = Body(default=None),
    user: str | None = Query(default=None),
) -> dict[str, Any]:
    actor = user or (payload or {}).get("user") or (payload or {}).get("acknowledged_by") or "current_user"
    alert = db.acknowledge_alert(alert_id, str(actor))
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    await manager.broadcast({"type": "stats", "payload": db.stats(24)})
    return alert


# ---------------------------------------------------------------------------
# Rules
# ---------------------------------------------------------------------------
@app.get("/api/rules")
async def rules() -> list[dict[str, Any]]:
    return db.list_rules()


@app.get("/api/rules/{name}")
async def rule_detail(name: str) -> dict[str, Any]:
    rule = db.get_rule(name)
    if not rule:
        raise HTTPException(status_code=404, detail="Rule not found")
    return rule


def _validate_rule_payload(payload: dict[str, Any], *, require_name: bool) -> dict[str, Any]:
    if not isinstance(payload, dict):
        raise HTTPException(status_code=400, detail="Invalid rule payload")
    cleaned: dict[str, Any] = {}
    if require_name or payload.get("name"):
        name = str(payload.get("name") or "").strip()
        if not name:
            raise HTTPException(status_code=400, detail="Rule name is required")
        cleaned["name"] = name
    if "description" in payload or require_name:
        cleaned["description"] = str(payload.get("description") or "")
    condition = str(payload.get("condition") or "").strip()
    if require_name or condition:
        if not condition:
            raise HTTPException(status_code=400, detail="Rule condition is required")
        cleaned["condition"] = condition
    if "severity" in payload:
        severity = str(payload.get("severity") or "MED").upper()
        if severity not in ("LOW", "MED", "HIGH", "CRIT"):
            raise HTTPException(status_code=400, detail="Severity must be LOW, MED, HIGH or CRIT")
        cleaned["severity"] = severity
    if "threshold" in payload:
        try:
            threshold = float(payload.get("threshold"))
        except (TypeError, ValueError):
            raise HTTPException(status_code=400, detail="Threshold must be a number")
        if threshold < 0:
            raise HTTPException(status_code=400, detail="Threshold must be >= 0")
        cleaned["threshold"] = int(threshold) if threshold.is_integer() else threshold
    if "window_seconds" in payload:
        try:
            window = int(payload.get("window_seconds") or 0)
        except (TypeError, ValueError):
            raise HTTPException(status_code=400, detail="window_seconds must be an integer")
        if window < 0:
            raise HTTPException(status_code=400, detail="window_seconds must be >= 0")
        cleaned["window_seconds"] = window
    return cleaned


@app.post("/api/rules", status_code=201)
async def create_rule(payload: dict[str, Any] = Body(...)) -> dict[str, Any]:
    cleaned = _validate_rule_payload(payload, require_name=True)
    if db.get_rule(cleaned["name"]):
        raise HTTPException(status_code=409, detail=f"Rule '{cleaned['name']}' already exists")
    rule = db.create_rule(cleaned)
    return rule


@app.put("/api/rules/{name}")
async def update_rule(name: str, payload: dict[str, Any] = Body(...)) -> dict[str, Any]:
    cleaned = _validate_rule_payload(payload, require_name=False)
    if cleaned.get("name") and cleaned["name"] != name and db.get_rule(cleaned["name"]):
        raise HTTPException(status_code=409, detail=f"Rule '{cleaned['name']}' already exists")
    rule = db.update_rule(name, cleaned)
    if not rule:
        raise HTTPException(status_code=404, detail="Rule not found")
    return rule


@app.delete("/api/rules/{name}")
async def delete_rule(name: str) -> dict[str, Any]:
    if not db.delete_rule(name):
        raise HTTPException(status_code=404, detail="Rule not found")
    return {"success": True}


# ---------------------------------------------------------------------------
# Config
# ---------------------------------------------------------------------------
@app.get("/api/config")
async def get_config() -> dict[str, Any]:
    return db.get_config()


async def _save_config(payload: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(payload, dict):
        raise HTTPException(status_code=400, detail="Invalid config payload")
    current = db.get_config()
    merged = apply_config_patch(current, payload)
    stored = db.save_config(merged)
    await manager.broadcast({"type": "config", "payload": stored})
    return stored


@app.put("/api/config")
async def update_config(payload: dict[str, Any] = Body(...)) -> dict[str, Any]:
    return await _save_config(payload)


@app.post("/api/config")
async def update_config_post(payload: dict[str, Any] = Body(...)) -> dict[str, Any]:
    return await _save_config(payload)


# ---------------------------------------------------------------------------
# Integration test
# ---------------------------------------------------------------------------
@app.post("/api/test-webhook")
async def test_webhook(payload: dict[str, Any] = Body(default={})) -> dict[str, Any]:
    test_type = str((payload or {}).get("type") or "all").strip().lower()
    config = db.get_config()
    ok, detail = await asyncio.to_thread(notifications.test_channel, config, test_type)
    if not ok:
        raise HTTPException(status_code=400, detail=detail)
    return {"success": True, "type": test_type, "detail": detail}


@app.post("/api/test-webhook/{test_type}")
async def test_webhook_path(test_type: str) -> dict[str, Any]:
    return await test_webhook({"type": test_type})


# ---------------------------------------------------------------------------
# Ingestion / webhooks
# ---------------------------------------------------------------------------
def _client_ip(request: Request) -> str:
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.client.host if request.client else ""


def _dispatch_notifications(config: dict[str, Any], alerts: list[dict[str, Any]], event: dict[str, Any]) -> None:
    def run() -> None:
        for alert in alerts:
            try:
                more = notifications.dispatch_alert(config, alert, event)
                if more:
                    logger.info("alert %s dispatched: %s", alert["id"], more)
            except Exception as exc:  # noqa: BLE001
                logger.warning("notification dispatch failed for %s: %s", alert.get("id"), exc)

    threading.Thread(target=run, name="git-shield-notify", daemon=True).start()


async def _ingest(payload: dict[str, Any], client_ip: str, *, config: dict[str, Any] | None = None) -> dict[str, Any]:
    config = config or db.get_config()
    event = normalize_event(dict(payload), client_ip=client_ip, config=config)
    stored, created = process_event(event, config)
    await manager.broadcast({"type": "event", "payload": stored})
    for alert in created:
        await manager.broadcast({"type": "alert", "payload": alert})
    await manager.broadcast({"type": "stats", "payload": db.stats(24)})
    if created:
        _dispatch_notifications(config, created, stored)
    return {
        "success": True,
        "event_id": stored["id"],
        "alerts_generated": len(created),
        "alerts": created,
    }


@app.post("/api/ingest")
async def ingest(request: Request, payload: dict[str, Any] = Body(...)) -> dict[str, Any]:
    """Generic event ingestion endpoint (mirrors the webhook pipeline)."""
    try:
        return await _ingest(payload, _client_ip(request))
    except Exception as exc:  # noqa: BLE001
        logger.exception("ingest failed")
        raise HTTPException(status_code=400, detail=str(exc))


@app.post("/api/webhook/github")
@app.post("/webhook")
@app.post("/webhook/github")
async def github_webhook(
    request: Request,
    x_hub_signature_256: str | None = Header(default=None),
    x_github_event: str | None = Header(default=None),
    x_github_delivery: str | None = Header(default=None),
) -> dict[str, Any]:
    raw_body = await request.body()
    config = db.get_config()
    secret = (config.get("webhook_secret") or "").strip()
    if secret:
        if not x_hub_signature_256 or not x_hub_signature_256.startswith("sha256="):
            raise HTTPException(status_code=401, detail="Missing X-Hub-Signature-256 header")
        expected = "sha256=" + hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, x_hub_signature_256.strip()):
            raise HTTPException(status_code=401, detail="Invalid webhook signature")

    try:
        import json

        payload = json.loads(raw_body.decode("utf-8") or "{}")
    except (ValueError, UnicodeDecodeError):
        raise HTTPException(status_code=400, detail="Invalid JSON payload")
    if not isinstance(payload, dict):
        raise HTTPException(status_code=400, detail="Webhook payload must be a JSON object")

    event_name = (x_github_event or "").strip().lower()
    if event_name:
        payload["_gh_event"] = event_name
    if x_github_delivery and not payload.get("id"):
        payload["id"] = f"evt_{x_github_delivery.replace('-', '')[:24]}"

    return await _ingest(payload, _client_ip(request), config=config)


# ---------------------------------------------------------------------------
# WebSocket
# ---------------------------------------------------------------------------
@app.websocket("/ws")
async def websocket_endpoint(ws: WebSocket) -> None:
    await manager.connect(ws)
    try:
        await ws.send_json({"type": "stats", "payload": db.stats(24)})
        while True:
            # Keep-alive: clients don't need to send anything; we just wait for
            # disconnect or an optional ping message.
            message = await ws.receive_text()
            if message == "ping":
                await ws.send_json({"type": "pong"})
    except WebSocketDisconnect:
        pass
    except Exception:  # noqa: BLE001
        pass
    finally:
        await manager.disconnect(ws)


@app.exception_handler(Exception)
async def unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    logger.exception("unhandled error on %s %s", request.method, request.url.path)
    return JSONResponse(status_code=500, content={"detail": "Internal server error"})


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(
        "backend.main:app",
        host=os.getenv("GIT_SHIELD_HOST", "127.0.0.1"),
        port=int(os.getenv("GIT_SHIELD_PORT", "8080")),
        reload=False,
    )
