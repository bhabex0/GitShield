"""SQLite persistence layer for git-shield."""
from __future__ import annotations

import json
import os
import sqlite3
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from .config import default_config, sanitize_config
from .detection import DEFAULT_RULES

_LOCK = threading.RLock()


def db_path() -> Path:
    env = os.getenv("GIT_SHIELD_DB")
    if env:
        return Path(env)
    return Path(__file__).resolve().parent.parent / "data" / "git_shield.db"


def _connect() -> sqlite3.Connection:
    path = db_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def iso(dt: datetime | None = None) -> str:
    dt = dt or utcnow()
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _parse_bound(value: str, end: bool = False) -> str | None:
    value = (value or "").strip()
    if not value:
        return None
    try:
        if len(value) == 10:
            d = datetime.strptime(value, "%Y-%m-%d").replace(tzinfo=timezone.utc)
            if end:
                d = d + timedelta(days=1) - timedelta(milliseconds=1)
            return iso(d)
        d = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if d.tzinfo is None:
            d = d.replace(tzinfo=timezone.utc)
        return iso(d)
    except ValueError:
        return None


SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id TEXT PRIMARY KEY,
    action TEXT NOT NULL,
    actor_login TEXT,
    actor_id INTEGER,
    actor_email TEXT,
    actor_avatar TEXT,
    actor_created_at TEXT,
    repo_full_name TEXT,
    repo_name TEXT,
    repo_private INTEGER DEFAULT 1,
    repo_owner TEXT,
    ref TEXT,
    ref_type TEXT,
    commit_sha TEXT,
    forced INTEGER DEFAULT 0,
    timestamp TEXT NOT NULL,
    ip_address TEXT,
    ip_info TEXT,
    branch_protection INTEGER,
    files_changed INTEGER,
    public INTEGER,
    bypass INTEGER,
    member TEXT,
    rule_name TEXT,
    raw TEXT
);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_events_actor ON events(actor_login);
CREATE INDEX IF NOT EXISTS idx_events_repo ON events(repo_full_name);
CREATE INDEX IF NOT EXISTS idx_events_action ON events(action);

CREATE TABLE IF NOT EXISTS alerts (
    id TEXT PRIMARY KEY,
    event_id TEXT NOT NULL,
    threat_id TEXT NOT NULL,
    severity TEXT NOT NULL,
    rule_name TEXT NOT NULL,
    rule_detail TEXT NOT NULL,
    message TEXT NOT NULL,
    created_at TEXT NOT NULL,
    acknowledged INTEGER DEFAULT 0,
    acknowledged_by TEXT,
    acknowledged_at TEXT,
    deduplication_key TEXT,
    event_snapshot TEXT
);
CREATE INDEX IF NOT EXISTS idx_alerts_created ON alerts(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);
CREATE INDEX IF NOT EXISTS idx_alerts_event ON alerts(event_id);
CREATE INDEX IF NOT EXISTS idx_alerts_dedup ON alerts(deduplication_key);

CREATE TABLE IF NOT EXISTS rules (
    name TEXT PRIMARY KEY,
    description TEXT NOT NULL DEFAULT '',
    condition TEXT NOT NULL,
    threshold REAL NOT NULL DEFAULT 1,
    window_seconds INTEGER NOT NULL DEFAULT 0,
    severity TEXT NOT NULL DEFAULT 'MED'
);

CREATE TABLE IF NOT EXISTS config (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""


def init_db(seed: bool = True) -> None:
    with _LOCK:
        conn = _connect()
        try:
            conn.executescript(SCHEMA)
            count = conn.execute("SELECT COUNT(*) FROM rules").fetchone()[0]
            if count == 0:
                conn.executemany(
                    "INSERT INTO rules(name, description, condition, threshold, window_seconds, severity) VALUES (?,?,?,?,?,?)",
                    [
                        (
                            r["name"],
                            r["description"],
                            r["condition"],
                            float(r["threshold"]),
                            int(r["window_seconds"]),
                            r["severity"],
                        )
                        for r in DEFAULT_RULES
                    ],
                )
            exists = conn.execute("SELECT value FROM config WHERE key='config'").fetchone()
            if not exists:
                conn.execute(
                    "INSERT INTO config(key, value) VALUES ('config', ?)",
                    (json.dumps(default_config()),),
                )
            conn.commit()
        finally:
            conn.close()
    if seed and os.getenv("GIT_SHIELD_SEED", "1") != "0":
        from .seed import seed_if_empty

        seed_if_empty()


# ---------------------------------------------------------------------------
# Serialization
# ---------------------------------------------------------------------------

def _b(value: Any) -> bool:
    return bool(value)


def row_to_event(row: sqlite3.Row) -> dict[str, Any]:
    ip_info = None
    if row["ip_info"]:
        try:
            ip_info = json.loads(row["ip_info"])
        except (TypeError, ValueError):
            ip_info = None
    member = None
    if row["member"]:
        try:
            member = json.loads(row["member"])
        except (TypeError, ValueError):
            member = None
    event: dict[str, Any] = {
        "id": row["id"],
        "action": row["action"],
        "actor": {
            "login": row["actor_login"] or "unknown",
            "id": row["actor_id"] or 0,
            "email": row["actor_email"] or None,
            "avatar_url": row["actor_avatar"] or "",
            "created_at": row["actor_created_at"] or None,
        },
        "repo": {
            "full_name": row["repo_full_name"] or "unknown/unknown",
            "name": row["repo_name"] or "unknown",
            "private": _b(row["repo_private"]) if row["repo_private"] is not None else True,
            "owner": {"login": row["repo_owner"] or (row["repo_full_name"] or "unknown/unknown").split("/")[0]},
        },
        "ref": row["ref"] or None,
        "ref_type": row["ref_type"] or None,
        "commit_sha": row["commit_sha"] or None,
        "forced": _b(row["forced"]),
        "timestamp": row["timestamp"],
        "ip_address": row["ip_address"] or "",
        "ip_info": ip_info,
        "branch_protection": _b(row["branch_protection"]) if row["branch_protection"] is not None else None,
        "files_changed": row["files_changed"] if row["files_changed"] is not None else None,
        "public": _b(row["public"]) if row["public"] is not None else None,
        "bypass": _b(row["bypass"]) if row["bypass"] is not None else None,
        "member": member,
        "rule_name": row["rule_name"] or None,
    }
    return event


def row_to_alert(row: sqlite3.Row) -> dict[str, Any]:
    keys = set(row.keys())
    alert: dict[str, Any] = {
        "id": row["id"],
        "event_id": row["event_id"],
        "threat_id": row["threat_id"],
        "severity": row["severity"],
        "rule_name": row["rule_name"],
        "rule_detail": row["rule_detail"],
        "message": row["message"],
        "created_at": row["created_at"],
        "acknowledged": _b(row["acknowledged"]),
        "acknowledged_by": row["acknowledged_by"] or None,
        "acknowledged_at": row["acknowledged_at"] or None,
        "deduplication_key": row["deduplication_key"] or "",
    }
    if "ev_actor_login" in keys:
        alert["actor_login"] = row["ev_actor_login"] or ""
    if "ev_repo_full_name" in keys:
        alert["repo_full_name"] = row["ev_repo_full_name"] or ""
    return alert


ALERT_SELECT = (
    "SELECT a.*, e.actor_login AS ev_actor_login, e.repo_full_name AS ev_repo_full_name "
    "FROM alerts a LEFT JOIN events e ON e.id = a.event_id"
)


def row_to_rule(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "name": row["name"],
        "description": row["description"],
        "condition": row["condition"],
        "threshold": int(row["threshold"]) if float(row["threshold"]).is_integer() else float(row["threshold"]),
        "window_seconds": int(row["window_seconds"]),
        "severity": row["severity"],
    }


# ---------------------------------------------------------------------------
# Events
# ---------------------------------------------------------------------------

def insert_event(event: dict[str, Any]) -> dict[str, Any]:
    actor = event.get("actor") or {}
    repo = event.get("repo") or {}
    member = event.get("member")
    conn = _connect()
    try:
        with _LOCK:
            conn.execute(
                """INSERT OR REPLACE INTO events(
                    id, action, actor_login, actor_id, actor_email, actor_avatar, actor_created_at,
                    repo_full_name, repo_name, repo_private, repo_owner, ref, ref_type, commit_sha,
                    forced, timestamp, ip_address, ip_info, branch_protection, files_changed,
                    public, bypass, member, rule_name, raw
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    event["id"],
                    event["action"],
                    actor.get("login"),
                    actor.get("id"),
                    actor.get("email"),
                    actor.get("avatar_url"),
                    actor.get("created_at"),
                    repo.get("full_name"),
                    repo.get("name"),
                    1 if repo.get("private", True) else 0,
                    (repo.get("owner") or {}).get("login"),
                    event.get("ref"),
                    event.get("ref_type"),
                    event.get("commit_sha"),
                    1 if event.get("forced") else 0,
                    event["timestamp"],
                    event.get("ip_address"),
                    json.dumps(event["ip_info"]) if event.get("ip_info") is not None else None,
                    1 if event.get("branch_protection") else 0 if event.get("branch_protection") is not None else None,
                    event.get("files_changed"),
                    1 if event.get("public") else 0 if event.get("public") is not None else None,
                    1 if event.get("bypass") else 0 if event.get("bypass") is not None else None,
                    json.dumps(member) if member else None,
                    event.get("rule_name"),
                    json.dumps(event.get("raw")) if event.get("raw") is not None else None,
                ),
            )
            conn.commit()
            row = conn.execute("SELECT * FROM events WHERE id=?", (event["id"],)).fetchone()
            return row_to_event(row)
    finally:
        conn.close()


def get_event(event_id: str) -> dict[str, Any] | None:
    conn = _connect()
    try:
        row = conn.execute("SELECT * FROM events WHERE id=?", (event_id,)).fetchone()
        return row_to_event(row) if row else None
    finally:
        conn.close()


def list_events(params: dict[str, Any]) -> dict[str, Any]:
    page = max(1, int(params.get("page") or 1))
    page_size = max(1, min(10000, int(params.get("page_size") or 25)))

    where: list[str] = []
    args: list[Any] = []
    action = params.get("action")
    if action:
        where.append("e.action = ?")
        args.append(action)
    actor = params.get("actor")
    if actor:
        where.append("(e.actor_login LIKE ? OR CAST(e.actor_id AS TEXT) = ?)")
        args.extend([f"%{actor}%", str(actor)])
    search = params.get("search")
    if search:
        like = f"%{search}%"
        where.append(
            "(e.actor_login LIKE ? OR e.repo_full_name LIKE ? OR e.action LIKE ? OR e.ip_address LIKE ? OR e.commit_sha LIKE ? OR e.id LIKE ?)"
        )
        args.extend([like] * 6)
    severity = params.get("severity")
    if severity:
        where.append("EXISTS (SELECT 1 FROM alerts a WHERE a.event_id = e.id AND a.severity = ?)")
        args.append(severity)
    ts_from = _parse_bound(str(params.get("from") or ""), end=False)
    if ts_from:
        where.append("e.timestamp >= ?")
        args.append(ts_from)
    ts_to = _parse_bound(str(params.get("to") or ""), end=True)
    if ts_to:
        where.append("e.timestamp <= ?")
        args.append(ts_to)

    clause = (" WHERE " + " AND ".join(where)) if where else ""
    conn = _connect()
    try:
        total = conn.execute(f"SELECT COUNT(*) FROM events e{clause}", args).fetchone()[0]
        rows = conn.execute(
            f"SELECT e.* FROM events e{clause} ORDER BY e.timestamp DESC LIMIT ? OFFSET ?",
            [*args, page_size, (page - 1) * page_size],
        ).fetchall()
        return {
            "data": [row_to_event(r) for r in rows],
            "total": total,
            "page": page,
            "page_size": page_size,
            "total_pages": max(1, (total + page_size - 1) // page_size),
        }
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# Alerts
# ---------------------------------------------------------------------------

def insert_alert(alert: dict[str, Any], event_snapshot: dict[str, Any] | None = None) -> dict[str, Any]:
    conn = _connect()
    try:
        with _LOCK:
            conn.execute(
                """INSERT INTO alerts(
                    id, event_id, threat_id, severity, rule_name, rule_detail, message,
                    created_at, acknowledged, acknowledged_by, acknowledged_at,
                    deduplication_key, event_snapshot
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    alert["id"],
                    alert["event_id"],
                    alert["threat_id"],
                    alert["severity"],
                    alert["rule_name"],
                    alert["rule_detail"],
                    alert["message"],
                    alert["created_at"],
                    1 if alert.get("acknowledged") else 0,
                    alert.get("acknowledged_by"),
                    alert.get("acknowledged_at"),
                    alert.get("deduplication_key"),
                    json.dumps(event_snapshot) if event_snapshot is not None else None,
                ),
            )
            conn.commit()
            row = conn.execute("SELECT * FROM alerts WHERE id=?", (alert["id"],)).fetchone()
            return row_to_alert(row)
    finally:
        conn.close()


def get_alert(alert_id: str) -> dict[str, Any] | None:
    conn = _connect()
    try:
        row = conn.execute(f"{ALERT_SELECT} WHERE a.id=?", (alert_id,)).fetchone()
        return row_to_alert(row) if row else None
    finally:
        conn.close()


def alert_exists_recent(dedup_key: str, since_iso: str) -> bool:
    if not dedup_key:
        return False
    conn = _connect()
    try:
        row = conn.execute(
            "SELECT 1 FROM alerts WHERE deduplication_key = ? AND created_at >= ? LIMIT 1",
            (dedup_key, since_iso),
        ).fetchone()
        return row is not None
    finally:
        conn.close()


def list_alerts(params: dict[str, Any]) -> dict[str, Any]:
    page = max(1, int(params.get("page") or 1))
    page_size = max(1, min(10000, int(params.get("page_size") or 25)))

    where: list[str] = []
    args: list[Any] = []
    severity = params.get("severity")
    if severity:
        where.append("a.severity = ?")
        args.append(severity)
    ack = params.get("acknowledged")
    if ack is not None and ack != "":
        if isinstance(ack, bool):
            ack_bool = ack
        else:
            ack_bool = str(ack).lower() == "true"
        where.append("a.acknowledged = ?")
        args.append(1 if ack_bool else 0)
    search = params.get("search")
    if search:
        like = f"%{search}%"
        where.append(
            "(a.rule_detail LIKE ? OR a.rule_name LIKE ? OR a.message LIKE ? OR a.id LIKE ? "
            "OR a.acknowledged_by LIKE ? OR e.actor_login LIKE ? OR e.repo_full_name LIKE ?)"
        )
        args.extend([like] * 7)
    ts_from = _parse_bound(str(params.get("from") or ""), end=False)
    if ts_from:
        where.append("a.created_at >= ?")
        args.append(ts_from)
    ts_to = _parse_bound(str(params.get("to") or ""), end=True)
    if ts_to:
        where.append("a.created_at <= ?")
        args.append(ts_to)

    clause = (" WHERE " + " AND ".join(where)) if where else ""
    conn = _connect()
    try:
        total = conn.execute(
            f"SELECT COUNT(*) FROM alerts a LEFT JOIN events e ON e.id = a.event_id{clause}", args
        ).fetchone()[0]
        rows = conn.execute(
            f"{ALERT_SELECT}{clause} ORDER BY a.created_at DESC LIMIT ? OFFSET ?",
            [*args, page_size, (page - 1) * page_size],
        ).fetchall()
        return {
            "data": [row_to_alert(r) for r in rows],
            "total": total,
            "page": page,
            "page_size": page_size,
            "total_pages": max(1, (total + page_size - 1) // page_size),
        }
    finally:
        conn.close()


def acknowledge_alert(alert_id: str, user: str) -> dict[str, Any] | None:
    conn = _connect()
    try:
        with _LOCK:
            row = conn.execute("SELECT * FROM alerts WHERE id=?", (alert_id,)).fetchone()
            if not row:
                return None
            if not row["acknowledged"]:
                conn.execute(
                    "UPDATE alerts SET acknowledged=1, acknowledged_by=?, acknowledged_at=? WHERE id=?",
                    (user or "current_user", iso(), alert_id),
                )
                conn.commit()
            updated = conn.execute(f"{ALERT_SELECT} WHERE a.id=?", (alert_id,)).fetchone()
            return row_to_alert(updated)
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# Rules
# ---------------------------------------------------------------------------

def list_rules() -> list[dict[str, Any]]:
    conn = _connect()
    try:
        rows = conn.execute("SELECT * FROM rules ORDER BY name").fetchall()
        return [row_to_rule(r) for r in rows]
    finally:
        conn.close()


def get_rule(name: str) -> dict[str, Any] | None:
    conn = _connect()
    try:
        row = conn.execute("SELECT * FROM rules WHERE name=?", (name,)).fetchone()
        return row_to_rule(row) if row else None
    finally:
        conn.close()


def create_rule(rule: dict[str, Any]) -> dict[str, Any]:
    conn = _connect()
    try:
        with _LOCK:
            conn.execute(
                "INSERT INTO rules(name, description, condition, threshold, window_seconds, severity) VALUES (?,?,?,?,?,?)",
                (
                    rule["name"],
                    rule.get("description", ""),
                    rule["condition"],
                    float(rule.get("threshold", 1)),
                    int(rule.get("window_seconds", 0)),
                    rule.get("severity", "MED"),
                ),
            )
            conn.commit()
            row = conn.execute("SELECT * FROM rules WHERE name=?", (rule["name"],)).fetchone()
            return row_to_rule(row)
    finally:
        conn.close()


def update_rule(name: str, patch: dict[str, Any]) -> dict[str, Any] | None:
    conn = _connect()
    try:
        with _LOCK:
            existing = conn.execute("SELECT * FROM rules WHERE name=?", (name,)).fetchone()
            if not existing:
                return None
            merged = row_to_rule(existing)
            for key in ("description", "condition", "threshold", "window_seconds", "severity"):
                if key in patch and patch[key] is not None:
                    merged[key] = patch[key]
            if "name" in patch and patch["name"] and patch["name"] != name:
                merged["name"] = str(patch["name"])
                conn.execute(
                    "UPDATE rules SET name=?, description=?, condition=?, threshold=?, window_seconds=?, severity=? WHERE name=?",
                    (
                        merged["name"],
                        merged.get("description", ""),
                        merged["condition"],
                        float(merged.get("threshold", 1)),
                        int(merged.get("window_seconds", 0)),
                        merged.get("severity", "MED"),
                        name,
                    ),
                )
            else:
                conn.execute(
                    "UPDATE rules SET description=?, condition=?, threshold=?, window_seconds=?, severity=? WHERE name=?",
                    (
                        merged.get("description", ""),
                        merged["condition"],
                        float(merged.get("threshold", 1)),
                        int(merged.get("window_seconds", 0)),
                        merged.get("severity", "MED"),
                        name,
                    ),
                )
            conn.commit()
            row = conn.execute("SELECT * FROM rules WHERE name=?", (merged["name"],)).fetchone()
            return row_to_rule(row)
    finally:
        conn.close()


def delete_rule(name: str) -> bool:
    conn = _connect()
    try:
        with _LOCK:
            cur = conn.execute("DELETE FROM rules WHERE name=?", (name,))
            conn.commit()
            return cur.rowcount > 0
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# Config
# ---------------------------------------------------------------------------

def get_config() -> dict[str, Any]:
    conn = _connect()
    try:
        row = conn.execute("SELECT value FROM config WHERE key='config'").fetchone()
        if not row:
            cfg = default_config()
        else:
            try:
                cfg = sanitize_config(json.loads(row["value"]))
            except (TypeError, ValueError):
                cfg = default_config()
        # env fallbacks only when stored values are empty
        base = default_config()
        for key in ("webhook_secret", "slack_webhook", "teams_webhook", "email_smtp", "ipinfo_token"):
            if not cfg.get(key) and base.get(key):
                cfg[key] = base[key]
        return cfg
    finally:
        conn.close()


def save_config(config: dict[str, Any]) -> dict[str, Any]:
    conn = _connect()
    try:
        with _LOCK:
            conn.execute(
                "INSERT INTO config(key, value) VALUES ('config', ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (json.dumps(config),),
            )
            conn.commit()
        return config
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# Stats
# ---------------------------------------------------------------------------

def _since(hours: int) -> str:
    return iso(utcnow() - timedelta(hours=max(1, hours)))


def stats(hours: int = 24) -> dict[str, Any]:
    hours = max(1, int(hours or 24))
    since = _since(hours)
    since_24h = _since(24)
    conn = _connect()
    try:
        total_events = conn.execute("SELECT COUNT(*) FROM events WHERE timestamp >= ?", (since,)).fetchone()[0]
        alerts_24h = conn.execute("SELECT COUNT(*) FROM alerts WHERE created_at >= ?", (since_24h,)).fetchone()[0]
        severity_rows = conn.execute(
            "SELECT severity, COUNT(*) AS c FROM alerts WHERE created_at >= ? GROUP BY severity",
            (since,),
        ).fetchall()
        alerts_by_severity: dict[str, int] = {"LOW": 0, "MED": 0, "HIGH": 0, "CRIT": 0}
        for row in severity_rows:
            alerts_by_severity[row["severity"]] = row["c"]
        top_actors = [
            {"login": r["actor_login"], "count": r["c"]}
            for r in conn.execute(
                "SELECT actor_login, COUNT(*) AS c FROM events WHERE timestamp >= ? GROUP BY actor_login ORDER BY c DESC LIMIT 10",
                (since,),
            ).fetchall()
        ]
        top_ips = [
            {"ip": r["ip_address"], "count": r["c"]}
            for r in conn.execute(
                "SELECT ip_address, COUNT(*) AS c FROM events WHERE timestamp >= ? AND ip_address != '' GROUP BY ip_address ORDER BY c DESC LIMIT 10",
                (since,),
            ).fetchall()
        ]
        events_by_action = [
            {"action": r["action"], "count": r["c"]}
            for r in conn.execute(
                "SELECT action, COUNT(*) AS c FROM events WHERE timestamp >= ? GROUP BY action ORDER BY c DESC",
                (since,),
            ).fetchall()
        ]
        return {
            "total_events": total_events,
            "alerts_24h": alerts_24h,
            "alerts_by_severity": alerts_by_severity,
            "top_actors": top_actors,
            "top_ips": top_ips,
            "events_by_action": events_by_action,
        }
    finally:
        conn.close()


def counts() -> dict[str, int]:
    conn = _connect()
    try:
        return {
            "events": conn.execute("SELECT COUNT(*) FROM events").fetchone()[0],
            "alerts": conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0],
            "rules": conn.execute("SELECT COUNT(*) FROM rules").fetchone()[0],
        }
    finally:
        conn.close()
