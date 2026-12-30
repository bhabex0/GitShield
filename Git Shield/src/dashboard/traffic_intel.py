"""Anonymous usage & leak-tracking API (2026-12-30).

Serves GitHub's Traffic analytics for the monitored inventory - the only
REAL signal that exists for non-logged-in usage: GitHub reports aggregate
clone/view counts, unique (anonymized) counts, referrers and popular paths
for a rolling 14-day window. GitHub never exposes identities, and nothing
here invents them (honesty contract 2026-12-28): every number served came
from the Traffic API and carries its capture time; fetching without a
configured token reports skipped_no_token; per-repo fetch errors are
reported per-repo.

Also surfaces (real data only):
  * canary hits - honeytoken download events recorded by the existing
    download-tracking feature (data/download_tracking/*.json)
  * leak timeline - recent findings + dark-web alerts + DRP alerts merged

Endpoints:
  GET  /api/traffic/overview       aggregates + latest per-repo snapshots
  GET  /api/traffic/history        snapshot time series (repo filter, days)
  GET  /api/traffic/canary-hits    recent honeytoken hits (analyst+)
  GET  /api/traffic/leak-timeline  findings + dark-web + DRP merged
  POST /api/traffic/refresh        fetch fresh traffic for all repos (analyst+, audited)

Storage: repo_traffic_snapshots (self-created on first use; additive-only).
"""
from __future__ import annotations

import json
import os
import sqlite3
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, Query

from .auth import require_analyst, require_viewer

router = APIRouter(prefix="/api/traffic", tags=["traffic-intel"])

TABLE = "repo_traffic_snapshots"
TRACKING_DIR = Path("./data/download_tracking")

IDENTITY_NOTE = (
    "GitHub exposes AGGREGATE, anonymized usage only - clone/view counts, "
    "unique counts, referrers and popular paths over a rolling 14-day "
    "window. Individual identities are never exposed by GitHub and never "
    "invented here."
)


def _conn() -> sqlite3.Connection:
    from .app import get_db_connection
    return get_db_connection()


def _utcnow() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _ensure_table(conn: sqlite3.Connection) -> None:
    conn.execute(
        f"""CREATE TABLE IF NOT EXISTS {TABLE} (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            repo_full_name TEXT NOT NULL,
            captured_day TEXT NOT NULL,
            captured_at TEXT NOT NULL,
            clones INTEGER, clones_unique INTEGER,
            views INTEGER, views_unique INTEGER,
            referrers_json TEXT, paths_json TEXT,
            status TEXT NOT NULL DEFAULT 'ok',
            error TEXT,
            UNIQUE(repo_full_name, captured_day)
        )"""
    )
    conn.commit()


def _store(conn: sqlite3.Connection, repo: str, day: str, now: str,
           status: str = "ok", error: Optional[str] = None,
           clones: Optional[int] = None, clones_unique: Optional[int] = None,
           views: Optional[int] = None, views_unique: Optional[int] = None,
           referrers: Optional[List[dict]] = None,
           paths: Optional[List[dict]] = None) -> None:
    conn.execute(
        f"""INSERT OR REPLACE INTO {TABLE}
            (repo_full_name, captured_day, captured_at, clones, clones_unique,
             views, views_unique, referrers_json, paths_json, status, error)
            VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
        (repo, day, now, clones, clones_unique, views, views_unique,
         json.dumps(referrers or []), json.dumps(paths or []), status, error),
    )
    conn.commit()


def _gh_token() -> Optional[str]:
    tok = (os.getenv("GITHUB_TOKEN") or "").strip()
    return tok or None


def refresh_all(conn: sqlite3.Connection, actor: str) -> Dict[str, Any]:
    """Fetch the four Traffic endpoints for every inventoried repo and store
    a daily snapshot (same-day re-fetch replaces). Per-repo honest status:
    ok / error / skipped_no_token. Throttled 0.15s per repo as a courtesy
    to GitHub secondary rate limits. Audited."""
    _ensure_table(conn)
    now = _utcnow()
    day = now[:10]
    repos = [r["repo_full_name"] for r in conn.execute(
        "SELECT repo_full_name FROM repositories ORDER BY repo_full_name").fetchall()]
    base: Dict[str, Any] = {"captured_at": now, "repos": len(repos), "ok": 0,
                            "error": 0, "skipped_no_token": 0, "items": []}
    if not repos:
        base["note"] = "No repos in the monitored inventory yet."
        return base

    token = _gh_token()
    if not token:
        # Honest: never touch the network without a token.
        for repo in repos:
            _store(conn, repo, day, now, status="skipped_no_token",
                   error="GITHUB_TOKEN not configured")
            base["skipped_no_token"] += 1
            base["items"].append({"repo": repo, "status": "skipped_no_token",
                                  "error": "GITHUB_TOKEN not configured"})
        base["note"] = ("No GITHUB_TOKEN configured - the Traffic API needs "
                        "repo access. Nothing was fetched; nothing is simulated.")
        _audit(conn, actor, base)
        return base

    try:
        from ..scanner.github_client import GitHubClient
    except ImportError:  # pragma: no cover - standalone-import fallback
        from scanner.github_client import GitHubClient
    gh = GitHubClient(token=token)

    for repo in repos:
        item: Dict[str, Any] = {"repo": repo, "status": "ok", "error": None,
                                "clones": None, "clones_unique": None,
                                "views": None, "views_unique": None}
        try:
            clones = gh.get_traffic(repo, "clones") or {}
            views = gh.get_traffic(repo, "views") or {}
            refs = gh.get_traffic(repo, "popular/referrers") or []
            paths = gh.get_traffic(repo, "popular/paths") or []
            item.update(
                clones=int(clones.get("count") or 0),
                clones_unique=int(clones.get("uniques") or 0),
                views=int(views.get("count") or 0),
                views_unique=int(views.get("uniques") or 0),
            )
            ref_list = [{"referrer": r.get("referrer"), "count": r.get("count"),
                         "uniques": r.get("uniques")}
                        for r in refs[:10] if isinstance(r, dict)]
            path_list = [{"path": p.get("path"), "title": p.get("title"),
                          "count": p.get("count"), "uniques": p.get("uniques")}
                         for p in paths[:10] if isinstance(p, dict)]
            _store(conn, repo, day, now, status="ok",
                   clones=item["clones"], clones_unique=item["clones_unique"],
                   views=item["views"], views_unique=item["views_unique"],
                   referrers=ref_list, paths=path_list)
            item["referrers"] = ref_list
            item["paths"] = path_list
            base["ok"] += 1
        except Exception as exc:  # honest per-repo error, keep going
            item["status"] = "error"
            item["error"] = str(exc)[:200]
            _store(conn, repo, day, now, status="error", error=item["error"])
            base["error"] += 1
        base["items"].append(item)
        time.sleep(0.15)
    _audit(conn, actor, base)
    return base


def _audit(conn: sqlite3.Connection, actor: str, base: Dict[str, Any]) -> None:
    from .audit import write_audit
    write_audit(conn, actor=str(actor or "api"), event_type="traffic_refresh",
                entity_type="system", entity_id="traffic-intel",
                details={"repos": base.get("repos"), "ok": base.get("ok"),
                         "error": base.get("error"),
                         "skipped_no_token": base.get("skipped_no_token")})


def _latest_snapshots(conn: sqlite3.Connection) -> List[dict]:
    _ensure_table(conn)
    rows = conn.execute(
        f"""SELECT t.* FROM {TABLE} t
            JOIN (SELECT repo_full_name, MAX(captured_day) AS md
                  FROM {TABLE} GROUP BY repo_full_name) m
              ON t.repo_full_name = m.repo_full_name
             AND t.captured_day = m.md
            ORDER BY t.repo_full_name""").fetchall()
    return [dict(r) for r in rows]


# --------------------------------------------------------------------------
# Endpoints
# --------------------------------------------------------------------------

@router.get("/overview")
def traffic_overview(current_user: dict = Depends(require_viewer)) -> Dict[str, Any]:
    """Aggregates over the latest snapshot per repo + honest metadata."""
    conn = _conn()
    snaps = _latest_snapshots(conn)
    ok_snaps = [s for s in snaps if s.get("status") == "ok"]
    totals = {
        "clones": sum(int(s["clones"] or 0) for s in ok_snaps),
        "clones_unique": sum(int(s["clones_unique"] or 0) for s in ok_snaps),
        "views": sum(int(s["views"] or 0) for s in ok_snaps),
        "views_unique": sum(int(s["views_unique"] or 0) for s in ok_snaps),
    }
    ref_agg: Dict[str, dict] = {}
    path_agg: Dict[str, dict] = {}
    for s in ok_snaps:
        try:
            refs = json.loads(s.get("referrers_json") or "[]")
        except (TypeError, ValueError):
            refs = []
        for ref in refs:
            if not isinstance(ref, dict):
                continue
            key = str(ref.get("referrer") or "unknown")
            entry = ref_agg.setdefault(key, {"referrer": key, "count": 0, "uniques": 0})
            entry["count"] += int(ref.get("count") or 0)
            entry["uniques"] += int(ref.get("uniques") or 0)
        try:
            paths = json.loads(s.get("paths_json") or "[]")
        except (TypeError, ValueError):
            paths = []
        for p in paths:
            if not isinstance(p, dict):
                continue
            key = str(p.get("path") or "unknown")
            entry = path_agg.setdefault(
                key, {"path": key, "title": p.get("title"), "count": 0, "uniques": 0})
            entry["count"] += int(p.get("count") or 0)
            entry["uniques"] += int(p.get("uniques") or 0)
    return {
        "window_days": 14,
        "last_captured": max((str(s.get("captured_at")) for s in snaps), default=None),
        "snapshots": len(snaps),
        "totals_14d": totals,
        "top_referrers": sorted(ref_agg.values(), key=lambda x: -x["count"])[:10],
        "top_paths": sorted(path_agg.values(), key=lambda x: -x["count"])[:10],
        "repos": [{"repo": s["repo_full_name"], "status": s.get("status"),
                   "captured_day": s.get("captured_day"),
                   "clones": s.get("clones"), "clones_unique": s.get("clones_unique"),
                   "views": s.get("views"), "views_unique": s.get("views_unique"),
                   "error": s.get("error")} for s in snaps],
        "counts": {"ok": len(ok_snaps),
                   "error": sum(1 for s in snaps if s.get("status") == "error"),
                   "skipped_no_token": sum(1 for s in snaps
                                           if s.get("status") == "skipped_no_token")},
        "note": IDENTITY_NOTE if snaps else (
            "No traffic captured yet. Use 'Fetch latest traffic' (analyst+) - "
            "it calls GitHub's real Traffic API for every inventoried repo. "
            + IDENTITY_NOTE),
    }


@router.get("/history")
def traffic_history(repo: Optional[str] = Query(None),
                    days: int = Query(30, ge=1, le=180),
                    current_user: dict = Depends(require_viewer)) -> Dict[str, Any]:
    """Snapshot time series for trend rendering (newest first)."""
    conn = _conn()
    _ensure_table(conn)
    sql = (f"SELECT repo_full_name, captured_day, captured_at, clones, "
           f"clones_unique, views, views_unique, status FROM {TABLE}")
    conds: List[str] = []
    params: List[Any] = []
    if repo:
        conds.append("repo_full_name = ?")
        params.append(repo)
    if days:
        conds.append("captured_day >= date('now', ?)")
        params.append(f"-{int(days)} days")
    if conds:
        sql += " WHERE " + " AND ".join(conds)
    sql += " ORDER BY captured_day DESC, repo_full_name LIMIT 2000"
    rows = [dict(r) for r in conn.execute(sql, params).fetchall()]
    return {"items": rows, "total": len(rows), "window_days": 14, "note": IDENTITY_NOTE}


def canary_retention_days() -> int:
    """Canary hit retention window (days). IPs/user-agents in hit records are
    personal data - the platform purges them automatically after this window
    (policy decision 2026-12-30: 30 days)."""
    try:
        return max(1, int(os.getenv("CANARY_RETENTION_DAYS", "30")))
    except ValueError:
        return 30


def _parse_hit_timestamp(value: Any) -> Optional[datetime]:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except (ValueError, TypeError):
        return None


def purge_expired_canary_hits(retention_days: Optional[int] = None) -> Dict[str, Any]:
    """Remove canary download records older than the retention window.

    Each ``data/download_tracking/*.json`` config keeps a ``downloads`` list
    (timestamp/ip/user_agent/referrer per hit). Records past the window are
    deleted and the file rewritten ONLY when something was actually removed.
    Records whose timestamp cannot be parsed are KEPT and reported - data we
    cannot age is never destroyed on a guess. Honest summary in, out.
    """
    days = retention_days if retention_days is not None else canary_retention_days()
    cutoff = datetime.now(timezone.utc) - timedelta(days=days)
    summary: Dict[str, Any] = {
        "retention_days": days, "files_scanned": 0, "files_pruned": 0,
        "records_removed": 0, "records_kept_unparseable": 0, "errors": []}
    if not TRACKING_DIR.exists():
        return summary
    for f in sorted(TRACKING_DIR.glob("*.json")):
        summary["files_scanned"] += 1
        try:
            data = json.loads(f.read_text(encoding="utf-8"))
        except Exception as exc:  # honest per-file error
            summary["errors"].append(f"{f.name}: {str(exc)[:120]}")
            continue
        if not isinstance(data, dict) or not isinstance(data.get("downloads"), list):
            continue
        kept: List[Any] = []
        removed = 0
        unparseable = 0
        for d in data["downloads"]:
            if not isinstance(d, dict):
                kept.append(d)
                continue
            ts = _parse_hit_timestamp(d.get("timestamp"))
            if ts is None:
                kept.append(d)  # cannot age it -> keep + report
                unparseable += 1
            elif ts < cutoff:
                removed += 1
            else:
                kept.append(d)
        if removed:
            data["downloads"] = kept
            try:
                f.write_text(json.dumps(data, indent=2), encoding="utf-8")
                summary["files_pruned"] += 1
                summary["records_removed"] += removed
            except OSError as exc:
                summary["errors"].append(
                    f"{f.name}: rewrite failed {str(exc)[:120]}")
        summary["records_kept_unparseable"] += unparseable
    return summary


@router.get("/canary-hits")
def traffic_canary_hits(limit: int = Query(50, ge=1, le=200),
                        current_user: dict = Depends(require_analyst)) -> Dict[str, Any]:
    """Recent honeytoken download hits recorded by the download-tracking
    feature (file-based configs in data/download_tracking/). Analyst+ only:
    hit records contain IPs (personal data). The raw honeytoken value is
    never served. Empty = no canary has been touched (or none configured).

    Retention (policy 2026-12-30): a lazy purge runs BEFORE serving - records
    older than CANARY_RETENTION_DAYS (default 30) are deleted from disk, and
    the purge summary is returned with the response."""
    purge = purge_expired_canary_hits()
    hits: List[dict] = []
    errors: List[str] = []
    if TRACKING_DIR.exists():
        for f in sorted(TRACKING_DIR.glob("*.json")):
            try:
                data = json.loads(f.read_text(encoding="utf-8"))
            except Exception as exc:  # honest per-file error
                errors.append(f"{f.name}: {exc}")
                continue
            if not isinstance(data, dict):
                continue
            cfg_id = str(data.get("id") or f.stem)
            cfg_name = str(data.get("name") or data.get("repo_url") or cfg_id)
            for d in (data.get("downloads") or [])[-50:]:
                if not isinstance(d, dict):
                    continue
                hits.append({"config": cfg_name, "config_id": cfg_id,
                             "timestamp": d.get("timestamp"),
                             "ip": d.get("ip"),
                             "user_agent": d.get("user_agent"),
                             "referrer": d.get("referrer")})
    hits.sort(key=lambda h: str(h.get("timestamp") or ""), reverse=True)
    return {"hits": hits[:limit], "total": len(hits), "errors": errors,
            "purge": purge,
            "note": (f"Honeytoken download events recorded by download-tracking "
                     f"(file-based). IPs are personal data - retention policy: "
                     f"records older than {purge['retention_days']} days are "
                     f"purged automatically (lazy purge on read + periodic "
                     f"background purge).")}


@router.post("/canary-purge")
def canary_purge_manual(
        current_user: dict = Depends(require_analyst)) -> Dict[str, Any]:
    """Manual/on-demand canary retention purge (analyst+, audited). The lazy
    purge on read + the periodic background purge already bound retention;
    this exists for operators who want an explicit, logged cleanup."""
    summary = purge_expired_canary_hits()
    try:
        conn = _conn()
        from .audit import write_audit
        write_audit(conn, actor=str(current_user.get("id") or "api"),
                    event_type="canary_purge", entity_type="system",
                    entity_id="canary-retention", details=summary)
    except Exception:
        pass  # audit failure never hides the purge result
    return summary


def _has_table(conn: sqlite3.Connection, name: str) -> bool:
    return conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
        (name,)).fetchone() is not None


@router.get("/leak-timeline")
def traffic_leak_timeline(limit: int = Query(40, ge=1, le=200),
                          current_user: dict = Depends(require_viewer)) -> Dict[str, Any]:
    """'Where our content appeared' - recent real signals merged newest-first:
    findings (your scans), dark-web alerts (approved providers), DRP alerts
    (typosquat detection). Missing tables/sources are reported honestly."""
    conn = _conn()
    items: List[dict] = []
    sources: Dict[str, str] = {}

    try:
        rows = conn.execute(
            """SELECT f.id, f.detected_at, f.severity, f.rule_name, f.file_path,
                      r.repo_full_name
               FROM findings f
               LEFT JOIN repositories r ON r.id = f.repository_id
               ORDER BY COALESCE(f.detected_at, f.first_seen_at, f.created_at) DESC
               LIMIT ?""", (limit,)).fetchall()
        for r in rows:
            items.append({
                "ts": r["detected_at"], "kind": "finding",
                "severity": r["severity"],
                "title": (f"{r['rule_name'] or 'finding'} - "
                          f"{r['repo_full_name'] or '?'}:{r['file_path'] or '?'}"),
                "ref": f"finding:{r['id']}",
            })
        sources["findings"] = "ok"
    except Exception as exc:
        sources["findings"] = f"error: {str(exc)[:120]}"

    if _has_table(conn, "dark_web_alerts"):
        try:
            rows = conn.execute(
                """SELECT id, created_at, provider, indicator_type,
                          indicator_value_redacted, confidence, status
                   FROM dark_web_alerts ORDER BY created_at DESC LIMIT ?""",
                (limit,)).fetchall()
            for r in rows:
                items.append({
                    "ts": r["created_at"], "kind": "dark_web", "severity": None,
                    "title": (f"{r['provider'] or 'provider'} alert: "
                              f"{r['indicator_type'] or 'indicator'} "
                              f"{str(r['indicator_value_redacted'] or '')[:24]} "
                              f"(confidence {r['confidence']}, {r['status']})"),
                    "ref": f"dark_web_alert:{r['id']}",
                })
            sources["dark_web"] = "ok"
        except Exception as exc:
            sources["dark_web"] = f"error: {str(exc)[:120]}"
    else:
        sources["dark_web"] = "no alerts imported yet"

    if _has_table(conn, "drp_alerts"):
        try:
            rows = conn.execute(
                """SELECT alert_id, created_at, first_seen, kind, severity,
                          title, description
                   FROM drp_alerts ORDER BY COALESCE(created_at, first_seen) DESC
                   LIMIT ?""", (limit,)).fetchall()
            for r in rows:
                items.append({
                    "ts": r["created_at"] or r["first_seen"], "kind": "drp",
                    "severity": r["severity"],
                    "title": f"[{r['kind'] or 'drp'}] {r['title'] or 'alert'}"
                             + (f" - {str(r['description'])[:60]}" if r["description"] else ""),
                    "ref": f"drp_alert:{r['alert_id']}",
                })
            sources["drp"] = "ok"
        except Exception as exc:
            sources["drp"] = f"error: {str(exc)[:120]}"
    else:
        sources["drp"] = "no DRP alerts yet (add brands in SocRadar first)"

    items.sort(key=lambda x: str(x.get("ts") or ""), reverse=True)
    return {"items": items[:limit], "sources": sources,
            "note": ("Merged REAL signals only: findings from your scans, "
                     "dark-web alerts from approved providers, DRP typosquat "
                     "alerts. Empty sections are honest empty states.")}


@router.post("/refresh")
def traffic_refresh(current_user: dict = Depends(require_analyst)) -> Dict[str, Any]:
    """Fetch fresh Traffic data for every inventoried repo (analyst+, audited).
    Per-repo honest status; repos without token access report skipped_no_token
    or the real GitHub error. Nothing is ever simulated."""
    conn = _conn()
    actor = str(current_user.get("username") or current_user.get("sub")
                or current_user.get("role") or "analyst")
    return refresh_all(conn, actor)
