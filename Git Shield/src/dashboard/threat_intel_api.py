"""Threat-intel API for the Global Threat Map - REAL feeds only.

Serves the synced indicator store (src/scanner/threat_feed_sync.py) to the
monitor UI:

  GET  /api/threat-feed/status            feed registry + honest per-feed state
                                          + indicator counts + geo status
  POST /api/threat-feed/sync              manual sync (analyst+), audited
  GET  /api/threat-feed/indicators        paginated indicator browser
                                          (filters: type, source, search)
  GET  /api/threat-feed/indicators/{id}   full detail + best-effort correlation
                                          against the org's own findings
  GET  /api/threat-feed/map-nodes         plottable map layer: actor nodes +
                                          geo-located indicator nodes

Honesty contract (user directive 2026-12-28): every value served here came
from a real public feed and carries its source. Feeds without a configured
key report "skipped_no_key"; geolocation without a GeoLite2 database reports
"not configured". Nothing is ever simulated or guessed.
"""
from __future__ import annotations

import json
import os
import sqlite3
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel

from .auth import require_analyst, require_viewer

router = APIRouter(prefix="/api/threat-feed", tags=["threat-intel"])


def _geoip():
    """Lazy import of the geo module.

    Works both when dashboard is imported as src.dashboard (real app) and as a
    top-level package (tests), since src is on sys.path in both cases.
    """
    try:
        from ..scanner import geoip  # noqa: WPS433
    except ImportError:  # pragma: no cover - fallback for standalone import
        from scanner import geoip  # noqa: WPS433
    return geoip


@router.get("/geolocation/status")
def geolocation_status(current_user: dict = Depends(require_viewer)):
    """Honest geolocation state: own DB (GeoLite2-City CSVs -> SQLite) first,
    then MaxMind .mmdb fallback. No license key needed for the own DB."""
    return _geoip().geo_status()


class LookupRequest(BaseModel):
    ip: str


@router.post("/geolocation/lookup")
def geolocation_lookup(body: LookupRequest,
                       current_user: dict = Depends(require_viewer)):
    """Real IP geolocation lookup from the own DB (offline, no credentials),
    falling back to MaxMind .mmdb. Never estimated."""
    geoip = _geoip()
    ip = str(body.ip or "").strip()
    if not ip:
        raise HTTPException(status_code=400, detail="ip is required")
    result = geoip.lookup_ip(ip)
    if not result:
        return {"ip": ip, "found": False,
                "note": "No real geolocation in the configured database(s). "
                        "Nothing is estimated."}
    result["found"] = True
    return result


@router.get("/geolocation/lookup")
def geolocation_lookup_get(ip: str = Query(..., description="IP address to look up"),
                           current_user: dict = Depends(require_viewer)):
    """GET variant of geolocation lookup (convenience for the map UI)."""
    geoip = _geoip()
    ip = (ip or "").strip()
    if not ip:
        raise HTTPException(status_code=400, detail="ip is required")
    result = geoip.lookup_ip(ip)
    if not result:
        return {"ip": ip, "found": False,
                "note": "No real geolocation in the configured database(s). "
                        "Nothing is estimated."}
    result["found"] = True
    return result


@router.post("/geolocation/build")
def geolocation_build(current_user: dict = Depends(require_analyst)):
    """Build (or rebuild) the self-hosted geolocation DB from the local
    GeoLite2-City CSVs in data/. Analyst+. No network or license key needed."""
    from ..scanner.geo_own_db import build_database
    try:
        result = build_database()
    except Exception as exc:  # honest failure surface
        raise HTTPException(status_code=500,
                            detail=f"Geo DB build failed: {type(exc).__name__}: {str(exc)[:200]}")
    if not result.get("ok"):
        raise HTTPException(status_code=400, detail=result.get("error"))
    return {"status": "ok", "geo_db": result}

_IND_COLS = ("id, type, value, source, confidence, tags, first_seen, last_seen, "
             "geo_country, geo_city, geo_lat, geo_lon, geo_asn, geo_asn_org, geo_source")


def _conn() -> sqlite3.Connection:
    # Lazy import: app.py imports this module at startup (circular otherwise).
    from .app import get_db_connection
    return get_db_connection()


def _actor(current_user: dict) -> str:
    return str(current_user.get("id") or current_user.get("username") or "unknown")


def _safe_tags(raw: Any) -> List[str]:
    try:
        tags = json.loads(raw) if raw else []
        return [str(t) for t in tags] if isinstance(tags, list) else []
    except (TypeError, json.JSONDecodeError):
        return []


def _indicator_dict(row: sqlite3.Row) -> Dict[str, Any]:
    d = dict(row)
    d["tags"] = _safe_tags(d.get("tags"))
    return d


# --------------------------------------------------------------------------
# Status
# --------------------------------------------------------------------------

@router.get("/status")
def threat_feed_status(current_user: dict = Depends(require_viewer)):
    """Feed registry + indicator/geo totals - the honest control-room view."""
    from ..scanner import geoip
    from ..scanner.threat_feed_sync import ensure_intel_schema, feed_status

    conn = _conn()
    try:
        ensure_intel_schema(conn)
        total = conn.execute("SELECT COUNT(*) FROM iocs").fetchone()[0]
        by_type = {r[0]: r[1] for r in conn.execute(
            "SELECT type, COUNT(*) FROM iocs GROUP BY type ORDER BY 2 DESC").fetchall()}
        by_source = {r[0]: r[1] for r in conn.execute(
            "SELECT source, COUNT(*) FROM iocs GROUP BY source ORDER BY 2 DESC").fetchall()}
        geo_enriched = conn.execute(
            "SELECT COUNT(*) FROM iocs WHERE geo_country IS NOT NULL").fetchone()[0]
        return {
            "feeds": feed_status(conn),
            "indicators": {
                "total": total,
                "by_type": by_type,
                "by_source": by_source,
                "geo_enriched": geo_enriched,
            },
            "geo": geoip.geo_status(),
            # The UI note renders this so the advertised schedule is always
            # the REAL one (THREAT_FEED_SYNC_HOURS env, default 6) - never a
            # stale hardcoded claim.
            "sync_interval_hours": _threat_sync_interval_hours(),
        }
    finally:
        conn.close()


def _threat_sync_interval_hours() -> float:
    """Same env knob the server daemon uses (app.py), default 6h."""
    try:
        return max(0.25, float(os.getenv("THREAT_FEED_SYNC_HOURS", "6")))
    except ValueError:
        return 6.0


# --------------------------------------------------------------------------
# Manual sync (audited)
# --------------------------------------------------------------------------

class SyncRequest(BaseModel):
    feeds: Optional[List[str]] = None


@router.post("/sync")
def trigger_sync(body: Optional[SyncRequest] = None,
                 current_user: dict = Depends(require_analyst)):
    """Run a real feed sync now (analyst+). Audited like other sensitive ops."""
    from ..scanner.threat_feed_sync import FEEDS, sync_all

    names = body.feeds if body and body.feeds else None
    if names:
        invalid = [n for n in names if n not in FEEDS]
        if invalid:
            raise HTTPException(
                status_code=400,
                detail=f"unknown feeds: {', '.join(invalid)}. "
                       f"Known: {', '.join(FEEDS.keys())}")
    try:
        result = sync_all(feed_names=names)
    except Exception as exc:
        raise HTTPException(status_code=500,
                            detail=f"Sync failed: {type(exc).__name__}: {str(exc)[:200]}")
    conn = _conn()
    try:
        from .audit import write_audit
        write_audit(conn, _actor(current_user), "threat_feed_sync", "threat_feed",
                    "manual", {"feeds": names or list(FEEDS.keys()),
                               "totals": result.get("totals")})
    finally:
        conn.close()
    return result


# --------------------------------------------------------------------------
# Indicator browser
# --------------------------------------------------------------------------

@router.get("/indicators")
def list_indicators(
        type: Optional[str] = Query(None),
        source: Optional[str] = Query(None),
        search: Optional[str] = Query(None),
        limit: int = Query(50, ge=1, le=500),
        offset: int = Query(0, ge=0),
        current_user: dict = Depends(require_viewer)):
    """Paginated indicator list (newest activity first)."""
    from ..scanner.threat_feed_sync import ensure_intel_schema

    conn = _conn()
    try:
        ensure_intel_schema(conn)
        clauses: List[str] = []
        params: List[Any] = []
        if type:
            clauses.append("type = ?")
            params.append(type)
        if source:
            clauses.append("source = ?")
            params.append(source)
        if search:
            like = f"%{search.strip()}%"
            clauses.append("(value LIKE ? OR tags LIKE ?)")
            params.extend([like, like])
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        total = conn.execute(f"SELECT COUNT(*) FROM iocs{where}", params).fetchone()[0]
        rows = conn.execute(
            f"SELECT {_IND_COLS} FROM iocs{where} "
            "ORDER BY last_seen DESC, id DESC LIMIT ? OFFSET ?",
            params + [limit, offset]).fetchall()
        return {"total": total, "limit": limit, "offset": offset,
                "items": [_indicator_dict(r) for r in rows]}
    finally:
        conn.close()


@router.get("/indicators/{indicator_id}")
def indicator_detail(indicator_id: int,
                     current_user: dict = Depends(require_viewer)):
    """Full indicator detail + best-effort correlation with own findings."""
    from ..scanner.threat_feed_sync import ensure_intel_schema

    conn = _conn()
    try:
        ensure_intel_schema(conn)
        row = conn.execute(
            f"SELECT {_IND_COLS} FROM iocs WHERE id = ?", (indicator_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Indicator not found")
        item = _indicator_dict(row)

        # Live geo fallback: batch enrichment may not have reached this row
        # yet (bulk syncs insert 10k+ rows between 6h cycles). This is a
        # REAL lookup from the configured databases, explicitly labelled as
        # live - never estimated, never invented.
        if (not item.get("geo_city") and not item.get("geo_country")
                and item.get("geo_lat") is None
                and item.get("type") in ("ipv4", "ipv6", "cidr")):
            try:
                import ipaddress
                from ..scanner import geoip
                probe = item["value"]
                if item["type"] == "cidr":
                    probe = str(ipaddress.ip_network(probe,
                                                     strict=False).network_address)
                live = geoip.lookup_ip(probe)
                asn = geoip.lookup_asn(probe)
                if live:
                    item["geo_city"] = live.get("city")
                    item["geo_country"] = live.get("country")
                    item["geo_lat"] = live.get("lat")
                    item["geo_lon"] = live.get("lon")
                    item["geo_source"] = (f"{live.get('source') or 'GeoLite2'} "
                                          "(live lookup - not yet stored)")
                if asn and not item.get("geo_asn"):
                    item["geo_asn"] = asn.get("asn")
                    item["geo_asn_org"] = asn.get("org")
            except Exception:
                pass  # honest: no live geo available for this value

        # Best-effort correlation: does this indicator appear anywhere in the
        # org's own findings (paths, URLs, rule names, redacted evidence)?
        # Exact-substring only, minimum length guard - never fuzzy-guessed.
        item["findings_correlations"] = []
        item["correlation_note"] = None
        value = str(item.get("value") or "")
        if len(value) >= 4:
            like = f"%{value}%"
            try:
                rows = conn.execute(
                    """SELECT f.id, f.severity, f.rule_name, f.file_path, f.file_url,
                              f.status, r.repo_full_name
                       FROM findings f
                       LEFT JOIN repositories r ON r.id = f.repository_id
                       WHERE f.file_path LIKE ? OR f.file_url LIKE ?
                          OR f.rule_name LIKE ? OR f.evidence_redacted LIKE ?
                       LIMIT 20""", (like, like, like, like)).fetchall()
                item["findings_correlations"] = [dict(r) for r in rows]
                item["correlation_note"] = (
                    "Best-effort substring match of this indicator against your own "
                    "findings (file paths, URLs, rule names, redacted evidence). "
                    "An empty list means no match - not that none exists elsewhere.")
            except sqlite3.OperationalError:
                pass  # findings/repositories tables absent - honest empty
        return item
    finally:
        conn.close()


# --------------------------------------------------------------------------
# Map layer
# --------------------------------------------------------------------------

@router.get("/map-nodes")
def map_nodes(current_user: dict = Depends(require_viewer)):
    """Plottable nodes: documented actor origins + geo-located indicators.

    Indicator nodes appear ONLY with real geo data (GeoLite2). precision is
    reported honestly: 'city' (real coordinates) or 'country' (country-level,
    same honesty class as actor attributions). No geo -> not plotted.
    """
    from ..scanner.threat_feed_sync import ensure_intel_schema

    conn = _conn()
    try:
        ensure_intel_schema(conn)
        actors = [
            {"id": f"actor-{r[0]}", "kind": "actor", "actor_id": r[0],
             "name": r[1], "origin": r[2], "confidence": r[3]}
            for r in conn.execute(
                "SELECT id, name, origin, confidence FROM threat_actors "
                "WHERE origin IS NOT NULL AND TRIM(origin) != '' "
                "ORDER BY tracked DESC, id LIMIT 200").fetchall()
        ]
        nodes: List[Dict[str, Any]] = []
        rows = conn.execute(
            "SELECT id, type, value, source, tags, last_seen, "
            "geo_country, geo_city, geo_lat, geo_lon, geo_source FROM iocs "
            "WHERE geo_lat IS NOT NULL OR geo_country IS NOT NULL "
            "ORDER BY last_seen DESC, id DESC LIMIT 1000").fetchall()
        for r in rows:
            # cols: id(0) type(1) value(2) source(3) tags(4) last_seen(5)
            #       geo_country(6) geo_city(7) geo_lat(8) geo_lon(9) geo_source(10)
            tags = _safe_tags(r[4])
            typ = r[1]
            if typ == "cidr":
                kind = "malicious_netblock"
            elif "c2" in tags:
                kind = "c2_server"
            elif typ in ("ipv4", "ipv6"):
                kind = "malicious_ip"
            elif typ == "domain":
                kind = "malicious_domain"
            else:
                continue  # hashes/urls have no meaningful map position
            malware = next((t.split(":", 1)[1] for t in tags
                            if t.startswith("malware:") and len(t.split(":", 1)) > 1), None)
            precision = "city" if r[8] is not None else ("country" if r[6] else None)
            if not precision:
                continue  # nothing real to plot
            nodes.append({
                "id": f"ioc-{r[0]}", "kind": kind, "indicator_id": r[0],
                "value": r[2], "source": r[3], "malware": malware,
                "online": "status:online" in tags,
                "last_seen": r[5],
                "country": r[6], "city": r[7],
                "lat": r[8], "lon": r[9], "precision": precision,
                "geo_source": r[10],
            })
        return {"actors": actors, "indicator_nodes": nodes}
    finally:
        conn.close()