"""Real external threat-intelligence feeds for the Global Threat Map.

NO SIMULATED DATA - ever (user directive 2026-12-28: "no fake attacks
showing" / "I need a real live attacks feed"). Every item served here is
fetched live from a real public feed and cached with a TTL:

  * CISA KEV               Catalog of Known Exploited Vulnerabilities
                           https://www.cisa.gov/sites/default/files/feeds/
                           known_exploited_vulnerabilities.json
                           (vulnerabilities being actively exploited)
  * abuse.ch Feodo Tracker live botnet C2 IP blocklist
                           https://feodotracker.abuse.ch/downloads/ipblocklist.csv
                           (real command-and-control infrastructure)

Resilience contract: if a feed is unreachable, the source is reported with
status "unavailable" (or "stale" with last-known items) - the frontend shows
an honest state. Nothing is ever invented to fill a gap.
"""
from __future__ import annotations

import csv
import io
import json
import threading
import time
from typing import Any, Callable, Dict, List

import requests

_UA_HEADERS = {"User-Agent": "GitShield-threat-map/0.2 (defensive security tool)"}
_TIMEOUT = (6, 15)  # (connect, read)
_MAX_BYTES = 4 * 1024 * 1024  # 4 MB cap per feed

_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
_FEODO_URL = "https://feodotracker.abuse.ch/downloads/ipblocklist.csv"

_KEV_TTL = 6 * 3600        # KEV updates a few times a week; 6h is plenty
_FEODO_TTL = 15 * 60       # Feodo blocklist refreshes ~daily; 15min is polite

_cache: Dict[str, Dict[str, Any]] = {}
_lock = threading.Lock()


def _fetch_text(url: str) -> str:
    """GET with streaming size cap; returns decoded text."""
    resp = requests.get(url, timeout=_TIMEOUT, headers=_UA_HEADERS, stream=True)
    try:
        resp.raise_for_status()
        buf = io.BytesIO()
        for chunk in resp.iter_content(65536):
            buf.write(chunk)
            if buf.tell() > _MAX_BYTES:
                break  # truncation guard: feeds are small; cap is pure safety
        return buf.getvalue().decode("utf-8", errors="replace")
    finally:
        resp.close()


def _cached(key: str, ttl: int, fetcher: Callable[[], Dict[str, Any]]) -> Dict[str, Any]:
    """TTL cache with stale-on-error fallback; honest statuses always."""
    now = time.time()
    with _lock:
        entry = _cache.get(key)
        if entry and (now - entry["at"]) < ttl:
            return dict(entry["data"])
    try:
        data = fetcher()
    except Exception as exc:  # network/parse failure -> honest degraded state
        with _lock:
            prev = _cache.get(key)
        if prev:
            stale = dict(prev["data"])
            stale["status"] = "stale"
            stale["error"] = f"{type(exc).__name__}: {str(exc)[:140]}"
            return stale
        return {
            "status": "unavailable",
            "error": f"{type(exc).__name__}: {str(exc)[:140]}",
            "fetched_at": None,
            "count": 0,
            "items": [],
        }
    data["status"] = "ok"
    data["fetched_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    with _lock:
        _cache[key] = {"at": now, "data": data}
    return dict(data)


def _fetch_kev() -> Dict[str, Any]:
    """CISA KEV: most recently added actively-exploited vulnerabilities."""
    raw = _fetch_text(_KEV_URL)
    payload = json.loads(raw)
    vulns = payload.get("vulnerabilities") or []
    vulns.sort(key=lambda v: str(v.get("dateAdded") or ""), reverse=True)
    items: List[Dict[str, Any]] = []
    for v in vulns[:8]:
        items.append({
            "cve": str(v.get("cveID") or ""),
            "vendor": str(v.get("vendorProject") or ""),
            "product": str(v.get("product") or ""),
            "name": str(v.get("name") or ""),
            "date_added": str(v.get("dateAdded") or ""),
            "ransomware_use": str(v.get("knownRansomwareCampaignUse") or "Unknown"),
            "due_date": str(v.get("dueDate") or ""),
        })
    return {"source": "CISA KEV", "url": _KEV_URL, "count": len(items), "items": items}


def _fetch_feodo() -> Dict[str, Any]:
    """abuse.ch Feodo Tracker: live botnet C2 IP blocklist (CSV)."""
    raw = _fetch_text(_FEODO_URL)
    lines = [ln for ln in raw.splitlines() if ln.strip() and not ln.lstrip().startswith("#")]
    if not lines:
        return {"source": "abuse.ch Feodo Tracker", "url": _FEODO_URL, "count": 0, "items": []}
    reader = csv.reader(io.StringIO("\n".join(lines)))
    rows = [r for r in reader if r]
    if not rows:
        return {"source": "abuse.ch Feodo Tracker", "url": _FEODO_URL, "count": 0, "items": []}
    header = [h.strip().lower() for h in rows[0]]
    expected = ["first_seen_utc", "dst_ip", "dst_port", "c2_status", "last_online", "malware"]
    idx = {name: (header.index(name) if name in header else None) for name in expected}
    if idx["dst_ip"] is None:
        # Unknown layout: bail out honestly rather than guess columns.
        return {"source": "abuse.ch Feodo Tracker", "url": _FEODO_URL, "count": 0, "items": [],
                "error": "unexpected CSV header: " + ",".join(header[:6])}

    def col(row: List[str], name: str) -> str:
        i = idx[name]
        return str(row[i]).strip() if i is not None and i < len(row) else ""

    entries = []
    for row in rows[1:]:
        ip = col(row, "dst_ip")
        if not ip:
            continue
        entries.append({
            "ip": ip,
            "port": col(row, "dst_port"),
            "status": col(row, "c2_status") or "unknown",
            "last_online": col(row, "last_online"),
            "first_seen": col(row, "first_seen_utc"),
            "malware": col(row, "malware") or "unknown",
        })
    # online C2 first, then most recently seen
    entries.sort(key=lambda e: (e["status"] != "online", ), reverse=False)
    entries.sort(key=lambda e: e["last_online"], reverse=True)
    online = [e for e in entries if e["status"] == "online"]
    rest = [e for e in entries if e["status"] != "online"]
    items = (online + rest)[:12]
    return {"source": "abuse.ch Feodo Tracker", "url": _FEODO_URL,
            "count": len(entries), "online_count": len(online), "items": items}


def get_external_threat_feed() -> Dict[str, Any]:
    """Aggregate the real external feeds for the threat map (never simulated)."""
    kev = _cached("kev", _KEV_TTL, _fetch_kev)
    feodo = _cached("feodo", _FEODO_TTL, _fetch_feodo)
    return {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "disclaimer": "Real public threat intelligence only (CISA KEV + abuse.ch Feodo Tracker). "
                      "No simulated or invented data - ever.",
        "sources": {
            "kev": kev,
            "feodo": feodo,
        },
    }
