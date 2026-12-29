"""Threat-intel integration layer (2026-12-29) - export / push / enrich / hunt.

Built on the UNIFIED indicator store (src/scanner/threat_feed_sync.py:
real synced feeds - Spamhaus DROP, blocklist.de, Feodo C2, ThreatFox,
URLhaus - plus user MISP/STIX/CSV imports). Everything exported carries
its real source; unconfigured targets report honest errors, never fake
success (user directive 2026-12-28).

  GET  /api/threat-feed/export?format=misp|stix|csv|json|elastic
       Interoperable exports of the synced indicator store:
       - misp:    MISP event JSON (Attribute objects, sanitized tags,
                  provenance comments; CIDR/generic hashes honestly
                  typed "other" - MISP has no CIDR attribute type)
       - stix:    STIX 2.1 bundle (deterministic indicator-- UUIDs,
                  standard patterns; generic hashes are SKIPPED with a
                  counted reason - a pattern would be a guess)
       - csv:     round-trips back through /api/dark-web/import
                  (indicator_value/indicator_type/source/confidence/tags)
       - json:    full-fidelity API JSON with feed-registry metadata
       - elastic: Elasticsearch _bulk NDJSON (monthly index
                  gitshield-indicators-YYYY.MM, ECS-ish fields: ip,
                  domain, url, file.hash.*, as.number, geo.location,
                  labels, gitshield.* provenance)
  POST /api/threat-feed/export/push   (analyst+)
       Push a batch to a SIEM/SOAR collector webhook
       (SIEM_WEBHOOK_URL / SOAR_WEBHOOK_URL env). Audited. Unconfigured
       target -> honest 400 with setup guidance; HTTP failure -> reported.
  GET  /api/threat-feed/enrich?value=&type=
       Enrichment: store reputation + live GeoLite2 city/country + ASN
       + matching findings/actors. Nulls where real data is absent.
  GET  /api/threat-feed/hunt?q=
       Threat-hunting pivot: one query across indicators, findings,
       actors and campaigns (grouped counts + samples).
"""
from __future__ import annotations

import csv
import io
import ipaddress
import json
import os
import re
import sqlite3
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

import requests
from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel

from .auth import require_analyst, require_viewer

router = APIRouter(prefix="/api/threat-feed", tags=["threat-intel-exports"])

_UA = {"User-Agent": "GitShield-monitor/0.2 (defensive security tool)"}

_EXPORT_COLS = ("id, type, value, source, confidence, tags, first_seen, last_seen, "
                "geo_country, geo_city, geo_lat, geo_lon, geo_asn, geo_asn_org")


def _conn() -> sqlite3.Connection:
    from .app import get_db_connection  # lazy: avoid circular import
    return get_db_connection()


def _actor(current_user: dict) -> str:
    return str(current_user.get("id") or current_user.get("username") or "unknown")


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_ts(raw: Any) -> Optional[datetime]:
    """Flexibly parse stored timestamps (ISO, 'YYYY-MM-DD HH:MM:SS', Z)."""
    if raw is None:
        return None
    s = str(raw).strip()
    if not s:
        return None
    s = s.replace(" ", "T")
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def _iso(dt: Optional[datetime], with_ms: bool = True) -> Optional[str]:
    if dt is None:
        return None
    dt = dt.astimezone(timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ" if with_ms else "%Y-%m-%dT%H:%M:%SZ")


def _tags_of(raw: Any) -> List[str]:
    try:
        tags = json.loads(raw) if raw else []
        return [str(t) for t in tags] if isinstance(tags, list) else []
    except (TypeError, json.JSONDecodeError):
        return []


def _malware_of(tags: List[str]) -> Optional[str]:
    for t in tags:
        if t.startswith("malware:") and len(t) > 8:
            return t[8:]
    return None


def _row_dict(row: sqlite3.Row) -> Dict[str, Any]:
    d = dict(row)
    d["tags"] = _tags_of(d.get("tags"))
    return d


def _fetch_rows(conn: sqlite3.Connection, typ: Optional[str], source: Optional[str],
                limit: int) -> List[Dict[str, Any]]:
    from ..scanner.threat_feed_sync import ensure_intel_schema
    ensure_intel_schema(conn)
    clauses: List[str] = []
    params: List[Any] = []
    if typ:
        clauses.append("type = ?")
        params.append(typ)
    if source:
        clauses.append("source = ?")
        params.append(source)
    where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    rows = conn.execute(
        f"SELECT {_EXPORT_COLS} FROM iocs{where} "
        "ORDER BY last_seen DESC, id DESC LIMIT ?",
        params + [limit]).fetchall()
    return [_row_dict(r) for r in rows]


# --------------------------------------------------------------------------
# Format builders (pure functions - unit-tested with TEST-NET fixtures)
# --------------------------------------------------------------------------

_MISP_TYPE_MAP = {
    "ipv4": "ip-dst", "ipv6": "ip-dst", "domain": "domain", "url": "url",
    "md5": "md5", "sha1": "sha1", "sha256": "sha256", "email": "target-email",
}
_MISP_TAG_SAFE = re.compile(r"[^A-Za-z0-9\-_() ]")


def _misp_tag(tag: str) -> Optional[str]:
    cleaned = _MISP_TAG_SAFE.sub("-", str(tag)).strip(" -")
    return cleaned[:120] if cleaned else None


def build_misp(rows: List[Dict[str, Any]], generated: Optional[str] = None) -> Dict[str, Any]:
    """MISP event JSON. CIDR + generic hashes honestly typed 'other'
    (MISP has no CIDR attribute type; the provenance comment carries them)."""
    generated = generated or _now_iso()
    attrs: List[Dict[str, Any]] = []
    for r in rows:
        typ, value = r["type"], r["value"]
        mapped = _MISP_TYPE_MAP.get(typ, "other")
        tags = []
        for t in r.get("tags") or []:
            cleaned = _misp_tag(t)
            if cleaned:
                tags.append({"name": cleaned})
        provenance = [f"gitshield_type:{typ}", f"source:{r.get('source') or 'unknown'}"]
        malware = _malware_of(r.get("tags") or [])
        if malware:
            provenance.append(f"malware:{malware}")
        if r.get("geo_city") or r.get("geo_country"):
            provenance.append("geo:" + ",".join(x for x in (r.get("geo_city"), r.get("geo_country")) if x))
        if r.get("geo_asn"):
            org = r.get("geo_asn_org")
            provenance.append(f"asn:{r['geo_asn']}" + (f"({org})" if org else ""))
        if r.get("first_seen"):
            provenance.append(f"first_seen:{r['first_seen']}")
        if r.get("last_seen"):
            provenance.append(f"last_seen:{r['last_seen']}")
        category = ("Network forensic" if mapped in ("ip-dst", "domain", "url", "target-email")
                    else "External analysis" if mapped in ("md5", "sha1", "sha256")
                    else "Other")
        attrs.append({
            "type": mapped, "value": str(value), "category": category,
            "to_ids": "1", "comment": "; ".join(provenance)[:900], "Tag": tags,
        })
    return {
        "Event": {
            "info": f"GitShield synced threat indicators ({len(attrs)}) - generated {generated}",
            "date": datetime.now(timezone.utc).strftime("%Y-%m-%d"),
            "analysis": "0", "threat_level_id": "2",
            "distribution": "0", "idle": "0",
            "Attribute": attrs,
            "Tag": [{"name": "gitshield"}, {"name": "osint"}],
        }
    }


def _stix_esc(v: Any) -> str:
    return str(v).replace("\\", "\\\\").replace("'", "\\'")


def _stix_pattern(typ: str, value: str) -> Optional[str]:
    if typ == "ipv4":
        return f"[ipv4-addr:value = '{_stix_esc(value)}']"
    if typ == "ipv6":
        return f"[ipv6-addr:value = '{_stix_esc(value)}']"
    if typ == "cidr":
        # Documented GitShield extension: STIX 2.1 has no CIDR pattern type.
        return f"[gitshield:block:value = '{_stix_esc(value)}']"
    if typ == "domain":
        return f"[domain-name:value = '{_stix_esc(value)}']"
    if typ == "url":
        return f"[url:value = '{_stix_esc(value)}']"
    if typ == "md5":
        return f"[file:hash.'MD5' = '{_stix_esc(value)}']"
    if typ == "sha1":
        return f"[file:hash.'SHA1' = '{_stix_esc(value)}']"
    if typ == "sha256":
        return f"[file:hash.'SHA256' = '{_stix_esc(value)}']"
    if typ == "email":
        return f"[email-addr:value = '{_stix_esc(value)}']"
    return None  # generic hash/other: no honest pattern -> skipped, counted


def build_stix(rows: List[Dict[str, Any]], generated: Optional[str] = None) -> Dict[str, Any]:
    """STIX 2.1 bundle with deterministic indicator UUIDs (uuid5)."""
    generated = generated or _now_iso()
    gen_ms = _iso(_parse_ts(generated) or datetime.now(timezone.utc), with_ms=True)
    objects: List[Dict[str, Any]] = []
    skipped: Dict[str, int] = {}
    for r in rows:
        typ, value = r["type"], str(r["value"])
        pattern = _stix_pattern(typ, value)
        if pattern is None:
            skipped[typ or "unknown"] = skipped.get(typ or "unknown", 0) + 1
            continue
        tags = r.get("tags") or []
        malware = _malware_of(tags)
        first_dt, last_dt = _parse_ts(r.get("first_seen")), _parse_ts(r.get("last_seen"))
        created = _iso(first_dt, with_ms=True) or gen_ms
        modified = _iso(last_dt, with_ms=True) or created
        labels = ["gitshield", f"type:{typ}", f"source:{r.get('source') or 'unknown'}"]
        if malware:
            labels.append(f"malware:{malware}")
        objects.append({
            "type": "indicator",
            "spec_version": "2.1",
            "id": f"indicator--{uuid.uuid5(uuid.NAMESPACE_URL, f'gitshield:{typ}:{value}')}",
            "created": created,
            "modified": modified,
            "name": (malware or r.get("source") or "GitShield indicator")[:250],
            "description": f"GitShield synced {typ} indicator from {r.get('source') or 'unknown feed'}",
            "indicator_types": ["malicious-activity"],
            "pattern": pattern,
            "pattern_type": "stix",
            "pattern_version": "2.1",
            "valid_from": created,
            "labels": labels,
        })
    bundle: Dict[str, Any] = {
        "type": "bundle",
        "id": f"bundle--{uuid.uuid4()}",
        "objects": objects,
    }
    if skipped:
        bundle["extensions"] = {"gitshield-skipped": {
            "reason": "no honest STIX pattern for these types (generic hash/other)",
            "counts": skipped,
        }}
    return bundle


def build_csv(rows: List[Dict[str, Any]]) -> str:
    """Round-trip CSV: re-importable through /api/dark-web/import (csv)."""
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["indicator_value", "indicator_type", "source", "confidence",
                     "tags", "first_seen", "last_seen",
                     "geo_country", "geo_city", "geo_lat", "geo_lon",
                     "geo_asn", "geo_asn_org"])
    for r in rows:
        writer.writerow([
            r["value"], r["type"], r.get("source") or "", r.get("confidence") or "",
            ",".join(r.get("tags") or []),
            r.get("first_seen") or "", r.get("last_seen") or "",
            r.get("geo_country") or "", r.get("geo_city") or "",
            "" if r.get("geo_lat") is None else r["geo_lat"],
            "" if r.get("geo_lon") is None else r["geo_lon"],
            "" if r.get("geo_asn") is None else r["geo_asn"],
            r.get("geo_asn_org") or "",
        ])
    return buf.getvalue()


def build_json(rows: List[Dict[str, Any]], conn: sqlite3.Connection,
               generated: Optional[str] = None) -> Dict[str, Any]:
    """Full-fidelity JSON with feed-registry provenance metadata."""
    from ..scanner.threat_feed_sync import feed_status
    generated = generated or _now_iso()
    return {
        "generated_at": generated,
        "count": len(rows),
        "honesty": ("Real synced indicators only - every row carries its source feed. "
                    "Nothing is simulated, enriched with invented attributes, or faked."),
        "feeds": feed_status(conn),
        "indicators": rows,
    }


def _elastic_index(dt: Optional[datetime]) -> str:
    dt = dt or datetime.now(timezone.utc)
    return f"gitshield-indicators-{dt.strftime('%Y.%m')}"


def build_elastic_ndjson(rows: List[Dict[str, Any]], generated: Optional[str] = None) -> str:
    """Elasticsearch _bulk NDJSON (action + source per indicator)."""
    generated = generated or _now_iso()
    gen_dt = _parse_ts(generated)
    lines: List[str] = []
    for r in rows:
        typ, value = r["type"], str(r["value"])
        last_dt = _parse_ts(r.get("last_seen")) or gen_dt
        doc: Dict[str, Any] = {
            "@timestamp": _iso(last_dt, with_ms=False),
            "message": f"GitShield indicator: {typ} {value}",
            "labels": r.get("tags") or [],
            "event": {"kind": "indicator", "module": "gitshield", "type": "indicator"},
            "gitshield": {
                "indicator_id": r.get("id"),
                "indicator_type": typ,
                "value": value,
                "source": r.get("source"),
                "confidence": r.get("confidence"),
                "first_seen": r.get("first_seen"),
                "last_seen": r.get("last_seen"),
            },
        }
        vh = r.get("value_hash")
        if vh:
            doc["gitshield"]["value_hash"] = vh
        # ECS-ish type-specific fields
        if typ in ("ipv4", "ipv6"):
            doc["ip"] = value
            doc["related"] = {"ip": [value]}
        elif typ == "cidr":
            doc["gitshield"]["cidr"] = value
            try:
                doc["ip"] = str(ipaddress.ip_network(value, strict=False).network_address)
            except ValueError:
                pass
        elif typ == "domain":
            doc["domain"] = value
            doc["related"] = {"domain": [value]}
        elif typ == "url":
            doc["url"] = value
        elif typ in ("md5", "sha1", "sha256"):
            doc.setdefault("file", {}).setdefault("hash", {})[typ] = value
        elif typ == "email":
            doc["email"] = value
        # geo + ASN (ECS as.number / as.organization.name; geo.location)
        if r.get("geo_lat") is not None and r.get("geo_lon") is not None:
            doc["geo"] = {"location": f"{r['geo_lat']},{r['geo_lon']}"}
        if r.get("geo_country"):
            doc.setdefault("geo", {})["country_iso2"] = r["geo_country"]
        if r.get("geo_city"):
            doc.setdefault("geo", {})["city_name"] = r["geo_city"]
        if r.get("geo_asn"):
            doc.setdefault("as", {})["number"] = r["geo_asn"]
            if r.get("geo_asn_org"):
                doc.setdefault("as", {}).setdefault("organization", {})["name"] = r["geo_asn_org"]
        malware = _malware_of(r.get("tags") or [])
        if malware:
            doc["gitshield"]["malware_family"] = malware
        index = _elastic_index(last_dt)
        doc_id = vh or uuid.uuid5(uuid.NAMESPACE_URL, f"gitshield:{typ}:{value}").hex
        lines.append(json.dumps({"index": {"_index": index, "_id": str(doc_id)}},
                                separators=(",", ":")))
        lines.append(json.dumps(doc, separators=(",", ":"), default=str))
    return "\n".join(lines) + ("\n" if lines else "")


# --------------------------------------------------------------------------
# Endpoints
# --------------------------------------------------------------------------

@router.get("/export")
def export_indicators(
        format: str = Query("json", description="csv|json|misp|stix|elastic"),
        type: Optional[str] = Query(None),
        source: Optional[str] = Query(None),
        limit: int = Query(5000, ge=1, le=50000),
        current_user: dict = Depends(require_viewer)):
    """Export the unified indicator store in interoperable formats."""
    fmt = (format or "json").strip().lower()
    if fmt not in ("csv", "json", "misp", "stix", "elastic"):
        raise HTTPException(status_code=400,
                            detail="format must be one of: csv, json, misp, stix, elastic")
    conn = _conn()
    try:
        rows = _fetch_rows(conn, type, source, limit)
        generated = _now_iso()
        if not rows:
            return JSONResponse({
                "status": "empty",
                "message": "No indicators match - run a sync first (Threat Feeds card, "
                           "or POST /api/threat-feed/sync). Nothing is fabricated for exports.",
                "format": fmt, "count": 0,
            })
        stamp = generated.replace("-", "").replace(":", "")[:15]
        if fmt == "csv":
            return Response(build_csv(rows), media_type="text/csv",
                            headers={"Content-Disposition":
                                     f"attachment; filename=gitshield_indicators_{stamp}.csv"})
        if fmt == "elastic":
            return Response(build_elastic_ndjson(rows, generated),
                            media_type="application/x-ndjson",
                            headers={"Content-Disposition":
                                     f"attachment; filename=gitshield_indicators_{stamp}.ndjson"})
        if fmt == "misp":
            return JSONResponse(build_misp(rows, generated))
        if fmt == "stix":
            return JSONResponse(build_stix(rows, generated))
        return JSONResponse(build_json(rows, conn, generated))
    finally:
        conn.close()


class PushRequest(BaseModel):
    limit: int = 500
    target: str = "siem"  # siem | soar
    type: Optional[str] = None
    source: Optional[str] = None


_PUSH_ENV = {"siem": "SIEM_WEBHOOK_URL", "soar": "SOAR_WEBHOOK_URL"}


@router.post("/export/push")
def push_indicators(body: PushRequest, current_user: dict = Depends(require_analyst)):
    """Push a batch of real indicators to a SIEM/SOAR collector webhook.

    Configured via SIEM_WEBHOOK_URL / SOAR_WEBHOOK_URL in .env. Unconfigured
    -> honest 400 with setup guidance (nothing is sent, nothing faked).
    Delivery failures are reported with the real HTTP status/error. Audited.
    """
    target = (body.target or "siem").strip().lower()
    env_name = _PUSH_ENV.get(target)
    if not env_name:
        raise HTTPException(status_code=400, detail="target must be 'siem' or 'soar'")
    url = os.getenv(env_name, "").strip()
    if not url:
        raise HTTPException(
            status_code=400,
            detail=(f"{env_name} is not configured - add it to .env to push to your "
                    f"SIEM/SOAR collector. Nothing was sent; no fake success."))
    conn = _conn()
    try:
        rows = _fetch_rows(conn, body.type, body.source, min(body.limit, 5000))
        payload = {
            "event_type": "gitshield_indicator_batch",
            "generated_at": _now_iso(),
            "target": target,
            "count": len(rows),
            "honesty": ("Real synced indicators only; each carries its source feed. "
                        "GitShield never fabricates attributes."),
            "indicators": rows,
        }
        error = None
        http_status = None
        try:
            resp = requests.post(url, json=payload, timeout=(5, 20),
                                 headers={**_UA, "Content-Type": "application/json"})
            http_status = resp.status_code
            if not resp.ok:
                error = f"HTTP {resp.status_code}: {resp.text[:160]}"
        except Exception as exc:
            error = f"{type(exc).__name__}: {str(exc)[:160]}"
        from .audit import write_audit
        write_audit(conn, _actor(current_user), "threat_intel_pushed", "threat_feed",
                    target, {"count": len(rows), "delivered": error is None,
                             "http_status": http_status, "error": error})
        return {
            "status": "pushed" if error is None else "failed",
            "target": target, "target_env": env_name,
            "count": len(rows), "http_status": http_status, "error": error,
        }
    finally:
        conn.close()


@router.get("/enrich")
def enrich_indicator(
        value: str = Query(..., min_length=2, max_length=256),
        typ: Optional[str] = Query(None),
        current_user: dict = Depends(require_viewer)):
    """Enrichment primitive for custom integrations / SOAR playbooks.

    Returns: store reputation (is this value known-bad in the synced feeds?),
    live GeoLite2 city/country + ASN (real lookups, nulls when absent), and
    best-effort related findings/actors. Nothing is ever invented.
    """
    from ..scanner import geoip

    value = value.strip()
    conn = _conn()
    try:
        from ..scanner.threat_feed_sync import ensure_intel_schema
        ensure_intel_schema(conn)
        # 1) Store reputation
        if typ:
            store_rows = conn.execute(
                f"SELECT {_EXPORT_COLS} FROM iocs WHERE type=? AND value=?",
                (typ, value)).fetchall()
        else:
            store_rows = conn.execute(
                f"SELECT {_EXPORT_COLS} FROM iocs WHERE value=?", (value,)).fetchall()
        store_matches = [_row_dict(r) for r in store_rows]

        # 2) Live geo/ASN for IP-like values (CIDR -> network base address)
        geo = None
        asn = None
        probe = value
        geo_note = None
        try:
            ipaddress.ip_address(value)
        except ValueError:
            try:
                probe = str(ipaddress.ip_network(value, strict=False).network_address)
                if probe != value:
                    geo_note = ("value is a CIDR block; geo/ASN are for the block's "
                                "base address (approximate by nature)")
            except ValueError:
                probe = None
        if probe:
            geo = geoip.lookup_ip(probe)
            asn = geoip.lookup_asn(probe)
        elif not geo_note:
            geo_note = "not an IP address - geolocation does not apply"

        # 3) Related findings (best-effort substring match, min length 4)
        related_findings: List[Dict[str, Any]] = []
        if len(value) >= 4:
            like = f"%{value}%"
            try:
                related_findings = [
                    dict(r) for r in conn.execute(
                        """SELECT f.id, f.severity, f.rule_name, f.file_path, f.file_url,
                                  f.status, r.repo_full_name
                           FROM findings f
                           LEFT JOIN repositories r ON r.id = f.repository_id
                           WHERE f.file_path LIKE ? OR f.file_url LIKE ?
                              OR f.rule_name LIKE ? OR f.evidence_redacted LIKE ?
                           LIMIT 10""", (like, like, like, like)).fetchall()]
            except sqlite3.OperationalError:
                pass

        # 4) Related actors (imported intelligence)
        related_actors: List[Dict[str, Any]] = []
        if len(value) >= 4:
            like = f"%{value}%"
            try:
                related_actors = [
                    dict(r) for r in conn.execute(
                        """SELECT id, name, origin, confidence FROM threat_actors
                           WHERE infrastructure LIKE ? OR aliases LIKE ? OR name LIKE ?
                           LIMIT 10""", (like, like, like)).fetchall()]
            except sqlite3.OperationalError:
                pass

        return {
            "query": {"value": value, "type": typ},
            "known_to_store": bool(store_matches),
            "store_matches": store_matches,
            "geo": geo,
            "asn": asn,
            "geo_note": geo_note,
            "geo_status": geoip.geo_status(),
            "related_findings": related_findings,
            "related_actors": related_actors,
            "honesty": ("Reputation comes only from the synced real feeds + user imports; "
                        "geo/ASN only from the local MaxMind databases. Null means 'no real "
                        "data' - never a guess."),
        }
    finally:
        conn.close()


@router.get("/hunt")
def hunt_pivot(
        q: str = Query(..., min_length=2, max_length=128),
        limit: int = Query(10, ge=1, le=100),
        current_user: dict = Depends(require_viewer)):
    """Threat-hunting pivot: one query across all real stores."""
    q = q.strip()
    like = f"%{q}%"
    conn = _conn()
    try:
        from ..scanner.threat_feed_sync import ensure_intel_schema
        ensure_intel_schema(conn)

        # Indicators
        ind_total = conn.execute(
            "SELECT COUNT(*) FROM iocs WHERE value LIKE ? OR tags LIKE ?",
            (like, like)).fetchone()[0]
        ind_items = [dict(r) for r in conn.execute(
            "SELECT id, type, value, source, last_seen FROM iocs "
            "WHERE value LIKE ? OR tags LIKE ? ORDER BY last_seen DESC LIMIT ?",
            (like, like, limit)).fetchall()]

        # Findings
        try:
            fnd_total = conn.execute(
                """SELECT COUNT(*) FROM findings f
                   WHERE f.file_path LIKE ? OR f.rule_name LIKE ?
                      OR f.file_url LIKE ? OR f.evidence_redacted LIKE ?""",
                (like, like, like, like)).fetchone()[0]
            fnd_items = [dict(r) for r in conn.execute(
                """SELECT f.id, f.severity, f.rule_name, f.file_path, f.status,
                          r.repo_full_name
                   FROM findings f LEFT JOIN repositories r ON r.id = f.repository_id
                   WHERE f.file_path LIKE ? OR f.rule_name LIKE ?
                      OR f.file_url LIKE ? OR f.evidence_redacted LIKE ?
                   ORDER BY f.last_seen_at DESC LIMIT ?""",
                (like, like, like, like, limit)).fetchall()]
        except sqlite3.OperationalError:
            fnd_total, fnd_items = 0, []

        # Actors
        try:
            act_total = conn.execute(
                """SELECT COUNT(*) FROM threat_actors
                   WHERE name LIKE ? OR aliases LIKE ? OR infrastructure LIKE ?""",
                (like, like, like)).fetchone()[0]
            act_items = [dict(r) for r in conn.execute(
                """SELECT id, name, origin, confidence FROM threat_actors
                   WHERE name LIKE ? OR aliases LIKE ? OR infrastructure LIKE ?
                   LIMIT ?""", (like, like, like, limit)).fetchall()]
        except sqlite3.OperationalError:
            act_total, act_items = 0, []

        # Campaigns
        try:
            cam_total = conn.execute(
                "SELECT COUNT(*) FROM campaigns WHERE name LIKE ?", (like,)).fetchone()[0]
            cam_items = [dict(r) for r in conn.execute(
                "SELECT id, name, status FROM campaigns WHERE name LIKE ? LIMIT ?",
                (like, limit)).fetchall()]
        except sqlite3.OperationalError:
            cam_total, cam_items = 0, []

        return {
            "query": q,
            "indicators": {"total": ind_total, "items": ind_items},
            "findings": {"total": fnd_total, "items": fnd_items},
            "actors": {"total": act_total, "items": act_items},
            "campaigns": {"total": cam_total, "items": cam_items},
            "honesty": ("Searches the real synced indicator store, your real findings, "
                        "imported actors and campaigns. Empty groups mean 'no real match'."),
        }
    finally:
        conn.close()
