"""Real threat-feed sync engine for the Global Threat Map - REAL DATA ONLY.

Every indicator stored here is fetched live from a real public threat-intel
source and tagged with its origin. Nothing is simulated, invented, or
backfilled with plausible-looking values (user directive 2026-12-28).

Feeds (verified live 2026-12-29):
  * spamhaus_drop          - Spamhaus DROP list, malicious CIDR blocks,
                             no key required, refreshed daily
                             https://www.spamhaus.org/drop/drop.txt
  * blocklist_de_bruteforce- blocklist.de live attack sensors (brute-force
                             login sources), no key required
                             https://lists.blocklist.de/lists/bruteforcelogin.txt
  * feodo_c2               - abuse.ch Feodo Tracker botnet C2 blocklist,
                             no key required (CSV: ip/port/status/malware)
  * threatfox              - abuse.ch ThreatFox API (rich IOCs: ip:port,
                             domains, URLs, hashes + malware families).
                             REQUIRES a free abuse.ch account key
                             (ABUSE_CH_API_KEY). Without it: honest
                             status "skipped_no_key" - never fake data.
  * urlhaus                - abuse.ch URLhaus API (malicious URLs).
                             Same free-key requirement as ThreatFox.

Storage: the existing `iocs` table (dedup by value_hash = sha256(type|value),
tags merged as a JSON union, last_seen advanced) + a `threat_feed_syncs`
registry so the UI can show honest per-feed status. IP/CIDR indicators are
enriched with real MaxMind GeoLite2 city/country data when configured
(src/scanner/geoip.py); without it they simply carry no geo - never guessed.
"""
from __future__ import annotations

import csv
import hashlib
import io
import ipaddress
import json
import os
import re
import sqlite3
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

import requests

_UA = {"User-Agent": "GitShield-threat-map/0.2 (defensive security tool)"}
_TIMEOUT = (8, 45)
_ROOT = Path(__file__).resolve().parents[2]

# feed_name -> definition. auth_env=None means no key required.
FEEDS: Dict[str, Dict[str, Any]] = {
    "spamhaus_drop": {
        "url": "https://www.spamhaus.org/drop/drop.txt",
        "label": "Spamhaus DROP",
        "kind": "drop_txt",
        "auth_env": None,
        "max_bytes": 2 * 1024 * 1024,
        "note": "Malicious CIDR blocks (botnet C2, spam houses). Updated daily.",
    },
    "blocklist_de_bruteforce": {
        "url": "https://lists.blocklist.de/lists/bruteforcelogin.txt",
        "label": "blocklist.de (brute-force login)",
        "kind": "ip_list",
        "auth_env": None,
        "max_bytes": 8 * 1024 * 1024,
        "note": "Live IPs attacking blocklist.de sensors (SSH/brute-force).",
    },
    "feodo_c2": {
        "url": "https://feodotracker.abuse.ch/downloads/ipblocklist.csv",
        "label": "abuse.ch Feodo Tracker",
        "kind": "feodo_csv",
        "auth_env": None,
        "max_bytes": 2 * 1024 * 1024,
        "note": "Botnet C2 server IPs with malware family + online status.",
    },
    "threatfox": {
        "url": "https://threatfox-api.abuse.ch/api/v1/",
        "label": "abuse.ch ThreatFox",
        "kind": "threatfox_api",
        "auth_env": "ABUSE_CH_API_KEY",
        # 7 days of ThreatFox IOCs routinely exceeds 8 MB (observed 2026-12-29:
        # truncated at the old cap -> mid-JSON cutoff -> JSONDecodeError).
        "max_bytes": 48 * 1024 * 1024,
        "days": 7,
        "note": "Rich IOC feed (ip:port, domains, URLs, hashes + malware families).",
    },
    "urlhaus": {
        "url": "https://urlhaus-api.abuse.ch/v1/urls/recent/",
        "label": "abuse.ch URLhaus",
        "kind": "urlhaus_api",
        "auth_env": "ABUSE_CH_API_KEY",
        "max_bytes": 16 * 1024 * 1024,
        "note": "Malicious URL feed with threat labels + tags.",
    },
}

_GEO_TYPES = ("ipv4", "ipv6", "cidr")


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def resolve_db_path() -> Path:
    """Same DATABASE_URL resolution the scanner/dashboard use."""
    db_url = os.getenv("DATABASE_URL", "sqlite:///./data/gitshield.db")
    if db_url.startswith("sqlite:///"):
        p = Path(db_url[len("sqlite:///"):])
        if not p.is_absolute():
            p = Path.cwd() / p
        return p
    raise ValueError(f"unsupported DATABASE_URL for feed sync: {db_url}")


# --------------------------------------------------------------------------
# Schema (self-healing: runs before every sync AND from the API layer)
# --------------------------------------------------------------------------

_SYNC_TABLE_DDL = """
CREATE TABLE IF NOT EXISTS threat_feed_syncs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    feed_name TEXT NOT NULL UNIQUE,
    label TEXT,
    url TEXT,
    auth_env TEXT,
    last_sync_at TEXT,
    last_status TEXT,
    items_seen INTEGER DEFAULT 0,
    items_new INTEGER DEFAULT 0,
    items_updated INTEGER DEFAULT 0,
    error TEXT,
    total_syncs INTEGER DEFAULT 0,
    last_duration_ms INTEGER
);
"""

_IOC_GEO_COLUMNS = (
    ("geo_country", "ALTER TABLE iocs ADD COLUMN geo_country TEXT"),
    ("geo_city", "ALTER TABLE iocs ADD COLUMN geo_city TEXT"),
    ("geo_lat", "ALTER TABLE iocs ADD COLUMN geo_lat REAL"),
    ("geo_lon", "ALTER TABLE iocs ADD COLUMN geo_lon REAL"),
    ("geo_asn", "ALTER TABLE iocs ADD COLUMN geo_asn INTEGER"),
    ("geo_asn_org", "ALTER TABLE iocs ADD COLUMN geo_asn_org TEXT"),
    ("geo_source", "ALTER TABLE iocs ADD COLUMN geo_source TEXT"),
)


def ensure_intel_schema(conn: sqlite3.Connection) -> None:
    """Create the sync registry + add geo columns/indexes if missing."""
    conn.execute(_SYNC_TABLE_DDL)
    cols = {row[1] for row in conn.execute("PRAGMA table_info(iocs)").fetchall()}
    for col, ddl in _IOC_GEO_COLUMNS:
        if col not in cols:
            try:
                conn.execute(ddl)
            except sqlite3.OperationalError:
                pass  # concurrent add - fine, it exists now
    conn.execute("CREATE INDEX IF NOT EXISTS idx_iocs_value_hash ON iocs(value_hash)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_iocs_type ON iocs(type)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_iocs_last_seen ON iocs(last_seen)")
    conn.commit()


# --------------------------------------------------------------------------
# Fetch helper (size-capped, honest errors)
# --------------------------------------------------------------------------

def _fetch(url: str, max_bytes: int, auth_key: Optional[str] = None,
           method: str = "GET", json_body: Optional[dict] = None) -> str:
    headers = dict(_UA)
    if auth_key:
        headers["Auth-Key"] = auth_key  # abuse.ch standard auth header
    if method == "POST":
        headers["Content-Type"] = "application/json"
        resp = requests.post(url, json=json_body or {}, headers=headers,
                             timeout=_TIMEOUT, stream=True)
    else:
        resp = requests.get(url, headers=headers, timeout=_TIMEOUT, stream=True)
    try:
        resp.raise_for_status()
        buf = io.BytesIO()
        for chunk in resp.iter_content(65536):
            buf.write(chunk)
            if buf.tell() > max_bytes:
                # Honest failure: a truncated body is corrupt JSON/CSV -
                # returning it would produce cryptic parse errors (or worse,
                # silent partial data). Raise an actionable error instead.
                raise ValueError(
                    f"feed response exceeded the {max_bytes // (1024 * 1024)} MB "
                    f"cap - refusing to parse truncated data")
        return buf.getvalue().decode("utf-8", errors="replace")
    finally:
        resp.close()


# --------------------------------------------------------------------------
# Parsers: each returns a list of normalized indicator dicts
# --------------------------------------------------------------------------

def _ind(typ: str, value: str, source: str, tags: Optional[List[str]] = None,
         first_seen: Optional[str] = None, last_seen: Optional[str] = None,
         confidence: Optional[str] = None) -> Dict[str, Any]:
    return {
        "type": typ, "value": value.strip(), "source": source,
        "tags": [t for t in (tags or []) if t],
        "first_seen": first_seen, "last_seen": last_seen,
        "confidence": confidence,
    }


def parse_drop(text: str, source: str = "Spamhaus DROP") -> List[Dict[str, Any]]:
    """drop.txt: '; comment' lines, then 'CIDR ; ref' entries."""
    out: List[Dict[str, Any]] = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith(";"):
            continue
        cidr, _, comment = line.partition(";")
        cidr = cidr.strip()
        try:
            ipaddress.ip_network(cidr, strict=False)
        except ValueError:
            continue  # not a valid CIDR - skip honestly, never guess
        tags = ["spamhaus-drop"]
        ref = comment.strip()
        if ref:
            tags.append(f"ref:{ref}"[:64])
        out.append(_ind("cidr", cidr, source, tags))
    return out


def parse_ip_list(text: str, source: str, category: str) -> List[Dict[str, Any]]:
    """Plain per-line IP lists (blocklist.de style)."""
    out: List[Dict[str, Any]] = []
    for line in text.splitlines():
        line = line.split(";", 1)[0].strip()
        if not line or line.startswith("#"):
            continue
        try:
            ipaddress.ip_address(line)
        except ValueError:
            continue
        out.append(_ind("ipv4", line, source, [f"blocklist:{category}"]))
    return out


def parse_feodo(text: str, source: str = "abuse.ch Feodo Tracker") -> List[Dict[str, Any]]:
    """Feodo ipblocklist.csv: first_seen_utc,dst_ip,dst_port,c2_status,last_online,malware."""
    lines = [ln for ln in text.splitlines() if ln.strip() and not ln.lstrip().startswith("#")]
    if not lines:
        return []
    rows = [r for r in csv.reader(io.StringIO("\n".join(lines))) if r]
    if not rows:
        return []
    header = [h.strip().lower() for h in rows[0]]
    if "dst_ip" not in header:
        return []  # unknown layout - bail honestly, never guess columns

    def col(row: List[str], name: str) -> str:
        try:
            i = header.index(name)
        except ValueError:
            return ""
        return str(row[i]).strip() if i < len(row) else ""

    out: List[Dict[str, Any]] = []
    for row in rows[1:]:
        ip = col(row, "dst_ip")
        if not ip:
            continue
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            continue
        tags = ["c2"]
        status = col(row, "c2_status")
        malware = col(row, "malware")
        port = col(row, "dst_port")
        if status:
            tags.append(f"status:{status}")
        if malware:
            tags.append(f"malware:{malware}"[:64])
        if port:
            tags.append(f"port:{port}")
        out.append(_ind("ipv4", ip, source, tags,
                        first_seen=col(row, "first_seen_utc") or None,
                        last_seen=col(row, "last_online") or None))
    return out


def _hash_type(ioc_type: str) -> Optional[str]:
    t = (ioc_type or "").lower()
    if t in ("md5", "sha1", "sha256", "sha512"):
        return t
    if t == "md5_sha1":
        return "hash"
    return None


def _tf_emit(out: List[Dict[str, Any]], source: str, ioc_type: str, value: str,
             base_tags: List[str], first_seen: Optional[str], last_seen: Optional[str],
             conf: Optional[str]) -> None:
    """Map one ThreatFox IOC into normalized indicator(s).

    Shared by BOTH response shapes (legacy nested + 2026 flat).
    """
    if not value:
        return
    tags = list(base_tags)
    if ioc_type == "ip:port" or (":" in value and not value.startswith("[")):
        ip, _, port = value.rpartition(":")
        try:
            ipaddress.ip_address(ip)
            typ = "ipv6" if ":" in ip else "ipv4"
            out.append(_ind(typ, ip, source, tags + [f"port:{port}"],
                            first_seen=first_seen, last_seen=last_seen, confidence=conf))
            return
        except ValueError:
            pass  # fall through to generic handling
    typ = _hash_type(ioc_type)
    if typ:
        out.append(_ind(typ, value, source, tags + [f"ioc_type:{ioc_type}"],
                        first_seen=first_seen, last_seen=last_seen, confidence=conf))
    elif ioc_type == "domain" or ("." in value and " " not in value and "/" not in value):
        out.append(_ind("domain", value, source, tags,
                        first_seen=first_seen, last_seen=last_seen, confidence=conf))
    elif ioc_type == "url" or value.startswith(("http://", "https://")):
        out.append(_ind("url", value, source, tags,
                        first_seen=first_seen, last_seen=last_seen, confidence=conf))
    else:
        out.append(_ind("other", value, source,
                        tags + [f"ioc_type:{ioc_type or 'unknown'}"],
                        first_seen=first_seen, last_seen=last_seen, confidence=conf))


def parse_threatfox(payload: Any, source: str = "abuse.ch ThreatFox") -> List[Dict[str, Any]]:
    """ThreatFox API get_iocs response.

    Handles BOTH shapes (2026-12-29: the live API verified flat with 13k items):
      * legacy nested: {'data': [{'malware':..., 'iocs': [{'ioc_type','ioc_value',...}]}]}
      * 2026 flat:     {'data': [{'ioc': value, 'ioc_type': t, 'malware_printable':...,
                        'confidence_level': n, 'first_seen'/'last_seen': ...}]}
    """
    if isinstance(payload, dict):
        if str(payload.get("query_status")) != "ok":
            raise ValueError(f"ThreatFox query_status={payload.get('query_status')}")
        items = payload.get("data") or []
    elif isinstance(payload, list):
        items = payload  # tolerate the legacy export shape too
    else:
        raise ValueError("unexpected ThreatFox payload shape")
    out: List[Dict[str, Any]] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        malware = str(item.get("malware_printable") or item.get("malware") or "").strip()
        # old API: 'confidencelevel'; 2026 flat API: 'confidence_level'
        conf_raw = item.get("confidencelevel")
        if conf_raw is None:
            conf_raw = item.get("confidence_level")
        conf = str(conf_raw) if conf_raw is not None else None
        base_tags = [f"malware:{malware}"[:64]] if malware else []
        if item.get("threat_type"):
            base_tags.append(f"threat_type:{item['threat_type']}")
        if item.get("is_compromised"):
            base_tags.append("is_compromised")
        # --- 2026 flat format: one IOC per item ---
        if "ioc" in item:
            _tf_emit(out, source,
                     str(item.get("ioc_type") or "").lower(),
                     str(item.get("ioc") or "").strip(),
                     base_tags,
                     item.get("first_seen"), item.get("last_seen"), conf)
            continue
        # --- legacy nested format ---
        for ioc in (item.get("iocs") or []):
            if not isinstance(ioc, dict):
                continue
            ioc_tags = base_tags + (["reference"] if ioc.get("reference") else [])
            _tf_emit(out, source,
                     str(ioc.get("ioc_type") or "").lower(),
                     str(ioc.get("ioc_value") or "").strip(),
                     ioc_tags,
                     ioc.get("first_seen"),
                     ioc.get("last_seen") or item.get("last_seen_submitted"),
                     conf)
    return out


def parse_urlhaus(payload: Any, source: str = "abuse.ch URLhaus") -> List[Dict[str, Any]]:
    """URLhaus API recent-urls response: {'query_status':'ok','urls':[...]}."""
    if not isinstance(payload, dict):
        raise ValueError("unexpected URLhaus payload shape")
    if str(payload.get("query_status")) != "ok":
        raise ValueError(f"URLhaus query_status={payload.get('query_status')}")
    out: List[Dict[str, Any]] = []
    for u in (payload.get("urls") or []):
        if not isinstance(u, dict):
            continue
        url = str(u.get("url") or "").strip()
        if not url:
            continue
        tags = ["urlhaus"]
        for key, prefix in (("url_status", "status"), ("threat", "threat")):
            v = str(u.get(key) or "").strip()
            if v:
                tags.append(f"{prefix}:{v}"[:64])
        for t in (u.get("tags") or []):
            tags.append(f"tag:{t}"[:64])
        host = ""
        try:
            from urllib.parse import urlparse
            host = urlparse(url).hostname or ""
        except Exception:
            host = ""
        if host:
            tags.append(f"host:{host}"[:80])
        added = str(u.get("date_added") or "").strip() or None
        out.append(_ind("url", url, source, tags,
                        first_seen=added,
                        last_seen=str(u.get("last_online") or added) if (u.get("last_online") or added) else None,
                        confidence=None))
    return out


# --------------------------------------------------------------------------
# User-intel import mirroring (option 3, 2026-12-29): the MISP/STIX/CSV
# import endpoint (/api/dark-web/import) stores into the dark-web monitor
# DB; these parsers mirror the SAME payload into the main iocs store so
# imported intel appears in the indicator browser / map beside synced feeds.
# --------------------------------------------------------------------------

def _ip_type(value: str) -> Optional[str]:
    try:
        addr = ipaddress.ip_address(value)
        return "ipv6" if addr.version == 6 else "ipv4"
    except ValueError:
        return None


def indicators_from_misp(misp_json: Any, source: str = "MISP import") -> List[Dict[str, Any]]:
    """Normalize MISP event JSON attributes into indicator dicts.

    Mirrors threat_intel.Importer.import_from_json's accepted shape:
    {'Event': {'id', 'Attribute': [{'type', 'value', 'confidence', 'Tag'}]}}
    or a list of such events. Unknown attribute types are skipped (never
    guessed); IP types are validated before storage.
    """
    out: List[Dict[str, Any]] = []
    events = misp_json if isinstance(misp_json, list) else [misp_json]
    for event in events:
        if not isinstance(event, dict):
            continue
        event_data = event.get("Event", {})
        if not isinstance(event_data, dict):
            continue
        event_id = event_data.get("id", "unknown")
        for attr in (event_data.get("Attribute") or []):
            if not isinstance(attr, dict):
                continue
            atype = str(attr.get("type", "")).lower().split("|")[0]
            value = str(attr.get("value", "")).strip()
            if not value:
                continue
            if atype in ("ip-dst", "ip-src", "ip"):
                typ = _ip_type(value)
            elif atype in ("domain", "hostname"):
                typ = "domain"
            elif atype in ("md5", "sha1", "sha256"):
                typ = atype
            elif atype == "url":
                typ = "url" if value.startswith(("http://", "https://")) else None
            elif atype == "email":
                typ = "email" if "@" in value else None
            else:
                typ = None  # unknown MISP type: skipped honestly
            if not typ:
                continue
            tags = ["misp-import", f"misp_event:{event_id}"[:48]]
            for tag in (attr.get("Tag") or []):
                if isinstance(tag, dict) and tag.get("name"):
                    tags.append(f"tag:{tag['name']}"[:64])
            conf = attr.get("confidence")
            out.append(_ind(typ, value, source, tags,
                            first_seen=attr.get("first_seen"),
                            last_seen=attr.get("last_seen"),
                            confidence=str(conf) if conf is not None else None))
    return out


def indicators_from_csv_text(text: str, source: str = "CSV import") -> List[Dict[str, Any]]:
    """Normalize the documented import CSV (indicator_value, indicator_type,
    source, confidence, tags, source_ref) into indicator dicts."""
    out: List[Dict[str, Any]] = []
    reader = csv.DictReader(io.StringIO(text))
    for row in reader:
        value = str(row.get("indicator_value", "")).strip()
        if not value:
            continue
        itype = str(row.get("indicator_type", "")).strip().lower()
        if itype == "cidr":
            try:
                ipaddress.ip_network(value, strict=False)
                typ = "cidr"
            except ValueError:
                typ = None
        elif itype in ("ipv4", "ip"):
            typ = _ip_type(value)
            if typ == "ipv6":
                typ = "ipv4"  # row says ipv4; value says v6 -> trust validation
        elif itype == "ipv6":
            typ = "ipv6" if _ip_type(value) == "ipv6" else None
        elif itype in ("domain", "hostname"):
            typ = "domain"
        elif itype in ("md5", "sha1", "sha256"):
            typ = itype
        elif itype in ("url", "uri"):
            typ = "url" if value.startswith(("http://", "https://")) else None
        elif itype == "email":
            typ = "email" if "@" in value else None
        elif itype in ("file_hash", "hash"):
            if re.fullmatch(r"[a-fA-F0-9]{64}", value):
                typ = "sha256"
            elif re.fullmatch(r"[a-fA-F0-9]{40}", value):
                typ = "sha1"
            elif re.fullmatch(r"[a-fA-F0-9]{32}", value):
                typ = "md5"
            else:
                typ = None
        else:
            typ = "other"  # unknown declared type: kept, honestly labeled
        if not typ:
            continue
        tags = ["csv-import"]
        if typ == "other":
            tags.append(f"orig_type:{itype or 'unknown'}"[:64])
        for tag in str(row.get("tags") or "").split(","):
            if tag.strip():
                tags.append(f"tag:{tag.strip()}"[:64])
        row_source = str(row.get("source") or "").strip() or source
        conf = row.get("confidence")
        out.append(_ind(typ, value, row_source, tags,
                        confidence=str(conf) if conf else None))
    return out


def indicators_from_stix(stix: Any, source: str = "STIX import") -> List[Dict[str, Any]]:
    """Normalize STIX 2.1 indicator objects (SHA-256 / domain-name /
    email-addr patterns, mirroring the collector + ipv4-addr bonus)."""
    out: List[Dict[str, Any]] = []
    objects = stix.get("objects", []) if isinstance(stix, dict) else []
    for obj in objects:
        if not isinstance(obj, dict) or obj.get("type") != "indicator":
            continue
        pattern = str(obj.get("pattern", ""))
        value = None
        typ = None
        m = re.search(r"(?:SHA-256|SHA256)'\s*=\s*'([a-fA-F0-9]{64})'", pattern, re.IGNORECASE)
        if m:
            value, typ = m.group(1), "sha256"
        if value is None:
            m = re.search(r"domain-name:value\s*=\s*'([^']+)'", pattern, re.IGNORECASE)
            if m:
                value, typ = m.group(1), "domain"
        if value is None:
            m = re.search(r"email-addr:value\s*=\s*'([^']+)'", pattern, re.IGNORECASE)
            if m:
                value, typ = m.group(1), "email"
        if value is None:
            m = re.search(r"ipv4-addr:value\s*=\s*'([^']+)'", pattern, re.IGNORECASE)
            if m and _ip_type(m.group(1)):
                value, typ = m.group(1), _ip_type(m.group(1))
        if not value or not typ:
            continue
        tags = ["stix-import"]
        stix_id = str(obj.get("id") or "")
        if stix_id:
            tags.append(f"stix_id:{stix_id}"[:64])
        out.append(_ind(typ, value, source, tags,
                        first_seen=obj.get("created"),
                        last_seen=obj.get("modified") or obj.get("created")))
    return out


# --------------------------------------------------------------------------
# Storage: dedup-upsert into iocs + registry updates
# --------------------------------------------------------------------------

def _value_hash(typ: str, value: str) -> str:
    return hashlib.sha256(f"{typ}|{value}".encode("utf-8")).hexdigest()


def _merge_tags(existing_raw: Optional[str], new_tags: Iterable[str]) -> str:
    try:
        existing = json.loads(existing_raw) if existing_raw else []
        if not isinstance(existing, list):
            existing = []
    except (TypeError, json.JSONDecodeError):
        existing = []
    merged = list(dict.fromkeys([str(t) for t in existing] + [str(t) for t in new_tags]))
    return json.dumps(merged[:40])  # cap tag growth


def upsert_indicators(conn: sqlite3.Connection, indicators: List[Dict[str, Any]]) -> Dict[str, int]:
    """Dedup by value_hash; new rows inserted, known rows refreshed.

    first_seen keeps the earliest value; last_seen advances; tags merge as a
    union (capped). Returns {seen (unique), new, updated}.
    """
    now = utc_now()
    seen_hashes = set()
    new_count = 0
    updated_count = 0
    for ind in indicators:
        typ, value = ind["type"], ind["value"]
        if not typ or not value:
            continue
        vh = _value_hash(typ, value)
        if vh in seen_hashes:
            continue  # duplicate within this batch
        seen_hashes.add(vh)
        row = conn.execute(
            "SELECT id, first_seen, last_seen, tags FROM iocs WHERE value_hash=?", (vh,)
        ).fetchone()
        if row:
            rid, prev_first, prev_last, prev_tags = row
            merged = _merge_tags(prev_tags, ind["tags"])
            firsts = [x for x in (prev_first, ind["first_seen"]) if x]
            lasts = [x for x in (prev_last, ind["last_seen"]) if x]
            conn.execute(
                "UPDATE iocs SET tags=?, first_seen=?, last_seen=? WHERE id=?",
                (merged,
                 min(firsts) if firsts else prev_first,
                 max(lasts) if lasts else now,
                 rid))
            updated_count += 1
        else:
            conn.execute(
                """INSERT INTO iocs (type, value, value_hash, source, confidence,
                                     tags, first_seen, last_seen)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (typ, value, vh, ind["source"], ind.get("confidence"),
                 _merge_tags(None, ind["tags"]),
                 ind.get("first_seen") or now, ind.get("last_seen") or now))
            new_count += 1
    conn.commit()
    return {"seen": len(seen_hashes), "new": new_count, "updated": updated_count}


def _registry_upsert(conn: sqlite3.Connection, feed_name: str, definition: Dict[str, Any],
                     status: str, seen: int = 0, new: int = 0, updated: int = 0,
                     error: Optional[str] = None, duration_ms: int = 0) -> None:
    conn.execute(
        """INSERT INTO threat_feed_syncs
               (feed_name, label, url, auth_env, last_sync_at, last_status,
                items_seen, items_new, items_updated, error, total_syncs, last_duration_ms)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
           ON CONFLICT(feed_name) DO UPDATE SET
               label=excluded.label, url=excluded.url, auth_env=excluded.auth_env,
               last_sync_at=excluded.last_sync_at, last_status=excluded.last_status,
               items_seen=excluded.items_seen, items_new=excluded.items_new,
               items_updated=excluded.items_updated, error=excluded.error,
               total_syncs=threat_feed_syncs.total_syncs + 1,
               last_duration_ms=excluded.last_duration_ms""",
        (feed_name, definition.get("label"), definition.get("url"),
         definition.get("auth_env"), utc_now(), status,
         seen, new, updated, error, duration_ms))
    conn.commit()


# --------------------------------------------------------------------------
# Sync runner
# --------------------------------------------------------------------------

def sync_feed(conn: sqlite3.Connection, feed_name: str) -> Dict[str, Any]:
    """Sync ONE feed. Never raises for expected failures - the registry
    records the honest status (ok / error / skipped_no_key)."""
    definition = FEEDS[feed_name]
    started = time.time()
    auth_key = None
    if definition["auth_env"]:
        auth_key = os.getenv(definition["auth_env"], "").strip()
        if not auth_key:
            msg = (f"{definition['auth_env']} not configured - {definition['label']} "
                   f"needs a free abuse.ch account key. Skipped honestly (no fake data).")
            _registry_upsert(conn, feed_name, definition, "skipped_no_key", error=msg)
            return {"feed": feed_name, "status": "skipped_no_key", "error": msg}
    try:
        if definition["kind"] == "threatfox_api":
            raw = _fetch(definition["url"], definition["max_bytes"],
                         auth_key=auth_key, method="POST",
                         json_body={"query": "get_iocs",
                                    "days": int(definition.get("days", 7))})
            indicators = parse_threatfox(json.loads(raw))
        elif definition["kind"] == "urlhaus_api":
            raw = _fetch(definition["url"], definition["max_bytes"], auth_key=auth_key)
            indicators = parse_urlhaus(json.loads(raw))
        else:
            raw = _fetch(definition["url"], definition["max_bytes"])
            if definition["kind"] == "drop_txt":
                indicators = parse_drop(raw)
            elif definition["kind"] == "ip_list":
                indicators = parse_ip_list(raw, definition["label"], "bruteforce-login")
            elif definition["kind"] == "feodo_csv":
                indicators = parse_feodo(raw)
            else:
                raise ValueError(f"unknown feed kind {definition['kind']}")
        counts = upsert_indicators(conn, indicators)
        duration = int((time.time() - started) * 1000)
        _registry_upsert(conn, feed_name, definition, "ok",
                         seen=counts["seen"], new=counts["new"],
                         updated=counts["updated"], duration_ms=duration)
        return {"feed": feed_name, "status": "ok", **counts, "duration_ms": duration}
    except Exception as exc:
        duration = int((time.time() - started) * 1000)
        err = f"{type(exc).__name__}: {str(exc)[:200]}"
        _registry_upsert(conn, feed_name, definition, "error", error=err, duration_ms=duration)
        return {"feed": feed_name, "status": "error", "error": err, "duration_ms": duration}


def enrich_geo(conn: sqlite3.Connection, limit: int = 5000,
               max_rounds: int = 10) -> Dict[str, int]:
    """Attach REAL GeoLite2 geo to IP/CIDR indicators lacking it.

    CIDR blocks are looked up at their network base address and labeled as
    such in the UI (approximate by nature). Unconfigured -> no-op, honest.

    Loops in batches until no un-enriched rows remain (or max_rounds):
    bulk syncs can insert 10k+ rows at once (ThreatFox), and a single
    capped pass would leave the tail without geo for another 6h cycle.
    """
    from . import geoip

    status = geoip.geo_status()
    if not status.get("configured"):
        return {"looked_up": 0, "enriched": 0, "configured": False}
    looked_up = 0
    enriched = 0
    rows: List[tuple] = []
    for _round in range(max_rounds):
        rows = conn.execute(
            "SELECT id, type, value FROM iocs "
            "WHERE type IN ('ipv4','ipv6','cidr') AND geo_country IS NULL "
            "ORDER BY id LIMIT ?", (limit,)
        ).fetchall()
        if not rows:
            break
        looked_up += len(rows)
        enriched += _enrich_rows(conn, rows, geoip)
        conn.commit()
        if len(rows) < limit:
            break
    return {"looked_up": looked_up, "enriched": enriched, "configured": True}


def _enrich_rows(conn: sqlite3.Connection, rows: List[tuple], geoip) -> int:
    enriched = 0
    for row in rows:
        rid, typ, value = row
        lookup_ip = value
        if typ == "cidr":
            try:
                lookup_ip = str(ipaddress.ip_network(value, strict=False).network_address)
            except ValueError:
                continue
        geo = geoip.lookup_ip(lookup_ip)
        asn = geoip.lookup_asn(lookup_ip)
        if not geo and not asn:
            continue
        conn.execute(
            "UPDATE iocs SET geo_country=?, geo_city=?, geo_lat=?, geo_lon=?, "
            "geo_asn=?, geo_asn_org=?, geo_source=? WHERE id=?",
            (geo.get("country") if geo else None,
             geo.get("city") if geo else None,
             geo.get("lat") if geo else None,
             geo.get("lon") if geo else None,
             asn.get("asn") if asn else None,
             asn.get("org") if asn else None,
             (geo or asn or {}).get("source") if (geo or asn) else None,
             rid))
        enriched += 1
    return enriched  # caller commits per round


def sync_all(db_path: Optional[Path] = None, feed_names: Optional[List[str]] = None,
             enrich: bool = True) -> Dict[str, Any]:
    """Sync every feed (or a subset), then geo-enrich. Own connection."""
    from . import geoip

    # NOTE: no load_dotenv() here - the dashboard server loads .env at import
    # time (app.py) and the scanner CLI via db_connect_from_env, so every real
    # entry point already has the credentials. Loading here too would leak the
    # developer's .env into test processes (observed 2026-12-29: real
    # ABUSE_CH_API_KEY defeating the "no key" honesty test).

    path = db_path or resolve_db_path()
    # timeout=30: the scan worker writes concurrently; wait on locks instead
    # of failing the sync with "database is locked".
    conn = sqlite3.connect(str(path), timeout=30)
    try:
        ensure_intel_schema(conn)
        names = feed_names or list(FEEDS.keys())
        results = [sync_feed(conn, name) for name in names if name in FEEDS]
        geo_result = enrich_geo(conn) if enrich else {"configured": False, "skipped": True}
        return {
            "synced_at": utc_now(),
            "results": results,
            "geo": geoip.geo_status() | {"enrichment": geo_result},
            "totals": {
                "feeds_ok": sum(1 for r in results if r["status"] == "ok"),
                "feeds_error": sum(1 for r in results if r["status"] == "error"),
                "feeds_skipped": sum(1 for r in results if r["status"] == "skipped_no_key"),
                "new": sum(r.get("new", 0) for r in results),
                "updated": sum(r.get("updated", 0) for r in results),
            },
        }
    finally:
        conn.close()


_SYNC_REGISTRY_COLS = (
    "feed_name, label, url, auth_env, last_sync_at, last_status, items_seen, "
    "items_new, items_updated, error, total_syncs, last_duration_ms")


def feed_status(conn: sqlite3.Connection) -> List[Dict[str, Any]]:
    """Registry + per-feed honesty state for the UI (no row_factory needed)."""
    rows: Dict[str, Dict[str, Any]] = {}
    try:
        for r in conn.execute(
                f"SELECT {_SYNC_REGISTRY_COLS} FROM threat_feed_syncs").fetchall():
            rows[r[0]] = dict(zip(_SYNC_REGISTRY_COLS.split(", "), r))
    except sqlite3.Error:
        pass  # registry table not created yet - all feeds report never_synced
    out = []
    for name, definition in FEEDS.items():
        entry = rows.get(name) or {
            "feed_name": name, "label": definition.get("label"),
            "url": definition.get("url"), "auth_env": definition.get("auth_env"),
            "last_sync_at": None, "last_status": "never_synced",
            "items_seen": 0, "items_new": 0, "items_updated": 0,
            "error": None, "total_syncs": 0, "last_duration_ms": None,
        }
        entry = dict(entry)
        entry["note"] = definition.get("note")
        entry["key_required"] = bool(definition.get("auth_env"))
        entry["key_configured"] = (
            bool(os.getenv(definition["auth_env"], "").strip())
            if definition.get("auth_env") else None)
        out.append(entry)
    return out
