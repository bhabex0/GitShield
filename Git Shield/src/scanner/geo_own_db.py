"""Self-hosted IP geolocation database built from local GeoLite2 CSVs.

This module builds and queries an *own* geolocation database - no MaxMind
license key, no external download, no network required at lookup time - from
the GeoLite2-City CSV files already shipped in data/:

  * GeoLite2-City-Blocks-IPv4.csv   (network -> geoname_id + lat/lon)
  * GeoLite2-City-Blocks-IPv6.csv   (same, IPv6)
  * GeoLite2-City-Locations-en.csv  (geoname_id -> country, city, ...)

Honesty contract (user directive 2026-12-28): coordinates come from the
database or nowhere. If the DB isn't built, lookups return None - never
guessed, never estimated.

Build once (offline, from the local CSVs):

    python -m scanner.geo_own_db build

The database lives at data/geolocation_own.db (overridable via
GEOLOCATION_OWN_DB_PATH or GEOLOCATION_OWN_DB_DIR).

Usage:

    from scanner.geo_own_db import lookup_ip, geo_status, build_database
    geo = lookup_ip("8.8.8.8")
    # {"country":"US","city":"Mountain View","lat":37.4056,"lon":-122.0775,
    #  "source":"GitShield own DB (GeoLite2-City)", ...}
"""

from __future__ import annotations

import csv
import ipaddress
import os
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

_DB_FILENAME = "geolocation_own.db"
_CSV_DIR_ENV = "GEOLOCATION_OWN_DB_DIR"   # dir containing the GeoLite2 CSVs
_DB_PATH_ENV = "GEOLOCATION_OWN_DB_PATH"  # explicit path to the own DB

_locations_csv = "GeoLite2-City-Locations-en.csv"
_blocks_ipv4_csv = "GeoLite2-City-Blocks-IPv4.csv"
_blocks_ipv6_csv = "GeoLite2-City-Blocks-IPv6.csv"

_lock = threading.Lock()
_conn = None
_conn_path: Optional[Path] = None
_status_cache: Optional[Dict[str, Any]] = None
_status_at: float = 0.0


# ---------------------------------------------------------------------------
# Path resolution
# ---------------------------------------------------------------------------

def _csv_dir() -> Path:
    explicit = os.getenv(_CSV_DIR_ENV, "").strip()
    if explicit:
        return Path(explicit)
    # Default: data/ next to the project root (src/scanner/ -> parents[2])
    return Path(os.getenv("DATA_DIR", str(Path(__file__).resolve().parents[2] / "data")))


def db_path() -> Path:
    explicit = os.getenv(_DB_PATH_ENV, "").strip()
    if explicit:
        return Path(explicit)
    return _csv_dir() / _DB_FILENAME


# ---------------------------------------------------------------------------
# IP <-> integer helpers
# ---------------------------------------------------------------------------

_INT64_OFFSET = 1 << 63  # 2^63: map unsigned 64-bit into signed 64-bit range


def _ipv4_int(ip: str) -> Optional[int]:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return None
    if addr.version != 4:
        return None
    return int(addr)


def _ipv6_parts(ip: str) -> Optional[Tuple[int, int]]:
    """Split a 128-bit IPv6 into (high64, low64) as *signed* 64-bit ints.

    SQLite INTEGER is signed 64-bit, so an unsigned 64-bit half can overflow.
    Subtracting 2^63 from both stored values and the query value preserves
    ordering, so range comparisons remain correct.
    """
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return None
    if addr.version != 6:
        return None
    v = int(addr)
    mask = (1 << 64) - 1
    high = ((v >> 64) & mask) - _INT64_OFFSET
    low = (v & mask) - _INT64_OFFSET
    return (high, low)


def _s64(u: int) -> int:
    """Map an unsigned 64-bit int into the signed 64-bit range (order-preserving)."""
    return u - _INT64_OFFSET


# ---------------------------------------------------------------------------
# Schema
# ---------------------------------------------------------------------------

_LOCATIONS_DDL = """
CREATE TABLE IF NOT EXISTS geo_locations (
    geoname_id INTEGER PRIMARY KEY,
    locale_code TEXT,
    continent_code TEXT,
    continent_name TEXT,
    country_iso_code TEXT,
    country_name TEXT,
    subdivision_1_iso_code TEXT,
    subdivision_1_name TEXT,
    subdivision_2_iso_code TEXT,
    subdivision_2_name TEXT,
    city_name TEXT,
    metro_code INTEGER,
    time_zone TEXT,
    is_in_eu INTEGER
);
"""

_BLOCKS_IPV4_DDL = """
CREATE TABLE IF NOT EXISTS geo_blocks_ipv4 (
    network_start INTEGER NOT NULL,
    network_end   INTEGER NOT NULL,
    geoname_id INTEGER,
    registered_country_geoname_id INTEGER,
    latitude REAL,
    longitude REAL,
    accuracy_radius INTEGER
);
CREATE INDEX IF NOT EXISTS idx_geo_blocks_ipv4_range
    ON geo_blocks_ipv4(network_start, network_end);
CREATE INDEX IF NOT EXISTS idx_geo_blocks_ipv4_geoname
    ON geo_blocks_ipv4(geoname_id);
"""

_BLOCKS_IPV6_DDL = """
CREATE TABLE IF NOT EXISTS geo_blocks_ipv6 (
    start_high INTEGER NOT NULL,
    start_low  INTEGER NOT NULL,
    end_high   INTEGER NOT NULL,
    end_low    INTEGER NOT NULL,
    geoname_id INTEGER,
    latitude REAL,
    longitude REAL,
    accuracy_radius INTEGER
);
CREATE INDEX IF NOT EXISTS idx_geo_blocks_ipv6_range
    ON geo_blocks_ipv6(start_high, start_low);
CREATE INDEX IF NOT EXISTS idx_geo_blocks_ipv6_geoname
    ON geo_blocks_ipv6(geoname_id);
"""

_META_DDL = """
CREATE TABLE IF NOT EXISTS geo_meta (
    key TEXT PRIMARY KEY,
    value TEXT
);
"""


# ---------------------------------------------------------------------------
# Build
# ---------------------------------------------------------------------------

def _parse_location_row(row: Dict[str, str]) -> Tuple[Any, ...]:
    return (
        int(row["geoname_id"]) if row.get("geoname_id") else None,
        row.get("locale_code") or None,
        row.get("continent_code") or None,
        row.get("continent_name") or None,
        row.get("country_iso_code") or None,
        row.get("country_name") or None,
        row.get("subdivision_1_iso_code") or None,
        row.get("subdivision_1_name") or None,
        row.get("subdivision_2_iso_code") or None,
        row.get("subdivision_2_name") or None,
        row.get("city_name") or None,
        int(row["metro_code"]) if row.get("metro_code") else None,
        row.get("time_zone") or None,
        int(row["is_in_european_union"]) if row.get("is_in_european_union") else None,
    )


def _parse_block_row(row: Dict[str, str]) -> Tuple[Any, ...]:
    def net_range(network: str) -> Optional[Tuple[int, int]]:
        try:
            net = ipaddress.ip_network(network, strict=False)
        except ValueError:
            return None
        if net.version == 4:
            return int(net.network_address), int(net.broadcast_address)
        return None

    def v6_range(network: str) -> Optional[Tuple[int, int, int, int]]:
        try:
            net = ipaddress.ip_network(network, strict=False)
        except ValueError:
            return None
        if net.version != 6:
            return None
        s = int(net.network_address)
        e = int(net.broadcast_address)
        mask = (1 << 64) - 1
        return (s >> 64) & mask, s & mask, (e >> 64) & mask, e & mask

    # 'network' is a CSV column - read it from `row` (the bare name was an
    # undefined variable: F821 NameError landmine; audit 2026-12-30)
    return (row.get("network"), net_range, v6_range)


def build_database(csv_dir: Optional[Path] = None, db_path_arg: Optional[Path] = None) -> Dict[str, Any]:
    """Build (or rebuild) the own geolocation SQLite database from local CSVs.

    Idempotent: rebuilds the tables from scratch each call. Returns an honest
    result dict with row counts; never raises for expected file/format issues
    (callers surface the error).
    """
    csv_dir = csv_dir or _csv_dir()
    dest = db_path_arg or db_path()
    dest.parent.mkdir(parents=True, exist_ok=True)

    locations_csv = csv_dir / _locations_csv
    blocks_ipv4_csv = csv_dir / _blocks_ipv4_csv
    blocks_ipv6_csv = csv_dir / _blocks_ipv6_csv

    missing = [str(p) for p in (locations_csv, blocks_ipv4_csv, blocks_ipv6_csv) if not p.exists()]
    if missing:
        return {
            "ok": False,
            "error": f"GeoLite2 CSV files not found: {', '.join(missing)}. "
            "Place them in data/ (or set GEOLOCATION_OWN_DB_DIR).",
            "path": str(dest),
        }

    conn = sqlite3.connect(str(dest), timeout=30)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    try:
        conn.executescript(_LOCATIONS_DDL + _BLOCKS_IPV4_DDL + _BLOCKS_IPV6_DDL + _META_DDL)
        conn.execute("DELETE FROM geo_locations")
        conn.execute("DELETE FROM geo_blocks_ipv4")
        conn.execute("DELETE FROM geo_blocks_ipv6")
        conn.execute("DELETE FROM geo_meta")

        # ---- locations ----
        loc_count = 0
        with locations_csv.open("r", encoding="utf-8", newline="") as fh:
            reader = csv.DictReader(fh)
            batch = []
            for row in reader:
                batch.append(_parse_location_row(row))
                if len(batch) >= 10000:
                    conn.executemany(
                        "INSERT INTO geo_locations VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                        batch)
                    loc_count += len(batch)
                    batch = []
            if batch:
                conn.executemany(
                    "INSERT INTO geo_locations VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    batch)
                loc_count += len(batch)

        # ---- IPv4 blocks ----
        v4_count = 0
        with blocks_ipv4_csv.open("r", encoding="utf-8", newline="") as fh:
            reader = csv.DictReader(fh)
            batch = []
            for row in reader:
                network = (row.get("network") or "").strip()
                rng = ipaddress.ip_network(network, strict=False) if network else None
                if rng is None or rng.version != 4:
                    continue
                gn = int(row["geoname_id"]) if row.get("geoname_id") else None
                lat = _float(row.get("latitude"))
                lon = _float(row.get("longitude"))
                acc = _int(row.get("accuracy_radius"))
                batch.append((
                    int(rng.network_address), int(rng.broadcast_address),
                    gn, _int(row.get("registered_country_geoname_id")),
                    lat, lon, acc))
                if len(batch) >= 20000:
                    conn.executemany(
                        "INSERT INTO geo_blocks_ipv4 VALUES (?,?,?,?,?,?,?)",
                        batch)
                    v4_count += len(batch)
                    batch = []
            if batch:
                conn.executemany(
                    "INSERT INTO geo_blocks_ipv4 VALUES (?,?,?,?,?,?,?)",
                    batch)
                v4_count += len(batch)

        # ---- IPv6 blocks ----
        v6_count = 0
        with blocks_ipv6_csv.open("r", encoding="utf-8", newline="") as fh:
            reader = csv.DictReader(fh)
            batch = []
            for row in reader:
                network = (row.get("network") or "").strip()
                try:
                    rng = ipaddress.ip_network(network, strict=False) if network else None
                except ValueError:
                    rng = None
                if rng is None or rng.version != 6:
                    continue
                gn = int(row["geoname_id"]) if row.get("geoname_id") else None
                lat = _float(row.get("latitude"))
                lon = _float(row.get("longitude"))
                acc = _int(row.get("accuracy_radius"))
                s = int(rng.network_address)
                e = int(rng.broadcast_address)
                batch.append((
                    _s64(s >> 64), _s64(s & ((1 << 64) - 1)),
                    _s64(e >> 64), _s64(e & ((1 << 64) - 1)),
                    gn, lat, lon, acc))
                if len(batch) >= 20000:
                    conn.executemany(
                        "INSERT INTO geo_blocks_ipv6 VALUES (?,?,?,?,?,?,?,?)",
                        batch)
                    v6_count += len(batch)
                    batch = []
            if batch:
                conn.executemany(
                    "INSERT INTO geo_blocks_ipv6 VALUES (?,?,?,?,?,?,?,?)",
                    batch)
                v6_count += len(batch)

        built = datetime_utc_now()
        conn.execute(
            "INSERT INTO geo_meta (key, value) VALUES ('built_at', ?), ('source', ?)",
            (built, "GeoLite2-City (MaxMind) local CSV -> own SQLite DB"))
        conn.commit()

        # Analyze for the query planner.
        conn.execute("ANALYZE")
        conn.commit()
    finally:
        conn.close()

    # Invalidate caches so the next lookup opens the fresh DB.
    global _conn, _conn_path, _status_cache, _status_at
    with _lock:
        _conn = None
        _conn_path = None
        _status_cache = None
        _status_at = 0.0

    return {
        "ok": True,
        "path": str(dest),
        "source": "GeoLite2-City (MaxMind) local CSV",
        "built_at": built,
        "locations": loc_count,
        "blocks_ipv4": v4_count,
        "blocks_ipv6": v6_count,
    }


def _float(v: Any) -> Optional[float]:
    if v is None or str(v).strip() == "":
        return None
    try:
        return float(v)
    except ValueError:
        return None


def _int(v: Any) -> Optional[int]:
    if v is None or str(v).strip() == "":
        return None
    try:
        return int(float(v))
    except ValueError:
        return None


def datetime_utc_now() -> str:
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


# ---------------------------------------------------------------------------
# Connection
# ---------------------------------------------------------------------------

def _get_conn() -> Optional[sqlite3.Connection]:
    global _conn, _conn_path
    path = db_path()
    with _lock:
        if _conn is not None and _conn_path == path:
            return _conn
        if not path.exists():
            _conn = None
            _conn_path = None
            return None
        try:
            # check_same_thread=False: FastAPI serves endpoints from a thread
            # pool, so a cached connection must be usable across threads
            # (sqlite3 is compiled in SERIALIZE mode - library-level safety;
            # observed crash 2026-12-29: 'SQLite objects created in a thread
            # can only be used in that same thread').
            c = sqlite3.connect(str(path), timeout=30, check_same_thread=False)
            c.row_factory = sqlite3.Row
            _conn = c
            _conn_path = path
            return c
        except sqlite3.Error:
            _conn = None
            _conn_path = None
            return None


# ---------------------------------------------------------------------------
# Lookup
# ---------------------------------------------------------------------------

def _location_row(conn: sqlite3.Connection, geoname_id: Optional[int]) -> Optional[Dict[str, Any]]:
    if not geoname_id:
        return None
    row = conn.execute(
        "SELECT country_iso_code, country_name, subdivision_1_name, subdivision_2_name, "
        "city_name, time_zone, is_in_eu FROM geo_locations WHERE geoname_id = ?",
        (geoname_id,)).fetchone()
    if not row:
        return None
    return dict(row)


def lookup_ip(ip: str) -> Optional[Dict[str, Any]]:
    """Real lookup in the own geolocation DB.

    Returns None when the DB is absent or the address is not covered - never
    estimated. Prefers the most specific matching block.
    """
    if not ip:
        return None
    ip = ip.strip()

    conn = _get_conn()
    if conn is None:
        return None

    try:
        # ---- IPv4 ----
        ipv4 = _ipv4_int(ip)
        if ipv4 is not None:
            row = conn.execute(
                """SELECT b.geoname_id, b.latitude, b.longitude, b.accuracy_radius,
                          b.registered_country_geoname_id
                   FROM geo_blocks_ipv4 b
                   WHERE b.network_start <= ? AND b.network_end >= ?
                   ORDER BY b.network_start DESC
                   LIMIT 1""", (ipv4, ipv4)).fetchone()
            if row:
                return _assemble(conn, row, ip)
            return None  # honest: not covered

        # ---- IPv6 ----
        parts = _ipv6_parts(ip)
        if parts is not None:
            high, low = parts
            row = conn.execute(
                """SELECT b.geoname_id, b.latitude, b.longitude, b.accuracy_radius,
                          b.registered_country_geoname_id,
                          b.start_high, b.start_low, b.end_high, b.end_low
                   FROM geo_blocks_ipv6 b
                   WHERE (b.start_high < ?) OR (b.start_high = ? AND b.start_low <= ?)
                   ORDER BY b.start_high DESC, b.start_low DESC
                   LIMIT 1""", (high, high, low)).fetchone()
            if row:
                # Verify the address is actually within [start, end].
                end_high = row["end_high"]
                end_low = row["end_low"]
                in_range = (end_high > high) or (end_high == high and end_low >= low)
                if in_range:
                    return _assemble(conn, row, ip)
            return None  # honest: not covered

        return None
    except sqlite3.Error:
        return None


def _assemble(conn: sqlite3.Connection, row: sqlite3.Row, ip: str) -> Dict[str, Any]:
    loc = _location_row(conn, row["geoname_id"]) if row["geoname_id"] else None
    country_iso = (loc and loc.get("country_iso_code")) or None
    country_name = (loc and loc.get("country_name")) or None
    city = (loc and loc.get("city_name")) or None
    subdivision_1 = (loc and loc.get("subdivision_1_name")) or None
    subdivision_2 = (loc and loc.get("subdivision_2_name")) or None
    out: Dict[str, Any] = {
        "country": country_iso,
        "country_name": country_name,
        "city": city,
        "subdivision_1": subdivision_1,
        "subdivision_2": subdivision_2,
        "lat": row["latitude"],
        "lon": row["longitude"],
        "accuracy_radius": row["accuracy_radius"],
        "ip": ip,
        "source": "GitShield own DB (GeoLite2-City)",
    }
    # A human-friendly location string.
    parts = [p for p in (city, subdivision_1, country_name) if p]
    out["location"] = ", ".join(parts) if parts else None
    return out


# ---------------------------------------------------------------------------
# Status
# ---------------------------------------------------------------------------

def geo_status() -> Dict[str, Any]:
    """Honest configuration state for the UI (cached 60s)."""
    global _status_cache, _status_at
    now = time.time()
    if _status_cache and now - _status_at < 60:
        return dict(_status_cache)
    path = db_path()
    status: Dict[str, Any] = {
        "configured": False,
        "source": None,
        "db_path": str(path),
        "db_exists": path.exists(),
        "own_db": True,
        "error": None,
        "hint": None,
        "counts": None,
    }
    if status["db_exists"]:
        conn = _get_conn()
        try:
            if conn is not None:
                status["configured"] = True
                status["source"] = "GitShield own DB (GeoLite2-City local CSV)"
                locs = conn.execute("SELECT COUNT(*) FROM geo_locations").fetchone()[0]
                v4 = conn.execute("SELECT COUNT(*) FROM geo_blocks_ipv4").fetchone()[0]
                v6 = conn.execute("SELECT COUNT(*) FROM geo_blocks_ipv6").fetchone()[0]
                status["counts"] = {"locations": locs, "blocks_ipv4": v4, "blocks_ipv6": v6}
                row = conn.execute("SELECT value FROM geo_meta WHERE key='built_at'").fetchone()
                if row:
                    status["built_at"] = row[0]
        finally:
            # The cached connection is shared (module-level); do NOT close it
            # here, and never close None (AttributeError on open failure).
            pass
    else:
        status["hint"] = (
            "Run `python -m scanner.geo_own_db build` to build the self-hosted "
            "geolocation database from the local GeoLite2-City CSVs in data/. "
            "Until then, IP lookups return no geolocation - nothing is invented."
        )
    _status_cache = status
    _status_at = now
    return dict(status)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def _cli_build(argv: list[str]) -> int:
    csv_dir = None
    db_arg = None
    i = 0
    while i < len(argv):
        if argv[i] == "--csv-dir" and i + 1 < len(argv):
            csv_dir = Path(argv[i + 1]); i += 2
        elif argv[i] == "--db" and i + 1 < len(argv):
            db_arg = Path(argv[i + 1]); i += 2
        else:
            i += 1
    result = build_database(csv_dir=csv_dir, db_path_arg=db_arg)
    if result.get("ok"):
        print(f"[geo_own_db] built: {result['path']}")
        print(f"  locations={result.get('locations')} blocks_ipv4={result.get('blocks_ipv4')} "
              f"blocks_ipv6={result.get('blocks_ipv6')}")
        return 0
    print(f"[geo_own_db] FAILED: {result.get('error')}")
    return 1


def main(argv: list[str] | None = None) -> int:
    argv = list(argv or [])
    if not argv:
        print("usage: python -m scanner.geo_own_db build [--csv-dir DIR] [--db PATH]")
        print("       python -m scanner.geo_own_db status")
        return 1
    cmd = argv[0]
    if cmd == "build":
        return _cli_build(argv[1:])
    if cmd == "status":
        import json
        print(json.dumps(geo_status(), indent=2))
        return 0
    print(f"unknown command: {cmd}")
    return 1


if __name__ == "__main__":
    import sys
    raise SystemExit(main(sys.argv[1:]))
