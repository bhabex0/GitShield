"""Geo-IP enrichment for threat indicators - REAL data only, never invented.

City/country/lat-lon enrichment comes from the official MaxMind GeoLite2-City
database. Three honest states (the UI must render each truthfully):

  1. CONFIGURED   - data/GeoLite2-City.mmdb exists (or GEOLITE2_CITY_PATH
                    points at one). Lookups return real coordinates.
  2. AUTO-SETUP   - GEOLITE2_ACCOUNT_ID + GEOLITE2_LICENSE_KEY env vars set
                    (free MaxMind community signup) -> the database downloads
                    itself on first use via the official update protocol.
  3. NOT SET UP   - nothing configured: geo_status() says so and every
                    lookup returns None. The UI shows "geolocation not
                    configured" - it NEVER guesses coordinates.

GeoLite2-City is free for this defensive use under the MaxMind EULA; the
license key is the user's own and stays in .env (never committed).
"""
from __future__ import annotations

import json
import os
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Dict, Optional

_DB_FILENAME = "GeoLite2-City.mmdb"
_ASN_FILENAME = "GeoLite2-ASN.mmdb"


def _data_dir() -> Path:
    # Read dynamically so deployments/tests can redirect DATA_DIR at runtime.
    return Path(os.getenv("DATA_DIR", str(Path(__file__).resolve().parents[2] / "data")))


_UPDATE_URL = "https://update.maxmind.com/ws/schema.json"
_UA = {"User-Agent": "GitShield-threat-map/0.2 (defensive security tool)"}

_lock = threading.Lock()
_reader = None
_reader_sig: Optional[tuple] = None
_asn_reader = None
_asn_reader_sig: Optional[tuple] = None
_geo_status_cache: Optional[Dict[str, Any]] = None
_geo_status_at: float = 0.0


def db_path() -> Path:
    explicit = os.getenv("GEOLITE2_CITY_PATH", "").strip()
    if explicit:
        return Path(explicit)
    return _data_dir() / _DB_FILENAME


def _file_sig(path: Path) -> Optional[tuple]:
    try:
        st = path.stat()
        return (st.st_size, int(st.st_mtime))
    except OSError:
        return None


def download_database(dest: Optional[Path] = None) -> Dict[str, Any]:
    """Download GeoLite2-City.mmdb with the account's own license key.

    Uses MaxMind's official legacy update protocol (POST credentials ->
    signed download URL). Returns an honest result dict; never raises for
    expected failures (bad key, network) - callers surface the error.
    """
    account_id = os.getenv("GEOLITE2_ACCOUNT_ID", "").strip()
    license_key = os.getenv("GEOLITE2_LICENSE_KEY", "").strip()
    dest = dest or db_path()
    if not account_id or not license_key:
        return {"ok": False,
                "error": "GEOLITE2_ACCOUNT_ID / GEOLITE2_LICENSE_KEY not configured "
                         "(free MaxMind community account required)"}
    try:
        import requests
        resp = requests.post(
            _UPDATE_URL,
            data=json.dumps({"username": account_id, "password": license_key,
                             "product": "GeoLite2-City", "edition_id": None}),
            headers={**_UA, "Content-Type": "application/json"},
            timeout=(8, 30),
        )
        resp.raise_for_status()
        meta = resp.json()
        files = meta.get("files") or {}
        city = files.get("geoip2-city") or {}
        url = city.get("download_url")
        if not url:
            return {"ok": False, "error": "MaxMind response contained no city download URL"}
        dl = requests.get(url, headers=_UA, timeout=(10, 120), stream=True)
        dl.raise_for_status()
        dest.parent.mkdir(parents=True, exist_ok=True)
        tmp_fd, tmp_name = tempfile.mkstemp(dir=str(dest.parent), suffix=".tmp")
        try:
            with os.fdopen(tmp_fd, "wb") as fh:
                for chunk in dl.iter_content(1 << 16):
                    fh.write(chunk)
            dl.close()
            os.replace(tmp_name, dest)  # atomic: never leave a half DB
        except BaseException:
            Path(tmp_name).unlink(missing_ok=True)
            raise
        return {"ok": True, "path": str(dest), "size": dest.stat().st_size}
    except Exception as exc:
        return {"ok": False, "error": f"{type(exc).__name__}: {str(exc)[:160]}"}


def get_reader():
    """Lazy GeoLite2 reader; reloads when the database file changes."""
    global _reader, _reader_sig
    path = db_path()
    sig = _file_sig(path)
    if sig is None:
        # Not present: try one self-setup download if credentials exist.
        creds = (os.getenv("GEOLITE2_ACCOUNT_ID", "").strip()
                 and os.getenv("GEOLITE2_LICENSE_KEY", "").strip())
        if creds:
            result = download_database()
            if result.get("ok"):
                sig = _file_sig(path)
        if sig is None:
            return None
    with _lock:
        if _reader is not None and _reader_sig == sig:
            return _reader
        try:
            from geoip2.database import Reader
            _reader = Reader(str(path))
            _reader_sig = sig
            return _reader
        except Exception:
            _reader = None
            _reader_sig = None
            return None


def _maxmind_lookup(ip: str) -> Optional[Dict[str, Any]]:
    """Real GeoLite2 lookup via the MaxMind .mmdb reader. Never estimated."""
    import ipaddress

    reader = get_reader()
    if reader is None or not ip:
        return None
    try:
        addr = ipaddress.ip_address(ip.strip())
        resp = reader.city(str(addr))
    except Exception:
        return None
    out: Dict[str, Any] = {
        "country": None, "city": None, "lat": None, "lon": None,
    }
    try:
        if resp.country and resp.country.iso_code:
            out["country"] = resp.country.iso_code
            if resp.country.name:
                out["country_name"] = resp.country.name
    except Exception:
        pass
    try:
        if resp.city and resp.city.name:
            out["city"] = resp.city.name
    except Exception:
        pass
    try:
        if resp.location:
            out["lat"] = resp.location.latitude
            out["lon"] = resp.location.longitude
    except Exception:
        pass
    if not any(out.get(k) for k in ("country", "city", "lat", "lon")):
        return None  # honest: the DB has nothing real for this address
    out["source"] = "GeoLite2-City (MaxMind)"
    return out


def lookup_ip(ip: str) -> Optional[Dict[str, Any]]:
    """Real IP geolocation lookup.

    Prefers the self-hosted geolocation DB (GeoLite2-City CSVs built into
    data/geolocation_own.db via scanner.geo_own_db) - no license key and no
    network required at lookup time. Falls back to the MaxMind .mmdb reader
    when the own DB has nothing for the address (or isn't built).

    Coordinates always come from a real database or nowhere - never estimated.
    """
    if not ip:
        return None
    ip = ip.strip()

    # 1) Own self-hosted DB first (offline, no credentials).
    from . import geo_own_db
    own = geo_own_db.lookup_ip(ip)
    if own:
        return own

    # 2) MaxMind .mmdb fallback (needs GEOLITE2_ACCOUNT_ID/LICENSE_KEY).
    return _maxmind_lookup(ip)


def asn_db_path() -> Path:
    explicit = os.getenv("GEOLITE2_ASN_PATH", "").strip()
    if explicit:
        return Path(explicit)
    return _data_dir() / _ASN_FILENAME


def get_asn_reader():
    """Lazy GeoLite2-ASN reader (optional database; honest None when absent)."""
    global _asn_reader, _asn_reader_sig
    path = asn_db_path()
    sig = _file_sig(path)
    if sig is None:
        return None
    with _lock:
        if _asn_reader is not None and _asn_reader_sig == sig:
            return _asn_reader
        try:
            from geoip2.database import Reader
            _asn_reader = Reader(str(path))
            _asn_reader_sig = sig
            return _asn_reader
        except Exception:
            _asn_reader = None
            _asn_reader_sig = None
            return None


def lookup_asn(ip: str) -> Optional[Dict[str, Any]]:
    """Real GeoLite2-ASN lookup (autonomous system number + organisation).

    Returns None when the ASN database is absent or has no record - the
    value is never estimated.
    """
    import ipaddress

    reader = get_asn_reader()
    if reader is None or not ip:
        return None
    try:
        addr = ipaddress.ip_address(ip.strip())
        resp = reader.asn(str(addr))
    except Exception:
        return None
    out: Dict[str, Any] = {"asn": None, "org": None}
    try:
        out["asn"] = (int(resp.autonomous_system_number)
                      if resp.autonomous_system_number else None)
    except Exception:
        pass
    try:
        out["org"] = str(resp.autonomous_system_organization or "").strip() or None
    except Exception:
        pass
    if out["asn"] is None and not out["org"]:
        return None
    out["source"] = "GeoLite2-ASN (MaxMind)"
    return out


def geo_status() -> Dict[str, Any]:
    """Honest configuration state for the UI (cached 60s).

    Reports the self-hosted geolocation DB (own CSVs -> SQLite) first, then
    the MaxMind .mmdb fallback. At least one configured means lookups work.
    """
    global _geo_status_cache, _geo_status_at
    now = time.time()
    if _geo_status_cache and now - _geo_status_at < 60:
        return dict(_geo_status_cache)

    from . import geo_own_db

    own_status = geo_own_db.geo_status()
    mmdb_path = db_path()
    mmdb_exists = mmdb_path.exists()

    status: Dict[str, Any] = {
        "configured": bool(own_status.get("configured") or mmdb_exists),
        "source": None,
        "db_path": str(mmdb_path),
        "db_exists": mmdb_exists,
        "asn_db_exists": asn_db_path().exists(),
        "auto_setup_creds": bool(
            os.getenv("GEOLITE2_ACCOUNT_ID", "").strip()
            and os.getenv("GEOLITE2_LICENSE_KEY", "").strip()),
        "error": None,
        "hint": None,
        "own_db": own_status,
    }

    if own_status.get("configured"):
        status["configured"] = True
        status["source"] = own_status.get("source") or "GitShield own DB (GeoLite2-City local CSV)"
        status["counts"] = own_status.get("counts")
        status["built_at"] = own_status.get("built_at")
    elif mmdb_exists:
        status["configured"] = True
        status["source"] = "GeoLite2-City (MaxMind) local file"
        status["size_mb"] = round(mmdb_path.stat().st_size / (1024 * 1024), 1)
    else:
        status["hint"] = (
            "Run `python -m scanner.geo_own_db build` to build the self-hosted "
            "geolocation database from the local GeoLite2-City CSVs in data/ "
            "(no license key required), OR place GeoLite2-City.mmdb in data/ / "
            "set GEOLITE2_ACCOUNT_ID + GEOLITE2_LICENSE_KEY for MaxMind. "
            "Until then, IP lookups return no geolocation - nothing is invented."
        )
    _geo_status_cache = status
    _geo_status_at = now
    return dict(status)
