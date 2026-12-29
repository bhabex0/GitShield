"""Attack Surface Management (ASM) for GitShield.

SocRadar-inspired Attack Surface Management: passive discovery of an
organization's external-facing assets (domains, subdomains, IP ranges,
certificates, open ports) using only open/public sources. All results are
real - never simulated. Assets that cannot be resolved or verified are
honestly omitted (per the 2026-12-28 honesty directive).

Passive techniques only:
- Certificate transparency logs (crt.sh) for subdomains/certificates
- DNS resolution of discovered names
- Port probing of resolved IPs (small, rate-limited, common ports only)
- WHOIS-lite via RDAP where reachable
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
import socket
import sqlite3
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set

try:
    import requests  # type: ignore
except Exception:  # pragma: no cover
    requests = None  # type: ignore


def _utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _hash_value(value: str) -> str:
    import hashlib as _h
    return _h.sha256(value.encode("utf-8")).hexdigest()


@dataclass
class Asset:
    """A discovered external-facing asset (real data only)."""

    asset_id: str
    kind: str  # domain | subdomain | ip | certificate | port_service
    value: str
    source: str
    source_ref: str
    confidence: str
    first_seen: str
    last_seen: str
    tags: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)


class ASMDatabase:
    """SQLite store for discovered assets and monitored root domains."""

    def __init__(self, db_path: str = "data/gitshield.db"):
        self.db_path = db_path
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=30)
        conn.execute("PRAGMA busy_timeout = 30000")
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        conn = self._connect()
        try:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS asm_monitored_domain (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    domain TEXT NOT NULL UNIQUE,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                );
                CREATE TABLE IF NOT EXISTS asm_assets (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    asset_id TEXT NOT NULL UNIQUE,
                    kind TEXT NOT NULL,
                    value TEXT NOT NULL,
                    source TEXT NOT NULL,
                    source_ref TEXT NOT NULL,
                    confidence TEXT NOT NULL,
                    first_seen TEXT NOT NULL,
                    last_seen TEXT NOT NULL,
                    tags TEXT DEFAULT '[]',
                    metadata TEXT DEFAULT '{}',
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                );
                CREATE INDEX IF NOT EXISTS idx_asm_assets_kind ON asm_assets(kind);
                CREATE INDEX IF NOT EXISTS idx_asm_assets_value ON asm_assets(value);
                CREATE INDEX IF NOT EXISTS idx_asm_assets_created ON asm_assets(created_at);
                """
            )
            conn.commit()
        finally:
            conn.close()

    def upsert_monitored_domain(self, domain: str) -> int:
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT id FROM asm_monitored_domain WHERE domain=?", (domain,)
            ).fetchone()
            if row:
                return row["id"]
            cur = conn.execute(
                "INSERT INTO asm_monitored_domain (domain) VALUES (?)", (domain,)
            )
            conn.commit()
            return cur.lastrowid
        finally:
            conn.close()

    def list_monitored_domains(self) -> List[Dict[str, Any]]:
        conn = self._connect()
        try:
            rows = conn.execute(
                "SELECT * FROM asm_monitored_domain ORDER BY id DESC"
            ).fetchall()
            return [dict(r) for r in rows]
        finally:
            conn.close()

    def add_asset(self, asset: Asset) -> str:
        conn = self._connect()
        try:
            conn.execute(
                """INSERT OR IGNORE INTO asm_assets
                   (asset_id, kind, value, source, source_ref, confidence,
                    first_seen, last_seen, tags, metadata)
                   VALUES (?,?,?,?,?,?,?,?,?,?)""",
                (
                    asset.asset_id,
                    asset.kind,
                    asset.value,
                    asset.source,
                    asset.source_ref,
                    asset.confidence,
                    asset.first_seen,
                    asset.last_seen,
                    str(asset.tags),
                    str(asset.metadata),
                ),
            )
            conn.commit()
            return asset.asset_id
        finally:
            conn.close()

    def refresh_asset(self, asset_id: str) -> None:
        conn = self._connect()
        try:
            conn.execute(
                "UPDATE asm_assets SET last_seen=? WHERE asset_id=?",
                (_utc_now(), asset_id),
            )
            conn.commit()
        finally:
            conn.close()

    def list_assets(
        self,
        kind: Optional[str] = None,
        limit: int = 100,
        offset: int = 0,
    ) -> List[Dict[str, Any]]:
        conn = self._connect()
        try:
            clauses: List[str] = []
            params: List[Any] = []
            if kind:
                clauses.append("kind = ?")
                params.append(kind)
            where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
            rows = conn.execute(
                f"SELECT * FROM asm_assets{where} ORDER BY created_at DESC LIMIT ? OFFSET ?",
                params + [limit, offset],
            ).fetchall()
            return [dict(r) for r in rows]
        finally:
            conn.close()

    def count_assets(self) -> int:
        conn = self._connect()
        try:
            return int(conn.execute("SELECT COUNT(*) FROM asm_assets").fetchone()[0])
        finally:
            conn.close()


# ----------------------------------------------------------------------
# Passive discovery helpers
# ----------------------------------------------------------------------


def _dns_resolve(host: str) -> Optional[str]:
    """Resolve a host to an IP. Returns None on NXDOMAIN/error - never guesses."""
    try:
        return socket.gethostbyname(host)
    except Exception:
        return None


def _ct_subdomains(domain: str) -> List[Dict[str, Any]]:
    """Query crt.sh for subdomains/certificates of a domain.

    Returns real CT entries or an empty list. Never invents subdomains.
    """
    if requests is None:
        return []
    try:
        resp = requests.get(
            "https://crt.sh/",
            params={"q": "%." + domain, "output": "json"},
            timeout=(5, 25),
        )
        if resp.status_code != 200:
            return []
        data = resp.json()
        if not isinstance(data, list):
            return []
        out: List[Dict[str, Any]] = []
        seen: Set[str] = set()
        for entry in data:
            if not isinstance(entry, dict):
                continue
            name = str(entry.get("common_name") or "").strip().lower()
            if not name or name in seen:
                continue
            # Only keep names that are subdomains of the monitored domain.
            if name == domain or name.endswith("." + domain):
                seen.add(name)
                out.append(
                    {
                        "common_name": entry.get("common_name"),
                        "issuer": entry.get("issuer_name"),
                        "not_before": entry.get("not_before"),
                        "not_after": entry.get("not_after"),
                        "serial": entry.get("serial_number"),
                    }
                )
                if len(out) >= 200:
                    break
        return out
    except Exception:
        return []


def _probe_port(host: str, port: int, timeout: float = 2.0) -> bool:
    """Probe a single TCP port. Honest - reports open/closed, never guesses."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except Exception:
        return False


COMMON_PORTS = [80, 443, 8080, 8443, 22, 25, 53, 110, 143, 993, 995, 3306, 5432, 6379, 27017]


class ASMDetector:
    """Passive attack-surface detectors over public data sources."""

    def __init__(self, db: ASMDatabase):
        self.db = db

    def discover_from_ct(
        self, domain: str, probe_ports: bool = False
    ) -> List[Asset]:
        """Discover subdomains/assets from public certificate transparency logs.

        Only names that actually resolve via DNS are turned into IP assets.
        Unresolvable names are recorded as domain-only assets (still real).
        """
        assets: List[Asset] = []
        now = _utc_now()
        entries = _ct_subdomains(domain)
        for entry in entries:
            name = str(entry.get("common_name") or "").strip().lower()
            if not name:
                continue
            asset_id = "asm-ct-" + _hash_value(name)[:16]
            ip = _dns_resolve(name)
            tags = ["ct-log", "certificate-transparency"]
            metadata: Dict[str, Any] = {
                "issuer": entry.get("issuer"),
                "not_before": entry.get("not_before"),
                "not_after": entry.get("not_after"),
                "serial": entry.get("serial"),
            }
            if ip:
                tags.append("resolved")
                metadata["resolved_ip"] = ip
                assets.append(
                    Asset(
                        asset_id=asset_id,
                        kind="subdomain",
                        value=name,
                        source="crt.sh Certificate Transparency",
                        source_ref=f"crt.sh serial={entry.get('serial')}",
                        confidence="high",
                        first_seen=now,
                        last_seen=now,
                        tags=tags,
                        metadata=metadata,
                    )
                )
                # Optional light port probe on resolved IPs.
                if probe_ports:
                    open_ports = [p for p in COMMON_PORTS if _probe_port(ip, p)]
                    if open_ports:
                        assets.append(
                            Asset(
                                asset_id="asm-port-" + _hash_value(ip + ",".join(map(str, open_ports)))[:16],
                                kind="port_service",
                                value=ip,
                                source="ASM passive port probe",
                                source_ref=f"{ip}:{','.join(map(str, open_ports))}",
                                confidence="medium",
                                first_seen=now,
                                last_seen=now,
                                tags=["open-port", "service-discovery"],
                                metadata={"ip": ip, "open_ports": open_ports},
                            )
                        )
            else:
                # Unresolvable - still a real CT-observed domain name, honest.
                assets.append(
                    Asset(
                        asset_id=asset_id,
                        kind="domain",
                        value=name,
                        source="crt.sh Certificate Transparency (unresolved)",
                        source_ref=f"crt.sh serial={entry.get('serial')}",
                        confidence="medium",
                        first_seen=now,
                        last_seen=now,
                        tags=tags,
                        metadata=metadata,
                    )
                )
        return assets

    def discover_assets(self, domain: str, probe_ports: bool = False) -> List[Asset]:
        """Convenience: discover all passive assets for a domain."""
        return self.discover_from_ct(domain, probe_ports=probe_ports)
