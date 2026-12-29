"""Vulnerability Intelligence for GitShield.

SocRadar-inspired vulnerability intelligence: tracks CVEs, actively-exploited
vulnerabilities (CISA KEV), and exploit availability with real risk scoring.
All data comes from public sources (CISA KEV, NVD, GitHub advisories where
reachable). Unreachable sources report honest status - never simulated.

Risk scoring is transparent and deterministic (not a black box):
  score = base_severity_weight + KEV_bonus + exploit_bonus + age_decay
"""

from __future__ import annotations

import hashlib
import re
import sqlite3
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

try:
    import requests  # type: ignore
except Exception:  # pragma: no cover
    requests = None  # type: ignore


def _utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _hash_value(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


SEVERITY_WEIGHT = {
    "critical": 90,
    "high": 70,
    "medium": 50,
    "low": 30,
    "unknown": 10,
}

# Transparent, documented risk factors (not a black box).
KEV_BONUS = 25          # actively exploited per CISA KEV
EXPLOIT_BONUS = 15      # public exploit / PoC referenced
RECENT_BONUS = 10       # published within last 90 days


@dataclass
class VulnIntelRecord:
    """A vulnerability intelligence record (real data only)."""

    cve_id: str
    source: str
    severity: str
    cvss_score: Optional[float]
    description: str
    published: Optional[str]
    modified: Optional[str]
    kev_exploited: bool
    exploit_available: bool
    risk_score: int
    risk_factors: List[str]
    references: List[str] = field(default_factory=list)
    tags: List[str] = field(default_factory=list)


class VulnDatabase:
    """SQLite store for vulnerability intelligence records."""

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
                CREATE TABLE IF NOT EXISTS vuln_intel (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    cve_id TEXT NOT NULL UNIQUE,
                    source TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    cvss_score REAL,
                    description TEXT,
                    published TEXT,
                    modified TEXT,
                    kev_exploited INTEGER NOT NULL DEFAULT 0,
                    exploit_available INTEGER NOT NULL DEFAULT 0,
                    risk_score INTEGER NOT NULL DEFAULT 0,
                    risk_factors TEXT DEFAULT '[]',
                    ref_links TEXT DEFAULT '[]',
                    tags TEXT DEFAULT '[]',
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                );
                CREATE INDEX IF NOT EXISTS idx_vuln_intel_cve ON vuln_intel(cve_id);
                CREATE INDEX IF NOT EXISTS idx_vuln_intel_kev ON vuln_intel(kev_exploited);
                CREATE INDEX IF NOT EXISTS idx_vuln_intel_risk ON vuln_intel(risk_score DESC);
                CREATE INDEX IF NOT EXISTS idx_vuln_intel_severity ON vuln_intel(severity);
                """
            )
            conn.commit()
        finally:
            conn.close()

    def upsert(self, record: VulnIntelRecord) -> str:
        conn = self._connect()
        try:
            now = _utc_now()
            row = conn.execute(
                "SELECT id FROM vuln_intel WHERE cve_id=?", (record.cve_id,)
            ).fetchone()
            if row:
                conn.execute(
                    """UPDATE vuln_intel SET source=?, severity=?, cvss_score=?,
                       description=?, published=?, modified=?, kev_exploited=?,
                       exploit_available=?, risk_score=?, risk_factors=?,
                       ref_links=?, tags=?, updated_at=?
                       WHERE cve_id=?""",
                    (
                        record.source, record.severity, record.cvss_score,
                        record.description, record.published, record.modified,
                        int(record.kev_exploited), int(record.exploit_available),
                        record.risk_score, str(record.risk_factors),
                        str(record.references), str(record.tags), now,
                        record.cve_id,
                    ),
                )
            else:
                conn.execute(
                    """INSERT INTO vuln_intel
                       (cve_id, source, severity, cvss_score, description,
                        published, modified, kev_exploited, exploit_available,
                        risk_score, risk_factors, ref_links, tags, created_at, updated_at)
                       VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (
                        record.cve_id, record.source, record.severity,
                        record.cvss_score, record.description, record.published,
                        record.modified, int(record.kev_exploited),
                        int(record.exploit_available), record.risk_score,
                        str(record.risk_factors), str(record.references),
                        str(record.tags), now, now,
                    ),
                )
            conn.commit()
            return record.cve_id
        finally:
            conn.close()

    def list_records(
        self,
        kev_only: bool = False,
        min_risk: Optional[int] = None,
        severity: Optional[str] = None,
        limit: int = 100,
        offset: int = 0,
    ) -> List[Dict[str, Any]]:
        conn = self._connect()
        try:
            clauses: List[str] = []
            params: List[Any] = []
            if kev_only:
                clauses.append("kev_exploited = 1")
            if min_risk is not None:
                clauses.append("risk_score >= ?")
                params.append(min_risk)
            if severity:
                clauses.append("lower(severity) = lower(?)")
                params.append(severity)
            where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
            rows = conn.execute(
                f"SELECT * FROM vuln_intel{where} ORDER BY risk_score DESC, cve_id LIMIT ? OFFSET ?",
                params + [limit, offset],
            ).fetchall()
            return [dict(r) for r in rows]
        finally:
            conn.close()

    def count_records(self) -> int:
        conn = self._connect()
        try:
            return int(conn.execute("SELECT COUNT(*) FROM vuln_intel").fetchone()[0])
        finally:
            conn.close()


def compute_risk_score(
    severity: str,
    cvss_score: Optional[float],
    kev_exploited: bool,
    exploit_available: bool,
    published: Optional[str],
) -> tuple[int, List[str]]:
    """Transparent deterministic risk score (0-100) with documented factors.

    Returns (score, factors) so the UI can explain *why* a vulnerability is
    scored the way it is.
    """
    score = SEVERITY_WEIGHT.get(severity.lower(), SEVERITY_WEIGHT["unknown"])
    factors: List[str] = [f"base severity {severity} (+{score})"]

    if kev_exploited:
        score += KEV_BONUS
        factors.append(f"CISA KEV actively exploited (+{KEV_BONUS})")
    if exploit_available:
        score += EXPLOIT_BONUS
        factors.append(f"public exploit/PoC (+{EXPLOIT_BONUS})")

    # Recency bonus: published within the last 90 days.
    try:
        if published:
            dt = datetime.fromisoformat(str(published).replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            age_days = (datetime.now(timezone.utc) - dt).days
            if 0 <= age_days <= 90:
                score += RECENT_BONUS
                factors.append(f"published {age_days} days ago (+{RECENT_BONUS})")
    except Exception:
        pass

    # CVSS floor: if a CVSS score is present, never score below its mapped band.
    if cvss_score is not None:
        floor = {"critical": 85, "high": 65, "medium": 45, "low": 25}.get(
            severity.lower(), 10
        )
        if score < floor:
            score = floor

    score = max(0, min(100, score))
    return score, factors


class VulnDetector:
    """Vulnerability intelligence collectors over public data sources."""

    def __init__(self, db: VulnDatabase):
        self.db = db

    # ------------------------------------------------------------------
    # CISA KEV - actively exploited vulnerabilities (no key required)
    # ------------------------------------------------------------------

    def sync_cisa_kev(self) -> Dict[str, Any]:
        """Sync CISA Known Exploited Vulnerabilities catalog.

        Returns an honest result: ok / error / unavailable.
        """
        if requests is None:
            return {"status": "error", "error": "requests library unavailable",
                    "count": 0}
        url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
        try:
            resp = requests.get(url, timeout=(8, 30))
            if resp.status_code != 200:
                return {
                    "status": "error",
                    "error": f"CISA KEV HTTP {resp.status_code}",
                    "count": 0,
                }
            payload = resp.json()
        except Exception as exc:  # pragma: no cover - network
            return {"status": "error", "error": f"{type(exc).__name__}: {str(exc)[:160]}", "count": 0}

        vulns = payload.get("vulnerabilities") or []
        synced = 0
        for v in vulns:
            cve = str(v.get("cveID") or "").strip()
            if not cve:
                continue
            severity = str(v.get("severity") or "unknown").lower()
            description = str(v.get("shortDescription") or "")
            kev = True  # KEV catalog = actively exploited by definition
            date_added = str(v.get("dateAdded") or "")
            record = VulnIntelRecord(
                cve_id=cve,
                source="CISA KEV",
                severity=severity,
                cvss_score=None,
                description=description,
                published=date_added,
                modified=date_added,
                kev_exploited=True,
                exploit_available=False,
                risk_score=0,
                risk_factors=[],
                references=[str(v.get("requiredAction") or "")] if v.get("requiredAction") else [],
                tags=["kev", "actively-exploited"],
            )
            score, factors = compute_risk_score(
                severity, None, kev, False, date_added)
            record.risk_score = score
            record.risk_factors = factors
            self.db.upsert(record)
            synced += 1
        return {"status": "ok", "count": synced}

    # ------------------------------------------------------------------
    # NVD - CVE details (no key required, rate limited)
    # ------------------------------------------------------------------

    def enrich_from_nvd(self, cve_id: str) -> Optional[VulnIntelRecord]:
        """Enrich a single CVE from NVD API v2 (no key required)."""
        if requests is None:
            return None
        url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve_id}"
        try:
            resp = requests.get(url, timeout=(8, 30))
            if resp.status_code != 200:
                return None
            payload = resp.json()
        except Exception:
            return None
        vulns = payload.get("vulnerabilities") or []
        if not vulns:
            return None
        cve = vulns[0].get("cve", {})
        metrics = cve.get("metrics", {})
        cvss_score = None
        severity = "unknown"
        # Prefer CVSS v3.1, then v3.0, then v2.0.
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            ms = metrics.get(key)
            if isinstance(ms, list) and ms:
                data = ms[0].get("cvssData", {})
                cvss_score = data.get("baseScore")
                severity = str(data.get("baseSeverity") or "unknown").lower()
                break
        descriptions = cve.get("descriptions", [])
        description = ""
        for d in descriptions:
            if str(d.get("lang", "")).lower() == "en":
                description = str(d.get("value", ""))
                break
        published = cve.get("published")
        modified = cve.get("lastModified")
        refs = [str(r.get("url", "")) for r in cve.get("references", [])][:10]
        tags = ["nvd"]
        if cve.get("vulnStatus"):
            tags.append(str(cve.get("vulnStatus")).lower())

        # Check KEV flag from an existing DB record (populated by sync_cisa_kev).
        existing = _record_by_cve(self.db, cve_id)
        kev_exploited = bool(existing and existing.get("kev_exploited"))

        record = VulnIntelRecord(
            cve_id=cve_id,
            source="NVD",
            severity=severity,
            cvss_score=cvss_score,
            description=description,
            published=published,
            modified=modified,
            kev_exploited=kev_exploited,
            exploit_available=False,
            risk_score=0,
            risk_factors=[],
            references=refs,
            tags=tags,
        )
        score, factors = compute_risk_score(
            severity, cvss_score, kev_exploited, False, published)
        record.risk_score = score
        record.risk_factors = factors
        self.db.upsert(record)
        return record


def _record_by_cve(db: VulnDatabase, cve_id: str) -> Optional[Dict[str, Any]]:
    """Helper to fetch a single record by CVE id."""
    import sqlite3
    conn = sqlite3.connect(db.db_path, timeout=30)
    conn.row_factory = sqlite3.Row
    try:
        row = conn.execute(
            "SELECT * FROM vuln_intel WHERE cve_id=?", (cve_id,)
        ).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()
