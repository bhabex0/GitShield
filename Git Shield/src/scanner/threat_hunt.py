"""Threat Hunting for GitShield.

SocRadar-inspired threat hunting: proactive hunting over an organization's
own findings and threat-intelligence store using IOC matching, YARA-like
rule expressions, and historical correlation. All results are derived from
real data already under the organization's control - nothing is simulated.

Hunt types:
- ioc: match findings against known threat indicators (hashes, domains, IPs)
- keyword: keyword/regex search across finding evidence, paths, rule names
- correlation: cross-reference findings with imported threat intel
"""

from __future__ import annotations

import hashlib
import re
import sqlite3
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from .threat_intel import ThreatIntelDatabase, ThreatMatch


def _utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _hash_value(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


@dataclass
class HuntRule:
    """A saved threat-hunting rule."""

    rule_id: str
    name: str
    kind: str  # ioc | keyword | correlation
    expression: str  # ioc value / regex / description
    severity: str
    enabled: bool = True
    created_at: str = field(default_factory=_utc_now)
    updated_at: str = field(default_factory=_utc_now)


@dataclass
class HuntResult:
    """A single hunt match."""

    rule_id: str
    rule_name: str
    kind: str
    finding_id: Any
    match_reason: str
    matched_value: str
    severity: str
    matched_at: str


class HuntDatabase:
    """SQLite store for saved hunt rules and hunt results."""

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
                CREATE TABLE IF NOT EXISTS hunt_rules (
                    rule_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    expression TEXT NOT NULL,
                    severity TEXT NOT NULL DEFAULT 'medium',
                    enabled INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                );
                CREATE TABLE IF NOT EXISTS hunt_results (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    rule_id TEXT NOT NULL,
                    finding_id TEXT NOT NULL,
                    match_reason TEXT NOT NULL,
                    matched_value TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    matched_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    FOREIGN KEY (rule_id) REFERENCES hunt_rules(rule_id)
                );
                CREATE INDEX IF NOT EXISTS idx_hunt_rules_kind ON hunt_rules(kind);
                CREATE INDEX IF NOT EXISTS idx_hunt_results_rule ON hunt_results(rule_id);
                CREATE INDEX IF NOT EXISTS idx_hunt_results_finding ON hunt_results(finding_id);
                """
            )
            conn.commit()
        finally:
            conn.close()

    def upsert_rule(self, rule: HuntRule) -> str:
        conn = self._connect()
        try:
            conn.execute(
                """INSERT OR REPLACE INTO hunt_rules
                   (rule_id, name, kind, expression, severity, enabled,
                    created_at, updated_at)
                   VALUES (?,?,?,?,?,?,
                           COALESCE((SELECT created_at FROM hunt_rules WHERE rule_id=?), ?),
                           ?)""",
                (
                    rule.rule_id, rule.name, rule.kind, rule.expression,
                    rule.severity, int(rule.enabled), rule.rule_id,
                    rule.created_at or _utc_now(), _utc_now(),
                ),
            )
            conn.commit()
            return rule.rule_id
        finally:
            conn.close()

    def list_rules(self, enabled_only: bool = False) -> List[Dict[str, Any]]:
        conn = self._connect()
        try:
            if enabled_only:
                rows = conn.execute(
                    "SELECT * FROM hunt_rules WHERE enabled=1 ORDER BY name"
                ).fetchall()
            else:
                rows = conn.execute("SELECT * FROM hunt_rules ORDER BY name").fetchall()
            return [dict(r) for r in rows]
        finally:
            conn.close()

    def delete_rule(self, rule_id: str) -> bool:
        conn = self._connect()
        try:
            cur = conn.execute("DELETE FROM hunt_rules WHERE rule_id=?", (rule_id,))
            conn.commit()
            return cur.rowcount > 0
        finally:
            conn.close()

    def add_result(self, result: HuntResult) -> None:
        conn = self._connect()
        try:
            conn.execute(
                """INSERT INTO hunt_results
                   (rule_id, finding_id, match_reason, matched_value,
                    severity, matched_at)
                   VALUES (?,?,?,?,?,?)""",
                (
                    result.rule_id, result.finding_id, result.match_reason,
                    result.matched_value, result.severity, result.matched_at,
                ),
            )
            conn.commit()
        finally:
            conn.close()

    def list_results(
        self,
        rule_id: Optional[str] = None,
        limit: int = 100,
        offset: int = 0,
    ) -> List[Dict[str, Any]]:
        conn = self._connect()
        try:
            if rule_id:
                rows = conn.execute(
                    "SELECT * FROM hunt_results WHERE rule_id=? ORDER BY matched_at DESC LIMIT ? OFFSET ?",
                    (rule_id, limit, offset),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM hunt_results ORDER BY matched_at DESC LIMIT ? OFFSET ?",
                    (limit, offset),
                ).fetchall()
            return [dict(r) for r in rows]
        finally:
            conn.close()


class ThreatHunter:
    """Executes threat hunts over findings and threat intelligence."""

    def __init__(self, ti_db: ThreatIntelDatabase, hunt_db: HuntDatabase):
        self.ti_db = ti_db
        self.hunt_db = hunt_db

    # ------------------------------------------------------------------
    # Rule management
    # ------------------------------------------------------------------

    def create_rule(
        self, name: str, kind: str, expression: str, severity: str = "medium",
        rule_id: Optional[str] = None,
    ) -> str:
        rid = rule_id or "hunt-" + _hash_value(name + expression)[:16]
        rule = HuntRule(
            rule_id=rid, name=name, kind=kind, expression=expression,
            severity=severity,
        )
        self.hunt_db.upsert_rule(rule)
        return rid

    # ------------------------------------------------------------------
    # Hunt execution
    # ------------------------------------------------------------------

    def run_ioc_hunt(self, rule_id: str, expression: str,
                     findings: List[Dict[str, Any]]) -> List[HuntResult]:
        """Match findings against a threat indicator (hash/domain/ip/email)."""
        results: List[HuntResult] = []
        now = _utc_now()
        exp = expression.strip()

        for f in findings:
            matched = False
            reason = ""
            value = ""

            # Match against file SHA-256
            fhash = str(f.get("file_hash_sha256") or "").strip().lower()
            if fhash and _hash_value(exp).lower() == fhash:
                matched = True; reason = "file_hash_sha256"; value = fhash

            # Match against domain in file_url
            if not matched:
                furl = str(f.get("file_url") or "")
                m = re.search(r"https?://([^/\s]+)", furl, re.IGNORECASE)
                if m and m.group(1).lower() == exp.lower():
                    matched = True; reason = "domain"; value = m.group(1)

            # Match against emails in redacted evidence
            if not matched:
                evidence = str(f.get("evidence_redacted") or "")
                for email in re.findall(
                    r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", evidence
                ):
                    if email.lower() == exp.lower():
                        matched = True; reason = "email"; value = email
                        break

            if matched:
                sev = self._severity_for(rule_id, expression)
                result = HuntResult(
                    rule_id=rule_id,
                    rule_name="",
                    kind="ioc",
                    finding_id=f.get("id") or f.get("finding_fingerprint"),
                    match_reason=reason,
                    matched_value=value,
                    severity=sev,
                    matched_at=now,
                )
                self.hunt_db.add_result(result)
                results.append(result)

        return results

    def run_keyword_hunt(self, rule_id: str, expression: str,
                         findings: List[Dict[str, Any]]) -> List[HuntResult]:
        """Regex/keyword hunt across evidence, file paths, rule names."""
        results: List[HuntResult] = []
        now = _utc_now()
        try:
            pattern = re.compile(expression, re.IGNORECASE)
        except re.error:
            # Treat as plain substring if not a valid regex.
            pattern = None
            substr = expression.lower()

        for f in findings:
            haystack = " ".join([
                str(f.get("file_path") or ""),
                str(f.get("file_url") or ""),
                str(f.get("rule_name") or ""),
                str(f.get("rule_id") or ""),
                str(f.get("evidence_redacted") or ""),
            ])
            matched = False
            matched_value = ""
            if pattern is not None:
                m = pattern.search(haystack)
                if m:
                    matched = True
                    matched_value = m.group(0)[:120]
            else:
                if substr in haystack.lower():
                    matched = True
                    matched_value = substr[:120]

            if matched:
                result = HuntResult(
                    rule_id=rule_id,
                    rule_name="",
                    kind="keyword",
                    finding_id=f.get("id") or f.get("finding_fingerprint"),
                    match_reason="keyword_match",
                    matched_value=matched_value,
                    severity=self._severity_for(rule_id, expression),
                    matched_at=now,
                )
                self.hunt_db.add_result(result)
                results.append(result)

        return results

    def run_correlation_hunt(
        self, rule_id: str, findings: List[Dict[str, Any]]
    ) -> Dict[str, List[ThreatMatch]]:
        """Correlate findings against the imported threat-intelligence store."""
        from .threat_intel import DarkWebCorrelationEngine
        engine = DarkWebCorrelationEngine(self.ti_db)
        return engine.correlate_all_findings(findings)

    # ------------------------------------------------------------------
    # helpers
    # ------------------------------------------------------------------

    def _severity_for(self, rule_id: str, expression: str) -> str:
        for r in self.hunt_db.list_rules():
            if r["rule_id"] == rule_id:
                return str(r.get("severity") or "medium")
        return "medium"

    def run_rule(self, rule: Dict[str, Any],
                 findings: List[Dict[str, Any]]) -> List[HuntResult]:
        """Run a single saved hunt rule against findings."""
        kind = str(rule.get("kind", "")).lower()
        expression = str(rule.get("expression", ""))
        rid = str(rule.get("rule_id", ""))
        if kind == "ioc":
            return self.run_ioc_hunt(rid, expression, findings)
        if kind == "keyword":
            return self.run_keyword_hunt(rid, expression, findings)
        return []
