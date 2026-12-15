"""Alert suppression, deduplication and rate limiting.

Enterprise secret-monitoring platforms (GitGuardian, GitHub Secret Protection,
Astra) all ship alert suppression because raw "notify on every match" behaviour
causes alert fatigue and hides real incidents.

This module provides a self-hosted, dependency-free implementation:

* **Fingerprint deduplication** - the same secret fingerprint in the same
  repository is only notified once inside the configured cooldown window.
* **Severity thresholds** - only findings at or above the configured severity
  are notified.
* **Rate limiting** - a maximum number of notifications per time window per
  channel, so a repository with thousands of matches cannot flood Teams/Slack.
* **Global circuit breaker** - if a channel repeatedly fails, further
  notifications to that channel are skipped until the breaker resets
  (prevents hammering a dead webhook).
* **Quiet hours** - notifications are held back during a configured local
  window (critical alerts still pass through).

All state is persisted in SQLite so suppression survives dashboard restarts.
"""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any


SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime | None = None) -> str:
    return (dt or _now()).isoformat().replace("+00:00", "Z")


def _parse(ts: str | None) -> datetime | None:
    if not ts:
        return None
    try:
        return datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
    except Exception:
        return None


def severity_gte(severity: str, minimum: str) -> bool:
    return SEVERITY_ORDER.get(
        str(severity).lower(),
        0) >= SEVERITY_ORDER.get(
        str(minimum).lower(),
        0)


@dataclass
class SuppressionDecision:
    """Outcome of a suppression check."""

    allowed: bool
    reason: str = "allowed"
    fingerprint: str = ""
    severity: str = ""
    channels_allowed: list[str] = field(default_factory=list)
    channels_suppressed: list[str] = field(default_factory=list)
    retry_after_seconds: int = 0
    suppressed_count_window: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "allowed": self.allowed,
            "reason": self.reason,
            "fingerprint": self.fingerprint,
            "severity": self.severity,
            "channels_allowed": self.channels_allowed,
            "channels_suppressed": self.channels_suppressed,
            "retry_after_seconds": self.retry_after_seconds,
            "suppressed_count_window": self.suppressed_count_window,
        }


class AlertSuppressor:
    """Fingerprint dedup + severity gate + rate limiting + circuit breaker."""

    def __init__(
        self,
        conn: sqlite3.Connection | None = None,
        *,
        min_severity: str = "medium",
        dedup_window_minutes: int = 60,
        max_alerts_per_window: int = 50,
        rate_limit_window_minutes: int = 10,
        max_channel_failures: int = 5,
        circuit_break_minutes: int = 30,
        quiet_hours: tuple[int, int] | None = None,
        enabled: bool = True,
    ) -> None:
        self.conn = conn
        self.min_severity = min_severity
        self.dedup_window_minutes = max(0, int(dedup_window_minutes))
        self.max_alerts_per_window = max(1, int(max_alerts_per_window))
        self.rate_limit_window_minutes = max(1, int(rate_limit_window_minutes))
        self.max_channel_failures = max(1, int(max_channel_failures))
        self.circuit_break_minutes = max(1, int(circuit_break_minutes))
        self.quiet_hours = quiet_hours
        self.enabled = enabled
        self._ensure_schema()

    # ------------------------------------------------------------------ DB

    def _ensure_schema(self) -> None:
        if self.conn is None:
            return
        self.conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS alert_suppression (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                fingerprint TEXT NOT NULL,
                severity TEXT NOT NULL DEFAULT 'medium',
                channel TEXT NOT NULL DEFAULT 'all',
                first_seen_at TEXT NOT NULL,
                last_notified_at TEXT,
                notify_count INTEGER NOT NULL DEFAULT 0,
                suppressed_count INTEGER NOT NULL DEFAULT 0,
                last_status TEXT,
                details_json TEXT,
                UNIQUE(fingerprint, channel)
            );

            CREATE TABLE IF NOT EXISTS alert_rate_window (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                window_key TEXT NOT NULL UNIQUE,
                window_started_at TEXT NOT NULL,
                alert_count INTEGER NOT NULL DEFAULT 0,
                suppressed_count INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS channel_health (
                channel TEXT PRIMARY KEY,
                consecutive_failures INTEGER NOT NULL DEFAULT 0,
                circuit_open_until TEXT,
                last_success_at TEXT,
                last_failure_at TEXT,
                last_error TEXT
            );

            CREATE TABLE IF NOT EXISTS suppression_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_time TEXT NOT NULL,
                fingerprint TEXT,
                severity TEXT,
                channel TEXT,
                decision TEXT NOT NULL,
                reason TEXT NOT NULL,
                details_json TEXT
            );

            CREATE INDEX IF NOT EXISTS idx_suppression_fp ON alert_suppression(fingerprint);
            CREATE INDEX IF NOT EXISTS idx_suppression_events_time ON suppression_events(event_time);
            """
        )
        try:
            self.conn.commit()
        except Exception:
            pass

    # ------------------------------------------------------------ decisions

    def check(
        self,
        *,
        fingerprint: str,
        severity: str = "medium",
        channel: str = "all",
    ) -> SuppressionDecision:
        """Decide whether a notification should be sent."""
        fingerprint = fingerprint or "unknown"
        severity = str(severity or "medium").lower()
        decision = SuppressionDecision(allowed=True, fingerprint=fingerprint, severity=severity)

        if not self.enabled:
            decision.reason = "suppression_disabled"
            decision.channels_allowed = [channel]
            return decision

        if not severity_gte(severity, self.min_severity):
            decision.allowed = False
            decision.reason = f"below_min_severity:{self.min_severity}"
            self._record(decision, channel)
            return decision

        if self._circuit_open(channel):
            decision.allowed = False
            decision.reason = "channel_circuit_open"
            decision.retry_after_seconds = self._circuit_retry_after(channel)
            self._record(decision, channel)
            return decision

        if self.quiet_hours and severity not in ("critical",):
            start_h, end_h = self.quiet_hours
            hour = _now().hour
            in_quiet = (start_h <= hour < end_h) if start_h < end_h else (
                hour >= start_h or hour < end_h)
            if in_quiet:
                decision.allowed = False
                decision.reason = "quiet_hours"
                self._record(decision, channel)
                return decision

        # Fingerprint dedup window
        if self.dedup_window_minutes > 0 and self.conn is not None:
            row = self.conn.execute(
                "SELECT last_notified_at, notify_count FROM alert_suppression WHERE fingerprint=? AND channel=?",
                (fingerprint, channel),
            ).fetchone()
            if row:
                last = _parse(row[0])
                if last:
                    elapsed = (_now() - last).total_seconds()
                    remaining = self.dedup_window_minutes * 60 - elapsed
                    if remaining > 0:
                        decision.allowed = False
                        decision.reason = "duplicate_fingerprint"
                        decision.retry_after_seconds = int(remaining)
                        self._bump_suppressed(fingerprint, severity, channel)
                        self._record(decision, channel)
                        return decision

        # Rate limit window
        window_key = f"{channel}:{_window_id(self.rate_limit_window_minutes)}"
        count = self._window_count(window_key)
        decision.suppressed_count_window = count
        if count >= self.max_alerts_per_window:
            decision.allowed = False
            decision.reason = "rate_limit_exceeded"
            decision.retry_after_seconds = self.rate_limit_window_minutes * 60
            self._bump_window(window_key, suppressed=1)
            self._bump_suppressed(fingerprint, severity, channel)
            self._record(decision, channel)
            return decision

        decision.channels_allowed = [channel]
        decision.reason = "allowed"
        self._bump_window(window_key)
        self._record(decision, channel)
        return decision

    def record_sent(
            self,
            fingerprint: str,
            severity: str,
            channel: str,
            status: str = "sent") -> None:
        """Record that a notification was dispatched for a fingerprint."""
        if self.conn is None:
            return
        now = _iso()
        self.conn.execute(
            """
            INSERT INTO alert_suppression
                (fingerprint, severity, channel, first_seen_at, last_notified_at, notify_count, suppressed_count, last_status)
            VALUES (?,?,?,?,?,1,0,?)
            ON CONFLICT(fingerprint, channel) DO UPDATE SET
                last_notified_at=excluded.last_notified_at,
                notify_count=alert_suppression.notify_count + 1,
                last_status=excluded.last_status,
                severity=excluded.severity
            """,
            (fingerprint, severity, channel, now, now, status),
        )
        self.conn.commit()

    def record_result(self, channel: str, success: bool, error: str | None = None) -> None:
        """Update channel health (circuit breaker state)."""
        if self.conn is None:
            return
        now = _now()
        row = self.conn.execute(
            "SELECT consecutive_failures FROM channel_health WHERE channel=?", (channel,)
        ).fetchone()
        failures = (row[0] if row else 0) + 0 if success else (row[0] if row else 0) + 1
        if success:
            self.conn.execute(
                """INSERT INTO channel_health (channel, consecutive_failures, last_success_at)
                   VALUES (?,0,?)
                   ON CONFLICT(channel) DO UPDATE SET consecutive_failures=0, last_success_at=excluded.last_success_at""",
                (channel, _iso(now)),
            )
        else:
            open_until = None
            if failures >= self.max_channel_failures:
                open_until = _iso(now + timedelta(minutes=self.circuit_break_minutes))
            self.conn.execute(
                """INSERT INTO channel_health (channel, consecutive_failures, circuit_open_until, last_failure_at, last_error)
                   VALUES (?,?,?,?,?)
                   ON CONFLICT(channel) DO UPDATE SET
                       consecutive_failures=excluded.consecutive_failures,
                       circuit_open_until=excluded.circuit_open_until,
                       last_failure_at=excluded.last_failure_at,
                       last_error=excluded.last_error""",
                (channel, failures, open_until, _iso(now), (error or "")[:500]),
            )
        self.conn.commit()

    # -------------------------------------------------------------- helpers

    def _circuit_open(self, channel: str) -> bool:
        if self.conn is None:
            return False
        row = self.conn.execute(
            "SELECT circuit_open_until FROM channel_health WHERE channel=?", (channel,)
        ).fetchone()
        if not row or not row[0]:
            return False
        until = _parse(row[0])
        return bool(until and _now() < until)

    def _circuit_retry_after(self, channel: str) -> int:
        if self.conn is None:
            return 0
        row = self.conn.execute(
            "SELECT circuit_open_until FROM channel_health WHERE channel=?", (channel,)
        ).fetchone()
        if not row or not row[0]:
            return 0
        until = _parse(row[0])
        if not until:
            return 0
        return max(0, int((until - _now()).total_seconds()))

    def _window_count(self, window_key: str) -> int:
        if self.conn is None:
            return 0
        row = self.conn.execute(
            "SELECT alert_count FROM alert_rate_window WHERE window_key=?", (window_key,)
        ).fetchone()
        return int(row[0]) if row else 0

    def _bump_window(self, window_key: str, suppressed: int = 0) -> None:
        if self.conn is None:
            return
        self.conn.execute(
            """INSERT INTO alert_rate_window (window_key, window_started_at, alert_count, suppressed_count)
               VALUES (?,?,1,?)
               ON CONFLICT(window_key) DO UPDATE SET
                   alert_count=alert_rate_window.alert_count + 1,
                   suppressed_count=alert_rate_window.suppressed_count + excluded.suppressed_count""",
            (window_key, _iso(), suppressed),
        )
        self.conn.commit()

    def _bump_suppressed(self, fingerprint: str, severity: str, channel: str) -> None:
        if self.conn is None:
            return
        self.conn.execute(
            """INSERT INTO alert_suppression
                 (fingerprint, severity, channel, first_seen_at, suppressed_count)
               VALUES (?,?,?,?,1)
               ON CONFLICT(fingerprint, channel) DO UPDATE SET
                   suppressed_count=alert_suppression.suppressed_count + 1""",
            (fingerprint, severity, channel, _iso()),
        )
        self.conn.commit()

    def _record(self, decision: SuppressionDecision, channel: str) -> None:
        if self.conn is None:
            return
        self.conn.execute(
            """INSERT INTO suppression_events (event_time, fingerprint, severity, channel, decision, reason, details_json)
               VALUES (?,?,?,?,?,?,?)""",
            (_iso(),
             decision.fingerprint,
             decision.severity,
             channel,
             "suppressed" if not decision.allowed else "allowed",
             decision.reason,
             json.dumps(
                decision.to_dict()),
             ),
        )
        self.conn.commit()

    # ------------------------------------------------------------ reporting

    def stats(self) -> dict[str, Any]:
        if self.conn is None:
            return {"enabled": self.enabled, "min_severity": self.min_severity}
        total = self.conn.execute("SELECT COUNT(*) FROM suppression_events").fetchone()[0]
        suppressed = self.conn.execute(
            "SELECT COUNT(*) FROM suppression_events WHERE decision='suppressed'"
        ).fetchone()[0]
        by_reason = self.conn.execute(
            "SELECT reason, COUNT(*) FROM suppression_events GROUP BY reason ORDER BY COUNT(*) DESC"
        ).fetchall()
        health = self.conn.execute(
            "SELECT channel, consecutive_failures, circuit_open_until, last_success_at, last_failure_at, last_error FROM channel_health"
        ).fetchall()
        top = self.conn.execute(
            """SELECT fingerprint, severity, channel, notify_count, suppressed_count, last_notified_at
               FROM alert_suppression ORDER BY suppressed_count DESC, notify_count DESC LIMIT 25"""
        ).fetchall()
        return {
            "enabled": self.enabled,
            "min_severity": self.min_severity,
            "dedup_window_minutes": self.dedup_window_minutes,
            "max_alerts_per_window": self.max_alerts_per_window,
            "rate_limit_window_minutes": self.rate_limit_window_minutes,
            "total_events": total,
            "suppressed_events": suppressed,
            "suppression_rate_pct": round((suppressed / total * 100), 1) if total else 0.0,
            "by_reason": [{"reason": r[0], "count": r[1]} for r in by_reason],
            "channel_health": [
                {
                    "channel": h[0],
                    "consecutive_failures": h[1],
                    "circuit_open_until": h[2],
                    "last_success_at": h[3],
                    "last_failure_at": h[4],
                    "last_error": h[5],
                    "healthy": (not h[2]) and (h[1] == 0),
                }
                for h in health
            ],
            "top_suppressed": [
                {
                    "fingerprint": t[0],
                    "severity": t[1],
                    "channel": t[2],
                    "notify_count": t[3],
                    "suppressed_count": t[4],
                    "last_notified_at": t[5],
                }
                for t in top
            ],
        }

    def recent_events(self, limit: int = 100) -> list[dict[str, Any]]:
        if self.conn is None:
            return []
        rows = self.conn.execute(
            "SELECT event_time, fingerprint, severity, channel, decision, reason FROM suppression_events ORDER BY event_time DESC LIMIT ?",
            (max(1, min(int(limit), 1000)),),
        ).fetchall()
        return [
            {
                "event_time": r[0],
                "fingerprint": r[1],
                "severity": r[2],
                "channel": r[3],
                "decision": r[4],
                "reason": r[5],
            }
            for r in rows
        ]


def _window_id(window_minutes: int) -> str:
    """Bucket identifier for a rolling rate-limit window."""
    now = _now()
    epoch_minutes = int(now.timestamp() // 60)
    return f"{epoch_minutes // max(1, window_minutes)}"


def fingerprint_for(payload: dict[str, Any]) -> str:
    """Stable fingerprint used for alert deduplication."""
    parts = [
        str(payload.get("finding_fingerprint") or ""),
        str(payload.get("rule_id") or ""),
        str(payload.get("repository") or ""),
        str(payload.get("file_path") or ""),
        str(payload.get("github_user") or payload.get("company_user_id") or ""),
    ]
    raw = "|".join(parts)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]


def suppressor_from_env(conn: sqlite3.Connection | None = None) -> AlertSuppressor:
    """Build an AlertSuppressor from environment variables."""
    quiet_raw = os.getenv("ALERT_QUIET_HOURS", "").strip()
    quiet: tuple[int, int] | None = None
    if "-" in quiet_raw:
        try:
            a, b = quiet_raw.split("-", 1)
            quiet = (int(a), int(b))
        except ValueError:
            quiet = None
    return AlertSuppressor(
        conn,
        min_severity=os.getenv("ALERT_MIN_SEVERITY", "medium"),
        dedup_window_minutes=int(os.getenv("ALERT_DEDUP_WINDOW_MINUTES", "60") or 60),
        max_alerts_per_window=int(os.getenv("ALERT_MAX_PER_WINDOW", "50") or 50),
        rate_limit_window_minutes=int(os.getenv("ALERT_RATE_LIMIT_WINDOW_MINUTES", "10") or 10),
        max_channel_failures=int(os.getenv("ALERT_MAX_CHANNEL_FAILURES", "5") or 5),
        circuit_break_minutes=int(os.getenv("ALERT_CIRCUIT_BREAK_MINUTES", "30") or 30),
        quiet_hours=quiet,
        enabled=os.getenv("ALERT_SUPPRESSION_ENABLED", "true").lower() not in ("false", "0", "no"),
    )
