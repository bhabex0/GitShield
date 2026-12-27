"""Prometheus metrics exposition + OpenTelemetry-style trace correlation.

Enterprise platforms expose two observability surfaces:

1. **Prometheus metrics** (text exposition format) so the GitShield instance
   can be scraped by Prometheus / VictoriaMetrics and alerted on.
2. **Distributed tracing** so an alert can be correlated with the scan,
   repository and file that produced it.

This module implements both with the standard library only - no
``prometheus_client`` or OpenTelemetry SDK dependency, keeping the project
fully self-hosted and dependency-light.

Metric names are namespaced ``gitshield_`` and follow Prometheus naming
conventions. Every metric carries a small, bounded set of labels to avoid
cardinality explosions.
"""
from __future__ import annotations

import hashlib
import os
import sqlite3
import time
import uuid
from datetime import datetime, timezone
from typing import Any


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _escape_label(value: Any) -> str:
    text = str(value if value is not None else "")
    return text.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def _label_str(labels: dict[str, Any]) -> str:
    if not labels:
        return ""
    parts = []
    for key in sorted(labels):
        parts.append(f'{key}="{_escape_label(labels[key])}"')
    return "{" + ",".join(parts) + "}"


class MetricRegistry:
    """Minimal Prometheus-compatible metric registry."""

    def __init__(self, namespace: str = "gitshield") -> None:
        self.namespace = namespace
        self._counters: dict[tuple[str, tuple[tuple[str, str], ...]], float] = {}
        self._gauges: dict[tuple[str, tuple[tuple[str, str], ...]], float] = {}
        self._histograms: dict[tuple[str, tuple[tuple[str, str], ...]], list[float]] = {}
        self._help: dict[str, str] = {}
        self._types: dict[str, str] = {}

    # ------------------------------------------------------------ mutation

    def counter_inc(self, name: str, value: float = 1.0, **labels: Any) -> None:
        key = (self._full(name), self._label_key(labels))
        self._counters[key] = self._counters.get(key, 0.0) + value
        self._types[self._full(name)] = "counter"

    def gauge_set(self, name: str, value: float, **labels: Any) -> None:
        key = (self._full(name), self._label_key(labels))
        self._gauges[key] = value
        self._types[self._full(name)] = "gauge"

    def observe(self, name: str, value: float, **labels: Any) -> None:
        key = (self._full(name), self._label_key(labels))
        self._histograms.setdefault(key, []).append(float(value))
        self._types[self._full(name)] = "histogram"

    def help_text(self, name: str, text: str) -> None:
        self._help[self._full(name)] = text

    # ------------------------------------------------------------ rendering

    def render(self) -> str:
        lines: list[str] = []
        emitted: set[str] = set()
        buckets = (0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60, 300, 900)

        for (name, labels), value in sorted(self._counters.items()):
            if name not in emitted:
                lines.append(f"# HELP {name} {self._help.get(name, name)}")
                lines.append(f"# TYPE {name} counter")
                emitted.add(name)
            lines.append(f"{name}{_label_str(dict(labels))} {value}")

        for (name, labels), value in sorted(self._gauges.items()):
            if name not in emitted:
                lines.append(f"# HELP {name} {self._help.get(name, name)}")
                lines.append(f"# TYPE {name} gauge")
                emitted.add(name)
            lines.append(f"{name}{_label_str(dict(labels))} {value}")

        for (name, labels), values in sorted(self._histograms.items()):
            if name not in emitted:
                lines.append(f"# HELP {name} {self._help.get(name, name)}")
                lines.append(f"# TYPE {name} histogram")
                emitted.add(name)
            ordered = sorted(values)
            cumulative = 0
            for bucket in buckets:
                cumulative = sum(1 for v in ordered if v <= bucket)
                bucket_labels = dict(labels)
                bucket_labels["le"] = str(bucket)
                lines.append(f"{name}_bucket{_label_str(bucket_labels)} {cumulative}")
            cumulative = len(ordered)
            inf_labels = dict(labels)
            inf_labels["le"] = "+Inf"
            lines.append(f"{name}_bucket{_label_str(inf_labels)} {cumulative}")
            lines.append(f"{name}_sum{_label_str(dict(labels))} {sum(ordered):.6f}")
            lines.append(f"{name}_count{_label_str(dict(labels))} {len(ordered)}")

        return "\n".join(lines) + "\n"

    # ------------------------------------------------------------- helpers

    def _full(self, name: str) -> str:
        if name.startswith(self.namespace + "_"):
            return name
        return f"{self.namespace}_{name}"

    @staticmethod
    def _label_key(labels: dict[str, Any]) -> tuple[tuple[str, str], ...]:
        return tuple(sorted((str(k), str(v)) for k, v in labels.items()))


class TraceContext:
    """Lightweight W3C-style trace/span identifiers for correlation."""

    def __init__(self, trace_id: str | None = None, span_id: str | None = None,
                 parent_span_id: str | None = None) -> None:
        self.trace_id = trace_id or uuid.uuid4().hex
        self.span_id = span_id or uuid.uuid4().hex[:16]
        self.parent_span_id = parent_span_id
        self.started = time.time()

    def child(self, name: str = "") -> "TraceContext":
        return TraceContext(self.trace_id, parent_span_id=self.span_id)

    def to_headers(self) -> dict[str, str]:
        return {
            "traceparent": f"00-{self.trace_id}-{self.span_id}-01",
            "X-Trace-Id": self.trace_id,
            "X-Span-Id": self.span_id,
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "trace_id": self.trace_id,
            "span_id": self.span_id,
            "parent_span_id": self.parent_span_id,
        }


class MetricsCollector:
    """Collects live metrics from the GitShield SQLite database."""

    def __init__(self, conn: sqlite3.Connection | None = None) -> None:
        self.conn = conn
        self.registry = MetricRegistry()
        self.registry.help_text("scans_total", "Total scan runs recorded")
        self.registry.help_text("findings_total", "Findings stored by severity")
        self.registry.help_text("findings_open", "Findings not yet remediated")
        self.registry.help_text("alerts_sent_total", "Alert deliveries attempted by channel")
        self.registry.help_text("activity_events_total", "Monitored-user activity events by type")
        self.registry.help_text("rotation_cases_open", "Open secret rotation cases")
        self.registry.help_text("rotation_overdue", "Rotation cases past their due date")
        self.registry.help_text("suppressed_alerts_total",
                                "Alerts suppressed by the suppression engine")
        self.registry.help_text("monitored_users_active", "Active monitored users")
        self.registry.help_text("repositories_monitored", "Repositories under monitoring")
        self.registry.help_text("dark_web_correlations_total", "Threat-intel correlations")
        self.registry.help_text("scan_duration_seconds", "Duration of completed scans")
        self.registry.help_text("build_info", "GitShield build information")

    def collect(self) -> MetricRegistry:
        reg = self.registry
        reg.gauge_set("build_info", 1, version=os.getenv("GITSHIELD_VERSION", "0.2.0"),
                      schema="1", python="3")
        if self.conn is None:
            return reg
        c = self.conn
        try:
            row = c.execute("SELECT COUNT(*) FROM scans").fetchone()
            reg.gauge_set("scans_total", row[0] or 0)
        except Exception:
            pass
        try:
            for sev, cnt in c.execute("SELECT severity, COUNT(*) FROM findings GROUP BY severity"):
                reg.gauge_set("findings_total", cnt, severity=str(sev))
        except Exception:
            pass
        try:
            row = c.execute(
                "SELECT COUNT(*) FROM findings WHERE status NOT IN ('remediated','false_positive')").fetchone()
            reg.gauge_set("findings_open", row[0] or 0)
        except Exception:
            pass
        try:
            # H28 (2026-12-26 audit): these are DB snapshot counts, not
            # monotonic events - counter_inc() added the ABSOLUTE total on
            # every scrape (unbounded growth + wrong semantics on any
            # long-lived collector). Gauge is the correct instrument.
            for ch, st, cnt in c.execute(
                    "SELECT channel, status, COUNT(*) FROM alerts GROUP BY channel, status"):
                reg.gauge_set("alerts_sent_total", cnt, channel=str(ch), status=str(st))
        except Exception:
            pass
        try:
            for et, cnt in c.execute(
                    "SELECT event_type, COUNT(*) FROM monitored_user_activity GROUP BY event_type"):
                reg.gauge_set("activity_events_total", cnt, event_type=str(et))
        except Exception:
            pass
        try:
            row = c.execute(
                "SELECT COUNT(*) FROM rotation_cases WHERE status NOT IN ('verified_revoked','accepted_risk','false_positive')").fetchone()
            reg.gauge_set("rotation_cases_open", row[0] or 0)
        except Exception:
            pass
        try:
            row = c.execute(
                """SELECT COUNT(*) FROM rotation_cases WHERE due_at IS NOT NULL
                   AND status NOT IN ('verified_revoked','accepted_risk','false_positive')
                   AND datetime(due_at) < datetime('now')"""
            ).fetchone()
            reg.gauge_set("rotation_overdue", row[0] or 0)
        except Exception:
            pass
        try:
            row = c.execute(
                "SELECT COUNT(*) FROM suppression_events WHERE decision='suppressed'").fetchone()
            reg.gauge_set("suppressed_alerts_total", row[0] or 0)
        except Exception:
            pass
        try:
            row = c.execute("SELECT COUNT(*) FROM monitored_users WHERE status='active'").fetchone()
            reg.gauge_set("monitored_users_active", row[0] or 0)
        except Exception:
            pass
        try:
            row = c.execute("SELECT COUNT(*) FROM repositories").fetchone()
            reg.gauge_set("repositories_monitored", row[0] or 0)
        except Exception:
            pass
        try:
            row = c.execute("SELECT COUNT(*) FROM dark_web_correlations").fetchone()
            reg.gauge_set("dark_web_correlations_total", row[0] or 0)
        except Exception:
            pass
        try:
            rows = c.execute(
                "SELECT id, started_at, completed_at FROM scans WHERE completed_at IS NOT NULL ORDER BY id DESC LIMIT 500"
            ).fetchall()
            # H28: observe each completed scan ONCE - re-observing the whole
            # history on every scrape grew the histogram without bound on any
            # long-lived collector instance.
            last_seen = int(getattr(self, "_last_observed_scan_id", 0) or 0)
            max_id = last_seen
            for sid, started, completed in rows:
                try:
                    sid = int(sid)
                except (TypeError, ValueError):
                    continue
                if sid <= last_seen:
                    continue
                try:
                    s = datetime.fromisoformat(str(started).replace("Z", "+00:00"))
                    e = datetime.fromisoformat(str(completed).replace("Z", "+00:00"))
                    reg.observe("scan_duration_seconds", max(0.0, (e - s).total_seconds()))
                except Exception:
                    continue
                max_id = max(max_id, sid)
            self._last_observed_scan_id = max_id
        except Exception:
            pass
        return reg

    def exposition(self) -> str:
        return self.collect().render()


def fingerprint_id(*parts: Any) -> str:
    """Deterministic short id for correlating logs/metrics/audit rows."""
    raw = "|".join(str(p) for p in parts)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]
