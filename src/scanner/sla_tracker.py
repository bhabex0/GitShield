"""Timezone-aware MTTD, MTTR and remediation SLA tracking.

MTTD is measured from an observed exposure timestamp to a detection timestamp.
If either is absent, MTTD is unknown (``None``); triage time is never presented
as detection time.  MTTR starts at exposure when known, otherwise detection.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


@dataclass
class SLAMetric:
    """SLA measurements for one finding."""

    finding_fingerprint: str
    severity: str
    first_seen_at: str
    triaged_at: str | None = None
    remediated_at: str | None = None
    acknowledged_at: str | None = None
    mttd_seconds: float | None = None
    mttr_seconds: float | None = None
    sla_breached: bool = False
    sla_threshold_hours: float = 24.0
    exposure_at: str | None = None
    detected_at: str | None = None
    status: str = "new"
    sla_evaluable: bool = False


@dataclass
class SLAReport:
    """SLA compliance report; unknown averages remain ``None``."""

    total_findings: int
    findings_with_mttd: int
    findings_with_mttr: int
    average_mttd_hours: float | None
    average_mttr_hours: float | None
    sla_compliance_rate: float | None
    findings_breached_sla: int
    findings_by_severity: dict[str, int]
    sla_breaches_by_severity: dict[str, int]
    findings_sla_evaluated: int = 0


class SLA_Tracker:
    """Track detection/remediation durations without inventing missing timestamps."""

    # docs/01-requirements-and-policy.md: critical 15 minutes, high one hour.
    DEFAULT_SLA_THRESHOLDS: dict[str, float] = {
        "critical": 0.25,
        "high": 1.0,
        "medium": 72.0,
        "low": 168.0,
    }

    def __init__(
        self,
        sla_thresholds: dict[str, float] | None = None,
        *,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        thresholds = dict(self.DEFAULT_SLA_THRESHOLDS)
        if sla_thresholds is not None:
            thresholds.update({str(k).lower(): float(v) for k, v in sla_thresholds.items()})
        self.sla_thresholds = thresholds
        self.findings: dict[str, SLAMetric] = {}
        self._clock = clock or (lambda: datetime.now(timezone.utc))

    @staticmethod
    def _parse_timestamp(timestamp: str | datetime | None) -> datetime | None:
        """Return an aware UTC datetime; legacy naive values are defined as UTC."""
        if not timestamp:
            return None
        try:
            if isinstance(timestamp, datetime):
                parsed = timestamp
            else:
                parsed = datetime.fromisoformat(str(timestamp).strip().replace("Z", "+00:00"))
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
            return parsed.astimezone(timezone.utc)
        except (TypeError, ValueError, OverflowError):
            return None

    @staticmethod
    def _calculate_seconds(start: datetime, end: datetime) -> float:
        if start.tzinfo is None:
            start = start.replace(tzinfo=timezone.utc)
        if end.tzinfo is None:
            end = end.replace(tzinfo=timezone.utc)
        return (end.astimezone(timezone.utc) - start.astimezone(timezone.utc)).total_seconds()

    @staticmethod
    def _non_negative_seconds(start: datetime | None, end: datetime | None) -> float | None:
        if start is None or end is None:
            return None
        seconds = (end - start).total_seconds()
        # Contradictory timestamps are unknown, not zero-duration detections.
        return seconds if seconds >= 0 else None

    @staticmethod
    def _first_value(finding: dict[str, Any], *keys: str) -> str | None:
        for key in keys:
            value = finding.get(key)
            if value:
                return str(value)
        return None

    def track_finding(self, finding: dict[str, Any], *, now: datetime | None = None) -> SLAMetric:
        """Create/update a metric while preserving first triage/remediation times."""
        fingerprint = str(finding.get("finding_fingerprint") or finding.get("id") or "")
        if not fingerprint:
            raise ValueError("finding_fingerprint is required for SLA tracking")
        severity = str(finding.get("severity") or "medium").lower()
        if severity not in self.sla_thresholds:
            severity = "medium"
        first_seen = self._first_value(finding, "first_seen_at", "detected_at") or ""
        exposure_at = self._first_value(finding, "exposure_at", "exposed_at", "committed_at")
        detected_at = self._first_value(finding, "detected_at", "first_seen_at")
        triaged_at = self._first_value(finding, "first_triaged_at", "triaged_at")
        remediated_at = self._first_value(finding, "remediated_at")
        acknowledged_at = self._first_value(finding, "acknowledged_at")
        supplied_status = finding.get("status")
        status = str(supplied_status or ("remediated" if remediated_at else "new")).lower()

        existing = self.findings.get(fingerprint)
        if existing is None:
            existing = SLAMetric(
                finding_fingerprint=fingerprint,
                severity=severity,
                first_seen_at=first_seen,
                exposure_at=exposure_at,
                detected_at=detected_at,
                triaged_at=triaged_at,
                remediated_at=remediated_at,
                acknowledged_at=acknowledged_at,
                status=status,
                sla_threshold_hours=self.sla_thresholds[severity],
            )
            self.findings[fingerprint] = existing
        else:
            existing.severity = severity
            existing.sla_threshold_hours = self.sla_thresholds[severity]
            if supplied_status:
                existing.status = status
            # Fill previously unknown observations, but never move a persistent
            # first triage/remediation timestamp when updated_at changes.
            existing.first_seen_at = existing.first_seen_at or first_seen
            existing.exposure_at = existing.exposure_at or exposure_at
            existing.detected_at = existing.detected_at or detected_at
            existing.triaged_at = existing.triaged_at or triaged_at
            existing.remediated_at = existing.remediated_at or remediated_at
            existing.acknowledged_at = existing.acknowledged_at or acknowledged_at

        self._recalculate(existing, now=now)
        return existing

    def _recalculate(self, metric: SLAMetric, *, now: datetime | None = None) -> None:
        exposure = self._parse_timestamp(metric.exposure_at)
        detected = self._parse_timestamp(metric.detected_at or metric.first_seen_at)
        remediated = self._parse_timestamp(metric.remediated_at)
        metric.mttd_seconds = self._non_negative_seconds(exposure, detected)

        remediation_start = exposure or detected
        if metric.status == "remediated":
            metric.mttr_seconds = self._non_negative_seconds(remediation_start, remediated)
        else:
            # A reopened finding may retain its first remediation timestamp for
            # audit history, but that old duration is not its current MTTR.
            metric.mttr_seconds = None

        threshold_seconds = metric.sla_threshold_hours * 3600
        metric.sla_breached = False
        metric.sla_evaluable = False
        if metric.status == "false_positive":
            return
        if metric.status == "remediated":
            if metric.mttr_seconds is not None:
                metric.sla_evaluable = True
                metric.sla_breached = metric.mttr_seconds > threshold_seconds
            return
        if remediation_start is not None:
            current = self._parse_timestamp(now or self._clock())
            if current is not None:
                open_seconds = self._non_negative_seconds(remediation_start, current)
                if open_seconds is not None:
                    metric.sla_evaluable = True
                    metric.sla_breached = open_seconds > threshold_seconds

    def track_findings(
        self, findings: list[dict[str, Any]], *, now: datetime | None = None
    ) -> list[SLAMetric]:
        current = now or self._clock()
        return [self.track_finding(finding, now=current) for finding in findings]

    def get_report(self, *, now: datetime | None = None) -> SLAReport:
        current = now or self._clock()
        findings = list(self.findings.values())
        for finding in findings:
            self._recalculate(finding, now=current)

        mttd_values = [f.mttd_seconds for f in findings if f.mttd_seconds is not None]
        mttr_values = [f.mttr_seconds for f in findings if f.mttr_seconds is not None]
        evaluated = [f for f in findings if f.sla_evaluable]
        breached = [f for f in evaluated if f.sla_breached]
        findings_by_severity: dict[str, int] = {}
        breaches_by_severity: dict[str, int] = {}
        for finding in findings:
            findings_by_severity[finding.severity] = findings_by_severity.get(
                finding.severity, 0) + 1
        for finding in breached:
            breaches_by_severity[finding.severity] = breaches_by_severity.get(
                finding.severity, 0) + 1

        if evaluated:
            compliance: float | None = round(
                (len(evaluated) - len(breached)) / len(evaluated) * 100, 2)
        elif not findings:
            compliance = 100.0
        else:
            compliance = None
        return SLAReport(
            total_findings=len(findings),
            findings_with_mttd=len(mttd_values),
            findings_with_mttr=len(mttr_values),
            average_mttd_hours=(round(sum(mttd_values) / len(mttd_values)
                                / 3600, 4) if mttd_values else None),
            average_mttr_hours=(round(sum(mttr_values) / len(mttr_values)
                                / 3600, 4) if mttr_values else None),
            sla_compliance_rate=compliance,
            findings_breached_sla=len(breached),
            findings_by_severity=findings_by_severity,
            sla_breaches_by_severity=breaches_by_severity,
            findings_sla_evaluated=len(evaluated),
        )

    def get_overdue_findings(self, *, now: datetime | None = None) -> list[SLAMetric]:
        current = now or self._clock()
        results = []
        for finding in self.findings.values():
            self._recalculate(finding, now=current)
            if finding.sla_breached:
                results.append(finding)
        return results

    def get_findings_needing_attention(
        self, hours_threshold: float = 24, *, now: datetime | None = None
    ) -> list[SLAMetric]:
        """Return open findings older than the caller's explicit threshold."""
        current = self._parse_timestamp(now or self._clock())
        if current is None:
            return []
        results = []
        for finding in self.findings.values():
            if finding.status in ("remediated", "false_positive"):
                continue
            start = self._parse_timestamp(
                finding.exposure_at or finding.detected_at or finding.first_seen_at)
            if start is None:
                continue
            hours_open = (current - start).total_seconds() / 3600
            if 0 <= hours_open > hours_threshold:
                results.append(finding)
        return results


def create_sla_tracker(sla_thresholds: dict[str, float] | None = None) -> SLA_Tracker:
    return SLA_Tracker(sla_thresholds=sla_thresholds)


def quick_sla_report(findings: list[dict[str, Any]]) -> SLAReport:
    tracker = SLA_Tracker()
    tracker.track_findings(findings)
    return tracker.get_report()
