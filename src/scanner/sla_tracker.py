"""
GitShield SLA Tracking - Phase 5
Mean Time to Detect (MTTD) and Mean Time to Remediate (MTTR) metrics
with SLA compliance tracking and escalation thresholds.
"""

import statistics
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any


def utc_now_iso() -> str:
    return datetime.utcnow().replace(microsecond=0).isoformat().replace("+00:00", "Z")


@dataclass
class SLAMetric:
    """SLA metric for a finding."""
    finding_fingerprint: str
    severity: str
    first_seen_at: str
    triaged_at: str | None = None
    remediated_at: str | None = None
    acknowledged_at: str | None = None
    mttd_seconds: float | None = None  # Mean Time to Detect
    mttr_seconds: float | None = None  # Mean Time to Remediate
    sla_breached: bool = False
    sla_threshold_hours: int = 24


@dataclass
class SLAReport:
    """SLA compliance report."""
    total_findings: int
    findings_with_mttd: int
    findings_with_mttr: int
    average_mttd_hours: float
    average_mttr_hours: float
    sla_compliance_rate: float
    findings_breached_sla: int
    findings_by_severity: dict[str, int]
    sla_breaches_by_severity: dict[str, int]


class SLA_Tracker:
    """
    SLA Tracking engine for GitShield findings.
    Tracks MTTD (Mean Time to Detect) and MTTR (Mean Time to Remediate),
    calculates SLA compliance rates, and identifies breached SLAs.
    """

    # Default SLA thresholds in hours by severity
    DEFAULT_SLA_THRESHOLDS = {
        "critical": 4,   # 4 hours
        "high": 24,      # 24 hours
        "medium": 72,    # 72 hours (3 days)
        "low": 168,      # 168 hours (1 week)
    }

    def __init__(self, sla_thresholds: dict[str, int] | None = None):
        self.sla_thresholds = sla_thresholds or self.DEFAULT_SLA_THRESHOLDS
        self.findings: dict[str, SLAMetric] = {}

    def _parse_timestamp(self, timestamp_str: str | None) -> datetime | None:
        """Parse ISO timestamp string to datetime."""
        if not timestamp_str:
            return None
        try:
            return datetime.fromisoformat(timestamp_str.replace("Z", "+00:00"))
        except Exception:
            return None

    def _calculate_seconds(self, start: datetime, end: datetime) -> float:
        """Calculate seconds between two datetimes."""
        return (end - start).total_seconds()

    def track_finding(
        self,
        finding: dict[str, Any],
    ) -> SLAMetric:
        """
        Track a finding for SLA metrics.
        Creates or updates SLAMetric for the finding.
        """
        fingerprint = finding.get("finding_fingerprint", "")
        severity = finding.get("severity", "medium")
        first_seen = finding.get("first_seen_at", "")

        if fingerprint in self.findings:
            existing = self.findings[fingerprint]
            # Update status if provided
            if finding.get("status"):
                if finding["status"] == "triaged" and not existing.triaged_at:
                    existing.triaged_at = finding.get("first_seen_at", existing.triaged_at)
                if finding["status"] == "remediated" and not existing.remediated_at:
                    existing.remediated_at = finding.get("first_seen_at", existing.remediated_at)
                if finding["status"] == "notified" and not existing.acknowledged_at:
                    existing.acknowledged_at = finding.get("first_seen_at", existing.acknowledged_at)
        else:
            first_seen_dt = self._parse_timestamp(first_seen)
            existing = SLAMetric(
                finding_fingerprint=fingerprint,
                severity=severity,
                first_seen_at=first_seen or "",
                sla_threshold_hours=self.sla_thresholds.get(severity, 24),
            )
            self.findings[fingerprint] = existing

        # Calculate MTTD if we have first_seen and triaged_at
        if existing.triaged_at and existing.first_seen_at:
            start = self._parse_timestamp(existing.first_seen_at)
            end = self._parse_timestamp(existing.triaged_at)
            if start and end:
                existing.mttd_seconds = self._calculate_seconds(start, end)

        # Calculate MTTR if we have first_seen and remediated_at
        if existing.remediated_at and existing.first_seen_at:
            start = self._parse_timestamp(existing.first_seen_at)
            end = self._parse_timestamp(existing.remediated_at)
            if start and end:
                existing.mttr_seconds = self._calculate_seconds(start, end)

        # Check SLA breach
        if existing.mttd_seconds is not None:
            threshold_seconds = existing.sla_threshold_hours * 3600
            existing.sla_breached = existing.mttd_seconds > threshold_seconds

        self.findings[fingerprint] = existing
        return existing

    def track_findings(self, findings: list[dict[str, Any]]) -> list[SLAMetric]:
        """Track multiple findings."""
        results = []
        for f in findings:
            metric = self.track_finding(f)
            results.append(metric)
        return results

    def get_report(self) -> SLAReport:
        """Generate SLA report from all tracked findings."""
        findings = list(self.findings.values())

        total_findings = len(findings)
        findings_with_mttd = sum(1 for f in findings if f.mttd_seconds is not None)
        findings_with_mttr = sum(1 for f in findings if f.mttr_seconds is not None)

        avg_mttd = (
            sum(f.mttd_seconds for f in findings if f.mttd_seconds is not None) / findings_with_mttd
            if findings_with_mttd > 0 else 0.0
        )
        avg_mttr = (
            sum(f.mttr_seconds for f in findings if f.mttr_seconds is not None) / findings_with_mttr
            if findings_with_mttr > 0 else 0.0
        )

        breached = sum(1 for f in findings if f.sla_breached)
        sla_compliance = (
            ((total_findings - breached) / total_findings * 100) if total_findings > 0 else 100.0
        )

        findings_by_severity: dict[str, int] = {}
        sla_breaches_by_severity: dict[str, int] = {}

        for f in findings:
            sev = f.severity
            findings_by_severity[sev] = findings_by_severity.get(sev, 0) + 1
            if f.sla_breached:
                sla_breaches_by_severity[sev] = sla_breaches_by_severity.get(sev, 0) + 1

        return SLAReport(
            total_findings=total_findings,
            findings_with_mttd=findings_with_mttd,
            findings_with_mttr=findings_with_mttr,
            average_mttd_hours=round(avg_mttd / 3600, 2),
            average_mttr_hours=round(avg_mttr / 3600, 2),
            sla_compliance_rate=round(sla_compliance, 2),
            findings_breached_sla=breached,
            findings_by_severity=findings_by_severity,
            sla_breaches_by_severity=sla_breaches_by_severity,
        )

    def get_overdue_findings(self) -> list[SLAMetric]:
        """Get findings that have breached SLA."""
        return [f for f in self.findings.values() if f.sla_breached]

    def get_findings_needing_attention(self, hours_threshold: int = 24) -> list[SLAMetric]:
        """Get findings that need attention (not remediated within threshold)."""
        now = datetime.utcnow()
        results = []
        for f in self.findings.values():
            if f.remediated_at:
                continue  # Already remediated
            if f.first_seen_at:
                start = self._parse_timestamp(f.first_seen_at)
                if start:
                    hours_open = (now - start).total_seconds() / 3600
                    if hours_output > hours_threshold:
                        results.append(f)
        return results


# Convenience function
def create_sla_tracker(sla_thresholds: dict[str, int] | None = None) -> SLA_Tracker:
    """Create an SLA_Tracker instance."""
    return SLA_Tracker(sla_thresholds=sla_thresholds)


def quick_sla_report(findings: list[dict[str, Any]]) -> SLAReport:
    """Quick SLA report for a list of findings."""
    tracker = SLA_Tracker()
    tracker.track_findings(findings)
    return tracker.get_report()