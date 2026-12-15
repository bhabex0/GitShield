from datetime import datetime, timezone

from src.scanner.sla_tracker import SLA_Tracker


NOW = datetime(2026, 12, 14, 12, 0, tzinfo=timezone.utc)


def test_mttd_uses_exposure_and_detection_not_triage():
    tracker = SLA_Tracker(clock=lambda: NOW)
    metric = tracker.track_finding({
        "finding_fingerprint": "critical-late",
        "severity": "critical",
        "status": "remediated",
        "exposure_at": "2026-12-14T10:00:00Z",
        "detected_at": "2026-12-14T10:10:00Z",
        "first_seen_at": "2026-12-14T10:10:00Z",
        "first_triaged_at": "2026-12-14T11:30:00Z",
        "remediated_at": "2026-12-14T12:00:00Z",
        # A mutable status update must not affect either duration.
        "updated_at": "2026-12-14T12:00:00Z",
    }, now=NOW)

    assert metric.mttd_seconds == 600
    assert metric.mttr_seconds == 7200
    assert metric.sla_breached is True
    assert metric.sla_threshold_hours == 0.25


def test_first_triage_and_remediation_timestamps_are_immutable():
    tracker = SLA_Tracker(clock=lambda: NOW)
    original = {
        "finding_fingerprint": "persistent",
        "severity": "high",
        "status": "remediated",
        "detected_at": "2026-12-14T10:00:00Z",
        "first_triaged_at": "2026-12-14T10:15:00Z",
        "remediated_at": "2026-12-14T10:45:00Z",
    }
    tracker.track_finding(original, now=NOW)
    metric = tracker.track_finding({
        **original,
        "first_triaged_at": "2026-12-14T11:55:00Z",
        "remediated_at": "2026-12-14T11:59:00Z",
        "updated_at": "2026-12-14T11:59:00Z",
    }, now=NOW)

    assert metric.triaged_at == "2026-12-14T10:15:00Z"
    assert metric.remediated_at == "2026-12-14T10:45:00Z"
    assert metric.mttr_seconds == 2700


def test_unknown_exposure_does_not_invent_mttd_or_zero_average():
    tracker = SLA_Tracker(clock=lambda: NOW)
    metric = tracker.track_finding({
        "finding_fingerprint": "unknown-exposure",
        "severity": "high",
        "status": "remediated",
        "first_seen_at": "2026-12-14T10:00:00+00:00",
        "first_triaged_at": "2026-12-14T11:00:00+00:00",
        "remediated_at": "2026-12-14T10:30:00+00:00",
    }, now=NOW)
    report = tracker.get_report(now=NOW)

    assert metric.mttd_seconds is None
    assert metric.mttr_seconds == 1800
    assert report.findings_with_mttd == 0
    assert report.average_mttd_hours is None
    assert report.average_mttr_hours == 0.5


def test_open_and_late_remediated_findings_count_as_breaches():
    tracker = SLA_Tracker(clock=lambda: NOW)
    tracker.track_findings([
        {
            "finding_fingerprint": "open-high",
            "severity": "high",
            "status": "triaged",
            "exposure_at": "2026-12-14T10:00:00Z",
            "detected_at": "2026-12-14T10:05:00Z",
        },
        {
            "finding_fingerprint": "late-critical",
            "severity": "critical",
            "status": "remediated",
            "exposure_at": "2026-12-14T10:00:00Z",
            "detected_at": "2026-12-14T10:01:00Z",
            "remediated_at": "2026-12-14T10:16:00Z",
        },
        {
            "finding_fingerprint": "within-high",
            "severity": "high",
            "status": "remediated",
            "detected_at": "2026-12-14T11:00:00Z",
            "remediated_at": "2026-12-14T11:30:00Z",
        },
    ], now=NOW)
    report = tracker.get_report(now=NOW)

    assert report.findings_breached_sla == 2
    assert report.sla_breaches_by_severity == {"high": 1, "critical": 1}
    assert report.findings_sla_evaluated == 3
    assert report.sla_compliance_rate == 33.33
    assert {m.finding_fingerprint for m in tracker.get_overdue_findings(now=NOW)} == {
        "open-high", "late-critical"
    }


def test_naive_legacy_dates_are_normalized_and_attention_has_no_runtime_error():
    tracker = SLA_Tracker(clock=lambda: NOW)
    metric = tracker.track_finding({
        "finding_fingerprint": "naive",
        "severity": "medium",
        "status": "new",
        "first_seen_at": "2026-12-13 10:00:00",
    }, now=NOW)

    assert metric.sla_breached is False  # medium threshold is 72 hours
    assert tracker.get_findings_needing_attention(hours_threshold=24, now=NOW) == [metric]


def test_compliance_is_unknown_when_no_sla_clock_is_available():
    tracker = SLA_Tracker(clock=lambda: NOW)
    tracker.track_finding({
        "finding_fingerprint": "unknown-clock",
        "severity": "low",
        "status": "remediated",
    }, now=NOW)
    report = tracker.get_report(now=NOW)

    assert report.findings_sla_evaluated == 0
    assert report.sla_compliance_rate is None
    assert report.findings_breached_sla == 0
