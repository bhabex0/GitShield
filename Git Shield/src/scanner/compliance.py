"""Compliance Reporting Module - 2026 Best Practices.

Supports:
- GDPR compliance reporting
- SOC2 Type II report
- HIPAA report
- Evidence package export (findings + audit + remediation)
- Retention policy enforcement
"""
import csv
import io
import json
import zipfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any


@dataclass
class ComplianceReport:
    """A compliance report."""
    report_id: str
    framework: str  # GDPR, SOC2, HIPAA, ISO27001, PCI-DSS
    generated_at: str
    period_start: str
    period_end: str
    total_findings: int
    critical_findings: int
    high_findings: int
    remediated_findings: int
    open_findings: int
    avg_mttr_hours: float | None
    findings_detail: list[dict[str, Any]] = field(default_factory=list)
    recommendations: list[str] = field(default_factory=list)


class ComplianceReporter:
    """Generates compliance reports."""

    def __init__(self, findings: list[dict[str, Any]],
                 audit_log: list[dict[str, Any]] | None = None):
        self.findings = findings
        self.audit_log = audit_log or []

    def generate_gdpr_report(self, period_start: str, period_end: str) -> ComplianceReport:
        """Generate a GDPR compliance report."""
        findings_in_period = self._filter_by_period(self.findings, period_start, period_end)
        critical = sum(1 for f in findings_in_period if f.get("severity") == "critical")
        high = sum(1 for f in findings_in_period if f.get("severity") == "high")
        remediated = sum(1 for f in findings_in_period if f.get("status") == "remediated")
        open_f = sum(1 for f in findings_in_period if f.get("status") in ("new", "triaged"))

        mttr = self._calculate_mttr(findings_in_period)

        recommendations = [
            "Encrypt all personal data at rest and in transit",
            "Implement data retention policies for personal data",
            "Conduct regular data protection impact assessments",
            "Ensure data breach notification within 72 hours",
            "Maintain records of processing activities",
            "Implement pseudonymization where possible"
        ]

        return ComplianceReport(
            report_id=f"gdpr-{datetime_utc_now()[:10]}",
            framework="GDPR",
            generated_at=datetime_utc_now(),
            period_start=period_start,
            period_end=period_end,
            total_findings=len(findings_in_period),
            critical_findings=critical,
            high_findings=high,
            remediated_findings=remediated,
            open_findings=open_f,
            avg_mttr_hours=mttr,
            findings_detail=findings_in_period,
            recommendations=recommendations
        )

    def generate_soc2_report(self, period_start: str, period_end: str) -> ComplianceReport:
        """Generate a SOC2 Type II report."""
        findings_in_period = self._filter_by_period(self.findings, period_start, period_end)
        critical = sum(1 for f in findings_in_period if f.get("severity") == "critical")
        high = sum(1 for f in findings_in_period if f.get("severity") == "high")
        remediated = sum(1 for f in findings_in_period if f.get("status") == "remediated")
        open_f = sum(1 for f in findings_in_period if f.get("status") in ("new", "triaged"))

        mttr = self._calculate_mttr(findings_in_period)

        recommendations = [
            "Implement access controls for sensitive data repositories",
            "Maintain audit logs for all security events",
            "Conduct regular security awareness training",
            "Implement change management for repository configurations",
            "Perform annual security risk assessments",
            "Maintain incident response procedures"
        ]

        return ComplianceReport(
            report_id=f"soc2-{datetime_utc_now()[:10]}",
            framework="SOC2 Type II",
            generated_at=datetime_utc_now(),
            period_start=period_start,
            period_end=period_end,
            total_findings=len(findings_in_period),
            critical_findings=critical,
            high_findings=high,
            remediated_findings=remediated,
            open_findings=open_f,
            avg_mttr_hours=mttr,
            findings_detail=findings_in_period,
            recommendations=recommendations
        )

    def generate_hipaa_report(self, period_start: str, period_end: str) -> ComplianceReport:
        """Generate a HIPAA compliance report."""
        findings_in_period = self._filter_by_period(self.findings, period_start, period_end)
        critical = sum(1 for f in findings_in_period if f.get("severity") == "critical")
        high = sum(1 for f in findings_in_period if f.get("severity") == "high")
        remediated = sum(1 for f in findings_in_period if f.get("status") == "remediated")
        open_f = sum(1 for f in findings_in_period if f.get("status") in ("new", "triaged"))

        mttr = self._calculate_mttr(findings_in_period)

        recommendations = [
            "Implement access controls for ePHI",
            "Encrypt ePHI at rest and in transit",
            "Maintain audit logs for all ePHI access",
            "Conduct regular security risk assessments",
            "Implement breach notification procedures",
            "Ensure business associate agreements are in place"
        ]

        return ComplianceReport(
            report_id=f"hipaa-{datetime_utc_now()[:10]}",
            framework="HIPAA",
            generated_at=datetime_utc_now(),
            period_start=period_start,
            period_end=period_end,
            total_findings=len(findings_in_period),
            critical_findings=critical,
            high_findings=high,
            remediated_findings=remediated,
            open_findings=open_f,
            avg_mttr_hours=mttr,
            findings_detail=findings_in_period,
            recommendations=recommendations
        )

    def _filter_by_period(self, findings: list[dict[str, Any]],
                          period_start: str, period_end: str) -> list[dict[str, Any]]:
        """Filter findings by date period."""
        try:
            start = datetime.fromisoformat(period_start.replace("Z", "+00:00"))
            end = datetime.fromisoformat(period_end.replace("Z", "+00:00"))
        except Exception:
            return findings

        # 2026-12-28 integrity fix: DB timestamps are naive ("2026-12-05
        # 21:22:41.627254", no tz) while period bounds are aware (Z->+00:00).
        # Comparing them raised TypeError, which the except-clause swallowed
        # per finding - silently DROPPING every finding and producing fake
        # "0 findings / clean" compliance reports. Naive values are treated
        # as UTC (same convention as auth.py review item C1).
        filtered: list[dict[str, Any]] = []
        for f in findings:
            first_seen = f.get("first_seen_at")
            if not first_seen:
                continue
            try:
                fs = datetime.fromisoformat(str(first_seen).replace("Z", "+00:00"))
                if fs.tzinfo is None:
                    fs = fs.replace(tzinfo=timezone.utc)
                if start <= fs <= end:
                    filtered.append(f)
            except Exception:
                continue
        return filtered

    def _calculate_mttr(self, findings: list[dict[str, Any]]) -> float | None:
        """Calculate mean time to remediate in hours."""
        remediated = [f for f in findings
                      if f.get("status") == "remediated"
                      and f.get("first_seen_at")]
        if not remediated:
            return None

        total_hours = 0.0
        count = 0

        def _as_utc(dt_str: str) -> datetime:
            dt = datetime.fromisoformat(str(dt_str).replace("Z", "+00:00"))
            return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt

        for f in remediated:
            try:
                first = _as_utc(f["first_seen_at"])
                remediated_at = f.get("remediated_at")
                if remediated_at:
                    rem_dt = _as_utc(remediated_at)
                    total_hours += (rem_dt - first).total_seconds() / 3600
                    count += 1
            except Exception:
                continue

        return round(total_hours / count, 2) if count > 0 else None

    def export_evidence_package(self, findings: list[dict[str, Any]],
                                audit_log: list[dict[str, Any]],
                                output_path: str) -> str:
        """Export an evidence package as a ZIP file."""
        import os
        output_dir = os.path.dirname(output_path)
        if output_dir:
            os.makedirs(output_dir, exist_ok=True)

        with zipfile.ZipFile(output_path, "w", zipfile.ZIP_DEFLATED) as zf:
            # Findings JSON
            findings_json = json.dumps(findings, indent=2, ensure_ascii=False)
            zf.writestr("findings.json", findings_json)

            # Findings CSV
            csv_buffer = io.StringIO()
            if findings:
                fields = ["id", "severity", "status", "rule_id", "rule_name",
                          "category", "file_path", "file_hash_sha256",
                          "first_seen_at", "last_seen_at", "company_user_id",
                          "github_username", "repo_full_name"]
                writer = csv.DictWriter(csv_buffer, fieldnames=fields)
                writer.writeheader()
                for f in findings:
                    writer.writerow({k: f.get(k, "") for k in fields})
            zf.writestr("findings.csv", csv_buffer.getvalue())

            # Audit log JSON
            audit_json = json.dumps(audit_log, indent=2, ensure_ascii=False)
            zf.writestr("audit_log.json", audit_json)

            # Compliance summary
            summary = {
                "generated_at": datetime_utc_now(),
                "total_findings": len(findings),
                "critical_findings": sum(1 for f in findings if f.get("severity") == "critical"),
                "high_findings": sum(1 for f in findings if f.get("severity") == "high"),
                "remediated_findings": sum(1 for f in findings if f.get("status") == "remediated"),
                "total_audit_events": len(audit_log)
            }
            zf.writestr("summary.json", json.dumps(summary, indent=2))

        return output_path


def datetime_utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
