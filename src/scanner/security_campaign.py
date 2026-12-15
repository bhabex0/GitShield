"""Security Campaign Tracking Module - 2026 Best Practices.

Security campaigns track remediation of exposed secrets at scale,
collaborating between security specialists and developers.

Features:
- Campaign creation for remediation tracking
- Campaign assignment to analysts/teams
- Campaign status tracking (open/in-progress/complete)
- Campaign metrics (MTTR, re-open rate, SLA tracking)
- Finding-to-campaign association
- Bulk remediation workflow
"""
from dataclasses import dataclass, field
from datetime import datetime, timezone, timedelta
from typing import Any


@dataclass
class CampaignFinding:
    """A finding associated with a campaign."""
    finding_id: str
    finding_fingerprint: str
    severity: str
    status: str  # new, triaged, remediated, false_positive
    risk_score: int
    assigned_to: str | None = None
    remediation_notes: str | None = None
    remediated_at: str | None = None


@dataclass
class SecurityCampaign:
    """A security campaign for tracking remediation of findings."""
    campaign_id: str
    name: str
    description: str
    owner_team: str
    assignee: str | None = None
    status: str = "open"  # open, in_progress, complete, cancelled
    priority: str = "medium"  # low, medium, high, critical
    sla_days: int = 30
    created_at: str | None = None
    updated_at: str | None = None
    completed_at: str | None = None
    findings: list[CampaignFinding] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)


class SecurityCampaignManager:
    """Manages security campaigns for remediation tracking."""

    def __init__(self):
        self.campaigns: dict[str, SecurityCampaign] = {}
        self.finding_to_campaign: dict[str, str] = {}  # finding_fingerprint -> campaign_id

    def create_campaign(self, name: str, description: str, owner_team: str,
                        assignee: str | None = None,
                        priority: str = "medium",
                        sla_days: int = 30) -> SecurityCampaign:
        """Create a new security campaign."""
        import hashlib
        campaign_id = f"camp-{hashlib.sha256((name
                                              + datetime_utc_now()).encode()).hexdigest()[:12]}"

        campaign = SecurityCampaign(
            campaign_id=campaign_id,
            name=name,
            description=description,
            owner_team=owner_team,
            assignee=assignee,
            priority=priority,
            sla_days=sla_days,
            created_at=datetime_utc_now(),
            updated_at=datetime_utc_now()
        )

        self.campaigns[campaign_id] = campaign
        return campaign

    def add_finding_to_campaign(self, campaign_id: str,
                                finding_fingerprint: str,
                                severity: str,
                                risk_score: int,
                                assigned_to: str | None = None) -> bool:
        """Add a finding to a campaign."""
        if campaign_id not in self.campaigns:
            return False

        campaign = self.campaigns[campaign_id]
        finding = CampaignFinding(
            finding_id=finding_fingerprint[:8],
            finding_fingerprint=finding_fingerprint,
            severity=severity,
            status="new",
            risk_score=risk_score,
            assigned_to=assigned_to
        )

        campaign.findings.append(finding)
        self.finding_to_campaign[finding_fingerprint] = campaign_id
        campaign.updated_at = datetime_utc_now()
        return True

    def remove_finding_from_campaign(self, campaign_id: str,
                                     finding_fingerprint: str) -> bool:
        """Remove a finding from a campaign."""
        if campaign_id not in self.campaigns:
            return False

        campaign = self.campaigns[campaign_id]
        campaign.findings = [
            f for f in campaign.findings
            if f.finding_fingerprint != finding_fingerprint
        ]
        if finding_fingerprint in self.finding_to_campaign:
            del self.finding_to_campaign[finding_fingerprint]
        campaign.updated_at = datetime_utc_now()
        return True

    def update_finding_status(self, finding_fingerprint: str,
                              status: str,
                              notes: str | None = None) -> bool:
        """Update the status of a finding within its campaign."""
        campaign_id = self.finding_to_campaign.get(finding_fingerprint)
        if not campaign_id:
            return False

        campaign = self.campaigns[campaign_id]
        for f in campaign.findings:
            if f.finding_fingerprint == finding_fingerprint:
                f.status = status
                if notes:
                    f.remediation_notes = notes
                if status in ("remediated", "false_positive"):
                    f.remediated_at = datetime_utc_now()
                campaign.updated_at = datetime_utc_now()
                self._update_campaign_status(campaign)
                return True
        return False

    def assign_finding(self, finding_fingerprint: str,
                       assignee: str) -> bool:
        """Assign a finding to an analyst/team."""
        campaign_id = self.finding_to_campaign.get(finding_fingerprint)
        if not campaign_id:
            return False

        campaign = self.campaigns[campaign_id]
        for f in campaign.findings:
            if f.finding_fingerprint == finding_fingerprint:
                f.assigned_to = assignee
                campaign.updated_at = datetime_utc_now()
                return True
        return False

    def assign_campaign(self, campaign_id: str, assignee: str) -> bool:
        """Assign a campaign to an analyst/team."""
        if campaign_id in self.campaigns:
            self.campaigns[campaign_id].assignee = assignee
            self.campaigns[campaign_id].updated_at = datetime_utc_now()
            return True
        return False

    def _update_campaign_status(self, campaign: SecurityCampaign) -> None:
        """Auto-update campaign status based on findings."""
        if not campaign.findings:
            campaign.status = "complete"
            return

        all_remediated = all(
            f.status in ("remediated", "false_positive")
            for f in campaign.findings
        )
        any_in_progress = any(
            f.status == "triaged" for f in campaign.findings
        )

        if all_remediated:
            campaign.status = "complete"
            campaign.completed_at = datetime_utc_now()
        elif any_in_progress:
            campaign.status = "in_progress"
        else:
            campaign.status = "open"

    def get_campaign(self, campaign_id: str) -> SecurityCampaign | None:
        """Get a campaign by ID."""
        return self.campaigns.get(campaign_id)

    def get_campaigns_by_status(self, status: str) -> list[SecurityCampaign]:
        """Get campaigns by status."""
        return [c for c in self.campaigns.values() if c.status == status]

    def get_campaigns_by_assignee(self, assignee: str) -> list[SecurityCampaign]:
        """Get campaigns assigned to a specific assignee."""
        return [c for c in self.campaigns.values() if c.assignee == assignee]

    def get_overdue_campaigns(self) -> list[SecurityCampaign]:
        """Get campaigns that have exceeded their SLA."""
        now = datetime.now(timezone.utc)
        overdue: list[SecurityCampaign] = []
        for c in self.campaigns.values():
            if c.status in ("complete", "cancelled"):
                continue
            if c.created_at:
                created = datetime.fromisoformat(c.created_at.replace("Z", "+00:00"))
                sla_deadline = created + timedelta(days=c.sla_days)
                if now > sla_deadline:
                    overdue.append(c)
        return overdue

    def get_campaign_metrics(self, campaign_id: str) -> dict[str, Any] | None:
        """Get metrics for a campaign."""
        if campaign_id not in self.campaigns:
            return None

        campaign = self.campaigns[campaign_id]
        total = len(campaign.findings)
        if total == 0:
            return {
                "campaign_id": campaign_id,
                "name": campaign.name,
                "status": campaign.status,
                "total_findings": 0,
                "remediated": 0,
                "false_positive": 0,
                "open": 0,
                "mttr_hours": None,
                "sla_compliance": None
            }

        remediated = sum(1 for f in campaign.findings if f.status == "remediated")
        false_positive = sum(1 for f in campaign.findings if f.status == "false_positive")
        open_count = sum(1 for f in campaign.findings if f.status in ("new", "triaged"))

        # Calculate MTTR for remediated findings
        remediated_findings = [f for f in campaign.findings
                               if f.status == "remediated" and f.remediated_at]
        mttr_hours = None
        if remediated_findings:
            total_hours = 0.0
            for f in remediated_findings:
                if f.remediated_at and campaign.created_at:
                    remediated_dt = datetime.fromisoformat(f.remediated_at.replace("Z", "+00:00"))
                    created_dt = datetime.fromisoformat(campaign.created_at.replace("Z", "+00:00"))
                    total_hours += (remediated_dt - created_dt).total_seconds() / 3600
            mttr_hours = round(total_hours / len(remediated_findings), 2)

        # SLA compliance
        sla_compliance = None
        if campaign.sla_days and mttr_hours is not None:
            sla_hours = campaign.sla_days * 24
            sla_compliance = round((mttr_hours / sla_hours) * 100, 2)

        return {
            "campaign_id": campaign_id,
            "name": campaign.name,
            "status": campaign.status,
            "priority": campaign.priority,
            "total_findings": total,
            "remediated": remediated,
            "false_positive": false_positive,
            "open": open_count,
            "remediation_rate": round((remediated / total) * 100, 2) if total > 0 else 0,
            "mttr_hours": mttr_hours,
            "sla_days": campaign.sla_days,
            "sla_compliance_percent": sla_compliance,
            "assignee": campaign.assignee,
            "owner_team": campaign.owner_team
        }

    def get_all_campaign_metrics(self) -> list[dict[str, Any]]:
        """Get metrics for all campaigns."""
        return [
            self.get_campaign_metrics(cid)
            for cid in self.campaigns
        ]

    def get_dashboard_summary(self) -> dict[str, Any]:
        """Get summary dashboard statistics."""
        total_campaigns = len(self.campaigns)
        open_campaigns = len([c for c in self.campaigns.values() if c.status == "open"])
        in_progress = len([c for c in self.campaigns.values() if c.status == "in_progress"])
        complete = len([c for c in self.campaigns.values() if c.status == "complete"])
        overdue = len(self.get_overdue_campaigns())

        total_findings = sum(len(c.findings) for c in self.campaigns.values())
        total_remediated = sum(
            1 for c in self.campaigns.values()
            for f in c.findings if f.status == "remediated"
        )

        return {
            "total_campaigns": total_campaigns,
            "open": open_campaigns,
            "in_progress": in_progress,
            "complete": complete,
            "overdue": overdue,
            "total_findings": total_findings,
            "total_remediated": total_remediated,
            "remediation_rate": round(
                (total_remediated / total_findings) * 100,
                2) if total_findings > 0 else 0}


def datetime_utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
