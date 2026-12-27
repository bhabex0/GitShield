"""
GitShield On-Call & Escalation - Phase 6
On-call rotation, escalation policies, and automated escalation of unacknowledged alerts.
"""

import hashlib
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


@dataclass
class OnCallRotation:
    """On-call rotation schedule."""
    rotation_id: str
    name: str
    members: list[dict[str, Any]]  # List of {name, email, phone, slack_id}
    rotation_order: list[str]  # List of member IDs in rotation order
    current_index: int = 0
    rotation_interval_hours: int = 24  # Hours per rotation
    last_rotation: str | None = None

    def get_current_oncall(self) -> dict[str, Any] | None:
        """Get current on-call engineer."""
        if not self.members or not self.rotation_order:
            return None
        member_id = self.rotation_order[self.current_index % len(self.rotation_order)]
        for m in self.members:
            if m.get("id") == member_id:
                return m
        return None

    def get_next_oncall(self) -> dict[str, Any] | None:
        """Get next on-call engineer."""
        if not self.members or not self.rotation_order:
            return None
        next_index = (self.current_index + 1) % len(self.rotation_order)
        member_id = self.rotation_order[next_index]
        for m in self.members:
            if m.get("id") == member_id:
                return m
        return None

    def rotate(self) -> dict[str, Any] | None:
        """Rotate to next on-call engineer."""
        if not self.rotation_order:
            return None
        self.current_index = (self.current_index + 1) % len(self.rotation_order)
        self.last_rotation = utc_now_iso()
        return self.get_current_oncall()


@dataclass
class EscalationPolicy:
    """Escalation policy for unacknowledged alerts."""
    policy_id: str
    name: str
    # severity -> {escalation_after_hours, escalate_to, max_escalations}
    severity_levels: dict[str, dict[str, Any]]
    default_escalation_hours: int = 4


@dataclass
class EscalationRecord:
    """Escalation record for a finding."""
    escalation_id: str
    finding_fingerprint: str
    current_level: int
    escalated_to: str | None
    escalated_at: str | None
    acknowledged_at: str | None
    resolved_at: str | None
    escalation_count: int = 0


class OnCallManager:
    """
    On-Call & Escalation Manager for GitShield.
    Manages on-call rotations, escalation policies, and auto-escalation of unacknowledged alerts.
    """

    def __init__(self):
        self.rotations: dict[str, OnCallRotation] = {}
        self.policies: dict[str, EscalationPolicy] = {}
        self.escalations: dict[str, EscalationRecord] = {}
        self.notification_log: list[dict[str, Any]] = []

    def create_rotation(
        self,
        rotation_id: str,
        name: str,
        members: list[dict[str, Any]],
        rotation_order: list[str] | None = None,
        rotation_interval_hours: int = 24,
    ) -> OnCallRotation:
        """Create an on-call rotation."""
        if rotation_order is None:
            rotation_order = [m.get("id", f"member_{i}") for i, m in enumerate(members)]

        rotation = OnCallRotation(
            rotation_id=rotation_id,
            name=name,
            members=members,
            rotation_order=rotation_order,
            rotation_interval_hours=rotation_interval_hours,
        )
        self.rotations[rotation_id] = rotation
        return rotation

    def create_escalation_policy(
        self,
        policy_id: str,
        name: str,
        severity_levels: dict[str, dict[str, Any]],
        default_escalation_hours: int = 4,
    ) -> EscalationPolicy:
        """Create an escalation policy."""
        policy = EscalationPolicy(
            policy_id=policy_id,
            name=name,
            severity_levels=severity_levels,
            default_escalation_hours=default_escalation_hours,
        )
        self.policies[policy_id] = policy
        return policy

    def get_oncall_for_severity(
        self,
        severity: str,
        rotation_id: str = "primary",
    ) -> dict[str, Any] | None:
        """Get current on-call person for a severity level."""
        rotation = self.rotations.get(rotation_id)
        if not rotation:
            return None
        return rotation.get_current_oncall()

    def escalate_finding(
        self,
        finding_fingerprint: str,
        severity: str,
        current_level: int = 0,
        policy_id: str = "default",
    ) -> EscalationRecord | None:
        """
        Escalate a finding to the next level.
        Returns the escalation record or None if max escalations reached.
        """
        policy = self.policies.get(policy_id)
        if not policy:
            # Default escalation policy
            policy = EscalationPolicy(
                policy_id="default",
                name="Default",
                severity_levels={
                    "critical": {"escalation_after_hours": 1, "max_escalations": 3},
                    "high": {"escalation_after_hours": 4, "max_escalations": 2},
                    "medium": {"escalation_after_hours": 24, "max_escalations": 1},
                    "low": {"escalation_after_hours": 72, "max_escalations": 0},
                },
            )

        severity_policy = policy.severity_levels.get(severity, {})
        max_escalations = severity_policy.get("max_escalations", 0)

        # Check if already escalated
        existing = self.escalations.get(finding_fingerprint)
        if existing:
            if existing.escalation_count >= max_escalations:
                return existing  # Max escalations reached
            current_level = existing.current_level + 1
            existing.escalation_count += 1
            existing.escalated_at = utc_now_iso()
        else:
            existing = EscalationRecord(
                escalation_id=hashlib.sha256(
                    f"{finding_fingerprint}:{utc_now_iso()}".encode()).hexdigest()[:16],
                finding_fingerprint=finding_fingerprint,
                current_level=current_level,
                escalated_at=utc_now_iso(),
            )
            self.escalations[finding_fingerprint] = existing

        # Determine who to escalate to
        rotation = self.get_oncall_for_severity(severity)
        if rotation:
            existing.escalated_to = rotation.get("email", rotation.get("name", "unknown"))

        self.escalations[finding_fingerprint] = existing
        self._log_notification(
            finding_fingerprint=finding_fingerprint,
            escalation_id=existing.escalation_id,
            escalated_to=existing.escalated_to,
            severity=severity,
            escalation_level=existing.escalation_count,
        )

        return existing

    def acknowledge_finding(
        self,
        finding_fingerprint: str,
        acknowledged_by: str,
    ) -> bool:
        """Mark a finding as acknowledged by an on-call engineer."""
        existing = self.escalations.get(finding_fingerprint)
        if existing:
            existing.acknowledged_at = utc_now_iso()
            self._log_notification(
                finding_fingerprint=finding_fingerprint,
                escalation_id=existing.escalation_id,
                escalated_to=acknowledged_by,
                severity="unknown",
                escalation_level=existing.escalation_count,
                action="acknowledged",
            )
            return True
        return False

    def resolve_finding(
        self,
        finding_fingerprint: str,
        resolved_by: str,
    ) -> bool:
        """Mark a finding as resolved."""
        existing = self.escalations.get(finding_fingerprint)
        if existing:
            existing.resolved_at = utc_now_iso()
            self._log_notification(
                finding_fingerprint=finding_fingerprint,
                escalation_id=existing.escalation_id,
                escalated_to=resolved_by,
                severity="unknown",
                escalation_level=existing.escalation_count,
                action="resolved",
            )
            return True
        return False

    def get_escalations_needing_attention(
        self,
        hours_threshold: int = 4,
    ) -> list[EscalationRecord]:
        """Get escalations that need attention (escalated but not acknowledged/resolved within threshold)."""
        now = datetime.now(timezone.utc)
        results = []
        for esc in self.escalations.values():
            if esc.acknowledged_at or esc.resolved_at:
                continue
            if esc.escalated_at:
                escalated_dt = datetime.fromisoformat(esc.escalated_at.replace("Z", "+00:00"))
                hours_open = (now - escalated_dt).total_seconds() / 3600
                if hours_open > hours_threshold:
                    results.append(esc)
        return results

    def _log_notification(
        self,
        finding_fingerprint: str,
        escalation_id: str,
        escalated_to: str | None,
        severity: str,
        escalation_level: int,
        action: str = "escalated",
    ):
        """Log notification event."""
        self.notification_log.append({
            "timestamp": utc_now_iso(),
            "finding_fingerprint": finding_fingerprint,
            "escalation_id": escalation_id,
            "escalated_to": escalated_to,
            "severity": severity,
            "escalation_level": escalation_level,
            "action": action,
        })

    def get_escalation_summary(self) -> dict[str, Any]:
        """Get escalation summary statistics."""
        total = len(self.escalations)
        acknowledged = sum(1 for e in self.escalations.values() if e.acknowledged_at)
        resolved = sum(1 for e in self.escalations.values() if e.resolved_at)
        pending = total - acknowledged - resolved

        by_severity: dict[str, int] = {}
        for esc in self.escalations.values():
            # We don't store severity in EscalationRecord, but we could add it
            by_severity["unknown"] = by_severity.get("unknown", 0) + 1

        return {
            "total_escalations": total,
            "acknowledged": acknowledged,
            "resolved": resolved,
            "pending": pending,
            "by_severity": by_severity,
            "notifications_sent": len(self.notification_log),
        }


# Convenience function
def create_oncall_manager() -> OnCallManager:
    """Create an OnCallManager instance."""
    return OnCallManager()


def quick_escalate(
    manager: OnCallManager,
    finding_fingerprint: str,
    severity: str,
) -> dict[str, Any] | None:
    """Quick escalate a finding."""
    result = manager.escalate_finding(finding_fingerprint, severity)
    if result:
        return {
            "escalation_id": result.escalation_id,
            "finding_fingerprint": result.finding_fingerprint,
            "escalated_to": result.escalated_to,
            "escalation_count": result.escalation_count,
            "escalated_at": result.escalated_at,
        }
    return None
