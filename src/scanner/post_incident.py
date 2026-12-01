"""
GitShield Post-Incident Review - Phase 7
Post-incident review workflow with postmortem templates, lessons learned,
and incident closure documentation.
"""

import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any


def utc_now_iso() -> str:
    return datetime.utcnow().replace(microsecond=0).isoformat().replace("+00:00", "Z")


@dataclass
class PostIncidentReview:
    """Post-incident review record."""
    review_id: str
    finding_fingerprint: str
    incident_title: str
    incident_description: str
    severity: str
    detected_at: str
    remediated_at: str | None = None
    root_cause: str | None = None
    contributing_factors: list[str] = field(default_factory=list)
    remediation_actions: list[str] = field(default_factory=list)
    preventive_actions: list[str] = field(default_factory=list)
    lessons_learned: list[str] = field(default_factory=list)
    action_items: list[dict[str, Any]] = field(default_factory=list)
    mttd_minutes: float | None = None
    mttr_minutes: float | None = None
    status: str = "open"  # open, in_progress, completed, closed
    created_by: str | None = None
    reviewed_by: str | None = None
    approved_by: str | None = None
    created_at: str | None = None
    completed_at: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)


class PostIncidentReviewManager:
    """
    Post-Incident Review Manager for GitShield.
    Manages post-incident reviews, postmortems, and lessons learned.
    """

    def __init__(self):
        self.reviews: dict[str, PostIncidentReview] = {}

    def create_review(
        self,
        finding_fingerprint: str,
        incident_title: str,
        incident_description: str,
        severity: str,
        detected_at: str | None = None,
        remediated_at: str | None = None,
        created_by: str | None = None,
    ) -> PostIncidentReview:
        """Create a new post-incident review."""
        review_id = hashlib.sha256(
            f"{finding_fingerprint}:{utc_now_iso()}".encode()
        ).hexdigest()[:16]

        review = PostIncidentReview(
            review_id=review_id,
            finding_fingerprint=finding_fingerprint,
            incident_title=incident_title,
            incident_description=incident_description,
            severity=severity,
            detected_at=detected_at or utc_now_iso(),
            remediated_at=remediated_at,
            created_by=created_by,
            created_at=utc_now_iso(),
        )
        self.reviews[review_id] = review
        return review

    def update_review(
        self,
        review_id: str,
        **updates,
    ) -> PostIncidentReview | None:
        """Update a post-incident review."""
        review = self.reviews.get(review_id)
        if not review:
            return None

        for key, value in updates.items():
            if hasattr(review, key):
                setattr(review, key, value)

        self.reviews[review_id] = review
        return review

    def add_action_item(
        self,
        review_id: str,
        action_description: str,
        owner: str | None = None,
        due_date: str | None = None,
        priority: str = "medium",
    ) -> dict[str, Any] | None:
        """Add an action item to a review."""
        review = self.reviews.get(review_id)
        if not review:
            return None

        action_item = {
            "action_id": hashlib.sha256(
                f"{review_id}:{action_description}:{utc_now_iso()}".encode()
            ).hexdigest()[:12],
            "action_description": action_description,
            "owner": owner,
            "due_date": due_date,
            "priority": priority,
            "status": "open",
            "created_at": utc_now_iso(),
            "completed_at": None,
        }
        review.action_items.append(action_item)
        self.reviews[review_id] = review
        return action_item

    def complete_action_item(
        self,
        review_id: str,
        action_id: str,
    ) -> bool:
        """Mark an action item as completed."""
        review = self.reviews.get(review_id)
        if not review:
            return False

        for item in review.action_items:
            if item["action_id"] == action_id:
                item["status"] = "completed"
                item["completed_at"] = utc_now_iso()
                self.reviews[review_id] = review
                return True
        return False

    def complete_review(
        self,
        review_id: str,
        reviewed_by: str | None = None,
        approved_by: str | None = None,
    ) -> bool:
        """Complete a post-incident review."""
        review = self.reviews.get(review_id)
        if not review:
            return False

        review.status = "completed"
        review.reviewed_by = reviewed_by
        review.approved_by = approved_by
        review.completed_at = utc_now_iso()
        self.reviews[review_id] = review
        return True

    def get_review(self, review_id: str) -> PostIncidentReview | None:
        """Get a review by ID."""
        return self.reviews.get(review_id)

    def get_reviews_by_finding(self, finding_fingerprint: str) -> list[PostIncidentReview]:
        """Get all reviews for a finding."""
        return [
            r for r in self.reviews.values()
            if r.finding_fingerprint == finding_fingerprint
        ]

    def get_reviews_by_status(self, status: str) -> list[PostIncidentReview]:
        """Get reviews by status."""
        return [r for r in self.reviews.values() if r.status == status]

    def get_reviews_by_severity(self, severity: str) -> list[PostIncidentReview]:
        """Get reviews by severity."""
        return [r for r in self.reviews.values() if r.severity == severity]

    def get_incomplete_reviews(self) -> list[PostIncidentReview]:
        """Get reviews that are not completed."""
        return [
            r for r in self.reviews.values()
            if r.status not in ("completed", "closed")
        ]

    def get_review_summary(self) -> dict[str, Any]:
        """Get review summary statistics."""
        total = len(self.reviews)
        if total == 0:
            return {
                "total_reviews": 0,
                "by_status": {},
                "by_severity": {},
                "avg_mttr_minutes": 0,
                "completed_count": 0,
                "incomplete_count": 0,
            }

        by_status: dict[str, int] = {}
        by_severity: dict[str, int] = {}
        completed_count = 0
        incomplete_count = 0
        mttr_values = []

        for r in self.reviews.values():
            by_status[r.status] = by_status.get(r.status, 0) + 1
            by_severity[r.severity] = by_severity.get(r.severity, 0) + 1

            if r.status == "completed":
                completed_count += 1
            else:
                incomplete_count += 1

            if r.mttr_minutes is not None:
                mttr_values.append(r.mttr_minutes)

        avg_mttr = sum(mttr_values) / len(mttr_values) if mttr_values else 0

        return {
            "total_reviews": total,
            "by_status": by_status,
            "by_severity": by_severity,
            "avg_mttr_minutes": round(avg_mttr, 2),
            "completed_count": completed_count,
            "incomplete_count": incomplete_count,
        }

    def export_review(self, review_id: str) -> dict[str, Any] | None:
        """Export a review as a dictionary for reporting."""
        review = self.reviews.get(review_id)
        if not review:
            return None

        return {
            "review_id": review.review_id,
            "finding_fingerprint": review.finding_fingerprint,
            "incident_title": review.incident_title,
            "incident_description": review.incident_description,
            "severity": review.severity,
            "detected_at": review.detected_at,
            "remediated_at": review.remediated_at,
            "root_cause": review.root_cause,
            "contributing_factors": review.contributing_factors,
            "remediation_actions": review.remediation_actions,
            "preventive_actions": review.preventive_actions,
            "lessons_learned": review.lessons_learned,
            "action_items": review.action_items,
            "mttr_minutes": review.mttr_minutes,
            "status": review.status,
            "created_by": review.created_by,
            "reviewed_by": review.reviewed_by,
            "approved_by": review.approved_by,
            "created_at": review.created_at,
            "completed_at": review.completed_at,
            "metadata": review.metadata,
        }


# Convenience function
def create_pir_manager() -> PostIncidentReviewManager:
    """Create a PostIncidentReviewManager instance."""
    return PostIncidentReviewManager()


def quick_create_review(
    manager: PostIncidentReviewManager,
    finding_fingerprint: str,
    title: str,
    description: str,
    severity: str,
) -> PostIncidentReview:
    """Quick create a post-incident review."""
    return manager.create_review(
        finding_fingerprint=finding_fingerprint,
        incident_title=title,
        incident_description=description,
        severity=severity,
    )