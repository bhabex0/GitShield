"""Non-Human Identity (NHI) Governance Module - 2026 Best Practices.

NHI governance tracks machine credentials (API keys, OAuth tokens, service
accounts, session cookies) separately from human users. Key capabilities:

- NHI discovery and inventory
- Ownership attribution (service/application ownership)
- Rotation tracking and due dates
- Revocation workflow
- NHI lifecycle management
- Criticality scoring for machine credentials
"""
from dataclasses import dataclass, field
from datetime import datetime, timezone, timedelta
from typing import Any


@dataclass
class NHICredential:
    """Represents a non-human identity credential."""
    nhi_id: str
    name: str
    credential_type: str  # api_key, oauth_token, service_account, session_cookie, database_password
    owner_service: str
    owner_team: str
    secret_hash: str  # SHA-256 of the secret value (never plaintext)
    last_verified: str | None = None
    is_live: bool = False
    rotation_due: str | None = None
    last_rotated: str | None = None
    revoked: bool = False
    criticality: str = "medium"  # low, medium, high, critical
    metadata: dict[str, Any] = field(default_factory=dict)
    created_at: str | None = None
    updated_at: str | None = None


@dataclass
class NHIService:
    """Represents a service that owns NHI credentials."""
    service_id: str
    service_name: str
    team: str
    environment: str  # production, staging, development
    criticality: str = "medium"
    contact_email: str | None = None
    slack_channel: str | None = None
    jira_project: str | None = None


class NHIGovernance:
    """NHI governance engine."""

    def __init__(self):
        self.credentials: dict[str, NHICredential] = {}
        self.services: dict[str, NHIService] = {}
        self.rotation_policies: dict[str, dict[str, Any]] = {}

    def register_service(self, service: NHIService) -> None:
        """Register a service that owns NHI credentials."""
        self.services[service.service_id] = service

    def register_credential(self, credential: NHICredential) -> None:
        """Register an NHI credential."""
        self.credentials[credential.nhi_id] = credential

    def add_rotation_policy(self, credential_type: str, days: int,
                            auto_rotate: bool = False) -> None:
        """Add a rotation policy for a credential type."""
        self.rotation_policies[credential_type] = {
            "rotation_days": days,
            "auto_rotate": auto_rotate
        }

    def get_credentials_due_for_rotation(self) -> list[NHICredential]:
        """Get credentials that are due for rotation."""
        now = datetime.now(timezone.utc)
        due: list[NHICredential] = []
        for cred in self.credentials.values():
            if cred.revoked:
                continue
            if cred.rotation_due:
                due_date = datetime.fromisoformat(cred.rotation_due.replace("Z", "+00:00"))
                if now >= due_date:
                    due.append(cred)
        return due

    def get_revoked_credentials(self) -> list[NHICredential]:
        """Get all revoked credentials."""
        return [c for c in self.credentials.values() if c.revoked]

    def get_credentials_by_service(self, service_id: str) -> list[NHICredential]:
        """Get all credentials owned by a service."""
        return [c for c in self.credentials.values() if c.owner_service == service_id]

    def get_credentials_by_team(self, team: str) -> list[NHICredential]:
        """Get all credentials owned by a team."""
        return [c for c in self.credentials.values() if c.owner_team == team]

    def get_critical_credentials(self) -> list[NHICredential]:
        """Get all critical severity credentials."""
        return [c for c in self.credentials.values()
                if c.criticality == "critical" and not c.revoked]

    def revoke_credential(self, nhi_id: str, reason: str = "") -> bool:
        """Revoke an NHI credential."""
        if nhi_id in self.credentials:
            self.credentials[nhi_id].revoked = True
            self.credentials[nhi_id].updated_at = datetime_utc_now()
            self.credentials[nhi_id].metadata["revocation_reason"] = reason
            self.credentials[nhi_id].metadata["revoked_at"] = datetime_utc_now()
            return True
        return False

    def mark_rotated(self, nhi_id: str, new_hash: str) -> bool:
        """Mark a credential as rotated."""
        if nhi_id in self.credentials:
            cred = self.credentials[nhi_id]
            cred.secret_hash = new_hash
            cred.last_rotated = datetime_utc_now()
            cred.updated_at = datetime_utc_now()
            # Set next rotation due date based on policy
            policy = self.rotation_policies.get(cred.credential_type, {})
            rotation_days = policy.get("rotation_days", 90)
            next_due = datetime.now(timezone.utc) + timedelta(days=rotation_days)
            cred.rotation_due = next_due.isoformat().replace("+00:00", "Z")
            return True
        return False

    def classify_credential_type(self, detector_name: str) -> str:
        """Classify a detector name into an NHI credential type."""
        name = detector_name.lower()
        if "aws" in name:
            return "api_key"
        if "github" in name or "token" in name or "oauth" in name:
            return "oauth_token"
        if "password" in name or "passwd" in name:
            return "database_password"
        if "private" in name or "key" in name:
            return "service_account"
        if "session" in name or "cookie" in name:
            return "session_cookie"
        return "api_key"

    def classify_criticality(self, detector_name: str, category: str,
                             severity: str) -> str:
        """Classify criticality based on detector, category, and severity."""
        if severity == "critical" or category == "secret":
            if detector_name.lower() in ("aws", "github", "stripe"):
                return "critical"
            return "high"
        if severity == "high" or category == "pii":
            return "high"
        if severity == "medium":
            return "medium"
        return "low"

    def create_credential_from_finding(self, finding: dict[str, Any],
                                       owner_service: str,
                                       owner_team: str,
                                       service_id: str | None = None) -> NHICredential:
        """Create an NHI credential from a detection finding."""
        import hashlib
        secret_value = finding.get("raw_match", "")
        secret_hash = hashlib.sha256(secret_value.encode()).hexdigest() if secret_value else ""

        nhi_id = f"nhi-{hashlib.sha256((finding.get('rule_id', '')
                                        + finding.get('file_path', '')).encode()).hexdigest()[:12]}"

        credential_type = self.classify_credential_type(finding.get("rule_name", ""))
        criticality = self.classify_criticality(
            finding.get("rule_name", ""),
            finding.get("category", ""),
            finding.get("severity", "medium")
        )

        # Set rotation due date
        policy = self.rotation_policies.get(credential_type, {})
        rotation_days = policy.get("rotation_days", 90)
        rotation_due = (datetime.now(timezone.utc) + timedelta(days=rotation_days)
                        ).isoformat().replace("+00:00", "Z")

        credential = NHICredential(
            nhi_id=nhi_id,
            name=finding.get("rule_name", "Unknown"),
            credential_type=credential_type,
            owner_service=owner_service,
            owner_team=owner_team,
            secret_hash=secret_hash,
            is_live=finding.get("verified", False),
            rotation_due=rotation_due,
            criticality=criticality,
            metadata={
                "rule_id": finding.get("rule_id", ""),
                "file_path": finding.get("file_path", ""),
                "repo": finding.get("repo", ""),
                "severity": finding.get("severity", ""),
                "category": finding.get("category", "")
            },
            created_at=datetime_utc_now(),
            updated_at=datetime_utc_now()
        )

        self.register_credential(credential)
        return credential

    def list_inventory(self) -> list[dict[str, Any]]:
        """Return a redacted inventory. Secret values are never included."""
        items: list[dict[str, Any]] = []
        for cred in self.credentials.values():
            items.append({
                "nhi_id": cred.nhi_id,
                "name": cred.name,
                "credential_type": cred.credential_type,
                "owner_service": cred.owner_service,
                "owner_team": cred.owner_team,
                "secret_hash": cred.secret_hash,
                "is_live": cred.is_live,
                "revoked": cred.revoked,
                "criticality": cred.criticality,
                "rotation_due": cred.rotation_due,
                "last_rotated": cred.last_rotated,
                "rule_id": cred.metadata.get("rule_id", ""),
                "file_path": cred.metadata.get("file_path", ""),
            })
        return items

    def governance_report(self) -> dict[str, Any]:
        """Inventory plus rotation and criticality posture."""
        summary = self.get_nhi_summary()
        due = [
            item for item in self.list_inventory()
            if item["nhi_id"] in {cred.nhi_id for cred in self.get_credentials_due_for_rotation()}
        ]
        return {
            "summary": summary,
            "inventory": self.list_inventory(),
            "due_for_rotation": due,
            "critical_open": [
                item for item in self.list_inventory()
                if item["criticality"] == "critical" and not item["revoked"]
            ],
        }

    def get_nhi_summary(self) -> dict[str, Any]:
        """Get summary statistics for NHI governance."""
        total = len(self.credentials)
        revoked = len([c for c in self.credentials.values() if c.revoked])
        live = len([c for c in self.credentials.values() if c.is_live and not c.revoked])
        critical = len([c for c in self.credentials.values()
                       if c.criticality == "critical" and not c.revoked])
        due_for_rotation = len(self.get_credentials_due_for_rotation())

        by_type: dict[str, int] = {}
        for c in self.credentials.values():
            by_type[c.credential_type] = by_type.get(c.credential_type, 0) + 1

        by_criticality: dict[str, int] = {}
        for c in self.credentials.values():
            if not c.revoked:
                by_criticality[c.criticality] = by_criticality.get(c.criticality, 0) + 1

        return {
            "total_credentials": total,
            "active_live": live,
            "revoked": revoked,
            "critical": critical,
            "due_for_rotation": due_for_rotation,
            "by_type": by_type,
            "by_criticality": by_criticality,
            "services_registered": len(self.services)
        }


def datetime_utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
