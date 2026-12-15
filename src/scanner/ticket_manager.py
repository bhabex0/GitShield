"""
Ticket Manager - GitShield Enterprise
Unified interface for ticketing integrations (Jira, ServiceNow).
"""

from typing import Any
from .jira_integration import JiraIntegration
from .servicenow_integration import ServiceNowIntegration
from .ticket_base import TicketClientProtocol


class TicketManager:
    """
    Unified ticket management for GitShield findings.
    Supports Jira and ServiceNow backends.
    """

    def __init__(self, system: str = "jira", **kwargs):
        self.system = system.lower()
        self.ticket_client: TicketClientProtocol | None = None

        if self.system == "jira":
            self.ticket_client = JiraIntegration(
                base_url=kwargs.get("jira_url", ""),
                email=kwargs.get("jira_email", ""),
                api_token=kwargs.get("jira_api_token", ""),
                project_key=kwargs.get("jira_project_key", ""),
                issue_type=kwargs.get("jira_issue_type", "Security")
            )
        elif self.system == "servicenow":
            self.ticket_client = ServiceNowIntegration(
                instance_url=kwargs.get("servicenow_url", ""),
                username=kwargs.get("servicenow_username", ""),
                password=kwargs.get("servicenow_password", "")
            )
        else:
            raise ValueError(f"Unsupported ticket system: {system}")

    def create_ticket(self, finding: dict[str, Any]) -> dict[str, Any]:
        """Create a ticket in the configured system."""
        if not self.ticket_client:
            return {"status": "failed", "error": "Ticket client not initialized"}

        return self.ticket_client.create_ticket(finding)

    def update_ticket(self, ticket_id: str, status: str,
                      comment: str | None = None) -> dict[str, Any]:
        """Update a ticket status."""
        if not self.ticket_client:
            return {"status": "failed", "error": "Ticket client not initialized"}

        return self.ticket_client.update_ticket(ticket_id, status, comment)

    def is_available(self) -> bool:
        """Check if ticket integration is configured."""
        return self.ticket_client is not None
