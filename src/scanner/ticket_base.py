"""
Ticket Client Protocol - GitShield Enterprise
Common interface for ticketing integrations (Jira, ServiceNow).
"""
from typing import Any, Protocol


class TicketClientProtocol(Protocol):
    """Protocol for ticket client implementations."""

    def create_ticket(self, finding: dict[str, Any]) -> dict[str, Any]:
        """Create a ticket in the configured system."""
        ...

    def update_ticket(self, ticket_id: str, status: str,
                      comment: str | None = None) -> dict[str, Any]:
        """Update a ticket status."""
        ...
