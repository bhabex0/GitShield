"""Ticketing system integrations for GitShield.

Supports:
- Jira Cloud / Server (REST API)
- ServiceNow (Table API)

Each function creates an incident/ticket for a high-severity finding and
returns the ticket ID and URL.
"""
from typing import Any

import requests


def jira_create_ticket(
    finding: dict[str, Any],
    jira_url: str,
    email: str,
    api_token: str,
    project_key: str,
    issue_type: str = "Security",
    labels: list[str] | None = None,
) -> dict[str, Any]:
    """Create a Jira ticket for a leak finding.

    Uses Jira Cloud REST API v2 /api/2/issue.
    See: https://developer.atlassian.com/cloud/jira/platform/rest/v2/
    """
    labels = labels or ["gitshield", "data-leakage", finding.get("severity", "medium")]
    payload = {
        "fields": {
            "project": {"key": project_key},
            "summary": f"[GitShield] {finding.get('rule_name', 'Data Leakage')} - {finding.get('company_user_id', 'unknown')}",
            "description": {
                "type": "doc",
                "version": 1,
                "content": [
                    {
                        "type": "paragraph",
                        "content": [
                            {
                                "type": "text",
                                "text": "GitShield detected a potential data leakage:\n",
                            }
                        ],
                    },
                    {
                        "type": "codeBlock",
                        "content": [
                            {
                                "type": "text",
                                "text": (
                                    f"Finding ID: {finding.get('finding_fingerprint', '')}\n"
                                    f"Severity: {finding.get('severity', 'medium')}\n"
                                    f"Rule: {finding.get('rule_name', '')} ({finding.get('rule_id', '')})\n"
                                    f"Category: {finding.get('category', '')}\n"
                                    f"Company User: {finding.get('company_user_id', '')}\n"
                                    f"GitHub User: {finding.get('github_username', '')}\n"
                                    f"Repository: {finding.get('repo_full_name', '')}\n"
                                    f"File: {finding.get('file_path', '')}\n"
                                    f"File URL: {finding.get('file_url', '')}\n"
                                    f"Commit SHA: {finding.get('commit_sha', '')}\n"
                                    f"File Hash (SHA-256): {finding.get('file_hash_sha256', '')}\n"
                                    f"Evidence (Redacted): {finding.get('evidence_redacted', '***REDACTED***')}\n"
                                    f"First Seen: {finding.get('first_seen_at', '')}\n"
                                    f"Last Seen: {finding.get('last_seen_at', '')}\n"
                                ),
                            }
                        ],
                    },
                ],
            },
            "issuetype": {"name": issue_type},
            "labels": labels,
        }
    }

    try:
        resp = requests.post(
            f"{jira_url.rstrip('/')}/rest/api/2/issue",
            auth=(email, api_token),
            headers={"Accept": "application/json", "Content-Type": "application/json"},
            json=payload,
            timeout=30,
        )
        if resp.status_code >= 400:
            return {
                "system": "jira",
                "status": "failed",
                "error": f"HTTP {resp.status_code}: {resp.text[:200]}",
            }
        data = resp.json()
        ticket_key = data.get("key", "")
        return {
            "system": "jira",
            "status": "created",
            "ticket_id": ticket_key,
            "ticket_url": f"{jira_url.rstrip('/')}/browse/{ticket_key}",
            "error": None,
        }
    except Exception as e:
        return {"system": "jira", "status": "failed", "error": str(e)}


def servicenow_create_incident(
    finding: dict[str, Any],
    instance_url: str,
    username: str,
    password: str,
    assignment_group: str | None = None,
    caller_id: str | None = None,
) -> dict[str, Any]:
    """Create a ServiceNow incident for a leak finding.

    Uses ServiceNow Table API /api/now/table/incident.
    See: https://developer.servicenow.com/app.do#!/api-reference/v2_prime/table-api
    """
    priority_map = {"critical": "1", "high": "2", "medium": "3", "low": "4"}
    priority = priority_map.get(finding.get("severity", "medium"), "3")

    payload = {
        "short_description": f"[GitShield] {finding.get('rule_name', 'Data Leakage')} - {finding.get('company_user_id', 'unknown')}",
        "description": (
            f"GitShield detected a potential data leakage:\n\n"
            f"Finding ID: {finding.get('finding_fingerprint', '')}\n"
            f"Severity: {finding.get('severity', 'medium')}\n"
            f"Rule: {finding.get('rule_name', '')} ({finding.get('rule_id', '')})\n"
            f"Category: {finding.get('category', '')}\n"
            f"Company User: {finding.get('company_user_id', '')}\n"
            f"GitHub User: {finding.get('github_username', '')}\n"
            f"Repository: {finding.get('repo_full_name', '')}\n"
            f"File: {finding.get('file_path', '')}\n"
            f"File URL: {finding.get('file_url', '')}\n"
            f"Commit SHA: {finding.get('commit_sha', '')}\n"
            f"File Hash (SHA-256): {finding.get('file_hash_sha256', '')}\n"
            f"Evidence (Redacted): {finding.get('evidence_redacted', '***REDACTED***')}\n"
            f"First Seen: {finding.get('first_seen_at', '')}\n"
            f"Last Seen: {finding.get('last_seen_at', '')}\n"
        ),
        "priority": priority,
        "category": "security",
        "subcategory": "data-leakage",
    }

    if assignment_group:
        payload["assignment_group"] = assignment_group
    if caller_id:
        payload["caller_id"] = caller_id

    try:
        resp = requests.post(
            f"{instance_url.rstrip('/')}/api/now/table/incident",
            auth=(username, password),
            headers={"Accept": "application/json", "Content-Type": "application/json"},
            json=payload,
            timeout=30,
        )
        if resp.status_code >= 400:
            return {
                "system": "servicenow",
                "status": "failed",
                "error": f"HTTP {resp.status_code}: {resp.text[:200]}",
            }
        data = resp.json().get("result", {})
        ticket_number = data.get("number", "")
        ticket_sys_id = data.get("sys_id", "")
        return {
            "system": "servicenow",
            "status": "created",
            "ticket_id": ticket_number,
            "ticket_sys_id": ticket_sys_id,
            "ticket_url": f"{
                instance_url.rstrip('/')}/nav_to.do?uri=incident.do?sys_id={ticket_sys_id}",
            "error": None,
        }
    except Exception as e:
        return {"system": "servicenow", "status": "failed", "error": str(e)}
