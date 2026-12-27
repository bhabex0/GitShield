"""
Slack Integration - GitShield Enterprise
Sends formatted alerts to Slack channels with interactive buttons for triage.
"""

import requests
from typing import Any
from datetime import datetime, timezone


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


class SlackIntegration:
    """
    Slack webhook integration for GitShield findings.
    Sends rich, interactive Slack messages with action buttons.
    """

    def __init__(self, webhook_url: str, channel: str = "#security-alerts"):
        self.webhook_url = webhook_url
        self.channel = channel

    def send_finding(self, finding: dict[str, Any]) -> dict[str, Any]:
        """
        Send a finding alert to Slack with interactive buttons.
        """
        severity = finding.get("severity", "medium").lower()
        severity_color = {
            "critical": "#FF0000",
            "high": "#FF8C00",
            "medium": "#FFA500",
            "low": "#00FF00"
        }.get(severity, "#808080")

        severity_emoji = {
            "critical": "🚨",
            "high": "🔴",
            "medium": "🟠",
            "low": "🟡"
        }.get(severity, "⚪")

        blocks = [{"type": "header",
                   "text": {"type": "plain_text",
                            "text": f"{severity_emoji} GitShield Alert: {severity.upper()}"}},
                  {"type": "section",
                   "fields": [{"type": "mrkdwn",
                               "text": f"*Rule:* {finding.get('rule_name',
                                                              'Unknown')}"},
                              {"type": "mrkdwn",
                               "text": f"*Repo:* {finding.get('repo_full_name',
                                                              'Unknown')}"},
                              {"type": "mrkdwn",
                               "text": f"*File:* `{finding.get('file_path',
                                                               'Unknown')}`"},
                              {"type": "mrkdwn",
                               "text": f"*User:* {finding.get('github_username',
                                                              'Unknown')}"},
                              {"type": "mrkdwn",
                               "text": f"*File Hash:* `{finding.get('file_hash_sha256',
                                                                    'N/A')[:16]}...`"},
                              {"type": "mrkdwn",
                               "text": f"*Risk Score:* {finding.get('risk_score',
                                                                    0)}/100"}]},
                  {"type": "section",
                   "text": {"type": "mrkdwn",
                            "text": f"*Evidence:* `{finding.get('evidence_redacted',
                                                                '***REDACTED***')}`\n*View:* <{finding.get('file_url',
                                                                                                           '')}|Open on GitHub>"}},
                  {"type": "actions",
                   "elements": [{"type": "button",
                                 "text": {"type": "plain_text",
                                          "text": "✅ Triaged"},
                                 "style": "primary",
                                 "action_id": f"triage_{finding.get('finding_fingerprint',
                                                                    '')}"},
                                {"type": "button",
                                 "text": {"type": "plain_text",
                                          "text": "⚠️ False Positive"},
                                 "action_id": f"false_positive_{finding.get('finding_fingerprint',
                                                                            '')}"},
                                {"type": "button",
                                 "text": {"type": "plain_text",
                                          "text": "✅ Remediated"},
                                 "style": "danger",
                                 "action_id": f"remediated_{finding.get('finding_fingerprint',
                                                                        '')}"}]},
                  {"type": "context",
                   "elements": [{"type": "mrkdwn",
                                 "text": f"First Seen: {finding.get('first_seen_at',
                                                                    'Unknown')} | GitShield v0.2.0"}]}]

        payload = {
            "channel": self.channel,
            "username": "GitShield",
            "icon_emoji": ":shield:",
            "blocks": blocks,
            "text": f"GitShield {
                severity.upper()} Alert: {
                finding.get(
                    'rule_name',
                    'Unknown')} in {
                    finding.get(
                        'repo_full_name',
                        'Unknown')}"}

        try:
            resp = requests.post(self.webhook_url, json=payload, timeout=30)
            if resp.status_code >= 400:
                return {"status": "failed", "error": f"HTTP {resp.status_code}: {resp.text[:200]}"}
            return {"status": "sent", "channel": self.channel}
        except Exception as e:
            return {"status": "failed", "error": str(e)}

    def send_summary(self, findings: list[dict[str, Any]],
                     channel: str | None = None) -> dict[str, Any]:
        """
        Send a summary of multiple findings to Slack.
        """
        channel = channel or self.channel
        critical = sum(1 for f in findings if f.get("severity") == "critical")
        high = sum(1 for f in findings if f.get("severity") == "high")
        medium = sum(1 for f in findings if f.get("severity") == "medium")
        low = sum(1 for f in findings if f.get("severity") == "low")

        blocks = [
            {
                "type": "header",
                "text": {
                    "type": "plain_text",
                    "text": "🛡️ GitShield Scan Summary"
                }
            },
            {
                "type": "section",
                "fields": [
                    {"type": "mrkdwn", "text": f"*Total Findings:* {len(findings)}"},
                    {"type": "mrkdwn", "text": f"*🚨 Critical:* {critical}"},
                    {"type": "mrkdwn", "text": f"*🔴 High:* {high}"},
                    {"type": "mrkdwn", "text": f"*🟠 Medium:* {medium}"},
                    {"type": "mrkdwn", "text": f"*🟡 Low:* {low}"}
                ]
            },
            {
                "type": "divider"
            },
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": "*Top Critical Findings:*"
                }
            }
        ]

        # Add top 5 critical findings
        critical_findings = [f for f in findings if f.get("severity") == "critical"][:5]
        for f in critical_findings:
            blocks.append(
                {
                    "type": "section",
                    "text": {
                        "type": "mrkdwn",
                        "text": f"• `{
                            f.get(
                                'rule_name',
                                'Unknown')}` in `{
                            f.get(
                                'repo_full_name',
                                'Unknown')}` by `{
                            f.get(
                                'github_username',
                                'Unknown')}`"}})

        payload = {
            "channel": channel,
            "username": "GitShield",
            "icon_emoji": ":shield:",
            "blocks": blocks,
            "text": f"GitShield Scan Summary: {
                len(findings)} findings ({critical} critical, {high} high)"}

        try:
            resp = requests.post(self.webhook_url, json=payload, timeout=30)
            if resp.status_code >= 400:
                return {"status": "failed", "error": f"HTTP {resp.status_code}: {resp.text[:200]}"}
            return {"status": "sent", "channel": channel}
        except Exception as e:
            return {"status": "failed", "error": str(e)}
