"""
Notification Engine for GitShield.
Handles alerting, notifications, and custom script execution.
"""

import asyncio
import smtplib
import json
import logging
import subprocess
import shlex
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Dict, List, Any, Optional, Callable
from datetime import datetime, timedelta
from enum import Enum
from pathlib import Path
import aiohttp
import ssl

logger = logging.getLogger(__name__)


class NotificationChannel(str, Enum):
    EMAIL = "email"
    SLACK = "slack"
    TEAMS = "teams"
    WEBHOOK = "webhook"
    PAGERDUTY = "pagerduty"
    OPSGENIE = "opsgenie"
    SCRIPT = "script"
    SMS = "sms"


class AlertSeverity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass
class NotificationConfig:
    """Configuration for a notification channel."""
    channel: NotificationChannel
    name: str
    enabled: bool = True
    config: Dict[str, Any] = field(default_factory=dict)
    severity_filter: List[str] = None  # Only send for these severities
    rate_limit: int = 100  # Max notifications per hour
    cooldown_minutes: int = 5  # Minimum time between similar alerts
    
    def __post_init__(self):
        if self.severity_filter is None:
            self.severity_filter = [s.value for s in AlertSeverity]


@dataclass
class Alert:
    """Alert to be sent."""
    id: str
    title: str
    message: str
    severity: AlertSeverity
    source: str
    timestamp: datetime = field(default_factory=datetime.utcnow)
    details: Dict[str, Any] = field(default_factory=dict)
    tags: List[str] = field(default_factory=list)
    fingerprint: str = ""  # For deduplication
    metadata: Dict[str, Any] = field(default_factory=dict)
    
    def __post_init__(self):
        if not self.fingerprint:
            # Generate fingerprint from title + source
            import hashlib
            content = f"{self.source}:{self.title}"
            self.fingerprint = hashlib.sha256(content.encode()).hexdigest()[:16]


@dataclass
class AlertTemplate:
    """Template for formatting alerts."""
    name: str
    channel: NotificationChannel
    template: str
    subject_template: str = ""
    format: str = "markdown"  # markdown, html, text
    variables: List[str] = field(default_factory=list)


class NotificationEngine:
    """
    Centralized notification engine for GitShield.
    Handles multi-channel alerting with deduplication, rate limiting, and custom scripts.
    """
    
    def __init__(self, config: Dict[str, Any] = None):
        self.config = config or {}
        self.channels: Dict[str, NotificationConfig] = {}
        self.templates: Dict[str, AlertTemplate] = {}
        self.custom_scripts: Dict[str, str] = {}
        self.alert_history: List[Dict] = []
        self.deduplication_cache: Dict[str, datetime] = {}
        self.rate_limit_counters: Dict[str, List[datetime]] = defaultdict(list)
        
        # Built-in templates
        self._load_builtin_templates()
        
        # Load custom scripts
        self._load_custom_scripts()
        
        logger.info("Notification Engine initialized")
    
    def _load_builtin_templates(self):
        """Load built-in alert templates."""
        self.templates = {
            "default_slack": AlertTemplate(
                name="Default Slack",
                channel=NotificationChannel.SLACK,
                template="""{
  "blocks": [
    {
      "type": "header",
      "text": {
        "type": "plain_text",
        "text": "{{severity_emoji}} {{title}}",
        "emoji": true
      }
    },
    {
      "type": "section",
      "fields": [
        {"type": "mrkdwn", "text": "*Severity:*\n{{severity}}"},
        {"type": "mrkdwn", "text": "*Source:*\n{{source}}"},
        {"type": "mrkdwn", "text": "*Time:*\n{{timestamp}}"},
        {"type": "mrkdwn", "text": "*Tags:*\n{{tags}}"}
      ]
    },
    {
      "type": "section",
      "text": {
        "type": "mrkdwn",
        "text": "{{message}}"
      }
    },
    {
      "type": "actions",
      "elements": [
        {
          "type": "button",
          "text": {"type": "plain_text", "text": "View in GitShield"},
          "url": "{{url}}",
          "style": "primary"
        }
      ]
    }
  ]}
""",
                format="json"
            ),
            "default_email": AlertTemplate(
                name="Default Email",
                channel=NotificationChannel.EMAIL,
                subject_template="🚨 GitShield Alert: {{title}} [{{severity}}]",
                template="""<!DOCTYPE html>
<html>
<head>
    <style>
        body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; line-height: 1.6; color: #333; }
        .container { max-width: 600px; margin: 0 auto; padding: 20px; }
        .header { background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); color: white; padding: 20px; border-radius: 8px 8px 0 0; }
        .severity-critical { background: #ef4444; }
        .severity-high { background: #f97316; }
        .severity-medium { background: #eab308; }
        .severity-low { background: #22c55e; }
        .severity-info { background: #3b82f6; }
        .content { background: #f8fafc; padding: 20px; border: 1px solid #e2e8f0; }
        .detail { margin: 10px 0; padding: 10px; background: white; border-radius: 4px; border-left: 4px solid #667eea; }
        .footer { text-align: center; padding: 20px; color: #94a3b8; font-size: 12px; }
        .button { display: inline-block; padding: 12px 24px; background: #667eea; color: white; text-decoration: none; border-radius: 6px; }
    </style>
</head>
<body>
    <div class="container">
        <div class="header severity-{{severity|lower}}">
            <h1 style="margin: 0;">{{severity_emoji}} {{title}}</h1>
        </div>
        <div class="content">
            <p>{{message}}</p>
            <div class="detail"><strong>Severity:</strong> {{severity}}</div>
            <div class="detail"><strong>Source:</strong> {{source}}</div>
            <div class="detail"><strong>Time:</strong> {{timestamp}}</div>
            <div class="detail"><strong>Tags:</strong> {{tags}}</div>
            {% if details %}
            <div class="detail"><strong>Details:</strong><br>{{details}}</div>
            {% endif %}
            <div style="text-align: center; margin-top: 20px;">
                <a href="{{url}}" class="button">View in GitShield</a>
            </div>
        </div>
        <div class="footer">
            GitShield Security Platform | {{timestamp}}
        </div>
    </div>
</body>
</html>""",
                format="html"
            ),
            "default_teams": AlertTemplate(
                name="Default Teams",
                channel=NotificationChannel.TEAMS,
                template="""{
  "@type": "MessageCard",
  "@context": "http://schema.org/extensions",
  "summary": "{{title}}",
  "themeColor": "{{theme_color}}",
  "title": "{{severity_emoji}} {{title}}",
  "text": "{{message}}",
  "sections": [
    {
      "facts": [
        {"name": "Severity", "value": "{{severity}}"},
        {"name": "Source", "value": "{{source}}"},
        {"name": "Time", "value": "{{timestamp}}"},
        {"name": "Tags", "value": "{{tags}}"}
      ]
    }
  ],
  "potentialAction": [
    {
      "@type": "OpenUri",
      "name": "View in GitShield",
      "targets": [{"os": "default", "uri": "{{url}}"}]
    }
  ]
}""",
                format="json"
            ),
            "default_webhook": AlertTemplate(
                name="Default Webhook",
                channel=NotificationChannel.WEBHOOK,
                template="""{
  "alert_id": "{{alert_id}}",
  "title": "{{title}}",
  "message": "{{message}}",
  "severity": "{{severity}}",
  "source": "{{source}}",
  "timestamp": "{{timestamp}}",
  "tags": {{tags}},
  "details": {{details}},
  "url": "{{url}}",
  "fingerprint": "{{fingerprint}}"
}""",
                format="json"
            ),
        }
    
    def _load_custom_scripts(self):
        """Load custom alert scripts from configured directory."""
        scripts_dir = Path(self.config.get("scripts_dir", "./alert_scripts"))
        if scripts_dir.exists():
            for script_file in scripts_dir.glob("*.py"):
                try:
                    with open(script_file, 'r') as f:
                        self.custom_scripts[script_file.stem] = f.read()
                    logger.info(f"Loaded custom script: {script_file.stem}")
                except Exception as e:
                    logger.warning(f"Failed to load script {script_file}: {e}")
    
    def configure_channel(self, name: str, config: NotificationConfig):
        """Configure a notification channel."""
        self.channels[name] = config
        logger.info(f"Configured channel: {name} ({config.channel.value})")
    
    def add_custom_script(self, name: str, script: str):
        """Add a custom alert script."""
        self.custom_scripts[name] = script
        logger.info(f"Added custom script: {name}")
    
    def register_template(self, template: AlertTemplate):
        """Register a custom template."""
        self.templates[f"{template.channel.value}:{template.name}"] = template
    
    async def send_alert(self, alert: Alert, channels: List[str] = None) -> Dict[str, bool]:
        """Send an alert through specified channels."""
        if channels is None:
            channels = [name for name, config in self.channels.items() if config.enabled]
        
        results = {}
        
        for channel_name in channels:
            config = self.channels.get(channel_name)
            if not config or not config.enabled:
                results[channel_name] = False
                continue
            
            # Check severity filter
            if alert.severity.value not in config.severity_filter:
                results[channel_name] = False
                continue
            
            # Check rate limit
            if not self._check_rate_limit(channel_name, config):
                logger.warning(f"Rate limit exceeded for channel {channel_name}")
                results[channel_name] = False
                continue
            
            # Check cooldown
            if not self._check_cooldown(alert, config):
                logger.info(f"Alert in cooldown for {channel_name}")
                results[channel_name] = False
                continue
            
            # Send notification
            try:
                success = await self._send_via_channel(alert, config)
                results[channel_name] = success
                
                if success:
                    self._record_alert(alert, channel_name)
            except Exception as e:
                logger.error(f"Failed to send alert via {channel_name}: {e}")
                results[channel_name] = False
        
        return results
    
    async def _send_via_channel(self, alert: Alert, config: NotificationConfig) -> bool:
        """Send alert via specific channel."""
        channel = config.channel
        
        if channel == NotificationChannel.EMAIL:
            return await self._send_email(alert, config)
        elif channel == NotificationChannel.SLACK:
            return await self._send_slack(alert, config)
        elif channel == NotificationChannel.TEAMS:
            return await self._send_teams(alert, config)
        elif channel == NotificationChannel.WEBHOOK:
            return await self._send_webhook(alert, config)
        elif channel == NotificationChannel.PAGERDUTY:
            return await self._send_pagerduty(alert, config)
        elif channel == NotificationChannel.OPSGENIE:
            return await self._send_opsgenie(alert, config)
        elif channel == NotificationChannel.SCRIPT:
            return await self._run_script(alert, config)
        else:
            logger.warning(f"Unknown channel: {channel}")
            return False
    
    async def _send_email(self, alert: Alert, config: NotificationConfig) -> bool:
        """Send email notification."""
        try:
            smtp_config = config.config
            smtp_host = smtp_config.get("smtp_host", "localhost")
            smtp_port = smtp_config.get("smtp_port", 587)
            username = smtp_config.get("username")
            password = smtp_config.get("password")
            from_addr = smtp_config.get("from", "alerts@gitshield.io")
            to_addrs = smtp_config.get("to", [])
            
            if not to_addrs:
                logger.warning("No email recipients configured")
                return False
            
            # Get template
            template_key = f"email:{config.name}"
            template = self.templates.get(template_key, self.templates.get("default_email"))
            
            # Render template
            context = self._build_template_context(alert)
            subject = self._render_template(template.subject_template, context)
            body = self._render_template(template.template, context)
            
            # Create message
            msg = MIMEMultipart("alternative")
            msg["Subject"] = subject
            msg["From"] = from_addr
            msg["To"] = ", ".join(to_addrs)
            
            if template.format == "html":
                msg.attach(MIMEText(body, "html"))
            else:
                msg.attach(MIMEText(body, "plain"))
            
            # Send
            if smtp_port == 465:
                context = ssl.create_default_context()
                with smtplib.SMTP_SSL(smtp_host, smtp_port, context=context) as server:
                    if username and password:
                        server.login(username, password)
                    server.send_message(msg)
            else:
                with smtplib.SMTP(smtp_host, smtp_port) as server:
                    server.starttls(context=ssl.create_default_context())
                    if username and password:
                        server.login(username, password)
                    server.send_message(msg)
            
            return True
        except Exception as e:
            logger.error(f"Email send failed: {e}")
            return False
    
    async def _send_slack(self, alert: Alert, config: NotificationConfig) -> bool:
        """Send Slack notification."""
        try:
            webhook_url = config.config.get("webhook_url")
            if not webhook_url:
                logger.error("Slack webhook URL not configured")
                return False
            
            template_key = f"slack:{config.name}"
            template = self.templates.get(template_key, self.templates.get("default_slack"))
            
            context = self._build_template_context(alert)
            payload = self._render_template(template.template, context)
            
            # Parse JSON payload
            payload = json.loads(payload)
            
            async with aiohttp.ClientSession() as session:
                async with session.post(webhook_url, json=payload) as resp:
                    if resp.status == 200:
                        return True
                    else:
                        text = await resp.text()
                        logger.error(f"Slack webhook failed: {resp.status} - {text}")
                        return False
        except Exception as e:
            logger.error(f"Slack send failed: {e}")
            return False
    
    async def _send_teams(self, alert: Alert, config: NotificationConfig) -> bool:
        """Send Microsoft Teams notification."""
        try:
            webhook_url = config.config.get("webhook_url")
            if not webhook_url:
                logger.error("Teams webhook URL not configured")
                return False
            
            template_key = f"teams:{config.name}"
            template = self.templates.get(template_key, self.templates.get("default_teams"))
            
            context = self._build_template_context(alert)
            payload = self._render_template(template.template, context)
            payload = json.loads(payload)
            
            async with aiohttp.ClientSession() as session:
                async with session.post(webhook_url, json=payload) as resp:
                    return resp.status == 200
        except Exception as e:
            logger.error(f"Teams send failed: {e}")
            return False
    
    async def _send_webhook(self, alert: Alert, config: NotificationConfig) -> bool:
        """Send generic webhook notification."""
        try:
            webhook_url = config.config.get("url")
            if not webhook_url:
                logger.error("Webhook URL not configured")
                return False
            
            template_key = f"webhook:{config.name}"
            template = self.templates.get(template_key, self.templates.get("default_webhook"))
            
            context = self._build_template_context(alert)
            payload = self._render_template(template.template, context)
            payload = json.loads(payload)
            
            headers = config.config.get("headers", {})
            headers.setdefault("Content-Type", "application/json")
            
            async with aiohttp.ClientSession() as session:
                async with session.post(webhook_url, json=payload, headers=headers) as resp:
                    return 200 <= resp.status < 300
        except Exception as e:
            logger.error(f"Webhook send failed: {e}")
            return False
    
    async def _send_pagerduty(self, alert: Alert, config: NotificationConfig) -> bool:
        """Send PagerDuty notification."""
        try:
            integration_key = config.config.get("integration_key")
            if not integration_key:
                logger.error("PagerDuty integration key not configured")
                return False
            
            payload = {
                "routing_key": integration_key,
                "event_action": "trigger",
                "dedup_key": alert.fingerprint,
                "payload": {
                    "summary": alert.title,
                    "source": alert.source,
                    "severity": alert.severity.value,
                    "timestamp": alert.timestamp.isoformat(),
                    "custom_details": alert.details
                }
            }
            
            async with aiohttp.ClientSession() as session:
                async with session.post(
                    "https://events.pagerduty.com/v2/enqueue",
                    json=payload,
                    headers={"Content-Type": "application/json"}
                ) as resp:
                    return resp.status == 202
        except Exception as e:
            logger.error(f"PagerDuty send failed: {e}")
            return False
    
    async def _send_opsgenie(self, alert: Alert, config: NotificationConfig) -> bool:
        """Send Opsgenie notification."""
        try:
            api_key = config.config.get("api_key")
            if not api_key:
                logger.error("Opsgenie API key not configured")
                return False
            
            payload = {
                "message": alert.title,
                "description": alert.message,
                "priority": self._map_severity_to_priority(alert.severity),
                "alias": alert.fingerprint,
                "details": alert.details,
                "tags": alert.tags,
                "source": alert.source
            }
            
            headers = {
                "Authorization": f"GenieKey {api_key}",
                "Content-Type": "application/json"
            }
            
            async with aiohttp.ClientSession() as session:
                async with session.post(
                    "https://api.opsgenie.com/v2/alerts/create",
                    json=payload,
                    headers=headers
                ) as resp:
                    return resp.status == 202
        except Exception as e:
            logger.error(f"Opsgenie send failed: {e}")
            return False
    
    def _map_severity_to_priority(self, severity: AlertSeverity) -> str:
        mapping = {
            AlertSeverity.CRITICAL: "P1",
            AlertSeverity.HIGH: "P2",
            AlertSeverity.MEDIUM: "P3",
            AlertSeverity.LOW: "P4",
            AlertSeverity.INFO: "P5"
        }
        return mapping.get(severity, "P5")
    
    async def _run_script(self, alert: Alert, config: NotificationConfig) -> bool:
        """Run custom alert script."""
        script_name = config.config.get("script")
        if not script_name or script_name not in self.custom_scripts:
            logger.warning(f"Script {script_name} not found")
            return False
        
        try:
            script = self.custom_scripts[script_name]
            
            # Prepare context
            context = {
                "alert": {
                    "id": alert.id,
                    "title": alert.title,
                    "message": alert.message,
                    "severity": alert.severity.value,
                    "source": alert.source,
                    "timestamp": alert.timestamp.isoformat(),
                    "details": alert.details,
                    "tags": alert.tags
                },
                "config": config.config
            }
            
            # Execute script in sandboxed environment
            # In production, use a proper sandbox like pyodide or subprocess with timeout
            namespace = {
                "alert": alert,
                "context": {"alert": alert, "config": config.config},
                "json": json,
                "datetime": datetime,
                "result": None
            }
            
            # Use subprocess for isolation
            script_path = Path(self.config.get("scripts_dir", "./alert_scripts")) / f"{script_name}.py"
            if script_path.exists():
                proc = await asyncio.create_subprocess_exec(
                    "python3", str(script_path),
                    stdin=asyncio.subprocess.PIPE,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE
                )
                stdout, stderr = await asyncio.wait_for(
                    proc.communicate(input=json.dumps(context).encode()),
                    timeout=30
                )
                if proc.returncode == 0:
                    return True
                else:
                    logger.error(f"Script {script_name} failed: {stderr.decode()}")
                    return False
            
            return True
        except Exception as e:
            logger.error(f"Script execution failed: {e}")
            return False
    
    def _build_template_context(self, alert: Alert) -> Dict[str, Any]:
        """Build context for template rendering."""
        severity_colors = {
            AlertSeverity.CRITICAL: "#ef4444",
            AlertSeverity.HIGH: "#f97316",
            AlertSeverity.MEDIUM: "#eab308",
            AlertSeverity.LOW: "#22c55e",
            AlertSeverity.INFO: "#3b82f6"
        }
        
        severity_emojis = {
            AlertSeverity.CRITICAL: "🔴",
            AlertSeverity.HIGH: "🟠",
            AlertSeverity.MEDIUM: "🟡",
            AlertSeverity.LOW: "🟢",
            AlertSeverity.INFO: "🔵"
        }
        
        return {
            "alert_id": alert.id,
            "title": alert.title,
            "message": alert.message,
            "severity": alert.severity.value,
            # dedup (audit 2026-12-30, F601): an earlier severity_emoji entry
            # (dict .get lookup) was shadowed by the _get_severity_emoji call
            # below - that call was already the effective value, so removing
            # the shadowed entry keeps behavior identical.
            "severity_color": severity_colors.get(alert.severity, "#667eea"),
            "source": alert.source,
            "timestamp": alert.timestamp.strftime("%Y-%m-%d %H:%M:%S UTC"),
            "tags": ", ".join(alert.tags) if alert.tags else "None",
            "details": json.dumps(alert.details, indent=2) if alert.details else "None",
            "url": f"https://gitshield.io/alerts/{alert.id}",
            "fingerprint": alert.fingerprint,
            "theme_color": self._get_theme_color(alert.severity),
            "severity_emoji": self._get_severity_emoji(alert.severity),
        }
    
    def _get_severity_emoji(self, severity: AlertSeverity) -> str:
        return {
            AlertSeverity.CRITICAL: "🔴",
            AlertSeverity.HIGH: "🟠",
            AlertSeverity.MEDIUM: "🟡",
            AlertSeverity.LOW: "🟢",
            AlertSeverity.INFO: "🔵"
        }.get(severity, "⚠️")
    
    def _get_theme_color(self, severity: AlertSeverity) -> str:
        return {
            AlertSeverity.CRITICAL: "#ef4444",
            AlertSeverity.HIGH: "#f97316",
            AlertSeverity.MEDIUM: "#eab308",
            AlertSeverity.LOW: "#22c55e",
            AlertSeverity.INFO: "#3b82f6"
        }.get(severity, "#667eea")
    
    def _render_template(self, template: str, context: Dict[str, Any]) -> str:
        """Simple template rendering with {{variable}} syntax."""
        result = template
        for key, value in context.items():
            placeholder = f"{{{{{key}}}}}"
            result = result.replace(placeholder, str(value))
        return result
    
    def _check_rate_limit(self, channel_name: str, config: NotificationConfig) -> bool:
        """Check if channel is within rate limits."""
        now = datetime.utcnow()
        hour_ago = now - timedelta(hours=1)
        
        # Clean old entries
        self.rate_limit_counters[channel_name] = [
            ts for ts in self.rate_limit_counters[channel_name]
            if ts > hour_ago
        ]
        
        if len(self.rate_limit_counters[channel_name]) >= config.rate_limit:
            return False
        
        self.rate_limit_counters[channel_name].append(now)
        return True
    
    def _check_cooldown(self, alert: Alert, config: NotificationConfig) -> bool:
        """Check if alert is in cooldown period."""
        key = f"{alert.fingerprint}:{config.name}"
        last_sent = self.deduplication_cache.get(key)
        
        if last_sent:
            elapsed = (datetime.utcnow() - last_sent).total_seconds() / 60
            if elapsed < config.cooldown_minutes:
                return False
        
        self.deduplication_cache[key] = datetime.utcnow()
        return True
    
    def _record_alert(self, alert: Alert, channel_name: str):
        """Record alert in history."""
        self.alert_history.append({
            "alert_id": alert.id,
            "channel": channel_name,
            "timestamp": datetime.utcnow().isoformat(),
            "fingerprint": alert.fingerprint
        })
        
        # Keep history manageable
        if len(self.alert_history) > 10000:
            self.alert_history = self.alert_history[-5000:]
    
    def _record_alert(self, alert: Alert, channel_name: str):
        """Record alert in history."""
        self.alert_history.append({
            "alert_id": alert.id,
            "channel": channel_name,
            "timestamp": datetime.utcnow().isoformat(),
            "fingerprint": alert.fingerprint
        })
        
        # Keep history manageable
        if len(self.alert_history) > 10000:
            self.alert_history = self.alert_history[-5000:]
    
    async def send_custom_alert(self, title: str, message: str, severity: AlertSeverity,
                               source: str = "GitShield", details: Dict = None,
                               tags: List[str] = None, channels: List[str] = None) -> Dict[str, bool]:
        """Convenience method to send a custom alert."""
        alert = Alert(
            id=f"alert_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}_{hash(title) % 10000:04d}",
            title=title,
            message=message,
            severity=severity,
            source=source,
            details=details or {},
            tags=tags or []
        )
        
        return await self.send_alert(alert, channels)
    
    def get_alert_history(self, limit: int = 100) -> List[Dict[str, Any]]:
        """Get recent alert history."""
        return self.alert_history[-limit:]
    
    def get_channel_stats(self) -> Dict[str, Any]:
        """Get channel statistics."""
        stats = {}
        for name, config in self.channels.items():
            recent = [
                a for a in self.alert_history
                if a["channel"] == name and 
                datetime.fromisoformat(a["timestamp"]) > datetime.utcnow() - timedelta(hours=24)
            ]
            stats[name] = {
                "enabled": config.enabled,
                "channel": config.channel.value,
                "last_24h": len(recent),
                "rate_limit_remaining": config.rate_limit - len(self.rate_limit_counters.get(name, []))
            }
        return stats