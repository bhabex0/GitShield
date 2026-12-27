"""
PagerDuty Integration - Full PagerDuty API integration for incident management,
on-call scheduling, escalation policies, and alerting.
"""

import os
import json
import logging
import time
from pathlib import Path
from typing import Dict, List, Optional, Any, Set
from dataclasses import dataclass, field
from datetime import datetime, timezone, timedelta
from enum import Enum
import requests

logger = logging.getLogger(__name__)


class PagerDutyUrgency(Enum):
    HIGH = "high"
    LOW = "low"


class PagerDutyIncidentStatus(Enum):
    TRIGGERED = "triggered"
    ACKNOWLEDGED = "acknowledged"
    RESOLVED = "resolved"


class PagerDutyPriority(Enum):
    P1 = "P1"
    P2 = "P2"
    P3 = "P3"
    P4 = "P4"
    P5 = "P5"


@dataclass
class PagerDutyConfig:
    api_token: str  # API key (not the integration key)
    subdomain: str  # e.g., "company" for company.pagerduty.com
    from_email: str = ""  # Required for some operations
    api_version: str = "2"
    verify_ssl: bool = True
    timeout: int = 30
    max_retries: int = 3


@dataclass
class PagerDutyUser:
    id: str
    type: str
    summary: str
    self: str
    html_url: str
    name: str
    email: str
    time_zone: str
    color: str
    role: str
    avatar_url: str = ""
    invocation: Dict = field(default_factory=dict)


@dataclass
class PagerDutyService:
    id: str
    type: str
    summary: str
    self: str
    html_url: str
    name: str
    description: str = ""
    status: str = "active"
    escalation_policy: Dict = field(default_factory=dict)
    auto_resolve_timeout: int = 0
    acknowledgement_timeout: int = 0
    alert_creation: str = "create_alerts_and_incidents"
    alert_grouping: str = "intelligent"
    alert_grouping_timeout: int = 0
    alert_grouping_parameters: List[str] = field(default_factory=list)
    incident_urgency_rule: Dict = field(default_factory=dict)
    support_hours: Dict = field(default_factory=dict)
    scheduling_rules: List[Dict] = field(default_factory=list)
    teams: List[Dict] = field(default_factory=list)
    integrations: List[Dict] = field(default_factory=list)


@dataclass
class PagerDutyIncident:
    id: str
    type: str
    summary: str
    self: str
    html_url: str
    number: int
    status: str
    title: str
    description: str = ""
    urgency: str = "high"
    priority: Dict = field(default_factory=dict)
    created_at: str = ""
    updated_at: str = ""
    resolved_at: str = ""
    acknowledged_at: str = ""
    first_trigger_log_entry: Dict = field(default_factory=dict)
    trigger_summary_data: Dict = field(default_factory=dict)
    assignments: List[Dict] = field(default_factory=list)
    acknowledgements: List[Dict] = field(default_factory=list)
    last_status_change_at: str = ""
    last_status_change_by: Dict = field(default_factory=dict)
    service: Dict = field(default_factory=dict)
    escalation_policy: Dict = field(default_factory=dict)
    teams: List[Dict] = field(default_factory=list)
    priority_name: str = ""
    urgency_name: str = ""
    body: Dict = field(default_factory=dict)
    pending_actions: List[Dict] = field(default_factory=list)


@dataclass
class PagerDutyAlert:
    id: str
    type: str
    summary: str
    self: str
    html_url: str
    incident: Dict = field(default_factory=dict)
    created_at: str = ""
    updated_at: str = ""
    status: str = ""
    body: Dict = field(default_factory=dict)
    severity: str = ""
    source: str = ""
    details: Dict = field(default_factory=dict)
    links: Dict = field(default_factory=dict)
    responders: List[Dict] = field(default_factory=list)


@dataclass
class OnCallEntry:
    id: str
    type: str
    summary: str
    self: str
    html_url: str
    user: Dict = field(default_factory=dict)
    schedule: Dict = field(default_factory=dict)
    escalation_policy: Dict = field(default_factory=dict)
    escalation_level: int = 0
    start: str = ""
    end: str = ""


@dataclass
class EscalationPolicy:
    id: str
    type: str
    summary: str
    self: str
    html_url: str
    name: str
    description: str = ""
    num_loops: int = 0
    on_call_handoff_notifications: str = "if_on_call"
    services: List[Dict] = field(default_factory=list)
    escalation_rules: List[Dict] = field(default_factory=list)
    teams: List[Dict] = field(default_factory=list)
    last_updated_by: Dict = field(default_factory=dict)
    last_updated_at: str = ""


@dataclass
class Schedule:
    id: str
    type: str
    summary: str
    self: str
    html_url: str
    name: str
    description: str = ""
    time_zone: str = "UTC"
    schedule_layers: List[Dict] = field(default_factory=list)
    overrides: List[Dict] = field(default_factory=list)
    final_schedule: Dict = field(default_factory=dict)
    users: List[Dict] = field(default_factory=list)


class PagerDutyIntegration:
    """Full PagerDuty integration for incident management, on-call, and alerting."""
    
    def __init__(self, config: PagerDutyConfig):
        self.config = config
        self.base_url = f"https://{config.subdomain}.pagerduty.com/api/v{config.api_version}"
        self.session = requests.Session()
        self.session.headers.update({
            'Authorization': f'Token token={config.api_token}',
            'Accept': 'application/vnd.pagerduty+json;version=2',
            'Content-Type': 'application/json',
            'From': config.from_email
        })
        self.session.verify = config.verify_ssl
        self._cache = {}
        self._cache_ttl = {}
        self._lock = threading.RLock()
    
    def _request(self, method: str, endpoint: str, **kwargs) -> requests.Response:
        url = f"{self.base_url}{endpoint}"
        kwargs.setdefault('headers', {'Content-Type': 'application/json', 'Accept': 'application/json'})
        kwargs.setdefault('timeout', self.config.timeout)
        
        for attempt in range(self.config.max_retries):
            try:
                response = requests.request(method, url, **kwargs)
                
                if response.status_code == 429:
                    retry_after = int(response.headers.get('Retry-After', 60))
                    time.sleep(retry_after)
                    continue
                
                if response.status_code >= 500:
                    if attempt < self.config.max_retries - 1:
                        time.sleep(2 ** attempt)
                        continue
                
                return response
            
            except requests.RequestException as e:
                if attempt == self.config.max_retries - 1:
                    raise
                time.sleep(2 ** attempt)
        
        raise Exception(f"Max retries exceeded for {method} {endpoint}")
    
    def _api_call(self, method: str, endpoint: str, **kwargs) -> Dict:
        response = self._request(method, endpoint, **kwargs)
        
        if response.status_code == 404:
            raise Exception(f"Resource not found: {endpoint}")
        
        response.raise_for_status()
        
        if response.status_code == 204:
            return {}
        
        return response.json()
    
    def get(self, endpoint: str, params: Dict = None) -> Dict:
        return self._api_call('GET', endpoint, params=params)
    
    def post(self, endpoint: str, data: Dict) -> Dict:
        return self._api_call('POST', endpoint, json=data)
    
    def put(self, endpoint: str, data: Dict) -> Dict:
        return self._api_call('PUT', endpoint, json=data)
    
    def delete(self, endpoint: str) -> bool:
        response = self._api_call('DELETE', endpoint)
        return True
    
    # ==================== Incidents ====================
    
    def create_incident(self, incident_data: Dict) -> PagerDutyIncident:
        """Create a new incident."""
        payload = {
            'incident': {
                'type': 'incident',
                'title': incident_data.get('title', 'Security Incident'),
                'service': {'id': incident_data['service_id'], 'type': 'service_reference'},
                'urgency': incident_data.get('urgency', 'high'),
                'body': {
                    'type': 'incident_body',
                    'details': incident_data.get('description', '')
                }
            }
        }
        
        if 'priority_id' in incident_data:
            payload['incident']['priority'] = {'id': incident_data['priority_id'], 'type': 'priority_reference'}
        
        if 'escalation_policy_id' in incident_data:
            payload['incident']['escalation_policy'] = {'id': incident_data['escalation_policy_id'], 'type': 'escalation_policy_reference'}
        
        if 'assignees' in incident_data:
            payload['incident']['assignments'] = [
                {'assignee': {'id': a, 'type': 'user_reference'}} for a in incident_data['assignees']
            ]
        
        if 'incident_key' in incident_data:
            payload['incident']['incident_key'] = incident_data['incident_key']
        
        response = self.post('/incidents', payload)
        return self._parse_incident(response['incident'])
    
    def create_security_incident(self, finding: Dict, service_id: str,
                                escalation_policy_id: str = None) -> PagerDutyIncident:
        """Create incident from security finding."""
        severity = finding.get('severity', 'medium').lower()
        urgency_map = {'critical': 'high', 'high': 'high', 'medium': 'high', 'low': 'low', 'info': 'low'}
        
        title = f"[Security] {finding.get('rule_name', 'Security Finding')}: {finding.get('file_path', '')}"
        description = self._build_incident_description(finding)
        
        return self.create_incident({
            'title': title,
            'description': description,
            'service_id': service_id,
            'urgency': urgency_map.get(severity, 'high'),
            'escalation_policy_id': escalation_policy_id,
            'incident_key': finding.get('finding_id', ''),
        })
    
    def _build_incident_description(self, finding: Dict) -> str:
        lines = [
            "*Security Finding Details*",
            "",
            f"*Rule:* {finding.get('rule_name', 'Unknown')}",
            f"*Rule ID:* {finding.get('rule_id', 'Unknown')}",
            f"*Category:* {finding.get('category', 'Unknown')}",
            f"*Severity:* {finding.get('severity', 'Unknown')}",
            f"*File:* {finding.get('file_path', 'Unknown')}",
            f"*Line:* {finding.get('line_number', 'Unknown')}",
            f"*Commit:* {finding.get('commit_sha', 'Unknown')}",
            f"*Scanner:* {finding.get('scanner', 'Unknown')}",
            "",
            "*Evidence:*",
            f"```{finding.get('evidence_redacted', 'N/A')}```",
            "",
            "*Remediation:*",
            finding.get('remediation', 'Review and remediate the finding.'),
            "",
            f"*Finding ID:* {finding.get('finding_id', 'Unknown')}",
            f"*First Seen:* {finding.get('first_seen_at', 'Unknown')}"
        ]
        return "\n".join(lines)
    
    def get_incident(self, incident_id: str) -> PagerDutyIncident:
        data = self.get(f'/incidents/{incident_id}')
        return self._parse_incident(data['incident'])
    
    def _parse_incident(self, data: Dict) -> PagerDutyIncident:
        return PagerDutyIncident(
            id=data.get('id', ''),
            type=data.get('type', ''),
            summary=data.get('summary', ''),
            self=data.get('self', ''),
            html_url=data.get('html_url', ''),
            number=data.get('incident_number', 0),
            status=data.get('status', ''),
            title=data.get('title', ''),
            description=data.get('description', ''),
            urgency=data.get('urgency', ''),
            priority=data.get('priority', {}),
            created_at=data.get('created_at', ''),
            updated_at=data.get('updated_at', ''),
            resolved_at=data.get('resolved_at', ''),
            acknowledged_at=data.get('acknowledged_at', ''),
            first_trigger_log_entry=data.get('first_trigger_log_entry', {}),
            trigger_summary_data=data.get('trigger_summary_data', {}),
            assignments=data.get('assignments', []),
            acknowledgements=data.get('acknowledgements', []),
            last_status_change_at=data.get('last_status_change_at', ''),
            last_status_change_by=data.get('last_status_change_by', {}),
            service=data.get('service', {}),
            escalation_policy=data.get('escalation_policy', {}),
            teams=data.get('teams', []),
            pending_actions=data.get('pending_actions', [])
        )
    
    def list_incidents(self, statuses: List[str] = None, 
                      service_ids: List[str] = None,
                      team_ids: List[str] = None,
                      limit: int = 100) -> List[PagerDutyIncident]:
        params = {'limit': limit}
        if statuses:
            params['statuses[]'] = statuses
        if service_ids:
            params['service_ids[]'] = service_ids
        if team_ids:
            params['team_ids[]'] = team_ids
        
        data = self.get('/incidents', params=params)
        return [self._parse_incident(i) for i in data.get('incidents', [])]
    
    def acknowledge_incident(self, incident_id: str, user_id: str = None) -> PagerDutyIncident:
        payload = {'incident': {'type': 'incident_reference', 'status': 'acknowledged'}}
        if user_id:
            payload['incident']['acknowledged_by'] = {'id': user_id, 'type': 'user_reference'}
        
        data = self.put(f'/incidents/{incident_id}', payload)
        return self._parse_incident(data['incident'])
    
    def resolve_incident(self, incident_id: str, resolution: str = None, 
                        user_id: str = None) -> PagerDutyIncident:
        payload = {'incident': {'type': 'incident_reference', 'status': 'resolved'}}
        if resolution:
            payload['incident']['resolution'] = resolution
        if user_id:
            payload['incident']['resolved_by'] = {'id': user_id, 'type': 'user_reference'}
        
        data = self.put(f'/incidents/{incident_id}', payload)
        return self._parse_incident(data['incident'])
    
    def add_note(self, incident_id: str, content: str, user_id: str = None) -> Dict:
        payload = {'note': {'content': content}}
        if user_id:
            payload['note']['user'] = {'id': user_id, 'type': 'user_reference'}
        
        return self.post(f'/incidents/{incident_id}/notes', payload)
    
    def add_responder(self, incident_id: str, user_id: str = None, 
                     requester_id: str = None, message: str = None) -> Dict:
        payload = {}
        if user_id:
            payload['requester_id'] = user_id
        if message:
            payload['message'] = message
        
        return self.post(f'/incidents/{incident_id}/responders', payload)
    
    def snooze_incident(self, incident_id: str, duration_seconds: int = 3600) -> PagerDutyIncident:
        data = self.post(f'/incidents/{incident_id}/snooze', {'duration': duration_seconds})
        return self._parse_incident(data['incident'])
    
    def reassign_incident(self, incident_id: str, user_id: str, 
                         requester_id: str = None) -> PagerDutyIncident:
        payload = {'assignee': {'id': user_id, 'type': 'user_reference'}}
        if requester_id:
            payload['requester_id'] = requester_id
        
        data = self.put(f'/incidents/{incident_id}', {'incident': payload})
        return self._parse_incident(data['incident'])
    
    # ==================== Services ====================
    
    def create_service(self, service_data: Dict) -> PagerDutyService:
        payload = {'service': service_data}
        response = self.post('/services', payload)
        return self._parse_service(response['service'])
    
    def get_service(self, service_id: str) -> Optional[PagerDutyService]:
        try:
            data = self.get(f'/services/{service_id}')
            return self._parse_service(data['service'])
        except Exception:
            return None
    
    def list_services(self, limit: int = 100) -> List[PagerDutyService]:
        data = self.get('/services', params={'limit': limit})
        return [self._parse_service(s) for s in data.get('services', [])]
    
    def _parse_service(self, data: Dict) -> PagerDutyService:
        return PagerDutyService(
            id=data.get('id', ''),
            type=data.get('type', ''),
            summary=data.get('summary', ''),
            self=data.get('self', ''),
            html_url=data.get('html_url', ''),
            name=data.get('name', ''),
            description=data.get('description', ''),
            status=data.get('status', ''),
            escalation_policy=data.get('escalation_policy', {}),
            auto_resolve_timeout=data.get('auto_resolve_timeout', 0),
            acknowledgement_timeout=data.get('acknowledgement_timeout', 0),
            alert_creation=data.get('alert_creation', ''),
            alert_grouping=data.get('alert_grouping', ''),
            alert_grouping_timeout=data.get('alert_grouping_timeout', 0),
            alert_grouping_parameters=data.get('alert_grouping_parameters', []),
            incident_urgency_rule=data.get('incident_urgency_rule', {}),
            support_hours=data.get('support_hours', {}),
            scheduling_rules=data.get('scheduling_rules', []),
            teams=data.get('teams', []),
            integrations=data.get('integrations', [])
        )
    
    def update_service(self, service_id: str, data: Dict) -> PagerDutyService:
        response = self.put(f'/services/{service_id}', {'service': data})
        return self._parse_service(response['service'])
    
    def get_service_integrations(self, service_id: str) -> List[Dict]:
        data = self.get(f'/services/{service_id}/integrations')
        return data.get('integrations', [])
    
    def create_integration(self, service_id: str, integration_data: Dict) -> Dict:
        return self.post(f'/services/{service_id}/integrations', integration_data)
    
    # ==================== Escalation Policies ====================
    
    def get_escalation_policy(self, policy_id: str) -> Optional[EscalationPolicy]:
        try:
            data = self.get(f'/escalation_policies/{policy_id}')
            return self._parse_escalation_policy(data['escalation_policy'])
        except Exception:
            return None
    
    def list_escalation_policies(self, limit: int = 100) -> List[EscalationPolicy]:
        data = self.get('/escalation_policies', params={'limit': limit})
        return [self._parse_escalation_policy(p) for p in data.get('escalation_policies', [])]
    
    def _parse_escalation_policy(self, data: Dict) -> EscalationPolicy:
        return EscalationPolicy(
            id=data.get('id', ''),
            type=data.get('type', ''),
            summary=data.get('summary', ''),
            self=data.get('self', ''),
            html_url=data.get('html_url', ''),
            name=data.get('name', ''),
            description=data.get('description', ''),
            num_loops=data.get('num_loops', 0),
            on_call_handoff_notifications=data.get('on_call_handoff_notifications', ''),
            services=data.get('services', []),
            escalation_rules=data.get('escalation_rules', []),
            teams=data.get('teams', []),
            last_updated_by=data.get('last_updated_by', {}),
            last_updated_at=data.get('last_updated_at', '')
        )
    
    # ==================== Schedules ====================
    
    def get_schedule(self, schedule_id: str) -> Optional[Schedule]:
        try:
            data = self.get(f'/schedules/{schedule_id}')
            return self._parse_schedule(data['schedule'])
        except Exception:
            return None
    
    def list_schedules(self, limit: int = 100) -> List[Schedule]:
        data = self.get('/schedules', params={'limit': limit})
        return [self._parse_schedule(s) for s in data.get('schedules', [])]
    
    def _parse_schedule(self, data: Dict) -> Schedule:
        return Schedule(
            id=data.get('id', ''),
            type=data.get('type', ''),
            summary=data.get('summary', ''),
            self=data.get('self', ''),
            html_url=data.get('html_url', ''),
            name=data.get('name', ''),
            description=data.get('description', ''),
            time_zone=data.get('time_zone', 'UTC'),
            schedule_layers=data.get('schedule_layers', []),
            overrides=data.get('overrides', []),
            final_schedule=data.get('final_schedule', {}),
            users=data.get('users', [])
        )
    
    def get_oncall(self, schedule_ids: List[str] = None, 
                  since: str = None, until: str = None) -> List[OnCallEntry]:
        params = {}
        if schedule_ids:
            params['schedule_ids[]'] = schedule_ids
        if since:
            params['since'] = since
        if until:
            params['until'] = until
        
        data = self.get('/oncalls', params=params)
        oncalls = []
        for o in data.get('oncalls', []):
            oncalls.append(OnCallEntry(
                id=o.get('id', ''),
                type=o.get('type', ''),
                summary=o.get('summary', ''),
                self=o.get('self', ''),
                html_url=o.get('html_url', ''),
                user=o.get('user', {}),
                schedule=o.get('schedule', {}),
                escalation_policy=o.get('escalation_policy', {}),
                escalation_level=o.get('escalation_level', 0),
                start=o.get('start', ''),
                end=o.get('end', '')
            ))
        return oncalls
    
    def get_current_oncall(self, schedule_id: str) -> Optional[OnCallEntry]:
        now = datetime.now(timezone.utc).isoformat()
        oncalls = self.get_oncall([schedule_id], since=now, until=now)
        return oncalls[0] if oncalls else None
    
    # ==================== Users ====================
    
    def get_user(self, user_id: str) -> Optional[PagerDutyUser]:
        try:
            data = self.get(f'/users/{user_id}')
            return self._parse_user(data['user'])
        except Exception:
            return None
    
    def list_users(self, limit: int = 100) -> List[PagerDutyUser]:
        data = self.get('/users', params={'limit': limit})
        return [self._parse_user(u) for u in data.get('users', [])]
    
    def _parse_user(self, data: Dict) -> PagerDutyUser:
        return PagerDutyUser(
            id=data.get('id', ''),
            type=data.get('type', ''),
            summary=data.get('summary', ''),
            self=data.get('self', ''),
            html_url=data.get('html_url', ''),
            name=data.get('name', ''),
            email=data.get('email', ''),
            time_zone=data.get('time_zone', ''),
            color=data.get('color', ''),
            role=data.get('role', ''),
            avatar_url=data.get('avatar_url', ''),
            invocation=data.get('invocation', {})
        )
    
    def get_current_user(self) -> PagerDutyUser:
        data = self.get('/users/me')
        return self._parse_user(data['user'])
    
    # ==================== Teams ====================
    
    def list_teams(self, limit: int = 100) -> List[Dict]:
        data = self.get('/teams', params={'limit': limit})
        return data.get('teams', [])
    
    def get_team(self, team_id: str) -> Optional[Dict]:
        try:
            data = self.get(f'/teams/{team_id}')
            return data.get('team', {})
        except Exception:
            return None
    
    # ==================== Alerts ====================
    
    def create_alert(self, alert_data: Dict) -> PagerDutyAlert:
        """Create an alert (will create incident if no open incident with same key)."""
        payload = {
            'alert': {
                'type': 'alert',
                'summary': alert_data.get('summary', 'Security Alert'),
                'source': alert_data.get('source', 'GitShield'),
                'severity': alert_data.get('severity', 'error'),
                'component': alert_data.get('component', ''),
                'group': alert_data.get('group', ''),
                'class': alert_data.get('class', ''),
                'custom_details': alert_data.get('custom_details', {}),
                'images': alert_data.get('images', []),
                'links': alert_data.get('links', []),
                'routing_key': alert_data.get('routing_key', '')
            }
        }
        
        if 'dedup_key' in alert_data:
            payload['alert']['dedup_key'] = alert_data['dedup_key']
        
        response = self.post('/alerts', payload)
        return self._parse_alert(response['alert'])
    
    def _parse_alert(self, data: Dict) -> PagerDutyAlert:
        return PagerDutyAlert(
            id=data.get('id', ''),
            type=data.get('type', ''),
            summary=data.get('summary', ''),
            self=data.get('self', ''),
            html_url=data.get('html_url', ''),
            incident=data.get('incident', {}),
            created_at=data.get('created_at', ''),
            updated_at=data.get('updated_at', ''),
            status=data.get('status', ''),
            body=data.get('body', {}),
            severity=data.get('severity', ''),
            source=data.get('source', ''),
            details=data.get('details', {}),
            links=data.get('links', {}),
            responders=data.get('responders', [])
        )
    
    def resolve_alert(self, alert_id: str, resolution: str = '') -> PagerDutyAlert:
        data = self.put(f'/alerts/{alert_id}', {'alert': {'status': 'resolved', 'resolution': resolution}})
        return self._parse_alert(data['alert'])
    
    # ==================== Webhooks ====================
    
    def register_webhook(self, url: str, events: List[str], 
                        filter_conditions: Dict = None) -> Dict:
        """Register webhook via Extensions API."""
        payload = {
            'extension': {
                'type': 'generic_webhook_v2',
                'name': 'GitShield Webhook',
                'url': url,
                'events': events,
                'filter': filter_conditions or {}
            }
        }
        
        response = self.post('/extensions', payload)
        return response.get('extension', {})
    
    def list_webhooks(self) -> List[Dict]:
        data = self.get('/extensions')
        return [e for e in data.get('extensions', []) if e.get('type') == 'generic_webhook_v2']
    
    def delete_webhook(self, extension_id: str) -> bool:
        self.delete(f'/extensions/{extension_id}')
        return True
    
    # ==================== Analytics/Reporting ====================
    
    def get_incident_metrics(self, since: str = None, until: str = None,
                            service_ids: List[str] = None) -> Dict:
        """Get incident analytics."""
        params = {}
        if since:
            params['since'] = since
        if until:
            params['until'] = until
        if service_ids:
            params['service_ids[]'] = service_ids
        
        # Use analytics API
        data = self.get('/analytics/metrics/incidents', params=params)
        return data
    
    def get_incident_counts_by_status(self, since: str = None) -> Dict:
        """Get incident count by status."""
        params = {}
        if since:
            params['since'] = since
        
        # Get all incidents and aggregate
        incidents = self.list_incidents(limit=10000)
        
        counts = defaultdict(int)
        for inc in incidents:
            counts[inc.status] += 1
        
        return dict(counts)
    
    def get_mean_time_to_acknowledge(self, since: str = None) -> float:
        """Calculate MTTA."""
        params = {}
        if since:
            params['since'] = since
        
        incidents = self.list_incidents(limit=10000)
        
        total_mtta = 0
        count = 0
        for inc in incidents:
            if inc.acknowledged_at and inc.created_at:
                created = datetime.fromisoformat(inc.created_at.replace('Z', '+00:00'))
                acked = datetime.fromisoformat(inc.acknowledged_at.replace('Z', '+00:00'))
                mtta = (acked - created).total_seconds() / 60  # minutes
                total_mtta += mtta
                count += 1
        
        return total_mtta / count if count > 0 else 0
    
    def get_mean_time_to_resolve(self, since: str = None) -> float:
        """Calculate MTTR."""
        params = {}
        if since:
            params['since'] = since
        
        incidents = self.list_incidents(statuses=['resolved'], limit=10000)
        
        total_mttr = 0
        count = 0
        for inc in incidents:
            if inc.resolved_at and inc.created_at:
                created = datetime.fromisoformat(inc.created_at.replace('Z', '+00:00'))
                resolved = datetime.fromisoformat(inc.resolved_at.replace('Z', '+00:00'))
                mttr = (resolved - created).total_seconds() / 60  # minutes
                total_mttr += mttr
                count += 1
        
        return total_mttr / count if count > 0 else 0
    
    def get_oncall_schedule(self, schedule_id: str, days: int = 7) -> List[Dict]:
        """Get on-call schedule for next N days."""
        since = datetime.now(timezone.utc).isoformat()
        until = (datetime.now(timezone.utc) + timedelta(days=days)).isoformat()
        
        oncalls = self.get_oncall([schedule_id], since=since, until=until)
        
        schedule = []
        for oc in oncalls:
            schedule.append({
                'user': oc.user.get('summary', ''),
                'user_email': oc.user.get('email', ''),
                'start': oc.start,
                'end': oc.end,
                'escalation_level': oc.escalation_level,
                'schedule': oc.schedule.get('summary', ''),
                'escalation_policy': oc.escalation_policy.get('summary', '')
            })
        
        return schedule
    
    # ==================== Security Finding Helpers ====================
    
    def create_incident_from_finding(self, finding: Dict, service_id: str,
                                    escalation_policy_id: str = None) -> PagerDutyIncident:
        """Create PagerDuty incident from security finding."""
        severity = finding.get('severity', 'medium').lower()
        urgency_map = {'critical': 'high', 'high': 'high', 'medium': 'high', 'low': 'low', 'info': 'low'}
        
        return self.create_security_incident(finding, service_id, escalation_policy_id)
    
    def create_alert_from_finding(self, finding: Dict, routing_key: str) -> PagerDutyAlert:
        """Create alert from security finding (uses Events API v2)."""
        severity = finding.get('severity', 'medium').lower()
        severity_map = {
            'critical': 'critical',
            'high': 'error',
            'medium': 'warning',
            'low': 'info',
            'info': 'info'
        }
        
        return self.create_alert({
            'summary': f"[Security] {finding.get('rule_name', 'Security Finding')}",
            'source': 'GitShield',
            'severity': severity_map.get(severity, 'warning'),
            'component': finding.get('file_path', ''),
            'group': finding.get('category', 'Security'),
            'class': finding.get('rule_id', ''),
            'custom_details': {
                'rule_id': finding.get('rule_id', ''),
                'rule_name': finding.get('rule_name', ''),
                'category': finding.get('category', ''),
                'severity': finding.get('severity', ''),
                'file_path': finding.get('file_path', ''),
                'line_number': finding.get('line_number', 0),
                'commit_sha': finding.get('commit_sha', ''),
                'scanner': finding.get('scanner', ''),
                'evidence': finding.get('evidence_redacted', ''),
                'remediation': finding.get('remediation', '')
            },
            'routing_key': routing_key
        })
    
    def resolve_alert_from_finding(self, finding_id: str, routing_key: str) -> bool:
        """Resolve alert by dedup key (finding_id)."""
        # For Events API v2, we need to send resolve event with same dedup_key
        payload = {
            'routing_key': routing_key,
            'event_action': 'resolve',
            'dedup_key': finding_id
        }
        
        # Use Events API v2 endpoint
        url = 'https://events.pagerduty.com/v2/enqueue'
        headers = {'Content-Type': 'application/json'}
        response = requests.post(url, json=payload, headers=headers, timeout=10)
        return response.status_code == 202


def create_pagerduty_integration(config: PagerDutyConfig) -> PagerDutyIntegration:
    return PagerDutyIntegration(config)