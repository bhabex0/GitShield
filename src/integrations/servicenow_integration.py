"""
ServiceNow Integration - Full ServiceNow ITSM/ITOM integration for incident,
problem, change, and vulnerability response management.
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
from requests.auth import HTTPBasicAuth

logger = logging.getLogger(__name__)


class ServiceNowTable(Enum):
    INCIDENT = "incident"
    PROBLEM = "problem"
    CHANGE_REQUEST = "change_request"
    CHANGE_TASK = "change_task"
    PROBLEM_TASK = "problem_task"
    VULNERABILITY = "sn_vul_vulnerability"
    VULNERABLE_ITEM = "sn_vul_vulnerable_item"
    VULNERABILITY_GROUP = "sn_vul_vulnerability_group"
    SOFTWARE_INSTALL = "cmdb_ci_spkg"
    CMDB_CI = "cmdb_ci"
    USER = "sys_user"
    GROUP = "sys_user_group"
    ASSIGNMENT_GROUP = "sys_user_group"
    KB_KNOWLEDGE = "kb_knowledge"
    CATALOG_ITEM = "sc_cat_item"
    REQUEST = "sc_request"
    REQUEST_ITEM = "sc_req_item"
    TASK = "task"


@dataclass
class ServiceNowConfig:
    instance_url: str  # e.g., https://company.service-now.com
    username: str
    password: str
    client_id: str = ""  # For OAuth
    client_secret: str = ""
    api_version: str = "/api/now/table"
    verify_ssl: bool = True
    timeout: int = 30
    max_retries: int = 3
    batch_size: int = 100


@dataclass
class ServiceNowRecord:
    sys_id: str
    table: str
    data: Dict[str, Any]
    sys_created_on: str = ""
    sys_updated_on: str = ""
    sys_created_by: str = ""
    sys_updated_by: str = ""


@dataclass
class Incident:
    number: str
    sys_id: str
    short_description: str
    description: str
    state: int  # 1=New, 2=In Progress, 3=On Hold, 6=Resolved, 7=Closed, 8=Canceled
    priority: int  # 1=Critical, 2=High, 3=Moderate, 4=Low
    urgency: int  # 1=High, 2=Medium, 3=Low
    impact: int  # 1=High, 2=Medium, 3=Low
    category: str = ""
    subcategory: str = ""
    assignment_group: str = ""
    assigned_to: str = ""
    caller_id: str = ""
    opened_by: str = ""
    opened_at: str = ""
    resolved_at: str = ""
    closed_at: str = ""
    resolved_by: str = ""
    close_code: str = ""
    close_notes: str = ""
    work_notes: List[Dict] = field(default_factory=list)
    comments: List[Dict] = field(default_factory=list)
    related_vulnerabilities: List[str] = field(default_factory=list)
    related_cis: List[str] = field(default_factory=list)
    severity: str = ""
    url: str = ""


@dataclass
class ChangeRequest:
    number: str
    sys_id: str
    short_description: str
    description: str
    state: int  # -5=New, -4=Assess, -3=Authorize, -2=Scheduled, -1=Implement, 0=Review, 3=Closed Complete, 4=Closed Incomplete, 7=Closed Cancelled
    priority: int
    risk: int  # 1=High, 2=Medium, 3=Low
    impact: int
    category: str = ""
    assignment_group: str = ""
    assigned_to: str = ""
    requested_by: str = ""
    opened_at: str = ""
    start_date: str = ""
    end_date: str = ""
    actual_start: str = ""
    actual_end: str = ""
    close_code: str = ""
    close_notes: str = ""
    backout_plan: str = ""
    test_plan: str = ""
    implementation_plan: str = ""
    url: str = ""


@dataclass
class Vulnerability:
    sys_id: str
    number: str
    name: str
    description: str
    cvss_score: float = 0.0
    cvss_vector: str = ""
    cve: str = ""
    vendor: str = ""
    product: str = ""
    version: str = ""
    state: str = ""
    published_date: str = ""
    disclosed_date: str = ""
    patch_available: bool = False
    exploit_available: bool = False
    severity: str = ""
    url: str = ""


@dataclass
class VulnerableItem:
    sys_id: str
    vulnerability: str
    configuration_item: str
    state: str  # Open, In Progress, Remediated, Closed
    remediation_target: str = ""
    remediation_actual: str = ""
    remediation_notes: str = ""
    discovered_date: str = ""
    last_scan_date: str = ""
    url: str = ""


class ServiceNowIntegration:
    """Full ServiceNow integration for ITSM/ITOM/Vulnerability Response."""
    
    def __init__(self, config: ServiceNowConfig):
        self.config = config
        self.session = requests.Session()
        self.session.auth = HTTPBasicAuth(config.username, config.password)
        self.session.headers.update({
            'Accept': 'application/json',
            'Content-Type': 'application/json'
        })
        self.session.verify = config.verify_ssl
        self.base_url = f"{config.instance_url.rstrip('/')}{config.api_version}"
        
        # Field mappings for common tables
        self.field_mappings = {
            'incident': {
                'number': 'number',
                'sys_id': 'sys_id',
                'short_description': 'short_description',
                'description': 'description',
                'state': 'state',
                'priority': 'priority',
                'urgency': 'urgency',
                'impact': 'impact',
                'category': 'category',
                'subcategory': 'subcategory',
                'assignment_group': 'assignment_group',
                'assigned_to': 'assigned_to',
                'caller_id': 'caller_id',
                'opened_by': 'opened_by',
                'opened_at': 'opened_at',
                'resolved_at': 'resolved_at',
                'closed_at': 'closed_at',
                'resolved_by': 'resolved_by',
                'close_code': 'close_code',
                'close_notes': 'close_notes',
                'work_notes': 'work_notes',
                'comments': 'comments',
                'severity': 'u_severity'
            },
            'change_request': {
                'number': 'number',
                'sys_id': 'sys_id',
                'short_description': 'short_description',
                'description': 'description',
                'state': 'state',
                'priority': 'priority',
                'risk': 'risk',
                'impact': 'impact',
                'category': 'category',
                'assignment_group': 'assignment_group',
                'assigned_to': 'assigned_to',
                'requested_by': 'requested_by',
                'opened_at': 'opened_at',
                'start_date': 'start_date',
                'end_date': 'end_date',
                'backout_plan': 'backout_plan',
                'test_plan': 'test_plan',
                'implementation_plan': 'implementation_plan'
            }
        }
    
    def _get_headers(self) -> Dict[str, str]:
        return {
            'Accept': 'application/json',
            'Content-Type': 'application/json'
        }
    
    def _build_url(self, table: str, sys_id: str = None, query: str = None) -> str:
        url = f"{self.base_url}/{table}"
        if sys_id:
            url += f"/{sys_id}"
        return url
    
    def _request(self, method: str, table: str, **kwargs) -> requests.Response:
        url = self._build_url(table)
        kwargs.setdefault('timeout', self.config.timeout)
        kwargs.setdefault('headers', self._get_headers())
        
        for attempt in range(self.config.max_retries):
            try:
                response = self.session.request(method, self._build_url(table), **kwargs)
                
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
        
        raise Exception(f"Max retries exceeded for {method} {table}")
    
    def get(self, table: str, params: Dict = None) -> Dict:
        response = self._request('GET', table, params=params)
        response.raise_for_status()
        return response.json()
    
    def post(self, table: str, data: Dict) -> Dict:
        response = self._request('POST', table, json=data)
        response.raise_for_status()
        return response.json()
    
    def put(self, table: str, sys_id: str, data: Dict) -> Dict:
        response = self._request('PUT', table, json=data, params={'sysparm_id': sys_id})
        response.raise_for_status()
        return response.json()
    
    def patch(self, table: str, sys_id: str, data: Dict) -> Dict:
        response = self._request('PATCH', table, json=data, params={'sysparm_id': sys_id})
        response.raise_for_status()
        return response.json()
    
    def delete(self, table: str, sys_id: str) -> bool:
        response = self._request('DELETE', table, params={'sysparm_id': sys_id})
        return response.status_code in [200, 204]
    
    # ==================== Query Helpers ====================
    
    def _build_query(self, filters: Dict[str, Any]) -> str:
        """Build encoded query string from filters."""
        parts = []
        for key, value in filters.items():
            if isinstance(value, list):
                parts.append(f"{key}IN{','.join(map(str, value))}")
            elif isinstance(value, bool):
                parts.append(f"{key}={str(value).lower()}")
            else:
                parts.append(f"{key}={value}")
        return '^'.join(parts)
    
    def query(self, table: str, filters: Dict = None, fields: List[str] = None,
              limit: int = None, offset: int = 0, order_by: str = None) -> List[Dict]:
        """Query records from a table."""
        params = {}
        if filters:
            params['sysparm_query'] = self._build_query(filters)
        if fields:
            params['sysparm_fields'] = ','.join(fields)
        if limit:
            params['sysparm_limit'] = limit
        if offset:
            params['sysparm_offset'] = offset
        if order_by:
            params['sysparm_orderby'] = order_by
        
        return self.get(table, params=params).get('result', [])
    
    def get_record(self, table: str, sys_id: str, fields: List[str] = None) -> Optional[Dict]:
        """Get single record by sys_id."""
        try:
            params = {}
            if fields:
                params['sysparm_fields'] = ','.join(fields)
            return self.get(f"{table}/{sys_id}", params=params).get('result', {})
        except requests.HTTPError as e:
            if e.response.status_code == 404:
                return None
            raise
    
    def create_record(self, table: str, data: Dict) -> Dict:
        """Create new record."""
        return self.post(table, data).get('result', {})
    
    def update_record(self, table: str, sys_id: str, data: Dict) -> Dict:
        """Update existing record."""
        return self.patch(table, sys_id, data).get('result', {})
    
    def delete_record(self, table: str, sys_id: str) -> bool:
        """Delete record."""
        return self.delete(table, sys_id)
    
    # ==================== Incident Management ====================
    
    def create_incident(self, incident_data: Dict) -> Incident:
        """Create a new incident."""
        # Map common fields
        payload = {
            'short_description': incident_data.get('short_description', ''),
            'description': incident_data.get('description', ''),
            'category': incident_data.get('category', 'Security'),
            'subcategory': incident_data.get('subcategory', 'Vulnerability'),
            'priority': incident_data.get('priority', 3),
            'urgency': incident_data.get('urgency', 2),
            'impact': incident_data.get('impact', 2),
        }
        
        if 'assignment_group' in incident_data:
            payload['assignment_group'] = incident_data['assignment_group']
        if 'assigned_to' in incident_data:
            payload['assigned_to'] = incident_data['assigned_to']
        if 'caller_id' in incident_data:
            payload['caller_id'] = incident_data['caller_id']
        if 'opened_by' in incident_data:
            payload['opened_by'] = incident_data['opened_by']
        
        # Custom fields
        for key, value in incident_data.get('custom_fields', {}).items():
            payload[key] = value
        
        result = self.create_record('incident', payload)
        return self._parse_incident(result)
    
    def create_security_incident(self, finding: Dict, assignment_group: str = None) -> Incident:
        """Create incident from security finding."""
        severity = finding.get('severity', 'medium').lower()
        priority_map = {'critical': 1, 'high': 2, 'medium': 3, 'low': 4}
        urgency_map = {'critical': 1, 'high': 1, 'medium': 2, 'low': 3}
        impact_map = {'critical': 1, 'high': 1, 'medium': 2, 'low': 3}
        
        short_desc = f"[Security] {finding.get('rule_name', 'Security Finding')}: {finding.get('file_path', '')}"
        description = self._build_incident_description(finding)
        
        return self.create_incident({
            'short_description': short_desc,
            'description': description,
            'category': 'Security',
            'subcategory': finding.get('category', 'Vulnerability'),
            'priority': priority_map.get(severity, 3),
            'urgency': urgency_map.get(severity, 2),
            'impact': impact_map.get(severity, 2),
            'assignment_group': assignment_group or 'Security Operations',
            'custom_fields': {
                'u_severity': severity,
                'u_finding_id': finding.get('finding_id', ''),
                'u_rule_id': finding.get('rule_id', ''),
                'u_file_path': finding.get('file_path', ''),
                'u_line_number': finding.get('line_number', 0),
                'u_commit_sha': finding.get('commit_sha', ''),
                'u_scanner': finding.get('scanner', ''),
                'u_rule_name': finding.get('rule_name', '')
            }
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
            f"{{code}}{finding.get('evidence_redacted', 'N/A')}{{code}}",
            "",
            "*Remediation:*",
            finding.get('remediation', 'Review and remediate the finding.'),
            "",
            f"*Finding ID:* {finding.get('finding_id', 'Unknown')}",
            f"*First Seen:* {finding.get('first_seen_at', 'Unknown')}"
        ]
        return "\n".join(lines)
    
    def _parse_incident(self, data: Dict) -> Incident:
        return Incident(
            number=data.get('number', ''),
            sys_id=data.get('sys_id', ''),
            short_description=data.get('short_description', ''),
            description=data.get('description', ''),
            state=int(data.get('state', 1)),
            priority=int(data.get('priority', 3)),
            urgency=int(data.get('urgency', 2)),
            impact=int(data.get('impact', 2)),
            category=data.get('category', ''),
            subcategory=data.get('subcategory', ''),
            assignment_group=data.get('assignment_group', {}).get('display_value', ''),
            assigned_to=data.get('assigned_to', {}).get('display_value', ''),
            caller_id=data.get('caller_id', {}).get('display_value', ''),
            opened_by=data.get('opened_by', {}).get('display_value', ''),
            opened_at=data.get('opened_at', ''),
            resolved_at=data.get('resolved_at', ''),
            closed_at=data.get('closed_at', ''),
            resolved_by=data.get('resolved_by', {}).get('display_value', ''),
            close_code=data.get('close_code', ''),
            close_notes=data.get('close_notes', ''),
            severity=data.get('u_severity', ''),
            url=f"{self.config.instance_url}/nav_to.do?uri=incident.do?sys_id={data.get('sys_id', '')}"
        )
    
    def get_incident(self, sys_id: str) -> Optional[Incident]:
        data = self.get_record('incident', sys_id)
        return self._parse_incident(data) if data else None
    
    def get_incident_by_number(self, number: str) -> Optional[Incident]:
        results = self.query('incident', {'number': number}, limit=1)
        return self._parse_incident(results[0]) if results else None
    
    def update_incident(self, sys_id: str, data: Dict) -> Incident:
        result = self.update_record('incident', sys_id, data)
        return self._parse_incident(result)
    
    def resolve_incident(self, sys_id: str, close_code: str, close_notes: str,
                        work_notes: str = None) -> Incident:
        """Resolve an incident."""
        data = {
            'state': 6,  # Resolved
            'close_code': close_code,
            'close_notes': close_notes
        }
        if work_notes:
            data['work_notes'] = work_notes
        
        return self.update_incident(sys_id, data)
    
    def close_incident(self, sys_id: str, close_notes: str) -> Incident:
        """Close an incident."""
        data = {
            'state': 7,  # Closed
            'close_notes': close_notes
        }
        return self.update_incident(sys_id, data)
    
    def add_work_note(self, sys_id: str, note: str) -> bool:
        """Add work note to incident."""
        # ServiceNow uses journal fields - update work_notes field
        self.update_record('incident', sys_id, {'work_notes': note})
        return True
    
    def add_comment(self, sys_id: str, comment: str) -> bool:
        """Add comment to incident."""
        self.update_record('incident', sys_id, {'comments': comment})
        return True
    
    def assign_incident(self, sys_id: str, assigned_to: str, assignment_group: str = None) -> Incident:
        """Assign incident to user/group."""
        data = {'assigned_to': assigned_to}
        if assignment_group:
            data['assignment_group'] = assignment_group
        return self.update_incident(sys_id, data)
    
    # ==================== Change Management ====================
    
    def create_change_request(self, change_data: Dict) -> ChangeRequest:
        """Create a change request."""
        payload = {
            'short_description': change_data.get('short_description', ''),
            'description': change_data.get('description', ''),
            'priority': change_data.get('priority', 3),
            'risk': change_data.get('risk', 2),
            'impact': change_data.get('impact', 2),
            'category': change_data.get('category', 'Standard'),
        }
        
        if 'assignment_group' in change_data:
            payload['assignment_group'] = change_data['assignment_group']
        if 'assigned_to' in change_data:
            payload['assigned_to'] = change_data['assigned_to']
        if 'requested_by' in change_data:
            payload['requested_by'] = change_data['requested_by']
        if 'start_date' in change_data:
            payload['start_date'] = change_data['start_date']
        if 'end_date' in change_data:
            payload['end_date'] = change_data['end_date']
        if 'backout_plan' in change_data:
            payload['backout_plan'] = change_data['backout_plan']
        if 'test_plan' in change_data:
            payload['test_plan'] = change_data['test_plan']
        if 'implementation_plan' in change_data:
            payload['implementation_plan'] = change_data['implementation_plan']
        
        for key, value in change_data.get('custom_fields', {}).items():
            payload[key] = value
        
        result = self.create_record('change_request', payload)
        return self._parse_change_request(result)
    
    def _parse_change_request(self, data: Dict) -> ChangeRequest:
        return ChangeRequest(
            number=data.get('number', ''),
            sys_id=data.get('sys_id', ''),
            short_description=data.get('short_description', ''),
            description=data.get('description', ''),
            state=int(data.get('state', -5)),
            priority=int(data.get('priority', 3)),
            risk=int(data.get('risk', 2)),
            impact=int(data.get('impact', 2)),
            category=data.get('category', ''),
            assignment_group=data.get('assignment_group', {}).get('display_value', ''),
            assigned_to=data.get('assigned_to', {}).get('display_value', ''),
            requested_by=data.get('requested_by', {}).get('display_value', ''),
            opened_at=data.get('opened_at', ''),
            start_date=data.get('start_date', ''),
            end_date=data.get('end_date', ''),
            actual_start=data.get('actual_start', ''),
            actual_end=data.get('actual_end', ''),
            close_code=data.get('close_code', ''),
            close_notes=data.get('close_notes', ''),
            backout_plan=data.get('backout_plan', ''),
            test_plan=data.get('test_plan', ''),
            implementation_plan=data.get('implementation_plan', ''),
            url=f"{self.config.instance_url}/nav_to.do?uri=change_request.do?sys_id={data.get('sys_id', '')}"
        )
    
    def transition_change(self, sys_id: str, state: int, 
                         comment: str = None, close_code: str = None) -> ChangeRequest:
        """Transition change request state."""
        data = {'state': state}
        if comment:
            data['work_notes'] = comment
        if close_code:
            data['close_code'] = close_code
        
        result = self.update_record('change_request', sys_id, data)
        return self._parse_change_request(result)
    
    # ==================== Vulnerability Response ====================
    
    def get_vulnerability(self, sys_id: str) -> Optional[Vulnerability]:
        data = self.get_record('sn_vul_vulnerability', sys_id)
        if not data:
            return None
        
        return Vulnerability(
            sys_id=data.get('sys_id', ''),
            number=data.get('number', ''),
            name=data.get('name', ''),
            description=data.get('description', ''),
            cvss_score=float(data.get('cvss_score', 0)),
            cvss_vector=data.get('cvss_vector', ''),
            cve=data.get('cve', ''),
            vendor=data.get('vendor', ''),
            product=data.get('product', ''),
            version=data.get('version', ''),
            state=data.get('state', ''),
            published_date=data.get('published_date', ''),
            disclosed_date=data.get('disclosed_date', ''),
            patch_available=data.get('patch_available', 'false') == 'true',
            exploit_available=data.get('exploit_available', 'false') == 'true',
            severity=data.get('severity', ''),
            url=f"{self.config.instance_url}/nav_to.do?uri=sn_vul_vulnerability.do?sys_id={data.get('sys_id', '')}"
        )
    
    def get_vulnerabilities(self, filters: Dict = None, limit: int = 100) -> List[Vulnerability]:
        results = self.query('sn_vul_vulnerability', filters, limit=limit)
        return [self._parse_vulnerability(v) for v in results]
    
    def _parse_vulnerability(self, data: Dict) -> Vulnerability:
        return Vulnerability(
            sys_id=data.get('sys_id', ''),
            number=data.get('number', ''),
            name=data.get('name', ''),
            description=data.get('description', ''),
            cvss_score=float(data.get('cvss_score', 0)),
            cvss_vector=data.get('cvss_vector', ''),
            cve=data.get('cve', ''),
            vendor=data.get('vendor', ''),
            product=data.get('product', ''),
            version=data.get('version', ''),
            state=data.get('state', ''),
            published_date=data.get('published_date', ''),
            disclosed_date=data.get('disclosed_date', ''),
            patch_available=data.get('patch_available', 'false') == 'true',
            exploit_available=data.get('exploit_available', 'false') == 'true',
            severity=data.get('severity', ''),
            url=f"{self.config.instance_url}/nav_to.do?uri=sn_vul_vulnerability.do?sys_id={data.get('sys_id', '')}"
        )
    
    def get_vulnerable_items(self, vulnerability_sys_id: str = None, 
                            filters: Dict = None, limit: int = 100) -> List[VulnerableItem]:
        query_filters = filters or {}
        if vulnerability_sys_id:
            query_filters['vulnerability'] = vulnerability_sys_id
        
        results = self.query('sn_vul_vulnerable_item', query_filters, limit=limit)
        items = []
        for v in results:
            items.append(VulnerableItem(
                sys_id=v.get('sys_id', ''),
                vulnerability=v.get('vulnerability', {}).get('display_value', ''),
                configuration_item=v.get('configuration_item', {}).get('display_value', ''),
                state=v.get('state', ''),
                remediation_target=v.get('remediation_target', ''),
                remediation_actual=v.get('remediation_actual', ''),
                remediation_notes=v.get('remediation_notes', ''),
                discovered_date=v.get('discovered_date', ''),
                last_scan_date=v.get('last_scan_date', ''),
                url=f"{self.config.instance_url}/nav_to.do?uri=sn_vul_vulnerable_item.do?sys_id={v.get('sys_id', '')}"
            ))
        return items
    
    def create_vulnerable_item(self, data: Dict) -> VulnerableItem:
        result = self.create_record('sn_vul_vulnerable_item', data)
        return self._parse_vulnerable_item(result)
    
    def _parse_vulnerable_item(self, data: Dict) -> VulnerableItem:
        return VulnerableItem(
            sys_id=data.get('sys_id', ''),
            vulnerability=data.get('vulnerability', {}).get('display_value', ''),
            configuration_item=data.get('configuration_item', {}).get('display_value', ''),
            state=data.get('state', ''),
            remediation_target=data.get('remediation_target', ''),
            remediation_actual=data.get('remediation_actual', ''),
            remediation_notes=data.get('remediation_notes', ''),
            discovered_date=data.get('discovered_date', ''),
            last_scan_date=data.get('last_scan_date', ''),
            url=f"{self.config.instance_url}/nav_to.do?uri=sn_vul_vulnerable_item.do?sys_id={data.get('sys_id', '')}"
        )
    
    def update_vulnerable_item(self, sys_id: str, data: Dict) -> VulnerableItem:
        result = self.update_record('sn_vul_vulnerable_item', sys_id, data)
        return self._parse_vulnerable_item(result)
    
    def remediate_vulnerable_item(self, sys_id: str, remediation_notes: str,
                                 actual_date: str = None) -> VulnerableItem:
        """Mark vulnerable item as remediated."""
        data = {
            'state': 'Remediated',
            'remediation_notes': remediation_notes
        }
        if actual_date:
            data['remediation_actual'] = actual_date
        else:
            data['remediation_actual'] = datetime.now(timezone.utc).isoformat()
        
        return self.update_vulnerable_item(sys_id, data)
    
    # ==================== CMDB / CI Management ====================
    
    def get_ci(self, sys_id: str) -> Optional[Dict]:
        """Get Configuration Item."""
        return self.get_record('cmdb_ci', sys_id)
    
    def get_cis_by_type(self, ci_type: str, filters: Dict = None, limit: int = 100) -> List[Dict]:
        """Get CIs by class/type."""
        query_filters = {'sys_class_name': ci_type}
        if filters:
            query_filters.update(filters)
        return self.query('cmdb_ci', query_filters, limit=limit)
    
    def create_ci(self, ci_data: Dict) -> Dict:
        """Create Configuration Item."""
        return self.create_record('cmdb_ci', ci_data)
    
    def update_ci(self, sys_id: str, data: Dict) -> Dict:
        return self.update_record('cmdb_ci', sys_id, data)
    
    def link_ci_to_vulnerability(self, ci_sys_id: str, vuln_sys_id: str) -> bool:
        """Link CI to vulnerability via vulnerable item."""
        self.create_record('sn_vul_vulnerable_item', {
            'vulnerability': vuln_sys_id,
            'configuration_item': ci_sys_id,
            'state': 'Open'
        })
        return True
    
    # ==================== User/Group Management ====================
    
    def get_user(self, sys_id: str) -> Optional[Dict]:
        return self.get_record('sys_user', sys_id)
    
    def get_group(self, sys_id: str) -> Optional[Dict]:
        return self.get_record('sys_user_group', sys_id)
    
    def get_assignment_groups(self, limit: int = 100) -> List[Dict]:
        return self.query('sys_user_group', {'type': 'assignment'}, limit=limit)
    
    def find_user_by_email(self, email: str) -> Optional[Dict]:
        results = self.query('sys_user', {'email': email}, limit=1)
        return results[0] if results else None
    
    # ==================== Knowledge Base ====================
    
    def create_knowledge_article(self, data: Dict) -> Dict:
        """Create KB article."""
        return self.create_record('kb_knowledge', data)
    
    def search_knowledge(self, query: str, limit: int = 20) -> List[Dict]:
        return self.query('kb_knowledge', {'text': query}, limit=limit)
    
    # ==================== Batch Operations ====================
    
    def batch_create(self, table: str, records: List[Dict]) -> List[Dict]:
        """Batch create records using /import API."""
        # ServiceNow Import Set API would be used here for large batches
        # For now, sequential creation
        results = []
        for record in records:
            try:
                results.append(self.create_record(table, record))
            except Exception as e:
                logger.error(f"Batch create failed for record: {e}")
                results.append({'error': str(e)})
        return results
    
    def batch_update(self, table: str, updates: List[Dict]) -> List[Dict]:
        """Batch update records."""
        results = []
        for update in updates:
            sys_id = update.pop('sys_id', None)
            if not sys_id:
                continue
            try:
                results.append(self.update_record(table, sys_id, update))
            except Exception as e:
                logger.error(f"Batch update failed for {sys_id}: {e}")
                results.append({'error': str(e)})
        return results
    
    # ==================== Attachment Management ====================
    
    def upload_attachment(self, table: str, sys_id: str, file_path: str, 
                         file_name: str = None) -> Dict:
        """Upload attachment to record."""
        url = f"{self.config.instance_url}/api/now/attachment/file"
        params = {
            'table_name': table,
            'table_sys_id': sys_id
        }
        if file_name:
            params['file_name'] = file_name
        
        with open(file_path, 'rb') as f:
            files = {'file': f}
            response = self.session.post(url, params=params, files=files)
            response.raise_for_status()
        
        return response.json().get('result', {})
    
    def get_attachments(self, table: str, sys_id: str) -> List[Dict]:
        """Get attachments for record."""
        return self.query('sys_attachment', {
            'table_name': table,
            'table_sys_id': sys_id
        })
    
    # ==================== Webhook Support ====================
    
    def register_webhook(self, url: str, table: str, events: List[str],
                        filter_conditions: str = None) -> Dict:
        """Register a webhook (requires Business Rule or Flow Designer in SNOW)."""
        # ServiceNow uses Business Rules for outbound webhooks
        # This is a placeholder for documentation
        return {
            'message': 'Webhooks in ServiceNow are configured via Business Rules or Flow Designer',
            'url': url,
            'table': table,
            'events': events
        }
    
    # ==================== Reporting ====================
    
    def get_incident_metrics(self, days: int = 30) -> Dict:
        """Get incident metrics for dashboard."""
        since = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
        
        # This would use aggregate API in production
        # Simplified for now
        incidents = self.query('incident', {
            'opened_at': f'>{since}',
            'active': 'true'
        }, limit=10000)
        
        by_state = defaultdict(int)
        by_priority = defaultdict(int)
        by_category = defaultdict(int)
        
        for inc in incidents:
            by_state[inc.get('state', 'unknown')] += 1
            by_priority[inc.get('priority', 'unknown')] += 1
            by_category[inc.get('category', 'unknown')] += 1
        
        return {
            'total_open': len(incidents),
            'by_state': dict(by_state),
            'by_priority': dict(by_priority),
            'by_category': dict(by_category)
        }
    
    def get_change_metrics(self, days: int = 30) -> Dict:
        """Get change request metrics."""
        since = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
        
        changes = self.query('change_request', {
            'opened_at': f'>{since}'
        }, limit=10000)
        
        by_state = defaultdict(int)
        by_risk = defaultdict(int)
        
        for chg in changes:
            by_state[chg.get('state', 'unknown')] += 1
            by_risk[chg.get('risk', 'unknown')] += 1
        
        return {
            'total_changes': len(changes),
            'by_state': dict(by_state),
            'by_risk': dict(by_risk)
        }
    
    def get_vulnerability_metrics(self) -> Dict:
        """Get vulnerability metrics."""
        vulns = self.query('sn_vul_vulnerability', limit=10000)
        items = self.query('sn_vul_vulnerable_item', limit=10000)
        
        by_severity = defaultdict(int)
        by_state = defaultdict(int)
        
        for v in vulns:
            by_severity[v.get('severity', 'unknown')] += 1
        
        for i in items:
            by_state[i.get('state', 'unknown')] += 1
        
        return {
            'total_vulnerabilities': len(vulns),
            'total_vulnerable_items': len(items),
            'by_severity': dict(by_severity),
            'by_remediation_state': dict(by_state)
        }


def create_servicenow_integration(config: ServiceNowConfig) -> ServiceNowIntegration:
    return ServiceNowIntegration(config)