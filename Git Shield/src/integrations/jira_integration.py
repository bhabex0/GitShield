"""
Jira Integration - Full Atlassian Jira Cloud/Server integration for issue tracking,
workflow automation, and bi-directional sync.
"""

import os
import json
import logging
import base64
import time
from pathlib import Path
from typing import Dict, List, Optional, Any, Set
from dataclasses import dataclass, field
from datetime import datetime, timezone, timedelta
from enum import Enum
import requests
from requests.auth import HTTPBasicAuth

logger = logging.getLogger(__name__)


class JiraIssueType(Enum):
    EPIC = "Epic"
    STORY = "Story"
    TASK = "Task"
    BUG = "Bug"
    SUB_TASK = "Sub-task"
    INCIDENT = "Incident"
    SERVICE_REQUEST = "Service Request"
    CHANGE = "Change"
    PROBLEM = "Problem"


class JiraPriority(Enum):
    HIGHEST = "Highest"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    LOWEST = "Lowest"


class JiraStatusCategory(Enum):
    TODO = "To Do"
    IN_PROGRESS = "In Progress"
    DONE = "Done"


@dataclass
class JiraConfig:
    base_url: str  # e.g., https://company.atlassian.net or https://jira.company.com
    username: str  # Email for Cloud, username for Server
    api_token: str  # API token for Cloud, password for Server
    cloud: bool = True  # True for Cloud, False for Server/Data Center
    project_key: str = "SEC"  # Default project for security issues
    verify_ssl: bool = True
    timeout: int = 30
    max_retries: int = 3


@dataclass
class JiraIssue:
    key: str
    id: str
    summary: str
    description: str
    issue_type: str
    status: str
    status_category: str
    priority: str
    assignee: Optional[str] = None
    reporter: Optional[str] = None
    project_key: str = ""
    labels: List[str] = field(default_factory=list)
    components: List[str] = field(default_factory=list)
    fix_versions: List[str] = field(default_factory=list)
    affects_versions: List[str] = field(default_factory=list)
    created: str = ""
    updated: str = ""
    resolved: str = ""
    due_date: str = ""
    story_points: Optional[float] = None
    epic_link: str = ""
    parent_key: str = ""
    subtasks: List[str] = field(default_factory=list)
    attachments: List[Dict] = field(default_factory=list)
    comments: List[Dict] = field(default_factory=list)
    worklog: List[Dict] = field(default_factory=list)
    custom_fields: Dict[str, Any] = field(default_factory=dict)
    url: str = ""


@dataclass
class JiraTransition:
    id: str
    name: str
    to_status: str
    from_status: str
    has_screen: bool = False
    fields: List[Dict] = field(default_factory=list)


@dataclass
class JiraProject:
    key: str
    id: str
    name: str
    description: str
    lead: str
    url: str
    issue_types: List[str] = field(default_factory=list)
    statuses: List[str] = field(default_factory=list)
    priorities: List[str] = field(default_factory=list)
    statuses_with_categories: Dict[str, str] = field(default_factory=dict)


@dataclass
class JiraUser:
    account_id: str
    display_name: str
    email: str
    active: bool
    avatar_url: str = ""
    time_zone: str = ""


class JiraIntegration:
    """Full Jira integration with issue management, workflow automation, and bulk operations."""
    
    def __init__(self, config: JiraConfig):
        self.config = config
        self.session = requests.Session()
        
        if config.cloud:
            # Cloud uses email + API token
            self.session.auth = HTTPBasicAuth(config.username, config.api_token)
        else:
            # Server/Data Center uses username + password
            self.session.auth = HTTPBasicAuth(config.username, config.api_token)
        
        self.session.headers.update({
            'Accept': 'application/json',
            'Content-Type': 'application/json'
        })
        self.session.verify = config.verify_ssl
        
        self._project_cache: Dict[str, JiraProject] = {}
        self._user_cache: Dict[str, JiraUser] = {}
        self._field_cache: Dict[str, Dict] = {}
    
    def _request(self, method: str, endpoint: str, **kwargs) -> requests.Response:
        """Make HTTP request with retry logic."""
        url = f"{self.config.base_url.rstrip('/')}/rest/api/3{endpoint}"
        
        kwargs.setdefault('timeout', self.config.timeout)
        
        for attempt in range(self.config.max_retries):
            try:
                response = self.session.request(method, url, **kwargs)
                
                if response.status_code == 429:  # Rate limited
                    retry_after = int(response.headers.get('Retry-After', 60))
                    logger.warning(f"Rate limited, waiting {retry_after}s")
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
    
    def get(self, endpoint: str, params: Dict = None) -> Dict:
        response = self._request('GET', endpoint, params=params)
        response.raise_for_status()
        return response.json()
    
    def post(self, endpoint: str, data: Dict) -> Dict:
        response = self._request('POST', endpoint, json=data)
        response.raise_for_status()
        return response.json()
    
    def put(self, endpoint: str, data: Dict) -> Dict:
        response = self._request('PUT', endpoint, json=data)
        response.raise_for_status()
        return response.json()
    
    def delete(self, endpoint: str) -> bool:
        response = self._request('DELETE', endpoint)
        return response.status_code in [200, 204]
    
    # ==================== Project Operations ====================
    
    def get_project(self, project_key: str) -> Optional[JiraProject]:
        """Get project details."""
        if project_key in self._project_cache:
            return self._project_cache[project_key]
        
        try:
            data = self.get(f"/project/{project_key}")
            
            project = JiraProject(
                key=data['key'],
                id=data['id'],
                name=data['name'],
                description=data.get('description', ''),
                lead=data.get('lead', {}).get('displayName', ''),
                url=data['self'],
                issue_types=[it['name'] for it in data.get('issueTypes', [])],
                statuses=[s['name'] for s in data.get('statuses', [])],
                priorities=[p['name'] for p in data.get('priorities', [])]
            )
            
            self._project_cache[project_key] = project
            return project
        except requests.HTTPError as e:
            if e.response.status_code == 404:
                return None
            raise
    
    def list_projects(self) -> List[JiraProject]:
        """List all accessible projects."""
        data = self.get("/project/search", params={'maxResults': 1000})
        projects = []
        for p in data.get('values', []):
            project = JiraProject(
                key=p['key'],
                id=p['id'],
                name=p['name'],
                description=p.get('description', ''),
                lead=p.get('lead', {}).get('displayName', ''),
                url=p['self']
            )
            projects.append(project)
            self._project_cache[p['key']] = project
        return projects
    
    # ==================== Issue Operations ====================
    
    def create_issue(self, issue_data: Dict) -> JiraIssue:
        """Create a new issue."""
        # Required fields
        required = ['project', 'summary', 'issuetype']
        for field in required:
            if field not in issue_data:
                raise ValueError(f"Missing required field: {field}")
        
        # Build payload
        payload = {
            'fields': {
                'project': {'key': issue_data['project']},
                'summary': issue_data['summary'],
                'description': issue_data.get('description', ''),
                'issuetype': {'name': issue_data['issuetype']}
            }
        }
        
        # Optional fields
        if 'priority' in issue_data:
            payload['fields']['priority'] = {'name': issue_data['priority']}
        
        if 'assignee' in issue_data:
            payload['fields']['assignee'] = {'name': issue_data['assignee']}
        
        if 'labels' in issue_data:
            payload['fields']['labels'] = issue_data['labels']
        
        if 'components' in issue_data:
            payload['fields']['components'] = [{'name': c} for c in issue_data['components']]
        
        if 'fixVersions' in issue_data:
            payload['fields']['fixVersions'] = [{'name': v} for v in issue_data['fixVersions']]
        
        if 'dueDate' in issue_data:
            payload['fields']['duedate'] = issue_data['dueDate']
        
        if 'parent' in issue_data:
            payload['fields']['parent'] = {'key': issue_data['parent']}
        
        if 'epic_link' in issue_data:
            payload['fields']['customfield_10014'] = issue_data['epic_link']  # Epic Link field
        
        if 'story_points' in issue_data:
            payload['fields']['customfield_10002'] = issue_data['story_points']  # Story Points field
        
        # Custom fields
        for key, value in issue_data.get('custom_fields', {}).items():
            payload['fields'][key] = value
        
        response = self.post('/issue', payload)
        
        return self.get_issue(response['key'])
    
    def create_security_issue(self, finding: Dict, project_key: str = None) -> JiraIssue:
        """Create a security issue from a finding."""
        project = project_key or self.config.project_key
        
        severity = finding.get('severity', 'medium').lower()
        priority_map = {
            'critical': 'Highest',
            'high': 'High',
            'medium': 'Medium',
            'low': 'Low',
            'info': 'Low'
        }
        
        issue_type = finding.get('category', 'Bug')
        if issue_type == 'secret':
            issue_type = 'Bug'
        elif issue_type == 'vulnerability':
            issue_type = 'Bug'
        
        description = self._build_security_description(finding)
        
        return self.create_issue({
            'project': project_key or project,
            'summary': f"[Security] {finding.get('rule_name', 'Security Finding')}: {finding.get('file_path', '')}",
            'description': description,
            'issuetype': issue_type,
            'priority': priority_map.get(severity, 'Medium'),
            'labels': ['security', 'automated', finding.get('scanner', ''), finding.get('severity', '')],
            'components': ['Security'],
            'custom_fields': {
                'customfield_10014': finding.get('rule_id', ''),  # Rule ID
                'customfield_10015': finding.get('file_path', ''),  # File path
                'customfield_10016': finding.get('commit_sha', ''),  # Commit SHA
            }
        })
    
    def _build_security_description(self, finding: Dict) -> str:
        """Build detailed description for security issue."""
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
    
    def get_issue(self, issue_key: str, expand: str = None) -> Optional[JiraIssue]:
        """Get issue by key."""
        params = {}
        if expand:
            params['expand'] = expand
        
        try:
            data = self.get(f"/issue/{issue_key}", params=params)
            return self._parse_issue(data)
        except requests.HTTPError as e:
            if e.response.status_code == 404:
                return None
            raise
    
    def _parse_issue(self, data: Dict) -> JiraIssue:
        fields = data.get('fields', {})
        
        return JiraIssue(
            key=data['key'],
            id=data['id'],
            summary=fields.get('summary', ''),
            description=fields.get('description', ''),
            issue_type=fields.get('issuetype', {}).get('name', ''),
            status=fields.get('status', {}).get('name', ''),
            status_category=fields.get('status', {}).get('statusCategory', {}).get('name', ''),
            priority=fields.get('priority', {}).get('name', ''),
            assignee=fields.get('assignee', {}).get('displayName') if fields.get('assignee') else None,
            reporter=fields.get('reporter', {}).get('displayName') if fields.get('reporter') else None,
            project_key=fields.get('project', {}).get('key', ''),
            labels=fields.get('labels', []),
            components=[c['name'] for c in fields.get('components', [])],
            fix_versions=[v['name'] for v in fields.get('fixVersions', [])],
            affects_versions=[v['name'] for v in fields.get('versions', [])],
            created=fields.get('created', ''),
            updated=fields.get('updated', ''),
            resolved=fields.get('resolutiondate', ''),
            due_date=fields.get('duedate', ''),
            story_points=fields.get('customfield_10002'),
            epic_link=fields.get('customfield_10014'),
            parent_key=fields.get('parent', {}).get('key') if fields.get('parent') else '',
            subtasks=[s['key'] for s in fields.get('subtasks', [])],
            attachments=[{'filename': a['filename'], 'size': a['size'], 'url': a['content']} for a in fields.get('attachment', [])],
            comments=[{'author': c['author']['displayName'], 'body': c['body'], 'created': c['created']} for c in fields.get('comment', {}).get('comments', [])],
            worklog=[{'author': w['author']['displayName'], 'timeSpent': w['timeSpent'], 'started': w['started']} for w in fields.get('worklog', {}).get('worklogs', [])],
            custom_fields={k: v for k, v in fields.items() if k.startswith('customfield_')},
            url=f"{self.config.base_url}/browse/{data['key']}"
        )
    
    def update_issue(self, issue_key: str, fields: Dict) -> JiraIssue:
        """Update issue fields."""
        payload = {'fields': fields}
        self.put(f"/issue/{issue_key}", payload)
        return self.get_issue(issue_key)
    
    def transition_issue(self, issue_key: str, transition_id: str, 
                        comment: str = None, resolution: str = None) -> bool:
        """Transition issue through workflow."""
        payload = {'transition': {'id': transition_id}}
        
        if comment:
            payload['update'] = {'comment': [{'add': {'body': comment}}]}
        
        if resolution:
            payload['fields'] = {'resolution': {'name': resolution}}
        
        self.post(f"/issue/{issue_key}/transitions", payload)
        return True
    
    def get_transitions(self, issue_key: str) -> List[JiraTransition]:
        """Get available transitions for issue."""
        data = self.get(f"/issue/{issue_key}/transitions")
        transitions = []
        for t in data.get('transitions', []):
            transitions.append(JiraTransition(
                id=t['id'],
                name=t['name'],
                to_status=t['to']['name'],
                from_status=t.get('from', {}).get('name', ''),
                has_screen=t.get('hasScreen', False),
                fields=t.get('fields', [])
            ))
        return transitions
    
    def add_comment(self, issue_key: str, body: str, visibility: str = None) -> Dict:
        """Add comment to issue."""
        payload = {'body': body}
        if visibility:
            payload['visibility'] = {'type': 'role', 'value': visibility}
        
        return self.post(f"/issue/{issue_key}/comment", payload)
    
    def add_worklog(self, issue_key: str, time_spent: str, 
                   started: str = None, comment: str = None) -> Dict:
        """Add worklog to issue."""
        payload = {'timeSpent': time_spent}
        if started:
            payload['started'] = started
        if comment:
            payload['comment'] = comment
        
        return self.post(f"/issue/{issue_key}/worklog", payload)
    
    def search_issues(self, jql: str, max_results: int = 50, 
                     fields: List[str] = None, expand: str = None) -> List[JiraIssue]:
        """Search issues using JQL."""
        params = {
            'jql': jql,
            'maxResults': max_results
        }
        if fields:
            params['fields'] = ','.join(fields)
        if expand:
            params['expand'] = expand
        
        data = self.get("/search", params=params)
        return [self._parse_issue(issue) for issue in data.get('issues', [])]
    
    def bulk_transition(self, issue_keys: List[str], transition_id: str,
                       comment: str = None) -> Dict[str, bool]:
        """Bulk transition multiple issues."""
        results = {}
        for key in issue_keys:
            try:
                self.transition_issue(key, transition_id, comment)
                results[key] = True
            except Exception as e:
                logger.error(f"Failed to transition {key}: {e}")
                results[key] = False
        return results
    
    def link_issues(self, inward_key: str, outward_key: str, 
                   link_type: str = "Relates") -> bool:
        """Link two issues."""
        payload = {
            'type': {'name': link_type},
            'inwardIssue': {'key': inward_key},
            'outwardIssue': {'key': outward_key}
        }
        self.post("/issueLink", payload)
        return True
    
    def add_watcher(self, issue_key: str, username: str) -> bool:
        """Add watcher to issue."""
        self.post(f"/issue/{issue_key}/watchers", username)
        return True
    
    def assign_issue(self, issue_key: str, username: str) -> bool:
        """Assign issue to user."""
        self.put(f"/issue/{issue_key}/assignee", {'name': username})
        return True
    
    # ==================== Sprint/Board Operations ====================
    
    def get_boards(self) -> List[Dict]:
        """Get all boards (requires Agile API)."""
        try:
            data = self.get("/rest/agile/1.0/board")
            return data.get('values', [])
        except requests.HTTPError:
            return []
    
    def get_sprints(self, board_id: int, state: str = None) -> List[Dict]:
        """Get sprints for a board."""
        params = {}
        if state:
            params['state'] = state
        data = self.get(f"/rest/agile/1.0/board/{board_id}/sprint", params=params)
        return data.get('values', [])
    
    def get_sprint_issues(self, sprint_id: int, jql: str = None) -> List[JiraIssue]:
        """Get issues in a sprint."""
        jql = jql or f"sprint = {sprint_id}"
        return self.search_issues(jql)
    
    def move_issues_to_sprint(self, issue_keys: List[str], sprint_id: int) -> Dict[str, bool]:
        """Move issues to a sprint."""
        payload = {'issues': issue_keys}
        self.post(f"/rest/agile/1.0/sprint/{sprint_id}/issue", payload)
        return {key: True for key in issue_keys}
    
    # ==================== Webhook Support ====================
    
    def register_webhook(self, url: str, events: List[str], 
                        filters: Dict = None, secret: str = None) -> Dict:
        """Register a webhook."""
        payload = {
            'url': url,
            'events': events
        }
        if filters:
            payload['filters'] = filters
        if secret:
            payload['secret'] = secret
        
        return self.post("/webhook", payload)
    
    def list_webhooks(self) -> List[Dict]:
        """List registered webhooks."""
        data = self.get("/webhook")
        return data.get('values', [])
    
    def delete_webhook(self, webhook_id: str) -> bool:
        """Delete a webhook."""
        return self.delete(f"/webhook/{webhook_id}")
    
    def verify_webhook_signature(self, payload: bytes, signature: str, secret: str) -> bool:
        """Verify webhook signature."""
        expected = 'sha256=' + hmac.new(
            secret.encode(),
            payload,
            hashlib.sha256
        ).hexdigest()
        return hmac.compare_digest(expected, signature)
    
    # ==================== Bulk Operations ====================
    
    def bulk_create_issues(self, issues: List[Dict]) -> List[Dict]:
        """Bulk create issues."""
        payload = {'issueUpdates': issues}
        response = self.post("/issue/bulk", payload)
        return response.get('issues', [])
    
    def bulk_update_issues(self, issue_keys: List[str], fields: Dict) -> Dict[str, bool]:
        """Bulk update issues."""
        results = {}
        for key in issue_keys:
            try:
                self.update_issue(key, fields)
                results[key] = True
            except Exception as e:
                logger.error(f"Failed to update {key}: {e}")
                results[key] = False
        return results
    
    def bulk_transition(self, issue_keys: List[str], transition_id: str,
                       comment: str = None) -> Dict[str, bool]:
        """Bulk transition issues."""
        return self.bulk_transition(issue_keys, transition_id, comment)
    
    # ==================== User Operations ====================
    
    def get_user(self, account_id: str) -> Optional[JiraUser]:
        """Get user by account ID."""
        if account_id in self._user_cache:
            return self._user_cache[account_id]
        
        try:
            data = self.get(f"/user", params={'accountId': account_id})
            user = JiraUser(
                account_id=data['accountId'],
                display_name=data['displayName'],
                email=data.get('emailAddress', ''),
                active=data.get('active', True),
                avatar_url=data.get('avatarUrls', {}).get('48x48', ''),
                time_zone=data.get('timeZone', '')
            )
            self._user_cache[account_id] = user
            return user
        except requests.HTTPError as e:
            if e.response.status_code == 404:
                return None
            raise
    
    def search_users(self, query: str, max_results: int = 50) -> List[JiraUser]:
        """Search users."""
        data = self.get("/user/search", params={'query': query, 'maxResults': max_results})
        return [JiraUser(
            account_id=u['accountId'],
            display_name=u['displayName'],
            email=u.get('emailAddress', ''),
            active=u.get('active', True)
        ) for u in data]
    
    def get_assignable_users(self, project_key: str, query: str = None) -> List[JiraUser]:
        """Get users assignable to issues in project."""
        params = {'project': project_key}
        if query:
            params['query'] = query
        data = self.get("/user/assignable/search", params=params)
        return [JiraUser(
            account_id=u['accountId'],
            display_name=u['displayName'],
            email=u.get('emailAddress', ''),
            active=u.get('active', True)
        ) for u in data]
    
    # ==================== Utility Methods ====================
    
    def test_connection(self) -> bool:
        """Test Jira connection."""
        try:
            self.get("/myself")
            return True
        except Exception:
            return False
    
    def get_myself(self) -> JiraUser:
        """Get current user."""
        data = self.get("/myself")
        return JiraUser(
            account_id=data['accountId'],
            display_name=data['displayName'],
            email=data.get('emailAddress', ''),
            active=data.get('active', True),
            avatar_url=data.get('avatarUrls', {}).get('48x48', ''),
            time_zone=data.get('timeZone', '')
        )


def create_jira_integration(config: JiraConfig) -> JiraIntegration:
    return JiraIntegration(config)