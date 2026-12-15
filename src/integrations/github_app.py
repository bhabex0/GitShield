"""
GitHub App Integration - Full GitHub App support with installation management,
webhook handling, and repository access.
"""

import os
import json
import logging
import jwt
import time
import hmac
import hashlib
from pathlib import Path
from typing import Dict, List, Optional, Any, Set
from dataclasses import dataclass, field
from datetime import datetime, timezone, timedelta
from enum import Enum
import requests
import threading

logger = logging.getLogger(__name__)


class GitHubAppEventType(Enum):
    INSTALLATION = "installation"
    INSTALLATION_REPOSITORIES = "installation_repositories"
    PUSH = "push"
    PULL_REQUEST = "pull_request"
    PULL_REQUEST_REVIEW = "pull_request_review"
    CHECK_SUITE = "check_suite"
    CHECK_RUN = "check_run"
    REPOSITORY = "repository"
    ORGANIZATION = "organization"
    MEMBER = "member"
    TEAM = "team"
    REPOSITORY_VULNERABILITY_ALERT = "repository_vulnerability_alert"
    DEPENDABOT_ALERT = "dependabot_alert"
    SECRET_SCANNING_ALERT = "secret_scanning_alert"
    SECRET_SCANNING_ALERT_LOCATION = "secret_scanning_alert_location"
    CODE_SCANNING_ALERT = "code_scanning_alert"


@dataclass
class GitHubAppConfig:
    app_id: str
    private_key_path: str
    webhook_secret: str
    client_id: str = ""
    client_secret: str = ""
    redirect_url: str = ""
    permissions: Dict[str, str] = field(default_factory=lambda: {
        "contents": "read",
        "metadata": "read",
        "pull_requests": "read",
        "checks": "write",
        "issues": "read",
        "code_scanning_alerts": "read",
        "secret_scanning_alerts": "read",
        "dependabot_alerts": "read",
        "repository_vulnerability_alerts": "read"
    })
    events: List[str] = field(default_factory=lambda: [
        "push", "pull_request", "pull_request_review",
        "check_suite", "check_run", "repository",
        "installation", "installation_repositories",
        "repository_vulnerability_alert", "dependabot_alert",
        "secret_scanning_alert", "secret_scanning_alert_location",
        "code_scanning_alert"
    ])


@dataclass
class Installation:
    installation_id: int
    account_login: str
    account_type: str  # User or Organization
    target_type: str
    permissions: Dict[str, str]
    repository_selection: str  # all or selected
    repositories: List[Dict] = field(default_factory=list)
    created_at: str = ""
    updated_at: str = ""
    suspended_at: str = ""
    single_file_name: str = ""
    has_multiple_single_files: bool = False
    single_file_paths: List[str] = field(default_factory=list)


@dataclass
class GitHubAppToken:
    token: str
    expires_at: str
    permissions: Dict[str, str]
    repository_ids: List[int] = field(default_factory=list)


class GitHubAppIntegration:
    """Full GitHub App integration with JWT auth, installation management, and webhook handling."""
    
    def __init__(self, config: GitHubAppConfig):
        self.config = config
        self._private_key = None
        self._load_private_key()
        self._installation_cache: Dict[int, Installation] = {}
        self._token_cache: Dict[int, GitHubAppToken] = {}
        self._webhook_handlers: Dict[str, List[Callable]] = defaultdict(list)
    
    def _load_private_key(self):
        """Load GitHub App private key."""
        try:
            with open(self.config.private_key_path, 'r') as f:
                self._private_key = f.read()
        except Exception as e:
            logger.error(f"Failed to load private key: {e}")
            raise
    
    def _generate_jwt(self) -> str:
        """Generate JWT for GitHub App authentication."""
        now = int(time.time())
        payload = {
            'iat': now - 60,  # Issued 60 seconds ago
            'exp': now + 600,  # Expires in 10 minutes
            'iss': self.config.app_id
        }
        return jwt.encode(payload, self._private_key, algorithm='RS256')
    
    def get_installation_token(self, installation_id: int) -> GitHubAppToken:
        """Get installation access token."""
        # Check cache
        if installation_id in self._token_cache:
            token = self._token_cache[installation_id]
            exp = datetime.fromisoformat(token.expires_at.replace('Z', '+00:00'))
            if exp > datetime.now(timezone.utc) + timedelta(minutes=1):
                return token
        
        # Generate new token
        jwt_token = self._generate_jwt()
        headers = {
            'Authorization': f'Bearer {jwt_token}',
            'Accept': 'application/vnd.github+json'
        }
        
        response = requests.post(
            f'https://api.github.com/app/installations/{installation_id}/access_tokens',
            headers=headers
        )
        response.raise_for_status()
        
        data = response.json()
        token = GitHubAppToken(
            token=data['token'],
            expires_at=data['expires_at'],
            permissions=data.get('permissions', {}),
            repository_ids=[r['id'] for r in data.get('repositories', [])]
        )
        
        self._token_cache[installation_id] = token
        return token
    
    def list_installations(self) -> List[Installation]:
        """List all GitHub App installations."""
        jwt_token = self._generate_jwt()
        headers = {
            'Authorization': f'Bearer {jwt_token}',
            'Accept': 'application/vnd.github+json'
        }
        
        installations = []
        page = 1
        while True:
            response = requests.get(
                'https://api.github.com/app/installations',
                headers=headers,
                params={'per_page': 100, 'page': page}
            )
            response.raise_for_status()
            
            data = response.json()
            if not data:
                break
            
            for inst in data:
                installations.append(Installation(
                    installation_id=inst['id'],
                    account_login=inst['account']['login'],
                    account_type=inst['account']['type'],
                    target_type=inst['target_type'],
                    permissions=inst['permissions'],
                    repository_selection=inst['repository_selection'],
                    repositories=inst.get('repositories', []),
                    created_at=inst['created_at'],
                    updated_at=inst['updated_at'],
                    suspended_at=inst.get('suspended_at', ''),
                    single_file_name=inst.get('single_file_name', ''),
                    has_multiple_single_files=inst.get('has_multiple_single_files', False),
                    single_file_paths=inst.get('single_file_paths', [])
                ))
            
            page += 1
        
        # Update cache
        self._installation_cache = {i.installation_id: i for i in installations}
        return installations
    
    def get_installation(self, installation_id: int) -> Optional[Installation]:
        """Get installation by ID."""
        if installation_id in self._installation_cache:
            return self._installation_cache[installation_id]
        
        jwt_token = self._generate_jwt()
        headers = {
            'Authorization': f'Bearer {jwt_token}',
            'Accept': 'application/vnd.github+json'
        }
        
        response = requests.get(
            f'https://api.github.com/app/installations/{installation_id}',
            headers=headers
        )
        if response.status_code == 404:
            return None
        response.raise_for_status()
        
        inst = response.json()
        installation = Installation(
            installation_id=inst['id'],
            account_login=inst['account']['login'],
            account_type=inst['account']['type'],
            target_type=inst['target_type'],
            permissions=inst['permissions'],
            repository_selection=inst['repository_selection'],
            repositories=inst.get('repositories', []),
            created_at=inst['created_at'],
            updated_at=inst['updated_at'],
            suspended_at=inst.get('suspended_at', ''),
            single_file_name=inst.get('single_file_name', ''),
            has_multiple_single_files=inst.get('has_multiple_single_files', False),
            single_file_paths=inst.get('single_file_paths', [])
        )
        
        self._installation_cache[installation_id] = installation
        return installation
    
    def get_installation_repositories(self, installation_id: int) -> List[Dict]:
        """Get repositories for an installation."""
        token = self.get_installation_token(installation_id)
        headers = {
            'Authorization': f'token {token.token}',
            'Accept': 'application/vnd.github+json'
        }
        
        repos = []
        page = 1
        while True:
            response = requests.get(
                f'https://api.github.com/installation/repositories',
                headers=headers,
                params={'per_page': 100, 'page': page}
            )
            response.raise_for_status()
            
            data = response.json()
            repos.extend(data.get('repositories', []))
            if len(data.get('repositories', [])) < 100:
                break
            page += 1
        
        return repos
    
    def verify_webhook_signature(self, payload: bytes, signature: str) -> bool:
        """Verify GitHub webhook signature."""
        expected = 'sha256=' + hmac.new(
            self.config.webhook_secret.encode(),
            payload,
            hashlib.sha256
        ).hexdigest()
        return hmac.compare_digest(expected, signature)
    
    def register_webhook_handler(self, event_type: str, handler: Callable):
        """Register webhook event handler."""
        self._webhook_handlers[event_type].append(handler)
    
    def process_webhook(self, event_type: str, payload: Dict) -> List[Any]:
        """Process incoming webhook."""
        results = []
        handlers = self._webhook_handlers.get(event_type, [])
        for handler in handlers:
            try:
                result = handler(payload)
                results.append(result)
            except Exception as e:
                logger.error(f"Webhook handler failed for {event_type}: {e}")
        return results
    
    def create_check_run(self, installation_id: int, repo_full_name: str,
                         name: str, head_sha: str, status: str,
                         conclusion: str = None, output: Dict = None) -> Dict:
        """Create a check run."""
        token = self.get_installation_token(installation_id)
        headers = {
            'Authorization': f'token {token.token}',
            'Accept': 'application/vnd.github+json'
        }
        
        data = {
            'name': name,
            'head_sha': head_sha,
            'status': status
        }
        if conclusion:
            data['conclusion'] = conclusion
        if output:
            data['output'] = output
        
        response = requests.post(
            f'https://api.github.com/repos/{repo_full_name}/check-runs',
            headers=headers,
            json=data
        )
        response.raise_for_status()
        return response.json()
    
    def update_check_run(self, installation_id: int, repo_full_name: str,
                         check_run_id: int, status: str = None,
                         conclusion: str = None, output: Dict = None) -> Dict:
        """Update a check run."""
        token = self.get_installation_token(installation_id)
        headers = {
            'Authorization': f'token {token.token}',
            'Accept': 'application/vnd.github+json'
        }
        
        data = {}
        if status:
            data['status'] = status
        if conclusion:
            data['conclusion'] = conclusion
        if output:
            data['output'] = output
        
        response = requests.patch(
            f'https://api.github.com/repos/{repo_full_name}/check-runs/{check_run_id}',
            headers=headers,
            json=data
        )
        response.raise_for_status()
        return response.json()
    
    def create_issue_comment(self, installation_id: int, repo_full_name: str,
                            issue_number: int, body: str) -> Dict:
        """Create a comment on an issue/PR."""
        token = self.get_installation_token(installation_id)
        headers = {
            'Authorization': f'token {token.token}',
            'Accept': 'application/vnd.github+json'
        }
        
        response = requests.post(
            f'https://api.github.com/repos/{repo_full_name}/issues/{issue_number}/comments',
            headers=headers,
            json={'body': body}
        )
        response.raise_for_status()
        return response.json()
    
    def create_pr_review(self, installation_id: int, repo_full_name: str,
                         pull_number: int, event: str, body: str = "",
                         comments: List[Dict] = None) -> Dict:
        """Create a PR review."""
        token = self.get_installation_token(installation_id)
        headers = {
            'Authorization': f'token {token.token}',
            'Accept': 'application/vnd.github+json'
        }
        
        data = {
            'event': event,  # APPROVE, REQUEST_CHANGES, COMMENT
            'body': body
        }
        if comments:
            data['comments'] = comments
        
        response = requests.post(
            f'https://api.github.com/repos/{repo_full_name}/pulls/{pull_number}/reviews',
            headers=headers,
            json=data
        )
        response.raise_for_status()
        return response.json()
    
    def get_repository_content(self, installation_id: int, repo_full_name: str,
                              path: str, ref: str = None) -> Optional[str]:
        """Get repository file content."""
        token = self.get_installation_token(installation_id)
        headers = {
            'Authorization': f'token {token.token}',
            'Accept': 'application/vnd.github.raw'
        }
        
        params = {}
        if ref:
            params['ref'] = ref
        
        response = requests.get(
            f'https://api.github.com/repos/{repo_full_name}/contents/{path}',
            headers=headers,
            params=params
        )
        if response.status_code == 404:
            return None
        response.raise_for_status()
        return response.text
    
    def create_or_update_file(self, installation_id: int, repo_full_name: str,
                             path: str, content: str, message: str,
                             branch: str = None, sha: str = None) -> Dict:
        """Create or update a file."""
        token = self.get_installation_token(installation_id)
        headers = {
            'Authorization': f'token {token.token}',
            'Accept': 'application/vnd.github+json'
        }
        
        data = {
            'message': message,
            'content': base64.b64encode(content.encode()).decode()
        }
        if branch:
            data['branch'] = branch
        if sha:
            data['sha'] = sha
        
        response = requests.put(
            f'https://api.github.com/repos/{repo_full_name}/contents/{path}',
            headers=headers,
            json=data
        )
        response.raise_for_status()
        return response.json()
    
    def create_pull_request(self, installation_id: int, repo_full_name: str,
                           title: str, head: str, base: str,
                           body: str = "", draft: bool = False) -> Dict:
        """Create a pull request."""
        token = self.get_installation_token(installation_id)
        headers = {
            'Authorization': f'token {token.token}',
            'Accept': 'application/vnd.github+json'
        }
        
        data = {
            'title': title,
            'head': head,
            'base': base,
            'body': body,
            'draft': draft
        }
        
        response = requests.post(
            f'https://api.github.com/repos/{repo_full_name}/pulls',
            headers=headers,
            json=data
        )
        response.raise_for_status()
        return response.json()
    
    def get_repository_vulnerability_alerts(self, installation_id: int,
                                           repo_full_name: str) -> List[Dict]:
        """Get repository vulnerability alerts (Dependabot)."""
        token = self.get_installation_token(installation_id)
        headers = {
            'Authorization': f'token {token.token}',
            'Accept': 'application/vnd.github+json'
        }
        
        alerts = []
        page = 1
        while True:
            response = requests.get(
                f'https://api.github.com/repos/{repo_full_name}/dependabot/alerts',
                headers=headers,
                params={'per_page': 100, 'page': page}
            )
            if response.status_code == 404:
                break
            response.raise_for_status()
            
            data = response.json()
            if not data:
                break
            alerts.extend(data)
            page += 1
        
        return alerts
    
    def get_secret_scanning_alerts(self, installation_id: int,
                                   repo_full_name: str) -> List[Dict]:
        """Get secret scanning alerts."""
        token = self.get_installation_token(installation_id)
        headers = {
            'Authorization': f'token {token.token}',
            'Accept': 'application/vnd.github+json'
        }
        
        alerts = []
        page = 1
        while True:
            response = requests.get(
                f'https://api.github.com/repos/{repo_full_name}/secret-scanning/alerts',
                headers=headers,
                params={'per_page': 100, 'page': page}
            )
            if response.status_code == 404:
                break
            response.raise_for_status()
            
            data = response.json()
            if not data:
                break
            alerts.extend(data)
            page += 1
        
        return alerts
    
    def get_code_scanning_alerts(self, installation_id: int,
                                repo_full_name: str) -> List[Dict]:
        """Get code scanning alerts."""
        token = self.get_installation_token(installation_id)
        headers = {
            'Authorization': f'token {token.token}',
            'Accept': 'application/vnd.github+json'
        }
        
        alerts = []
        page = 1
        while True:
            response = requests.get(
                f'https://api.github.com/repos/{repo_full_name}/code-scanning/alerts',
                headers=headers,
                params={'per_page': 100, 'page': page}
            )
            if response.status_code == 404:
                break
            response.raise_for_status()
            
            data = response.json()
            if not data:
                break
            alerts.extend(data)
            page += 1
        
        return alerts


def create_github_app_integration(config: GitHubAppConfig) -> GitHubAppIntegration:
    return GitHubAppIntegration(config)