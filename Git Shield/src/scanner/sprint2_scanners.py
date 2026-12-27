"""
Sprint 2 Scanners - GitShield Enterprise
Advanced Detection Features:
- Gitleaks-compatible secret detection (built from scratch)
- TruffleHog-compatible git history scanning (built from scratch)
- Canary tokens / fingerprints for company data
- Commit history scanning
- Fork/Gist coverage
"""

import os
import re
import json
import hashlib
import logging
import subprocess
from pathlib import Path
from typing import Dict, List, Optional, Any, Set
from dataclasses import dataclass, field
from datetime import datetime, timezone
from collections import defaultdict

logger = logging.getLogger(__name__)


@dataclass
class Sprint2Finding:
    """Represents a finding from Sprint 2 scanners."""
    scanner: str  # gitleaks, trufflehog, canary, commit_history
    rule_id: str
    rule_name: str
    category: str  # secrets, pii, canary, etc.
    severity: str  # low, medium, high, critical
    file_path: str
    line_number: Optional[int] = None
    commit_sha: str = ""
    commit_author: str = ""
    commit_date: str = ""
    evidence: str = ""
    evidence_redacted: str = ""
    repo: str = ""
    branch: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)
    discovered_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class GitleaksCompatibleScanner:
    """
    Gitleaks-compatible secret detection built from scratch.
    Implements similar patterns to Gitleaks but without external binary dependency.
    """
    
    # High-entropy string patterns (similar to Gitleaks)
    ENTROPY_PATTERNS = [
        (r'[A-Za-z0-9+/]{40,}={0,2}', 'high_entropy_base64', 'high'),
        (r'[A-Fa-f0-9]{32,}', 'high_entropy_hex', 'medium'),
        (r'[A-Za-z0-9_\-]{20,}', 'high_entropy_alphanum', 'low'),
    ]
    
    # Specific secret patterns (Gitleaks-compatible)
    SECRET_PATTERNS = [
        # AWS
        (r'AKIA[0-9A-Z]{16}', 'aws_access_key', 'critical'),
        (r'(?i)aws_secret_access_key\s*[:=]\s*["\']?[A-Za-z0-9/+=]{40}["\']?', 'aws_secret_key', 'critical'),
        (r'(?i)aws_session_token\s*[:=]\s*["\']?[A-Za-z0-9/+=]{40,}["\']?', 'aws_session_token', 'high'),
        
        # GitHub
        (r'ghp_[A-Za-z0-9]{36}', 'github_personal_access_token', 'critical'),
        (r'gho_[A-Za-z0-9]{36}', 'github_oauth_token', 'critical'),
        (r'ghu_[A-Za-z0-9]{36}', 'github_user_token', 'critical'),
        (r'ghs_[A-Za-z0-9]{36}', 'github_server_token', 'critical'),
        (r'ghr_[A-Za-z0-9]{36}', 'github_refresh_token', 'critical'),
        (r'github_pat_[A-Za-z0-9_]{22}_[A-Za-z0-9]{59}', 'github_fine_grained_pat', 'critical'),
        
        # Generic API keys
        (r'(?i)(api[_-]?key|apikey)\s*[:=]\s*["\']?[A-Za-z0-9_\-]{20,}["\']?', 'generic_api_key', 'high'),
        (r'(?i)(secret[_-]?key|secretkey)\s*[:=]\s*["\']?[A-Za-z0-9_\-]{20,}["\']?', 'generic_secret_key', 'high'),
        
        # Database
        (r'(?i)(postgres|mysql|mongodb|redis)://[^:\s]+:[^@\s]+@[^\s]+', 'database_connection_string', 'critical'),
        (r'(?i)jdbc:[^:\s]+://[^:\s]+:[^@\s]+@[^\s]+', 'jdbc_connection_string', 'critical'),
        
        # Cloud providers
        (r'(?i)google[_-]?api[_-]?key\s*[:=]\s*["\']?[A-Za-z0-9_\-]{20,}["\']?', 'gcp_api_key', 'high'),
        (r'(?i)azure[_-]?(client[_-]?secret|client[_-]?id)\s*[:=]\s*["\']?[A-Za-z0-9_\-]{20,}["\']?', 'azure_credentials', 'high'),
        
        # Slack
        (r'xox[baprs]-[A-Za-z0-9\-]{10,}', 'slack_token', 'high'),
        
        # Stripe
        (r'sk_live_[A-Za-z0-9]{24,}', 'stripe_secret_key', 'critical'),
        (r'pk_live_[A-Za-z0-9]{24,}', 'stripe_publishable_key', 'medium'),
        
        # SendGrid
        (r'SG\.[A-Za-z0-9_\-]{20,}\.[A-Za-z0-9_\-]{20,}', 'sendgrid_api_key', 'high'),
        
        # Twilio
        (r'SK[0-9a-f]{32}', 'twilio_api_key', 'high'),
        
        # Private keys
        (r'-----BEGIN (RSA|EC|DSA|OPENSSH) PRIVATE KEY-----', 'private_key', 'critical'),
        (r'-----BEGIN PGP PRIVATE KEY BLOCK-----', 'pgp_private_key', 'critical'),
        
        # JWT
        (r'eyJ[A-Za-z0-9_\-]*\.eyJ[A-Za-z0-9_\-]*\.[A-Za-z0-9_\-]*', 'jwt_token', 'high'),
        
        # Generic passwords
        (r'(?i)password\s*[:=]\s*["\']?[^\s"\']{8,}["\']?', 'hardcoded_password', 'high'),
    ]
    
    def __init__(self, entropy_threshold: float = 3.5):
        self.entropy_threshold = entropy_threshold
        self.compiled_patterns = [(re.compile(p, re.IGNORECASE), rid, sev) for p, rid, sev in self.SECRET_PATTERNS]
        self.entropy_compiled = [(re.compile(p), rid, sev) for p, rid, sev in self.ENTROPY_PATTERNS]
    
    def calculate_entropy(self, text: str) -> float:
        """Calculate Shannon entropy of a string."""
        import math
        if not text:
            return 0.0
        prob = [float(text.count(c)) / len(text) for c in set(text)]
        return -sum(p * math.log2(p) for p in prob) if prob else 0.0
    
    def scan_text(self, text: str, file_path: str, repo: str = "", commit_sha: str = "", 
                  commit_author: str = "", commit_date: str = "", branch: str = "") -> List[Sprint2Finding]:
        """Scan text content for secrets."""
        findings = []
        lines = text.split('\n')
        
        # Specific secret patterns
        for pattern, rule_id, severity in self.compiled_patterns:
            for i, line in enumerate(lines, 1):
                matches = pattern.finditer(line)
                for match in matches:
                    evidence = match.group(0)
                    findings.append(Sprint2Finding(
                        scanner="gitleaks",
                        rule_id=f"gitleaks.{rule_id}",
                        rule_name=rule_id.replace('_', ' ').title(),
                        category="secrets",
                        severity=severity,
                        file_path=file_path,
                        line_number=i,
                        commit_sha=commit_sha,
                        commit_author=commit_author,
                        commit_date=commit_date,
                        evidence=evidence,
                        evidence_redacted=self._redact(evidence),
                        repo=repo,
                        branch=branch,
                        metadata={'pattern': rule_id}
                    ))
        
        # High entropy detection
        for pattern, rule_id, severity in self.entropy_compiled:
            for i, line in enumerate(lines, 1):
                matches = pattern.finditer(line)
                for match in matches:
                    evidence = match.group(0)
                    entropy = self.calculate_entropy(evidence)
                    if entropy >= self.entropy_threshold:
                        findings.append(Sprint2Finding(
                            scanner="gitleaks",
                            rule_id=f"gitleaks.{rule_id}",
                            rule_name=f"High Entropy ({rule_id})",
                            category="secrets",
                            severity=severity,
                            file_path=file_path,
                            line_number=i,
                            commit_sha=commit_sha,
                            commit_author=commit_author,
                            commit_date=commit_date,
                            evidence=evidence,
                            evidence_redacted=self._redact(evidence),
                            repo=repo,
                            branch=branch,
                            metadata={'entropy': entropy, 'pattern': rule_id}
                        ))
        
        return findings
    
    def scan_file(self, file_path: Path, repo: str = "", commit_sha: str = "", 
                  commit_author: str = "", commit_date: str = "", branch: str = "") -> List[Sprint2Finding]:
        """Scan a single file."""
        try:
            content = file_path.read_text(encoding='utf-8', errors='ignore')
            return self.scan_text(content, str(file_path), repo, commit_sha, commit_author, commit_date, branch)
        except Exception as e:
            logger.warning(f"Failed to scan {file_path}: {e}")
            return []
    
    def _redact(self, text: str) -> str:
        """Redact sensitive content."""
        # Redact common secret patterns
        text = re.sub(r'(?i)(api[_-]?key|secret|password|token)\s*[:=]\s*["\']?[A-Za-z0-9_\-]{10,}["\']?', r'\1=***REDACTED***', text)
        text = re.sub(r'AKIA[0-9A-Z]{16}', 'AKIA***REDACTED***', text)
        text = re.sub(r'ghp_[A-Za-z0-9]{36}', 'ghp_***REDACTED***', text)
        text = re.sub(r'gho_[A-Za-z0-9]{36}', 'gho_***REDACTED***', text)
        text = re.sub(r'sk_live_[A-Za-z0-9]{24,}', 'sk_live_***REDACTED***', text)
        return text


class TruffleHogCompatibleScanner:
    """
    TruffleHog-compatible git history scanning built from scratch.
    Scans git history for secrets in commits.
    """
    
    def __init__(self, gitleaks_scanner: GitleaksCompatibleScanner = None):
        self.gitleaks = gitleaks_scanner or GitleaksCompatibleScanner()
    
    def get_git_history(self, repo_path: Path, max_commits: int = 100) -> List[Dict[str, Any]]:
        """Get git commit history with file changes."""
        try:
            cmd = ['git', '-C', str(repo_path), 'log', '--pretty=format:%H|%an|%ad|%s', 
                   '--date=iso', f'-{max_commits}', '--name-status']
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
            
            if result.returncode != 0:
                logger.warning(f"Git log failed: {result.stderr}")
                return []
            
            commits = []
            current_commit = None
            
            for line in result.stdout.strip().split('\n'):
                if not line:
                    continue
                if '|' in line and not line.startswith(('A\t', 'M\t', 'D\t', 'R\t')):
                    parts = line.split('|', 3)
                    if len(parts) == 4:
                        current_commit = {
                            'sha': parts[0],
                            'author': parts[1],
                            'date': parts[2],
                            'message': parts[3],
                            'files': []
                        }
                        commits.append(current_commit)
                elif current_commit and line.startswith(('A\t', 'M\t', 'D\t', 'R\t')):
                    status, filepath = line.split('\t', 1)
                    current_commit['files'].append({
                        'status': status,
                        'path': filepath
                    })
            
            return commits
        except Exception as e:
            logger.error(f"Failed to get git history: {e}")
            return []
    
    def get_file_at_commit(self, repo_path: Path, commit_sha: str, file_path: str) -> Optional[str]:
        """Get file content at a specific commit."""
        try:
            cmd = ['git', '-C', str(repo_path), 'show', f'{commit_sha}:{file_path}']
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            if result.returncode == 0:
                return result.stdout
            return None
        except Exception:
            return None
    
    def scan_repo_history(self, repo_path: Path, repo: str = "", branch: str = "", 
                          max_commits: int = 100) -> List[Sprint2Finding]:
        """Scan git history for secrets."""
        all_findings = []
        
        commits = self.get_git_history(repo_path, max_commits)
        logger.info(f"Scanning {len(commits)} commits in {repo_path}")
        
        for commit in commits:
            commit_sha = commit['sha']
            commit_author = commit['author']
            commit_date = commit['date']
            
            for file_info in commit['files']:
                if file_info['status'] == 'D':
                    continue  # Skip deleted files
                
                file_path = file_info['path']
                content = self.get_file_at_commit(repo_path, commit_sha, file_path)
                
                if content:
                    findings = self.gitleaks.scan_text(
                        content, file_path, repo, commit_sha, 
                        commit_author, commit_date, branch
                    )
                    all_findings.extend(findings)
        
        # Deduplicate by fingerprint
        seen = set()
        unique_findings = []
        for f in all_findings:
            fp = f"{f.rule_id}:{f.file_path}:{f.line_number}:{f.commit_sha}"
            if fp not in seen:
                seen.add(fp)
                unique_findings.append(f)
        
        return unique_findings


class CanaryTokenScanner:
    """
    Canary token / fingerprint detection for company data.
    Detects if company-specific markers appear in code.
    """
    
    def __init__(self, config: Dict[str, Any] = None):
        self.config = config or {}
        self.canary_patterns = self._load_canary_patterns()
    
    def _load_canary_patterns(self) -> List[Dict[str, Any]]:
        """Load canary patterns from config."""
        patterns = []
        
        # Default patterns
        company_name = self.config.get('company_name', '')
        if company_name:
            patterns.append({
                'pattern': re.compile(re.escape(company_name), re.IGNORECASE),
                'rule_id': 'canary.company_name',
                'rule_name': 'Company Name Reference',
                'severity': 'low',
                'category': 'canary'
            })
        
        # Domain patterns
        domains = self.config.get('domains', [])
        for domain in domains:
            patterns.append({
                'pattern': re.compile(re.escape(domain), re.IGNORECASE),
                'rule_id': f'canary.domain.{domain.replace(".", "_")}',
                'rule_name': f'Domain Reference: {domain}',
                'severity': 'low',
                'category': 'canary'
            })
        
        # Internal project names
        projects = self.config.get('internal_projects', [])
        for project in projects:
            patterns.append({
                'pattern': re.compile(re.escape(project), re.IGNORECASE),
                'rule_id': f'canary.project.{project.replace(" ", "_").replace("-", "_")}',
                'rule_name': f'Internal Project: {project}',
                'severity': 'medium',
                'category': 'canary'
            })
        
        # Email domains
        email_domains = self.config.get('email_domains', [])
        for domain in email_domains:
            patterns.append({
                'pattern': re.compile(rf'[\w\.-]+@${re.escape(domain)}', re.IGNORECASE),
                'rule_id': f'canary.email_domain.{domain.replace(".", "_")}',
                'rule_name': f'Company Email Domain: {domain}',
                'severity': 'medium',
                'category': 'canary'
            })
        
        # Custom patterns from config
        custom = self.config.get('custom_patterns', [])
        for c in custom:
            try:
                patterns.append({
                    'pattern': re.compile(c['pattern'], re.IGNORECASE),
                    'rule_id': f"canary.custom.{c['id']}",
                    'rule_name': c.get('name', c['id']),
                    'severity': c.get('severity', 'medium'),
                    'category': 'canary'
                })
            except re.error as e:
                logger.warning(f"Invalid canary pattern {c.get('id')}: {e}")
        
        return patterns
    
    def scan_text(self, text: str, file_path: str, repo: str = "", commit_sha: str = "",
                  commit_author: str = "", commit_date: str = "", branch: str = "") -> List[Sprint2Finding]:
        """Scan text for canary tokens."""
        findings = []
        lines = text.split('\n')
        
        for canary in self.canary_patterns:
            pattern = canary['pattern']
            for i, line in enumerate(lines, 1):
                if pattern.search(line):
                    findings.append(Sprint2Finding(
                        scanner="canary",
                        rule_id=canary['rule_id'],
                        rule_name=canary['rule_name'],
                        category=canary['category'],
                        severity=canary['severity'],
                        file_path=file_path,
                        line_number=i,
                        commit_sha=commit_sha,
                        commit_author=commit_author,
                        commit_date=commit_date,
                        evidence=line.strip()[:200],
                        evidence_redacted=self._redact(line.strip()[:200]),
                        repo=repo,
                        branch=branch,
                        metadata={'canary_type': canary['rule_id']}
                    ))
        
        return findings
    
    def scan_file(self, file_path: Path, repo: str = "", commit_sha: str = "", 
                  commit_author: str = "", commit_date: str = "", branch: str = "") -> List[Sprint2Finding]:
        """Scan a single file for canary tokens."""
        try:
            content = file_path.read_text(encoding='utf-8', errors='ignore')
            return self.scan_text(content, str(file_path), repo, commit_sha, commit_author, commit_date, branch)
        except Exception as e:
            logger.warning(f"Failed to scan {file_path} for canaries: {e}")
            return []
    
    def scan_repo(self, repo_path: Path, repo: str = "", branch: str = "") -> List[Sprint2Finding]:
        """Scan entire repo for canary tokens."""
        all_findings = []
        
        for file_path in repo_path.rglob('*'):
            if file_path.is_file() and self._should_scan(file_path):
                findings = self.scan_file(file_path, repo, branch=branch)
                all_findings.extend(findings)
        
        return all_findings
    
    def _should_scan(self, file_path: Path) -> bool:
        """Check if file should be scanned."""
        skip_dirs = {'.git', '__pycache__', 'node_modules', 'venv', '.venv', 'env', 'dist', 'build'}
        skip_ext = {'.pyc', '.pyo', '.so', '.dll', '.exe', '.bin', '.img', '.iso', '.zip', '.tar', '.gz'}
        
        if any(part in skip_dirs for part in file_path.parts):
            return False
        if file_path.suffix.lower() in skip_ext:
            return False
        if file_path.stat().st_size > 1024 * 1024:  # Skip files > 1MB
            return False
        return True
    
    def _redact(self, text: str) -> str:
        """Redact sensitive content."""
        # Redact emails
        text = re.sub(r'[\w\.-]+@[\w\.-]+\.\w+', '***@***.***', text)
        return text


class CommitHistoryScanner:
    """
    Advanced commit history scanner with change detection.
    Tracks new/modified/deleted/renamed files and scans them.
    """
    
    def __init__(self, gitleaks_scanner: GitleaksCompatibleScanner = None):
        self.gitleaks = gitleaks_scanner or GitleaksCompatibleScanner()
    
    def get_changed_files(self, repo_path: Path, base_commit: str = None, 
                          head_commit: str = None) -> Dict[str, List[Dict]]:
        """Get changed files between two commits or from base to HEAD."""
        try:
            if base_commit and head_commit:
                cmd = ['git', '-C', str(repo_path), 'diff', '--name-status', f'{base_commit}..{head_commit}']
            elif base_commit:
                cmd = ['git', '-C', str(repo_path), 'diff', '--name-status', f'{base_commit}..HEAD']
            else:
                cmd = ['git', '-C', str(repo_path), 'diff', '--name-status', 'HEAD~1..HEAD']
            
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            
            changes = {'added': [], 'modified': [], 'deleted': [], 'renamed': []}
            
            if result.returncode == 0:
                for line in result.stdout.strip().split('\n'):
                    if not line:
                        continue
                    parts = line.split('\t')
                    if len(parts) >= 2:
                        status = parts[0]
                        filepath = parts[1]
                        if status.startswith('A'):
                            changes['added'].append({'path': filepath, 'status': 'added'})
                        elif status.startswith('M'):
                            changes['modified'].append({'path': filepath, 'status': 'modified'})
                        elif status.startswith('D'):
                            changes['deleted'].append({'path': filepath, 'status': 'deleted'})
                        elif status.startswith('R'):
                            # Renamed: R100\told_path\tnew_path
                            if len(parts) >= 3:
                                changes['renamed'].append({
                                    'old_path': parts[1], 
                                    'new_path': parts[2], 
                                    'status': 'renamed'
                                })
            
            return changes
        except Exception as e:
            logger.error(f"Failed to get changed files: {e}")
            return {'added': [], 'modified': [], 'deleted': [], 'renamed': []}
    
    def scan_changes(self, repo_path: Path, repo: str = "", branch: str = "",
                     base_commit: str = None, head_commit: str = None) -> List[Sprint2Finding]:
        """Scan only changed files."""
        all_findings = []
        changes = self.get_changed_files(repo_path, base_commit, head_commit)
        
        # Scan added and modified files
        for change_list in [changes['added'], changes['modified']]:
            for change in change_list:
                file_path = repo_path / change['path']
                if file_path.exists() and file_path.is_file():
                    # Get commit info
                    try:
                        cmd = ['git', '-C', str(repo_path), 'log', '-1', '--pretty=format:%H|%an|%ad', '--date=iso', '--', change['path']]
                        result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
                        commit_sha, commit_author, commit_date = '', '', ''
                        if result.returncode == 0 and result.stdout.strip():
                            parts = result.stdout.strip().split('|', 2)
                            if len(parts) == 3:
                                commit_sha, commit_author, commit_date = parts
                    except Exception:
                        pass
                    
                    findings = self.gitleaks.scan_file(
                        file_path, repo, commit_sha, commit_author, commit_date, branch
                    )
                    all_findings.extend(findings)
        
        # Also scan renamed new paths
        for change in changes['renamed']:
            file_path = repo_path / change['new_path']
            if file_path.exists() and file_path.is_file():
                findings = self.gitleaks.scan_file(file_path, repo, branch=branch)
                all_findings.extend(findings)
        
        return all_findings


class ForkGistScanner:
    """
    Scanner for fork and gist coverage.
    Scans forked repositories and gists for leaked secrets.
    """
    
    def __init__(self, gitleaks_scanner: GitleaksCompatibleScanner = None):
        self.gitleaks = gitleaks_scanner or GitleaksCompatibleScanner()
        self.github_token = os.getenv('GITHUB_TOKEN')
    
    def scan_fork(self, repo_path: Path, repo: str = "", upstream: str = "") -> List[Sprint2Finding]:
        """Scan a fork for divergence from upstream."""
        all_findings = []
        
        try:
            # Get commits that are in fork but not in upstream
            cmd = ['git', '-C', str(repo_path), 'log', '--oneline', f'{upstream}/main..HEAD']
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            
            if result.returncode == 0 and result.stdout.strip():
                commits = result.stdout.strip().split('\n')
                for commit_line in commits[:50]:  # Limit to 50 commits
                    commit_sha = commit_line.split()[0]
                    # Get files changed in this commit
                    cmd = ['git', '-C', str(repo_path), 'show', '--name-only', '--pretty=format:', commit_sha]
                    result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
                    if result.returncode == 0:
                        for file_path_str in result.stdout.strip().split('\n'):
                            if file_path_str:
                                file_path = repo_path / file_path_str
                                if file_path.exists() and file_path.is_file():
                                    findings = self.gitleaks.scan_file(file_path, repo, commit_sha=commit_sha)
                                    # Mark as fork-specific
                                    for f in findings:
                                        f.metadata['fork_divergence'] = True
                                        f.metadata['upstream'] = upstream
                                    all_findings.extend(findings)
        except Exception as e:
            logger.error(f"Failed to scan fork: {e}")
        
        return all_findings
    
    def scan_gist_files(self, gist_files: Dict[str, str], repo: str = "gist") -> List[Sprint2Finding]:
        """Scan gist files (provided as dict of filename -> content)."""
        all_findings = []
        
        for filename, content in gist_files.items():
            # Create a temporary file-like object
            findings = self.gitleaks.scan_text(content, filename, repo)
            for f in findings:
                f.metadata['source'] = 'gist'
            all_findings.extend(findings)
        
        return all_findings


class Sprint2Orchestrator:
    """Orchestrates all Sprint 2 scanners."""
    
    def __init__(self, config: Dict[str, Any] = None):
        self.config = config or {}
        self.gitleaks = GitleaksCompatibleScanner(
            entropy_threshold=self.config.get('entropy_threshold', 3.5)
        )
        self.trufflehog = TruffleHogCompatibleScanner(self.gitleaks)
        self.canary = CanaryTokenScanner(self.config.get('canary', {}))
        self.commit_history = CommitHistoryScanner(self.gitleaks)
        self.fork_gist = ForkGistScanner(self.gitleaks)
    
    def scan_repo(self, repo_path: str, repo: str = "", branch: str = "",
                  scan_history: bool = True, scan_canaries: bool = True,
                  scan_fork: bool = False, upstream: str = "",
                  max_history_commits: int = 100) -> List[Sprint2Finding]:
        """Run all Sprint 2 scanners on a repository."""
        repo_path = Path(repo_path)
        all_findings = []
        
        # Gitleaks scan (current state)
        if self.config.get('gitleaks', {}).get('enabled', True):
            logger.info("Running Gitleaks-compatible scan...")
            for file_path in repo_path.rglob('*'):
                if file_path.is_file() and self._should_scan(file_path):
                    findings = self.gitleaks.scan_file(file_path, repo, branch=branch)
                    all_findings.extend(findings)
        
        # TruffleHog scan (git history)
        if scan_history and self.config.get('trufflehog', {}).get('enabled', True):
            logger.info("Running TruffleHog-compatible git history scan...")
            findings = self.trufflehog.scan_repo_history(
                repo_path, repo, branch, max_history_commits
            )
            all_findings.extend(findings)
        
        # Canary token scan
        if scan_canaries and self.config.get('canary', {}).get('enabled', True):
            logger.info("Running Canary token scan...")
            findings = self.canary.scan_repo(repo_path, repo, branch)
            all_findings.extend(findings)
        
        # Fork scan
        if scan_fork and upstream and self.config.get('fork_gist', {}).get('enabled', False):
            logger.info("Running Fork divergence scan...")
            findings = self.fork_gist.scan_fork(repo_path, repo, upstream)
            all_findings.extend(findings)
        
        logger.info(f"Sprint 2 scan complete: {len(all_findings)} findings")
        return all_findings
    
    def scan_changes(self, repo_path: str, repo: str = "", branch: str = "",
                     base_commit: str = None, head_commit: str = None) -> List[Sprint2Finding]:
        """Scan only changed files (for CI/CD integration)."""
        repo_path = Path(repo_path)
        return self.commit_history.scan_changes(repo_path, repo, branch, base_commit, head_commit)
    
    def _should_scan(self, file_path: Path) -> bool:
        """Check if file should be scanned."""
        skip_dirs = {'.git', '__pycache__', 'node_modules', 'venv', '.venv', 'env', 'dist', 'build', 'target'}
        skip_ext = {'.pyc', '.pyo', '.so', '.dll', '.exe', '.bin', '.img', '.iso', '.zip', '.tar', '.gz', '.jar', '.war'}
        
        if any(part in skip_dirs for part in file_path.parts):
            return False
        if file_path.suffix.lower() in skip_ext:
            return False
        try:
            if file_path.stat().st_size > 1024 * 1024:  # Skip files > 1MB
                return False
        except Exception:
            return False
        return True


def create_sprint2_orchestrator(config: Dict[str, Any] = None) -> Sprint2Orchestrator:
    """Factory function to create Sprint 2 orchestrator."""
    return Sprint2Orchestrator(config)