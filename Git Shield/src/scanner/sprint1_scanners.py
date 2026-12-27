"""
Sprint 1 Scanners - GitShield Enterprise
Additional scanners for:
- GitHub Actions Workflow Scanning
- Terraform/IaC Scanning
- Container Scanning (Dockerfile, Kubernetes)
"""

import os
import re
import json
import yaml
import logging
import subprocess
from pathlib import Path
from typing import Dict, List, Optional, Any
from dataclasses import dataclass, field
from datetime import datetime, timezone

logger = logging.getLogger(__name__)


@dataclass
class Sprint1Finding:
    """Represents a finding from Sprint 1 scanners."""
    scanner: str  # github_actions, terraform, dockerfile, kubernetes
    rule_id: str
    rule_name: str
    category: str  # secrets, misconfiguration, vulnerability, etc.
    severity: str  # low, medium, high, critical
    file_path: str
    line_number: Optional[int] = None
    evidence: str = ""
    evidence_redacted: str = ""
    repo: str = ""
    commit_sha: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)
    discovered_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class GitHubActionsScanner:
    """Scans GitHub Actions workflow files for security issues."""

    # Common security patterns in GitHub Actions
    SECRET_PATTERNS = [
        (r'${{\s*secrets\.[A-Z0-9_]+\s*}}', 'github_actions_secret_ref'),
        (r'${{\s*vars\.[A-Z0-9_]+\s*}}', 'github_actions_var_ref'),
    ]

    MISCONFIG_PATTERNS = [
        (r'pull_request_target:', 'pull_request_target_usage', 'high', 'pull_request_target can be dangerous with fork PRs'),
        (r'workflow_dispatch:', 'workflow_dispatch_usage', 'medium', 'workflow_dispatch allows manual triggers'),
        (r'self-hosted', 'self_hosted_runner', 'medium', 'Self-hosted runners may have security implications'),
        (r'actions/checkout@v[12]', 'checkout_old_version', 'medium', 'Old checkout version may have vulnerabilities'),
        (r'actions/setup-node@v[12]', 'setup_node_old_version', 'low', 'Old setup-node version'),
        (r'actions/setup-python@v[12]', 'setup_python_old_version', 'low', 'Old setup-python version'),
    ]

    HARDCODED_SECRET_PATTERNS = [
        (r'(?i)(api[_-]?key|secret|password|token)\s*[:=]\s*["\']?[a-zA-Z0-9_\-]{20,}["\']?', 'hardcoded_secret', 'high'),
        (r'(?i)(aws_access_key_id|aws_secret_access_key)\s*[:=]\s*["\']?[A-Z0-9]{20,}["\']?', 'aws_credentials', 'critical'),
        (r'(?i)(ghp|github_pat)_[a-zA-Z0-9]{36,}', 'github_token', 'critical'),
    ]

    def __init__(self):
        self.findings: List[Sprint1Finding] = []

    def scan_workflow_file(self, file_path: Path, repo: str = "", commit_sha: str = "") -> List[Sprint1Finding]:
        """Scan a single GitHub Actions workflow file."""
        findings = []
        try:
            content = file_path.read_text(encoding='utf-8')
            lines = content.split('\n')

            # Parse YAML to understand structure
            try:
                workflow = yaml.safe_load(content)
            except yaml.YAMLError:
                workflow = {}

            # Check for misconfigurations
            for pattern, rule_id, severity, description in self.MISCONFIG_PATTERNS:
                for i, line in enumerate(lines, 1):
                    if re.search(pattern, line):
                        findings.append(Sprint1Finding(
                            scanner="github_actions",
                            rule_id=f"github_actions.{rule_id}",
                            rule_name=rule_id.replace('_', ' ').title(),
                            category="misconfiguration",
                            severity=severity,
                            file_path=str(file_path),
                            line_number=i,
                            evidence=line.strip(),
                            evidence_redacted=self._redact_secrets(line.strip()),
                            repo=repo,
                            commit_sha=commit_sha,
                            metadata={'description': description, 'workflow_name': workflow.get('name', '')}
                        ))

            # Check for hardcoded secrets
            for pattern, rule_id, severity in self.HARDCODED_SECRET_PATTERNS:
                for i, line in enumerate(lines, 1):
                    match = re.search(pattern, line)
                    if match:
                        findings.append(Sprint1Finding(
                            scanner="github_actions",
                            rule_id=f"github_actions.{rule_id}",
                            rule_name=rule_id.replace('_', ' ').title(),
                            category="secrets",
                            severity=severity,
                            file_path=str(file_path),
                            line_number=i,
                            evidence=match.group(0),
                            evidence_redacted=self._redact_secrets(match.group(0)),
                            repo=repo,
                            commit_sha=commit_sha,
                            metadata={'workflow_name': workflow.get('name', '')}
                        ))

            # Check for secret references
            for pattern, rule_id in self.SECRET_PATTERNS:
                for i, line in enumerate(lines, 1):
                    matches = re.findall(pattern, line)
                    for match in matches:
                        findings.append(Sprint1Finding(
                            scanner="github_actions",
                            rule_id=f"github_actions.{rule_id}",
                            rule_name="Secret Reference",
                            category="secrets",
                            severity="info",
                            file_path=str(file_path),
                            line_number=i,
                            evidence=match,
                            evidence_redacted=match,
                            repo=repo,
                            commit_sha=commit_sha,
                            metadata={'workflow_name': workflow.get('name', '')}
                        ))

            # Check for unsafe actions usage
            if workflow and 'jobs' in workflow:
                for job_name, job in workflow['jobs'].items():
                    if 'steps' in job:
                        for step in job['steps']:
                            if 'uses' in step:
                                uses = step['uses']
                                # Check for unpinned actions
                                if '@' not in uses and not uses.startswith('./'):
                                    findings.append(Sprint1Finding(
                                        scanner="github_actions",
                                        rule_id="github_actions.unpinned_action",
                                        rule_name="Unpinned Action",
                                        category="misconfiguration",
                                        severity="medium",
                                        file_path=str(file_path),
                                        line_number=0,
                                        evidence=uses,
                                        evidence_redacted=uses,
                                        repo=repo,
                                        commit_sha=commit_sha,
                                        metadata={'job': job_name, 'workflow_name': workflow.get('name', '')}
                                    ))
                                # Check for known vulnerable actions
                                if any(vuln in uses.lower() for vuln in ['codeql-action@', 'super-linter@', 'setup-golang@']):
                                    if '@v1' in uses or '@v2' in uses:
                                        findings.append(Sprint1Finding(
                                            scanner="github_actions",
                                            rule_id="github_actions.old_action_version",
                                            rule_name="Old Action Version",
                                            category="misconfiguration",
                                            severity="low",
                                            file_path=str(file_path),
                                            line_number=0,
                                            evidence=uses,
                                            evidence_redacted=uses,
                                            repo=repo,
                                            commit_sha=commit_sha,
                                            metadata={'job': job_name, 'workflow_name': workflow.get('name', '')}
                                        ))

        except Exception as e:
            logger.error(f"Error scanning workflow {file_path}: {e}")

        return findings

    def scan_repo(self, repo_path: Path, repo: str = "", commit_sha: str = "") -> List[Sprint1Finding]:
        """Scan all GitHub Actions workflow files in a repository."""
        all_findings = []
        workflows_dir = repo_path / ".github" / "workflows"
        if workflows_dir.exists():
            for workflow_file in workflows_dir.glob("*.yml"):
                all_findings.extend(self.scan_workflow_file(workflow_file, repo, commit_sha))
            for workflow_file in workflows_dir.glob("*.yaml"):
                all_findings.extend(self.scan_workflow_file(workflow_file, repo, commit_sha))
        return all_findings

    def _redact_secrets(self, text: str) -> str:
        """Redact potential secrets in text."""
        # Redact common secret patterns
        text = re.sub(r'(?i)(api[_-]?key|secret|password|token)\s*[:=]\s*["\']?[a-zA-Z0-9_\-]{10,}["\']?', r'\1=***REDACTED***', text)
        text = re.sub(r'(?i)(aws_access_key_id|aws_secret_access_key)\s*[:=]\s*["\']?[A-Z0-9]{20,}["\']?', r'\1=***REDACTED***', text)
        text = re.sub(r'(ghp|github_pat)_[a-zA-Z0-9]{36,}', '***REDACTED***', text)
        return text


class TerraformScanner:
    """Scans Terraform/IaC files for security misconfigurations."""

    # Terraform security patterns
    MISCONFIG_PATTERNS = [
        # S3 bucket issues
        (r'resource\s+"aws_s3_bucket".*?acl\s*=\s*["\']public-read["\']', 's3_public_read', 'high', 'S3 bucket with public-read ACL'),
        (r'resource\s+"aws_s3_bucket".*?acl\s*=\s*["\']public-read-write["\']', 's3_public_read_write', 'critical', 'S3 bucket with public-read-write ACL'),
        (r'resource\s+"aws_s3_bucket".*?block_public_acls\s*=\s*false', 's3_block_public_acls_false', 'high', 'S3 bucket allows public ACLs'),
        
        # Security group issues
        (r'resource\s+"aws_security_group".*?cidr_blocks\s*=\s*\[\s*["\']0\.0\.0\.0/0["\']', 'sg_open_to_world', 'high', 'Security group open to world'),
        
        # IAM issues
        (r'resource\s+"aws_iam_policy".*?"Action"\s*:\s*\*', 'iam_wildcard_action', 'high', 'IAM policy with wildcard action'),
        (r'resource\s+"aws_iam_role".*?"Action"\s*:\s*"sts:AssumeRole".*?"Principal"\s*:\s*\*', 'iam_assume_role_any', 'critical', 'IAM role assumable by anyone'),
        
        # Encryption issues
        (r'resource\s+"aws_ebs_volume".*?encrypted\s*=\s*false', 'ebs_unencrypted', 'medium', 'Unencrypted EBS volume'),
        (r'resource\s+"aws_rds_instance".*?storage_encrypted\s*=\s*false', 'rds_unencrypted', 'high', 'Unencrypted RDS instance'),
        (r'resource\s+"aws_s3_bucket_server_side_encryption_configuration".*?rule.*?apply_server_side_encryption_by_default.*?sse_algorithm\s*=\s*["\']AES256["\']', 's3_no_encryption', 'medium', 'S3 bucket without encryption'),
        
        # Public resources
        (r'resource\s+"aws_db_instance".*?publicly_accessible\s*=\s*true', 'rds_public', 'high', 'RDS instance publicly accessible'),
        (r'resource\s+"aws_elasticache_cluster".*?engine\s*=\s*["\']redis["\'].*?auth_token\s*=', 'redis_auth_token', 'high', 'Redis auth token in plain text'),
        
        # GCP issues
        (r'resource\s+"google_storage_bucket".*?uniform_bucket_level_access\s*=\s*false', 'gcs_no_uniform_access', 'medium', 'GCS bucket without uniform bucket-level access'),
        (r'resource\s+"google_compute_firewall".*?source_ranges\s*=\s*\[\s*["\']0\.0\.0\.0/0["\']', 'gcp_firewall_open', 'high', 'GCP firewall rule open to world'),
        
        # Azure issues
        (r'resource\s+"azurerm_storage_account".*?public_network_access_enabled\s*=\s*true', 'azure_storage_public', 'high', 'Azure storage account public access enabled'),
    ]

    HARDCODED_SECRET_PATTERNS = [
        (r'(?i)(access_key|secret_key|password|connection_string)\s*=\s*["\'][^"\']{10,}["\']', 'hardcoded_secret', 'high'),
        (r'(?i)(client_secret|client_id)\s*=\s*["\'][^"\']{10,}["\']', 'oauth_credentials', 'high'),
    ]

    def __init__(self):
        self.findings: List[Sprint1Finding] = []

    def scan_terraform_file(self, file_path: Path, repo: str = "", commit_sha: str = "") -> List[Sprint1Finding]:
        """Scan a single Terraform file."""
        findings = []
        try:
            content = file_path.read_text(encoding='utf-8')
            lines = content.split('\n')

            # Check for misconfigurations
            for pattern, rule_id, severity, description in self.MISCONFIG_PATTERNS:
                matches = list(re.finditer(pattern, content, re.DOTALL | re.IGNORECASE))
                for match in matches:
                    line_num = content[:match.start()].count('\n') + 1
                    findings.append(Sprint1Finding(
                        scanner="terraform",
                        rule_id=f"terraform.{rule_id}",
                        rule_name=rule_id.replace('_', ' ').title(),
                        category="misconfiguration",
                        severity=severity,
                        file_path=str(file_path),
                        line_number=line_num,
                        evidence=match.group(0)[:200],
                        evidence_redacted=self._redact_secrets(match.group(0)[:200]),
                        repo=repo,
                        commit_sha=commit_sha,
                        metadata={'description': description}
                    ))

            # Check for hardcoded secrets
            for pattern, rule_id, severity in self.HARDCODED_SECRET_PATTERNS:
                for i, line in enumerate(lines, 1):
                    match = re.search(pattern, line)
                    if match:
                        findings.append(Sprint1Finding(
                            scanner="terraform",
                            rule_id=f"terraform.{rule_id}",
                            rule_name=rule_id.replace('_', ' ').title(),
                            category="secrets",
                            severity=severity,
                            file_path=str(file_path),
                            line_number=i,
                            evidence=match.group(0),
                            evidence_redacted=self._redact_secrets(match.group(0)),
                            repo=repo,
                            commit_sha=commit_sha,
                            metadata={}
                        ))

        except Exception as e:
            logger.error(f"Error scanning Terraform file {file_path}: {e}")

        return findings

    def scan_repo(self, repo_path: Path, repo: str = "", commit_sha: str = "") -> List[Sprint1Finding]:
        """Scan all Terraform files in a repository."""
        all_findings = []
        for tf_file in repo_path.rglob("*.tf"):
            all_findings.extend(self.scan_terraform_file(tf_file, repo, commit_sha))
        for tf_file in repo_path.rglob("*.tfvars"):
            all_findings.extend(self.scan_terraform_file(tf_file, repo, commit_sha))
        return all_findings

    def _redact_secrets(self, text: str) -> str:
        """Redact potential secrets in text."""
        text = re.sub(r'(?i)(access_key|secret_key|password|connection_string)\s*=\s*["\'][^"\']{10,}["\']', r'\1=***REDACTED***', text)
        text = re.sub(r'(?i)(client_secret|client_id)\s*=\s*["\'][^"\']{10,}["\']', r'\1=***REDACTED***', text)
        return text


class ContainerScanner:
    """Scans container configurations (Dockerfile, Kubernetes manifests)."""

    # Dockerfile security patterns
    DOCKERFILE_PATTERNS = [
        (r'^FROM\s+.*:latest\s*$', 'dockerfile_latest_tag', 'medium', 'Using latest tag is not reproducible'),
        (r'^USER\s+root\s*$', 'dockerfile_user_root', 'high', 'Running as root user'),
        (r'^USER\s+0\s*$', 'dockerfile_user_zero', 'high', 'Running as user 0 (root)'),
        (r'--privileged', 'dockerfile_privileged', 'high', 'Privileged mode enabled'),
        (r'--cap-add=ALL', 'dockerfile_cap_add_all', 'high', 'Adding all capabilities'),
        (r'EXPOSE\s+22\s*$', 'dockerfile_expose_ssh', 'medium', 'Exposing SSH port'),
        (r'ADD\s+http', 'dockerfile_add_http', 'medium', 'Using ADD with HTTP URL (use COPY instead)'),
    ]

    # Kubernetes security patterns
    K8S_PATTERNS = [
        (r'privileged:\s*true', 'k8s_privileged', 'critical', 'Privileged container'),
        (r'runAsUser:\s*0', 'k8s_run_as_root', 'high', 'Container runs as root'),
        (r'runAsNonRoot:\s*false', 'k8s_run_as_non_root_false', 'high', 'runAsNonRoot set to false'),
        (r'allowPrivilegeEscalation:\s*true', 'k8s_privilege_escalation', 'high', 'Privilege escalation allowed'),
        (r'hostNetwork:\s*true', 'k8s_host_network', 'high', 'Host network enabled'),
        (r'hostPID:\s*true', 'k8s_host_pid', 'high', 'Host PID namespace enabled'),
        (r'hostIPC:\s*true', 'k8s_host_ipc', 'high', 'Host IPC namespace enabled'),
        (r'capabilities:.*?ALL', 'k8s_capabilities_all', 'high', 'All capabilities granted'),
        (r'readOnlyRootFilesystem:\s*false', 'k8s_root_fs_writable', 'medium', 'Root filesystem writable'),
    ]

    HARDCODED_SECRET_PATTERNS = [
        (r'(?i)(password|secret|token|key)\s*[:=]\s*["\']?[a-zA-Z0-9_\-]{10,}["\']?', 'hardcoded_secret', 'high'),
    ]

    def __init__(self):
        self.findings: List[Sprint1Finding] = []

    def scan_dockerfile(self, file_path: Path, repo: str = "", commit_sha: str = "") -> List[Sprint1Finding]:
        """Scan a Dockerfile for security issues."""
        findings = []
        try:
            content = file_path.read_text(encoding='utf-8')
            lines = content.split('\n')

            for pattern, rule_id, severity, description in self.DOCKERFILE_PATTERNS:
                for i, line in enumerate(lines, 1):
                    if re.search(pattern, line, re.IGNORECASE):
                        findings.append(Sprint1Finding(
                            scanner="dockerfile",
                            rule_id=f"dockerfile.{rule_id}",
                            rule_name=rule_id.replace('_', ' ').title(),
                            category="misconfiguration",
                            severity=severity,
                            file_path=str(file_path),
                            line_number=i,
                            evidence=line.strip(),
                            evidence_redacted=self._redact_secrets(line.strip()),
                            repo=repo,
                            commit_sha=commit_sha,
                            metadata={'description': description}
                        ))

            # Check for hardcoded secrets
            for pattern, rule_id, severity in self.HARDCODED_SECRET_PATTERNS:
                for i, line in enumerate(lines, 1):
                    match = re.search(pattern, line)
                    if match:
                        findings.append(Sprint1Finding(
                            scanner="dockerfile",
                            rule_id=f"dockerfile.{rule_id}",
                            rule_name=rule_id.replace('_', ' ').title(),
                            category="secrets",
                            severity=severity,
                            file_path=str(file_path),
                            line_number=i,
                            evidence=match.group(0),
                            evidence_redacted=self._redact_secrets(match.group(0)),
                            repo=repo,
                            commit_sha=commit_sha,
                            metadata={}
                        ))

        except Exception as e:
            logger.error(f"Error scanning Dockerfile {file_path}: {e}")

        return findings

    def scan_kubernetes_file(self, file_path: Path, repo: str = "", commit_sha: str = "") -> List[Sprint1Finding]:
        """Scan a Kubernetes manifest file."""
        findings = []
        try:
            content = file_path.read_text(encoding='utf-8')
            
            # Try to parse as YAML
            try:
                docs = list(yaml.safe_load_all(content))
            except yaml.YAMLError:
                docs = []

            for pattern, rule_id, severity, description in self.K8S_PATTERNS:
                matches = list(re.finditer(pattern, content, re.IGNORECASE | re.DOTALL))
                for match in matches:
                    line_num = content[:match.start()].count('\n') + 1
                    findings.append(Sprint1Finding(
                        scanner="kubernetes",
                        rule_id=f"kubernetes.{rule_id}",
                        rule_name=rule_id.replace('_', ' ').title(),
                        category="misconfiguration",
                        severity=severity,
                        file_path=str(file_path),
                        line_number=line_num,
                        evidence=match.group(0)[:200],
                        evidence_redacted=self._redact_secrets(match.group(0)[:200]),
                        repo=repo,
                        commit_sha=commit_sha,
                        metadata={'description': description}
                    ))

            # Check for hardcoded secrets
            for pattern, rule_id, severity in self.HARDCODED_SECRET_PATTERNS:
                matches = list(re.finditer(pattern, content, re.IGNORECASE))
                for match in matches:
                    line_num = content[:match.start()].count('\n') + 1
                    findings.append(Sprint1Finding(
                        scanner="kubernetes",
                        rule_id=f"kubernetes.{rule_id}",
                        rule_name=rule_id.replace('_', ' ').title(),
                        category="secrets",
                        severity=severity,
                        file_path=str(file_path),
                        line_number=line_num,
                        evidence=match.group(0),
                        evidence_redacted=self._redact_secrets(match.group(0)),
                        repo=repo,
                        commit_sha=commit_sha,
                        metadata={}
                    ))

        except Exception as e:
            logger.error(f"Error scanning Kubernetes file {file_path}: {e}")

        return findings

    def scan_repo(self, repo_path: Path, repo: str = "", commit_sha: str = "") -> List[Sprint1Finding]:
        """Scan all container files in a repository."""
        all_findings = []
        
        # Scan Dockerfiles
        for dockerfile in repo_path.rglob("Dockerfile*"):
            all_findings.extend(self.scan_dockerfile(dockerfile, repo, commit_sha))
        for dockerfile in repo_path.rglob("*.dockerfile"):
            all_findings.extend(self.scan_dockerfile(dockerfile, repo, commit_sha))
        
        # Scan Kubernetes manifests
        for k8s_file in repo_path.rglob("*.yaml"):
            if any(keyword in str(k8s_file).lower() for keyword in ['k8s', 'kubernetes', 'manifest', 'deployment', 'service', 'pod', 'configmap', 'secret']):
                all_findings.extend(self.scan_kubernetes_file(k8s_file, repo, commit_sha))
        for k8s_file in repo_path.rglob("*.yml"):
            if any(keyword in str(k8s_file).lower() for keyword in ['k8s', 'kubernetes', 'manifest', 'deployment', 'service', 'pod', 'configmap', 'secret']):
                all_findings.extend(self.scan_kubernetes_file(k8s_file, repo, commit_sha))
        
        return all_findings

    def _redact_secrets(self, text: str) -> str:
        """Redact potential secrets in text."""
        text = re.sub(r'(?i)(password|secret|token|key)\s*[:=]\s*["\']?[a-zA-Z0-9_\-]{10,}["\']?', r'\1=***REDACTED***', text)
        return text


class Sprint1Orchestrator:
    """Orchestrates all Sprint 1 scanners."""

    def __init__(self, config: Dict[str, Any] = None):
        self.config = config or {}
        self.github_actions_scanner = GitHubActionsScanner()
        self.terraform_scanner = TerraformScanner()
        self.container_scanner = ContainerScanner()

    def scan_repo(self, repo_path: str, repo: str = "", commit_sha: str = "") -> List[Sprint1Finding]:
        """Run all Sprint 1 scanners on a repository."""
        repo_path = Path(repo_path)
        all_findings = []

        # GitHub Actions scanning
        if self.config.get("github_actions", {}).get("enabled", True):
            logger.info("Scanning GitHub Actions workflows...")
            all_findings.extend(self.github_actions_scanner.scan_repo(repo_path, repo, commit_sha))

        # Terraform/IaC scanning
        if self.config.get("terraform", {}).get("enabled", True):
            logger.info("Scanning Terraform/IaC files...")
            all_findings.extend(self.terraform_scanner.scan_repo(repo_path, repo, commit_sha))

        # Container scanning
        if self.config.get("container", {}).get("enabled", True):
            logger.info("Scanning container files...")
            all_findings.extend(self.container_scanner.scan_repo(repo_path, repo, commit_sha))

        logger.info(f"Sprint 1 scan complete: {len(all_findings)} findings")
        return all_findings


def create_sprint1_orchestrator(config: Dict[str, Any] = None) -> Sprint1Orchestrator:
    """Factory function to create Sprint 1 orchestrator."""
    return Sprint1Orchestrator(config)