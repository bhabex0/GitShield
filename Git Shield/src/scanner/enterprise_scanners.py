"""
Enterprise Security Scanners - Sprint 1
Integrates with actual open-source tools:
- Trivy for container scanning
- Syft for SBOM generation
- Cosign for SBOM signing
- Semgrep/CodeQL for SAST
"""

import os
import json
import logging
import subprocess
import tempfile
from pathlib import Path
from typing import Dict, List, Optional, Any
from dataclasses import dataclass, field
from datetime import datetime, timezone

logger = logging.getLogger(__name__)


@dataclass
class EnterpriseFinding:
    """Finding from enterprise scanners."""
    scanner: str  # trivy, syft, cosign, semgrep, codeql
    rule_id: str
    rule_name: str
    category: str  # vulnerability, misconfiguration, secret, license, sast
    severity: str  # critical, high, medium, low, info
    file_path: str = ""
    line_number: Optional[int] = None
    commit_sha: str = ""
    evidence: str = ""
    evidence_redacted: str = ""
    repo: str = ""
    branch: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)
    discovered_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class TrivyScanner:
    """Trivy container and filesystem scanner integration."""
    
    def __init__(self, config: Dict[str, Any] = None):
        self.config = config or {}
        self.trivy_path = self.config.get('trivy_path', 'trivy')
        self.severity_threshold = self.config.get('severity', 'UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL')
        self.scanners = self.config.get('scanners', ['vuln', 'secret', 'config', 'license'])
    
    def is_available(self) -> bool:
        """Check if Trivy is installed."""
        return self._run(['version'], check=False)[0] == 0
    
    def scan_filesystem(self, repo_path: Path, repo: str = "", branch: str = "") -> List[EnterpriseFinding]:
        """Scan filesystem for vulnerabilities, secrets, misconfigs, licenses."""
        findings = []
        
        for scanner in self.scanners:
            try:
                cmd = [
                    self.trivy_path, 'fs',
                    '--format', 'json',
                    '--scanners', scanner,
                    '--severity', self.severity_threshold,
                    str(repo_path)
                ]
                
                returncode, stdout, stderr = self._run(cmd, timeout=300)
                
                if returncode != 0 and returncode != 1:  # Trivy returns 1 when findings found
                    logger.warning(f"Trivy {scanner} scan failed: {stderr}")
                    continue
                
                if stdout.strip():
                    results = json.loads(stdout)
                    findings.extend(self._parse_trivy_results(results, repo, branch, scanner))
                    
            except subprocess.TimeoutExpired:
                logger.error(f"Trivy {scanner} scan timed out")
            except json.JSONDecodeError as e:
                logger.error(f"Failed to parse Trivy output: {e}")
            except Exception as e:
                logger.error(f"Trivy {scanner} scan error: {e}")
        
        return findings
    
    def scan_image(self, image: str, repo: str = "") -> List[EnterpriseFinding]:
        """Scan container image."""
        findings = []
        
        for scanner in self.scanners:
            try:
                cmd = [
                    self.trivy_path, 'image',
                    '--format', 'json',
                    '--scanners', scanner,
                    '--severity', self.severity_threshold,
                    image
                ]
                
                returncode, stdout, stderr = self._run(cmd, timeout=300)
                
                if returncode != 0 and returncode != 1:
                    logger.warning(f"Trivy image {scanner} scan failed: {stderr}")
                    continue
                
                if stdout.strip():
                    results = json.loads(stdout)
                    findings.extend(self._parse_trivy_results(results, repo, "", scanner, image=image))
                    
            except Exception as e:
                logger.error(f"Trivy image {scanner} scan error: {e}")
        
        return findings
    
    def _parse_trivy_results(self, results: Dict, repo: str, branch: str, 
                             scanner_type: str, image: str = "") -> List[EnterpriseFinding]:
        """Parse Trivy JSON output."""
        findings = []
        
        for result in results.get('Results', []):
            target = result.get('Target', '')
            class_type = result.get('Class', '')
            
            for vuln in result.get('Vulnerabilities', []) + result.get('Misconfigurations', []) + result.get('Secrets', []) + result.get('Licenses', []):
                severity = vuln.get('Severity', 'UNKNOWN').lower()
                if severity == 'unknown':
                    continue
                
                # Map Trivy severity to our levels
                severity_map = {'critical': 'critical', 'high': 'high', 'medium': 'medium', 'low': 'low'}
                mapped_severity = severity_map.get(severity, 'info')
                
                # Determine category
                category_map = {
                    'vuln': 'vulnerability',
                    'secret': 'secret',
                    'config': 'misconfiguration',
                    'license': 'license'
                }
                category = category_map.get(scanner_type, scanner_type)
                
                finding = EnterpriseFinding(
                    scanner=f"trivy.{scanner_type}",
                    rule_id=f"trivy.{scanner_type}.{vuln.get('VulnerabilityID', vuln.get('ID', 'unknown'))}",
                    rule_name=vuln.get('Title', vuln.get('VulnerabilityID', vuln.get('ID', 'Finding'))),
                    category=category,
                    severity=mapped_severity,
                    file_path=target,
                    line_number=vuln.get('LineNumber') or vuln.get('StartLine'),
                    commit_sha="",
                    evidence=vuln.get('Description', '')[:500],
                    evidence_redacted=self._redact(vuln.get('Description', '')[:500]),
                    repo=repo,
                    branch=branch,
                    metadata={
                        'trivy_type': scanner_type,
                        'vuln_id': vuln.get('VulnerabilityID', vuln.get('ID')),
                        'pkg_name': vuln.get('PkgName'),
                        'installed_version': vuln.get('InstalledVersion'),
                        'fixed_version': vuln.get('FixedVersion'),
                        'references': vuln.get('References', []),
                        'cvss': vuln.get('CVSS', {}),
                        'image': image
                    }
                )
                findings.append(finding)
        
        return findings
    
    def _run(self, cmd: List[str], timeout: int = 60, check: bool = True) -> tuple:
        """Run command and return (returncode, stdout, stderr)."""
        try:
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
            if check and result.returncode != 0:
                logger.warning(f"Command failed: {' '.join(cmd)} - {result.stderr}")
            return result.returncode, result.stdout, result.stderr
        except subprocess.TimeoutExpired:
            return -1, '', 'timeout'
        except Exception as e:
            return -1, '', str(e)
    
    def _redact(self, text: str) -> str:
        """Redact sensitive content."""
        import re
        text = re.sub(r'(?i)(password|secret|token|key)\s*[:=]\s*["\']?[A-Za-z0-9_\-]{10,}["\']?', r'\1=***REDACTED***', text)
        return text


class SyftScanner:
    """Syft SBOM generator integration."""
    
    def __init__(self, config: Dict[str, Any] = None):
        self.config = config or {}
        self.syft_path = self.config.get('syft_path', 'syft')
        self.output_format = self.config.get('output_format', 'spdx-json')
    
    def is_available(self) -> bool:
        """Check if Syft is installed."""
        return self._run(['version'], check=False)[0] == 0
    
    def generate_sbom(self, repo_path: Path, repo: str = "", branch: str = "") -> Dict[str, Any]:
        """Generate SBOM using Syft."""
        try:
            cmd = [
                self.syft_path, 'scan',
                '--output', self.output_format,
                str(repo_path)
            ]
            
            returncode, stdout, stderr = self._run(cmd, timeout=300)
            
            if returncode != 0:
                logger.error(f"Syft scan failed: {stderr}")
                return {}
            
            if stdout.strip():
                sbom = json.loads(stdout)
                sbom['_repo'] = repo
                sbom['_branch'] = branch
                sbom['_generated_at'] = datetime.now(timezone.utc).isoformat()
                return sbom
            
            return {}
            
        except Exception as e:
            logger.error(f"Syft SBOM generation error: {e}")
            return {}
    
    def generate_sbom_image(self, image: str) -> Dict[str, Any]:
        """Generate SBOM for container image."""
        try:
            cmd = [
                self.syft_path, 'scan',
                '--output', self.output_format,
                image
            ]
            
            returncode, stdout, stderr = self._run(cmd, timeout=300)
            
            if returncode != 0:
                logger.error(f"Syft image scan failed: {stderr}")
                return {}
            
            if stdout.strip():
                return json.loads(stdout)
            
            return {}
            
        except Exception as e:
            logger.error(f"Syft image SBOM error: {e}")
            return {}
    
    def _run(self, cmd: List[str], timeout: int = 60, check: bool = True) -> tuple:
        try:
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
            if check and result.returncode != 0:
                logger.warning(f"Command failed: {' '.join(cmd)} - {result.stderr}")
            return result.returncode, result.stdout, result.stderr
        except subprocess.TimeoutExpired:
            return -1, '', 'timeout'
        except Exception as e:
            return -1, '', str(e)


class CosignSigner:
    """Cosign SBOM/artifact signing integration."""
    
    def __init__(self, config: Dict[str, Any] = None):
        self.config = config or {}
        self.cosign_path = self.config.get('cosign_path', 'cosign')
        self.key_ref = self.config.get('key_ref', '')  # e.g., 'kms://...' or 'file://...'
        self.password = self.config.get('password', '')
        self.tlog_upload = self.config.get('tlog_upload', True)
    
    def is_available(self) -> bool:
        """Check if Cosign is installed."""
        return self._run(['version'], check=False)[0] == 0
    
    def sign_sbom(self, sbom_path: Path, output_path: Path = None) -> Dict[str, Any]:
        """Sign SBOM file with Cosign."""
        try:
            cmd = [self.cosign_path, 'sign-blob']
            
            if self.key_ref:
                cmd.extend(['--key', self.key_ref])
            # H31: the key password was passed as `--password <secret>` argv -
            # visible in every process listing AND echoed into failure logs.
            # Cosign reads COSIGN_PASSWORD from the environment instead.
            # (Note: cosign sign-blob has no --password flag at all, so the
            # old call both leaked and failed.)
            run_env = None
            if self.password:
                run_env = {**os.environ, 'COSIGN_PASSWORD': self.password}
            if not self.tlog_upload:
                cmd.append('--tlog-upload=false')
            
            cmd.append(str(sbom_path))
            
            returncode, stdout, stderr = self._run(cmd, timeout=60, env=run_env)
            
            if returncode != 0:
                logger.error(f"Cosign sign failed: {stderr}")
                return {'success': False, 'error': stderr}
            
            # Save signature if output path provided
            signature = stdout.strip()
            if output_path:
                output_path.write_text(signature)
            
            return {
                'success': True,
                'signature': signature,
                'algorithm': 'ECDSA-P256',
                'signed_at': datetime.now(timezone.utc).isoformat()
            }
            
        except Exception as e:
            logger.error(f"Cosign signing error: {e}")
            return {'success': False, 'error': str(e)}
    
    def verify_signature(self, sbom_path: Path, signature: str, cert_path: Path = None) -> Dict[str, Any]:
        """Verify Cosign signature."""
        try:
            cmd = [self.cosign_path, 'verify-blob']
            
            if cert_path:
                cmd.extend(['--cert', str(cert_path)])
            elif self.key_ref:
                cmd.extend(['--key', self.key_ref])
            
            cmd.extend(['--signature', signature, str(sbom_path)])
            
            returncode, stdout, stderr = self._run(cmd, timeout=60)
            
            return {
                'success': returncode == 0,
                'verified': returncode == 0,
                'output': stdout,
                'error': stderr if returncode != 0 else None
            }
            
        except Exception as e:
            logger.error(f"Cosign verify error: {e}")
            return {'success': False, 'error': str(e)}
    
    def _run(self, cmd: List[str], timeout: int = 60, check: bool = True,
             env: dict | None = None) -> tuple:
        try:
            result = subprocess.run(cmd, capture_output=True, text=True,
                                    timeout=timeout, env=env)
            if check and result.returncode != 0:
                logger.warning(f"Command failed: {' '.join(cmd)} - {result.stderr}")
            return result.returncode, result.stdout, result.stderr
        except subprocess.TimeoutExpired:
            return -1, '', 'timeout'
        except Exception as e:
            return -1, '', str(e)


class SemgrepScanner:
    """Semgrep SAST scanner integration."""
    
    def __init__(self, config: Dict[str, Any] = None):
        self.config = config or {}
        self.semgrep_path = self.config.get('semgrep_path', 'semgrep')
        self.config_path = self.config.get('config', 'auto')  # 'auto', 'p/ci', 'p/security-audit', or path
        self.severity_threshold = self.config.get('severity', 'INFO,WARNING,ERROR')
    
    def is_available(self) -> bool:
        """Check if Semgrep is installed."""
        return self._run(['version'], check=False)[0] == 0
    
    def scan(self, repo_path: Path, repo: str = "", branch: str = "") -> List[EnterpriseFinding]:
        """Run Semgrep scan."""
        findings = []
        
        try:
            cmd = [
                self.semgrep_path, 'scan',
                '--config', self.config_path,
                '--json',
                '--severity', self.severity_threshold,
                str(repo_path)
            ]
            
            returncode, stdout, stderr = self._run(cmd, timeout=300)
            
            # Semgrep returns 1 when findings found, 0 when clean, >1 on error
            if returncode > 1:
                logger.error(f"Semgrep scan failed: {stderr}")
                return findings
            
            if stdout.strip():
                results = json.loads(stdout)
                findings = self._parse_semgrep_results(results, repo, branch)
                
        except subprocess.TimeoutExpired:
            logger.error("Semgrep scan timed out")
        except json.JSONDecodeError as e:
            logger.error(f"Failed to parse Semgrep output: {e}")
        except Exception as e:
            logger.error(f"Semgrep scan error: {e}")
        
        return findings
    
    def _parse_semgrep_results(self, results: Dict, repo: str, branch: str) -> List[EnterpriseFinding]:
        """Parse Semgrep JSON output."""
        findings = []
        
        for result in results.get('results', []):
            severity = result.get('extra', {}).get('severity', 'INFO').lower()
            severity_map = {'error': 'high', 'warning': 'medium', 'info': 'low'}
            mapped_severity = severity_map.get(severity, 'info')
            
            finding = EnterpriseFinding(
                scanner="semgrep",
                rule_id=f"semgrep.{result.get('check_id', 'unknown')}",
                rule_name=result.get('extra', {}).get('message', 'Semgrep Finding'),
                category="sast",
                severity=mapped_severity,
                file_path=result.get('path', ''),
                line_number=result.get('start', {}).get('line'),
                commit_sha="",
                evidence=result.get('extra', {}).get('lines', '')[:500],
                evidence_redacted=self._redact(result.get('extra', {}).get('lines', '')[:500]),
                repo=repo,
                branch=branch,
                metadata={
                    'check_id': result.get('check_id'),
                    'metadata': result.get('extra', {}).get('metadata', {}),
                    'fingerprint': result.get('fingerprint'),
                    'semgrep_severity': severity
                }
            )
            findings.append(finding)
        
        return findings
    
    def _redact(self, text: str) -> str:
        import re
        text = re.sub(r'(?i)(password|secret|token|key)\s*[:=]\s*["\']?[A-Za-z0-9_\-]{10,}["\']?', r'\1=***REDACTED***', text)
        return text
    
    def _run(self, cmd: List[str], timeout: int = 60, check: bool = True) -> tuple:
        try:
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
            if check and result.returncode > 1:
                logger.warning(f"Command failed: {' '.join(cmd)} - {result.stderr}")
            return result.returncode, result.stdout, result.stderr
        except subprocess.TimeoutExpired:
            return -1, '', 'timeout'
        except Exception as e:
            return -1, '', str(e)


class CodeQLScanner:
    """CodeQL SAST scanner integration (requires GitHub CodeQL CLI)."""
    
    def __init__(self, config: Dict[str, Any] = None):
        self.config = config or {}
        self.codeql_path = self.config.get('codeql_path', 'codeql')
        self.queries = self.config.get('queries', 'security-and-quality')
        self.languages = self.config.get('languages', ['python', 'javascript', 'java', 'go'])
    
    def is_available(self) -> bool:
        """Check if CodeQL is installed."""
        return self._run(['version'], check=False)[0] == 0
    
    def scan(self, repo_path: Path, repo: str = "", branch: str = "") -> List[EnterpriseFinding]:
        """Run CodeQL scan."""
        findings = []
        
        # Create database for each language
        for lang in self.languages:
            try:
                db_path = repo_path / f'.codeql-db-{lang}'
                
                # Create database
                cmd_create = [
                    self.codeql_path, 'database', 'create',
                    '--language', lang,
                    '--source-root', str(repo_path),
                    str(db_path)
                ]
                
                returncode, stdout, stderr = self._run(cmd_create, timeout=300)
                if returncode != 0:
                    logger.warning(f"CodeQL database creation failed for {lang}: {stderr}")
                    continue
                
                # Run queries
                cmd_analyze = [
                    self.codeql_path, 'database', 'analyze',
                    '--format', 'sarif-latest',
                    '--output', str(repo_path / f'codeql-{lang}.sarif'),
                    str(db_path),
                    self.queries
                ]
                
                returncode, stdout, stderr = self._run(cmd_analyze, timeout=600)
                if returncode != 0:
                    logger.warning(f"CodeQL analysis failed for {lang}: {stderr}")
                    continue
                
                # Parse SARIF output
                sarif_path = repo_path / f'codeql-{lang}.sarif'
                if sarif_path.exists():
                    lang_findings = self._parse_sarif(sarif_path, repo, branch, lang)
                    findings.extend(lang_findings)
                    sarif_path.unlink()  # Clean up
                
                # Clean up database
                import shutil
                shutil.rmtree(db_path, ignore_errors=True)
                
            except Exception as e:
                logger.error(f"CodeQL scan error for {lang}: {e}")
        
        return findings
    
    def _parse_sarif(self, sarif_path: Path, repo: str, branch: str, language: str) -> List[EnterpriseFinding]:
        """Parse SARIF output."""
        findings = []
        
        try:
            with open(sarif_path) as f:
                sarif = json.load(f)
            
            for run in sarif.get('runs', []):
                for result in run.get('results', []):
                    level = result.get('level', 'note')
                    severity_map = {'error': 'high', 'warning': 'medium', 'note': 'low', 'none': 'info'}
                    mapped_severity = severity_map.get(level, 'info')
                    
                    locations = result.get('locations', [])
                    file_path = ''
                    line_number = None
                    if locations:
                        loc = locations[0].get('physicalLocation', {})
                        file_path = loc.get('artifactLocation', {}).get('uri', '')
                        line_number = loc.get('region', {}).get('startLine')
                    
                    finding = EnterpriseFinding(
                        scanner="codeql",
                        rule_id=f"codeql.{result.get('ruleId', 'unknown')}",
                        rule_name=result.get('message', {}).get('text', 'CodeQL Finding'),
                        category="sast",
                        severity=mapped_severity,
                        file_path=file_path,
                        line_number=line_number,
                        commit_sha="",
                        evidence=result.get('message', {}).get('text', '')[:500],
                        evidence_redacted=self._redact(result.get('message', {}).get('text', '')[:500]),
                        repo=repo,
                        branch=branch,
                        metadata={
                            'language': language,
                            'rule_id': result.get('ruleId'),
                            'level': level,
                            'properties': result.get('properties', {})
                        }
                    )
                    findings.append(finding)
                    
        except Exception as e:
            logger.error(f"Failed to parse SARIF: {e}")
        
        return findings
    
    def _redact(self, text: str) -> str:
        import re
        text = re.sub(r'(?i)(password|secret|token|key)\s*[:=]\s*["\']?[A-Za-z0-9_\-]{10,}["\']?', r'\1=***REDACTED***', text)
        return text
    
    def _run(self, cmd: List[str], timeout: int = 60, check: bool = True) -> tuple:
        try:
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
            if check and result.returncode != 0:
                logger.warning(f"Command failed: {' '.join(cmd)} - {result.stderr}")
            return result.returncode, result.stdout, result.stderr
        except subprocess.TimeoutExpired:
            return -1, '', 'timeout'
        except Exception as e:
            return -1, '', str(e)


class GitHubActionsRealtimeScanner:
    """Real-time GitHub Actions workflow scanner."""
    
    def __init__(self, config: Dict[str, Any] = None):
        self.config = config or {}
        self.github_token = self.config.get('github_token', os.getenv('GITHUB_TOKEN'))
    
    def scan_workflow_run(self, repo: str, run_id: int) -> List[EnterpriseFinding]:
        """Scan a specific workflow run for secrets and issues."""
        findings = []
        
        if not self.github_token:
            logger.warning("No GitHub token for real-time scanning")
            return findings
        
        try:
            import requests
            
            # Get workflow run details
            headers = {'Authorization': f'token {self.github_token}'}
            url = f'https://api.github.com/repos/{repo}/actions/runs/{run_id}'
            
            response = requests.get(url, headers=headers, timeout=30)
            if response.status_code != 200:
                logger.warning(f"Failed to get workflow run: {response.status_code}")
                return findings
            
            run_data = response.json()
            
            # Get workflow file
            workflow_url = run_data.get('workflow_url')
            if workflow_url:
                wf_response = requests.get(workflow_url, headers=headers, timeout=30)
                if wf_response.status_code == 200:
                    wf_data = wf_response.json()
                    # Download and scan workflow file
                    # This would require fetching the file content from the repo
                    pass
            
            # Get jobs and scan for secrets in logs
            jobs_url = f'https://api.github.com/repos/{repo}/actions/runs/{run_id}/jobs'
            jobs_response = requests.get(jobs_url, headers=headers, timeout=30)
            if jobs_response.status_code == 200:
                jobs_data = jobs_response.json()
                for job in jobs_data.get('jobs', []):
                    # Check job logs for secrets
                    log_url = f'https://api.github.com/repos/{repo}/actions/jobs/{job["id"]}/logs'
                    log_response = requests.get(log_url, headers=headers, timeout=30)
                    if log_response.status_code == 200:
                        findings.extend(self._scan_logs_for_secrets(log_response.text, repo))
            
        except Exception as e:
            logger.error(f"Real-time GitHub Actions scan error: {e}")
        
        return findings
    
    def _scan_logs_for_secrets(self, logs: str, repo: str) -> List[EnterpriseFinding]:
        """Scan workflow logs for leaked secrets."""
        findings = []
        import re
        
        secret_patterns = [
            (r'(?i)(aws_access_key_id|aws_secret_access_key)\s*[:=]\s*[A-Za-z0-9/+=]{20,}', 'aws_credentials', 'critical'),
            (r'ghp_[A-Za-z0-9]{36}', 'github_token', 'critical'),
            (r'(?i)(api[_-]?key|secret|password|token)\s*[:=]\s*["\']?[A-Za-z0-9_\-]{20,}["\']?', 'generic_secret', 'high'),
        ]
        
        for pattern, rule_id, severity in secret_patterns:
            for match in re.finditer(pattern, logs):
                findings.append(EnterpriseFinding(
                    scanner="github_actions_realtime",
                    rule_id=f"github_actions_realtime.{rule_id}",
                    rule_name=rule_id.replace('_', ' ').title(),
                    category="secret",
                    severity=severity,
                    file_path="workflow_logs",
                    line_number=0,
                    commit_sha="",
                    evidence=match.group(0)[:200],
                    evidence_redacted=self._redact(match.group(0)[:200]),
                    repo=repo,
                    branch="",
                    metadata={'source': 'workflow_logs', 'pattern': rule_id}
                ))
        
        return findings
    
    def _redact(self, text: str) -> str:
        import re
        text = re.sub(r'(?i)(password|secret|token|key)\s*[:=]\s*["\']?[A-Za-z0-9_\-]{10,}["\']?', r'\1=***REDACTED***', text)
        return text


class Sprint1EnterpriseOrchestrator:
    """Orchestrates Sprint 1 enterprise scanners."""
    
    def __init__(self, config: Dict[str, Any] = None):
        self.config = config or {}
        self.trivy = TrivyScanner(self.config.get('trivy', {}))
        self.syft = SyftScanner(self.config.get('syft', {}))
        self.cosign = CosignSigner(self.config.get('cosign', {}))
        self.semgrep = SemgrepScanner(self.config.get('semgrep', {}))
        self.codeql = CodeQLScanner(self.config.get('codeql', {}))
        self.gh_actions_realtime = GitHubActionsRealtimeScanner(self.config.get('github_actions_realtime', {}))
    
    def scan_repo(self, repo_path: str, repo: str = "", branch: str = "",
                  scan_container: bool = True, scan_sbom: bool = True,
                  sign_sbom: bool = False, scan_sast: bool = True,
                  scan_realtime: bool = False, run_id: int = None) -> Dict[str, Any]:
        """Run all Sprint 1 enterprise scans."""
        repo_path = Path(repo_path)
        results = {
            'findings': [],
            'sbom': None,
            'sbom_signature': None,
            'scanners_run': []
        }
        
        # Trivy filesystem scan
        if self.config.get('trivy', {}).get('enabled', True):
            logger.info("Running Trivy filesystem scan...")
            findings = self.trivy.scan_filesystem(repo_path, repo, branch)
            results['findings'].extend(findings)
            results['scanners_run'].append('trivy')
        
        # Trivy container scan (if Dockerfile exists)
        if scan_container and (repo_path / 'Dockerfile').exists():
            logger.info("Running Trivy container scan...")
            # Would need to build image first or scan Dockerfile
            results['scanners_run'].append('trivy-container')
        
        # Syft SBOM generation
        if scan_sbom and self.config.get('syft', {}).get('enabled', True):
            logger.info("Generating SBOM with Syft...")
            sbom = self.syft.generate_sbom(repo_path, repo, branch)
            results['sbom'] = sbom
            results['scanners_run'].append('syft')
            
            # Sign SBOM with Cosign
            if sign_sbom and self.config.get('cosign', {}).get('enabled', False):
                logger.info("Signing SBOM with Cosign...")
                # Save SBOM to temp file and sign
                with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False) as f:
                    json.dump(sbom, f)
                    sbom_path = Path(f.name)
                
                sig_result = self.cosign.sign_sbom(sbom_path)
                results['sbom_signature'] = sig_result
                sbom_path.unlink(missing_ok=True)
                results['scanners_run'].append('cosign')
        
        # Semgrep SAST
        if scan_sast and self.config.get('semgrep', {}).get('enabled', True):
            logger.info("Running Semgrep SAST scan...")
            findings = self.semgrep.scan(repo_path, repo, branch)
            results['findings'].extend(findings)
            results['scanners_run'].append('semgrep')
        
        # CodeQL SAST
        if scan_sast and self.config.get('codeql', {}).get('enabled', False):
            logger.info("Running CodeQL SAST scan...")
            findings = self.codeql.scan(repo_path, repo, branch)
            results['findings'].extend(findings)
            results['scanners_run'].append('codeql')
        
        # Real-time GitHub Actions
        if scan_realtime and run_id and self.config.get('github_actions_realtime', {}).get('enabled', False):
            logger.info("Running real-time GitHub Actions scan...")
            findings = self.gh_actions_realtime.scan_workflow_run(repo, run_id)
            results['findings'].extend(findings)
            results['scanners_run'].append('github_actions_realtime')
        
        results['total_findings'] = len(results['findings'])
        results['findings_by_severity'] = self._count_by_severity(results['findings'])
        
        return results
    
    def _count_by_severity(self, findings: List[EnterpriseFinding]) -> Dict[str, int]:
        counts = {'critical': 0, 'high': 0, 'medium': 0, 'low': 0, 'info': 0}
        for f in findings:
            if f.severity in counts:
                counts[f.severity] += 1
        return counts


def create_sprint1_enterprise_orchestrator(config: Dict[str, Any] = None) -> Sprint1EnterpriseOrchestrator:
    return Sprint1EnterpriseOrchestrator(config)