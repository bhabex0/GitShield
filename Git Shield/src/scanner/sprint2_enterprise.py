"""
Sprint 2: Policy & Automation - Enterprise Integrations
- OPA/Rego Policy Engine
- GitOps (ArgoCD) sync
- API versioning
- Report scheduling
"""

import os
import json
import logging
import sqlite3
import subprocess
import threading
import time
from pathlib import Path
from typing import Dict, List, Optional, Any
from dataclasses import dataclass, field
from datetime import datetime, timezone, timedelta
from abc import ABC, abstractmethod

try:
    from croniter import croniter  # type: ignore
    CRONITER_AVAILABLE = True
except ImportError:  # pragma: no cover - exercised when optional dep absent
    CRONITER_AVAILABLE = False

    class _FallbackCroniter:
        """Minimal 5-field cron parser used when the optional ``croniter``
        package is not installed. Supports ``*``, lists, ranges and ``/step``
        for minute, hour, day-of-month, month and day-of-week.
        """

        FIELDS = (
            (0, 59),   # minute
            (0, 23),   # hour
            (1, 31),   # day of month
            (1, 12),   # month
            (0, 6),    # day of week (Sunday=0)
        )

        def __init__(self, expression: str, start_time: Optional[datetime] = None):
            parts = expression.split()
            if len(parts) != 5:
                raise ValueError("cron expression must have 5 fields")
            self.expanded = [
                self._expand(part, lo, hi)
                for part, (lo, hi) in zip(parts, self.FIELDS)
            ]
            self.start_time = start_time or datetime.now(timezone.utc)
            if self.start_time.tzinfo is None:
                self.start_time = self.start_time.replace(tzinfo=timezone.utc)

        @staticmethod
        def _expand(part: str, lo: int, hi: int) -> set:
            values: set = set()
            for token in part.split(","):
                token = token.strip()
                if not token:
                    raise ValueError(f"empty cron field token in '{part}'")
                step = 1
                if "/" in token:
                    token, step_s = token.split("/", 1)
                    step = int(step_s)
                    if step <= 0:
                        raise ValueError("cron step must be positive")
                if token == "*":
                    start, end = lo, hi
                elif "-" in token:
                    start_s, end_s = token.split("-", 1)
                    start, end = int(start_s), int(end_s)
                else:
                    start = end = int(token)
                    if "/" in part:
                        end = hi
                if start < lo or end > hi or start > end:
                    raise ValueError(
                        f"cron value out of range ({lo}-{hi}): '{token}'"
                    )
                values.update(range(start, end + 1, step))
            if not values:
                raise ValueError(f"no values matched in '{part}'")
            return values

        def get_next(self, ret_type=datetime) -> datetime:
            # Advance to the next whole minute strictly after start_time.
            candidate = self.start_time.replace(second=0, microsecond=0) + timedelta(minutes=1)
            deadline = candidate + timedelta(days=366 * 4)
            while candidate <= deadline:
                if (
                    candidate.minute in self.expanded[0]
                    and candidate.hour in self.expanded[1]
                    and candidate.day in self.expanded[2]
                    and candidate.month in self.expanded[3]
                    and ((candidate.weekday() + 1) % 7) in self.expanded[4]
                ):
                    return candidate
                candidate += timedelta(minutes=1)
            raise ValueError("no matching cron time found within 4 years")

    croniter = _FallbackCroniter

logger = logging.getLogger(__name__)


def _default_data_root() -> Path:
    root = os.getenv("GITSHIELD_DATA_DIR")
    if root:
        return Path(root)
    return Path(__file__).resolve().parent.parent.parent / "data"


@dataclass
class PolicyResult:
    """Result of policy evaluation."""
    policy_id: str
    policy_name: str
    decision: str  # allow, deny, warn
    severity: str
    message: str
    metadata: Dict[str, Any] = field(default_factory=dict)
    evaluated_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


@dataclass
class ScheduledReport:
    """Scheduled report configuration."""
    report_id: str
    name: str
    cron_expression: str
    report_type: str  # compliance, findings, sbom, vulnerability
    format: str  # json, pdf, html, csv
    recipients: List[str]
    filters: Dict[str, Any] = field(default_factory=dict)
    enabled: bool = True
    last_run: Optional[str] = None
    next_run: Optional[str] = None


class OPAPolicyEngine:
    """OPA (Open Policy Agent) integration for policy enforcement."""
    
    def __init__(self, config: Dict[str, Any] = None):
        self.config = config or {}
        self.opa_path = self.config.get('opa_path', 'opa')
        root = _default_data_root()
        self.policies_dir = Path(self.config.get('policies_dir', str(root / 'policies')))
        self.data_dir = Path(self.config.get('data_dir', str(root / 'policy_data')))
        self.server_url = self.config.get('server_url', '')  # For OPA server mode
        self._server_process = None
        
        # Create directories
        self.policies_dir.mkdir(parents=True, exist_ok=True)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        
        # Load built-in policies
        self._load_builtin_policies()
        self._opa_available = self.is_available()
    
    def _load_builtin_policies(self):
        """Load built-in security policies."""
        builtin_policies = {
            'block_critical_vulns': '''
package gitguard.policies

deny[msg] {
    input.finding.severity == "critical"
    msg := sprintf("Critical vulnerability blocked: %s (%s)", [input.finding.rule_id, input.finding.file_path])
}

warn[msg] {
    input.finding.severity == "high"
    msg := sprintf("High severity finding: %s", [input.finding.rule_id])
}
''',
            'require_sbom_signature': '''
package gitguard.policies

deny[msg] {
    input.artifact.type == "container_image"
    not input.artifact.signed
    msg := "Container image must be signed with Cosign"
}

deny[msg] {
    input.artifact.type == "sbom"
    not input.artifact.signed
    msg := "SBOM must be signed with Cosign"
}
''',
            'secrets_policy': '''
package gitguard.policies

deny[msg] {
    input.finding.category == "secret"
    input.finding.severity in ["critical", "high"]
    msg := sprintf("Secret leak blocked: %s in %s", [input.finding.rule_id, input.finding.file_path])
}
''',
            'license_compliance': '''
package gitguard.policies

deny[msg] {
    input.license.type == "copyleft"
    input.context.environment == "production"
    msg := sprintf("Copyleft license %s not allowed in production", [input.license.name])
}

warn[msg] {
    input.license.type == "proprietary"
    msg := sprintf("Proprietary license detected: %s", [input.license.name])
}
''',
            'supply_chain_policy': '''
package gitguard.policies

deny[msg] {
    input.dependency.typosquat == true
    msg := sprintf("Typosquatting detected: %s resembles %s", [input.dependency.name, input.dependency.similar_to])
}

deny[msg] {
    input.dependency.unpinned == true
    input.context.environment == "production"
    msg := sprintf("Unpinned dependency in production: %s@%s", [input.dependency.name, input.dependency.version])
}

warn[msg] {
    input.dependency.git_no_commit == true
    msg := sprintf("Git dependency without commit hash: %s", [input.dependency.name])
}
'''
        }
        
        for name, content in builtin_policies.items():
            policy_file = self.policies_dir / f"{name}.rego"
            if not policy_file.exists():
                policy_file.write_text(content)
    
    def is_available(self) -> bool:
        """Check if OPA is available."""
        try:
            result = subprocess.run([self.opa_path, 'version'], capture_output=True, timeout=10)
            return result.returncode == 0
        except Exception:
            return False
    
    def start_server(self, port: int = 8181) -> bool:
        """Start OPA server for high-performance evaluation."""
        if self._server_process:
            return True
        
        try:
            self._server_process = subprocess.Popen([
                self.opa_path, 'run',
                '--server',
                '--addr', f'0.0.0.0:{port}',
                str(self.policies_dir)
            ], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            
            # Wait for server to start
            time.sleep(2)
            
            # Test connection
            import requests
            try:
                response = requests.get(f'http://localhost:{port}/health', timeout=5)
                self.server_url = f'http://localhost:{port}'
                return response.status_code == 200
            except Exception:
                return False
                
        except Exception as e:
            logger.error(f"Failed to start OPA server: {e}")
            return False
    
    def stop_server(self):
        """Stop OPA server."""
        if self._server_process:
            self._server_process.terminate()
            self._server_process = None
    
    def evaluate(self, policy_name: str, input_data: Dict[str, Any]) -> List[PolicyResult]:
        """Evaluate policy against input data.

        Uses the external OPA binary/server when present, otherwise evaluates
        the supported Rego subset locally and labels results with the engine
        used so callers can surface that honestly.
        """
        if self.server_url:
            results = self._evaluate_server(policy_name, input_data)
            if results:
                for r in results:
                    r.metadata.setdefault('evaluation_engine', 'opa-server')
                return results
        elif self._opa_available:
            results = self._evaluate_cli(policy_name, input_data)
            if results:
                for r in results:
                    r.metadata.setdefault('evaluation_engine', 'opa-cli')
                return results
        return self._evaluate_local(policy_name, input_data)

    def _evaluate_local(self, policy_name: str, input_data: Dict[str, Any]) -> List[PolicyResult]:
        """Evaluate simple Rego subset locally when OPA is unavailable."""
        from .rego_local import evaluate_rego, summarize_decision

        policy_file = self.policies_dir / f"{policy_name}.rego"
        if not policy_file.exists():
            logger.warning(f"Policy {policy_name} not found")
            return []
        text = policy_file.read_text(encoding='utf-8', errors='ignore')
        evaluation = evaluate_rego(text, input_data)
        decision, messages, details = summarize_decision(evaluation)
        meta = {
            'input': input_data,
            'evaluation_engine': 'local-rego-subset',
            'opa_available': self._opa_available,
            **(details or {}),
        }
        if decision == 'review':
            return [PolicyResult(
                policy_id=policy_name,
                policy_name=policy_name,
                decision='warn',
                severity='medium',
                message=messages[0] if messages else 'Policy syntax requires OPA',
                metadata=meta,
            )]
        severity = 'high' if decision == 'deny' else 'medium' if decision == 'warn' else 'info'
        return [PolicyResult(
            policy_id=policy_name,
            policy_name=policy_name,
            decision=decision,
            severity=severity,
            message=msg,
            metadata=meta,
        ) for msg in (messages or [f'Policy decision: {decision}'])]

    def list_policies(self) -> List[Dict[str, Any]]:
        """List available Rego policy files."""
        return [
            {
                'name': p.stem,
                'file': p.name,
                'size_bytes': p.stat().st_size,
            }
            for p in sorted(self.policies_dir.glob('*.rego'))
            if not p.stem.endswith('_test')
        ]
    
    def _evaluate_cli(self, policy_name: str, input_data: Dict[str, Any]) -> List[PolicyResult]:
        """Evaluate using OPA CLI."""
        results = []
        
        try:
            # Write input to temp file
            import tempfile
            with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False) as f:
                json.dump(input_data, f)
                input_file = f.name
            
            policy_file = self.policies_dir / f"{policy_name}.rego"
            if not policy_file.exists():
                logger.warning(f"Policy {policy_name} not found")
                return results
            
            cmd = [
                self.opa_path, 'eval',
                '--input', input_file,
                '--data', str(self.policies_dir),
                f'data.gitguard.policies'
            ]
            
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            
            if result.returncode == 0 and result.stdout.strip():
                eval_result = json.loads(result.stdout)
                for expr in eval_result.get('result', []):
                    for binding in expr.get('expressions', []):
                        value = binding.get('value', {})
                        for decision_type in ['deny', 'warn', 'allow']:
                            for msg in value.get(decision_type, []):
                                results.append(PolicyResult(
                                    policy_id=policy_name,
                                    policy_name=policy_name,
                                    decision=decision_type,
                                    severity='high' if decision_type == 'deny' else 'medium' if decision_type == 'warn' else 'info',
                                    message=msg if isinstance(msg, str) else json.dumps(msg),
                                    metadata={'input': input_data}
                                ))
            
            # Cleanup
            os.unlink(input_file)
            
        except Exception as e:
            logger.error(f"OPA CLI evaluation error: {e}")
        
        return results
    
    def _evaluate_server(self, policy_name: str, input_data: Dict[str, Any]) -> List[PolicyResult]:
        """Evaluate using OPA REST API."""
        results = []
        
        try:
            import requests
            response = requests.post(
                f'{self.server_url}/v1/data/gitguard/policies',
                json={'input': input_data},
                timeout=10
            )
            
            if response.status_code == 200:
                result = response.json()
                value = result.get('result', {})
                
                for decision_type in ['deny', 'warn', 'allow']:
                    for msg in value.get(decision_type, []):
                        results.append(PolicyResult(
                            policy_id=policy_name,
                            policy_name=policy_name,
                            decision=decision_type,
                            severity='high' if decision_type == 'deny' else 'medium' if decision_type == 'warn' else 'info',
                            message=msg if isinstance(msg, str) else json.dumps(msg),
                            metadata={'input': input_data}
                        ))
                        
        except Exception as e:
            logger.error(f"OPA server evaluation error: {e}")
        
        return results
    
    def evaluate_all(self, input_data: Dict[str, Any]) -> List[PolicyResult]:
        """Evaluate all policies."""
        all_results = []
        
        for policy_file in self.policies_dir.glob('*.rego'):
            policy_name = policy_file.stem
            results = self.evaluate(policy_name, input_data)
            all_results.extend(results)
        
        return all_results
    
    def add_policy(self, name: str, rego_content: str) -> bool:
        """Add or update a policy."""
        try:
            policy_file = self.policies_dir / f"{name}.rego"
            policy_file.write_text(rego_content)
            return True
        except Exception as e:
            logger.error(f"Failed to add policy: {e}")
            return False
    
    def test_policy(self, policy_name: str, test_cases: List[Dict]) -> Dict[str, Any]:
        """Run OPA policy tests."""
        try:
            # Write test file
            test_file = self.policies_dir / f"{policy_name}_test.rego"
            test_content = f"package gitguard.policies\n\n"
            for i, tc in enumerate(test_cases):
                test_content += f"test_{i} = {json.dumps(tc)}\n"
            test_file.write_text(test_content)
            
            # Run tests
            cmd = [self.opa_path, 'test', str(self.policies_dir), '-v']
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
            
            return {
                'passed': result.returncode == 0,
                'output': result.stdout,
                'errors': result.stderr
            }
        except Exception as e:
            logger.error(f"Policy test error: {e}")
            return {'passed': False, 'error': str(e)}


class ArgoCDSync:
    """ArgoCD GitOps integration."""
    
    def __init__(self, config: Dict[str, Any] = None):
        self.config = config or {}
        self.argocd_path = self.config.get('argocd_path', 'argocd')
        self.server = self.config.get('server', 'localhost:8080')
        self.auth_token = self.config.get('auth_token', '')
        self.namespace = self.config.get('namespace', 'argocd')
        self.insecure = self.config.get('insecure', True)
    
    def is_available(self) -> bool:
        """Check if ArgoCD CLI is available."""
        try:
            result = subprocess.run([self.argocd_path, 'version'], capture_output=True, timeout=10)
            return result.returncode == 0
        except Exception:
            return False
    
    def login(self) -> bool:
        """Login to ArgoCD."""
        try:
            cmd = [self.argocd_path, 'login', self.server]
            if self.insecure:
                cmd.append('--insecure')
            # H31: credentials were passed as argv (--auth-token /
            # --username --password) - visible in every process listing.
            # ArgoCD reads ARGOCD_AUTH_TOKEN / ARGOCD_AUTH_USERNAME from the
            # environment; the password goes through stdin (prompt), never argv.
            env = None
            stdin_data = None
            if self.auth_token:
                env = {**os.environ, 'ARGOCD_AUTH_TOKEN': self.auth_token}
            elif self.config.get('username') and self.config.get('password'):
                env = {**os.environ, 'ARGOCD_AUTH_USERNAME': self.config['username']}
                stdin_data = self.config['password']

            result = subprocess.run(cmd, capture_output=True, text=True, timeout=30,
                                    env=env, input=stdin_data)
            return result.returncode == 0
        except Exception as e:
            logger.error(f"ArgoCD login error: {e}")
            return False
    
    def sync_application(self, app_name: str, prune: bool = True, dry_run: bool = False) -> Dict[str, Any]:
        """Sync an ArgoCD application."""
        try:
            cmd = [self.argocd_path, 'app', 'sync', app_name]
            if prune:
                cmd.append('--prune')
            if dry_run:
                cmd.append('--dry-run')
            if self.insecure:
                cmd.append('--insecure')
            
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
            
            return {
                'success': result.returncode == 0,
                'output': result.stdout,
                'error': result.stderr if result.returncode != 0 else None
            }
        except Exception as e:
            logger.error(f"ArgoCD sync error: {e}")
            return {'success': False, 'error': str(e)}
    
    def get_application_status(self, app_name: str) -> Dict[str, Any]:
        """Get application status."""
        try:
            cmd = [self.argocd_path, 'app', 'get', app_name, '-o', 'json']
            if self.insecure:
                cmd.append('--insecure')
            
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            
            if result.returncode == 0:
                return json.loads(result.stdout)
            return {'error': result.stderr}
        except Exception as e:
            logger.error(f"ArgoCD get app error: {e}")
            return {'error': str(e)}
    
    def wait_for_sync(self, app_name: str, timeout: int = 300) -> Dict[str, Any]:
        """Wait for application to be synced and healthy."""
        start_time = time.time()
        
        while time.time() - start_time < timeout:
            status = self.get_application_status(app_name)
            
            if 'error' not in status:
                health = status.get('status', {}).get('health', {}).get('status', '')
                sync_status = status.get('status', {}).get('sync', {}).get('status', '')
                
                if health == 'Healthy' and sync_status == 'Synced':
                    return {'success': True, 'status': status}
                
                if health in ['Degraded', 'Missing']:
                    return {'success': False, 'status': status, 'error': f'Application {health}'}
            
            time.sleep(10)
        
        return {'success': False, 'error': 'Timeout waiting for sync'}
    
    def create_application(self, app_name: str, repo_url: str, path: str, 
                          destination_server: str = 'https://kubernetes.default.svc',
                          namespace: str = 'default') -> Dict[str, Any]:
        """Create ArgoCD application."""
        try:
            cmd = [
                self.argocd_path, 'app', 'create', app_name,
                '--repo', repo_url,
                '--path', path,
                '--dest-server', destination_server,
                '--dest-namespace', namespace
            ]
            if self.insecure:
                cmd.append('--insecure')
            
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            
            return {
                'success': result.returncode == 0,
                'output': result.stdout,
                'error': result.stderr if result.returncode != 0 else None
            }
        except Exception as e:
            logger.error(f"ArgoCD create app error: {e}")
            return {'success': False, 'error': str(e)}


class APIVersionManager:
    """API versioning and GraphQL support."""
    
    def __init__(self, config: Dict[str, Any] = None):
        self.config = config or {}
        self.versions = self.config.get('versions', ['v1', 'v2'])
        self.default_version = self.config.get('default_version', 'v1')
        self.deprecated_versions = self.config.get('deprecated_versions', [])
        self.graphql_enabled = self.config.get('graphql_enabled', True)
    
    def get_version_from_request(self, path: str, headers: Dict[str, str] = None) -> str:
        """Extract API version from request."""
        # Check URL path
        for version in self.versions:
            if path.startswith(f'/{version}/'):
                return version
        
        # Check Accept header
        if headers:
            accept = headers.get('Accept', '')
            for version in self.versions:
                if f'application/vnd.gitguard.{version}+json' in accept:
                    return version
        
        return self.default_version
    
    def get_supported_versions(self) -> List[str]:
        """Get list of supported API versions."""
        return [v for v in self.versions if v not in self.deprecated_versions]
    
    def is_deprecated(self, version: str) -> bool:
        """Check if version is deprecated."""
        return version in self.deprecated_versions
    
    def get_version_info(self) -> Dict[str, Any]:
        """Get version information for discovery endpoint."""
        return {
            'versions': [
                {
                    'version': v,
                    'status': 'deprecated' if v in self.deprecated_versions else 'current' if v == self.default_version else 'supported',
                    'deprecated_date': self.config.get('deprecation_dates', {}).get(v)
                }
                for v in self.versions
            ],
            'default': self.default_version,
            'graphql_enabled': self.graphql_enabled
        }


class ReportScheduler:
    """Automated report scheduling with cron expressions."""
    
    def __init__(self, config: Dict[str, Any] = None):
        self.config = config or {}
        self.reports_dir = Path(self.config.get('reports_dir', str(_default_data_root() / 'scheduled_reports')))
        self.reports_dir.mkdir(parents=True, exist_ok=True)
        self.scheduled_reports: Dict[str, ScheduledReport] = {}
        self._running = False
        self._thread = None
        self._report_generators = {}
    
    def register_generator(self, report_type: str, generator_func):
        """Register a report generator function."""
        self._report_generators[report_type] = generator_func
    
    @staticmethod
    def _safe_report_id(report_id: str) -> bool:
        """True when report_id is safe to use inside a filename.

        remove_report() always had this check; add_report() and the scheduled
        output path did not, so a report_id like '../../evil' wrote a JSON file
        anywhere the process could reach (2026-12-26 security audit).
        """
        rid = str(report_id or "")
        if not rid or rid.startswith('.') or Path(rid).name != rid:
            return False
        return all(ch.isalnum() or ch in '._-' for ch in rid)

    def add_report(self, report: ScheduledReport) -> bool:
        """Add a scheduled report."""
        try:
            # Reject unsafe ids BEFORE any filesystem write
            if not self._safe_report_id(report.report_id):
                logger.error("Rejected scheduled report: unsafe report_id")
                return False
            # Validate cron expression
            croniter(report.cron_expression)
            
            # Calculate next run
            now = datetime.now(timezone.utc)
            cron = croniter(report.cron_expression, now)
            report.next_run = cron.get_next(datetime).isoformat()
            
            # Save to file
            report_file = self.reports_dir / f"{report.report_id}.json"
            report_file.write_text(json.dumps({
                'report_id': report.report_id,
                'name': report.name,
                'cron_expression': report.cron_expression,
                'report_type': report.report_type,
                'format': report.format,
                'recipients': report.recipients,
                'filters': report.filters,
                'enabled': report.enabled,
                'last_run': report.last_run,
                'next_run': report.next_run
            }, indent=2))
            
            self.scheduled_reports[report.report_id] = report
            return True
        except Exception as e:
            logger.error(f"Failed to add scheduled report: {e}")
            return False
    
    def remove_report(self, report_id: str) -> bool:
        """Remove a scheduled report. Returns False when it does not exist."""
        if not report_id or Path(report_id).name != report_id:
            return False
        report_file = self.reports_dir / f"{report_id}.json"
        existed = report_id in self.scheduled_reports or report_file.exists()
        if not existed:
            return False
        if report_file.exists():
            report_file.unlink()
        self.scheduled_reports.pop(report_id, None)
        return True
    
    def get_report(self, report_id: str) -> Optional[ScheduledReport]:
        """Get scheduled report by ID."""
        return self.scheduled_reports.get(report_id)
    
    def list_reports(self) -> List[Dict[str, Any]]:
        """List all scheduled reports."""
        return [
            {
                'report_id': r.report_id,
                'name': r.name,
                'cron_expression': r.cron_expression,
                'report_type': r.report_type,
                'format': r.format,
                'recipients': r.recipients,
                'enabled': r.enabled,
                'last_run': r.last_run,
                'next_run': r.next_run
            }
            for r in self.scheduled_reports.values()
        ]
    
    def load_reports(self):
        """Load scheduled reports from disk."""
        for report_file in self.reports_dir.glob('*.json'):
            try:
                data = json.loads(report_file.read_text())
                report = ScheduledReport(**data)
                self.scheduled_reports[report.report_id] = report
            except Exception as e:
                logger.warning(f"Failed to load report {report_file}: {e}")
    
    def start(self):
        """Start the scheduler."""
        if self._running:
            return
        
        self.load_reports()
        self._running = True
        self._thread = threading.Thread(target=self._run_scheduler, daemon=True)
        self._thread.start()
        logger.info("Report scheduler started")
    
    def stop(self):
        """Stop the scheduler."""
        self._running = False
        if self._thread:
            self._thread.join(timeout=5)
        logger.info("Report scheduler stopped")
    
    def _run_scheduler(self):
        """Main scheduler loop."""
        while self._running:
            now = datetime.now(timezone.utc)
            
            for report in list(self.scheduled_reports.values()):
                if not report.enabled:
                    continue
                
                if report.next_run:
                    next_run = datetime.fromisoformat(report.next_run.replace('Z', '+00:00'))
                    if now >= next_run:
                        self._execute_report(report)
            
            time.sleep(30)  # Check every 30 seconds
    
    def _execute_report(self, report: ScheduledReport):
        """Execute a scheduled report."""
        logger.info(f"Executing scheduled report: {report.name}")
        
        try:
            generator = self._report_generators.get(report.report_type)
            if not generator:
                logger.error(f"No generator for report type: {report.report_type}")
                return
            
            # Generate report
            report_data = generator(report.filters)
            
            # Format output (defensive re-check: reports restored from disk
            # could carry unsafe ids/formats)
            timestamp = datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')
            if not self._safe_report_id(report.report_id):
                logger.error("Skipping scheduled report: unsafe report_id")
                return
            fmt = str(report.format or 'json').lower()
            if fmt not in {'json', 'csv'}:
                fmt = 'json'
            filename = f"{report.report_id}_{timestamp}.{fmt}"
            output_path = self.reports_dir / filename
            
            if fmt == 'json':
                output_path.write_text(json.dumps(report_data, indent=2))
            elif fmt == 'csv':
                import csv
                # Simplified CSV export
                with open(output_path, 'w', newline='') as f:
                    writer = csv.writer(f)
                    if isinstance(report_data, list) and report_data:
                        writer.writerow(report_data[0].keys())
                        for row in report_data:
                            writer.writerow(row.values())
            
            # Update last/next run
            report.last_run = datetime.now(timezone.utc).isoformat()
            cron = croniter(report.cron_expression, datetime.now(timezone.utc))
            report.next_run = cron.get_next(datetime).isoformat()
            
            # Save updated report
            report_file = self.reports_dir / f"{report.report_id}.json"
            report_file.write_text(json.dumps({
                'report_id': report.report_id,
                'name': report.name,
                'cron_expression': report.cron_expression,
                'report_type': report.report_type,
                'format': report.format,
                'recipients': report.recipients,
                'filters': report.filters,
                'enabled': report.enabled,
                'last_run': report.last_run,
                'next_run': report.next_run
            }, indent=2))
            
            logger.info(f"Report {report.name} generated: {output_path}")
            
            # TODO: Send to recipients (email, webhook, etc.)
            
        except Exception as e:
            logger.error(f"Failed to execute report {report.name}: {e}")


class Sprint2EnterpriseOrchestrator:
    """Orchestrates Sprint 2 enterprise features."""
    
    def __init__(self, config: Dict[str, Any] = None):
        self.config = config or {}
        self.opa = OPAPolicyEngine(self.config.get('opa', {}))
        self.argocd = ArgoCDSync(self.config.get('argocd', {}))
        self.api_version = APIVersionManager(self.config.get('api_versioning', {}))
        self.report_scheduler = ReportScheduler(self.config.get('report_scheduler', {}))
        # Persisted schedules are loaded so listing/deleting works across requests
        # (API routes construct an orchestrator per request).
        self.report_scheduler.load_reports()

        # Register default report generators
        self._register_default_generators()

    def _query_findings(self, limit: int = 1000) -> List[Dict[str, Any]]:
        db_path = self.config.get('db_path') or os.getenv('GITSHIELD_DB_PATH')
        if not db_path or not Path(db_path).exists():
            return []
        try:
            conn = sqlite3.connect(db_path)
            conn.row_factory = sqlite3.Row
            try:
                rows = conn.execute(
                    """SELECT id, finding_fingerprint, severity, status, risk_score,
                              rule_id, rule_name, category, file_path, file_url,
                              first_seen_at, last_seen_at
                       FROM findings ORDER BY first_seen_at DESC LIMIT ?""",
                    (limit,),
                ).fetchall()
                return [dict(r) for r in rows]
            finally:
                conn.close()
        except sqlite3.Error as exc:
            logger.warning(f"Report DB query failed: {exc}")
            return []

    def _register_default_generators(self):
        """Register default report generators."""
        self.report_scheduler.register_generator('compliance', self._generate_compliance_report)
        self.report_scheduler.register_generator('findings', self._generate_findings_report)
        self.report_scheduler.register_generator('sbom', self._generate_sbom_report)
        self.report_scheduler.register_generator('vulnerability', self._generate_vulnerability_report)
    
    def _generate_compliance_report(self, filters: Dict) -> Dict:
        """Generate compliance report from findings currently in the database."""
        findings = self._query_findings()
        by_severity: Dict[str, int] = {}
        by_status: Dict[str, int] = {}
        for f in findings:
            by_severity[f.get('severity') or 'unknown'] = by_severity.get(f.get('severity') or 'unknown', 0) + 1
            by_status[f.get('status') or 'open'] = by_status.get(f.get('status') or 'open', 0) + 1
        critical_open = sum(1 for f in findings if f.get('severity') == 'critical' and f.get('status') not in ('remediated', 'false_positive'))
        return {
            'type': 'compliance',
            'generated_at': datetime.now(timezone.utc).isoformat(),
            'frameworks': filters.get('frameworks', ['gdpr', 'soc2']),
            'summary': {
                'total_findings': len(findings),
                'by_severity': by_severity,
                'by_status': by_status,
                'critical_open': critical_open,
                'pass': 1 if critical_open == 0 else 0,
                'fail': critical_open,
            },
            'note': 'Counts are computed from the local findings database at report generation time.'
        }
    
    def _generate_findings_report(self, filters: Dict) -> List[Dict]:
        """Generate findings report from the findings database."""
        findings = self._query_findings()
        severity = str(filters.get('severity', '')).lower()
        status = str(filters.get('status', '')).lower()
        if severity:
            findings = [f for f in findings if str(f.get('severity', '')).lower() == severity]
        if status:
            findings = [f for f in findings if str(f.get('status', '')).lower() == status]
        return findings
    
    def _generate_sbom_report(self, filters: Dict) -> Dict:
        """Generate SBOM report (empty until a scan stores SBOM data)."""
        return {
            'type': 'sbom',
            'generated_at': datetime.now(timezone.utc).isoformat(),
            'filters': filters,
            'data': [],
            'note': 'SBOM entries are only present after a scan that generated an SBOM.'
        }
    
    def _generate_vulnerability_report(self, filters: Dict) -> List[Dict]:
        """Generate vulnerability findings report from the database."""
        findings = self._query_findings()
        vuln = [
            f for f in findings
            if 'vuln' in str(f.get('category', '')).lower()
            or 'cve' in str(f.get('rule_id', '')).lower()
            or 'sca' in str(f.get('category', '')).lower()
        ]
        return vuln
    
    def evaluate_policies(self, input_data: Dict) -> List[PolicyResult]:
        """Evaluate all OPA policies."""
        return self.opa.evaluate_all(input_data)
    
    def evaluate_policy(self, policy_name: str, input_data: Dict) -> List[PolicyResult]:
        """Evaluate specific policy."""
        return self.opa.evaluate(policy_name, input_data)
    
    def sync_argocd_app(self, app_name: str, wait: bool = True) -> Dict:
        """Sync ArgoCD application."""
        if not self.argocd.login():
            return {'success': False, 'error': 'ArgoCD login failed'}
        
        result = self.argocd.sync_application(app_name)
        
        if wait and result.get('success'):
            return self.argocd.wait_for_sync(app_name)
        
        return result
    
    def get_argocd_status(self, app_name: str) -> Dict:
        """Get ArgoCD application status."""
        if not self.argocd.login():
            return {'error': 'ArgoCD login failed'}
        return self.argocd.get_application_status(app_name)
    
    def get_api_versions(self) -> Dict:
        """Get API version info."""
        return self.api_version.get_version_info()
    
    def add_scheduled_report(self, report: ScheduledReport) -> bool:
        """Add scheduled report."""
        return self.report_scheduler.add_report(report)
    
    def start_scheduler(self):
        """Start report scheduler."""
        self.report_scheduler.start()
    
    def stop_scheduler(self):
        """Stop report scheduler."""
        self.report_scheduler.stop()
    
    def list_scheduled_reports(self) -> List[Dict]:
        """List scheduled reports."""
        return self.report_scheduler.list_reports()


def create_sprint2_enterprise_orchestrator(config: Dict[str, Any] = None) -> Sprint2EnterpriseOrchestrator:
    config = dict(config or {})
    if 'db_path' not in config:
        config['db_path'] = os.getenv('GITSHIELD_DB_PATH') or str(_default_data_root() / 'gitshield.db')
    return Sprint2EnterpriseOrchestrator(config)