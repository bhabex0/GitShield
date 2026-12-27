"""
Enterprise Orchestrator - Master coordinator for all enterprise scanners
"""

import os
import json
import logging
import threading
from pathlib import Path
from typing import Dict, List, Optional, Any
from dataclasses import dataclass, field
from datetime import datetime, timezone
from collections import defaultdict

logger = logging.getLogger(__name__)


@dataclass
class EnterpriseScanConfig:
    """Configuration for enterprise scan."""
    # Sprint 1
    scan_cloud: bool = True
    scan_github_actions: bool = True
    scan_terraform: bool = True
    scan_container: bool = True
    
    # Sprint 2
    scan_sast: bool = True
    scan_dast: bool = False
    scan_sca: bool = True
    scan_secrets: bool = True
    scan_iac: bool = True
    scan_container_advanced: bool = True
    scan_gitops: bool = True
    scan_policy: bool = True
    
    # Sprint 3
    scan_fips: bool = False
    scan_multi_tenant: bool = False
    scan_compliance: bool = True
    scan_supply_chain: bool = True
    scan_llm_security: bool = True
    scan_attack_paths: bool = True
    scan_aspm: bool = True
    scan_remediation: bool = False
    
    # General
    repo_path: str = "."
    repo: str = ""
    branch: str = "main"
    commit_sha: str = ""
    tenant_id: str = "default"
    
    # Cloud config
    cloud_providers: List[str] = field(default_factory=lambda: ["aws", "gcp", "azure"])
    
    # Policy config
    policy_frameworks: List[str] = field(default_factory=lambda: ["gdpr", "soc2", "hipaa", "pci_dss"])
    
    # Remediation
    auto_remediate: bool = False
    require_approval: bool = True


@dataclass
class EnterpriseScanResult:
    scan_id: str
    config: EnterpriseScanConfig
    status: str = "running"
    started_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    completed_at: str = ""
    duration_seconds: float = 0.0
    
    # Sprint 1 results
    cloud_findings: List[Dict] = field(default_factory=list)
    sprint1_findings: List[Dict] = field(default_factory=list)
    
    # Sprint 2 results
    sprint2_findings: List[Dict] = field(default_factory=list)
    dast_findings: List[Dict] = field(default_factory=list)
    policy_evaluations: List[Dict] = field(default_factory=list)
    argocd_status: Dict = field(default_factory=dict)
    
    # Sprint 3 results
    fips_status: Dict = field(default_factory=dict)
    tenant_info: Dict = field(default_factory=dict)
    compliance_reports: Dict[str, Dict] = field(default_factory=dict)
    supply_chain_report: Dict = field(default_factory=dict)
    llm_security_findings: List[Dict] = field(default_factory=list)
    attack_paths: List[Dict] = field(default_factory=list)
    aspm_dashboard: Dict = field(default_factory=dict)
    remediation_actions: List[Dict] = field(default_factory=list)
    
    # Summary
    total_findings: int = 0
    findings_by_severity: Dict[str, int] = field(default_factory=dict)
    findings_by_category: Dict[str, int] = field(default_factory=dict)
    
    # Errors
    errors: List[str] = field(default_factory=list)


class EnterpriseOrchestrator:
    """
    Master orchestrator for all enterprise security scanners.
    Coordinates Sprint 1, 2, and 3 scanners.
    """
    
    def __init__(self, config: EnterpriseScanConfig = None):
        self.config = config or EnterpriseScanConfig()
        self.repo_path = Path(self.config.repo_path).resolve()
        self.result: Optional[EnterpriseScanResult] = None
        self._running = False
        self._lock = threading.RLock()
        
        # Initialize all scanners lazily
        self._scanners = {}
    
    def _get_scanner(self, name: str):
        """Lazy load scanner."""
        if name not in self._scanners:
            self._scanners[name] = self._create_scanner(name)
        return self._scanners[name]
    
    def _create_scanner(self, name: str):
        """Create scanner instance."""
        scanners = {
            # Sprint 1
            'cloud': lambda: self._import_scanner('cloud_secrets', 'create_cloud_orchestrator'),
            'sprint1': lambda: self._import_scanner('sprint1_scanners', 'create_sprint1_orchestrator'),
            
            # Sprint 2
            'sprint2': lambda: self._import_scanner('sprint2_enterprise', 'create_sprint2_enterprise_orchestrator'),
            'sprint2_scan': lambda: self._import_scanner('sprint2_scanners', 'create_sprint2_orchestrator'),
            'dast': lambda: self._import_scanner('dast_scanner', 'create_dast_orchestrator'),
            'policy': lambda: self._import_scanner('policy_engine', 'create_policy_engine'),
            'argocd': lambda: self._import_scanner('sprint2_enterprise', 'create_sprint2_enterprise_orchestrator'),
            
            # Sprint 3
            'fips': lambda: self._import_scanner('sprint3_enterprise', 'create_sprint3_enterprise_orchestrator'),
            'compliance': lambda: self._import_scanner('compliance_automation', 'create_compliance_engine'),
            'supply_chain': lambda: self._import_scanner('supply_chain', 'create_supply_chain_scanner'),
            'llm_security': lambda: self._import_scanner('llm_security', 'create_llm_security_manager'),
            'attack_path': lambda: self._import_scanner('attack_path', 'create_attack_graph'),
            'aspm': lambda: self._import_scanner('aspm_platform', 'create_aspm_engine'),
            'remediation': lambda: self._import_scanner('ai_remediation', 'create_ai_remediation_engine'),
            'graph_db': lambda: self._import_scanner('graph_db', 'create_graph_db'),
            'stream_processor': lambda: self._import_scanner('stream_processor', 'create_stream_processor'),
            'ebpf': lambda: self._import_scanner('ebpf_sensors', 'create_ebpf_sensor_manager'),
        }
        
        if name in scanners:
            return scanners[name]()
        return None
    
    def _import_scanner(self, module_name: str, factory_name: str):
        """Import scanner module and return factory function."""
        try:
            module = __import__(f'src.scanner.{module_name}', fromlist=[factory_name])
            return getattr(module, factory_name)
        except ImportError as e:
            logger.warning(f"Scanner {module_name} not available: {e}")
            return None
    
    def scan(self, config: EnterpriseScanConfig = None) -> EnterpriseScanResult:
        """Run complete enterprise scan."""
        if config:
            self.config = config
        
        self.repo_path = Path(self.config.repo_path).resolve()
        
        self.result = EnterpriseScanResult(
            scan_id=f"scan_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}",
            config=self.config
        )
        
        self._running = True
        start_time = datetime.now(timezone.utc)
        
        try:
            logger.info(f"Starting enterprise scan: {self.result.scan_id}")
            
            # Sprint 1: Cloud & Infrastructure Scanning
            if any([self.config.scan_cloud, self.config.scan_github_actions, 
                    self.config.scan_terraform, self.config.scan_container]):
                self._run_sprint1()
            
            # Sprint 2: Advanced Detection & Policy
            if any([self.config.scan_sast, self.config.scan_dast, self.config.scan_sca,
                    self.config.scan_secrets, self.config.scan_iac, self.config.scan_container_advanced,
                    self.config.scan_gitops, self.config.scan_policy]):
                self._run_sprint2()
            
            # Sprint 3: Enterprise Hardening
            if any([self.config.scan_fips, self.config.scan_multi_tenant, self.config.scan_compliance,
                    self.config.scan_supply_chain, self.config.scan_llm_security,
                    self.config.scan_attack_paths, self.config.scan_aspm, self.config.scan_remediation]):
                self._run_sprint3()
            
            # Generate summary
            self._generate_summary()
            
            self.result.status = "completed"
            
        except Exception as e:
            logger.error(f"Enterprise scan failed: {e}")
            self.result.status = "failed"
            self.result.errors.append(str(e))
        
        finally:
            end_time = datetime.now(timezone.utc)
            self.result.completed_at = end_time.isoformat()
            self.result.duration_seconds = (end_time - datetime.fromisoformat(self.result.started_at.replace('Z', '+00:00'))).total_seconds()
            self._running = False
        
        return self.result
    
    def _run_sprint1(self):
        """Run Sprint 1 scanners."""
        logger.info("Running Sprint 1: Cloud & Infrastructure Scanning")
        
        # Cloud secrets scanning
        if self.config.scan_cloud:
            try:
                cloud_orchestrator = self._get_scanner('cloud')
                if cloud_orchestrator:
                    orchestrator = cloud_orchestrator()
                    findings = orchestrator.scan_all()
                    self.result.cloud_findings = [
                        {
                            'provider': f.provider,
                            'secret_name': f.secret_name,
                            'secret_type': f.secret_type,
                            'severity': f.severity,
                            'rule_id': f.rule_id,
                            'rule_name': f.rule_name,
                            'evidence': f.evidence,
                            'region': f.region,
                            'project_id': f.project_id,
                            'metadata': f.metadata
                        }
                        for f in findings
                    ]
                    logger.info(f"Cloud scan found {len(findings)} findings")
            except Exception as e:
                logger.error(f"Cloud scan failed: {e}")
                self.result.errors.append(f"Cloud scan: {e}")
        
        # Sprint 1 infrastructure scanners
        if any([self.config.scan_github_actions, self.config.scan_terraform, self.config.scan_container]):
            try:
                sprint1_orchestrator = self._get_scanner('sprint1')
                if sprint1_orchestrator:
                    orchestrator = sprint1_orchestrator({
                        'github_actions': {'enabled': self.config.scan_github_actions},
                        'terraform': {'enabled': self.config.scan_terraform},
                        'container': {'enabled': self.config.scan_container}
                    })
                    findings = orchestrator.scan_repo(
                        str(self.repo_path),
                        self.config.repo,
                        self.config.commit_sha
                    )
                    self.result.sprint1_findings = [
                        {
                            'scanner': f.scanner,
                            'rule_id': f.rule_id,
                            'rule_name': f.rule_name,
                            'category': f.category,
                            'severity': f.severity,
                            'file_path': f.file_path,
                            'line_number': f.line_number,
                            'evidence': f.evidence,
                            'evidence_redacted': f.evidence_redacted,
                            'repo': f.repo,
                            'commit_sha': f.commit_sha,
                            'metadata': f.metadata
                        }
                        for f in findings
                    ]
                    logger.info(f"Sprint 1 scan found {len(findings)} findings")
            except Exception as e:
                logger.error(f"Sprint 1 scan failed: {e}")
                self.result.errors.append(f"Sprint 1 scan: {e}")
    
    def _run_sprint2(self):
        """Run Sprint 2 scanners."""
        logger.info("Running Sprint 2: Advanced Detection & Policy")
        
        # Sprint 2 scanners (SAST, DAST, Policy, GitOps)
        if any([self.config.scan_sast, self.config.scan_dast, self.config.scan_sca,
                self.config.scan_secrets, self.config.scan_iac, self.config.scan_container_advanced]):
            try:
                sprint2_orchestrator = self._get_scanner('sprint2_scan')
                if sprint2_orchestrator:
                    orchestrator = sprint2_orchestrator({
                        'gitleaks': {'enabled': self.config.scan_secrets},
                        'trufflehog': {'enabled': self.config.scan_secrets},
                        'semgrep': {'enabled': self.config.scan_sast},
                        'bandit': {'enabled': self.config.scan_sast},
                        'terraform': {'enabled': self.config.scan_iac},
                        'container': {'enabled': self.config.scan_container_advanced},
                        'canary': {'enabled': True, 'company_name': 'GitShield'}
                    })
                    findings = orchestrator.scan_repo(
                        str(self.repo_path),
                        self.config.repo,
                        self.config.branch,
                        scan_history=self.config.scan_dast,
                        scan_canaries=True,
                        max_history_commits=50
                    )
                    self.result.sprint2_findings = [
                        {
                            'scanner': f.scanner,
                            'rule_id': f.rule_id,
                            'rule_name': f.rule_name,
                            'category': f.category,
                            'severity': f.severity,
                            'file_path': f.file_path,
                            'line_number': f.line_number,
                            'commit_sha': f.commit_sha,
                            'commit_author': f.commit_author,
                            'commit_date': f.commit_date,
                            'evidence': f.evidence,
                            'evidence_redacted': f.evidence_redacted,
                            'repo': f.repo,
                            'branch': f.branch,
                            'metadata': f.metadata
                        }
                        for f in findings
                    ]
                    logger.info(f"Sprint 2 scan found {len(findings)} findings")
            except Exception as e:
                logger.error(f"Sprint 2 scan failed: {e}")
                self.result.errors.append(f"Sprint 2 scan: {e}")
        
        # DAST scanning
        if self.config.scan_dast:
            try:
                dast_orchestrator = self._get_scanner('dast')
                if dast_orchestrator:
                    orchestrator = dast_orchestrator({'custom': {'enabled': True}})
                    findings = orchestrator.scan_target("http://localhost:8080", "webapp")
                    self.result.dast_findings = [
                        {
                            'scanner': f.scanner,
                            'rule_id': f.rule_id,
                            'rule_name': f.rule_name,
                            'category': f.category,
                            'severity': f.severity,
                            'url': f.url,
                            'method': f.method,
                            'parameter': f.parameter,
                            'evidence': f.evidence,
                            'evidence_redacted': f.evidence_redacted
                        }
                        for f in findings
                    ]
            except Exception as e:
                logger.error(f"DAST scan failed: {e}")
        
        # Policy evaluation
        if self.config.scan_policy:
            try:
                policy_engine = self._get_scanner('policy')
                if policy_engine:
                    engine = policy_engine()
                    for framework in self.config.policy_frameworks:
                        results = engine.evaluate_all({'framework': framework})
                        self.result.policy_evaluations.append({
                            'framework': framework,
                            'results': [
                                {
                                    'rule_id': r.rule_id,
                                    'rule_name': r.rule_name,
                                    'decision': r.decision.value,
                                    'severity': r.severity,
                                    'message': r.message
                                }
                                for r in results
                            ]
                        })
            except Exception as e:
                logger.error(f"Policy evaluation failed: {e}")
        
        # ArgoCD status
        if self.config.scan_gitops:
            try:
                argocd_orchestrator = self._get_scanner('argocd')
                if argocd_orchestrator:
                    orchestrator = argocd_orchestrator()
                    self.result.argocd_status = orchestrator.get_argocd_status("main-app") or {}
            except Exception as e:
                logger.error(f"ArgoCD status check failed: {e}")
    
    def _run_sprint3(self):
        """Run Sprint 3 scanners."""
        logger.info("Running Sprint 3: Enterprise Hardening")
        
        # FIPS
        if self.config.scan_fips:
            try:
                fips_orchestrator = self._get_scanner('fips')
                if fips_orchestrator:
                    orchestrator = fips_orchestrator()
                    self.result.fips_status = {
                        'enabled': orchestrator.enable_fips(),
                        'available': orchestrator.fips.fips_available
                    }
            except Exception as e:
                logger.error(f"FIPS check failed: {e}")
        
        # Multi-tenant
        if self.config.scan_multi_tenant:
            try:
                tenant_orchestrator = self._get_scanner('fips')
                if tenant_orchestrator:
                    orchestrator = fips_orchestrator()
                    self.result.tenant_info = {
                        'tenants': [
                            {'tenant_id': t.tenant_id, 'name': t.name, 'status': t.status}
                            for t in orchestrator.list_tenants()
                        ]
                    }
            except Exception as e:
                logger.error(f"Multi-tenant check failed: {e}")
        
        # Compliance
        if self.config.scan_compliance:
            try:
                compliance_engine = self._get_scanner('compliance')
                if compliance_engine:
                    engine = compliance_engine()
                    for framework_name in ['gdpr', 'soc2', 'hipaa', 'pci_dss']:
                        framework = getattr(__import__('src.scanner.compliance_automation', fromlist=['Framework']), 'Framework')[framework_name.upper()]
                        report = engine.generate_report(framework, period_days=90)
                        self.result.compliance_reports[framework_name] = {
                            'overall_score': report.overall_score,
                            'compliant_controls': len([a for a in report.control_assessments if a.status.value == 'compliant']),
                            'total_controls': len(report.control_assessments),
                            'gaps': report.gaps_summary[:5]
                        }
            except Exception as e:
                logger.error(f"Compliance check failed: {e}")
        
        # Supply Chain
        if self.config.scan_supply_chain:
            try:
                sc_scanner = self._get_scanner('supply_chain')
                if sc_scanner:
                    scanner = sc_scanner()
                    # Would scan dependencies
                    self.result.supply_chain_report = {'status': 'configured'}
            except Exception as e:
                logger.error(f"Supply chain scan failed: {e}")
        
        # LLM Security
        if self.config.scan_llm_security:
            try:
                llm_sec = self._get_scanner('llm_security')
                if llm_sec:
                    manager = llm_sec()
                    self.result.llm_security_findings = []  # Would analyze interactions
            except Exception as e:
                logger.error(f"LLM security scan failed: {e}")
        
        # Attack Paths
        if self.config.scan_attack_paths:
            try:
                graph = self._get_scanner('graph_db')
                attack_path = self._get_scanner('attack_path')
                if graph and attack_path:
                    g = graph()
                    builder = attack_path(g)
                    # Would build graph from cloud data
                    paths = g.find_attack_paths(max_paths=20)
                    self.result.attack_paths = [
                        {
                            'path_id': p.path_id,
                            'risk_score': p.total_risk,
                            'entry_point': p.entry_point,
                            'crown_jewel': p.crown_jewel,
                            'techniques': p.techniques,
                            'mitre_techniques': p.mitre_techniques,
                            'steps': len(p.steps)
                        }
                        for p in paths
                    ]
            except Exception as e:
                logger.error(f"Attack path analysis failed: {e}")
        
        # ASPM
        if self.config.scan_aspm:
            try:
                aspm_engine = self._get_scanner('aspm')
                if aspm_engine:
                    engine = aspm_engine()
                    self.result.aspm_dashboard = engine.get_dashboard_data()
            except Exception as e:
                logger.error(f"ASPM dashboard failed: {e}")
        
        # Remediation
        if self.config.scan_remediation:
            try:
                remediation = self._get_scanner('remediation')
                if remediation:
                    engine = remediation()
                    self.result.remediation_actions = []  # Would process findings
            except Exception as e:
                logger.error(f"Remediation failed: {e}")
    
    def _generate_summary(self):
        """Generate scan summary."""
        if not self.result:
            return
        
        all_findings = []
        all_findings.extend(self.result.cloud_findings)
        all_findings.extend(self.result.sprint1_findings)
        all_findings.extend(self.result.sprint2_findings)
        all_findings.extend(self.result.dast_findings)
        all_findings.extend(self.result.llm_security_findings)
        
        # Count by severity
        severity_counts = defaultdict(int)
        category_counts = defaultdict(int)
        
        for finding in all_findings:
            severity = finding.get('severity', 'info')
            severity_counts[severity] += 1
            
            category = finding.get('category', finding.get('scanner', 'unknown'))
            category_counts[category] += 1
        
        self.result.total_findings = len(all_findings)
        self.result.findings_by_severity = dict(severity_counts)
        self.result.findings_by_category = dict(category_counts)
        
        logger.info(f"Scan complete: {self.result.total_findings} total findings")
        logger.info(f"By severity: {dict(severity_counts)}")
    
    def get_result(self) -> Optional[EnterpriseScanResult]:
        return self.result
    
    def export_result(self, format: str = "json") -> str:
        """Export scan result."""
        if not self.result:
            return ""
        
        if format == "json":
            return json.dumps({
                'scan_id': self.result.scan_id,
                'status': self.result.status,
                'started_at': self.result.started_at,
                'completed_at': self.result.completed_at,
                'duration_seconds': self.result.duration_seconds,
                'total_findings': self.result.total_findings,
                'findings_by_severity': self.result.findings_by_severity,
                'findings_by_category': self.result.findings_by_category,
                'errors': self.result.errors,
                'cloud_findings': len(self.result.cloud_findings),
                'sprint1_findings': len(self.result.sprint1_findings),
                'sprint2_findings': len(self.result.sprint2_findings),
                'dast_findings': len(self.result.dast_findings),
                'policy_evaluations': len(self.result.policy_evaluations),
                'compliance_reports': self.result.compliance_reports,
                'attack_paths': len(self.result.attack_paths),
                'aspm_dashboard': self.result.aspm_dashboard,
                'errors': self.result.errors
            }, indent=2)
        
        return ""


def create_enterprise_orchestrator(config: EnterpriseScanConfig = None) -> EnterpriseOrchestrator:
    return EnterpriseOrchestrator(config)