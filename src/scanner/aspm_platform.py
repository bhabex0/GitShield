"""
ASPM (Application Security Posture Management) Platform
Unified risk view across code → pipeline → cloud → runtime
"""

import os
import json
import logging
import hashlib
from pathlib import Path
from typing import Dict, List, Optional, Any, Set
from dataclasses import dataclass, field
from datetime import datetime, timezone
from collections import defaultdict
from enum import Enum
import threading

logger = logging.getLogger(__name__)


class FindingSource(Enum):
    SAST = "sast"
    SCA = "sca"
    SECRETS = "secrets"
    CONTAINER = "container"
    IaC = "iac"
    DAST = "dast"
    RUNTIME = "runtime"
    CLOUD = "cloud"
    K8S = "k8s"
    API = "api"
    DEPENDENCY = "dependency"
    LICENSE = "license"


class RiskLevel(Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class AssetType(Enum):
    REPOSITORY = "repository"
    APPLICATION = "application"
    SERVICE = "service"
    CONTAINER_IMAGE = "container_image"
    INFRASTRUCTURE = "infrastructure"
    API_ENDPOINT = "api_endpoint"
    DATABASE = "database"
    DATA_PIPELINE = "data_pipeline"
    LAMBDA_FUNCTION = "lambda_function"
    K8S_WORKLOAD = "k8s_workload"


@dataclass
class UnifiedFinding:
    finding_id: str
    source: FindingSource
    scanner: str
    rule_id: str
    title: str
    description: str
    severity: RiskLevel
    cvss_score: Optional[float] = None
    cwe: List[str] = field(default_factory=list)
    cve: List[str] = field(default_factory=list)
    owasp_category: str = ""
    asset_id: str = ""
    asset_type: AssetType = AssetType.REPOSITORY
    asset_name: str = ""
    file_path: str = ""
    line_number: Optional[int] = None
    commit_sha: str = ""
    branch: str = ""
    repository: str = ""
    owner: str = ""
    first_seen: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    last_seen: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    status: str = "open"  # open, triaged, fixed, risk_accepted, false_positive
    risk_score: float = 0.0
    exploitability: float = 0.0
    impact: float = 0.0
    reachability: str = "unknown"  # reachable, potentially_reachable, unreachable, unknown
    exploit_available: bool = False
    fix_available: bool = False
    fix_version: str = ""
    remediation_effort: str = "unknown"  # low, medium, high
    tags: List[str] = field(default_factory=list)
    labels: Dict[str, str] = field(default_factory=dict)
    metadata: Dict[str, Any] = field(default_factory=dict)
    correlations: List[str] = field(default_factory=list)  # Related finding IDs
    attack_paths: List[str] = field(default_factory=list)  # Attack path IDs


@dataclass
class Asset:
    asset_id: str
    asset_type: AssetType
    name: str
    description: str = ""
    owner: str = ""
    team: str = ""
    criticality: str = "medium"  # critical, high, medium, low
    environment: str = "production"  # production, staging, development
    tags: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)
    findings: List[str] = field(default_factory=list)  # Finding IDs
    risk_score: float = 0.0
    last_scan: str = ""
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    updated_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


@dataclass
class Application:
    app_id: str
    name: str
    description: str = ""
    owner: str = ""
    team: str = ""
    business_criticality: str = "medium"
    repositories: List[str] = field(default_factory=list)
    services: List[str] = field(default_factory=list)
    infrastructure: List[str] = field(default_factory=list)
    data_flows: List[str] = field(default_factory=list)
    compliance_frameworks: List[str] = field(default_factory=list)
    risk_score: float = 0.0
    sla_tier: str = "tier2"  # tier1, tier2, tier3
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    updated_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


@dataclass
class RiskProfile:
    profile_id: str
    entity_type: str  # application, asset, repository, team
    entity_id: str
    overall_risk: float
    risk_breakdown: Dict[str, float] = field(default_factory=dict)
    by_severity: Dict[str, int] = field(default_factory=dict)
    by_source: Dict[str, int] = field(default_factory=dict)
    by_cwe: Dict[str, int] = field(default_factory=dict)
    trend: str = "stable"  # increasing, decreasing, stable
    last_calculated: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    top_risks: List[str] = field(default_factory=list)  # Finding IDs
    risk_appetite: str = "medium"  # low, medium, high
    exceptions: List[str] = field(default_factory=list)  # Exception IDs


class ASPMEngine:
    """
    Application Security Posture Management Engine
    Unifies findings across all sources and calculates unified risk.
    """
    
    def __init__(self, config: Dict[str, Any] = None):
        self.config = config or {}
        self.findings: Dict[str, UnifiedFinding] = {}
        self.assets: Dict[str, Asset] = {}
        self.applications: Dict[str, Application] = {}
        self.risk_profiles: Dict[str, RiskProfile] = {}
        self.correlations: Dict[str, Set[str]] = defaultdict(set)  # finding_id -> related finding_ids
        self.attack_paths: Dict[str, List[str]] = defaultdict(list)  # finding_id -> attack_path_ids
        
        # Risk calculation weights
        self.severity_weights = {
            RiskLevel.CRITICAL: 10.0,
            RiskLevel.HIGH: 7.0,
            RiskLevel.MEDIUM: 4.0,
            RiskLevel.LOW: 1.0,
            RiskLevel.INFO: 0.1
        }
        
        self.source_weights = {
            FindingSource.RUNTIME: 1.5,
            FindingSource.DAST: 1.3,
            FindingSource.SAST: 1.2,
            FindingSource.SECRETS: 1.4,
            FindingSource.CONTAINER: 1.1,
            FindingSource.IaC: 1.1,
            FindingSource.SCA: 1.0,
            FindingSource.CLOUD: 1.0,
            FindingSource.K8S: 1.0,
            FindingSource.LICENSE: 0.5,
        }
        
        self.asset_criticality_weights = {
            "critical": 2.0,
            "high": 1.5,
            "medium": 1.0,
            "low": 0.5
        }
        
        self._lock = threading.RLock()
    
    def add_finding(self, finding: UnifiedFinding) -> str:
        """Add or update a finding."""
        with self._lock:
            # Calculate risk score
            finding.risk_score = self._calculate_finding_risk(finding)
            
            # Check for correlations
            self._find_correlations(finding)
            
            self.findings[finding.finding_id] = finding
            
            # Update asset
            if finding.asset_id:
                self._update_asset_from_finding(finding)
            
            # Invalidate risk profiles
            self._invalidate_risk_profiles(finding.asset_id, finding.repository)
            
            return finding.finding_id
    
    def add_finding_batch(self, findings: List[UnifiedFinding]) -> int:
        """Add multiple findings."""
        count = 0
        for finding in findings:
            self.add_finding(finding)
            count += 1
        return count
    
    def _calculate_finding_risk(self, finding: UnifiedFinding) -> float:
        """Calculate unified risk score for a finding."""
        base_score = self.severity_weights.get(finding.severity, 1.0)
        
        # Apply source weight
        source_weight = self.source_weights.get(finding.source, 1.0)
        
        # CVSS modifier
        cvss_modifier = 1.0
        if finding.cvss_score:
            cvss_modifier = finding.cvss_score / 10.0
        
        # Exploitability modifier
        exploit_mod = 1.0 + finding.exploitability
        
        # Reachability modifier
        reach_mod = {
            "reachable": 1.5,
            "potentially_reachable": 1.2,
            "unreachable": 0.5,
            "unknown": 1.0
        }.get(finding.reachability, 1.0)
        
        # Exploit available boost
        exploit_boost = 1.3 if finding.exploit_available else 1.0
        
        # Fix available reduction
        fix_reduction = 0.8 if finding.fix_available else 1.0
        
        # Asset criticality
        asset = self.assets.get(finding.asset_id)
        asset_mult = self.asset_criticality_weights.get(
            asset.criticality if asset else "medium", 1.0
        )
        
        risk = (base_score * source_weight * cvss_modifier * 
                exploit_mod * reach_mod * exploit_boost * 
                fix_reduction * asset_mult)
        
        return min(risk, 100.0)  # Cap at 100
    
    def _find_correlations(self, finding: UnifiedFinding):
        """Find correlations with existing findings."""
        with self._lock:
            for existing_id, existing in self.findings.items():
                if existing_id == finding.finding_id:
                    continue
                
                correlation_score = self._calculate_correlation(finding, existing)
                
                if correlation_score > 0.7:  # High correlation threshold
                    self.correlations[finding.finding_id].add(existing_id)
                    self.correlations[existing_id].add(finding.finding_id)
                    finding.correlations.append(existing_id)
                    existing.correlations.append(finding.finding_id)
    
    def _calculate_correlation(self, f1: UnifiedFinding, f2: UnifiedFinding) -> float:
        """Calculate correlation between two findings."""
        score = 0.0
        
        # Same file/location
        if f1.file_path and f1.file_path == f2.file_path:
            score += 0.4
            if f1.line_number and f2.line_number and abs(f1.line_number - f2.line_number) < 5:
                score += 0.2
        
        # Same repository
        if f1.repository and f1.repository == f2.repository:
            score += 0.2
        
        # Same CWE
        common_cwe = set(f1.cwe) & set(f2.cwe)
        if common_cwe:
            score += 0.3 * min(len(common_cwe) / 5, 1.0)
        
        # Same CVE
        common_cve = set(f1.cve) & set(f2.cve)
        if common_cve:
            score += 0.5
        
        # Same asset
        if f1.asset_id and f1.asset_id == f2.asset_id:
            score += 0.3
        
        # Same commit
        if f1.commit_sha and f1.commit_sha == f2.commit_sha:
            score += 0.4
        
        return min(score, 1.0)
    
    def _update_asset_from_finding(self, finding: UnifiedFinding):
        """Update or create asset from finding."""
        asset_id = finding.asset_id or finding.repository or "unknown"
        
        if asset_id not in self.assets:
            self.assets[asset_id] = Asset(
                asset_id=asset_id,
                asset_type=AssetType.REPOSITORY,
                name=finding.repository or finding.asset_name or asset_id,
                owner=finding.owner,
                findings=[finding.finding_id]
            )
        else:
            asset = self.assets[asset_id]
            if finding.finding_id not in asset.findings:
                asset.findings.append(finding.finding_id)
            asset.updated_at = datetime.now(timezone.utc).isoformat()
            asset.risk_score = self._calculate_asset_risk(asset)
    
    def _calculate_asset_risk(self, asset: Asset) -> float:
        """Calculate risk score for an asset."""
        if not asset.findings:
            return 0.0
        
        total_risk = 0.0
        for finding_id in asset.findings:
            finding = self.findings.get(finding_id)
            if finding:
                total_risk += finding.risk_score
        
        # Apply criticality modifier
        criticality_mult = self.asset_criticality_weights.get(asset.criticality, 1.0)
        
        return min(total_risk * criticality_mult, 1000.0)
    
    def _invalidate_risk_profiles(self, asset_id: str = None, repository: str = None):
        """Invalidate affected risk profiles."""
        # Simple approach: clear all profiles (would be more granular in production)
        self.risk_profiles.clear()
    
    def register_asset(self, asset: Asset):
        """Register an asset."""
        with self._lock:
            self.assets[asset.asset_id] = asset
    
    def register_application(self, app: Application):
        """Register an application."""
        with self._lock:
            self.applications[app.app_id] = app
    
    def get_finding(self, finding_id: str) -> Optional[UnifiedFinding]:
        return self.findings.get(finding_id)
    
    def search_findings(self, filters: Dict = None, limit: int = 100) -> List[UnifiedFinding]:
        """Search findings with filters."""
        with self._lock:
            results = list(self.findings.values())
            
            if filters:
                if 'severity' in filters:
                    severities = filters['severity'] if isinstance(filters['severity'], list) else [filters['severity']]
                    results = [f for f in results if f.severity in severities]
                
                if 'source' in filters:
                    sources = filters['source'] if isinstance(filters['source'], list) else [filters['source']]
                    results = [f for f in results if f.source in sources]
                
                if 'asset_id' in filters:
                    results = [f for f in results if f.asset_id == filters['asset_id']]
                
                if 'repository' in filters:
                    results = [f for f in results if f.repository == filters['repository']]
                
                if 'status' in filters:
                    statuses = filters['status'] if isinstance(filters['status'], list) else [filters['status']]
                    results = [f for f in results if f.status in statuses]
                
                if 'cwe' in filters:
                    cwes = filters['cwe'] if isinstance(filters['cwe'], list) else [filters['cwe']]
                    results = [f for f in results if any(c in f.cwe for c in cwes)]
                
                if 'cve' in filters:
                    cves = filters['cve'] if isinstance(filters['cve'], list) else [filters['cve']]
                    results = [f for f in results if any(c in f.cve for c in cves)]
                
                if 'min_risk' in filters:
                    results = [f for f in results if f.risk_score >= filters['min_risk']]
            
            # Sort by risk score descending
            results.sort(key=lambda f: f.risk_score, reverse=True)
            return results[:limit]
    
    def get_asset(self, asset_id: str) -> Optional[Asset]:
        return self.assets.get(asset_id)
    
    def get_application(self, app_id: str) -> Optional[Application]:
        return self.applications.get(app_id)
    
    def calculate_risk_profile(self, entity_type: str, entity_id: str) -> RiskProfile:
        """Calculate risk profile for an entity."""
        profile_id = f"{entity_type}_{entity_id}"
        
        # Check cache
        if profile_id in self.risk_profiles:
            profile = self.risk_profiles[profile_id]
            # Check if stale (older than 1 hour)
            last_calc = datetime.fromisoformat(profile.last_calculated.replace('Z', '+00:00'))
            if (datetime.now(timezone.utc) - last_calc).total_seconds() < 3600:
                return profile
        
        # Calculate new profile
        if entity_type == "asset":
            asset = self.assets.get(entity_id)
            findings = [self.findings[fid] for fid in asset.findings if fid in self.findings] if asset else []
        elif entity_type == "application":
            app = self.applications.get(entity_id)
            findings = []
            for repo_id in app.repositories:
                for finding in self.findings.values():
                    if finding.repository == repo_id:
                        findings.append(finding)
        elif entity_type == "repository":
            findings = [f for f in self.findings.values() if f.repository == entity_id]
        else:
            findings = []
        
        # Calculate risk breakdown
        by_severity = defaultdict(int)
        by_source = defaultdict(int)
        by_cwe = defaultdict(int)
        total_risk = 0.0
        top_risks = []
        
        for finding in findings:
            by_severity[finding.severity.value] += 1
            by_source[finding.source.value] += 1
            for cwe in finding.cwe:
                by_cwe[cwe] += 1
            total_risk += finding.risk_score
        
        # Get top risks
        sorted_findings = sorted(findings, key=lambda f: f.risk_score, reverse=True)
        top_risks = [f.finding_id for f in sorted_findings[:10]]
        
        # Determine trend (simplified)
        trend = "stable"
        
        profile = RiskProfile(
            profile_id=profile_id,
            entity_type=entity_type,
            entity_id=entity_id,
            overall_risk=min(total_risk, 1000.0),
            risk_breakdown={
                "by_severity": dict(by_severity),
                "by_source": dict(by_source),
                "total_findings": len(findings)
            },
            by_severity=dict(by_severity),
            by_source=dict(by_source),
            by_cwe=dict(by_cwe),
            trend=trend,
            top_risks=top_risks
        )
        
        self.risk_profiles[profile_id] = profile
        return profile
    
    def get_dashboard_data(self) -> Dict[str, Any]:
        """Get aggregated dashboard data."""
        with self._lock:
            total_findings = len(self.findings)
            open_findings = len([f for f in self.findings.values() if f.status == "open"])
            
            by_severity = defaultdict(int)
            by_source = defaultdict(int)
            by_asset_type = defaultdict(int)
            
            for finding in self.findings.values():
                by_severity[finding.severity.value] += 1
                by_source[finding.source.value] += 1
            
            for asset in self.assets.values():
                by_asset_type[asset.asset_type.value] += 1
            
            # Top risk assets
            top_assets = sorted(self.assets.values(), key=lambda a: a.risk_score, reverse=True)[:10]
            
            # Top risk findings
            top_findings = sorted(self.findings.values(), key=lambda f: f.risk_score, reverse=True)[:10]
            
            return {
                "summary": {
                    "total_findings": total_findings,
                    "open_findings": open_findings,
                    "total_assets": len(self.assets),
                    "total_applications": len(self.applications),
                    "critical_findings": by_severity.get("critical", 0),
                    "high_findings": by_severity.get("high", 0)
                },
                "by_severity": dict(by_severity),
                "by_source": dict(by_source),
                "by_asset_type": dict(by_asset_type),
                "top_assets": [
                    {"asset_id": a.asset_id, "name": a.name, "risk_score": a.risk_score, "findings": len(a.findings)}
                    for a in top_assets
                ],
                "top_findings": [
                    {"finding_id": f.finding_id, "title": f.title, "risk_score": f.risk_score, "severity": f.severity.value}
                    for f in top_findings
                ]
            }
    
    def export_findings(self, format: str = "json", filters: Dict = None) -> str:
        """Export findings in specified format."""
        findings = self.search_findings(filters)
        
        if format == "json":
            return json.dumps([{
                "finding_id": f.finding_id,
                "source": f.source.value,
                "scanner": f.scanner,
                "rule_id": f.rule_id,
                "title": f.title,
                "description": f.description,
                "severity": f.severity.value,
                "cvss_score": f.cvss_score,
                "cwe": f.cwe,
                "cve": f.cve,
                "asset_id": f.asset_id,
                "asset_type": f.asset_type.value,
                "file_path": f.file_path,
                "line_number": f.line_number,
                "repository": f.repository,
                "branch": f.branch,
                "commit_sha": f.commit_sha,
                "risk_score": f.risk_score,
                "status": f.status,
                "first_seen": f.first_seen,
                "last_seen": f.last_seen,
                "fix_available": f.fix_available,
                "fix_version": f.fix_version,
                "metadata": f.metadata
            } for f in findings], indent=2)
        
        elif format == "sarif":
            # Simplified SARIF export
            sarif = {
                "version": "2.1.0",
                "$schema": "https://schemastore.org/schemas/json/sarif-2.1.0.json",
                "runs": [{
                    "tool": {"driver": {"name": "GitShield ASPM"}},
                    "results": []
                }]
            }
            
            for finding in findings:
                sarif["runs"][0]["results"].append({
                    "ruleId": finding.rule_id,
                    "level": self._severity_to_sarif(finding.severity),
                    "message": {"text": finding.description},
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": {"uri": finding.file_path},
                            "region": {"startLine": finding.line_number} if finding.line_number else {}
                        }
                    }],
                    "properties": {
                        "riskScore": finding.risk_score,
                        "findingId": finding.finding_id,
                        "source": finding.source.value
                    }
                })
            
            return json.dumps(sarif, indent=2)
        
        elif format == "csv":
            import csv
            import io
            output = io.StringIO()
            writer = csv.writer(output)
            writer.writerow(["Finding ID", "Source", "Rule ID", "Title", "Severity", "Risk Score", 
                           "Repository", "File Path", "Line", "Status", "First Seen", "Last Seen"])
            for f in findings:
                writer.writerow([
                    f.finding_id, f.source.value, f.rule_id, f.title, f.severity.value,
                    f.risk_score, f.repository, f.file_path, f.line_number or "",
                    f.status, f.first_seen, f.last_seen
                ])
            return output.getvalue()
        
        return ""
    
    def _severity_to_sarif(self, severity: RiskLevel) -> str:
        mapping = {
            RiskLevel.CRITICAL: "error",
            RiskLevel.HIGH: "error",
            RiskLevel.MEDIUM: "warning",
            RiskLevel.LOW: "note",
            RiskLevel.INFO: "note"
        }
        return mapping.get(severity, "note")
    
    def get_correlated_findings(self, finding_id: str) -> List[UnifiedFinding]:
        """Get findings correlated with a given finding."""
        correlated_ids = self.correlations.get(finding_id, set())
        return [self.findings[fid] for fid in correlated_ids if fid in self.findings]
    
    def get_attack_paths_for_finding(self, finding_id: str) -> List[str]:
        return self.attack_paths.get(finding_id, [])
    
    def add_attack_path_correlation(self, finding_id: str, attack_path_id: str):
        self.attack_paths[finding_id].append(attack_path_id)


def create_aspm_engine(config: Dict = None) -> ASPMEngine:
    return ASPMEngine(config)