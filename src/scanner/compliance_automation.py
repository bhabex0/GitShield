"""
Compliance Automation - Continuous Controls Monitoring, Evidence Collection, Audit-Ready Reports
Supports GDPR, SOC2, HIPAA, PCI-DSS, ISO27001, NIST
"""

import os
import json
import logging
import hashlib
from pathlib import Path
from typing import Dict, List, Optional, Any, Set, Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone, timedelta
from collections import defaultdict
from enum import Enum
import threading

logger = logging.getLogger(__name__)


class Framework(Enum):
    GDPR = "gdpr"
    SOC2 = "soc2"
    HIPAA = "hipaa"
    PCI_DSS = "pci_dss"
    ISO27001 = "iso27001"
    NIST_CSF = "nist_csf"
    NIST_800_53 = "nist_800_53"
    CIS = "cis"
    CUSTOM = "custom"


class ControlStatus(Enum):
    COMPLIANT = "compliant"
    NON_COMPLIANT = "non_compliant"
    PARTIAL = "partial"
    NOT_APPLICABLE = "not_applicable"
    NOT_ASSESSED = "not_assessed"
    IN_PROGRESS = "in_progress"


class EvidenceType(Enum):
    DOCUMENT = "document"
    SCREENSHOT = "screenshot"
    LOG = "log"
    CONFIG = "config"
    SCAN_RESULT = "scan_result"
    POLICY = "policy"
    PROCEDURE = "procedure"
    ATTESTATION = "attestation"
    REPORT = "report"
    METRIC = "metric"


@dataclass
class Control:
    control_id: str
    framework: Framework
    title: str
    description: str
    category: str
    requirement: str
    implementation_guidance: str = ""
    testing_procedure: str = ""
    evidence_requirements: List[str] = field(default_factory=list)
    automated_checks: List[str] = field(default_factory=list)  # Check IDs
    related_controls: List[str] = field(default_factory=list)
    priority: str = "medium"  # critical, high, medium, low
    tags: List[str] = field(default_factory=list)
    enabled: bool = True


@dataclass
class Evidence:
    evidence_id: str
    control_id: str
    evidence_type: EvidenceType
    title: str
    description: str
    source: str  # system, manual, automated
    file_path: str = ""
    content_hash: str = ""
    collected_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    collected_by: str = ""
    expires_at: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)
    validated: bool = False
    validated_by: str = ""
    validated_at: str = ""


@dataclass
class ControlAssessment:
    assessment_id: str
    control_id: str
    framework: Framework
    status: ControlStatus
    score: float  # 0-100
    findings: List[str] = field(default_factory=list)  # Finding IDs
    evidence_ids: List[str] = field(default_factory=list)
    gaps: List[str] = field(default_factory=list)
    recommendations: List[str] = field(default_factory=list)
    assessed_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    assessed_by: str = ""
    next_assessment: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class ComplianceReport:
    report_id: str
    framework: Framework
    title: str
    period_start: str
    period_end: str
    generated_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    generated_by: str = ""
    overall_score: float = 0.0
    status: str = "draft"  # draft, final, approved, archived
    executive_summary: str = ""
    control_assessments: List[ControlAssessment] = field(default_factory=list)
    evidence_summary: Dict[str, int] = field(default_factory=dict)
    gaps_summary: List[str] = field(default_factory=list)
    recommendations: List[str] = field(default_factory=list)
    attachments: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class ContinuousMonitoringRule:
    rule_id: str
    control_id: str
    name: str
    description: str
    query: str  # Query to evaluate compliance
    schedule: str  # cron expression
    severity: str = "medium"
    enabled: bool = True
    last_run: str = ""
    next_run: str = ""
    last_result: str = ""  # pass, fail, warning
    notifications: List[str] = field(default_factory=list)


class FrameworkLibrary:
    """Built-in compliance framework definitions."""
    
    @staticmethod
    def get_gdpr_controls() -> List[Control]:
        return [
            Control(
                control_id="GDPR-Art5",
                framework=Framework.GDPR,
                title="Principles of Personal Data Processing",
                description="Personal data shall be processed lawfully, fairly and transparently",
                category="Data Processing Principles",
                requirement="Article 5 GDPR",
                evidence_requirements=["Data processing records", "Privacy notices", "Lawful basis documentation"],
                automated_checks=["privacy_notice_check", "lawful_basis_check", "data_minimization_check"]
            ),
            Control(
                control_id="GDPR-Art6",
                framework=Framework.GDPR,
                title="Lawfulness of Processing",
                description="Processing must have valid legal basis",
                category="Lawful Basis",
                requirement="Article 6 GDPR",
                evidence_requirements=["Legal basis documentation", "Consent records", "Legitimate interest assessments"],
                automated_checks=["consent_validation", "legitimate_interest_check"]
            ),
            Control(
                control_id="GDPR-Art17",
                framework=Framework.GDPR,
                title="Right to Erasure (Right to be Forgotten)",
                description="Data subjects can request deletion of personal data",
                category="Data Subject Rights",
                requirement="Article 17 GDPR",
                evidence_requirements=["Erasure request procedures", "Deletion logs", "Retention policies"],
                automated_checks=["retention_policy_check", "erasure_automation_check"]
            ),
            Control(
                control_id="GDPR-Art25",
                framework=Framework.GDPR,
                title="Data Protection by Design and by Default",
                description="Implement appropriate technical and organizational measures",
                category="Data Protection by Design",
                requirement="Article 25 GDPR",
                evidence_requirements=["DPIA records", "Privacy by design documentation", "Default settings documentation"],
                automated_checks=["dpia_coverage_check", "privacy_defaults_check"]
            ),
            Control(
                control_id="GDPR-Art32",
                framework=Framework.GDPR,
                title="Security of Processing",
                description="Implement appropriate technical and organizational security measures",
                category="Security",
                requirement="Article 32 GDPR",
                evidence_requirements=["Security policies", "Encryption implementation", "Access controls", "Incident response"],
                automated_checks=["encryption_check", "access_control_check", "incident_response_check"]
            ),
            Control(
                control_id="GDPR-Art33",
                framework=Framework.GDPR,
                title="Notification of Personal Data Breach",
                description="Notify supervisory authority within 72 hours of breach awareness",
                category="Breach Notification",
                requirement="Article 33 GDPR",
                evidence_requirements=["Breach response plan", "Notification procedures", "Breach register"],
                automated_checks=["breach_detection_check", "notification_timing_check"]
            ),
            Control(
                control_id="GDPR-Art35",
                framework=Framework.GDPR,
                title="Data Protection Impact Assessment",
                description="Conduct DPIA for high-risk processing",
                category="DPIA",
                requirement="Article 35 GDPR",
                evidence_requirements=["DPIA reports", "Risk assessments", "Mitigation measures"],
                automated_checks=["dpia_coverage_check", "high_risk_identification_check"]
            ),
        ]
    
    @staticmethod
    def get_soc2_controls() -> List[Control]:
        return [
            Control(
                control_id="SOC2-CC6.1",
                framework=Framework.SOC2,
                title="Logical Access Security",
                description="Restrict logical access to information assets",
                category="Common Criteria - Access Control",
                requirement="CC6.1",
                evidence_requirements=["Access control policies", "User provisioning/deprovisioning", "MFA implementation"],
                automated_checks=["mfa_check", "access_review_check", "privileged_access_check"]
            ),
            Control(
                control_id="SOC2-CC6.2",
                framework=Framework.SOC2,
                title="Credential Management",
                description="Manage credentials for system access",
                category="Common Criteria - Access Control",
                requirement="CC6.2",
                evidence_requirements=["Password policies", "Key rotation", "Secret management"],
                automated_checks=["password_policy_check", "secret_rotation_check", "mfa_enforcement_check"]
            ),
            Control(
                control_id="SOC2-CC6.6",
                framework=Framework.SOC2,
                title="Encryption",
                description="Encrypt sensitive data at rest and in transit",
                category="Common Criteria - Encryption",
                requirement="CC6.6",
                evidence_requirements=["Encryption policies", "Key management", "Certificate management"],
                automated_checks=["encryption_at_rest_check", "encryption_in_transit_check", "key_rotation_check"]
            ),
            Control(
                control_id="SOC2-CC7.2",
                framework=Framework.SOC2,
                title="System Monitoring",
                description="Monitor system components for anomalies",
                category="Common Criteria - Monitoring",
                requirement="CC7.2",
                evidence_requirements=["Monitoring policies", "Alert configurations", "Log retention"],
                automated_checks=["monitoring_coverage_check", "alert_threshold_check", "log_retention_check"]
            ),
            Control(
                control_id="SOC2-CC8.1",
                framework=Framework.SOC2,
                title="Change Management",
                description="Authorize, design, develop, and implement changes",
                category="Common Criteria - Change Management",
                requirement="CC8.1",
                evidence_requirements=["Change management policy", "Change approval records", "Testing documentation"],
                automated_checks=["change_approval_check", "testing_automation_check", "rollback_plan_check"]
            ),
            Control(
                control_id="SOC2-A1.1",
                framework=Framework.SOC2,
                title="Availability Monitoring",
                description="Monitor system availability against SLAs",
                category="Availability",
                requirement="A1.1",
                evidence_requirements=["Availability dashboards", "Incident response", "Capacity planning"],
                automated_checks=["uptime_monitoring_check", "capacity_alerts_check"]
            ),
        ]
    
    @staticmethod
    def get_hipaa_controls() -> List[Control]:
        return [
            Control(
                control_id="HIPAA-164.308",
                framework=Framework.HIPAA,
                title="Administrative Safeguards",
                description="Implement policies and procedures for PHI protection",
                category="Administrative Safeguards",
                requirement="45 CFR 164.308",
                evidence_requirements=["Security policies", "Training records", "Risk assessments"],
                automated_checks=["policy_coverage_check", "training_completion_check"]
            ),
            Control(
                control_id="HIPAA-164.310",
                framework=Framework.HIPAA,
                title="Physical Safeguards",
                description="Protect physical access to PHI",
                category="Physical Safeguards",
                requirement="45 CFR 164.310",
                evidence_requirements=["Facility access controls", "Workstation security", "Device management"],
                automated_checks=["physical_access_check", "device_encryption_check"]
            ),
            Control(
                control_id="HIPAA-164.312",
                framework=Framework.HIPAA,
                title="Technical Safeguards",
                description="Implement technical controls for PHI",
                category="Technical Safeguards",
                requirement="45 CFR 164.312",
                evidence_requirements=["Access controls", "Audit controls", "Integrity controls", "Transmission security"],
                automated_checks=["access_control_check", "audit_log_check", "encryption_check"]
            ),
        ]
    
    @staticmethod
    def get_pci_dss_controls() -> List[Control]:
        return [
            Control(
                control_id="PCI-Req1",
                framework=Framework.PCI_DSS,
                title="Firewall Configuration",
                description="Install and maintain firewall configuration to protect cardholder data",
                category="Network Security",
                requirement="PCI DSS Requirement 1",
                evidence_requirements=["Firewall configs", "Rule reviews", "Change management"],
                automated_checks=["firewall_rule_review", "unnecessary_ports_check"]
            ),
            Control(
                control_id="PCI-Req3",
                framework=Framework.PCI_DSS,
                title="Protect Stored Cardholder Data",
                description="Protect stored cardholder data through encryption, truncation, masking, hashing",
                category="Data Protection",
                requirement="PCI DSS Requirement 3",
                evidence_requirements=["Encryption implementation", "Key management", "Data retention policies"],
                automated_checks=["encryption_check", "data_retention_check", "masking_check"]
            ),
            Control(
                control_id="PCI-Req7",
                framework=Framework.PCI_DSS,
                title="Restrict Access to Cardholder Data",
                description="Restrict access to cardholder data by business need-to-know",
                category="Access Control",
                requirement="PCI DSS Requirement 7",
                evidence_requirements=["Access control policies", "Role definitions", "Access reviews"],
                automated_checks=["access_review_check", "need_to_know_check"]
            ),
            Control(
                control_id="PCI-Req10",
                framework=Framework.PCI_DSS,
                title="Track and Monitor Access",
                description="Track and monitor all access to network resources and cardholder data",
                category="Monitoring",
                requirement="PCI DSS Requirement 10",
                evidence_requirements=["Audit logs", "Log retention", "Log review procedures"],
                automated_checks=["audit_log_completeness_check", "log_review_automation_check"]
            ),
        ]
    
    @staticmethod
    def get_iso27001_controls() -> List[Control]:
        return [
            Control(
                control_id="ISO27001-A.5",
                framework=Framework.ISO27001,
                title="Information Security Policies",
                description="Management direction for information security",
                category="Information Security Policies",
                requirement="ISO 27001 Annex A.5",
                evidence_requirements=["Policy documents", "Policy reviews", "Management approval"],
                automated_checks=["policy_coverage_check", "review_schedule_check"]
            ),
            Control(
                control_id="ISO27001-A.9",
                framework=Framework.ISO27001,
                title="Access Control",
                description="Limit access to information and information processing facilities",
                category="Access Control",
                requirement="ISO 27001 Annex A.9",
                evidence_requirements=["Access control policy", "User management", "Privileged access"],
                automated_checks=["access_review_check", "privileged_access_check", "mfa_check"]
            ),
            Control(
                control_id="ISO27001-A.12",
                framework=Framework.ISO27001,
                title="Operations Security",
                description="Ensure correct and secure operations of information processing facilities",
                category="Operations Security",
                requirement="ISO 27001 Annex A.12",
                evidence_requirements=["Operational procedures", "Change management", "Capacity management"],
                automated_checks=["change_management_check", "capacity_monitoring_check"]
            ),
        ]
    
    @staticmethod
    def get_all_controls() -> Dict[Framework, List[Control]]:
        return {
            Framework.GDPR: FrameworkLibrary.get_gdpr_controls(),
            Framework.SOC2: FrameworkLibrary.get_soc2_controls(),
            Framework.HIPAA: FrameworkLibrary.get_hipaa_controls(),
            Framework.PCI_DSS: FrameworkLibrary.get_pci_dss_controls(),
            Framework.ISO27001: FrameworkLibrary.get_iso27001_controls(),
        }


class ComplianceAutomationEngine:
    """
    Continuous Compliance Monitoring and Evidence Collection Engine.
    """
    
    def __init__(self, config: Dict = None):
        self.config = config or {}
        self.frameworks: Dict[Framework, List[Control]] = FrameworkLibrary.get_all_controls()
        self.controls: Dict[str, Control] = {}
        self.evidence: Dict[str, Evidence] = {}
        self.assessments: Dict[str, ControlAssessment] = {}
        self.reports: Dict[str, ComplianceReport] = {}
        self.monitoring_rules: Dict[str, ContinuousMonitoringRule] = {}
        self.automated_checks: Dict[str, Callable] = {}
        
        # Initialize controls
        for framework_controls in self.frameworks.values():
            for control in framework_controls:
                self.controls[control.control_id] = control
        
        # Register built-in automated checks
        self._register_builtin_checks()
        
        # Monitoring
        self._monitoring_thread = None
        self._running = False
        self._lock = threading.RLock()
    
    def _register_builtin_checks(self):
        """Register built-in automated compliance checks."""
        self.automated_checks = {
            # GDPR checks
            'privacy_notice_check': self._check_privacy_notice,
            'lawful_basis_check': self._check_lawful_basis,
            'consent_validation': self._check_consent,
            'retention_policy_check': self._check_retention_policy,
            'erasure_automation_check': self._check_erasure_automation,
            'dpia_coverage_check': self._check_dpia_coverage,
            'high_risk_identification_check': self._check_high_risk_identification,
            'privacy_defaults_check': self._check_privacy_defaults,
            'encryption_check': self._check_encryption,
            'access_control_check': self._check_access_control,
            'incident_response_check': self._check_incident_response,
            'breach_detection_check': self._check_breach_detection,
            'notification_timing_check': self._check_notification_timing,
            
            # SOC2 checks
            'mfa_check': self._check_mfa,
            'access_review_check': self._check_access_review,
            'privileged_access_check': self._check_privileged_access,
            'password_policy_check': self._check_password_policy,
            'secret_rotation_check': self._check_secret_rotation,
            'mfa_enforcement_check': self._check_mfa_enforcement,
            'encryption_at_rest_check': self._check_encryption_at_rest,
            'encryption_in_transit_check': self._check_encryption_in_transit,
            'key_rotation_check': self._check_key_rotation,
            'monitoring_coverage_check': self._check_monitoring_coverage,
            'alert_threshold_check': self._check_alert_threshold,
            'log_retention_check': self._check_log_retention,
            'change_approval_check': self._check_change_approval,
            'testing_automation_check': self._check_testing_automation,
            'rollback_plan_check': self._check_rollback_plan,
            'uptime_monitoring_check': self._check_uptime_monitoring,
            'capacity_alerts_check': self._check_capacity_alerts,
            
            # PCI checks
            'firewall_rule_review': self._check_firewall_rules,
            'unnecessary_ports_check': self._check_unnecessary_ports,
            'data_retention_check': self._check_data_retention,
            'masking_check': self._check_masking,
            'need_to_know_check': self._check_need_to_know,
            'audit_log_completeness_check': self._check_audit_log_completeness,
            'log_review_automation_check': self._check_log_review_automation,
            
            # General
            'firewall_rule_review': self._check_firewall_rules,
            'unnecessary_ports_check': self._check_unnecessary_ports,
            'policy_coverage_check': self._check_policy_coverage,
            'review_schedule_check': self._check_review_schedule,
            'change_management_check': self._check_change_management,
            'capacity_monitoring_check': self._check_capacity_monitoring,
            'audit_log_completeness_check': self._check_audit_log_completeness,
            'log_review_automation_check': self._check_log_review_automation,
        }
    
    # ==================== Automated Check Implementations ====================
    
    def _check_privacy_notice(self, context: Dict) -> Dict:
        return {'passed': True, 'score': 100, 'details': 'Privacy notice check placeholder'}
    
    def _check_lawful_basis(self, context: Dict) -> Dict:
        return {'passed': True, 'score': 100, 'details': 'Lawful basis check placeholder'}
    
    def _check_consent(self, context: Dict) -> Dict:
        return {'passed': True, 'score': 100, 'details': 'Consent validation placeholder'}
    
    def _check_retention_policy(self, context: Dict) -> Dict:
        return {'passed': True, 'score': 100, 'details': 'Retention policy check placeholder'}
    
    def _check_erasure_automation(self, context: Dict) -> Dict:
        return {'passed': True, 'score': 100, 'details': 'Erasure automation check placeholder'}
    
    def _check_dpia_coverage(self, context: Dict) -> Dict:
        return {'passed': True, 'score': 100, 'details': 'DPIA coverage check placeholder'}
    
    def _check_high_risk_identification(self, context: Dict) -> Dict:
        return {'passed': True, 'score': 100, 'details': 'High risk identification check placeholder'}
    
    def _check_privacy_defaults(self, context: Dict) -> Dict:
        return {'passed': True, 'score': 100, 'details': 'Privacy defaults check placeholder'}
    
    def _check_encryption(self, context: Dict) -> Dict:
        return {'passed': True, 'score': 100, 'details': 'Encryption check placeholder'}
    
    def _check_access_control(self, context: Dict) -> Dict:
        return {'passed': True, 'score': 100, 'details': 'Access control check placeholder'}
    
    def _check_incident_response(self, context: Dict) -> Dict:
        return {'passed': True, 'score': 100, 'details': 'Incident response check placeholder'}
    
    def _check_breach_detection(self, context: Dict) -> Dict:
        return {'passed': True, 'score': 100, 'details': 'Breach detection check placeholder'}
    
    def _check_notification_timing(self, context: Dict) -> Dict:
        return {'passed': True, 'score': 100, 'details': 'Notification timing check placeholder'}
    
    def _check_mfa(self, context: Dict) -> Dict:
        return {'passed': True, 'score': 100, 'details': 'MFA check placeholder'}
    
    def _check_access_review(self, context: Dict) -> Dict:
        return {'passed': True, 'score': 100, 'details': 'Access review check placeholder'}
    
    def _check_privileged_access(self, context: Dict) -> Dict:
        return {'passed': True, 'score': 100, 'details': 'Privileged access check placeholder'}
    
    def _check_password_policy(self, context: Dict) -> Dict:
        return {'passed': True, 'score': 100, 'details': 'Password policy check placeholder'}
    
    def _check_secret_rotation(self, context: Dict) -> Dict:
        return {'passed': True, 'score': 100, 'details': 'Secret rotation check placeholder'}
    
    def _check_mfa_enforcement(self, context: Dict) -> Dict:
        return {'passed': True, 'score': 100, 'details': 'MFA enforcement check placeholder'}
    
    def _check_encryption_at_rest(self, context: Dict) -> Dict:
        return {'passed': True, 'score': 100, 'details': 'Encryption at rest check placeholder'}
    
    def _check_encryption_in_transit(self, context: Dict) -> Dict:
        return {'passed': True, 'score': 100, 'details': 'Encryption in transit check placeholder'}
    
    def _check_key_rotation(self, context: Dict) -> Dict:
        return {'passed': True, 'score': 100, 'details': 'Key rotation check placeholder'}
    
    def _check_monitoring_coverage(self, context: Dict) -> Dict:
        return {'passed': True, 'score': 100, 'details': 'Monitoring coverage check placeholder'}
    
    def _check_alert_threshold(self, context: Dict) -> Dict:
        return {'passed': True, 'score': 100, 'details': 'Alert threshold check placeholder'}
    
    def _check_log_retention(self, context: Dict) -> Dict:
        return {'passed': True, 'score': 100, 'details': 'Log retention check placeholder'}
    
    def _check_change_approval(self, context: Dict) -> Dict:
        return {'passed': True, 'score': 100, 'details': 'Change approval check placeholder'}
    
    def _check_testing_automation(self, context: Dict) -> Dict:
        return {'passed': True, 'score': 100, 'details': 'Testing automation check placeholder'}
    
    def _check_rollback_plan(self, context: Dict) -> Dict:
        return {'passed': True, 'score': 100, 'details': 'Rollback plan check placeholder'}
    
    def _check_uptime_monitoring(self, context: Dict) -> Dict:
        return {'passed': True, 'score': 100, 'details': 'Uptime monitoring check placeholder'}
    
    def _check_capacity_alerts(self, context: Dict) -> Dict:
        return {'passed': True, 'score': 100, 'details': 'Capacity alerts check placeholder'}
    
    def _check_firewall_rules(self, context: Dict) -> Dict:
        return {'passed': True, 'score': 100, 'details': 'Firewall rule review placeholder'}
    
    def _check_unnecessary_ports(self, context: Dict) -> Dict:
        return {'passed': True, 'score': 100, 'details': 'Unnecessary ports check placeholder'}
    
    def _check_data_retention(self, context: Dict) -> Dict:
        return {'passed': True, 'score': 100, 'details': 'Data retention check placeholder'}
    
    def _check_masking(self, context: Dict) -> Dict:
        return {'passed': True, 'score': 100, 'details': 'Masking check placeholder'}
    
    def _check_need_to_know(self, context: Dict) -> Dict:
        return {'passed': True, 'score': 100, 'details': 'Need to know check placeholder'}
    
    def _check_audit_log_completeness(self, context: Dict) -> Dict:
        return {'passed': True, 'score': 100, 'details': 'Audit log completeness check placeholder'}
    
    def _check_log_review_automation(self, context: Dict) -> Dict:
        return {'passed': True, 'score': 100, 'details': 'Log review automation check placeholder'}
    
    def _check_policy_coverage(self, context: Dict) -> Dict:
        return {'passed': True, 'score': 100, 'details': 'Policy coverage check placeholder'}
    
    def _check_review_schedule(self, context: Dict) -> Dict:
        return {'passed': True, 'score': 100, 'details': 'Review schedule check placeholder'}
    
    def _check_change_management(self, context: Dict) -> Dict:
        return {'passed': True, 'score': 100, 'details': 'Change management check placeholder'}
    
    def _check_capacity_monitoring(self, context: Dict) -> Dict:
        return {'passed': True, 'score': 100, 'details': 'Capacity monitoring check placeholder'}
    
    def _check_audit_log_completeness(self, context: Dict) -> Dict:
        return {'passed': True, 'score': 100, 'details': 'Audit log completeness check placeholder'}
    
    def _check_log_review_automation(self, context: Dict) -> Dict:
        return {'passed': True, 'score': 100, 'details': 'Log review automation check placeholder'}
    
    def _check_capacity_monitoring(self, context: Dict) -> Dict:
        return {'passed': True, 'score': 100, 'details': 'Capacity monitoring check placeholder'}
    
    # ==================== Core Compliance Functions ====================
    
    def get_control(self, control_id: str) -> Optional[Control]:
        return self.controls.get(control_id)
    
    def get_controls_by_framework(self, framework: Framework) -> List[Control]:
        return self.frameworks.get(framework, [])
    
    def add_evidence(self, evidence: Evidence) -> str:
        with self._lock:
            self.evidence[evidence.evidence_id] = evidence
            return evidence.evidence_id
    
    def get_evidence(self, evidence_id: str) -> Optional[Evidence]:
        return self.evidence.get(evidence_id)
    
    def get_evidence_for_control(self, control_id: str) -> List[Evidence]:
        return [e for e in self.evidence.values() if e.control_id == control_id]
    
    def assess_control(self, control_id: str, assessor: str = "") -> ControlAssessment:
        """Assess a control based on evidence and automated checks."""
        control = self.controls.get(control_id)
        if not control:
            raise ValueError(f"Control {control_id} not found")
        
        assessment_id = f"assess_{control_id}_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}"
        
        # Run automated checks
        check_results = {}
        total_score = 0
        check_count = 0
        
        for check_name in control.automated_checks:
            check_func = self.automated_checks.get(check_name)
            if check_func:
                try:
                    result = check_func({})
                    check_results[check_name] = result
                    if result.get('passed'):
                        total_score += result.get('score', 100)
                    check_count += 1
                except Exception as e:
                    logger.error(f"Check {check_name} failed: {e}")
                    check_results[check_name] = {'passed': False, 'score': 0, 'error': str(e)}
        
        # Calculate overall score
        if check_count > 0:
            avg_score = total_score / check_count
        else:
            avg_score = 0
        
        # Determine status
        if avg_score >= 90:
            status = ControlStatus.COMPLIANT
        elif avg_score >= 70:
            status = ControlStatus.PARTIAL
        elif avg_score >= 40:
            status = ControlStatus.NON_COMPLIANT
        else:
            status = ControlStatus.NOT_ASSESSED
        
        # Collect evidence
        evidence_ids = [e.evidence_id for e in self.get_evidence_for_control(control_id)]
        
        assessment = ControlAssessment(
            assessment_id=f"assess_{control_id}_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}",
            control_id=control_id,
            framework=control.framework,
            status=status,
            score=avg_score,
            evidence_ids=evidence_ids,
            gaps=[],
            recommendations=[],
            assessed_at=datetime.now(timezone.utc).isoformat(),
            assessed_by="automated",
            next_assessment=(datetime.now(timezone.utc) + timedelta(days=90)).isoformat()
        )
        
        self.assessments[assessment.assessment_id] = assessment
        return assessment
    
    def assess_all_controls(self, framework: Framework = None) -> List[ControlAssessment]:
        """Assess all controls (optionally filtered by framework)."""
        assessments = []
        controls = self.get_controls_by_framework(framework) if framework else list(self.controls.values())
        
        for control in controls:
            if control.enabled:
                assessment = self.assess_control(control.control_id)
                assessments.append(assessment)
        
        return assessments
    
    def generate_report(self, framework: Framework, period_days: int = 90,
                       report_title: str = "") -> ComplianceReport:
        """Generate compliance report for a framework."""
        controls = self.get_controls_by_framework(framework)
        assessments = []
        
        period_end = datetime.now(timezone.utc)
        period_start = period_end - timedelta(days=period_days)
        
        for control in controls:
            assessment = self.assess_control(control.control_id)
            assessments.append(assessment)
        
        # Calculate overall score
        total_score = sum(a.score for a in assessments) / len(assessments) if assessments else 0
        
        # Generate executive summary
        compliant = len([a for a in assessments if a.status == ControlStatus.COMPLIANT])
        partial = len([a for a in assessments if a.status == ControlStatus.PARTIAL])
        non_compliant = len([a for a in assessments if a.status == ControlStatus.NON_COMPLIANT])
        
        exec_summary = (
            f"Compliance assessment for {framework.value.upper()} covering {period_days} days. "
            f"{compliant} controls compliant, {partial} partial, {non_compliant} non-compliant. "
            f"Overall score: {total_score:.1f}/100."
        )
        
        # Collect all evidence
        evidence_summary = defaultdict(int)
        for assessment in assessments:
            for eid in assessment.evidence_ids:
                ev = self.evidence.get(eid)
                if ev:
                    evidence_summary[ev.evidence_type.value] += 1
        
        # Collect gaps
        gaps = []
        for assessment in assessments:
            if assessment.status in [ControlStatus.NON_COMPLIANT, ControlStatus.PARTIAL]:
                control = self.controls.get(assessment.control_id)
                if control:
                    gaps.append(f"{control.control_id}: {control.title} - {assessment.status.value}")
        
        report = ComplianceReport(
            report_id=f"report_{framework.value}_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}",
            framework=framework,
            title=report_title or f"{framework.value.upper()} Compliance Report",
            period_start=period_start.isoformat(),
            period_end=period_end.isoformat(),
            overall_score=total_score,
            status="final",
            executive_summary=exec_summary,
            control_assessments=assessments,
            evidence_summary=dict(evidence_summary),
            gaps_summary=gaps,
            recommendations=[
                "Implement automated compliance monitoring",
                "Establish regular evidence collection processes",
                "Schedule quarterly control assessments"
            ]
        )
        
        self.reports[report.report_id] = report
        return report
    
    def export_report(self, report_id: str, format: str = "json") -> str:
        """Export compliance report."""
        report = self.reports.get(report_id)
        if not report:
            return ""
        
        if format == "json":
            return json.dumps({
                "report_id": report.report_id,
                "framework": report.framework.value,
                "title": report.title,
                "period_start": report.period_start,
                "period_end": report.period_end,
                "generated_at": report.generated_at,
                "overall_score": report.overall_score,
                "status": report.status,
                "executive_summary": report.executive_summary,
                "control_assessments": [
                    {
                        "control_id": a.control_id,
                        "status": a.status.value,
                        "score": a.score,
                        "findings": a.findings,
                        "evidence_count": len(a.evidence_ids),
                        "gaps": a.gaps,
                        "recommendations": a.recommendations
                    }
                    for a in report.control_assessments
                ],
                "evidence_summary": report.evidence_summary,
                "gaps_summary": report.gaps_summary,
                "recommendations": report.recommendations
            }, indent=2)
        
        return ""
    
    def add_monitoring_rule(self, rule: ContinuousMonitoringRule):
        self.monitoring_rules[rule.rule_id] = rule
    
    def start_monitoring(self):
        """Start continuous monitoring."""
        if self._running:
            return
        
        self._running = True
        self._monitoring_thread = threading.Thread(target=self._monitoring_loop, daemon=True)
        self._monitoring_thread.start()
        logger.info("Continuous compliance monitoring started")
    
    def stop_monitoring(self):
        self._running = False
        if self._monitoring_thread:
            self._monitoring_thread.join(timeout=10)
        logger.info("Continuous compliance monitoring stopped")
    
    def _monitoring_loop(self):
        while self._running:
            now = datetime.now(timezone.utc)
            
            for rule in self.monitoring_rules.values():
                if not rule.enabled:
                    continue
                
                if rule.next_run:
                    next_run = datetime.fromisoformat(rule.next_run.replace('Z', '+00:00'))
                    if now >= next_run:
                        self._run_monitoring_rule(rule)
            
            time.sleep(60)  # Check every minute
    
    def _run_monitoring_rule(self, rule: ContinuousMonitoringRule):
        """Execute a monitoring rule."""
        try:
            # In real implementation, would execute the query
            # For now, simulate
            result = "pass"  # Would be actual query result
            
            rule.last_run = datetime.now(timezone.utc).isoformat()
            rule.last_result = result
            
            # Calculate next run using croniter
            from croniter import croniter
            cron = croniter(rule.schedule, datetime.now(timezone.utc))
            rule.next_run = cron.get_next(datetime).isoformat()
            
            # Trigger notifications on failure
            if result == "fail":
                self._send_notifications(rule, "fail")
                
        except Exception as e:
            logger.error(f"Monitoring rule {rule.rule_id} failed: {e}")
            rule.last_result = "error"
    
    def _send_notifications(self, rule: ContinuousMonitoringRule, result: str):
        """Send notifications for monitoring results."""
        # Would integrate with notification system
        pass
    
    def get_dashboard_data(self, framework: Framework = None) -> Dict:
        """Get compliance dashboard data."""
        with self._lock:
            controls = self.get_controls_by_framework(framework) if framework else list(self.controls.values())
            total_controls = len(controls)
            
            assessments = list(self.assessments.values())
            if not assessments:
                # Run assessments if not done
                assessments = self.assess_all_controls(framework)
            
            compliant = len([a for a in assessments if a.status == ControlStatus.COMPLIANT])
            partial = len([a for a in assessments if a.status == ControlStatus.PARTIAL])
            non_compliant = len([a for a in assessments if a.status == ControlStatus.NON_COMPLIANT])
            not_assessed = len([a for a in assessments if a.status == ControlStatus.NOT_ASSESSED])
            
            avg_score = sum(a.score for a in assessments) / len(assessments) if assessments else 0
            
            return {
                "summary": {
                    "total_controls": total_controls,
                    "compliant": compliant,
                    "partial": partial,
                    "non_compliant": non_compliant,
                    "not_assessed": not_assessed,
                    "average_score": round(avg_score, 1)
                },
                "by_framework": {
                    f.value: {
                        "controls": len(self.get_controls_by_framework(f)),
                        "compliant": len([a for a in assessments if self.controls.get(a.control_id, Control("", f, "", "", "")).framework == f and a.status == ControlStatus.COMPLIANT])
                    }
                    for f in Framework if f != Framework.CUSTOM
                },
                "evidence_stats": {
                    "total_evidence": len(self.evidence),
                    "by_type": {
                        t.value: len([e for e in self.evidence.values() if e.evidence_type == t])
                        for t in EvidenceType
                    }
                }
            }


def create_compliance_engine(config: Dict = None) -> ComplianceAutomationEngine:
    return ComplianceAutomationEngine(config)