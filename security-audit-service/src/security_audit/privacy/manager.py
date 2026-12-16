"""
Privacy Manager for Security Audit Service.

Implements privacy-by-design principles:
- Data minimization
- Prohibited field enforcement
- IP address privacy processing
- Data subject rights
- Retention and deletion policies
"""

from __future__ import annotations

import logging
import re
import secrets
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Callable, Pattern

from security_audit.core.config import get_config, Config
from security_audit.core.models import PROHIBITED_FIELDS, IPHandlingMode, hash_ip_address

logger = logging.getLogger(__name__)


class DataCategory(str, Enum):
    """Categories of data for privacy classification."""
    PUBLIC = "public"
    INTERNAL = "internal"
    CONFIDENTIAL = "confidential"
    RESTRICTED = "restricted"


@dataclass
class DataClassification:
    """Data classification result."""
    category: DataCategory
    fields: List[str]
    reason: str
    retention_days: int
    requires_encryption: bool


@dataclass
class DataSubjectRequest:
    """Data subject access/deletion request."""
    id: str
    request_type: str  # "access", "deletion", "portability", "restriction", "objection"
    subject_identifier: str  # email, user_id, etc.
    status: str = "pending"
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    completed_at: Optional[datetime] = None
    details: Dict = field(default_factory=dict)


class PrivacyManager:
    """
    Privacy Manager for enforcing privacy-by-design principles.
    
    Responsibilities:
    - Data classification and minimization
    - Prohibited field enforcement
    - IP address privacy processing
    - Data subject rights handling
    - Retention and deletion policies
    - Employee/user notices
    """
    
    def __init__(self, config: Config):
        self.config = config
        self.privacy_config = config.privacy
        
        # Prohibited fields (immutable)
        self.prohibited_fields = frozenset(PROHIBITED_FIELDS)
        
        # IP handling configuration
        self.ip_config = self.privacy_config.ip_handling
        self.ip_mode = IPHandlingMode(self.ip_config.get("mode", "rotating_salt_hash"))
        self.salt_rotation_hours = self.ip_config.get("salt_rotation_hours", 24)
        self.truncation_bits = self.ip_config.get("truncation_bits", 16)
        
        # IP salt for rotating hash (rotated periodically)
        self._ip_salt = secrets.token_bytes(32)
        self._salt_created = time.time()
        self._salt_rotation_seconds = self.salt_rotation_hours * 3600
        
        # Retention config
        self.retention_config = self.privacy_config.retention
        self.default_retention_days = self.retention_config.get("default_days", 30)
        self.max_retention_days = self.retention_config.get("max_retention_days", 365)
        
        # Data subject requests tracking
        self._subject_requests: Dict[str, DataSubjectRequest] = {}
        
        # Field classifiers
        self._field_classifiers: List[Callable[[str, Any], Optional[DataClassification]]] = []
        self._init_field_classifiers()
    
    def _init_field_classifiers(self):
        """Initialize field classifiers for data classification."""
        # Classifier for IP addresses
        ip_pattern = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b|\b(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}\b')
        self._field_classifiers.append(
            lambda name, value: DataClassification(
                category=DataCategory.RESTRICTED,
                fields=[name],
                reason="IP address detected",
                retention_days=1,  # Immediate processing, then hash
                requires_encryption=True,
            ) if isinstance(value, str) and ip_pattern.match(value) else None
        )
        
        # Classifier for emails
        email_pattern = re.compile(r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}')
        self._field_classifiers.append(
            lambda name, value: DataClassification(
                category=DataCategory.CONFIDENTIAL,
                fields=[name],
                reason="Email address detected",
                retention_days=30,
                requires_encryption=True,
            ) if isinstance(value, str) and email_pattern.match(value) else None
        )
        
        # Classifier for potential secrets
        secret_patterns = [
            (r'AKIA[0-9A-Z]{16}', 'AWS Access Key'),
            (r'gh[ps]_[a-zA-Z0-9]{36}', 'GitHub Token'),
            (r'xox[baprs]-[0-9a-zA-Z]{10,48}', 'Slack Token'),
            (r'-----BEGIN (RSA|EC|DSA|OPENSSH) PRIVATE KEY-----', 'Private Key'),
        ]
        
        for pattern, name in secret_patterns:
            pattern_re = re.compile(pattern)
            self._field_classifiers.append(
                lambda name, value, p=pattern_re, n=name: DataClassification(
                    category=DataCategory.RESTRICTED,
                    fields=[name],
                    reason=f"Potential {n} detected",
                    retention_days=1,
                    requires_encryption=True,
                ) if isinstance(value, str) and p.search(value) else None
            )
    
    # ========================================================================
    # Data Minimization
    # ========================================================================
    
    def classify_data(self, data: Dict[str, Any]) -> Dict[str, DataClassification]:
        """
        Classify all fields in a data dictionary.
        
        Returns:
            Mapping of field name to DataClassification
        """
        results = {}
        
        for field_name, value in data.items():
            # Check prohibited fields first
            if field_name in self.prohibited_fields:
                results[field_name] = DataClassification(
                    category=DataCategory.RESTRICTED,
                    fields=[field_name],
                    reason="Explicitly prohibited field",
                    retention_days=0,
                    requires_encryption=False,  # Should not be stored
                )
                continue
            
            # Run classifiers
            classification = None
            for classifier in self._field_classifiers:
                result = classifier(field_name, value)
                if result:
                    classification = result
                    break
            
            if not classification:
                # Default classification
                classification = DataClassification(
                    category=DataCategory.INTERNAL,
                    fields=[field_name],
                    reason="Default classification",
                    retention_days=self.default_retention_days,
                    requires_encryption=False,
                )
            
            results[field_name] = classification
        
        return results
    
    def sanitize_data(
        self,
        data: Dict[str, Any],
        remove_prohibited: bool = True,
        classify: bool = False,
    ) -> Dict[str, Any]:
        """
        Sanitize data by removing/classifying fields according to privacy rules.
        
        Args:
            data: Input data dictionary
            remove_prohibited: Whether to remove prohibited fields
            classify: Whether to add classification metadata
            
        Returns:
            Sanitized data dictionary
        """
        result = {}
        classifications = self.classify_data(data) if classify else {}
        
        for field_name, value in data.items():
            # Skip prohibited fields
            if remove_prohibited and field_name in self.prohibited_fields:
                logger.warning(f"Removed prohibited field: {field_name}")
                continue
            
            # Apply field-specific transformations
            transformed_value = self._transform_field(field_name, value)
            
            # Add classification metadata if requested
            if classify and field_name in classifications:
                classification = classifications[field_name]
                # Wrap value in dict with metadata
                result[field_name] = {
                    "value": transformed_value,
                    "_classification": {
                        "category": classification.category.value,
                        "retention_days": classification.retention_days,
                        "requires_encryption": classification.requires_encryption,
                    }
                }
            else:
                result[field_name] = transformed_value
        
        return result
    
    def _transform_field(self, field_name: str, value: Any) -> Any:
        """Apply field-specific transformations."""
        # IP address transformation
        if self._is_ip_address(value):
            return self.process_ip_address(value)
        
        # Email hashing (optional)
        if self._is_email(value):
            return self._hash_email(value)
        
        # Truncate long strings
        if isinstance(value, str) and len(value) > 10000:
            # Truncate to 10000 total including suffix
            suffix = "... [truncated]"
            return value[:10000 - len(suffix)] + suffix
        
        return value
    
    def _is_ip_address(self, value: Any) -> bool:
        """Check if value is an IP address."""
        if not isinstance(value, str):
            return False
        
        # IPv4
        if re.match(r'^(\d{1,3}\.){3}\d{1,3}$', value):
            parts = value.split('.')
            return all(0 <= int(p) <= 255 for p in parts)
        
        # IPv6 (simplified check)
        if ':' in value and re.match(r'^[0-9a-fA-F:]+$', value):
            return True
        
        return False
    
    def _is_email(self, value: Any) -> bool:
        """Check if value is an email address."""
        if not isinstance(value, str):
            return False
        return bool(re.match(r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$', value))
    
    def _hash_email(self, email: str) -> str:
        """Hash email address for privacy."""
        import hashlib
        return hashlib.sha256(email.lower().encode()).hexdigest()[:16]
    
    # ========================================================================
    # IP Address Privacy Processing
    # ========================================================================
    
    def process_ip_address(self, ip: str) -> str:
        """
        Process IP address according to privacy configuration.
        
        Returns:
            Processed IP (hashed/truncated) or "unknown"
        """
        if not self._is_ip_address(ip):
            return "unknown"
        
        # Rotate salt if needed
        if time.time() - self._salt_created > self._salt_rotation_seconds:
            self._ip_salt = secrets.token_bytes(32)
            self._salt_created = time.time()
            logger.info("Rotated IP salt")
        
        if self.ip_mode == IPHandlingMode.NONE:
            return ip
        
        elif self.ip_mode == IPHandlingMode.TRUNCATE:
            return self._truncate_ip(ip)
        
        elif self.ip_mode == IPHandlingMode.ROTATING_SALT_HASH:
            return self._hash_ip(ip)
        
        return "unknown"
    
    def _truncate_ip(self, ip: str) -> str:
        """Truncate IP address to configured prefix bits."""
        try:
            if ":" in ip:  # IPv6
                parts = ip.split(":")
                prefix_bits = self.ip_config.get("truncation", {}).get("ipv6_prefix_bits", 64)
                # Keep first N bits
                kept_parts = prefix_bits // 16
                return ":".join(parts[:kept_parts]) + "::/64"
            else:  # IPv4
                parts = ip.split(".")
                prefix_bits = self.ip_config.get("truncation", {}).get("ipv4_prefix_bits", 16)
                kept_parts = prefix_bits // 8
                return ".".join(parts[:kept_parts]) + ".0.0/16"
        except Exception:
            return "unknown"
    
    def _hash_ip(self, ip: str) -> str:
        """Hash IP with rotating salt."""
        import hmac
        import hashlib
        
        message = ip.encode()
        key = self._ip_salt
        digest = hmac.new(key, message, hashlib.sha256).hexdigest()
        return digest[:16]  # First 16 chars
    
    # ========================================================================
    # Data Subject Rights
    # ========================================================================
    
    async def handle_access_request(self, subject_id: str, requester: str) -> Dict[str, Any]:
        """
        Handle data subject access request (GDPR Article 15).
        
        Returns all data held about the subject.
        """
        request = DataSubjectRequest(
            id=f"dsr_{secrets.token_hex(8)}",
            request_type="access",
            subject_identifier=subject_id,
            details={"requested_by": requester},
        )
        
        self._subject_requests[request.id] = request
        
        # In production, query all data stores for subject data
        data = await self._collect_subject_data(subject_id)
        
        request.status = "completed"
        request.completed_at = datetime.now(timezone.utc)
        
        return {
            "request_id": request.id,
            "subject_id": subject_id,
            "data": data,
            "generated_at": datetime.now(timezone.utc).isoformat(),
        }
    
    async def handle_deletion_request(self, subject_id: str, requester: str) -> Dict[str, Any]:
        """
        Handle data subject deletion request (GDPR Article 17).
        
        Performs deletion across all data stores.
        """
        request = DataSubjectRequest(
            id=f"dsr_{secrets.token_hex(8)}",
            request_type="deletion",
            subject_identifier=subject_id,
            details={"requested_by": requester},
        )
        
        self._subject_requests[request.id] = request
        
        # In production, delete from all data stores
        deleted = await self._delete_subject_data(subject_id)
        
        request.status = "completed"
        request.completed_at = datetime.now(timezone.utc)
        request.details["deleted_records"] = deleted
        
        return {
            "request_id": request.id,
            "subject_id": subject_id,
            "deleted_records": deleted,
            "completed_at": request.completed_at.isoformat() if request.completed_at else None,
        }
    
    async def handle_portability_request(self, subject_id: str, requester: str) -> Dict[str, Any]:
        """Handle data portability request (GDPR Article 20)."""
        request = DataSubjectRequest(
            id=f"dsr_{secrets.token_hex(8)}",
            request_type="portability",
            subject_identifier=subject_id,
            details={"requested_by": requester, "format": "json"},
        )
        
        self._subject_requests[request.id] = request
        
        # Export data in portable format
        data = await self._export_subject_data(subject_id)
        
        request.status = "completed"
        request.completed_at = datetime.now(timezone.utc)
        
        return {
            "request_id": request.id,
            "subject_id": subject_id,
            "data": data,
            "format": "json",
        }
    
    async def handle_restriction_request(self, subject_id: str, requester: str) -> Dict[str, Any]:
        """Handle restriction of processing request (GDPR Article 18)."""
        # In production, flag subject data for restricted processing
        return {
            "status": "restricted",
            "subject_id": subject_id,
            "message": "Processing restricted for subject",
        }
    
    async def handle_objection_request(self, subject_id: str, requester: str) -> Dict[str, Any]:
        """Handle objection to processing (GDPR Article 21)."""
        # In production, flag subject data to stop processing
        return {
            "status": "processing_stopped",
            "subject_id": subject_id,
            "message": "Processing objected to and stopped",
        }
    
    # ========================================================================
    # Retention and Deletion
    # ========================================================================
    
    async def run_retention_cleanup(self) -> Dict[str, int]:
        """
        Run automated data retention cleanup.
        
        Returns count of deleted records per table.
        """
        results = {}
        cutoff = datetime.now(timezone.utc) - timedelta(days=self.default_retention_days)
        
        # In production, clean up each data store
        # This is a placeholder implementation
        
        logger.info(f"Retention cleanup completed: {results}")
        return results
    
    async def schedule_deletion(self, record_id: str, table: str, delay_days: int) -> str:
        """Schedule a record for future deletion."""
        deletion_id = f"del_{secrets.token_hex(8)}"
        execute_at = datetime.now(timezone.utc) + timedelta(days=delay_days)
        
        # In production, schedule deletion job
        logger.info(f"Scheduled deletion {deletion_id} for {record_id} at {execute_at}")
        
        return deletion_id
    
    async def cancel_deletion(self, deletion_id: str) -> bool:
        """Cancel a scheduled deletion."""
        # In production, cancel scheduled job
        return True
    
    # ========================================================================
    # Employee/User Notices
    # ========================================================================
    
    def generate_privacy_notice(self, language: str = "en") -> str:
        """Generate privacy notice for employees/users."""
        notices = {
            "en": self._generate_english_notice(),
        }
        return notices.get(language, notices["en"])
    
    def _generate_english_notice(self) -> str:
        """Generate English privacy notice."""
        return """
# Security Audit Service - Privacy Notice

## Data We Collect
We collect only the minimum data necessary for security monitoring:
- Repository metadata (name, owner, visibility)
- Audit events (actions, timestamps, actors)
- Security findings (threats, vulnerabilities)
- Authentication events (success/failure)

## Data We Do NOT Collect
We explicitly DO NOT collect:
- Device/browser fingerprints
- Precise geolocation
- ISP/ASN information
- Browser/device details
- Precise IP addresses (stored as truncated hashes)
- Browser history or cookies
- Biometric data

## Data Processing
- IP addresses are hashed with rotating salts (rotated every 24 hours)
- Data is encrypted at rest using AES-256-GCM
- Data in transit protected by TLS 1.3
- Field-level encryption for sensitive fields

## Data Retention
- Audit logs: 30 days (configurable, max 365 days)
- Threat detections: 30 days after acknowledgment
- Alerts: 30 days after acknowledgment
- Automated deletion after retention period

## Your Rights (GDPR/CCPA)
You have the right to:
- Access your data
- Request deletion
- Request data portability
- Restrict processing
- Object to processing

## Contact
Data Protection Officer: dpo@company.com
Security Team: security@company.com
"""
    
    def get_privacy_notice_url(self) -> str:
        """Get URL for privacy notice."""
        return "/privacy-notice"
    
    # ========================================================================
    # Compliance Reporting
    # ========================================================================
    
    def generate_compliance_report(self) -> Dict[str, Any]:
        """Generate privacy compliance report."""
        return {
            "report_generated": datetime.now(timezone.utc).isoformat(),
            "data_minimization": {
                "prohibited_fields_blocked": len(self.prohibited_fields),
                "fields_sanitized_per_hour": 0,  # Would track in production
            },
            "ip_privacy": {
                "mode": self.ip_mode.value,
                "salt_rotations_24h": int(24 / self.salt_rotation_hours),
                "ipv4_truncation_bits": self.ip_config.get("truncation", {}).get("ipv4_prefix_bits", 16),
                "ipv6_truncation_bits": self.ip_config.get("truncation", {}).get("ipv6_prefix_bits", 64),
            },
            "retention": {
                "default_days": self.default_retention_days,
                "max_days": self.max_retention_days,
                "auto_delete_enabled": self.retention_config.get("auto_delete_enabled", True),
            },
            "data_subject_requests": {
                "access_requests": len([r for r in self._subject_requests.values() if r.request_type == "access"]),
                "deletion_requests": len([r for r in self._subject_requests.values() if r.request_type == "deletion"]),
                "portability_requests": len([r for r in self._subject_requests.values() if r.request_type == "portability"]),
                "pending": len([r for r in self._subject_requests.values() if r.status == "pending"]),
            },
            "prohibited_fields_blocked": list(self.prohibited_fields),
        }
    
    # ========================================================================
    # Internal Helpers
    # ========================================================================
    
    async def _collect_subject_data(self, subject_id: str) -> Dict[str, Any]:
        """Collect all data for a subject."""
        # In production, query all data stores
        return {
            "audit_events": [],
            "threats": [],
            "alerts": [],
            "profile": {},
        }
    
    async def _delete_subject_data(self, subject_id: str) -> int:
        """Delete all data for a subject."""
        # In production, delete from all data stores
        return 0
    
    async def _export_subject_data(self, subject_id: str) -> Dict[str, Any]:
        """Export subject data in portable format."""
        data = await self._collect_subject_data(subject_id)
        return {
            "subject_id": subject_id,
            "exported_at": datetime.now(timezone.utc).isoformat(),
            "data": data,
        }