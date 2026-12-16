"""
Tests for privacy manager.
"""

import pytest
import time
from datetime import datetime, timezone, timedelta
from unittest.mock import AsyncMock, MagicMock

from security_audit.privacy.manager import PrivacyManager, DataClassification, DataCategory, DataSubjectRequest
from security_audit.core.config import Config
from security_audit.core.models import PROHIBITED_FIELDS
from security_audit.core.models import hash_ip_address, IPHandlingMode


class MockConfig(Config):
    """Mock configuration for testing."""
    
    def __init__(self):
        super().__init__()
        self.privacy = type('obj', (object,), {
            'data_minimization': True,
            'prohibited_fields': list(PROHIBITED_FIELDS),
            'ip_handling': {
                'mode': 'rotating_salt_hash',
                'salt_rotation_hours': 24,
                'truncation': {'ipv4_prefix_bits': 16, 'ipv6_prefix_bits': 64},
                'salt_storage': {'type': 'ephemeral', 'rotation_hours': 24}
            },
            'data_subject_rights': {
                'access_request': True,
                'deletion_request': True,
                'portability': True,
                'restriction': True,
                'objection': True
            },
            'notices': {
                'enabled': True,
                'template': 'privacy_notice.md',
                'languages': ['en']
            },
            'retention': {
                'default_days': 30,
                'configurable': True,
                'max_retention_days': 365,
                'auto_delete_enabled': True,
                'deletion_schedule': '0 3 * * *',
                'deletion_verification': True
            }
        })()


class MockRepository:
    """Mock repository for testing."""
    
    def __init__(self):
        self.data = {}
    
    async def get_audit_events(self, **kwargs):
        return []


@pytest.fixture
def config():
    return MockConfig()


@pytest.fixture
def repository():
    return MockRepository()


@pytest.fixture
def privacy_manager(config, repository):
    return PrivacyManager(config)


class TestPrivacyManager:
    """Tests for PrivacyManager class."""

    def test_init(self, privacy_manager):
        """Test privacy manager initialization."""
        assert privacy_manager.config is not None
        assert len(privacy_manager.prohibited_fields) > 0
        assert "device_fingerprint" in privacy_manager.prohibited_fields
        assert "browser_fingerprint" in privacy_manager.prohibited_fields

    def test_classify_data(self, privacy_manager):
        """Test data classification."""
        data = {
            "repository": "test-org/test-repo",
            "commit_sha": "abc123",
            "author_email": "user@example.com",
            "ip_address": "192.168.1.100",
            "device_fingerprint": "should-be-flagged",
        }
        
        classifications = privacy_manager.classify_data(data)
        
        assert "repository" in classifications
        assert "commit_sha" in classifications
        assert "author_email" in classifications
        assert "ip_address" in classifications
        assert "device_fingerprint" in classifications
        
        # Check prohibited field classification
        fp_class = classifications["device_fingerprint"]
        assert fp_class.category == DataCategory.RESTRICTED
        assert fp_class.retention_days == 0
        assert fp_class.requires_encryption is False

    def test_sanitize_data_remove_prohibited(self, privacy_manager):
        """Test sanitization removes prohibited fields."""
        data = {
            "repository": "test-org/test-repo",
            "device_fingerprint": "should-be-removed",
            "browser_fingerprint": "should-be-removed",
            "normal_field": "value",
        }
        
        result = privacy_manager.sanitize_data(data, remove_prohibited=True)
        
        assert "repository" in result
        assert "normal_field" in result
        assert "device_fingerprint" not in result
        assert "browser_fingerprint" not in result

    def test_sanitize_data_preserves_allowed(self, privacy_manager):
        """Test that allowed fields are preserved."""
        data = {
            "repository": "test-org/test-repo",
            "commit_sha": "abc123",
            "author": "test-user",
        }
        
        result = privacy_manager.sanitize_data(data)
        
        assert result == data

    def test_sanitize_ip_address(self, privacy_manager):
        """Test IP address transformation."""
        data = {"ip": "192.168.1.100"}
        result = privacy_manager.sanitize_data({"ip": "192.168.1.100"})
        
        # Should be processed according to IP handling mode
        assert "ip" in result
        assert result["ip"] != "192.168.1.100"  # Should be transformed

    def test_sanitize_email(self, privacy_manager):
        """Test email hashing."""
        data = {"email": "user@example.com"}
        result = privacy_manager.sanitize_data({"email": "user@example.com"})
        
        # Email should be hashed
        assert "email" in result
        assert result["email"] != "user@example.com"
        assert len(result["email"]) == 16  # SHA256 truncated to 16 chars

    def test_classify_ip_address(self, privacy_manager):
        """Test IP address classification."""
        data = {"ip": "192.168.1.100"}
        classifications = privacy_manager.classify_data(data)
        
        ip_class = classifications["ip"]
        assert ip_class.category == DataCategory.RESTRICTED
        assert ip_class.retention_days == 1
        assert ip_class.requires_encryption is True

    def test_classify_email(self, privacy_manager):
        """Test email classification."""
        data = {"email": "user@example.com"}
        classifications = privacy_manager.classify_data(data)
        
        email_class = classifications["email"]
        assert email_class.category == DataCategory.CONFIDENTIAL
        assert email_class.retention_days == 30
        assert email_class.requires_encryption is True

    def test_classify_secret(self, privacy_manager):
        """Test secret classification."""
        data = {"secret": "AKIAIOSFODNN7EXAMPLE"}
        classifications = privacy_manager.classify_data(data)
        
        secret_class = classifications["secret"]
        assert secret_class.category == DataCategory.RESTRICTED
        assert secret_class.retention_days == 1
        assert secret_class.requires_encryption is True


class TestIPAddressProcessing:
    """Tests for IP address privacy processing."""

    def test_process_ipv4_rotating_hash(self, privacy_manager):
        """Test IPv4 processing with rotating hash."""
        ip = "192.168.1.100"
        result = privacy_manager.process_ip_address(ip)
        
        assert len(result) == 16
        assert all(c in "0123456789abcdef" for c in result)

    def test_process_ipv4_truncate(self, privacy_manager):
        """Test IPv4 truncation."""
        privacy_manager.ip_mode = IPHandlingMode.TRUNCATE
        
        ip = "192.168.1.100"
        result = privacy_manager.process_ip_address(ip)
        
        assert result == "192.168.0.0/16"

    def test_process_ipv6_truncate(self, privacy_manager):
        """Test IPv6 truncation."""
        privacy_manager.ip_mode = IPHandlingMode.TRUNCATE
        
        ip = "2001:0db8:85a3:0000:0000:8a2e:0370:7334"
        result = privacy_manager.process_ip_address(ip)
        
        assert result.startswith("2001:0db8:85a3:")
        assert result.endswith("::/64")

    def test_process_ipv4_rotating_hash(self, privacy_manager):
        """Test IPv4 with rotating hash."""
        privacy_manager.ip_mode = IPHandlingMode.ROTATING_SALT_HASH
        
        ip = "192.168.1.100"
        result1 = privacy_manager.process_ip_address(ip)
        result2 = privacy_manager.process_ip_address(ip)
        
        # Same IP with same salt should produce same hash
        assert result1 == result2
        assert len(result1) == 16

    def test_process_ipv6_rotating_hash(self, privacy_manager):
        """Test IPv6 with rotating hash."""
        privacy_manager.ip_mode = IPHandlingMode.ROTATING_SALT_HASH
        
        ip = "2001:0db8:85a3:0000:0000:8a2e:0370:7334"
        result = privacy_manager.process_ip_address(ip)
        
        assert len(result) == 16
        assert all(c in "0123456789abcdef" for c in result)

    def test_salt_rotation(self, privacy_manager):
        """Test salt rotation."""
        original_salt = privacy_manager._ip_salt
        original_time = privacy_manager._salt_created
        
        # Manually set old salt creation time
        privacy_manager._salt_created = time.time() - (25 * 3600)  # 25 hours ago
        
        # Process an IP to trigger rotation
        privacy_manager.process_ip_address("192.168.1.1")
        
        # Salt should have been rotated
        assert privacy_manager._ip_salt != original_salt
        assert privacy_manager._salt_created > original_time


class TestDataSubjectRights:
    """Tests for data subject rights handling."""

    @pytest.mark.asyncio
    async def test_handle_access_request(self, privacy_manager):
        """Test data subject access request."""
        result = await privacy_manager.handle_access_request("user-123", "requester")
        
        assert "request_id" in result
        assert result["subject_id"] == "user-123"
        assert "data" in result

    @pytest.mark.asyncio
    async def test_handle_deletion_request(self, privacy_manager):
        """Test data subject deletion request."""
        result = await privacy_manager.handle_deletion_request("user-123", "requester")
        
        assert "request_id" in result
        assert result["subject_id"] == "user-123"
        assert "deleted_records" in result

    @pytest.mark.asyncio
    async def test_handle_portability_request(self, privacy_manager):
        """Test data portability request."""
        result = await privacy_manager.handle_portability_request("user-123", "requester")
        
        assert "request_id" in result
        assert result["subject_id"] == "user-123"
        assert "data" in result
        assert result["format"] == "json"

    @pytest.mark.asyncio
    async def test_handle_restriction_request(self, privacy_manager):
        """Test restriction request."""
        result = await privacy_manager.handle_restriction_request("user-123", "requester")
        
        assert result["status"] == "restricted"
        assert result["subject_id"] == "user-123"

    @pytest.mark.asyncio
    async def test_handle_objection_request(self, privacy_manager):
        """Test objection request."""
        result = await privacy_manager.handle_objection_request("user-123", "requester")
        
        assert result["status"] == "processing_stopped"
        assert result["subject_id"] == "user-123"


class TestRetentionAndDeletion:
    """Tests for retention and deletion policies."""

    @pytest.mark.asyncio
    async def test_run_retention_cleanup(self, privacy_manager):
        """Test retention cleanup."""
        results = await privacy_manager.run_retention_cleanup()
        
        assert isinstance(results, dict)
        # In test environment, no actual data to clean

    @pytest.mark.asyncio
    async def test_schedule_deletion(self, privacy_manager):
        """Test scheduling deletion."""
        deletion_id = await privacy_manager.schedule_deletion("record-123", "audit_logs", 7)
        
        assert deletion_id.startswith("del_")
        assert len(deletion_id) > 10

    @pytest.mark.asyncio
    async def test_cancel_deletion(self, privacy_manager):
        """Test cancelling scheduled deletion."""
        result = await privacy_manager.cancel_deletion("del-123")
        assert result is True


class TestPrivacyNotices:
    """Tests for privacy notices."""

    def test_generate_privacy_notice_english(self, privacy_manager):
        """Test English privacy notice generation."""
        notice = privacy_manager.generate_privacy_notice("en")
        
        assert "Data We Collect" in notice
        assert "Data We Do NOT Collect" in notice
        assert "Your Rights" in notice
        assert "GDPR" in notice or "CCPA" in notice

    def test_generate_privacy_notice_other_language(self, privacy_manager):
        """Test privacy notice for other language."""
        notice = privacy_manager.generate_privacy_notice("es")
        
        # Should fall back to English
        assert "Data We Collect" in notice


class TestComplianceReporting:
    """Tests for compliance reporting."""

    def test_generate_compliance_report(self, privacy_manager):
        """Test compliance report generation."""
        report = privacy_manager.generate_compliance_report()
        
        assert "report_generated" in report
        assert "data_minimization" in report
        assert "ip_privacy" in report
        assert "retention" in report
        assert "data_subject_requests" in report
        assert "prohibited_fields_blocked" in report


class TestFieldClassifiers:
    """Tests for field classifiers."""

    def test_ip_classifier(self, privacy_manager):
        """Test IP address classifier."""
        data = {"client_ip": "192.168.1.100"}
        classifications = privacy_manager.classify_data(data)
        
        assert "client_ip" in classifications
        assert classifications["client_ip"].category == DataCategory.RESTRICTED
        assert "IP address detected" in classifications["client_ip"].reason

    def test_email_classifier(self, privacy_manager):
        """Test email classifier."""
        data = {"user_email": "user@example.com"}
        classifications = privacy_manager.classify_data(data)
        
        assert "user_email" in classifications
        assert classifications["user_email"].category == DataCategory.CONFIDENTIAL

    def test_secret_classifier(self, privacy_manager):
        """Test secret pattern classifier."""
        data = {"api_key": "AKIAIOSFODNN7EXAMPLE"}
        classifications = privacy_manager.classify_data(data)
        
        assert "api_key" in classifications
        assert classifications["api_key"].category == DataCategory.RESTRICTED
        assert "AWS Access Key" in classifications["api_key"].reason


class TestSanitizeData:
    """Tests for data sanitization."""

    def test_sanitize_removes_prohibited(self, privacy_manager):
        """Test that prohibited fields are removed."""
        data = {
            "repository": "test-org/test-repo",
            "device_fingerprint": "should-be-removed",
            "browser_fingerprint": "should-be-removed",
            "normal_field": "value",
        }
        
        result = privacy_manager.sanitize_data(data, remove_prohibited=True)
        
        assert "repository" in result
        assert "normal_field" in result
        assert "device_fingerprint" not in result
        assert "browser_fingerprint" not in result

    def test_sanitize_long_string_truncation(self, privacy_manager):
        """Test long string truncation."""
        long_string = "x" * 15000
        data = {"long_field": long_string}
        
        result = privacy_manager.sanitize_data(data)
        
        assert len(result["long_field"]) <= 10000
        assert result["long_field"].endswith("... [truncated]")

    def test_sanitize_preserves_classification_metadata(self, privacy_manager):
        """Test that classification metadata is added when requested."""
        data = {"repository": "test-org/test-repo"}
        
        result = privacy_manager.sanitize_data(data, classify=True)
        
        assert "repository" in result
        assert "_classification" in result["repository"]
        assert result["repository"]["_classification"]["category"] == "internal"


# Run tests
if __name__ == "__main__":
    pytest.main([__file__, "-v"])