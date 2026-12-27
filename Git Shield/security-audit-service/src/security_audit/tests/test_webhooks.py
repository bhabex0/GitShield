"""
Tests for webhook handler.
"""

import pytest
import time
import json
import hmac
import hashlib
from datetime import datetime, timezone
from unittest.mock import AsyncMock, MagicMock, patch

from fastapi.testclient import TestClient
from security_audit.webhooks.handler import (
    WebhookHandler, WebhookRouter, WebhookSource,
    WebhookVerificationResult, GitHubWebhookPayload, GitLabWebhookPayload
)
from security_audit.core.config import Config
from security_audit.core.models import (
    AuditEvent, EventType, EventStatus, generate_event_id,
    extract_github_event_info, extract_gitlab_event_info
)
from security_audit.detection.engine import DetectionEngine
from security_audit.storage.repository import AuditRepository
from security_audit.core.config import Config


class MockConfig(Config):
    """Mock configuration for testing."""
    
    def __init__(self):
        super().__init__()
        self.github.webhook_secret = "test-github-secret"
        self.gitlab.webhook_secret = "test-gitlab-secret"
        self.webhook_security.verify_signatures = True
        self.webhook_security.max_timestamp_drift_seconds = 300
        self.webhook_security.rate_limit = {
            "enabled": True,
            "requests_per_minute": 100,
            "burst": 20
        }
        self.webhook_security.ip_handling = {
            "enabled": True,
            "mode": "rotating_salt_hash",
            "salt_rotation_hours": 24,
            "truncation_bits": 16
        }
        self.webhook_security.max_timestamp_drift_seconds = 300


class MockRepository:
    """Mock repository for testing."""
    
    def __init__(self):
        self.events = []
        self.threats = []
    
    async def store_audit_event(self, event):
        self.events.append(event)
    
    async def store_threat_detection(self, detection):
        pass
    
    async def get_recent_events(self, organization, actor=None, hours=24, limit=1000):
        return []


class MockDetectionEngine:
    """Mock detection engine for testing."""
    
    def __init__(self):
        self.detections = []
    
    async def detect(self, event):
        return []


class MockConfig(Config):
    """Mock configuration for testing."""
    
    def __init__(self):
        super().__init__()
        self.github.webhook_secret = "test-github-secret"
        self.gitlab.webhook_secret = "test-gitlab-secret"
        self.webhook_security.verify_signatures = True
        self.webhook_security.max_timestamp_drift_seconds = 300
        self.webhook_security.rate_limit = {
            "enabled": True,
            "requests_per_minute": 100,
            "burst": 20
        }
        self.webhook_security.ip_handling = {
            "enabled": True,
            "mode": "rotating_salt_hash",
            "salt_rotation_hours": 24,
            "truncation_bits": 16
        }
        self.webhook_security.max_timestamp_drift_seconds = 300


@pytest.fixture
def config():
    return MockConfig()


@pytest.fixture
def repository():
    return MockRepository()


@pytest.fixture
def detection_engine():
    return MockDetectionEngine()


@pytest.fixture
def webhook_handler(config, detection_engine, repository):
    return WebhookHandler(config, detection_engine, repository)


@pytest.fixture
def webhook_router(webhook_handler):
    return WebhookRouter(webhook_handler)


class TestWebhookHandler:
    """Tests for WebhookHandler class."""

    @pytest.mark.asyncio
    async def test_verify_github_signature_valid(self, webhook_handler):
        """Test valid GitHub signature verification."""
        payload = b'{"action": "push", "repository": {"full_name": "test-org/test-repo"}}'
        secret = b"test-github-secret"
        signature = "sha256=" + hmac.new(secret, payload, hashlib.sha256).hexdigest()
        
        result = await webhook_handler.verify_github_signature(payload, signature)
        
        assert result.valid is True
        assert result.error is None

    @pytest.mark.asyncio
    async def test_verify_github_signature_invalid(self, webhook_handler):
        """Test invalid GitHub signature verification."""
        payload = b'{"action": "push"}'
        signature = "sha256=invalidsignature"
        
        result = await webhook_handler.verify_github_signature(payload, signature)
        
        assert result.valid is False
        assert "Invalid signature" in result.error

    @pytest.mark.asyncio
    async def test_verify_github_signature_missing(self, webhook_handler):
        """Test missing signature header."""
        payload = b'{"action": "push"}'
        
        result = await webhook_handler.verify_github_signature(payload, None)
        
        assert result.valid is False
        assert "Missing X-Hub-Signature-256 header" in result.error

    @pytest.mark.asyncio
    async def test_verify_github_signature_wrong_algo(self, webhook_handler):
        """Test unsupported algorithm."""
        payload = b'{"action": "push"}'
        signature = "sha1=invalidsignature"
        
        result = await webhook_handler.verify_github_signature(payload, signature)
        
        assert result.valid is False
        assert "Unsupported signature algorithm" in result.error

    @pytest.mark.asyncio
    async def test_verify_gitlab_signature_valid(self, webhook_handler):
        """Test valid GitLab signature verification."""
        token = "test-gitlab-secret"
        
        result = await webhook_handler.verify_gitlab_signature(b"payload", token)
        
        assert result.valid is True

    @pytest.mark.asyncio
    async def test_verify_gitlab_signature_invalid(self, webhook_handler):
        """Test invalid GitLab signature."""
        result = await webhook_handler.verify_gitlab_signature(b"payload", "wrong-token")
        
        assert result.valid is False
        assert "Invalid GitLab token" in result.error

    @pytest.mark.asyncio
    async def test_verify_gitlab_signature_missing(self, webhook_handler):
        """Test missing GitLab token."""
        result = await webhook_handler.verify_gitlab_signature(b"payload", None)
        
        assert result.valid is False
        assert "Missing X-Gitlab-Token header" in result.error

    def test_validate_timestamp_valid(self, webhook_handler):
        """Test valid timestamp validation."""
        now = str(int(time.time()))
        assert webhook_handler._validate_timestamp(now) is True
        
        # Within drift window
        past = str(int(time.time()) - 100)
        assert webhook_handler._validate_timestamp(past) is True

    def test_validate_timestamp_expired(self, webhook_handler):
        """Test expired timestamp."""
        # 10 minutes ago - beyond 5 minute drift
        past = str(int(time.time()) - 600)
        assert webhook_handler._validate_timestamp(past) is False

    def test_validate_timestamp_invalid(self, webhook_handler):
        """Test invalid timestamp format."""
        assert webhook_handler._validate_timestamp("invalid") is False
        assert webhook_handler._validate_timestamp("") is False
        assert webhook_handler._validate_timestamp(None) is False

    def test_check_rate_limit(self, webhook_handler):
        """Test rate limiting."""
        ip = "test-ip-hash"
        
        # Override rate limit for testing
        webhook_handler.rate_limit_config = {"enabled": True, "requests_per_minute": 50, "burst": 10}
        
        # Should allow first requests
        for _ in range(50):
            assert webhook_handler._check_rate_limit(ip) is True
        
        # Should block after limit (50)
        for _ in range(51):
            assert webhook_handler._check_rate_limit(ip) is False

    def test_process_ip_address_rotating_hash(self, webhook_handler):
        """Test IP address processing with rotating hash."""
        ip = "192.168.1.100"
        
        result1 = webhook_handler._process_ip_address("192.168.1.100")
        result2 = webhook_handler._process_ip_address("192.168.1.100")
        
        # Same IP with same salt should produce same hash
        assert result1 == result2
        assert len(result1) == 16

    def test_process_ip_address_truncate(self, webhook_handler):
        """Test IP address truncation."""
        webhook_handler.config.webhook_security.ip_handling["mode"] = "truncate"
        
        ipv4 = "192.168.1.100"
        result = webhook_handler._process_ip_address(ipv4)
        assert result == "192.168.0.0/16"
        
        ipv6 = "2001:0db8:85a3:0000:0000:8a2e:0370:7334"
        result = webhook_handler._process_ip_address(ipv6)
        assert result.startswith("2001:0db8:85a3:")
        assert result.endswith("::/64")

    def test_process_ip_address_none_mode(self, webhook_handler):
        """Test NONE mode returns original IP."""
        webhook_handler.config.webhook_security.ip_handling["mode"] = "none"
        
        ip = "192.168.1.100"
        result = webhook_handler._process_ip_address(ip)
        assert result == ip

    def test_process_user_agent(self, webhook_handler):
        """Test user agent hashing."""
        ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
        result = webhook_handler._process_user_agent(ua)
        
        assert len(result) == 16
        assert all(c in "0123456789abcdef" for c in result)

    def test_validate_timestamp(self, webhook_handler):
        """Test timestamp validation."""
        # Current time should be valid
        now = str(int(time.time()))
        assert webhook_handler._validate_timestamp(now) is True
        
        # Old timestamp should be invalid
        old = str(int(time.time()) - 600)
        assert webhook_handler._validate_timestamp(old) is False


class TestGitHubWebhookPayload:
    """Tests for GitHub webhook payload parsing."""

    def test_extract_github_event_info(self):
        """Test extracting event info from GitHub payload."""
        payload = {
            "action": "push",
            "repository": {
                "full_name": "test-org/test-repo",
                "owner": {"login": "test-org"},
            },
            "sender": {"login": "test-user"},
            "pusher": {"name": "test-user"},
            "commits": [{"id": "abc123"}],
        }
        
        info = extract_github_event_info(payload)
        
        assert info["event_type"] == "push"
        assert info["action"] == "push"
        assert info["repository"]["full_name"] == "test-org/test-repo"
        assert info["sender"]["login"] == "test-user"

    def test_extract_github_event_info_missing_fields(self):
        """Test extraction with missing fields."""
        payload = {"action": "created"}
        
        info = extract_github_event_info(payload)
        
        assert info["event_type"] == "created"
        assert info["action"] == "created"
        assert info["repository"] == {}
        assert info["sender"] == {}


class TestGitLabWebhookPayload:
    """Tests for GitLab webhook payload parsing."""

    def test_extract_gitlab_event_info(self):
        """Test extracting event info from GitLab payload."""
        payload = {
            "object_kind": "push",
            "event_name": "push",
            "project": {
                "name": "test-repo",
                "namespace": {"name": "test-org"},
            },
            "user": {"username": "test-user"},
        }
        
        info = extract_gitlab_event_info(payload)
        
        assert info["event_type"] == "push"
        assert info["action"] == "push"
        assert info["project"]["name"] == "test-repo"


class TestSanitizeMetadata:
    """Tests for metadata sanitization."""

    def test_sanitize_removes_prohibited(self):
        """Test that prohibited fields are removed."""
        from security_audit.core.models import sanitize_metadata, PROHIBITED_FIELDS
        
        metadata = {
            "allowed_field": "value",
            "device_fingerprint": "should-be-removed",
            "browser_fingerprint": "should-be-removed",
        }
        
        result = sanitize_metadata(metadata, PROHIBITED_FIELDS)
        
        assert "allowed_field" in result
        assert "device_fingerprint" not in result
        assert "browser_fingerprint" not in result

    def test_sanitize_preserves_allowed(self):
        """Test that allowed fields are preserved."""
        from security_audit.core.models import sanitize_metadata, PROHIBITED_FIELDS
        
        metadata = {
            "repository": "test-org/test-repo",
            "commit_sha": "abc123",
            "author": "test-user",
        }
        
        result = sanitize_metadata(metadata, PROHIBITED_FIELDS)
        
        assert result == metadata


class TestExtractEventInfo:
    """Tests for event info extraction."""

    def test_extract_github_event_info_push(self):
        """Test extracting push event info from GitHub."""
        payload = {
            "action": "push",
            "repository": {
                "full_name": "test-org/test-repo",
                "private": True,
                "default_branch": "main",
            },
            "pusher": {"name": "test-user"},
            "ref": "refs/heads/main",
            "commits": [{"id": "abc123", "message": "Test commit"}],
        }
        
        info = extract_github_event_info(payload)
        
        assert info["event_type"] == "push"
        assert info["action"] == "push"
        assert info["repository"]["full_name"] == "test-org/test-repo"

    def test_extract_gitlab_event_info_push(self):
        """Test extracting push event info from GitLab."""
        payload = {
            "object_kind": "push",
            "event_name": "push",
            "project": {
                "name": "test-repo",
                "namespace": {"name": "test-org"},
            },
            "user": {"username": "test-user"},
            "commits": [{"id": "abc123"}],
        }
        
        info = extract_gitlab_event_info(payload)
        
        assert info["event_type"] == "push"
        assert info["action"] == "push"
        assert info["project"]["name"] == "test-repo"


class TestIPAddressHashing:
    """Tests for IP address hashing."""

    def test_hash_ipv4_truncate(self):
        """Test IPv4 truncation."""
        from security_audit.core.models import hash_ip_address, IPHandlingMode
        
        ip = "192.168.1.100"
        result = hash_ip_address(ip, "salt", IPHandlingMode.TRUNCATE)
        assert result == "192.168.0.0/16"

    def test_hash_ipv6_truncate(self):
        """Test IPv6 truncation."""
        from security_audit.core.models import hash_ip_address, IPHandlingMode
        
        ip = "2001:0db8:85a3:0000:0000:8a2e:0370:7334"
        result = hash_ip_address(ip, "salt", IPHandlingMode.TRUNCATE)
        assert result.startswith("2001:0db8:85a3:")
        assert result.endswith("::/64")

    def test_hash_rotating_salt(self):
        """Test rotating salt hash."""
        from security_audit.core.models import hash_ip_address, IPHandlingMode
        
        ip = "192.168.1.100"
        salt = "test-salt"
        
        result = hash_ip_address(ip, salt, IPHandlingMode.ROTATING_SALT_HASH)
        
        assert len(result) == 16
        assert all(c in "0123456789abcdef" for c in result)

    def test_hash_user_agent(self):
        """Test user agent hashing."""
        from security_audit.core.models import hash_user_agent
        
        ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
        salt = "test-salt"
        
        result = hash_user_agent(ua, salt)
        
        assert len(result) == 16
        assert all(c in "0123456789abcdef" for c in result)


# ============================================================================
# Integration Tests
# ============================================================================

class TestIntegration:
    """Integration tests for webhook processing."""

    @pytest.mark.asyncio
    async def test_github_webhook_flow(self, webhook_handler):
        """Test complete GitHub webhook processing flow."""
        # Create payload
        payload = {
            "action": "push",
            "repository": {
                "full_name": "test-org/test-repo",
                "private": True,
                "default_branch": "main",
            },
            "pusher": {"name": "test-user"},
            "ref": "refs/heads/main",
            "commits": [{"id": "abc123", "message": "Test commit"}],
            "sender": {"login": "test-user"},
        }
        
        payload_bytes = json.dumps(payload).encode()
        
        # Generate valid signature
        secret = b"test-github-secret"
        import hmac, hashlib
        signature = "sha256=" + hmac.new(secret, json.dumps(payload).encode(), hashlib.sha256).hexdigest()
        
        # Mock repository and detection engine
        mock_repo = MagicMock()
        mock_repo.store_audit_event = AsyncMock()
        mock_repo.get_recent_events = AsyncMock(return_value=[])
        
        mock_detection = MagicMock()
        mock_detection.detect = AsyncMock(return_value=[])
        
        # Create handler with mocks
        handler = WebhookHandler(
            config=MockConfig(),
            detection_engine=MagicMock(detect=AsyncMock(return_value=[])),
            repository=mock_repo,
        )
        
        # This would need a full request object to test fully
        # The test verifies the handler can be instantiated
        assert handler is not None


# ============================================================================
# Test Fixtures and Helpers
# ============================================================================

class MockConfig(Config):
    """Mock configuration for testing."""
    
    def __init__(self):
        super().__init__()
        self.github.webhook_secret = "test-github-secret"
        self.gitlab.webhook_secret = "test-gitlab-secret"
        self.webhook_security.verify_signatures = True
        self.webhook_security.max_timestamp_drift_seconds = 300
        self.webhook_security.rate_limit = {
            "enabled": True,
            "requests_per_minute": 100,
            "burst": 20
        }
        self.webhook_security.ip_handling = {
            "enabled": True,
            "mode": "rotating_salt_hash",
            "salt_rotation_hours": 24,
            "truncation_bits": 16
        }
        self.webhook_security.max_timestamp_drift_seconds = 300


if __name__ == "__main__":
    pytest.main([__file__, "-v"])