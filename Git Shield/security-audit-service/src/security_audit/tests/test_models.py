"""
Tests for core models.
"""

import pytest
from datetime import datetime, timezone
from security_audit.core.models import (
    AuditEvent, ThreatDetection, Alert, User, Repository,
    EventType, EventStatus, ThreatType, ThreatSeverity,
    AlertChannel, UserRole, PROHIBITED_FIELDS,
    generate_event_id, generate_request_id,
    hash_ip_address, hash_user_agent, sanitize_metadata,
    IPHandlingMode
)


class TestAuditEvent:
    """Tests for AuditEvent model."""

    def test_create_audit_event(self):
        """Test creating an audit event."""
        event = AuditEvent(
            id="test-123",
            event_type=EventType.PUSH,
            timestamp=datetime.now(timezone.utc),
            organization="test-org",
            repository="test-org/test-repo",
            actor="test-user",
            action="push to main",
            status=EventStatus.SUCCESS,
            request_id="req-123",
        )
        
        assert event.id == "test-123"
        assert event.event_type == EventType.PUSH
        assert event.organization == "test-org"
        assert event.repository == "test-org/test-repo"
        assert event.actor == "test-user"
        assert event.action == "push to main"
        assert event.status == EventStatus.SUCCESS
        assert event.request_id == "req-123"
        assert event.success is True
        assert event.threats_detected == []
        assert event.threat_severity is None

    def test_audit_event_with_threats(self):
        """Test audit event with threats."""
        event = AuditEvent(
            id="test-123",
            event_type=EventType.PUSH,
            timestamp=datetime.now(timezone.utc),
            organization="test-org",
            repository="test-org/test-repo",
            actor="test-user",
            action="push to main",
            status=EventStatus.SUCCESS,
            request_id="req-123",
            threats_detected=[ThreatType.SECRET_EXPOSURE],
            threat_severity=ThreatSeverity.CRITICAL,
        )
        
        assert ThreatType.SECRET_EXPOSURE in event.threats_detected
        assert event.threat_severity == ThreatSeverity.CRITICAL

    def test_audit_event_to_dict(self):
        """Test audit event serialization."""
        event = AuditEvent(
            id="test-123",
            event_type=EventType.PUSH,
            timestamp=datetime(2024, 1, 1, 12, 0, 0, tzinfo=timezone.utc),
            organization="test-org",
            repository="test-org/test-repo",
            actor="test-user",
            action="push to main",
            status=EventStatus.SUCCESS,
            request_id="req-123",
        )
        
        data = event.to_dict()
        
        assert data["id"] == "test-123"
        assert data["event_type"] == "push"
        assert data["organization"] == "test-org"
        assert data["actor"] == "test-user"
        assert data["status"] == "success"
        assert data["request_id"] == "req-123"
        assert "timestamp" in data
        assert "received_at" in data

    def test_audit_event_from_dict(self):
        """Test audit event deserialization."""
        data = {
            "id": "test-123",
            "event_type": "push",
            "timestamp": "2024-01-01T12:00:00+00:00",
            "organization": "test-org",
            "repository": "test-org/test-repo",
            "actor": "test-user",
            "action": "push to main",
            "status": "success",
            "request_id": "req-123",
            "source_ip_hash": None,
            "user_agent_hash": None,
            "metadata": {},
            "success": True,
            "error_message": None,
            "threats_detected": [],
            "threat_severity": None,
            "received_at": "2024-01-01T12:00:00+00:00",
            "processed_at": None,
        }
        
        event = AuditEvent.from_dict(data)
        
        assert event.id == "test-123"
        assert event.event_type == EventType.PUSH
        assert event.organization == "test-org"
        assert event.actor == "test-user"


class TestThreatDetection:
    """Tests for ThreatDetection model."""

    def test_create_threat_detection(self):
        """Test creating a threat detection."""
        detection = ThreatDetection(
            id="det-123",
            event_id="evt-123",
            threat_type=ThreatType.SECRET_EXPOSURE,
            severity=ThreatSeverity.CRITICAL,
            description="AWS key exposed in commit",
            evidence={"pattern": "aws_access_key", "matches": ["AKIA..."]},
            confidence=0.95,
        )
        
        assert detection.id == "det-123"
        assert detection.event_id == "evt-123"
        assert detection.threat_type == ThreatType.SECRET_EXPOSURE
        assert detection.severity == ThreatSeverity.CRITICAL
        assert detection.confidence == 0.95
        assert detection.acknowledged is False

    def test_threat_detection_to_dict(self):
        """Test threat detection serialization."""
        detection = ThreatDetection(
            id="det-123",
            event_id="evt-123",
            threat_type=ThreatType.SECRET_EXPOSURE,
            severity=ThreatSeverity.CRITICAL,
            description="AWS key exposed",
            evidence={"pattern": "aws_access_key"},
            confidence=0.95,
            detected_at=datetime(2024, 1, 1, 12, 0, 0, tzinfo=timezone.utc),
        )
        
        data = detection.to_dict()
        
        assert data["id"] == "det-123"
        assert data["event_id"] == "evt-123"
        assert data["threat_type"] == "secret_exposure"
        assert data["severity"] == "critical"
        assert data["confidence"] == 0.95
        assert "detected_at" in data


class TestAlert:
    """Tests for Alert model."""

    def test_create_alert(self):
        """Test creating an alert."""
        alert = Alert(
            id="alert-123",
            threat_id="det-123",
            event_id="evt-123",
            severity=ThreatSeverity.CRITICAL,
            title="Secret Exposure Detected",
            message="AWS access key exposed in commit abc123",
            channels=[AlertChannel.SLACK, AlertChannel.EMAIL],
        )
        
        assert alert.id == "alert-123"
        assert alert.threat_id == "det-123"
        assert alert.event_id == "evt-123"
        assert alert.severity == ThreatSeverity.CRITICAL
        assert AlertChannel.SLACK in alert.channels
        assert AlertChannel.EMAIL in alert.channels
        assert alert.deduplication_key != ""


class TestUser:
    """Tests for User model."""

    def test_create_user(self):
        """Test creating a user."""
        user = User(
            id="user-123",
            email="test@example.com",
            username="testuser",
            full_name="Test User",
            roles=[UserRole.ADMIN],
            groups=["admins"],
        )
        
        assert user.id == "user-123"
        assert user.email == "test@example.com"
        assert user.username == "testuser"
        assert user.full_name == "Test User"
        assert UserRole.ADMIN in user.roles
        assert "admins" in user.groups
        assert user.is_active is True
        assert user.mfa_enabled is False

    def test_user_has_permission(self):
        """Test user permission checking."""
        user = User(
            id="user-123",
            email="test@example.com",
            username="testuser",
            full_name="Test User",
            roles=[UserRole.ADMIN, UserRole.AUDITOR],
        )
        
        # Admin has all permissions
        assert user.has_permission("audit:read") is True
        assert user.has_permission("config:write") is True
        assert user.has_permission("users:write") is True


class TestRepository:
    """Tests for Repository model."""

    def test_create_repository(self):
        """Test creating a repository."""
        repo = Repository(
            id="repo-123",
            name="test-repo",
            full_name="test-org/test-repo",
            organization="test-org",
            private=True,
            default_branch="main",
            clone_url="https://github.com/test-org/test-repo.git",
            ssh_url="git@github.com:test-org/test-repo.git",
            html_url="https://github.com/test-org/test-repo",
        )
        
        assert repo.id == "repo-123"
        assert repo.name == "test-repo"
        assert repo.full_name == "test-org/test-repo"
        assert repo.organization == "test-org"
        assert repo.private is True
        assert repo.default_branch == "main"


class TestUtilityFunctions:
    """Tests for utility functions."""

    def test_generate_event_id(self):
        """Test event ID generation."""
        id1 = generate_event_id()
        id2 = generate_event_id()
        
        assert id1.startswith("evt_")
        assert id2.startswith("evt_")
        assert id1 != id2
        assert len(id1) > 10

    def test_generate_request_id(self):
        """Test request ID generation."""
        id1 = generate_request_id()
        id2 = generate_request_id()
        
        assert id1.startswith("req_")
        assert id2.startswith("req_")
        assert id1 != id2
        assert len(id1) > 10

    def test_hash_ip_address_truncate(self):
        """Test IP address truncation."""
        ipv4 = "192.168.1.100"
        result = hash_ip_address(ipv4, "salt", IPHandlingMode.TRUNCATE)
        assert result == "192.168.0.0/16"
        
        ipv6 = "2001:0db8:85a3:0000:0000:8a2e:0370:7334"
        result = hash_ip_address(ipv6, "salt", IPHandlingMode.TRUNCATE)
        assert result.startswith("2001:0db8:85a3:")
        assert result.endswith("::/64")

    def test_hash_ip_address_rotating_hash(self):
        """Test IP address rotating hash."""
        ip = "192.168.1.100"
        salt = "test-salt"
        
        result1 = hash_ip_address(ip, salt, IPHandlingMode.ROTATING_SALT_HASH)
        result2 = hash_ip_address(ip, salt, IPHandlingMode.ROTATING_SALT_HASH)
        
        assert result1 == result2  # Deterministic with same salt
        assert len(result1) == 16  # 16 chars of hex
        
        # Different salt produces different hash
        result3 = hash_ip_address(ip, "different-salt", IPHandlingMode.ROTATING_SALT_HASH)
        assert result1 != result3

    def test_hash_user_agent(self):
        """Test user agent hashing."""
        ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
        salt = "test-salt"
        
        result1 = hash_user_agent(ua, salt)
        result2 = hash_user_agent(ua, salt)
        
        assert result1 == result2
        assert len(result1) == 16

    def test_sanitize_metadata(self):
        """Test metadata sanitization."""
        metadata = {
            "allowed_field": "value",
            "device_fingerprint": "should-be-removed",
            "browser_fingerprint": "should-be-removed",
            "normal_field": "value",
        }
        
        result = sanitize_metadata(metadata, PROHIBITED_FIELDS)
        
        assert "allowed_field" in result
        assert "normal_field" in result
        assert "device_fingerprint" not in result
        assert "browser_fingerprint" not in result

    def test_prohibited_fields_constant(self):
        """Test that prohibited fields constant is defined."""
        assert len(PROHIBITED_FIELDS) > 0
        assert "device_fingerprint" in PROHIBITED_FIELDS
        assert "browser_fingerprint" in PROHIBITED_FIELDS
        assert "geolocation_latitude" in PROHIBITED_FIELDS
        assert "geolocation_longitude" in PROHIBITED_FIELDS


class TestIPHandling:
    """Tests for IP address handling modes."""

    def test_truncate_ipv4(self):
        """Test IPv4 truncation."""
        ip = "192.168.1.100"
        result = hash_ip_address(ip, "salt", IPHandlingMode.TRUNCATE)
        assert result == "192.168.0.0/16"

    def test_truncate_ipv6(self):
        """Test IPv6 truncation."""
        ip = "2001:0db8:85a3:0000:0000:8a2e:0370:7334"
        result = hash_ip_address(ip, "salt", IPHandlingMode.TRUNCATE)
        assert result.startswith("2001:0db8:85a3:")
        assert result.endswith("::/64")

    def test_rotating_hash(self):
        """Test rotating salt hash."""
        ip = "192.168.1.100"
        salt = "test-salt"
        
        result = hash_ip_address(ip, salt, IPHandlingMode.ROTATING_SALT_HASH)
        
        assert len(result) == 16
        assert all(c in "0123456789abcdef" for c in result)

    def test_none_mode(self):
        """Test NONE mode returns original IP."""
        ip = "192.168.1.100"
        result = hash_ip_address(ip, "salt", IPHandlingMode.NONE)
        assert result == ip


class TestEventTypeEnum:
    """Tests for EventType enum."""

    def test_event_type_values(self):
        """Test that all expected event types exist."""
        expected = {
            "push", "push.force", "repo.created", "repo.deleted",
            "member.added", "member.removed", "auth.failure",
            "secret.detected", "vulnerability.detected",
        }
        
        actual = {e.value for e in EventType}
        assert expected.issubset(actual)

    def test_threat_type_values(self):
        """Test that all expected threat types exist."""
        expected = {
            "high_volume_download", "repeated_auth_failure",
            "unauthorized_access", "secret_exposure",
        }
        
        actual = {t.value for t in ThreatType}
        assert expected.issubset(actual)


if __name__ == "__main__":
    pytest.main([__file__, "-v"])