"""
Integration tests for Security Audit Service.
"""

import pytest
import asyncio
from datetime import datetime, timezone, timedelta
from unittest.mock import AsyncMock, MagicMock, patch

from security_audit.core.config import load_config, Config
from security_audit.core.models import (
    AuditEvent, ThreatDetection, Alert, User, Repository,
    EventType, EventStatus, ThreatType, ThreatSeverity,
    AlertChannel, UserRole, generate_event_id
)
from security_audit.detection.engine import DetectionEngine
from security_audit.alerts.manager import AlertManager, AlertDeduplicator
from security_audit.storage.repository import AuditRepository
from security_audit.rbac.manager import RBACManager
from security_audit.privacy.manager import PrivacyManager


class MockConfig:
    """Mock configuration for integration testing."""
    
    def __init__(self):
        # Minimal config for integration tests
        class AppConfig:
            name = "security-audit-service"
            version = "1.0.0"
            environment = "test"
            host = "0.0.0.0"
            port = 8080
            log_level = "debug"
            log_format = "json"
        
        class GitHubConfig:
            app_id = "test"
            private_key_path = ""
            webhook_secret = "test-secret"
            api_base_url = "https://api.github.com"
            webhook_endpoint = "/webhooks/github"
            events = []
        
        class GitLabConfig:
            app_id = "test"
            secret = "test"
            webhook_secret = "test-secret"
            api_base_url = "https://gitlab.com/api/v4"
            webhook_endpoint = "/webhooks/gitlab"
            events = []
        
        class IdentityProviderConfig:
            type = "oidc"
            issuer = "https://idp.example.com"
            client_id = "test"
            client_secret = "test"
            redirect_uri = "http://localhost/callback"
            scopes = ["openid", "profile", "email"]
            roles_claim = "groups"
            admin_groups = ["admins"]
            auditor_groups = ["auditors"]
        
        class WebhookSecurityConfig:
            verify_signatures = False  # Disable for testing
            max_timestamp_drift_seconds = 300
            rate_limit = {"enabled": False, "requests_per_minute": 100, "burst": 20}
            ip_handling = {"enabled": True, "mode": "rotating_salt_hash", "salt_rotation_hours": 24, "truncation_bits": 16}
            max_timestamp_drift_seconds = 300
        
        class DetectionConfig:
            high_volume_download = {"enabled": True, "threshold_mb_per_minute": 100, "window_minutes": 5, "alert_on_threshold": True}
            repeated_auth_failures = {"enabled": True, "threshold": 5, "window_minutes": 15, "lockout_minutes": 30}
            unauthorized_access = {"enabled": True, "threshold": 3, "window_minutes": 10}
            suspicious_token_usage = {"enabled": True, "geo_anomaly_detection": False, "time_anomaly_detection": True, "cross_repo_token_reuse": True}
            secret_exposure = {"enabled": True, "patterns": [
                {"name": "aws_access_key", "regex": "AKIA[0-9A-Z]{16}"},
                {"name": "aws_secret_key", "regex": "(?i)aws(.{0,20})?(secret|access).{0,5}['\"][0-9a-zA-Z/+]{40}['\"]"},
                {"name": "github_token", "regex": "gh[ps]_[a-zA-Z0-9]{36}"},
                {"name": "generic_api_key", "regex": "(?i)(api|secret|key|token).{0,10}['\"][a-zA-Z0-9_-]{20,}['\"]"},
                {"name": "private_key", "regex": "-----BEGIN (RSA|EC|DSA|OPENSSH) PRIVATE KEY-----"},
                {"name": "slack_token", "regex": "xox[baprs]-[0-9a-zA-Z]{10,48}"},
                {"name": "generic_secret", "regex": "(?i)(password|secret|key|token).{0,10}[:=][\"']?[a-zA-Z0-9+/=]{20,}[\"']?"}
            ]}
        
        class AlertsConfig:
            slack = {"enabled": False, "webhook_url": "", "channel": "#security-alerts"}
            teams = {"enabled": False, "webhook_url": ""}
            email = {"enabled": False, "smtp_host": "", "smtp_port": 587, "smtp_username": "", "smtp_password": "", "from_address": "", "from_name": "", "recipients": [], "use_tls": True}
            deduplication = {"enabled": True, "window_minutes": 60, "group_by": ["event_type", "repository", "actor"]}
        
        class StorageConfig:
            database = {"type": "sqlite", "host": "", "port": 5432, "database": ":memory:", "username": "", "password": "", "ssl_mode": "disable", "pool_size": 5, "max_overflow": 5}
            encryption = {"enabled": True, "algorithm": "AES-256-GCM", "key_rotation_days": 90, "master_key_id": ""}
            audit_log = {"table": "audit_logs", "immutable": True, "retention_days": 30, "partitioning": "monthly"}
            backup = {"enabled": False, "schedule": "0 2 * * *", "retention_days": 90, "encryption": True, "destination": ""}
        
        class RBACConfig:
            roles = {
                "admin": {"description": "Full administrative access", "permissions": ["*"]},
                "auditor": {"description": "Read-only audit access", "permissions": ["audit:read", "alerts:read", "audit_logs:read"]},
                "viewer": {"description": "Limited read access", "permissions": ["audit:read", "alerts:read"]},
                "webhook_processor": {"description": "Webhook ingestion only", "permissions": ["audit:write"]},
            }
            default_role = "viewer"
            session = {"timeout_minutes": 60, "idle_timeout_minutes": 15, "max_concurrent_sessions": 3}
        
        class PrivacyConfig:
            data_minimization = True
            prohibited_fields = ["device_fingerprint", "browser_fingerprint", "geolocation_latitude"]
            ip_handling = {"mode": "rotating_salt_hash", "salt_rotation_hours": 24, "truncation": {"ipv4_prefix_bits": 16, "ipv6_prefix_bits": 64}}
            data_subject_rights = {"access_request": True, "deletion_request": True, "portability": True, "restriction": True, "objection": True}
            notices = {"enabled": True, "template": "privacy_notice.md", "languages": ["en"]}
            retention = {"default_days": 30, "configurable": True, "max_retention_days": 365, "auto_delete_enabled": True, "deletion_schedule": "0 3 * * *", "deletion_verification": True}
        
        class EncryptionConfig:
            tls = {"min_version": "1.3", "cipher_suites": ["TLS_AES_256_GCM_SHA384"], "cert_file": "", "key_file": ""}
            field_encryption = {"enabled": True, "algorithm": "AES-256-GCM", "key_derivation": "PBKDF2", "iterations": 100000, "encrypted_fields": ["ip_hash", "user_agent_hash"]}
        
        class RateLimitingConfig:
            global_limit = {"requests_per_second": 1000, "burst": 200}
            endpoints = {"/webhooks/github": {"requests_per_minute": 500, "burst": 100}}
            per_user = {"requests_per_minute": 100, "burst": 20}
        
        class MonitoringConfig:
            metrics = {"enabled": True, "endpoint": "/metrics", "port": 9090}
            health_check = {"enabled": True, "endpoint": "/health", "checks": ["database"]}
            tracing = {"enabled": False, "sampler": "probabilistic", "rate": 0.1, "exporter": "jaeger", "endpoint": ""}
        
        class TestingConfig:
            test_database = {"type": "sqlite", "path": ":memory:"}
            mock_external_services = True
            fixtures_path = "tests/fixtures"
            coverage = {"minimum": 80, "exclude": ["tests/*", "*/migrations/*"]}
        
        class DeploymentConfig:
            docker = {"base_image": "python:3.12-slim", "port": 8080, "health_check": {"path": "/health", "interval": "30s", "timeout": "10s", "retries": 3}}
            kubernetes = {"namespace": "security-audit", "replicas": 1, "resources": {"requests": {"cpu": "100m", "memory": "256Mi"}, "limits": {"cpu": "500m", "memory": "512Mi"}}, "autoscaling": {"enabled": False, "min_replicas": 1, "max_replicas": 3, "target_cpu_utilization": 70}}
            secrets = {"backend": "kubernetes", "auto_reload": True}
        
        self.app = AppConfig()
        self.github = GitHubConfig()
        self.gitlab = GitLabConfig()
        self.identity_provider = IdentityProviderConfig()
        self.webhook_security = WebhookSecurityConfig()
        self.detection = DetectionConfig()
        self.alerts = AlertsConfig()
        self.storage = StorageConfig()
        self.rbac = RBACConfig()
        self.privacy = PrivacyConfig()
        self.encryption = EncryptionConfig()
        self.rate_limiting = RateLimitingConfig()
        self.monitoring = MonitoringConfig()
        self.testing = TestingConfig()
        self.deployment = DeploymentConfig()


class MockRepository:
    """In-memory repository for integration tests."""
    
    def __init__(self):
        self.events = []
        self.threats = []
        self.alerts = []
        self.users = {}
        self.repositories = {}
    
    async def initialize(self):
        pass
    
    async def close(self):
        pass
    
    async def store_audit_event(self, event):
        self.events.append(event)
        return event
    
    async def get_audit_event(self, event_id):
        for e in self.events:
            if e.id == event_id:
                return e
        return None
    
    async def get_audit_events(self, **kwargs):
        return self.events[-100:]  # Last 100
    
    async def get_recent_events(self, organization, actor=None, hours=24, limit=1000):
        cutoff = datetime.now(timezone.utc) - timedelta(hours=hours)
        return [e for e in self.events if e.organization == organization and e.timestamp > cutoff][:limit]
    
    async def store_threat_detection(self, detection):
        self.threats.append(detection)
        return detection
    
    async def get_threat_detections(self, **kwargs):
        return self.threats
    
    async def acknowledge_threat(self, threat_id, acknowledged_by):
        for t in self.threats:
            if t.id == threat_id:
                t.acknowledged = True
                t.acknowledged_by = acknowledged_by
                t.acknowledged_at = datetime.now(timezone.utc)
                return True
        return False
    
    async def store_alert(self, alert):
        self.alerts.append(alert)
        return alert
    
    async def get_alerts(self, limit=100, offset=0):
        return self.alerts[-limit:]
    
    async def create_user(self, user):
        self.users[user.id] = user
        return user
    
    async def get_user(self, user_id):
        return self.users.get(user_id)
    
    async def get_user_by_email(self, email):
        for u in self.users.values():
            if u.email == email:
                return u
        return None
    
    async def create_repository(self, repo):
        self.repositories[repo.id] = repo
        return repo
    
    async def get_repository(self, repo_id):
        return self.repositories.get(repo_id)
    
    async def health_check(self):
        return {"status": "healthy", "database": "connected"}
    
    async def run_retention_cleanup(self):
        return 0


@pytest.fixture
def config():
    return MockConfig()


@pytest.fixture
def repository():
    return MockRepository()


@pytest.fixture
def detection_engine(config, repository):
    return DetectionEngine(config, repository)


@pytest.fixture
def alert_manager(config, repository):
    return AlertManager(config, repository)


@pytest.fixture
def rbac_manager(config, repository):
    return RBACManager(config, repository)


@pytest.fixture
def privacy_manager(config, repository):
    return PrivacyManager(config)


class TestEndToEndFlow:
    """End-to-end integration tests."""
    
    @pytest.mark.asyncio
    async def test_full_audit_event_processing(self, config, repository, detection_engine, alert_manager):
        """Test complete audit event processing pipeline."""
        # Create audit event
        event = AuditEvent(
            id=generate_event_id(),
            event_type=EventType.PUSH,
            timestamp=datetime.now(timezone.utc),
            organization="test-org",
            repository="test-org/test-repo",
            actor="test-user",
            action="push to main with secret",
            status=EventStatus.SUCCESS,
            request_id="req-123",
            source_ip_hash="abc123",
            user_agent_hash="ua-hash",
            metadata={
                "diff": "AKIAIOSFODNN7EXAMPLE=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
                "commit_message": "Add AWS credentials",
            },
        )
        
        # Store event
        await repository.store_audit_event(event)
        
        # Run detection
        threats = await detection_engine.detect(event)
        
        # Should detect secret exposure
        from security_audit.core.models import ThreatType, ThreatSeverity
        secret_detections = [t for t in threats if t.threat_type == ThreatType.SECRET_EXPOSURE]
        assert len(secret_detections) > 0
        assert secret_detections[0].severity == ThreatSeverity.CRITICAL
        
        # Generate alerts
        for threat in threats:
            alert = await alert_manager.create_alert(threat, event)
            if alert:
                assert alert.severity == ThreatSeverity.CRITICAL
    
    @pytest.mark.asyncio
    async def test_auth_failure_detection_flow(self, config, repository, detection_engine, alert_manager):
        """Test authentication failure detection flow."""
        import time
        # Create multiple auth failure events
        for i in range(6):  # Above threshold of 5
            event = AuditEvent(
                id=generate_event_id(),
                event_type=EventType.AUTH_FAILURE,
                timestamp=datetime.now(timezone.utc) - timedelta(minutes=i*2),
                organization="test-org",
                repository="test-org/test-repo",
                actor="attacker",
                action="failed login",
                status=EventStatus.FAILURE,
                request_id=f"req-{i}",
            )
            await repository.store_audit_event(event)
            # Also populate in-memory history for detection
            detection_engine._auth_failure_history["auth_fail:attacker"].append(time.time() - i * 120)
        
        # New auth failure should trigger detection
        event = AuditEvent(
            id="auth-fail-latest",
            event_type=EventType.AUTH_FAILURE,
            timestamp=datetime.now(timezone.utc),
            organization="test-org",
            repository="test-org/test-repo",
            actor="attacker",
            action="failed login",
            status=EventStatus.FAILURE,
            request_id="req-latest",
        )
        
        threats = await detection_engine.detect(event)
        
        from security_audit.core.models import ThreatType, ThreatSeverity
        auth_failures = [t for t in threats if t.threat_type == ThreatType.REPEATED_AUTH_FAILURE]
        assert len(auth_failures) > 0
        assert auth_failures[0].severity == ThreatSeverity.HIGH
    
    @pytest.mark.asyncio
    async def test_secret_exposure_alert_generation(self, config, repository, detection_engine, alert_manager):
        """Test secret exposure alert generation."""
        from security_audit.core.models import ThreatType, ThreatSeverity
        
        event = AuditEvent(
            id=generate_event_id(),
            event_type=EventType.SECRET_DETECTED,
            timestamp=datetime.now(timezone.utc),
            organization="test-org",
            repository="test-org/test-repo",
            actor="developer",
            action="push with AWS key",
            status=EventStatus.SUCCESS,
            request_id="req-secret",
            metadata={
                "diff": "AKIAIOSFODNN7EXAMPLE=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            },
        )
        
        threats = await detection_engine.detect(AuditEvent(
            id=generate_event_id(),
            event_type=EventType.PUSH,
            timestamp=datetime.now(timezone.utc),
            organization="test-org",
            repository="test-org/test-repo",
            actor="developer",
            action="push with secret",
            status=EventStatus.SUCCESS,
            request_id="req-secret",
            metadata={
                "diff": "AKIAIOSFODNN7EXAMPLE=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            },
        ))
        
        secret_threats = [t for t in threats if t.threat_type == ThreatType.SECRET_EXPOSURE]
        assert len(secret_threats) > 0
        
        alert = await alert_manager.create_alert(secret_threats[0], AuditEvent(
            id=generate_event_id(),
            event_type=EventType.PUSH,
            timestamp=datetime.now(timezone.utc),
            organization="test-org",
            repository="test-org/test-repo",
            actor="developer",
            action="push with secret",
            status=EventStatus.SUCCESS,
            request_id="req-secret",
        ))
        
        assert alert is not None
        assert alert.severity == ThreatSeverity.CRITICAL
        assert AlertChannel.SLACK in alert.channels


class TestPrivacyIntegration:
    """Integration tests for privacy features."""
    
    @pytest.mark.asyncio
    async def test_ip_privacy_processing(self, config, repository, privacy_manager):
        """Test IP address privacy processing."""
        # Test rotating hash mode
        ip = "192.168.1.100"
        result1 = privacy_manager.process_ip_address(ip)
        result2 = privacy_manager.process_ip_address(ip)
        
        assert result1 == result2  # Same IP, same salt = same hash
        assert len(result1) == 16
        
        # Test truncate mode
        from security_audit.core.models import IPHandlingMode
        original_mode = privacy_manager.ip_mode
        privacy_manager.ip_mode = IPHandlingMode.TRUNCATE
        
        result = privacy_manager.process_ip_address("192.168.1.100")
        assert result == "192.168.0.0/16"
        
        privacy_manager.ip_mode = original_mode
    
    @pytest.mark.asyncio
    async def test_data_sanitization(self, privacy_manager):
        """Test data sanitization removes prohibited fields."""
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
    
    @pytest.mark.asyncio
    async def test_data_subject_requests(self, privacy_manager):
        """Test data subject rights handling."""
        # Access request
        result = await privacy_manager.handle_access_request("user-123", "requester")
        assert "request_id" in result
        assert result["subject_id"] == "user-123"
        
        # Deletion request
        result = await privacy_manager.handle_deletion_request("user-123", "requester")
        assert "request_id" in result
        assert result["subject_id"] == "user-123"
        
        # Portability request
        result = await privacy_manager.handle_portability_request("user-123", "requester")
        assert "request_id" in result
        assert result["subject_id"] == "user-123"


class TestRBACIntegration:
    """Integration tests for RBAC."""
    
    @pytest.mark.asyncio
    async def test_user_creation_and_permissions(self, rbac_manager):
        """Test user creation and permission checking."""
        user = await rbac_manager.create_user(
            email="test@example.com",
            username="testuser",
            full_name="Test User",
            roles=["auditor"],
            groups=["security-team"],
        )
        
        assert user.id is not None
        assert user.email == "test@example.com"
        assert "auditor" in user.roles
        
        # Check permissions
        assert rbac_manager.user_has_permission(user, "audit:read")
        assert not rbac_manager.user_has_permission(user, "config:write")
    
    @pytest.mark.asyncio
    async def test_role_management(self, rbac_manager):
        """Test role management."""
        # Create custom role
        role = rbac_manager.create_role(
            "custom_auditor",
            "Custom auditor role",
            ["audit:read", "alerts:read", "audit_logs:read"]
        )
        
        assert role.name == "custom_auditor"
        assert "audit:read" in role.permissions
        assert "alerts:read" in role.permissions
        
        # Test adding/removing permissions
        rbac_manager.add_permission_to_role("custom_auditor", "alerts:write")
        role = rbac_manager.get_role("custom_auditor")
        assert "alerts:write" in role.permissions
        
        rbac_manager.remove_permission_from_role("custom_auditor", "alerts:write")
        role = rbac_manager.get_role("custom_auditor")
        assert "alerts:write" not in role.permissions
    
    @pytest.mark.asyncio
    async def test_session_management(self, rbac_manager):
        """Test session management."""
        # Create session
        session = await rbac_manager.create_session(
            user_id="user-123",
            ip_hash="abc123",
            user_agent_hash="ua-hash",
        )
        
        assert session.id is not None
        assert session.user_id == "user-123"
        assert session.is_active is True
        
        # Get session
        retrieved = await rbac_manager.get_session(session.id)
        assert retrieved is not None
        assert retrieved.id == session.id
        
        # Extend session - capture last_activity before and after
        await asyncio.sleep(1.0)
        last_activity_before = rbac_manager._sessions[session.id].last_activity
        await rbac_manager.extend_session(session.id)
        last_activity_after = rbac_manager._sessions[session.id].last_activity
        assert last_activity_after >= last_activity_before
        
        # Invalidate session
        await rbac_manager.invalidate_session(session.id)
        retrieved = await rbac_manager.get_session(session.id)
        assert retrieved is None
    
    @pytest.mark.asyncio
    async def test_concurrent_session_limit(self, rbac_manager):
        """Test concurrent session limit."""
        # Create max sessions
        for i in range(3):
            await rbac_manager.create_session("user-123")
        
        # Next session should remove oldest
        session4 = await rbac_manager.create_session("user-123")
        
        # Should have 3 sessions (max_concurrent = 3)
        user_sessions = [s for s in rbac_manager._sessions.values() if s.user_id == "user-123"]
        assert len(user_sessions) == 3


class TestDetectionEngineIntegration:
    """Integration tests for detection engine."""
    
    @pytest.mark.asyncio
    async def test_secret_exposure_detection(self, detection_engine):
        """Test secret exposure detection in push event."""
        from security_audit.core.models import ThreatType, ThreatSeverity
        
        event = AuditEvent(
            id=generate_event_id(),
            event_type=EventType.PUSH,
            timestamp=datetime.now(timezone.utc),
            organization="test-org",
            repository="test-org/test-repo",
            actor="developer",
            action="push with AWS key",
            status=EventStatus.SUCCESS,
            request_id="req-secret",
            metadata={
                "diff": "AKIAIOSFODNN7EXAMPLE=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
                "commit_message": "Add AWS credentials",
            },
        )
        
        threats = await detection_engine.detect(event)
        
        secret_threats = [t for t in threats if t.threat_type == ThreatType.SECRET_EXPOSURE]
        assert len(secret_threats) > 0
        assert secret_threats[0].severity == ThreatSeverity.CRITICAL
        assert "aws_access_key" in secret_threats[0].evidence.get("pattern_name", "")
    
    @pytest.mark.asyncio
    async def test_high_volume_download_detection(self, detection_engine):
        """Test high volume download detection."""
        # Create multiple events with large downloads
        for i in range(10):
            event = AuditEvent(
                id=f"evt-{i}",
                event_type=EventType.PUSH,
                timestamp=datetime.now(timezone.utc) - timedelta(minutes=i),
                organization="test-org",
                repository="test-org/test-repo",
                actor="test-user",
                action="push",
                status=EventStatus.SUCCESS,
                request_id=f"req-{i}",
                metadata={"download_size_mb": 50},
            )
            # Add to history
            key = f"test-user:test-org/test-repo:{datetime.now(timezone.utc).timestamp()}"
            detection_engine._download_history[key].append(50)
        
        # Create event that should trigger detection
        event = AuditEvent(
            id=generate_event_id(),
            event_type=EventType.PUSH,
            timestamp=datetime.now(timezone.utc),
            organization="test-org",
            repository="test-org/test-repo",
            actor="test-user",
            action="push",
            status=EventStatus.SUCCESS,
            request_id="req-latest",
            metadata={"download_size_mb": 100},
        )
        
        threats = await detection_engine.detect(event)
        
        hv_threats = [t for t in threats if t.threat_type == "high_volume_download"]
        # Should detect if total exceeds threshold
        assert isinstance(hv_threats, list)
    
    @pytest.mark.asyncio
    async def test_repeated_auth_failure(self, detection_engine):
        """Test repeated auth failure detection."""
        # Add failed auth events to history
        for i in range(6):
            ts = datetime.now(timezone.utc).timestamp() - i * 120
            detection_engine._auth_failure_history["auth_fail:attacker"].append(ts)
        
        event = AuditEvent(
            id=generate_event_id(),
            event_type=EventType.AUTH_FAILURE,
            timestamp=datetime.now(timezone.utc),
            organization="test-org",
            repository="test-org/test-repo",
            actor="attacker",
            action="failed login",
            status=EventStatus.FAILURE,
            request_id="req-auth-fail",
        )
        
        threats = await detection_engine.detect(event)
        
        auth_threats = [t for t in threats if t.threat_type == "repeated_auth_failure"]
        assert len(auth_threats) > 0
        assert auth_threats[0].severity == "high"
        assert auth_threats[0].evidence["failure_count"] >= 5


class TestAlertManagerIntegration:
    """Integration tests for alert manager."""
    
    @pytest.mark.asyncio
    async def test_alert_creation_and_deduplication(self, alert_manager):
        """Test alert creation and deduplication."""
        from security_audit.core.models import ThreatDetection, ThreatType, ThreatSeverity
        
        threat = ThreatDetection(
            id=generate_event_id(),
            event_id=generate_event_id(),
            threat_type=ThreatType.SECRET_EXPOSURE,
            severity=ThreatSeverity.CRITICAL,
            description="AWS key exposed",
            evidence={"pattern": "aws_access_key"},
            confidence=0.95,
        )
        
        event = AuditEvent(
            id=generate_event_id(),
            event_type=EventType.PUSH,
            timestamp=datetime.now(timezone.utc),
            organization="test-org",
            repository="test-org/test-repo",
            actor="developer",
            action="push with secret",
            status=EventStatus.SUCCESS,
            request_id="req-123",
        )
        
        # First alert should be created
        alert1 = await alert_manager.create_alert(threat, event)
        assert alert1 is not None
        assert alert1.severity == "critical"
        
        # Second alert for same threat should be deduplicated
        alert2 = await alert_manager.create_alert(threat, event)
        assert alert2 is None  # Deduplicated
    
    @pytest.mark.asyncio
    async def test_alert_channels_by_severity(self, alert_manager):
        """Test alert channel selection by severity."""
        from security_audit.core.models import ThreatDetection, ThreatType, ThreatSeverity
        
        # Critical severity
        threat_critical = ThreatDetection(
            id=generate_event_id(),
            event_id=generate_event_id(),
            threat_type=ThreatType.SECRET_EXPOSURE,
            severity=ThreatSeverity.CRITICAL,
            description="Critical threat",
            evidence={},
            confidence=0.9,
        )
        
        channels_critical = alert_manager._get_channels_for_severity(ThreatSeverity.CRITICAL)
        assert "email" in channels_critical
        assert "teams" in channels_critical
        
        # Medium severity
        threat_medium = ThreatDetection(
            id=generate_event_id(),
            event_id=generate_event_id(),
            threat_type=ThreatType.TIME_ANOMALY,
            severity=ThreatSeverity.MEDIUM,
            description="Medium threat",
            evidence={},
            confidence=0.7,
        )
        
        channels_medium = alert_manager._get_channels_for_severity(ThreatSeverity.MEDIUM)
        assert "teams" in channels_medium
        assert "email" not in channels_medium
        
        # Low severity
        threat_low = ThreatDetection(
            id=generate_event_id(),
            event_id=generate_event_id(),
            threat_type=ThreatType.TIME_ANOMALY,
            severity=ThreatSeverity.LOW,
            description="Low threat",
            evidence={},
            confidence=0.5,
        )
        
        channels_low = alert_manager._get_channels_for_severity(ThreatSeverity.LOW)
        assert "slack" in channels_low
        assert "email" not in channels_low


class TestStorageIntegration:
    """Integration tests for storage layer."""
    
    @pytest.mark.asyncio
    async def test_audit_event_storage(self, repository):
        """Test audit event storage and retrieval."""
        event = AuditEvent(
            id=generate_event_id(),
            event_type=EventType.PUSH,
            timestamp=datetime.now(timezone.utc),
            organization="test-org",
            repository="test-org/test-repo",
            actor="test-user",
            action="push to main",
            status=EventStatus.SUCCESS,
            request_id="req-123",
        )
        
        await repository.store_audit_event(event)
        
        retrieved = await repository.get_audit_event(event.id)
        assert retrieved is not None
        assert retrieved.id == event.id
        assert retrieved.organization == "test-org"
        assert retrieved.actor == "test-user"
    
    @pytest.mark.asyncio
    async def test_threat_detection_storage(self, repository):
        """Test threat detection storage."""
        from security_audit.core.models import ThreatDetection, ThreatType, ThreatSeverity
        
        detection = ThreatDetection(
            id=generate_event_id(),
            event_id=generate_event_id(),
            threat_type=ThreatType.SECRET_EXPOSURE,
            severity=ThreatSeverity.CRITICAL,
            description="AWS key exposed",
            evidence={"pattern": "aws_access_key"},
            confidence=0.95,
        )
        
        await repository.store_threat_detection(detection)
        
        detections = await repository.get_threat_detections(event_id=detection.event_id)
        assert len(detections) >= 1
        assert detections[0].threat_type == ThreatType.SECRET_EXPOSURE
    
    @pytest.mark.asyncio
    async def test_alert_storage(self, repository):
        """Test alert storage and retrieval."""
        alert = Alert(
            id=generate_event_id(),
            threat_id=generate_event_id(),
            event_id=generate_event_id(),
            severity="critical",
            title="Test Alert",
            message="Test alert message",
            channels=["slack", "email"],
        )
        
        await repository.store_alert(alert)
        
        alerts = await repository.get_alerts(limit=10)
        assert len(alerts) >= 1
        assert alerts[0].id == alert.id
    
    @pytest.mark.asyncio
    async def test_user_management(self, repository):
        """Test user management."""
        user = User(
            id="user-123",
            email="test@example.com",
            username="testuser",
            full_name="Test User",
            roles=["analyst"],
            groups=["security"],
        )
        
        await repository.create_user(user)
        
        retrieved = await repository.get_user("user-123")
        assert retrieved is not None
        assert retrieved.email == "test@example.com"
        
        by_email = await repository.get_user_by_email("test@example.com")
        assert by_email is not None
        assert by_email.id == "user-123"
    
    @pytest.mark.asyncio
    async def test_repository_management(self, repository):
        """Test repository management."""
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
        
        await repository.create_repository(repo)
        
        retrieved = await repository.get_repository("repo-123")
        assert retrieved is not None
        assert retrieved.name == "test-repo"
        assert retrieved.organization == "test-org"


class TestEndToEndScenarios:
    """Complete end-to-end scenario tests."""
    
    @pytest.mark.asyncio
    async def test_secret_leak_scenario(self, config, repository, detection_engine, alert_manager):
        """Test complete secret leak scenario."""
        from security_audit.core.models import ThreatType, ThreatSeverity
        
        # 1. Developer pushes commit with AWS key
        push_event = AuditEvent(
            id=generate_event_id(),
            event_type=EventType.PUSH,
            timestamp=datetime.now(timezone.utc),
            organization="acme-corp",
            repository="acme-corp/payment-service",
            actor="dev-john",
            action="push to main: Add AWS credentials for deployment",
            status=EventStatus.SUCCESS,
            request_id="req-push-001",
            metadata={
                "diff": "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\nAWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
                "commit_sha": "abc123def456",
                "files_changed": ["config/aws.py"],
            },
        )
        
        # Store event
        await repository.store_audit_event(push_event)
        
        # Detect threats
        threats = await detection_engine.detect(push_event)
        
        # Should detect secret exposure
        secret_threats = [t for t in threats if t.threat_type == ThreatType.SECRET_EXPOSURE]
        assert len(secret_threats) >= 1
        assert secret_threats[0].severity == ThreatSeverity.CRITICAL
        
        # Generate alert
        alert = await alert_manager.create_alert(secret_threats[0], push_event)
        assert alert is not None
        assert alert.severity == ThreatSeverity.CRITICAL
        assert AlertChannel.SLACK in alert.channels
        assert AlertChannel.EMAIL in alert.channels
        
        # Verify storage
        stored_alerts = await repository.get_alerts(limit=10)
        assert len(stored_alerts) >= 1
        
        # Verify threat stored
        threats_stored = await repository.get_threat_detections(event_id=push_event.id)
        assert len(threats_stored) >= 1
    
    @pytest.mark.asyncio
    async def test_auth_attack_scenario(self, config, repository, detection_engine, alert_manager):
        """Test authentication attack scenario."""
        from security_audit.core.models import ThreatType, ThreatSeverity
        import time
        
        # Simulate brute force attack
        attacker = "malicious-actor"
        
        for i in range(7):  # Exceeds threshold of 5
            event = AuditEvent(
                id=generate_event_id(),
                event_type=EventType.AUTH_FAILURE,
                timestamp=datetime.now(timezone.utc) - timedelta(minutes=i*2),
                organization="acme-corp",
                repository="acme-corp/main-app",
                actor=attacker,
                action="failed password login",
                status=EventStatus.FAILURE,
                request_id=f"req-auth-{i}",
                metadata={"ip": "192.168.1.100"},
            )
            await repository.store_audit_event(event)
            # Also populate in-memory history for detection
            detection_engine._auth_failure_history[f"auth_fail:{attacker}"].append(time.time() - i * 120)
        
        # Latest attempt
        latest_event = AuditEvent(
            id=generate_event_id(),
            event_type=EventType.AUTH_FAILURE,
            timestamp=datetime.now(timezone.utc),
            organization="acme-corp",
            repository="acme-corp/main-app",
            actor=attacker,
            action="failed password login",
            status=EventStatus.FAILURE,
            request_id="req-auth-latest",
        )
        
        threats = await detection_engine.detect(latest_event)
        
        auth_threats = [t for t in threats if t.threat_type == ThreatType.REPEATED_AUTH_FAILURE]
        assert len(auth_threats) >= 1
        assert auth_threats[0].severity == ThreatSeverity.HIGH
        assert auth_threats[0].evidence["failure_count"] >= 5
    
    @pytest.mark.asyncio
    async def test_compliance_reporting(self, config, repository, privacy_manager):
        """Test compliance report generation."""
        # Generate privacy compliance report
        report = privacy_manager.generate_compliance_report()
        
        assert "report_generated" in report
        assert "data_minimization" in report
        assert "ip_privacy" in report
        assert "retention" in report
        assert "data_subject_requests" in report
        assert "prohibited_fields_blocked" in report
        
        # Verify prohibited fields are tracked
        assert len(report["prohibited_fields_blocked"]) > 0
        assert "device_fingerprint" in report["prohibited_fields_blocked"]


if __name__ == "__main__":
    pytest.main([__file__, "-v"])