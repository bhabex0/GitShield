"""
Tests for RBAC manager.
"""

import pytest
from datetime import datetime, timezone, timedelta
from unittest.mock import AsyncMock, MagicMock

from security_audit.rbac.manager import (
    RBACManager, Role, Session, Permission, UserRole,
    require_permission, require_role, require_any_permission, require_all_permissions
)
from security_audit.core.config import Config
from security_audit.core.models import User
from security_audit.storage.repository import AuditRepository


class MockConfig(Config):
    """Mock configuration for testing."""
    
    def __init__(self):
        super().__init__()
        self.rbac = type('obj', (object,), {
            'roles': {
                'admin': {
                    'description': 'Full administrative access',
                    'permissions': ['*'],
                },
                'auditor': {
                    'description': 'Read-only audit access',
                    'permissions': ['audit:read', 'alerts:read', 'audit_logs:read'],
                },
                'viewer': {
                    'description': 'Limited read access',
                    'permissions': ['audit:read', 'alerts:read'],
                },
                'webhook_processor': {
                    'description': 'Webhook ingestion only',
                    'permissions': ['audit:write'],
                },
            },
            'default_role': 'viewer',
            'session': {
                'timeout_minutes': 60,
                'idle_timeout_minutes': 15,
                'max_concurrent_sessions': 3,
            }
        })()


class MockRepository:
    """Mock repository for testing."""
    
    def __init__(self):
        self.users = {}
    
    async def create_user(self, user):
        self.users[user.id] = user
        return user
    
    async def get_user(self, user_id):
        return self.users.get(user_id)
    
    async def get_user_by_email(self, email):
        for user in self.users.values():
            if user.email == email:
                return user
        return None


@pytest.fixture
def config():
    return MockConfig()


@pytest.fixture
def repository():
    return MockRepository()


@pytest.fixture
def rbac_manager(config, repository):
    return RBACManager(config, repository)


class TestRBACManager:
    """Tests for RBACManager class."""

    def test_init_loads_roles(self, rbac_manager):
        """Test that roles are loaded from config."""
        assert "admin" in rbac_manager._roles
        assert "auditor" in rbac_manager._roles
        assert "viewer" in rbac_manager._roles
        assert "webhook_processor" in rbac_manager._roles
        
        # Check permissions
        admin_role = rbac_manager._roles["admin"]
        assert Permission.AUDIT_READ in admin_role.permissions
        assert Permission.CONFIG_WRITE in admin_role.permissions
        
        viewer_role = rbac_manager._roles["viewer"]
        assert Permission.AUDIT_READ in viewer_role.permissions
        assert Permission.CONFIG_WRITE not in viewer_role.permissions

    def test_get_role(self, rbac_manager):
        """Test getting a role by name."""
        role = rbac_manager.get_role("admin")
        assert role is not None
        assert role.name == "admin"
        assert Permission.AUDIT_READ in role.permissions

    def test_get_role_permissions(self, rbac_manager):
        """Test getting permissions for a role."""
        perms = rbac_manager.get_role_permissions("admin")
        assert Permission.AUDIT_READ in perms
        assert Permission.CONFIG_WRITE in perms

    def test_list_roles(self, rbac_manager):
        """Test listing all roles."""
        roles = rbac_manager.list_roles()
        assert len(roles) >= 4
        role_names = {r.name for r in roles}
        assert "admin" in role_names
        assert "auditor" in role_names
        assert "viewer" in role_names

    def test_create_role(self, rbac_manager):
        """Test creating a new role."""
        role = rbac_manager.create_role(
            "custom_role",
            "Custom role for testing",
            [Permission.AUDIT_READ, Permission.ALERTS_READ]
        )
        
        assert role.name == "custom_role"
        assert role.description == "Custom role for testing"
        assert Permission.AUDIT_READ in role.permissions
        assert Permission.ALERTS_READ in role.permissions
        assert role.is_system is False

    def test_create_duplicate_role_fails(self, rbac_manager):
        """Test that creating duplicate role fails."""
        rbac_manager.create_role("test_role", "Test", [Permission.AUDIT_READ])
        
        with pytest.raises(ValueError):
            rbac_manager.create_role("test_role", "Test", [Permission.AUDIT_READ])

    def test_delete_role(self, rbac_manager):
        """Test deleting a role."""
        rbac_manager.create_role("deletable_role", "Deletable", [Permission.AUDIT_READ])
        assert rbac_manager.delete_role("deletable_role") is True
        assert rbac_manager.get_role("deletable_role") is None

    def test_delete_system_role_fails(self, rbac_manager):
        """Test that system roles cannot be deleted."""
        with pytest.raises(ValueError):
            rbac_manager.delete_role("admin")

    def test_add_permission_to_role(self, rbac_manager):
        """Test adding permission to role."""
        rbac_manager.create_role("test_role", "Test", [Permission.AUDIT_READ])
        assert rbac_manager.add_permission_to_role("test_role", Permission.ALERTS_READ) is True
        
        role = rbac_manager.get_role("test_role")
        assert Permission.ALERTS_READ in role.permissions

    def test_remove_permission_from_role(self, rbac_manager):
        """Test removing permission from role."""
        rbac_manager.create_role("test_role", "Test", [Permission.AUDIT_READ, Permission.ALERTS_READ])
        assert rbac_manager.remove_permission_from_role("test_role", Permission.ALERTS_READ) is True
        
        role = rbac_manager.get_role("test_role")
        assert Permission.ALERTS_READ not in role.permissions

    def test_user_has_permission(self, rbac_manager):
        """Test user permission checking."""
        user = User(
            id="user-123",
            email="test@example.com",
            username="testuser",
            full_name="Test User",
            roles=["admin"],
        )
        
        assert rbac_manager.user_has_permission(user, Permission.AUDIT_READ) is True
        assert rbac_manager.user_has_permission(user, Permission.CONFIG_WRITE) is True
        assert rbac_manager.user_has_permission(user, Permission.USERS_WRITE) is True

    def test_user_has_any_permission(self, rbac_manager):
        """Test user has any of given permissions."""
        user = User(
            id="user-123",
            email="test@example.com",
            username="testuser",
            full_name="Test User",
            roles=["auditor"],
        )
        
        assert rbac_manager.user_has_any_permission(user, [Permission.AUDIT_READ, Permission.CONFIG_WRITE]) is True
        assert rbac_manager.user_has_any_permission(user, [Permission.CONFIG_WRITE, Permission.USERS_WRITE]) is False

    def test_user_has_all_permissions(self, rbac_manager):
        """Test user has all given permissions."""
        user = User(
            id="user-123",
            email="test@example.com",
            username="testuser",
            full_name="Test User",
            roles=["admin"],
        )
        
        assert rbac_manager.user_has_all_permissions(user, [Permission.AUDIT_READ, Permission.CONFIG_WRITE]) is True
        assert rbac_manager.user_has_all_permissions(user, [Permission.AUDIT_READ, Permission.USERS_WRITE]) is True
        
        viewer = User(
            id="user-456",
            email="viewer@example.com",
            username="viewer",
            full_name="Viewer",
            roles=["viewer"],
        )
        
        assert rbac_manager.user_has_all_permissions(viewer, [Permission.AUDIT_READ, Permission.ALERTS_READ]) is True
        assert rbac_manager.user_has_all_permissions(viewer, [Permission.AUDIT_READ, Permission.CONFIG_WRITE]) is False

    def test_get_user_permissions(self, rbac_manager):
        """Test getting all user permissions."""
        user = User(
            id="user-123",
            email="test@example.com",
            username="testuser",
            full_name="Test User",
            roles=["admin", "auditor"],
        )
        
        perms = rbac_manager.get_user_permissions(user)
        
        assert Permission.AUDIT_READ in perms
        assert Permission.CONFIG_WRITE in perms
        assert Permission.ALERTS_READ in perms


class TestSessionManagement:
    """Tests for session management."""

    @pytest.mark.asyncio
    async def test_create_session(self, rbac_manager):
        """Test creating a session."""
        session = await rbac_manager.create_session(
            user_id="user-123",
            ip_hash="abc123",
            user_agent_hash="ua-hash",
        )
        
        assert session.id is not None
        assert session.user_id == "user-123"
        assert session.is_active is True
        assert session.ip_hash == "abc123"
        assert session.user_agent_hash == "ua-hash"

    @pytest.mark.asyncio
    async def test_get_session(self, rbac_manager):
        """Test getting a session."""
        session = await rbac_manager.create_session("user-123")
        
        retrieved = await rbac_manager.get_session(session.id)
        
        assert retrieved is not None
        assert retrieved.id == session.id
        assert retrieved.user_id == "user-123"

    @pytest.mark.asyncio
    async def test_get_nonexistent_session(self, rbac_manager):
        """Test getting nonexistent session."""
        session = await rbac_manager.get_session("nonexistent")
        assert session is None

    @pytest.mark.asyncio
    async def test_session_expiration(self, rbac_manager):
        """Test session expiration."""
        session = await rbac_manager.create_session("user-123")
        
        # Manually expire the session
        session.created_at = datetime.now(timezone.utc) - timedelta(minutes=70)
        
        retrieved = await rbac_manager.get_session(session.id)
        assert retrieved is None

    @pytest.mark.asyncio
    async def test_session_idle_timeout(self, rbac_manager):
        """Test session idle timeout."""
        session = await rbac_manager.create_session("user-123")
        
        # Manually set old last activity
        session.last_activity = datetime.now(timezone.utc) - timedelta(minutes=20)
        
        retrieved = await rbac_manager.get_session(session.id)
        assert retrieved is None

    @pytest.mark.asyncio
    async def test_invalidate_session(self, rbac_manager):
        """Test session invalidation."""
        session = await rbac_manager.create_session("user-123")
        
        result = await rbac_manager.invalidate_session(session.id)
        assert result is True
        
        retrieved = await rbac_manager.get_session(session.id)
        assert retrieved is None

    @pytest.mark.asyncio
    async def test_invalidate_user_sessions(self, rbac_manager):
        """Test invalidating all user sessions."""
        # Create multiple sessions
        session1 = await rbac_manager.create_session("user-123")
        session2 = await rbac_manager.create_session("user-123")
        session3 = await rbac_manager.create_session("user-123")
        
        count = await rbac_manager.invalidate_user_sessions("user-123")
        
        assert count == 3
        
        # All sessions should be invalidated
        for s in [session1, session2, session3]:
            retrieved = await rbac_manager.get_session(s.id)
            assert retrieved is None

    @pytest.mark.asyncio
    async def test_extend_session(self, rbac_manager):
        """Test extending session activity."""
        session = await rbac_manager.create_session("user-123")
        original_activity = session.last_activity
        
        # Wait a moment
        import asyncio
        await asyncio.sleep(0.01)
        
        result = await rbac_manager.extend_session(session.id)
        assert result is True
        assert session.last_activity > original_activity


class TestUserManagement:
    """Tests for user management."""

    @pytest.mark.asyncio
    async def test_create_user(self, rbac_manager):
        """Test creating a user."""
        user = await rbac_manager.create_user(
            email="test@example.com",
            username="testuser",
            full_name="Test User",
            roles=["analyst"],
            groups=["security-team"],
        )
        
        assert user.id is not None
        assert user.email == "test@example.com"
        assert user.username == "testuser"
        assert user.full_name == "Test User"
        assert "analyst" in user.roles
        assert "security-team" in user.groups

    @pytest.mark.asyncio
    async def test_create_user_invalid_role(self, rbac_manager):
        """Test creating user with invalid role."""
        with pytest.raises(ValueError):
            await rbac_manager.create_user(
                email="test@example.com",
                username="testuser",
                full_name="Test User",
                roles=["invalid_role"],
            )

    @pytest.mark.asyncio
    async def test_get_user(self, rbac_manager):
        """Test getting a user by ID."""
        user = await rbac_manager.create_user(
            email="test@example.com",
            username="testuser",
            full_name="Test User",
        )
        
        retrieved = await rbac_manager.get_user(user.id)
        assert retrieved is not None
        assert retrieved.id == user.id
        assert retrieved.email == user.email

    @pytest.mark.asyncio
    async def test_get_user_by_email(self, rbac_manager):
        """Test getting user by email."""
        user = await rbac_manager.create_user(
            email="test@example.com",
            username="testuser",
            full_name="Test User",
        )
        
        retrieved = await rbac_manager.get_user_by_email("test@example.com")
        assert retrieved is not None
        assert retrieved.id == user.id

    @pytest.mark.asyncio
    async def test_update_user_roles(self, rbac_manager):
        """Test updating user roles."""
        user = await rbac_manager.create_user(
            email="test@example.com",
            username="testuser",
            full_name="Test User",
            roles=["viewer"],
        )
        
        result = await rbac_manager.update_user_roles(user.id, ["analyst", "admin"])
        assert result is True

    @pytest.mark.asyncio
    async def test_update_user_roles_invalid(self, rbac_manager):
        """Test updating user roles with invalid role."""
        user = await rbac_manager.create_user(
            email="test@example.com",
            username="testuser",
            full_name="Test User",
        )
        
        with pytest.raises(ValueError):
            await rbac_manager.update_user_roles(user.id, ["invalid_role"])

    @pytest.mark.asyncio
    async def test_deactivate_user(self, rbac_manager):
        """Test deactivating a user."""
        user = await rbac_manager.create_user(
            email="test@example.com",
            username="testuser",
            full_name="Test User",
        )
        
        result = await rbac_manager.deactivate_user(user.id)
        assert result is True


class TestPermissionHelpers:
    """Tests for permission checking helpers."""

    def test_check_permission(self, rbac_manager):
        """Test checking single permission."""
        user = User(
            id="user-123",
            email="test@example.com",
            username="testuser",
            full_name="Test User",
            roles=["admin"],
        )
        
        assert rbac_manager.check_permission(user, Permission.AUDIT_READ) is True
        assert rbac_manager.check_permission(user, Permission.CONFIG_WRITE) is True
        assert rbac_manager.check_permission(user, Permission.USERS_WRITE) is True

    def test_require_permission_decorator(self):
        """Test require_permission decorator."""
        # This is a placeholder - real implementation would need request context
        decorator = require_permission(Permission.AUDIT_READ)
        assert decorator is not None

    def test_require_role_decorator(self):
        """Test require_role decorator."""
        decorator = require_role(UserRole.ADMIN)
        assert decorator is not None

    def test_require_any_permission_decorator(self):
        """Test require_any_permission decorator."""
        decorator = require_any_permission(Permission.AUDIT_READ, Permission.CONFIG_WRITE)
        assert decorator is not None

    def test_require_all_permissions_decorator(self):
        """Test require_all_permissions decorator."""
        decorator = require_all_permissions(Permission.AUDIT_READ, Permission.CONFIG_WRITE)
        assert decorator is not None


class TestSessionCleanup:
    """Tests for session cleanup."""

    @pytest.mark.asyncio
    async def test_cleanup_expired_sessions(self, rbac_manager):
        """Test cleanup of expired sessions."""
        # Create some sessions
        session1 = await rbac_manager.create_session("user-1")
        session2 = await rbac_manager.create_session("user-2")
        session3 = await rbac_manager.create_session("user-3")
        
        # Expire session1
        session1.created_at = datetime.now(timezone.utc) - timedelta(minutes=70)
        session1.last_activity = datetime.now(timezone.utc) - timedelta(minutes=20)
        
        # Expire session2 (idle)
        session2.created_at = datetime.now(timezone.utc) - timedelta(minutes=10)
        session2.last_activity = datetime.now(timezone.utc) - timedelta(minutes=20)
        
        # session3 should remain active
        assert len(rbac_manager._sessions) == 3
        
        # Manually run cleanup logic
        expired = []
        for session_id, session in rbac_manager._sessions.items():
            if not session.is_active or rbac_manager._is_session_expired(session):
                expired.append(session_id)
        
        assert len(expired) >= 2  # session1 and session2 should be expired
        
        for session_id in expired:
            await rbac_manager.invalidate_session(session_id)
        
        # session3 should still be active
        assert len(rbac_manager._sessions) == 1


# Run tests
if __name__ == "__main__":
    pytest.main([__file__, "-v"])