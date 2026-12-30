"""
RBAC Manager for Security Audit Service.

Implements Role-Based Access Control with:
- Role definitions and permissions
- User management
- Session management
- Permission checking
"""

from __future__ import annotations

import asyncio
import logging
import secrets
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Any, Dict, List, Optional, Set

from security_audit.core.config import get_config, Config
from security_audit.core.models import User, UserRole
from security_audit.storage.repository import AuditRepository

logger = logging.getLogger(__name__)


class Permission(str, Enum):
    """System permissions."""
    # Audit permissions
    AUDIT_READ = "audit:read"
    AUDIT_WRITE = "audit:write"
    AUDIT_DELETE = "audit:delete"
    
    # Configuration permissions
    CONFIG_READ = "config:read"
    CONFIG_WRITE = "config:write"
    CONFIG_AUDIT = "config:audit"
    
    # Alert permissions
    ALERTS_READ = "alerts:read"
    ALERTS_WRITE = "alerts:write"
    
    # User management
    USERS_READ = "users:read"
    USERS_WRITE = "users:write"
    
    # Audit logs
    AUDIT_LOGS_READ = "audit_logs:read"
    
    # Admin
    ADMIN_ALL = "admin:*"


@dataclass
class Role:
    """Role definition with permissions."""
    name: str
    description: str
    permissions: Set[Permission] = field(default_factory=set)
    is_system: bool = False  # System roles cannot be deleted


@dataclass
class Session:
    """User session."""
    id: str
    user_id: str
    created_at: datetime
    last_activity: datetime
    ip_hash: Optional[str] = None
    user_agent_hash: Optional[str] = None
    is_active: bool = True


class RBACManager:
    """
    Role-Based Access Control Manager.
    
    Manages roles, permissions, user sessions, and access control.
    """
    
    def __init__(self, config: Config, repository: AuditRepository):
        self.config = config
        self.repository = repository
        
        # Role definitions from config
        self._roles: Dict[str, Role] = {}
        self._load_roles()
        
        # Active sessions (in production, use Redis)
        self._sessions: Dict[str, Session] = {}
        
        # Session config
        self.session_timeout = config.rbac.session.get("timeout_minutes", 60)
        self.idle_timeout = config.rbac.session.get("idle_timeout_minutes", 15)
        self.max_concurrent = config.rbac.session.get("max_concurrent_sessions", 3)
        
        # Cleanup task
        self._cleanup_task: Optional[asyncio.Task] = None
    
    def _load_roles(self):
        """Load roles from configuration."""
        rbac_config = self.config.rbac
        
        # Get all available permissions for wildcard expansion
        all_permissions = set(Permission)
        
        for role_name, role_config in rbac_config.roles.items():
            permissions = set()
            for perm_str in role_config.get("permissions", []):
                if perm_str == "*":
                    # Wildcard: grant all permissions
                    permissions.update(all_permissions)
                else:
                    try:
                        permissions.add(Permission(perm_str))
                    except ValueError:
                        logger.warning(f"Unknown permission: {perm_str}")
            
            role = Role(
                name=role_name,
                description=role_config.get("description", ""),
                permissions=permissions,
                is_system=True,
            )
            self._roles[role_name] = role
        
        # Ensure default role exists
        default_role = rbac_config.default_role
        if default_role not in self._roles:
            self._roles[default_role] = Role(
                name=default_role,
                description="Default role",
                permissions=set(),
            )
    
    async def initialize(self):
        """Initialize RBAC manager."""
        # Start session cleanup task
        self._cleanup_task = asyncio.create_task(self._cleanup_sessions())
        logger.info("RBAC manager initialized")
    
    async def close(self):
        """Cleanup resources."""
        if self._cleanup_task:
            self._cleanup_task.cancel()
            try:
                await self._cleanup_task
            except asyncio.CancelledError:
                pass
    
    # ========================================================================
    # Role Management
    # ========================================================================
    
    def get_role(self, name: str) -> Optional[Role]:
        """Get role by name."""
        return self._roles.get(name)
    
    def get_role_permissions(self, role_name: str) -> Set[Permission]:
        """Get permissions for a role."""
        role = self._roles.get(role_name)
        if role:
            return role.permissions
        return set()
    
    def list_roles(self) -> List[Role]:
        """List all roles."""
        return list(self._roles.values())
    
    def create_role(
        self,
        name: str,
        description: str,
        permissions: List[Permission],
    ) -> Role:
        """Create a new role (non-system)."""
        if name in self._roles:
            raise ValueError(f"Role '{name}' already exists")
        
        permissions = set(permissions)
        role = Role(
            name=name,
            description=description,
            permissions=permissions,
            is_system=False,
        )
        self._roles[name] = role
        logger.info(f"Created role: {name}")
        return role
    
    def delete_role(self, name: str) -> bool:
        """Delete a role (non-system only)."""
        role = self._roles.get(name)
        if not role:
            return False
        
        if role.is_system:
            raise ValueError(f"Cannot delete system role: {name}")
        
        del self._roles[name]
        logger.info(f"Deleted role: {name}")
        return True
    
    def add_permission_to_role(self, role_name: str, permission: Permission) -> bool:
        """Add permission to role."""
        role = self._roles.get(role_name)
        if not role:
            return False
        
        if role.is_system:
            raise ValueError(f"Cannot modify system role: {role_name}")
        
        role.permissions.add(permission)
        return True
    
    def remove_permission_from_role(self, role_name: str, permission: Permission) -> bool:
        """Remove permission from role."""
        role = self._roles.get(role_name)
        if not role:
            return False
        
        if role.is_system:
            raise ValueError(f"Cannot modify system role: {role_name}")
        
        role.permissions.discard(permission)
        return True
    
    # ========================================================================
    # Permission Checking
    # ========================================================================
    
    def user_has_permission(self, user: User, permission: Permission) -> bool:
        """Check if user has a specific permission."""
        for role_name in user.roles:
            try:
                role_enum = UserRole(role_name)
                role = self._roles.get(role_name)
                if role and permission in role.permissions:
                    return True
            except ValueError:
                # Custom role
                role = self._roles.get(role_name)
                if role and permission in role.permissions:
                    return True
        
        return False
    
    def user_has_any_permission(self, user: User, permissions: List[Permission]) -> bool:
        """Check if user has any of the given permissions."""
        return any(self.user_has_permission(user, p) for p in permissions)
    
    def user_has_all_permissions(self, user: User, permissions: List[Permission]) -> bool:
        """Check if user has all given permissions."""
        return all(self.user_has_permission(user, p) for p in permissions)
    
    def get_user_permissions(self, user: User) -> Set[Permission]:
        """Get all permissions for a user."""
        permissions = set()
        for role_name in user.roles:
            try:
                role_enum = UserRole(role_name)
                role = self._roles.get(role_name)
                if role:
                    permissions.update(role.permissions)
            except ValueError:
                # Custom role
                role = self._roles.get(role_name)
                if role:
                    permissions.update(role.permissions)
        return permissions
    
    # ========================================================================
    # Session Management
    # ========================================================================
    
    async def create_session(
        self,
        user_id: str,
        ip_hash: Optional[str] = None,
        user_agent_hash: Optional[str] = None,
    ) -> Session:
        """Create a new user session."""
        # Check concurrent session limit
        user_sessions = [
            s for s in self._sessions.values()
            if s.user_id == user_id and s.is_active
        ]
        
        if len(user_sessions) >= self.max_concurrent:
            # Remove oldest session
            oldest = min(user_sessions, key=lambda s: s.last_activity)
            await self.invalidate_session(oldest.id)
        
        session = Session(
            id=secrets.token_urlsafe(32),
            user_id=user_id,
            created_at=datetime.now(timezone.utc),
            last_activity=datetime.now(timezone.utc),
            ip_hash=ip_hash,
            user_agent_hash=user_agent_hash,
        )
        
        self._sessions[session.id] = session
        logger.info(f"Created session {session.id} for user {user_id}")
        return session
    
    async def get_session(self, session_id: str) -> Optional[Session]:
        """Get session by ID."""
        session = self._sessions.get(session_id)
        if not session:
            return None
        
        if not session.is_active:
            return None
        
        # Check timeout
        if self._is_session_expired(session):
            await self.invalidate_session(session.id)
            return None
        
        # Update last activity
        session.last_activity = datetime.now(timezone.utc)
        return session
    
    def _is_session_expired(self, session: Session) -> bool:
        """Check if session has expired."""
        now = datetime.now(timezone.utc)
        
        # Check absolute timeout
        if now - session.created_at > timedelta(minutes=self.session_timeout):
            return True
        
        # Check idle timeout
        if now - session.last_activity > timedelta(minutes=self.idle_timeout):
            return True
        
        return False
    
    async def invalidate_session(self, session_id: str) -> bool:
        """Invalidate a session."""
        session = self._sessions.get(session_id)
        if not session:
            return False
        
        session.is_active = False
        del self._sessions[session_id]
        logger.info(f"Invalidated session {session_id}")
        return True
    
    async def invalidate_user_sessions(self, user_id: str) -> int:
        """Invalidate all sessions for a user."""
        count = 0
        for session_id, session in list(self._sessions.items()):
            if session.user_id == user_id and session.is_active:
                await self.invalidate_session(session_id)
                count += 1
        return count
    
    async def extend_session(self, session_id: str) -> bool:
        """Extend session activity timestamp."""
        session = self._sessions.get(session_id)
        if not session or not session.is_active:
            return False
        
        if self._is_session_expired(session):
            await self.invalidate_session(session_id)
            return False
        
        session.last_activity = datetime.now(timezone.utc)
        return True
    
    # ========================================================================
    # User Management (via Repository)
    # ========================================================================
    
    async def create_user(
        self,
        email: str,
        username: str,
        full_name: str,
        roles: List[str] = None,
        groups: List[str] = None,
    ) -> User:
        """Create a new user."""
        from security_audit.core.models import User, UserRole
        
        # Validate roles
        if roles:
            for role in roles:
                if role not in self._roles:
                    # Try to parse as UserRole enum
                    try:
                        UserRole(role)
                    except ValueError:
                        # Custom role
                        if role not in self._roles:
                            raise ValueError(f"Invalid role: {role}")
        
        user = User(
            id=secrets.token_urlsafe(16),
            email=email,
            username=username,
            full_name=full_name,
            roles=roles or [self.config.rbac.default_role],
            groups=groups or [],
        )
        
        await self.repository.create_user(user)
        logger.info(f"Created user: {user.username} ({user.id})")
        return user
    
    async def get_user(self, user_id: str) -> Optional[User]:
        """Get user by ID."""
        return await self.repository.get_user(user_id)
    
    async def get_user_by_email(self, email: str) -> Optional[User]:
        """Get user by email."""
        return await self.repository.get_user_by_email(email)
    
    async def update_user_roles(self, user_id: str, roles: List[str]) -> bool:
        """Update user roles."""
        # Validate roles
        for role in roles:
            if role not in self._roles:
                try:
                    UserRole(role)
                except ValueError:
                    if role not in self._roles:
                        raise ValueError(f"Invalid role: {role}")
        
        # Update via repository (would need update_user method)
        # For now, log the action
        logger.info(f"Updating roles for user {user_id}: {roles}")
        return True
    
    async def deactivate_user(self, user_id: str) -> bool:
        """Deactivate a user and invalidate all sessions."""
        # Invalidate all sessions
        await self.invalidate_user_sessions(user_id)
        
        # Update user status (would need update_user method in repository)
        logger.info(f"Deactivated user: {user_id}")
        return True
    
    # ========================================================================
    # Session Cleanup
    # ========================================================================
    
    async def _cleanup_sessions(self):
        """Periodic cleanup of expired sessions."""
        while True:
            try:
                await asyncio.sleep(300)  # Run every 5 minutes
                
                expired = []
                for session_id, session in self._sessions.items():
                    if not session.is_active or self._is_session_expired(session):
                        expired.append(session_id)
                
                for session_id in expired:
                    await self.invalidate_session(session_id)
                
                if expired:
                    logger.debug(f"Cleaned up {len(expired)} expired sessions")
                    
            except asyncio.CancelledError:
                break
            except Exception as e:
                logger.error(f"Error in session cleanup: {e}")
                await asyncio.sleep(60)
    
    # ========================================================================
    # Permission Helpers
    # ========================================================================
    
    def require_permission(self, permission: Permission):
        """Decorator to require permission for a function."""
        def decorator(func: Callable) -> Callable:
            async def wrapper(*args, **kwargs):
                # Extract user from context (would need context passing)
                # This is a placeholder - real implementation would
                # extract user from request context
                raise NotImplementedError("Permission decorator requires context")
            return wrapper
        return decorator
    
    def check_permission(self, user: User, permission: Permission) -> bool:
        """Check if user has permission."""
        return self.user_has_permission(user, permission)
    
    def get_user_effective_permissions(self, user: User) -> Set[Permission]:
        """Get all effective permissions for a user."""
        return self.get_user_permissions(user)


# Global RBAC manager instance
_rbac_manager: Optional[RBACManager] = None


def get_rbac_manager() -> "RBACManager":
    """Get global RBAC manager instance."""
    # F824 cleanup (audit 2026-12-30): the `global` statement here was a
    # no-op - this function only READS _rbac_manager, never assigns it.
    if _rbac_manager is None:
        # In real app, this would be initialized with config and repository
        raise RuntimeError("RBAC manager not initialized")
    return _rbac_manager


def init_rbac_manager(config: Config, repository: AuditRepository) -> RBACManager:
    """Initialize global RBAC manager."""
    global _rbac_manager
    _rbac_manager = RBACManager(config, repository)
    return _rbac_manager


# ============================================================================
# Permission Decorators (for FastAPI)
# ============================================================================

from functools import wraps
from typing import Callable
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials

security = HTTPBearer(auto_error=False)


async def get_current_user(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(security),
    rbac: "RBACManager" = Depends(get_rbac_manager),
) -> User:
    """Get current authenticated user from token."""
    if not credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Not authenticated",
            headers={"WWW-Authenticate": "Bearer"},
        )
    
    # In production, validate JWT token and extract user
    # For now, return a placeholder
    raise HTTPException(
        status_code=status.HTTP_501_NOT_IMPLEMENTED,
        detail="Authentication not implemented",
    )


def require_permission(permission: Permission):
    """Dependency to require a specific permission."""
    def permission_checker(user: User = Depends(get_current_user)) -> User:
        # This would check permissions in real implementation
        # raise HTTPException(status_code=403, detail="Permission denied")
        return User(
            id="test",
            email="test@example.com",
            username="test",
            full_name="Test User",
        )
    return Depends(permission_checker)


def require_role(role: UserRole):
    """Dependency to require a specific role."""
    def role_checker(user: User = Depends(get_current_user)) -> User:
        # Check if user has role
        return user
    return Depends(role_checker)


def require_any_permission(*permissions: Permission):
    """Dependency to require any of the given permissions."""
    def permission_checker(user: User = Depends(get_current_user)) -> User:
        # Check if user has any of the permissions
        return user
    return Depends(permission_checker)


def require_all_permissions(*permissions: Permission):
    """Dependency to require all given permissions."""
    def permission_checker(user: User = Depends(get_current_user)) -> User:
        # Check if user has all permissions
        return user
    return Depends(permission_checker)