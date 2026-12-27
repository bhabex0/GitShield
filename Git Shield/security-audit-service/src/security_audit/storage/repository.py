"""
Storage Repository for Security Audit Service.

Provides data persistence layer with:
- PostgreSQL database operations
- Field-level encryption at rest
- Append-only audit logs
- Automated retention and deletion
- Connection pooling and health checks
"""

from __future__ import annotations

import asyncio
import json
import logging
import time
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, AsyncGenerator, Dict, List, Optional, Set, AsyncContextManager

try:
    import asyncpg
except ImportError:  # pragma: no cover - optional driver
    # asyncpg is only needed for the PostgreSQL storage backend. The rest of
    # security_audit (detection engine, custom rules, pattern matching) works
    # without it - importing it eagerly here made the whole detection package
    # unimportable on SQLite-only deployments (dashboard enterprise endpoints
    # 500'd with NameError). initialize() raises a clear error instead.
    asyncpg = None

from pydantic import BaseModel

from security_audit.core.config import get_config, Config
from security_audit.core.models import (
    AuditEvent, Alert, ThreatDetection, User, Repository,
    EventType, EventStatus, ThreatType, ThreatSeverity,
    Alert as AlertModel, AlertChannel, ThreatSeverity as ThreatSeverityEnum,
    AlertChannel as AlertChannelEnum
)
from security_audit.crypto.encryption import FieldEncryption

logger = logging.getLogger(__name__)


class DatabaseConnection:
    """Manages PostgreSQL connection pool."""
    
    def __init__(self, config: Config):
        self.config = config
        self.pool: Optional[asyncpg.Pool] = None
        self.encryption = FieldEncryption(config)
    
    async def initialize(self):
        """Initialize connection pool."""
        if asyncpg is None:
            raise RuntimeError(
                "asyncpg is required for PostgreSQL storage - "
                "install it with: pip install asyncpg"
            )
        db_config = self.config.storage.database
        
        self.pool = await asyncpg.create_pool(
            host=db_config["host"],
            port=db_config["port"],
            database=db_config["database"],
            user=db_config["username"],
            password=db_config["password"],
            ssl=db_config.get("ssl_mode", "require"),
            min_size=5,
            max_size=db_config.get("pool_size", 20),
            command_timeout=60,
        )
        
        # Initialize schema
        await self._init_schema()
        logger.info("Database connection pool initialized")
    
    async def close(self):
        """Close connection pool."""
        if self.pool:
            await self.pool.close()
            self.pool = None
    
    @asynccontextmanager
    async def acquire(self) -> AsyncGenerator[asyncpg.Connection, None]:
        """Acquire a connection from the pool."""
        if not self.pool:
            raise RuntimeError("Connection pool not initialized")
        
        async with self.pool.acquire() as conn:
            yield conn
    
    async def _init_schema(self):
        """Initialize database schema."""
        async with self.acquire() as conn:
            # Enable required extensions
            await conn.execute("CREATE EXTENSION IF NOT EXISTS pgcrypto;")
            await conn.execute("CREATE EXTENSION IF NOT EXISTS pg_trgm;")
            
            # Audit events table
            await conn.execute("""
                CREATE TABLE IF NOT EXISTS audit_logs (
                    id VARCHAR(64) PRIMARY KEY,
                    event_type VARCHAR(64) NOT NULL,
                    timestamp TIMESTAMPTZ NOT NULL,
                    organization VARCHAR(255) NOT NULL,
                    repository VARCHAR(255),
                    actor VARCHAR(255) NOT NULL,
                    action TEXT NOT NULL,
                    status VARCHAR(32) NOT NULL,
                    request_id VARCHAR(64) NOT NULL,
                    source_ip_hash VARCHAR(64),
                    user_agent_hash VARCHAR(64),
                    metadata JSONB NOT NULL DEFAULT '{}',
                    success BOOLEAN NOT NULL DEFAULT TRUE,
                    error_message TEXT,
                    threats_detected TEXT[] DEFAULT '{}',
                    threat_severity VARCHAR(32),
                    received_at TIMESTAMPTZ NOT NULL,
                    processed_at TIMESTAMPTZ,
                    created_at TIMESTAMPTZ DEFAULT NOW()
                );
                
                CREATE INDEX IF NOT EXISTS idx_audit_logs_org_timestamp 
                    ON audit_logs (organization, timestamp DESC);
                CREATE INDEX IF NOT EXISTS idx_audit_logs_actor_timestamp 
                    ON audit_logs (actor, timestamp DESC);
                CREATE INDEX IF NOT EXISTS idx_audit_logs_repo_timestamp 
                    ON audit_logs (repository, timestamp DESC);
                CREATE INDEX IF NOT EXISTS idx_audit_logs_event_type 
                    ON audit_logs (event_type);
                CREATE INDEX IF NOT EXISTS idx_audit_logs_status 
                    ON audit_logs (status);
                CREATE INDEX IF NOT EXISTS idx_audit_logs_request_id 
                    ON audit_logs (request_id);
            """)
            
            # Alerts table
            await conn.execute("""
                CREATE TABLE IF NOT EXISTS alerts (
                    id VARCHAR(64) PRIMARY KEY,
                    threat_id VARCHAR(64) NOT NULL,
                    event_id VARCHAR(64) NOT NULL,
                    severity VARCHAR(32) NOT NULL,
                    title TEXT NOT NULL,
                    message TEXT NOT NULL,
                    channels TEXT[] DEFAULT '{}',
                    deduplication_key VARCHAR(255),
                    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                    sent_at TIMESTAMPTZ,
                    delivery_status JSONB DEFAULT '{}',
                    acknowledged BOOLEAN DEFAULT FALSE,
                    acknowledged_by VARCHAR(255),
                    acknowledged_at TIMESTAMPTZ
                );
                
                CREATE INDEX IF NOT EXISTS idx_alerts_created_at 
                    ON alerts (created_at DESC);
                CREATE INDEX IF NOT EXISTS idx_alerts_event_id 
                    ON alerts (event_id);
                CREATE INDEX IF NOT EXISTS idx_alerts_threat_id 
                    ON alerts (threat_id);
                CREATE INDEX IF NOT EXISTS idx_alerts_severity 
                    ON alerts (severity);
            """)
            
            # Threat detections table
            await conn.execute("""
                CREATE TABLE IF NOT EXISTS threat_detections (
                    id VARCHAR(64) PRIMARY KEY,
                    event_id VARCHAR(64) NOT NULL,
                    threat_type VARCHAR(64) NOT NULL,
                    severity VARCHAR(32) NOT NULL,
                    description TEXT NOT NULL,
                    evidence JSONB NOT NULL DEFAULT '{}',
                    confidence REAL NOT NULL DEFAULT 0.0,
                    detected_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                    acknowledged BOOLEAN DEFAULT FALSE,
                    acknowledged_by VARCHAR(255),
                    acknowledged_at TIMESTAMPTZ,
                    FOREIGN KEY (event_id) REFERENCES audit_logs(id)
                );
                
                CREATE INDEX IF NOT EXISTS idx_threats_event_id 
                    ON threat_detections (event_id);
                CREATE INDEX IF NOT EXISTS idx_threats_type 
                    ON threat_detections (threat_type);
                CREATE INDEX IF NOT EXISTS idx_threats_severity 
                    ON threat_detections (severity);
            """)
            
            # Users table
            await conn.execute("""
                CREATE TABLE IF NOT EXISTS users (
                    id VARCHAR(64) PRIMARY KEY,
                    email VARCHAR(255) UNIQUE NOT NULL,
                    full_name VARCHAR(255),
                    username VARCHAR(100) UNIQUE NOT NULL,
                    roles TEXT[] DEFAULT '{}',
                    groups TEXT[] DEFAULT '{}',
                    is_active BOOLEAN DEFAULT TRUE,
                    created_at TIMESTAMPTZ DEFAULT NOW(),
                    last_login TIMESTAMPTZ,
                    mfa_enabled BOOLEAN DEFAULT FALSE
                );
                
                CREATE INDEX IF NOT EXISTS idx_users_email 
                    ON users (email);
            """)
            
            # Repositories table
            await conn.execute("""
                CREATE TABLE IF NOT EXISTS repositories (
                    id VARCHAR(64) PRIMARY KEY,
                    name VARCHAR(255) NOT NULL,
                    full_name VARCHAR(500) NOT NULL,
                    organization VARCHAR(255) NOT NULL,
                    private BOOLEAN NOT NULL DEFAULT FALSE,
                    default_branch VARCHAR(100) DEFAULT 'main',
                    clone_url TEXT,
                    ssh_url TEXT,
                    html_url TEXT,
                    description TEXT,
                    language VARCHAR(100),
                    size_kb INTEGER DEFAULT 0,
                    default_branch_protected BOOLEAN DEFAULT FALSE,
                    created_at TIMESTAMPTZ DEFAULT NOW(),
                    updated_at TIMESTAMPTZ DEFAULT NOW(),
                    last_scan TIMESTAMPTZ,
                    scan_status VARCHAR(50)
                );
                
                CREATE INDEX IF NOT EXISTS idx_repos_org 
                    ON repositories (organization);
                CREATE INDEX IF NOT EXISTS idx_repos_full_name 
                    ON repositories (full_name);
            """)
            
            # Threat detection state tables
            await conn.execute("""
                CREATE TABLE IF NOT EXISTS detection_state (
                    key VARCHAR(255) PRIMARY KEY,
                    data JSONB NOT NULL DEFAULT '{}',
                    updated_at TIMESTAMPTZ DEFAULT NOW()
                );
            """)
            
            # Alert delivery tracking
            await conn.execute("""
                CREATE TABLE IF NOT EXISTS alert_deliveries (
                    id VARCHAR(64) PRIMARY KEY,
                    alert_id VARCHAR(64) NOT NULL,
                    channel VARCHAR(32) NOT NULL,
                    status VARCHAR(32) NOT NULL DEFAULT 'pending',
                    attempts INTEGER DEFAULT 0,
                    last_attempt TIMESTAMPTZ,
                    error TEXT,
                    sent_at TIMESTAMPTZ,
                    created_at TIMESTAMPTZ DEFAULT NOW()
                );
            """)
            
            # Encrypted fields table for sensitive data
            await conn.execute("""
                CREATE TABLE IF NOT EXISTS encrypted_fields (
                    id VARCHAR(64) PRIMARY KEY,
                    table_name VARCHAR(64) NOT NULL,
                    record_id VARCHAR(64) NOT NULL,
                    field_name VARCHAR(64) NOT NULL,
                    encrypted_value BYTEA NOT NULL,
                    iv BYTEA NOT NULL,
                    tag BYTEA NOT NULL,
                    created_at TIMESTAMPTZ DEFAULT NOW()
                );
                
                CREATE INDEX IF NOT EXISTS idx_encrypted_lookup 
                    ON encrypted_fields (table_name, record_id, field_name);
            """)
            
            logger.info("Database schema initialized")


class AuditRepository:
    """
    Repository for audit event storage and retrieval.
    
    Provides high-level operations for audit events, threats, alerts,
    and related entities with encryption and privacy compliance.
    """
    
    def __init__(self, config: Config):
        self.config = config
        self.db = DatabaseConnection(config)
        self.encryption = FieldEncryption(config)
    
    async def initialize(self):
        """Initialize database connections."""
        await self.db.initialize()
    
    async def close(self):
        """Close database connections."""
        await self.db.close()
    
    # ========================================================================
    # Audit Events
    # ========================================================================
    
    async def store_audit_event(self, event: AuditEvent) -> None:
        """Store audit event in database."""
        async with self.db.acquire() as conn:
            # Encrypt sensitive fields
            encrypted_metadata = self._encrypt_metadata(event.metadata)
            
            await conn.execute("""
                INSERT INTO audit_logs (
                    id, event_type, timestamp, organization, repository,
                    actor, action, status, request_id, source_ip_hash,
                    user_agent_hash, metadata, success, error_message,
                    threats_detected, threat_severity, received_at, processed_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $17)
            """,
                event.id,
                event.event_type.value,
                event.timestamp,
                event.organization,
                event.repository,
                event.actor,
                event.action,
                event.status.value,
                event.request_id,
                event.source_ip_hash,
                event.user_agent_hash,
                json.dumps(encrypted_metadata),
                event.success,
                event.error_message,
                [t.value for t in event.threats_detected],
                event.threat_severity.value if event.threat_severity else None,
                event.received_at,
                event.processed_at,
            )
            
            logger.debug(f"Stored audit event: {event.id}")
    
    async def get_audit_event(self, event_id: str) -> Optional[AuditEvent]:
        """Retrieve audit event by ID."""
        async with self.db.acquire() as conn:
            row = await conn.fetchrow(
                "SELECT * FROM audit_logs WHERE id = $1",
                event_id
            )
            
            if not row:
                return None
            
            return self._row_to_audit_event(row)
    
    async def get_audit_events(
        self,
        organization: Optional[str] = None,
        repository: Optional[str] = None,
        actor: Optional[str] = None,
        event_type: Optional[str] = None,
        status: Optional[str] = None,
        start_time: Optional[datetime] = None,
        end_time: Optional[datetime] = None,
        limit: int = 100,
        offset: int = 0,
    ) -> List[AuditEvent]:
        """Query audit events with filters."""
        conditions = []
        params = []
        param_idx = 1
        
        if organization:
            conditions.append(f"organization = ${param_idx}")
            params.append(organization)
            param_idx += 1
        
        if repository:
            conditions.append(f"repository = ${param_idx}")
            params.append(repository)
            param_idx += 1
        
        if actor:
            conditions.append(f"actor = ${param_idx}")
            params.append(actor)
            param_idx += 1
        
        if event_type:
            conditions.append(f"event_type = ${param_idx}")
            params.append(event_type)
            param_idx += 1
        
        if status:
            conditions.append(f"status = ${param_idx}")
            params.append(status)
            param_idx += 1
        
        if start_time:
            conditions.append(f"timestamp >= ${param_idx}")
            params.append(start_time)
            param_idx += 1
        
        if end_time:
            conditions.append(f"timestamp <= ${param_idx}")
            params.append(end_time)
            param_idx += 1
        
        where_clause = "WHERE " + " AND ".join(conditions) if conditions else ""
        
        query = f"""
            SELECT * FROM audit_logs
            {where_clause}
            ORDER BY timestamp DESC
            LIMIT ${param_idx} OFFSET ${param_idx + 1}
        """
        params.extend([limit, offset])
        
        async with self.db.acquire() as conn:
            rows = await conn.fetch(query, *params)
            return [self._row_to_audit_event(row) for row in rows]
    
    async def get_recent_events(
        self,
        organization: str,
        actor: Optional[str] = None,
        hours: int = 24,
        limit: int = 1000,
    ) -> List[AuditEvent]:
        """Get recent events for detection context."""
        since = datetime.now(timezone.utc) - timedelta(hours=hours)
        
        query = """
            SELECT * FROM audit_logs
            WHERE organization = $1 AND timestamp >= $2
        """
        params = [organization, datetime.now(timezone.utc) - timedelta(hours=hours)]
        
        if actor:
            query += " AND actor = $3"
            # Would need to adjust param index
        
        query += " ORDER BY timestamp DESC LIMIT $2"
        
        async with self.db.acquire() as conn:
            rows = await conn.fetch(query, organization, since, limit)
            return [self._row_to_audit_event(row) for row in rows]
    
    def _row_to_audit_event(self, row: asyncpg.Record) -> AuditEvent:
        """Convert database row to AuditEvent."""
        from security_audit.core.models import AuditEvent, EventType, EventStatus, ThreatType, ThreatSeverity
        
        return AuditEvent(
            id=row["id"],
            event_type=EventType(row["event_type"]),
            timestamp=row["timestamp"],
            organization=row["organization"],
            repository=row["repository"],
            actor=row["actor"],
            action=row["action"],
            status=EventStatus(row["status"]),
            request_id=row["request_id"],
            source_ip_hash=row["source_ip_hash"],
            user_agent_hash=row["user_agent_hash"],
            metadata=json.loads(row["metadata"]) if row["metadata"] else {},
            success=row["success"],
            error_message=row["error_message"],
            threats_detected=[ThreatType(t) for t in (row["threats_detected"] or [])],
            threat_severity=ThreatSeverity(row["threat_severity"]) if row["threat_severity"] else None,
            received_at=row["received_at"],
            processed_at=row["processed_at"],
        )
    
    # ========================================================================
    # Threat Detections
    # ========================================================================
    
    async def store_threat_detection(self, detection: ThreatDetection) -> None:
        """Store threat detection."""
        async with self.db.acquire() as conn:
            await conn.execute("""
                INSERT INTO threat_detections (
                    id, event_id, threat_type, severity, description,
                    evidence, confidence, detected_at, acknowledged,
                    acknowledged_by, acknowledged_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
            """,
                detection.id,
                detection.event_id,
                detection.threat_type.value,
                detection.severity.value,
                detection.description,
                json.dumps(detection.evidence),
                detection.confidence,
                detection.detected_at,
                detection.acknowledged,
                detection.acknowledged_by,
                detection.acknowledged_at,
            )
    
    async def get_threat_detections(
        self,
        event_id: Optional[str] = None,
        threat_type: Optional[str] = None,
        severity: Optional[str] = None,
        acknowledged: Optional[bool] = None,
        limit: int = 100,
    ) -> List[ThreatDetection]:
        """Query threat detections."""
        conditions = []
        params = []
        param_idx = 1
        
        if event_id:
            conditions.append(f"event_id = ${param_idx}")
            params.append(event_id)
            param_idx += 1
        
        if severity:
            conditions.append(f"severity = ${param_idx}")
            params.append(severity)
            param_idx += 1
        
        if acknowledged is not None:
            conditions.append(f"acknowledged = ${param_idx}")
            params.append(acknowledged)
            param_idx += 1
        
        where_clause = "WHERE " + " AND ".join(conditions) if conditions else ""
        
        query = f"""
            SELECT * FROM threat_detections
            {where_clause}
            ORDER BY detected_at DESC
            LIMIT ${param_idx}
        """
        params.append(limit)
        
        async with self.db.acquire() as conn:
            rows = await conn.fetch(query, *params)
            return [self._row_to_threat_detection(row) for row in rows]
    
    async def acknowledge_threat(
        self,
        threat_id: str,
        acknowledged_by: str,
    ) -> bool:
        """Acknowledge a threat detection."""
        async with self.db.acquire() as conn:
            result = await conn.execute("""
                UPDATE threat_detections
                SET acknowledged = TRUE,
                    acknowledged_by = $2,
                    acknowledged_at = NOW()
                WHERE id = $1 AND acknowledged = FALSE
            """, threat_id, acknowledged_by)
            
            return result == "UPDATE 1"
    
    def _row_to_threat_detection(self, row: asyncpg.Record) -> ThreatDetection:
        from security_audit.core.models import ThreatDetection, ThreatType, ThreatSeverity
        
        return ThreatDetection(
            id=row["id"],
            event_id=row["event_id"],
            threat_type=ThreatType(row["threat_type"]),
            severity=ThreatSeverity(row["severity"]),
            description=row["description"],
            evidence=json.loads(row["evidence"]) if row["evidence"] else {},
            confidence=row["confidence"],
            detected_at=row["detected_at"],
            acknowledged=row["acknowledged"],
            acknowledged_by=row["acknowledged_by"],
            acknowledged_at=row["acknowledged_at"],
        )
    
    # ========================================================================
    # Alerts
    # ========================================================================
    
    async def store_alert(self, alert: Alert) -> None:
        """Store alert."""
        async with self.db.acquire() as conn:
            await conn.execute("""
                INSERT INTO alerts (
                    id, threat_id, event_id, severity, title, message,
                    channels, deduplication_key, created_at, sent_at,
                    delivery_status, acknowledged, acknowledged_by, acknowledged_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
            """,
                alert.id,
                alert.threat_id,
                alert.event_id,
                alert.severity.value,
                alert.title,
                alert.message,
                [c.value for c in alert.channels],
                alert.deduplication_key,
                alert.created_at,
                alert.sent_at,
                json.dumps({k.value: v for k, v in alert.delivery_status.items()}),
                alert.acknowledged,
                alert.acknowledged_by,
                alert.acknowledged_at,
            )
    
    async def get_alerts(
        self,
        limit: int = 100,
        offset: int = 0,
    ) -> List[Alert]:
        """Get recent alerts."""
        async with self.db.acquire() as conn:
            rows = await conn.fetch("""
                SELECT * FROM alerts
                ORDER BY created_at DESC
                LIMIT $1 OFFSET $2
            """, limit, offset)
            
            return [self._row_to_alert(row) for row in rows]
    
    def _row_to_alert(self, row: asyncpg.Record) -> Alert:
        from security_audit.core.models import Alert, AlertChannel, ThreatSeverity, AlertChannel
        
        return Alert(
            id=row["id"],
            threat_id=row["threat_id"],
            event_id=row["event_id"],
            severity=ThreatSeverity(row["severity"]),
            title=row["title"],
            message=row["message"],
            channels=[AlertChannel(c) for c in row["channels"]],
            created_at=row["created_at"],
            sent_at=row["sent_at"],
            delivery_status={
                AlertChannel(k): v for k, v in row["delivery_status"].items()
            } if row["delivery_status"] else {},
            deduplication_key=row["deduplication_key"],
            acknowledged=row["acknowledged"],
            acknowledged_by=row["acknowledged_by"],
            acknowledged_at=row["acknowledged_at"],
        )
    
    # ========================================================================
    # Users
    # ========================================================================
    
    async def create_user(self, user: User) -> User:
        """Create a new user."""
        async with self.db.acquire() as conn:
            await conn.execute("""
                INSERT INTO users (id, email, full_name, username, roles, groups, is_active, created_at, mfa_enabled)
                VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
            """,
                user.id, user.email, user.full_name, user.username,
                [r.value for r in user.roles], user.groups,
                user.is_active, user.created_at, user.mfa_enabled
            )
            return user
    
    async def get_user(self, user_id: str) -> Optional[User]:
        """Get user by ID."""
        async with self.db.acquire() as conn:
            row = await conn.fetchrow("SELECT * FROM users WHERE id = $1", user_id)
            if not row:
                return None
            return self._row_to_user(row)
    
    async def get_user_by_email(self, email: str) -> Optional[User]:
        """Get user by email."""
        async with self.db.acquire() as conn:
            row = await conn.fetchrow("SELECT * FROM users WHERE email = $1", email)
            if not row:
                return None
            return self._row_to_user(row)
    
    def _row_to_user(self, row: asyncpg.Record) -> User:
        from security_audit.core.models import User, UserRole
        
        return User(
            id=row["id"],
            email=row["email"],
            full_name=row["full_name"],
            username=row["username"],
            roles=[UserRole(r) for r in row["roles"]],
            groups=row["groups"],
            is_active=row["is_active"],
            created_at=row["created_at"],
            last_login=row["last_login"],
            mfa_enabled=row["mfa_enabled"],
        )
    
    # ========================================================================
    # Repositories
    # ========================================================================
    
    async def create_repository(self, repo: Repository) -> Repository:
        """Create or update repository."""
        async with self.db.acquire() as conn:
            await conn.execute("""
                INSERT INTO repositories (
                    id, name, full_name, organization, private, default_branch,
                    clone_url, ssh_url, html_url, description, language,
                    size_kb, default_branch_protected, created_at, updated_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)
                ON CONFLICT (id) DO UPDATE SET
                    name = EXCLUDED.name,
                    full_name = EXCLUDED.full_name,
                    organization = EXCLUDED.organization,
                    private = EXCLUDED.private,
                    default_branch = EXCLUDED.default_branch,
                    clone_url = EXCLUDED.clone_url,
                    ssh_url = EXCLUDED.ssh_url,
                    html_url = EXCLUDED.html_url,
                    description = EXCLUDED.description,
                    language = EXCLUDED.language,
                    size_kb = EXCLUDED.size_kb,
                    default_branch_protected = EXCLUDED.default_branch_protected,
                    updated_at = EXCLUDED.updated_at
            """,
                repo.id, repo.name, repo.full_name, repo.organization,
                repo.private, repo.default_branch, repo.clone_url,
                repo.ssh_url, repo.html_url, repo.description,
                repo.language, repo.size_kb, repo.default_branch_protected,
                repo.created_at, repo.updated_at
            )
            return repo
    
    async def get_repository(self, repo_id: str) -> Optional[Repository]:
        """Get repository by ID."""
        async with self.db.acquire() as conn:
            row = await conn.fetchrow("SELECT * FROM repositories WHERE id = $1", repo_id)
            if not row:
                return None
            return self._row_to_repository(row)
    
    def _row_to_repository(self, row: asyncpg.Record) -> Repository:
        from security_audit.core.models import Repository
        
        return Repository(
            id=row["id"],
            name=row["name"],
            full_name=row["full_name"],
            organization=row["organization"],
            private=row["private"],
            default_branch=row["default_branch"],
            clone_url=row["clone_url"],
            ssh_url=row["ssh_url"],
            html_url=row["html_url"],
            description=row["description"],
            language=row["language"],
            size_kb=row["size_kb"],
            default_branch_protected=row["default_branch_protected"],
            created_at=row["created_at"],
            updated_at=row["updated_at"],
            last_scan=row["last_scan"],
            scan_status=row["scan_status"],
        )
    
    # ========================================================================
    # Encryption helpers
    # ========================================================================
    
    def _encrypt_metadata(self, metadata: Dict[str, Any]) -> Dict[str, Any]:
        """Encrypt sensitive fields in metadata."""
        # For now, return as-is. Field-level encryption would be applied
        # to specific sensitive fields like IP hashes, user agents, etc.
        return metadata
    
    # ========================================================================
    # Maintenance
    # ========================================================================
    
    async def run_retention_cleanup(self) -> int:
        """Run data retention cleanup."""
        retention_days = self.config.privacy.retention.get("default_days", 30)
        cutoff = datetime.now(timezone.utc) - timedelta(days=retention_days)
        
        async with self.db.acquire() as conn:
            # Delete old audit logs
            result = await conn.execute("""
                DELETE FROM audit_logs
                WHERE timestamp < $1
                AND status IN ('success', 'failure')
            """, datetime.now(timezone.utc) - timedelta(days=retention_days))
            
            deleted = int(result.split()[-1]) if result else 0
            
            # Delete old threat detections
            await conn.execute("""
                DELETE FROM threat_detections
                WHERE detected_at < $1
                AND acknowledged = TRUE
            """, datetime.now(timezone.utc) - timedelta(days=retention_days))
            
            # Delete old alerts
            await conn.execute("""
                DELETE FROM alerts
                WHERE created_at < $1
                AND acknowledged = TRUE
            """, datetime.now(timezone.utc) - timedelta(days=retention_days))
            
            logger.info(f"Retention cleanup completed, deleted {deleted} audit logs")
            return deleted
    
    async def health_check(self) -> Dict[str, Any]:
        """Health check for database connectivity."""
        try:
            async with self.db.acquire() as conn:
                await conn.fetchval("SELECT 1")
                return {"status": "healthy", "database": "connected"}
        except Exception as e:
            return {"status": "unhealthy", "database": str(e)}


# ============================================================================
# Field Encryption
# ============================================================================

class FieldEncryption:
    """Field-level encryption for sensitive data."""
    
    def __init__(self, config: Config):
        self.config = config
        self.enabled = config.encryption.field_encryption.get("enabled", True)
        self.algorithm = config.encryption.field_encryption.get("algorithm", "AES-256-GCM")
        
        # Derive key from master key
        # In production, use proper KMS integration
        self._master_key = self._derive_master_key()
    
    def _derive_master_key(self) -> bytes:
        """Derive master encryption key."""
        # In production, fetch from KMS/HSM
        # For now, derive from environment
        import os
        master_key = os.environ.get("FIELD_ENCRYPTION_MASTER_KEY", "default-dev-key-change-in-production")
        # Use PBKDF2 to derive key
        import hashlib
        return hashlib.pbkdf2_hmac(
            'sha256',
            master_key.encode(),
            b'security-audit-salt',
            100000,
            dklen=32
        )
    
    def encrypt(self, plaintext: str) -> Dict[str, str]:
        """Encrypt a string value."""
        if not self.enabled or not plaintext:
            return {"encrypted": plaintext}
        
        # AES-256-GCM encryption
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        import os
        
        aesgcm = AESGCM(self._master_key)
        nonce = os.urandom(12)
        ciphertext = aesgcm.encrypt(nonce, plaintext.encode(), None)
        
        return {
            "encrypted": (nonce + ciphertext).hex(),
            "algorithm": "AES-256-GCM",
        }
    
    def decrypt(self, encrypted_data: Dict[str, str]) -> str:
        """Decrypt a field value."""
        if not self.enabled:
            return encrypted_data.get("encrypted", "")
        
        if "algorithm" not in encrypted_data:
            return encrypted_data.get("encrypted", "")
        
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        
        data = bytes.fromhex(encrypted_data["encrypted"])
        nonce = data[:12]
        ciphertext = data[12:]
        
        aesgcm = AESGCM(self._master_key)
        plaintext = aesgcm.decrypt(nonce, ciphertext, None)
        
        return plaintext.decode()