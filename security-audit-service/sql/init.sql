-- Security Audit Service - Database Initialization Script
-- Run this script to initialize the database schema

-- Enable required extensions
CREATE EXTENSION IF NOT EXISTS pgcrypto;
CREATE EXTENSION IF NOT EXISTS pg_trgm;
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";

-- ============================================================================
-- Audit Logs Table (Append-only, partitioned by month)
-- ============================================================================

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
) PARTITION BY RANGE (timestamp);

-- Create monthly partitions for audit_logs
DO $$
DECLARE
    start_date DATE := DATE_TRUNC('month', CURRENT_DATE);
    end_date DATE := start_date + INTERVAL '12 months';
    partition_name TEXT;
    partition_start TIMESTAMPTZ;
    partition_end TIMESTAMPTZ;
BEGIN
    WHILE partition_start < end_date LOOP
        partition_name := 'audit_logs_' || TO_CHAR(partition_start, 'YYYY_MM');
        partition_end := partition_start + INTERVAL '1 month';
        
        EXECUTE format(
            'CREATE TABLE IF NOT EXISTS %I PARTITION OF audit_logs 
             FOR VALUES FROM (%L) TO (%L)',
            partition_name, partition_start, partition_end
        );
        
        partition_start := partition_end;
    END LOOP;
END $$;

-- Indexes for audit_logs
CREATE INDEX IF NOT EXISTS idx_audit_logs_org_timestamp ON audit_logs (organization, timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_actor_timestamp ON audit_logs (actor, timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_repo_timestamp ON audit_logs (repository, timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_event_type ON audit_logs (event_type);
CREATE INDEX IF NOT EXISTS idx_audit_logs_status ON audit_logs (status);
CREATE INDEX IF NOT EXISTS idx_audit_logs_request_id ON audit_logs (request_id);
CREATE INDEX IF NOT EXISTS idx_audit_logs_timestamp ON audit_logs (timestamp DESC);

-- Enable Row Level Security (optional, for multi-tenancy)
-- ALTER TABLE audit_logs ENABLE ROW LEVEL SECURITY;

-- ============================================================================
-- Alerts Table
-- ============================================================================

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

CREATE INDEX IF NOT EXISTS idx_alerts_created_at ON alerts (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_event_id ON alerts (event_id);
CREATE INDEX IF NOT EXISTS idx_alerts_threat_id ON alerts (threat_id);
CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts (severity);
CREATE INDEX IF NOT EXISTS idx_alerts_acknowledged ON alerts (acknowledged);

-- ============================================================================
-- Threat Detections Table
-- ============================================================================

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
    FOREIGN KEY (event_id) REFERENCES audit_logs(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_threats_event_id ON threat_detections (event_id);
CREATE INDEX IF NOT EXISTS idx_threats_type ON threat_detections (threat_type);
CREATE INDEX IF NOT EXISTS idx_threats_severity ON threat_detections (severity);
CREATE INDEX IF NOT EXISTS idx_threats_acknowledged ON threat_detections (acknowledged);
CREATE INDEX IF NOT EXISTS idx_threats_detected_at ON threat_detections (detected_at DESC);

-- ============================================================================
-- Users Table
-- ============================================================================

CREATE TABLE IF NOT EXISTS users (
    id VARCHAR(64) PRIMARY KEY,
    email VARCHAR(255) UNIQUE NOT NULL,
    full_name VARCHAR(255),
    username VARCHAR(100) UNIQUE NOT NULL,
    password_hash VARCHAR(255),  -- Argon2id hash
    roles TEXT[] DEFAULT '{}',
    groups TEXT[] DEFAULT '{}',
    is_active BOOLEAN DEFAULT TRUE,
    created_at TIMESTAMPTZ DEFAULT NOW(),
    last_login TIMESTAMPTZ,
    mfa_enabled BOOLEAN DEFAULT FALSE,
    mfa_secret VARCHAR(255),  -- Encrypted TOTP secret
    last_password_change TIMESTAMPTZ,
    failed_login_attempts INTEGER DEFAULT 0,
    locked_until TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_users_email ON users (email);
CREATE INDEX IF NOT EXISTS idx_users_username ON users (username);
CREATE INDEX IF NOT EXISTS idx_users_active ON users (is_active);

-- ============================================================================
-- Repositories Table
-- ============================================================================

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

CREATE INDEX IF NOT EXISTS idx_repos_org ON repositories (organization);
CREATE INDEX IF NOT EXISTS idx_repos_full_name ON repositories (full_name);
CREATE INDEX IF NOT EXISTS idx_repos_private ON repositories (private);

-- ============================================================================
-- Threat Detection State Tables
-- ============================================================================

CREATE TABLE IF NOT EXISTS detection_state (
    key VARCHAR(255) PRIMARY KEY,
    data JSONB NOT NULL DEFAULT '{}',
    updated_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_detection_state_updated ON detection_state (updated_at);

-- ============================================================================
-- Alert Delivery Tracking
-- ============================================================================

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

CREATE INDEX IF NOT EXISTS idx_deliveries_alert ON alert_deliveries (alert_id);
CREATE INDEX IF NOT EXISTS idx_deliveries_status ON alert_deliveries (status);

-- ============================================================================
-- Encrypted Fields Table
-- ============================================================================

CREATE TABLE IF NOT EXISTS encrypted_fields (
    id VARCHAR(64) PRIMARY KEY,
    table_name VARCHAR(64) NOT NULL,
    record_id VARCHAR(64) NOT NULL,
    field_name VARCHAR(64) NOT NULL,
    encrypted_value BYTEA NOT NULL,
    iv BYTEA NOT NULL,
    tag BYTEA NOT NULL,
    algorithm VARCHAR(32) DEFAULT 'AES-256-GCM',
    key_id VARCHAR(64),
    created_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_encrypted_lookup ON encrypted_fields (table_name, record_id, field_name);

-- ============================================================================
-- Session Table (for RBAC)
-- ============================================================================

CREATE TABLE IF NOT EXISTS sessions (
    id VARCHAR(64) PRIMARY KEY,
    user_id VARCHAR(64) NOT NULL,
    created_at TIMESTAMPTZ DEFAULT NOW(),
    last_activity TIMESTAMPTZ DEFAULT NOW(),
    ip_hash VARCHAR(64),
    user_agent_hash VARCHAR(64),
    is_active BOOLEAN DEFAULT TRUE,
    expires_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions (user_id);
CREATE INDEX IF NOT EXISTS idx_sessions_active ON sessions (is_active);
CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions (expires_at);

-- ============================================================================
-- Audit Log for Admin Actions
-- ============================================================================

CREATE TABLE IF NOT EXISTS admin_audit_log (
    id VARCHAR(64) PRIMARY KEY,
    admin_user_id VARCHAR(64) NOT NULL,
    action VARCHAR(100) NOT NULL,
    target_type VARCHAR(64),
    target_id VARCHAR(64),
    details JSONB DEFAULT '{}',
    ip_hash VARCHAR(64),
    user_agent_hash VARCHAR(64),
    timestamp TIMESTAMPTZ DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_admin_audit_admin ON admin_audit_log (admin_user_id);
CREATE INDEX IF NOT EXISTS idx_admin_audit_timestamp ON admin_audit_log (timestamp DESC);

-- ============================================================================
-- Data Subject Requests (GDPR)
-- ============================================================================

CREATE TABLE IF NOT EXISTS data_subject_requests (
    id VARCHAR(64) PRIMARY KEY,
    request_type VARCHAR(32) NOT NULL,  -- access, deletion, portability, restriction, objection
    subject_identifier VARCHAR(255) NOT NULL,
    status VARCHAR(32) DEFAULT 'pending',
    requested_by VARCHAR(255),
    details JSONB DEFAULT '{}',
    created_at TIMESTAMPTZ DEFAULT NOW(),
    completed_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_dsr_subject ON data_subject_requests (subject_identifier);
CREATE INDEX IF NOT EXISTS idx_dsr_status ON data_subject_requests (status);

-- ============================================================================
-- Scheduled Deletions
-- ============================================================================

CREATE TABLE IF NOT EXISTS scheduled_deletions (
    id VARCHAR(64) PRIMARY KEY,
    table_name VARCHAR(64) NOT NULL,
    record_id VARCHAR(64) NOT NULL,
    execute_at TIMESTAMPTZ NOT NULL,
    status VARCHAR(32) DEFAULT 'scheduled',
    created_at TIMESTAMPTZ DEFAULT NOW(),
    executed_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_scheduled_execute ON scheduled_deletions (execute_at);
CREATE INDEX IF NOT EXISTS idx_scheduled_status ON scheduled_deletions (status);

-- ============================================================================
-- Policy Templates (for Policy Engine)
-- ============================================================================

CREATE TABLE IF NOT EXISTS policy_templates (
    id VARCHAR(64) PRIMARY KEY,
    name VARCHAR(255) NOT NULL,
    description TEXT,
    framework VARCHAR(100),  -- rego, yaml, etc.
    content TEXT NOT NULL,
    version VARCHAR(32) DEFAULT '1.0',
    created_by VARCHAR(64),
    created_at TIMESTAMPTZ DEFAULT NOW(),
    updated_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_templates_name ON policy_templates (name);

-- ============================================================================
-- Retention Policies
-- ============================================================================

CREATE TABLE IF NOT EXISTS retention_policies (
    id VARCHAR(64) PRIMARY KEY,
    table_name VARCHAR(64) NOT NULL,
    field_name VARCHAR(64),
    condition JSONB,  -- e.g., {"status": "completed", "older_than_days": 30}
    action VARCHAR(32) DEFAULT 'delete',  -- delete, archive, anonymize
    schedule_cron VARCHAR(100),  -- e.g., "0 3 * * *"
    enabled BOOLEAN DEFAULT TRUE,
    created_at TIMESTAMPTZ DEFAULT NOW(),
    updated_at TIMESTAMPTZ DEFAULT NOW()
);

-- ============================================================================
-- Functions and Triggers
-- ============================================================================

-- Function to update updated_at timestamp
CREATE OR REPLACE FUNCTION update_updated_at_column()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = NOW();
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

-- Apply updated_at triggers
CREATE TRIGGER update_repositories_updated_at
    BEFORE UPDATE ON repositories
    FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();

CREATE TRIGGER update_users_updated_at
    BEFORE UPDATE ON users
    FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();

CREATE TRIGGER update_policies_updated_at
    BEFORE UPDATE ON policy_templates
    FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();

CREATE TRIGGER update_retention_policies_updated_at
    BEFORE UPDATE ON retention_policies
    FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();

-- ============================================================================
-- Views
-- ============================================================================

-- View for recent audit events with threat info
CREATE OR REPLACE VIEW recent_audit_events AS
SELECT 
    al.*,
    COALESCE(td.threat_count, 0) as threat_count,
    td.max_severity
FROM audit_logs al
LEFT JOIN LATERAL (
    SELECT 
        COUNT(*) as threat_count,
        MAX(CASE severity 
            WHEN 'critical' THEN 4 
            WHEN 'high' THEN 3 
            WHEN 'medium' THEN 2 
            WHEN 'low' THEN 1 
            ELSE 0 END) as max_severity
    FROM threat_detections td 
    WHERE td.event_id = al.id
) td ON true;

-- View for active alerts
CREATE OR REPLACE VIEW active_alerts AS
SELECT 
    a.*,
    td.threat_type,
    td.description as threat_description
FROM alerts a
JOIN threat_detections td ON a.threat_id = td.id
WHERE a.acknowledged = FALSE
ORDER BY a.created_at DESC;

-- ============================================================================
-- Permissions
-- ============================================================================

-- Create application user
DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = 'security_audit') THEN
        CREATE ROLE security_audit WITH LOGIN PASSWORD 'changeme';
    END IF;
END $$;

-- Grant permissions
GRANT CONNECT ON DATABASE security_audit TO security_audit;
GRANT USAGE ON SCHEMA public TO security_audit;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO security_audit;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO security_audit;

-- Grant partition management
GRANT CREATE ON SCHEMA public TO security_audit;

-- ============================================================================
-- Initial Data
-- ============================================================================

-- Insert default admin user (password should be changed on first login)
INSERT INTO users (id, email, username, full_name, roles, groups, is_active, created_at, mfa_enabled)
VALUES (
    'admin-001',
    'admin@company.com',
    'admin',
    'System Administrator',
    ARRAY['admin'],
    ARRAY['security-audit-admins'],
    TRUE,
    NOW(),
    FALSE
) ON CONFLICT (email) DO NOTHING;

-- Insert default retention policies
INSERT INTO retention_policies (id, table_name, condition, action, schedule_cron, enabled)
VALUES 
    ('ret-audit-logs', 'audit_logs', '{"older_than_days": 30}', 'delete', '0 3 * * *', TRUE),
    ('ret-audit-logs-ack', 'threat_detections', '{"acknowledged": true, "older_than_days": 30}', 'delete', '0 3 * * *', TRUE),
    ('ret-alerts', 'alerts', '{"acknowledged": true, "older_than_days": 30}', 'delete', '0 3 * * *', TRUE),
    ('ret-deliveries', 'alert_deliveries', '{"older_than_days": 90}', 'delete', '0 3 * * *', TRUE),
    ('ret-sessions', 'sessions', '{"is_active": false, "older_than_days": 7}', 'delete', '0 4 * * *', TRUE),
    ('ret-dsr', 'data_subject_requests', '{"status": "completed", "older_than_days": 90}', 'delete', '0 3 * * *', TRUE)
ON CONFLICT (id) DO NOTHING;

-- ============================================================================
-- Completion
-- ============================================================================

\echo 'Database initialization completed successfully!'