-- GitShield - SQLite/Postgres-compatible core schema

CREATE TABLE IF NOT EXISTS organizations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    domain TEXT, -- email domain for auto-assignment
    settings_json TEXT DEFAULT '{}', -- org-level config overrides
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS teams (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id INTEGER NOT NULL,
    name TEXT NOT NULL,
    description TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (org_id) REFERENCES organizations(id),
    UNIQUE(org_id, name)
);

CREATE TABLE IF NOT EXISTS monitored_users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id INTEGER,
    team_id INTEGER,
    company_user_id TEXT NOT NULL,
    github_username TEXT NOT NULL UNIQUE,
    email TEXT,
    department TEXT,
    status TEXT NOT NULL DEFAULT 'active', -- active/inactive
    approved_by TEXT,
    approved_at TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (org_id) REFERENCES organizations(id),
    FOREIGN KEY (team_id) REFERENCES teams(id)
);

CREATE TABLE IF NOT EXISTS repositories (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    monitored_user_id INTEGER NOT NULL,
    repo_full_name TEXT NOT NULL, -- owner/name
    html_url TEXT NOT NULL,
    default_branch TEXT,
    visibility TEXT DEFAULT 'public',
    last_scanned_at TEXT,
    last_commit_sha TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(monitored_user_id, repo_full_name),
    FOREIGN KEY (monitored_user_id) REFERENCES monitored_users(id)
);

CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_uuid TEXT NOT NULL UNIQUE,
    started_at TEXT NOT NULL,
    completed_at TEXT,
    status TEXT NOT NULL, -- running/completed/failed
    total_users INTEGER DEFAULT 0,
    total_repos INTEGER DEFAULT 0,
    total_files INTEGER DEFAULT 0,
    total_findings INTEGER DEFAULT 0,
    error TEXT
);

CREATE TABLE IF NOT EXISTS file_snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL,
    repository_id INTEGER NOT NULL,
    file_path TEXT NOT NULL,
    commit_sha TEXT,
    blob_sha TEXT,
    file_hash_sha256 TEXT NOT NULL,
    file_size INTEGER,
    last_seen_at TEXT NOT NULL,
    status TEXT NOT NULL, -- new/unchanged/modified/deleted/renamed/reuploaded
    previous_path TEXT, -- source for renames; related path for re-uploads/deletions
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (scan_id) REFERENCES scans(id),
    FOREIGN KEY (repository_id) REFERENCES repositories(id)
);

CREATE INDEX IF NOT EXISTS idx_file_snapshots_repo_path ON file_snapshots(repository_id, file_path);
CREATE INDEX IF NOT EXISTS idx_file_snapshots_hash ON file_snapshots(file_hash_sha256);
CREATE INDEX IF NOT EXISTS idx_file_snapshots_repository_id ON file_snapshots(repository_id);
CREATE INDEX IF NOT EXISTS idx_file_snapshots_created_at ON file_snapshots(created_at);

CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_fingerprint TEXT NOT NULL UNIQUE,
    scan_id INTEGER NOT NULL,
    repository_id INTEGER NOT NULL,
    monitored_user_id INTEGER NOT NULL,
    rule_id TEXT NOT NULL,
    rule_name TEXT NOT NULL,
    category TEXT NOT NULL,
    severity TEXT NOT NULL, -- low/medium/high/critical
    file_path TEXT NOT NULL,
    file_url TEXT,
    commit_sha TEXT,
    file_hash_sha256 TEXT,
    evidence_redacted TEXT,
    match_count INTEGER DEFAULT 1,
    risk_score INTEGER DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'new', -- new/triaged/notified/remediated/false_positive/reopened
    verified_live INTEGER NOT NULL DEFAULT 0,
    verification_status TEXT DEFAULT 'not_checked',
    verified_at TEXT,
    verification_detail TEXT,
    credential_provider TEXT DEFAULT '',
    exposure_at TEXT, -- observed public exposure/commit time; may be unknown
    detected_at TEXT, -- first scanner observation; never derived from triage
    first_triaged_at TEXT, -- immutable first triage/notification time
    remediated_at TEXT, -- immutable first remediation time
    first_seen_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (scan_id) REFERENCES scans(id),
    FOREIGN KEY (repository_id) REFERENCES repositories(id),
    FOREIGN KEY (monitored_user_id) REFERENCES monitored_users(id)
);

CREATE INDEX IF NOT EXISTS idx_findings_status ON findings(status);
CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity);
CREATE INDEX IF NOT EXISTS idx_findings_repository_id ON findings(repository_id);
CREATE INDEX IF NOT EXISTS idx_findings_monitored_user ON findings(monitored_user_id);
CREATE INDEX IF NOT EXISTS idx_findings_verified_live ON findings(verified_live, severity);

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_id INTEGER NOT NULL,
    channel TEXT NOT NULL, -- email/slack/teams/ticket
    target TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    status TEXT NOT NULL, -- sent/failed/acknowledged
    error TEXT,
    sent_at TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (finding_id) REFERENCES findings(id)
);

CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_time TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    actor TEXT NOT NULL, -- system/analyst/service
    event_type TEXT NOT NULL,
    entity_type TEXT,
    entity_id TEXT,
    scan_id INTEGER,
    finding_id INTEGER,
    details_json TEXT,
    FOREIGN KEY (scan_id) REFERENCES scans(id),
    FOREIGN KEY (finding_id) REFERENCES findings(id)
);

CREATE INDEX IF NOT EXISTS idx_audit_event_time ON audit_log(event_time);
CREATE INDEX IF NOT EXISTS idx_audit_event_type ON audit_log(event_type);

CREATE TABLE IF NOT EXISTS webhook_deliveries (
    delivery_id TEXT PRIMARY KEY,
    event_type TEXT NOT NULL,
    repo_full_name TEXT NOT NULL,
    received_at TEXT NOT NULL,
    processed_at TEXT,
    status TEXT NOT NULL, -- received/processed/ignored/failed
    error TEXT,
    details_json TEXT
);

CREATE TABLE IF NOT EXISTS dark_web_alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    provider TEXT NOT NULL,
    provider_alert_id TEXT NOT NULL,
    indicator_type TEXT NOT NULL,
    indicator_value_redacted TEXT NOT NULL,
    confidence TEXT,
    raw_metadata_json TEXT,
    status TEXT NOT NULL DEFAULT 'new', -- new/triaged/correlated/closed
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(provider, provider_alert_id)
);

CREATE TABLE IF NOT EXISTS dark_web_correlations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    dark_web_alert_id INTEGER NOT NULL,
    finding_id INTEGER,
    monitored_user_id INTEGER,
    correlation_reason TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (dark_web_alert_id) REFERENCES dark_web_alerts(id),
    FOREIGN KEY (finding_id) REFERENCES findings(id),
    FOREIGN KEY (monitored_user_id) REFERENCES monitored_users(id)
);