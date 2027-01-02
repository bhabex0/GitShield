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
    error TEXT,
    -- Liveness anchor (2026-12-29): the dashboard duplicate-scan guard uses
    -- this to detect a dead worker and close the phantom row immediately.
    worker_pid INTEGER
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

-- ============================================================================
-- Client Monitoring Profiles (2026-12-30) - leak discovery over PUBLIC GitHub
-- for a client company's authorized watchlist. Scope: detect leaked client /
-- company data; attribution is reactive (public leak-source metadata + the
-- client's own roster), never individual profiling. Engine:
-- src/scanner/profile_discovery.py (keeps this DDL in sync); API:
-- src/dashboard/profile_api.py. REAL DATA ONLY - no token => honest no-op.
-- ============================================================================
CREATE TABLE IF NOT EXISTS monitoring_profiles (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    profile_key TEXT NOT NULL UNIQUE,
    client_name TEXT NOT NULL,
    description TEXT,
    status TEXT NOT NULL DEFAULT 'active', -- active/paused
    auto_alert_verified INTEGER NOT NULL DEFAULT 1, -- alert hash-verified true positives without manual triage
    last_discovery_at TEXT,          -- scheduled delta discovery (phase 2.5)
    last_discovery_new INTEGER DEFAULT 0,
    last_discovery_status TEXT,      -- ok / skipped_no_token / error
    discovery_cursor_a INTEGER DEFAULT 0, -- tier-1 (email/username) rotation cursor
    discovery_cursor_b INTEGER DEFAULT 0, -- tier-2 rotation cursor (10k+ scale)
    created_by TEXT,
    approved_by TEXT,
    approved_at TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS profile_identifiers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    profile_id INTEGER NOT NULL,
    id_type TEXT NOT NULL, -- email/email_domain/username/name/keyword/acronym/repo_name/file_path/file_hash/data_pattern
    value TEXT NOT NULL,
    normalized_value TEXT NOT NULL,
    confidence_weight REAL NOT NULL DEFAULT 1.0,
    notes TEXT,
    active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(profile_id, id_type, normalized_value),
    FOREIGN KEY (profile_id) REFERENCES monitoring_profiles(id)
);
CREATE INDEX IF NOT EXISTS idx_profile_identifiers_profile ON profile_identifiers(profile_id);

CREATE TABLE IF NOT EXISTS profile_user_roster (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    profile_id INTEGER NOT NULL,
    company_user_id TEXT NOT NULL,
    full_name TEXT,
    email TEXT,
    department TEXT,
    active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(profile_id, company_user_id),
    FOREIGN KEY (profile_id) REFERENCES monitoring_profiles(id)
);
CREATE INDEX IF NOT EXISTS idx_profile_roster_profile ON profile_user_roster(profile_id);
CREATE INDEX IF NOT EXISTS idx_profile_roster_email ON profile_user_roster(email);

CREATE TABLE IF NOT EXISTS profile_discoveries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    profile_id INTEGER NOT NULL,
    discovery_fingerprint TEXT NOT NULL UNIQUE,
    id_type TEXT NOT NULL,
    matched_identifier TEXT NOT NULL,
    source_repo TEXT,
    source_commit TEXT,
    source_file TEXT,
    source_url TEXT,
    author_email TEXT,
    author_login TEXT,
    evidence_redacted TEXT,
    evidence_sha256 TEXT,
    confidence REAL NOT NULL DEFAULT 0,
    confidence_band TEXT NOT NULL DEFAULT 'low',
    verification_method TEXT, -- search_candidate / hash_verified / commit_author
    status TEXT NOT NULL DEFAULT 'new', -- new/confirmed/false_positive/ignored
    matched_roster_user_id INTEGER,
    notes TEXT,
    first_seen_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (profile_id) REFERENCES monitoring_profiles(id),
    FOREIGN KEY (matched_roster_user_id) REFERENCES profile_user_roster(id)
);
CREATE INDEX IF NOT EXISTS idx_profile_discoveries_profile ON profile_discoveries(profile_id);
CREATE INDEX IF NOT EXISTS idx_profile_discoveries_status ON profile_discoveries(status);

-- Phase 2 (2026-12-30): alert-delivery log for confirmed / auto-alerted
-- discoveries (the core alerts table is findings-scoped; this keeps the
-- discovery path additive). Sent via the shared multi-channel Notifier.
CREATE TABLE IF NOT EXISTS profile_discovery_alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    profile_id INTEGER NOT NULL,
    discovery_id INTEGER NOT NULL,
    channel TEXT NOT NULL,
    target TEXT,
    status TEXT NOT NULL, -- sent/failed/skipped_disabled/skipped_already_alerted...
    error TEXT,
    payload_json TEXT,
    sent_at TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (profile_id) REFERENCES monitoring_profiles(id),
    FOREIGN KEY (discovery_id) REFERENCES profile_discoveries(id)
);
CREATE INDEX IF NOT EXISTS idx_profile_discovery_alerts_discovery ON profile_discovery_alerts(discovery_id);

-- DSPM incremental discovery tracker (2027-01-02): records which files the
-- DSPM phase has already scanned (repo, path, blob_sha) so repeat scans skip
-- identical content instead of re-downloading the whole inventory. Also
-- ensured at runtime by dspm_discovery._ensure_scanned_table.
CREATE TABLE IF NOT EXISTS dspm_scanned_files (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    repo_full_name TEXT NOT NULL,
    file_path TEXT NOT NULL,
    blob_sha TEXT NOT NULL,
    file_hash_sha256 TEXT,
    assets_found INTEGER NOT NULL DEFAULT 0,
    scanned_at TEXT NOT NULL,
    UNIQUE(repo_full_name, file_path, blob_sha)
);
CREATE INDEX IF NOT EXISTS idx_dspm_scanned_repo ON dspm_scanned_files(repo_full_name);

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
    indicator_value_hash TEXT,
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

-- Enterprise Dark Web threat / attacker tracking
CREATE TABLE IF NOT EXISTS threat_actors (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    aliases TEXT,
    confidence TEXT,
    motivation TEXT,
    origin TEXT,
    ttp_tags TEXT,
    infrastructure TEXT,
    victimology TEXT,
    first_seen TEXT,
    last_seen TEXT,
    tracked INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS iocs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    type TEXT NOT NULL,
    value TEXT NOT NULL,
    value_hash TEXT,
    source TEXT,
    confidence TEXT,
    tags TEXT,
    first_seen TEXT,
    last_seen TEXT,
    ioc_value_hash TEXT,
    -- Real MaxMind GeoLite2 enrichment (2026-12-29): NULL when geolocation
    -- is not configured - coordinates are NEVER estimated or invented.
    geo_country TEXT,
    geo_city TEXT,
    geo_lat REAL,
    geo_lon REAL,
    geo_asn INTEGER,
    geo_asn_org TEXT,
    -- Which real database provided the geo (own DB vs MaxMind .mmdb):
    -- honest provenance, never guessed.
    geo_source TEXT,
    UNIQUE(type, value)
);

-- Monitor map profile-geo cache (2026-12-29): self-declared GitHub profile
-- locations + OpenStreetMap Nominatim geocodes (cached; honest nulls when
-- unavailable - coordinates are never estimated).
CREATE TABLE IF NOT EXISTS profile_geo_cache (
    username TEXT PRIMARY KEY,
    location TEXT,
    lat REAL,
    lon REAL,
    geocoded_at TEXT,
    profile_fetched_at TEXT
);

-- Threat-feed sync registry (2026-12-29): honest per-feed status for the
-- Global Threat Map (ok / error / skipped_no_key / never_synced). The sync
-- engine also self-heals this table at runtime (ensure_intel_schema).
CREATE TABLE IF NOT EXISTS threat_feed_syncs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    feed_name TEXT NOT NULL UNIQUE,
    label TEXT,
    url TEXT,
    auth_env TEXT,
    last_sync_at TEXT,
    last_status TEXT,
    items_seen INTEGER DEFAULT 0,
    items_new INTEGER DEFAULT 0,
    items_updated INTEGER DEFAULT 0,
    error TEXT,
    total_syncs INTEGER DEFAULT 0,
    last_duration_ms INTEGER
);

CREATE TABLE IF NOT EXISTS campaigns (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    actor_id INTEGER,
    status TEXT NOT NULL DEFAULT 'active',
    description TEXT,
    start_date TEXT,
    end_date TEXT,
    FOREIGN KEY (actor_id) REFERENCES threat_actors(id)
);

CREATE TABLE IF NOT EXISTS actor_iocs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    actor_id INTEGER NOT NULL,
    ioc_id INTEGER NOT NULL,
    FOREIGN KEY (actor_id) REFERENCES threat_actors(id),
    FOREIGN KEY (ioc_id) REFERENCES iocs(id),
    UNIQUE(actor_id, ioc_id)
);

CREATE TABLE IF NOT EXISTS campaign_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    campaign_id INTEGER NOT NULL,
    event_time TEXT NOT NULL,
    event_type TEXT NOT NULL,
    description TEXT,
    severity TEXT,
    FOREIGN KEY (campaign_id) REFERENCES campaigns(id)
);

CREATE TABLE IF NOT EXISTS watchlist (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    actor_id INTEGER NOT NULL UNIQUE,
    added_by TEXT,
    added_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    notes TEXT,
    FOREIGN KEY (actor_id) REFERENCES threat_actors(id)
);


CREATE TABLE IF NOT EXISTS scan_schedules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    repository_id TEXT NOT NULL,
    frequency TEXT NOT NULL DEFAULT 'daily',
    severity_filter TEXT NOT NULL DEFAULT 'all',
    created_by TEXT,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);



-- Composite / query-path indexes (placed after all tables; also applied by src.scanner.db.ensure_indexes)
CREATE INDEX IF NOT EXISTS idx_findings_user_severity ON findings(monitored_user_id, severity);
CREATE INDEX IF NOT EXISTS idx_findings_repo_severity_status ON findings(repository_id, severity, status);
CREATE INDEX IF NOT EXISTS idx_findings_status_severity ON findings(status, severity);
CREATE INDEX IF NOT EXISTS idx_findings_first_seen ON findings(first_seen_at);
CREATE INDEX IF NOT EXISTS idx_findings_fingerprint ON findings(finding_fingerprint);
CREATE INDEX IF NOT EXISTS idx_audit_actor ON audit_log(actor);
CREATE INDEX IF NOT EXISTS idx_dwc_finding_user ON dark_web_correlations(finding_id, monitored_user_id);
CREATE INDEX IF NOT EXISTS idx_dwc_alert ON dark_web_correlations(dark_web_alert_id);
CREATE INDEX IF NOT EXISTS idx_dark_web_alerts_status ON dark_web_alerts(status);
CREATE INDEX IF NOT EXISTS idx_scans_started_at ON scans(started_at);
CREATE INDEX IF NOT EXISTS idx_threat_actors_tracked ON threat_actors(tracked);
CREATE INDEX IF NOT EXISTS idx_threat_actors_confidence ON threat_actors(confidence);
CREATE INDEX IF NOT EXISTS idx_iocs_type ON iocs(type);
CREATE INDEX IF NOT EXISTS idx_actor_iocs_actor ON actor_iocs(actor_id);
CREATE INDEX IF NOT EXISTS idx_campaigns_actor ON campaigns(actor_id);
CREATE INDEX IF NOT EXISTS idx_campaign_events_campaign ON campaign_events(campaign_id);
CREATE INDEX IF NOT EXISTS idx_watchlist_actor ON watchlist(actor_id);


-- ============================================================================
-- ENTERPRISE DARK WEB - ADVANCED THREAT / ATTACKER TRACKING
-- ============================================================================

-- MITRE ATT&CK Technique Catalog
CREATE TABLE IF NOT EXISTS mitre_techniques (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    technique_id TEXT NOT NULL UNIQUE,           -- e.g., T1071, T1566.001
    technique_name TEXT NOT NULL,
    tactic TEXT NOT NULL,                        -- e.g., initial_access, execution
    sub_technique_id TEXT,
    sub_technique_name TEXT,
    description TEXT,
    data_sources TEXT,                           -- JSON array
    detection_methods TEXT,                      -- JSON array
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- Attack Phases (Kill Chain Stages)
CREATE TABLE IF NOT EXISTS attack_phases (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    phase_name TEXT NOT NULL UNIQUE,             -- reconnaissance, weaponization, delivery, exploitation, installation, c2, actions_on_objectives
    phase_order INTEGER NOT NULL,
    description TEXT,
    mitre_tactics TEXT                           -- JSON array of tactic names
);

-- Campaign Phases (Link campaigns to specific attack phases)
CREATE TABLE IF NOT EXISTS campaign_phases (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    campaign_id INTEGER NOT NULL,
    phase_id INTEGER NOT NULL,
    start_date TEXT,
    end_date TEXT,
    status TEXT NOT NULL DEFAULT 'planned',      -- planned, active, completed, failed
    confidence TEXT NOT NULL DEFAULT 'medium',   -- low, medium, high, critical
    evidence TEXT,                               -- JSON array of evidence refs
    FOREIGN KEY (campaign_id) REFERENCES campaigns(id),
    FOREIGN KEY (phase_id) REFERENCES attack_phases(id)
);

-- IOC Relationships (IOC -> IOC, IOC -> Actor, IOC -> Campaign)
CREATE TABLE IF NOT EXISTS ioc_relationships (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source_ioc_id INTEGER NOT NULL,
    target_ioc_id INTEGER,
    target_actor_id INTEGER,
    target_campaign_id INTEGER,
    relationship_type TEXT NOT NULL,             -- resolves_to, hosted_on, delivered_by, attributed_to, part_of
    confidence TEXT NOT NULL DEFAULT 'medium',
    first_observed TEXT,
    last_observed TEXT,
    source TEXT,
    FOREIGN KEY (source_ioc_id) REFERENCES iocs(id),
    FOREIGN KEY (target_ioc_id) REFERENCES iocs(id),
    FOREIGN KEY (target_actor_id) REFERENCES threat_actors(id),
    FOREIGN KEY (target_campaign_id) REFERENCES campaigns(id)
);

-- Threat Feed Sources (External providers)
CREATE TABLE IF NOT EXISTS threat_feed_sources (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    provider_type TEXT NOT NULL,                 -- misp, stix, csv, api, manual, custom
    api_endpoint TEXT,
    api_key_encrypted TEXT,
    poll_interval INTEGER NOT NULL DEFAULT 3600, -- seconds
    is_active INTEGER NOT NULL DEFAULT 1,
    trust_score INTEGER NOT NULL DEFAULT 50,     -- 0-100
    last_polled TEXT,
    last_success TEXT,
    last_error TEXT,
    error_count INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- Threat Feed Items (Individual IOCs from feeds)
CREATE TABLE IF NOT EXISTS threat_feed_items (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    feed_source_id INTEGER NOT NULL,
    external_id TEXT,
    ioc_type TEXT NOT NULL,
    ioc_value TEXT NOT NULL,
    ioc_value_hash TEXT,
    confidence TEXT,
    severity TEXT,
    tags TEXT,                                   -- JSON array
    description TEXT,
    first_seen TEXT,
    last_seen TEXT,
    expires_at TEXT,
    is_active INTEGER NOT NULL DEFAULT 1,
    raw_data TEXT,                               -- JSON - original feed data
    FOREIGN KEY (feed_source_id) REFERENCES threat_feed_sources(id),
    UNIQUE(feed_source_id, external_id)
);

-- Attribution Scores (Actor confidence scoring)
CREATE TABLE IF NOT EXISTS attribution_scores (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    actor_id INTEGER NOT NULL,
    score_type TEXT NOT NULL,                    -- infrastructure, victimology, ttp, campaign, ioc
    score INTEGER NOT NULL DEFAULT 0,            -- 0-100
    confidence TEXT NOT NULL DEFAULT 'medium',
    evidence TEXT,                               -- JSON array of evidence items
    assessed_by TEXT,
    assessed_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (actor_id) REFERENCES threat_actors(id)
);

-- Threat Hunting Queries (Saved hunter queries)
CREATE TABLE IF NOT EXISTS threat_hunting_queries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    description TEXT,
    query_type TEXT NOT NULL,                    -- ioc, actor, campaign, finding, behavior
    query_text TEXT NOT NULL,                    -- The actual query (SQL/DSL)
    query_params TEXT,                           -- JSON
    is_saved INTEGER NOT NULL DEFAULT 1,
    is_shared INTEGER NOT NULL DEFAULT 0,
    created_by TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_run TEXT,
    last_run_result TEXT                         -- JSON summary
);

-- Playbook Executions (Automated response playbooks)
CREATE TABLE IF NOT EXISTS playbook_executions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    playbook_name TEXT NOT NULL,
    playbook_version TEXT NOT NULL DEFAULT '1.0',
    trigger_type TEXT NOT NULL,                  -- ioc_match, actor_detected, campaign_active
    trigger_id TEXT,                             -- ID of the triggering entity
    status TEXT NOT NULL DEFAULT 'pending',      -- pending, running, completed, failed
    steps TEXT,                                  -- JSON array of steps
    results TEXT,                                -- JSON array of step results
    started_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    completed_at TEXT,
    error_message TEXT
);

-- Threat Landscape Metrics (Aggregated metrics for dashboard)
CREATE TABLE IF NOT EXISTS threat_landscape_metrics (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    metric_date TEXT NOT NULL,
    metric_type TEXT NOT NULL,                   -- actors, iocs, campaigns, correlations, severity
    metric_value INTEGER NOT NULL,
    metric_category TEXT,                        -- critical, high, medium, low
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(metric_date, metric_type, metric_category)
);

-- Actor Infrastructure (Detailed infrastructure tracking)
CREATE TABLE IF NOT EXISTS actor_infrastructure (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    actor_id INTEGER NOT NULL,
    infra_type TEXT NOT NULL,                    -- c2, domain, ip, server, registrar, hosting
    value TEXT NOT NULL,
    first_seen TEXT,
    last_seen TEXT,
    is_active INTEGER NOT NULL DEFAULT 1,
    confidence TEXT,
    source TEXT,
    FOREIGN KEY (actor_id) REFERENCES threat_actors(id)
);

-- Actor Victims (Detailed victimology tracking)
CREATE TABLE IF NOT EXISTS actor_victims (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    actor_id INTEGER NOT NULL,
    victim_type TEXT NOT NULL,                   -- org, individual, sector, country
    victim_name TEXT,
    sector TEXT,
    country TEXT,
    impact_level TEXT,                           -- low, medium, high, critical
    first_compromised TEXT,
    last_compromised TEXT,
    evidence TEXT,                               -- JSON
    FOREIGN KEY (actor_id) REFERENCES threat_actors(id)
);

-- Campaign Targets (Who the campaign targets)
CREATE TABLE IF NOT EXISTS campaign_targets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    campaign_id INTEGER NOT NULL,
    target_type TEXT NOT NULL,                   -- org, sector, country, specific_entity
    target_name TEXT,
    sector TEXT,
    country TEXT,
    priority TEXT NOT NULL DEFAULT 'medium',     -- low, medium, high, critical
    status TEXT NOT NULL DEFAULT 'targeted',     -- targeted, compromised, remediated
    FOREIGN KEY (campaign_id) REFERENCES campaigns(id)
);

-- Indexes for performance
CREATE INDEX IF NOT EXISTS idx_mitre_technique_id ON mitre_techniques(technique_id);
CREATE INDEX IF NOT EXISTS idx_mitre_tactic ON mitre_techniques(tactic);
CREATE INDEX IF NOT EXISTS idx_campaign_phases_campaign ON campaign_phases(campaign_id);
CREATE INDEX IF NOT EXISTS idx_campaign_phases_phase ON campaign_phases(phase_id);
CREATE INDEX IF NOT EXISTS idx_ioc_relationships_source ON ioc_relationships(source_ioc_id);
CREATE INDEX IF NOT EXISTS idx_ioc_relationships_target_actor ON ioc_relationships(target_actor_id);
CREATE INDEX IF NOT EXISTS idx_ioc_relationships_target_campaign ON ioc_relationships(target_campaign_id);
CREATE INDEX IF NOT EXISTS idx_threat_feed_items_source ON threat_feed_items(feed_source_id);
CREATE INDEX IF NOT EXISTS idx_threat_feed_items_type ON threat_feed_items(ioc_type);
CREATE INDEX IF NOT EXISTS idx_threat_feed_items_value_hash ON threat_feed_items(ioc_value_hash);
CREATE INDEX IF NOT EXISTS idx_attribution_scores_actor ON attribution_scores(actor_id);
CREATE INDEX IF NOT EXISTS idx_threat_landscape_date ON threat_landscape_metrics(metric_date);
CREATE INDEX IF NOT EXISTS idx_actor_infrastructure_actor ON actor_infrastructure(actor_id);
CREATE INDEX IF NOT EXISTS idx_actor_victims_actor ON actor_victims(actor_id);
CREATE INDEX IF NOT EXISTS idx_campaign_targets_campaign ON campaign_targets(campaign_id);


-- ============================================================================
-- ENTERPRISE DARK WEB - ADVANCED THREAT / ATTACKER TRACKING (v2)
-- ============================================================================

-- MITRE ATT&CK Technique Catalog (comprehensive)
CREATE TABLE IF NOT EXISTS mitre_techniques (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    technique_id TEXT NOT NULL UNIQUE,
    technique_name TEXT NOT NULL,
    tactic TEXT NOT NULL,
    sub_technique_id TEXT,
    sub_technique_name TEXT,
    description TEXT,
    data_sources TEXT,
    detection_methods TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- Attack Phases (Kill Chain Stages)
CREATE TABLE IF NOT EXISTS attack_phases (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    phase_name TEXT NOT NULL UNIQUE,
    phase_order INTEGER NOT NULL,
    description TEXT,
    mitre_tactics TEXT
);

-- Campaign Phases
CREATE TABLE IF NOT EXISTS campaign_phases (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    campaign_id INTEGER NOT NULL,
    phase_id INTEGER NOT NULL,
    start_date TEXT,
    end_date TEXT,
    status TEXT NOT NULL DEFAULT 'planned',
    confidence TEXT NOT NULL DEFAULT 'medium',
    evidence TEXT,
    FOREIGN KEY (campaign_id) REFERENCES campaigns(id),
    FOREIGN KEY (phase_id) REFERENCES attack_phases(id)
);

-- IOC Relationships (IOC -> IOC, IOC -> Actor, IOC -> Campaign)
CREATE TABLE IF NOT EXISTS ioc_relationships (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source_ioc_id INTEGER NOT NULL,
    target_ioc_id INTEGER,
    target_actor_id INTEGER,
    target_campaign_id INTEGER,
    relationship_type TEXT NOT NULL,
    confidence TEXT NOT NULL DEFAULT 'medium',
    first_observed TEXT,
    last_observed TEXT,
    source TEXT,
    FOREIGN KEY (source_ioc_id) REFERENCES iocs(id),
    FOREIGN KEY (target_ioc_id) REFERENCES iocs(id),
    FOREIGN KEY (target_actor_id) REFERENCES threat_actors(id),
    FOREIGN KEY (target_campaign_id) REFERENCES campaigns(id)
);

-- Threat Feed Sources (External providers)
CREATE TABLE IF NOT EXISTS threat_feed_sources (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    provider_type TEXT NOT NULL,
    api_endpoint TEXT,
    api_key_encrypted TEXT,
    poll_interval INTEGER NOT NULL DEFAULT 3600,
    is_active INTEGER NOT NULL DEFAULT 1,
    trust_score INTEGER NOT NULL DEFAULT 50,
    last_polled TEXT,
    last_success TEXT,
    last_error TEXT,
    error_count INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- Threat Feed Items (Individual IOCs from feeds)
CREATE TABLE IF NOT EXISTS threat_feed_items (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    feed_source_id INTEGER NOT NULL,
    external_id TEXT,
    ioc_type TEXT NOT NULL,
    ioc_value TEXT NOT NULL,
    ioc_value_hash TEXT,
    confidence TEXT,
    severity TEXT,
    tags TEXT,
    description TEXT,
    first_seen TEXT,
    last_seen TEXT,
    expires_at TEXT,
    is_active INTEGER NOT NULL DEFAULT 1,
    raw_data TEXT,
    FOREIGN KEY (feed_source_id) REFERENCES threat_feed_sources(id),
    UNIQUE(feed_source_id, external_id)
);

-- Attribution Scores (Actor confidence scoring)
CREATE TABLE IF NOT EXISTS attribution_scores (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    actor_id INTEGER NOT NULL,
    score_type TEXT NOT NULL,
    score INTEGER NOT NULL DEFAULT 0,
    confidence TEXT NOT NULL DEFAULT 'medium',
    evidence TEXT,
    assessed_by TEXT,
    assessed_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (actor_id) REFERENCES threat_actors(id)
);

-- Threat Hunting Queries (Saved hunter queries)
CREATE TABLE IF NOT EXISTS threat_hunting_queries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    description TEXT,
    query_type TEXT NOT NULL,
    query_text TEXT NOT NULL,
    query_params TEXT,
    is_saved INTEGER NOT NULL DEFAULT 1,
    is_shared INTEGER NOT NULL DEFAULT 0,
    created_by TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_run TEXT,
    last_run_result TEXT
);

-- Playbook Executions (Automated response playbooks)
CREATE TABLE IF NOT EXISTS playbook_executions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    playbook_name TEXT NOT NULL,
    playbook_version TEXT NOT NULL DEFAULT '1.0',
    trigger_type TEXT NOT NULL,
    trigger_id TEXT,
    status TEXT NOT NULL DEFAULT 'pending',
    steps TEXT,
    results TEXT,
    started_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    completed_at TEXT,
    error_message TEXT
);

-- Threat Landscape Metrics (Aggregated metrics for dashboard)
CREATE TABLE IF NOT EXISTS threat_landscape_metrics (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    metric_date TEXT NOT NULL,
    metric_type TEXT NOT NULL,
    metric_value INTEGER NOT NULL,
    metric_category TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(metric_date, metric_type, metric_category)
);

-- Actor Infrastructure (Detailed infrastructure tracking)
CREATE TABLE IF NOT EXISTS actor_infrastructure (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    actor_id INTEGER NOT NULL,
    infra_type TEXT NOT NULL,
    value TEXT NOT NULL,
    first_seen TEXT,
    last_seen TEXT,
    is_active INTEGER NOT NULL DEFAULT 1,
    confidence TEXT,
    source TEXT,
    FOREIGN KEY (actor_id) REFERENCES threat_actors(id)
);

-- Actor Victims (Detailed victimology tracking)
CREATE TABLE IF NOT EXISTS actor_victims (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    actor_id INTEGER NOT NULL,
    victim_type TEXT NOT NULL,
    victim_name TEXT,
    sector TEXT,
    country TEXT,
    impact_level TEXT,
    first_compromised TEXT,
    last_compromised TEXT,
    evidence TEXT,
    FOREIGN KEY (actor_id) REFERENCES threat_actors(id)
);

-- Campaign Targets (Who the campaign targets)
CREATE TABLE IF NOT EXISTS campaign_targets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    campaign_id INTEGER NOT NULL,
    target_type TEXT NOT NULL,
    target_name TEXT,
    sector TEXT,
    country TEXT,
    priority TEXT NOT NULL DEFAULT 'medium',
    status TEXT NOT NULL DEFAULT 'targeted',
    FOREIGN KEY (campaign_id) REFERENCES campaigns(id)
);

-- Surface Web Exposure (GitHub repos, paste sites, code repos, etc.)
CREATE TABLE IF NOT EXISTS surface_web_exposure (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source_type TEXT NOT NULL,
    source_name TEXT NOT NULL,
    indicator_type TEXT NOT NULL,
    indicator_value TEXT NOT NULL,
    indicator_value_hash TEXT,
    url TEXT,
    title TEXT,
    snippet TEXT,
    confidence TEXT,
    severity TEXT,
    tags TEXT,
    first_seen TEXT,
    last_seen TEXT,
    is_active INTEGER NOT NULL DEFAULT 1,
    source_metadata TEXT,
    UNIQUE(source_name, indicator_type, indicator_value)
);

-- Dark Web Exposure (Tor, paste sites, forums, etc.)
CREATE TABLE IF NOT EXISTS dark_web_exposure (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source_type TEXT NOT NULL,
    source_name TEXT NOT NULL,
    indicator_type TEXT NOT NULL,
    indicator_value TEXT NOT NULL,
    indicator_value_hash TEXT,
    url TEXT,
    title TEXT,
    snippet TEXT,
    confidence TEXT,
    severity TEXT,
    tags TEXT,
    first_seen TEXT,
    last_seen TEXT,
    is_active INTEGER NOT NULL DEFAULT 1,
    source_metadata TEXT,
    UNIQUE(source_name, indicator_type, indicator_value)
);

-- Attacker Infrastructure (Detailed)
CREATE TABLE IF NOT EXISTS attacker_infrastructure (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    actor_id INTEGER NOT NULL,
    infra_type TEXT NOT NULL,
    value TEXT NOT NULL,
    asn TEXT,
    asn_name TEXT,
    country TEXT,
    registrar TEXT,
    registration_date TEXT,
    expiration_date TEXT,
    nameservers TEXT,
    first_seen TEXT,
    last_seen TEXT,
    is_active INTEGER NOT NULL DEFAULT 1,
    confidence TEXT,
    source TEXT,
    FOREIGN KEY (actor_id) REFERENCES threat_actors(id)
);

-- Attacker Victims (Detailed victimology)
CREATE TABLE IF NOT EXISTS attacker_victims (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    actor_id INTEGER NOT NULL,
    victim_type TEXT NOT NULL,
    victim_name TEXT,
    sector TEXT,
    country TEXT,
    industry TEXT,
    revenue_range TEXT,
    employee_count_range TEXT,
    impact_level TEXT,
    first_compromised TEXT,
    last_compromised TEXT,
    data_exfiltrated TEXT,
    ransom_demanded TEXT,
    ransom_paid TEXT,
    evidence TEXT,
    FOREIGN KEY (actor_id) REFERENCES threat_actors(id)
);

-- Attacker Campaigns (Detailed campaign tracking)
CREATE TABLE IF NOT EXISTS attacker_campaigns (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    actor_id INTEGER NOT NULL,
    campaign_name TEXT NOT NULL,
    campaign_type TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',
    start_date TEXT,
    end_date TEXT,
    target_sectors TEXT,
    target_countries TEXT,
    total_victims INTEGER DEFAULT 0,
    total_exfiltrated TEXT,
    description TEXT,
    tactics_used TEXT,
    infrastructure_used TEXT,
    iocs_used TEXT,
    first_seen TEXT,
    last_seen TEXT,
    FOREIGN KEY (actor_id) REFERENCES threat_actors(id)
);

-- Attacker TTP Mapping (MITRE ATT&CK per actor)
CREATE TABLE IF NOT EXISTS attacker_ttps (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    actor_id INTEGER NOT NULL,
    technique_id TEXT NOT NULL,
    technique_name TEXT NOT NULL,
    tactic TEXT NOT NULL,
    confidence TEXT,
    first_observed TEXT,
    last_observed TEXT,
    evidence TEXT,
    source TEXT,
    FOREIGN KEY (actor_id) REFERENCES threat_actors(id),
    UNIQUE(actor_id, technique_id)
);

-- Threat Intelligence Enrichment (External enrichment data)
CREATE TABLE IF NOT EXISTS threat_enrichment (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ioc_type TEXT NOT NULL,
    ioc_value TEXT NOT NULL,
    ioc_value_hash TEXT,
    enrichment_type TEXT NOT NULL,
    enrichment_source TEXT NOT NULL,
    enrichment_data TEXT,
    confidence TEXT,
    first_seen TEXT,
    last_seen TEXT,
    UNIQUE(ioc_type, ioc_value, enrichment_source)
);

-- Threat Intelligence Feeds (Aggregated feed data)
CREATE TABLE IF NOT EXISTS threat_intel_feeds (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    feed_name TEXT NOT NULL,
    feed_type TEXT NOT NULL,
    indicator_type TEXT NOT NULL,
    indicator_value TEXT NOT NULL,
    indicator_value_hash TEXT,
    confidence TEXT,
    severity TEXT,
    tags TEXT,
    first_seen TEXT,
    last_seen TEXT,
    expires_at TEXT,
    is_active INTEGER NOT NULL DEFAULT 1,
    source TEXT,
    raw_data TEXT,
    UNIQUE(feed_name, indicator_type, indicator_value)
);

-- Threat Actor Relationships (Actor -> Actor relationships)
CREATE TABLE IF NOT EXISTS actor_relationships (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source_actor_id INTEGER NOT NULL,
    target_actor_id INTEGER NOT NULL,
    relationship_type TEXT NOT NULL,
    confidence TEXT NOT NULL DEFAULT 'medium',
    description TEXT,
    first_observed TEXT,
    last_observed TEXT,
    source TEXT,
    FOREIGN KEY (source_actor_id) REFERENCES threat_actors(id),
    FOREIGN KEY (target_actor_id) REFERENCES threat_actors(id),
    UNIQUE(source_actor_id, target_actor_id, relationship_type)
);

-- Threat Actor Notes / Analyst Comments
CREATE TABLE IF NOT EXISTS actor_notes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    actor_id INTEGER NOT NULL,
    note_type TEXT NOT NULL,
    note_text TEXT NOT NULL,
    created_by TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (actor_id) REFERENCES threat_actors(id)
);

-- Threat Intelligence Reports (Generated reports)
CREATE TABLE IF NOT EXISTS threat_intel_reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    report_name TEXT NOT NULL,
    report_type TEXT NOT NULL,
    generated_by TEXT,
    generated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    parameters TEXT,
    file_path TEXT,
    status TEXT NOT NULL DEFAULT 'completed'
);

-- Threat Intelligence Alerts (Proactive alerting)
CREATE TABLE IF NOT EXISTS threat_intel_alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_name TEXT NOT NULL,
    alert_type TEXT NOT NULL,
    condition_json TEXT,
    severity TEXT NOT NULL DEFAULT 'medium',
    is_active INTEGER NOT NULL DEFAULT 1,
    last_triggered TEXT,
    trigger_count INTEGER NOT NULL DEFAULT 0,
    created_by TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- Threat Intelligence Alert Events (When alerts fire)
CREATE TABLE IF NOT EXISTS threat_intel_alert_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id INTEGER NOT NULL,
    trigger_value TEXT,
    trigger_context TEXT,
    triggered_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (alert_id) REFERENCES threat_intel_alerts(id)
);

-- Indexes for performance
CREATE INDEX IF NOT EXISTS idx_mitre_technique_id ON mitre_techniques(technique_id);
CREATE INDEX IF NOT EXISTS idx_mitre_tactic ON mitre_techniques(tactic);
CREATE INDEX IF NOT EXISTS idx_campaign_phases_campaign ON campaign_phases(campaign_id);
CREATE INDEX IF NOT EXISTS idx_campaign_phases_phase ON campaign_phases(phase_id);
CREATE INDEX IF NOT EXISTS idx_ioc_relationships_source ON ioc_relationships(source_ioc_id);
CREATE INDEX IF NOT EXISTS idx_ioc_relationships_target_actor ON ioc_relationships(target_actor_id);
CREATE INDEX IF NOT EXISTS idx_ioc_relationships_target_campaign ON ioc_relationships(target_campaign_id);
CREATE INDEX IF NOT EXISTS idx_threat_feed_items_source ON threat_feed_items(feed_source_id);
CREATE INDEX IF NOT EXISTS idx_threat_feed_items_type ON threat_feed_items(ioc_type);
CREATE INDEX IF NOT EXISTS idx_threat_feed_items_value_hash ON threat_feed_items(ioc_value_hash);
CREATE INDEX IF NOT EXISTS idx_attribution_scores_actor ON attribution_scores(actor_id);
CREATE INDEX IF NOT EXISTS idx_threat_landscape_date ON threat_landscape_metrics(metric_date);
CREATE INDEX IF NOT EXISTS idx_actor_infrastructure_actor ON actor_infrastructure(actor_id);
CREATE INDEX IF NOT EXISTS idx_actor_victims_actor ON actor_victims(actor_id);
CREATE INDEX IF NOT EXISTS idx_campaign_targets_campaign ON campaign_targets(campaign_id);
CREATE INDEX IF NOT EXISTS idx_surface_web_source ON surface_web_exposure(source_name, indicator_type);
CREATE INDEX IF NOT EXISTS idx_surface_web_hash ON surface_web_exposure(indicator_value_hash);
CREATE INDEX IF NOT EXISTS idx_dark_web_source ON dark_web_exposure(source_name, indicator_type);
CREATE INDEX IF NOT EXISTS idx_dark_web_hash ON dark_web_exposure(indicator_value_hash);
CREATE INDEX IF NOT EXISTS idx_attacker_infra_actor ON attacker_infrastructure(actor_id);
CREATE INDEX IF NOT EXISTS idx_attacker_victims_actor ON attacker_victims(actor_id);
CREATE INDEX IF NOT EXISTS idx_attacker_campaigns_actor ON attacker_campaigns(actor_id);
CREATE INDEX IF NOT EXISTS idx_attacker_ttps_actor ON attacker_ttps(actor_id);
CREATE INDEX IF NOT EXISTS idx_threat_enrichment_hash ON threat_enrichment(ioc_value_hash);
CREATE INDEX IF NOT EXISTS idx_threat_intel_feeds_value_hash ON threat_intel_feeds(indicator_value_hash);
CREATE INDEX IF NOT EXISTS idx_actor_relationships_source ON actor_relationships(source_actor_id);
CREATE INDEX IF NOT EXISTS idx_actor_relationships_target ON actor_relationships(target_actor_id);
CREATE INDEX IF NOT EXISTS idx_actor_notes_actor ON actor_notes(actor_id);
CREATE INDEX IF NOT EXISTS idx_threat_intel_alerts_active ON threat_intel_alerts(is_active);
CREATE INDEX IF NOT EXISTS idx_threat_intel_alert_events_alert ON threat_intel_alert_events(alert_id);


