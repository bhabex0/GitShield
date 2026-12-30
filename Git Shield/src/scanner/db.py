import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .change_tracker import classify_file_changes, summarize_changes


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def connect(db_url: str) -> sqlite3.Connection:
    # MVP supports sqlite:///path or plain file path.
    if db_url.startswith("sqlite:///"):
        path = db_url[len("sqlite:///") :]
    else:
        path = db_url
    db_path = Path(path)
    if not db_path.is_absolute():
        db_path = Path.cwd() / db_path
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    # H27 (2026-12-26 audit): WAL + busy_timeout - dashboard and scanner run
    # concurrently against this file; without them, writes collide with
    # "database is locked" errors mid-scan.
    try:
        conn.execute("PRAGMA journal_mode = WAL")
    except sqlite3.OperationalError:
        pass  # read-only or unusual filesystem - keep going
    conn.execute("PRAGMA busy_timeout = 5000")
    return conn


def init_db(conn: sqlite3.Connection, schema_path: str | Path) -> None:
    schema = Path(schema_path).read_text(encoding="utf-8")

    # Lightweight migrations keep existing self-hosted SQLite deployments
    # usable without requiring a separate migration command.
    LIGHT_MIGRATIONS = (
        ("findings", "risk_score", "ALTER TABLE findings ADD COLUMN risk_score INTEGER DEFAULT 0"),
        ("findings", "exposure_at", "ALTER TABLE findings ADD COLUMN exposure_at TEXT"),
        ("findings", "detected_at", "ALTER TABLE findings ADD COLUMN detected_at TEXT"),
        ("findings", "first_triaged_at", "ALTER TABLE findings ADD COLUMN first_triaged_at TEXT"),
        ("findings", "remediated_at", "ALTER TABLE findings ADD COLUMN remediated_at TEXT"),
        ("file_snapshots", "previous_path", "ALTER TABLE file_snapshots ADD COLUMN previous_path TEXT"),
        ("monitored_users", "org_id", "ALTER TABLE monitored_users ADD COLUMN org_id INTEGER"),
        ("monitored_users", "team_id", "ALTER TABLE monitored_users ADD COLUMN team_id INTEGER"),
        ("iocs", "ioc_value_hash", "ALTER TABLE iocs ADD COLUMN ioc_value_hash TEXT"),
        # 2026-12-29: dark_web_alerts.indicator_value_hash was added to the
        # schema after early deployments shipped. On drifted databases the
        # schema script crashed (a later statement references the missing
        # column) BEFORE the migration loop ever ran - scans died silently.
        ("dark_web_alerts", "indicator_value_hash",
         "ALTER TABLE dark_web_alerts ADD COLUMN indicator_value_hash TEXT"),
        # Same drift class, second table (found by the full 45-table diff):
        # idx_threat_intel_feeds_value_hash referenced the missing column.
        ("threat_intel_feeds", "indicator_value_hash",
         "ALTER TABLE threat_intel_feeds ADD COLUMN indicator_value_hash TEXT"),
        # 2026-12-29: real MaxMind GeoLite2 enrichment columns on iocs
        # (threat-feed sync). NULL = geolocation not configured - never
        # estimated. The sync engine also self-heals these (ensure_intel_schema).
        ("iocs", "geo_country", "ALTER TABLE iocs ADD COLUMN geo_country TEXT"),
        ("iocs", "geo_city", "ALTER TABLE iocs ADD COLUMN geo_city TEXT"),
        ("iocs", "geo_lat", "ALTER TABLE iocs ADD COLUMN geo_lat REAL"),
        ("iocs", "geo_lon", "ALTER TABLE iocs ADD COLUMN geo_lon REAL"),
        ("iocs", "geo_asn", "ALTER TABLE iocs ADD COLUMN geo_asn INTEGER"),
        ("iocs", "geo_asn_org", "ALTER TABLE iocs ADD COLUMN geo_asn_org TEXT"),
        ("iocs", "geo_source", "ALTER TABLE iocs ADD COLUMN geo_source TEXT"),
        # 2026-12-29: scan worker liveness anchor (duplicate-scan guard).
        ("scans", "worker_pid", "ALTER TABLE scans ADD COLUMN worker_pid INTEGER"),
    )

    def _migrate() -> None:
        for table, column, ddl in LIGHT_MIGRATIONS:
            try:
                columns = [row[1] for row in
                           conn.execute(f"PRAGMA table_info({table})").fetchall()]
                if column not in columns:
                    conn.execute(ddl)
            except sqlite3.Error:
                pass  # table not created yet - CREATE TABLE IF NOT EXISTS handles it

    try:
        conn.executescript(schema)
    except sqlite3.OperationalError:
        # Drifted legacy deployment: pre-existing tables predate the current
        # schema, so later statements (indexes etc.) fail on missing columns.
        # Apply the lightweight migrations, then retry the script ONCE. A
        # second failure propagates (visible in the scan worker log) - it is
        # never swallowed into a fake "clean" state.
        _migrate()
        conn.executescript(schema)
    _migrate()

    # Advanced dark web threat tracking tables - create if not exist
    advanced_tables = (
        "CREATE TABLE IF NOT EXISTS mitre_techniques (id INTEGER PRIMARY KEY AUTOINCREMENT, technique_id TEXT NOT NULL UNIQUE, technique_name TEXT NOT NULL, tactic TEXT NOT NULL, sub_technique_id TEXT, sub_technique_name TEXT, description TEXT, data_sources TEXT, detection_methods TEXT, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)",
        "CREATE TABLE IF NOT EXISTS attack_phases (id INTEGER PRIMARY KEY AUTOINCREMENT, phase_name TEXT NOT NULL UNIQUE, phase_order INTEGER NOT NULL, description TEXT, mitre_tactics TEXT)",
        "CREATE TABLE IF NOT EXISTS campaign_phases (id INTEGER PRIMARY KEY AUTOINCREMENT, campaign_id INTEGER NOT NULL, phase_id INTEGER NOT NULL, start_date TEXT, end_date TEXT, status TEXT NOT NULL DEFAULT 'planned', confidence TEXT NOT NULL DEFAULT 'medium', evidence TEXT, FOREIGN KEY (campaign_id) REFERENCES campaigns(id), FOREIGN KEY (phase_id) REFERENCES attack_phases(id))",
        "CREATE TABLE IF NOT EXISTS ioc_relationships (id INTEGER PRIMARY KEY AUTOINCREMENT, source_ioc_id INTEGER NOT NULL, target_ioc_id INTEGER, target_actor_id INTEGER, target_campaign_id INTEGER, relationship_type TEXT NOT NULL, confidence TEXT NOT NULL DEFAULT 'medium', first_observed TEXT, last_observed TEXT, source TEXT, FOREIGN KEY (source_ioc_id) REFERENCES iocs(id), FOREIGN KEY (target_ioc_id) REFERENCES iocs(id), FOREIGN KEY (target_actor_id) REFERENCES threat_actors(id), FOREIGN KEY (target_campaign_id) REFERENCES campaigns(id))",
        "CREATE TABLE IF NOT EXISTS threat_feed_sources (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE, provider_type TEXT NOT NULL, api_endpoint TEXT, api_key_encrypted TEXT, poll_interval INTEGER NOT NULL DEFAULT 3600, is_active INTEGER NOT NULL DEFAULT 1, trust_score INTEGER NOT NULL DEFAULT 50, last_polled TEXT, last_success TEXT, last_error TEXT, error_count INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)",
        "CREATE TABLE IF NOT EXISTS threat_feed_items (id INTEGER PRIMARY KEY AUTOINCREMENT, feed_source_id INTEGER NOT NULL, external_id TEXT, ioc_type TEXT NOT NULL, ioc_value TEXT NOT NULL, ioc_value_hash TEXT, confidence TEXT, severity TEXT, tags TEXT, description TEXT, first_seen TEXT, last_seen TEXT, expires_at TEXT, is_active INTEGER NOT NULL DEFAULT 1, raw_data TEXT, FOREIGN KEY (feed_source_id) REFERENCES threat_feed_sources(id), UNIQUE(feed_source_id, external_id))",
        "CREATE TABLE IF NOT EXISTS attribution_scores (id INTEGER PRIMARY KEY AUTOINCREMENT, actor_id INTEGER NOT NULL, score_type TEXT NOT NULL, score INTEGER NOT NULL DEFAULT 0, confidence TEXT NOT NULL DEFAULT 'medium', evidence TEXT, assessed_by TEXT, assessed_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, FOREIGN KEY (actor_id) REFERENCES threat_actors(id))",
        "CREATE TABLE IF NOT EXISTS threat_hunting_queries (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, description TEXT, query_type TEXT NOT NULL, query_text TEXT NOT NULL, query_params TEXT, is_saved INTEGER NOT NULL DEFAULT 1, is_shared INTEGER NOT NULL DEFAULT 0, created_by TEXT, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, last_run TEXT, last_run_result TEXT)",
        "CREATE TABLE IF NOT EXISTS playbook_executions (id INTEGER PRIMARY KEY AUTOINCREMENT, playbook_name TEXT NOT NULL, playbook_version TEXT NOT NULL DEFAULT '1.0', trigger_type TEXT NOT NULL, trigger_id TEXT, status TEXT NOT NULL DEFAULT 'pending', steps TEXT, results TEXT, started_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, completed_at TEXT, error_message TEXT)",
        "CREATE TABLE IF NOT EXISTS threat_landscape_metrics (id INTEGER PRIMARY KEY AUTOINCREMENT, metric_date TEXT NOT NULL, metric_type TEXT NOT NULL, metric_value INTEGER NOT NULL, metric_category TEXT, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, UNIQUE(metric_date, metric_type, metric_category))",
        "CREATE TABLE IF NOT EXISTS actor_infrastructure (id INTEGER PRIMARY KEY AUTOINCREMENT, actor_id INTEGER NOT NULL, infra_type TEXT NOT NULL, value TEXT NOT NULL, first_seen TEXT, last_seen TEXT, is_active INTEGER NOT NULL DEFAULT 1, confidence TEXT, source TEXT, FOREIGN KEY (actor_id) REFERENCES threat_actors(id))",
        "CREATE TABLE IF NOT EXISTS actor_victims (id INTEGER PRIMARY KEY AUTOINCREMENT, actor_id INTEGER NOT NULL, victim_type TEXT NOT NULL, victim_name TEXT, sector TEXT, country TEXT, impact_level TEXT, first_compromised TEXT, last_compromised TEXT, evidence TEXT, FOREIGN KEY (actor_id) REFERENCES threat_actors(id))",
        "CREATE TABLE IF NOT EXISTS campaign_targets (id INTEGER PRIMARY KEY AUTOINCREMENT, campaign_id INTEGER NOT NULL, target_type TEXT NOT NULL, target_name TEXT, sector TEXT, country TEXT, priority TEXT NOT NULL DEFAULT 'medium', status TEXT NOT NULL DEFAULT 'targeted', FOREIGN KEY (campaign_id) REFERENCES campaigns(id))",
    )
    for ddl in advanced_tables:
        try:
            conn.execute(ddl)
        except sqlite3.Error:
            pass

    # Advanced dark web threat tracking tables - create if not exist
    advanced_tables = (
        "CREATE TABLE IF NOT EXISTS mitre_techniques (id INTEGER PRIMARY KEY AUTOINCREMENT, technique_id TEXT NOT NULL UNIQUE, technique_name TEXT NOT NULL, tactic TEXT NOT NULL, sub_technique_id TEXT, sub_technique_name TEXT, description TEXT, data_sources TEXT, detection_methods TEXT, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)",
        "CREATE TABLE IF NOT EXISTS attack_phases (id INTEGER PRIMARY KEY AUTOINCREMENT, phase_name TEXT NOT NULL UNIQUE, phase_order INTEGER NOT NULL, description TEXT, mitre_tactics TEXT)",
        "CREATE TABLE IF NOT EXISTS campaign_phases (id INTEGER PRIMARY KEY AUTOINCREMENT, campaign_id INTEGER NOT NULL, phase_id INTEGER NOT NULL, start_date TEXT, end_date TEXT, status TEXT NOT NULL DEFAULT 'planned', confidence TEXT NOT NULL DEFAULT 'medium', evidence TEXT, FOREIGN KEY (campaign_id) REFERENCES campaigns(id), FOREIGN KEY (phase_id) REFERENCES attack_phases(id))",
        "CREATE TABLE IF NOT EXISTS ioc_relationships (id INTEGER PRIMARY KEY AUTOINCREMENT, source_ioc_id INTEGER NOT NULL, target_ioc_id INTEGER, target_actor_id INTEGER, target_campaign_id INTEGER, relationship_type TEXT NOT NULL, confidence TEXT NOT NULL DEFAULT 'medium', first_observed TEXT, last_observed TEXT, source TEXT, FOREIGN KEY (source_ioc_id) REFERENCES iocs(id), FOREIGN KEY (target_ioc_id) REFERENCES iocs(id), FOREIGN KEY (target_actor_id) REFERENCES threat_actors(id), FOREIGN KEY (target_campaign_id) REFERENCES campaigns(id))",
        "CREATE TABLE IF NOT EXISTS threat_feed_sources (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE, provider_type TEXT NOT NULL, api_endpoint TEXT, api_key_encrypted TEXT, poll_interval INTEGER NOT NULL DEFAULT 3600, is_active INTEGER NOT NULL DEFAULT 1, trust_score INTEGER NOT NULL DEFAULT 50, last_polled TEXT, last_success TEXT, last_error TEXT, error_count INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)",
        "CREATE TABLE IF NOT EXISTS threat_feed_items (id INTEGER PRIMARY KEY AUTOINCREMENT, feed_source_id INTEGER NOT NULL, external_id TEXT, ioc_type TEXT NOT NULL, ioc_value TEXT NOT NULL, ioc_value_hash TEXT, confidence TEXT, severity TEXT, tags TEXT, description TEXT, first_seen TEXT, last_seen TEXT, expires_at TEXT, is_active INTEGER NOT NULL DEFAULT 1, raw_data TEXT, FOREIGN KEY (feed_source_id) REFERENCES threat_feed_sources(id), UNIQUE(feed_source_id, external_id))",
        "CREATE TABLE IF NOT EXISTS attribution_scores (id INTEGER PRIMARY KEY AUTOINCREMENT, actor_id INTEGER NOT NULL, score_type TEXT NOT NULL, score INTEGER NOT NULL DEFAULT 0, confidence TEXT NOT NULL DEFAULT 'medium', evidence TEXT, assessed_by TEXT, assessed_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, FOREIGN KEY (actor_id) REFERENCES threat_actors(id))",
        "CREATE TABLE IF NOT EXISTS threat_hunting_queries (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, description TEXT, query_type TEXT NOT NULL, query_text TEXT NOT NULL, query_params TEXT, is_saved INTEGER NOT NULL DEFAULT 1, is_shared INTEGER NOT NULL DEFAULT 0, created_by TEXT, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, last_run TEXT, last_run_result TEXT)",
        "CREATE TABLE IF NOT EXISTS playbook_executions (id INTEGER PRIMARY KEY AUTOINCREMENT, playbook_name TEXT NOT NULL, playbook_version TEXT NOT NULL DEFAULT '1.0', trigger_type TEXT NOT NULL, trigger_id TEXT, status TEXT NOT NULL DEFAULT 'pending', steps TEXT, results TEXT, started_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, completed_at TEXT, error_message TEXT)",
        "CREATE TABLE IF NOT EXISTS threat_landscape_metrics (id INTEGER PRIMARY KEY AUTOINCREMENT, metric_date TEXT NOT NULL, metric_type TEXT NOT NULL, metric_value INTEGER NOT NULL, metric_category TEXT, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, UNIQUE(metric_date, metric_type, metric_category))",
        "CREATE TABLE IF NOT EXISTS actor_infrastructure (id INTEGER PRIMARY KEY AUTOINCREMENT, actor_id INTEGER NOT NULL, infra_type TEXT NOT NULL, value TEXT NOT NULL, first_seen TEXT, last_seen TEXT, is_active INTEGER NOT NULL DEFAULT 1, confidence TEXT, source TEXT, FOREIGN KEY (actor_id) REFERENCES threat_actors(id))",
        "CREATE TABLE IF NOT EXISTS actor_victims (id INTEGER PRIMARY KEY AUTOINCREMENT, actor_id INTEGER NOT NULL, victim_type TEXT NOT NULL, victim_name TEXT, sector TEXT, country TEXT, industry TEXT, revenue_range TEXT, employee_count_range TEXT, impact_level TEXT, first_compromised TEXT, last_compromised TEXT, data_exfiltrated TEXT, ransom_demanded TEXT, ransom_paid TEXT, evidence TEXT, FOREIGN KEY (actor_id) REFERENCES threat_actors(id))",
        "CREATE TABLE IF NOT EXISTS attacker_campaigns (id INTEGER PRIMARY KEY AUTOINCREMENT, actor_id INTEGER NOT NULL, campaign_name TEXT NOT NULL, campaign_type TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'active', start_date TEXT, end_date TEXT, target_sectors TEXT, target_countries TEXT, total_victims INTEGER DEFAULT 0, total_exfiltrated TEXT, description TEXT, tactics_used TEXT, infrastructure_used TEXT, iocs_used TEXT, first_seen TEXT, last_seen TEXT, FOREIGN KEY (actor_id) REFERENCES threat_actors(id))",
        "CREATE TABLE IF NOT EXISTS attacker_ttps (id INTEGER PRIMARY KEY AUTOINCREMENT, actor_id INTEGER NOT NULL, technique_id TEXT NOT NULL, technique_name TEXT NOT NULL, tactic TEXT NOT NULL, confidence TEXT, first_observed TEXT, last_observed TEXT, evidence TEXT, source TEXT, FOREIGN KEY (actor_id) REFERENCES threat_actors(id), UNIQUE(actor_id, technique_id))",
        "CREATE TABLE IF NOT EXISTS threat_enrichment (id INTEGER PRIMARY KEY AUTOINCREMENT, ioc_type TEXT NOT NULL, ioc_value TEXT NOT NULL, ioc_value_hash TEXT, enrichment_type TEXT NOT NULL, enrichment_source TEXT NOT NULL, enrichment_data TEXT, confidence TEXT, first_seen TEXT, last_seen TEXT, UNIQUE(ioc_type, ioc_value, enrichment_source))",
        "CREATE TABLE IF NOT EXISTS threat_intel_feeds (id INTEGER PRIMARY KEY AUTOINCREMENT, feed_name TEXT NOT NULL, feed_type TEXT NOT NULL, indicator_type TEXT NOT NULL, indicator_value TEXT NOT NULL, confidence TEXT, severity TEXT, tags TEXT, first_seen TEXT, last_seen TEXT, expires_at TEXT, is_active INTEGER NOT NULL DEFAULT 1, source TEXT, raw_data TEXT, UNIQUE(feed_name, indicator_type, indicator_value))",
        "CREATE TABLE IF NOT EXISTS actor_relationships (id INTEGER PRIMARY KEY AUTOINCREMENT, source_actor_id INTEGER NOT NULL, target_actor_id INTEGER NOT NULL, relationship_type TEXT NOT NULL, confidence TEXT NOT NULL DEFAULT 'medium', description TEXT, first_observed TEXT, last_observed TEXT, source TEXT, FOREIGN KEY (source_actor_id) REFERENCES threat_actors(id), FOREIGN KEY (target_actor_id) REFERENCES threat_actors(id), UNIQUE(source_actor_id, target_actor_id, relationship_type))",
        "CREATE TABLE IF NOT EXISTS actor_notes (id INTEGER PRIMARY KEY AUTOINCREMENT, actor_id INTEGER NOT NULL, note_type TEXT NOT NULL, note_text TEXT NOT NULL, created_by TEXT, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, FOREIGN KEY (actor_id) REFERENCES threat_actors(id))",
        "CREATE TABLE IF NOT EXISTS threat_intel_reports (id INTEGER PRIMARY KEY AUTOINCREMENT, report_name TEXT NOT NULL, report_type TEXT NOT NULL, generated_by TEXT, generated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, parameters TEXT, file_path TEXT, status TEXT NOT NULL DEFAULT 'completed')",
        "CREATE TABLE IF NOT EXISTS threat_intel_alerts (id INTEGER PRIMARY KEY AUTOINCREMENT, alert_name TEXT NOT NULL, alert_type TEXT NOT NULL, condition_json TEXT, severity TEXT NOT NULL DEFAULT 'medium', is_active INTEGER NOT NULL DEFAULT 1, last_triggered TEXT, trigger_count INTEGER NOT NULL DEFAULT 0, created_by TEXT, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)",
        "CREATE TABLE IF NOT EXISTS threat_intel_alert_events (id INTEGER PRIMARY KEY AUTOINCREMENT, alert_id INTEGER NOT NULL, trigger_value TEXT, trigger_context TEXT, triggered_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, FOREIGN KEY (alert_id) REFERENCES threat_intel_alerts(id))",
    )
    for ddl in advanced_tables:
        try:
            conn.execute(ddl)
        except sqlite3.Error:
            pass
    ensure_indexes(conn)
    conn.commit()


# Composite/query indexes added after the initial schema. Kept here as well as
# in sql/schema.sql so existing self-hosted databases pick them up on init.
INDEX_STATEMENTS: tuple[str, ...] = (
    "CREATE INDEX IF NOT EXISTS idx_findings_user_severity ON findings(monitored_user_id, severity)",
    "CREATE INDEX IF NOT EXISTS idx_findings_repo_severity_status ON findings(repository_id, severity, status)",
    "CREATE INDEX IF NOT EXISTS idx_findings_status_severity ON findings(status, severity)",
    "CREATE INDEX IF NOT EXISTS idx_findings_first_seen ON findings(first_seen_at)",
    "CREATE INDEX IF NOT EXISTS idx_findings_fingerprint ON findings(finding_fingerprint)",
    "CREATE INDEX IF NOT EXISTS idx_audit_actor ON audit_log(actor)",
    "CREATE INDEX IF NOT EXISTS idx_dwc_finding_user ON dark_web_correlations(finding_id, monitored_user_id)",
    "CREATE INDEX IF NOT EXISTS idx_dwc_alert ON dark_web_correlations(dark_web_alert_id)",
    "CREATE INDEX IF NOT EXISTS idx_dark_web_alerts_status ON dark_web_alerts(status)",
    "CREATE INDEX IF NOT EXISTS idx_scans_started_at ON scans(started_at)",
    "CREATE INDEX IF NOT EXISTS idx_threat_actors_tracked ON threat_actors(tracked)",
    "CREATE INDEX IF NOT EXISTS idx_threat_actors_confidence ON threat_actors(confidence)",
    "CREATE INDEX IF NOT EXISTS idx_iocs_type ON iocs(type)",
    "CREATE INDEX IF NOT EXISTS idx_actor_iocs_actor ON actor_iocs(actor_id)",
    "CREATE INDEX IF NOT EXISTS idx_campaigns_actor ON campaigns(actor_id)",
    "CREATE INDEX IF NOT EXISTS idx_campaign_events_campaign ON campaign_events(campaign_id)",
    "CREATE INDEX IF NOT EXISTS idx_watchlist_actor ON watchlist(actor_id)",
)


def ensure_indexes(conn: sqlite3.Connection) -> list[str]:
    """Create any missing query indexes, skipping tables that do not exist yet."""
    existing_tables = {
        row[0] for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"
        ).fetchall()
    }
    created: list[str] = []
    for statement in INDEX_STATEMENTS:
        table = statement.split(" ON ", 1)[1].split("(", 1)[0].strip()
        if table not in existing_tables:
            continue
        try:
            conn.execute(statement)
            created.append(statement)
        except sqlite3.Error:
            continue
    return created


def log_event(conn: sqlite3.Connection,
              *,
              actor: str,
              event_type: str,
              entity_type: str | None = None,
              entity_id: str | None = None,
              scan_id: int | None = None,
              finding_id: int | None = None,
              details: dict[str,
                            Any] | None = None) -> None:
    conn.execute(
        """INSERT INTO audit_log (event_time, actor, event_type, entity_type, entity_id, scan_id, finding_id, details_json)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
        (utc_now(),
         actor,
         event_type,
         entity_type,
         entity_id,
         scan_id,
         finding_id,
         json.dumps(
            details or {},
            ensure_ascii=False)),
    )
    conn.commit()


def upsert_user(conn: sqlite3.Connection, user: dict[str, Any]) -> int:
    now = utc_now()
    conn.execute(
        """INSERT INTO monitored_users (org_id, team_id, company_user_id, github_username, email, department, status, approved_by, approved_at, created_at, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT(github_username) DO UPDATE SET
                org_id=excluded.org_id,
                team_id=excluded.team_id,
                company_user_id=excluded.company_user_id,
                email=excluded.email,
                department=excluded.department,
                status=monitored_users.status,
                approved_by=COALESCE(monitored_users.approved_by, excluded.approved_by),
                approved_at=COALESCE(monitored_users.approved_at, excluded.approved_at),
                updated_at=excluded.updated_at""",
        (user.get("org_id"),
         user.get("team_id"),
         user.get("company_user_id"),
         user.get("github_username"),
         user.get("email"),
         user.get("department"),
         user.get("status", "active"),
         user.get("approved_by"),
         user.get("approved_at"),
         now,
         now,
         ),
    )
    conn.commit()
    row = conn.execute("SELECT id FROM monitored_users WHERE github_username = ?",
                       (user.get("github_username"),)).fetchone()
    return int(row["id"])


def upsert_repo(conn: sqlite3.Connection, monitored_user_id: int, repo: dict[str, Any]) -> int:
    now = utc_now()
    conn.execute(
        """INSERT INTO repositories (monitored_user_id, repo_full_name, html_url, default_branch, visibility, created_at, updated_at)
             VALUES (?, ?, ?, ?, 'public', ?, ?)
             ON CONFLICT(monitored_user_id, repo_full_name) DO UPDATE SET
                html_url=excluded.html_url,
                default_branch=excluded.default_branch,
                updated_at=excluded.updated_at""",
        (monitored_user_id, repo["full_name"], repo["html_url"],
         repo.get("default_branch"), now, now),
    )
    conn.commit()
    row = conn.execute(
        "SELECT id FROM repositories WHERE monitored_user_id=? AND repo_full_name=?",
        (monitored_user_id, repo["full_name"]),
    ).fetchone()
    return int(row["id"])


def set_repo_scan_state(conn: sqlite3.Connection, repo_id: int,
                        commit_sha: str | None, complete: bool) -> None:
    """Record incremental-scan state for a repo (audit 2026-12-30).

    complete=True  -> advance last_commit_sha: the tree walk finished
                      cleanly, so the NEXT scan may skip this repo when
                      GitHub reports the same HEAD sha.
    complete=False -> keep the old sha (a partial walk - blob fetch
                      failures etc. - must be rescanned next cycle) while
                      still advancing last_scanned_at.
    """
    now = utc_now()
    if complete and commit_sha:
        conn.execute(
            "UPDATE repositories SET last_commit_sha=?, last_scanned_at=?, "
            "updated_at=? WHERE id=?",
            (commit_sha, now, now, repo_id),
        )
    else:
        conn.execute(
            "UPDATE repositories SET last_scanned_at=?, updated_at=? "
            "WHERE id=?",
            (now, now, repo_id),
        )
    conn.commit()


def create_scan(conn: sqlite3.Connection, scan_uuid: str,
                worker_pid: int | None = None) -> int:
    conn.execute(
        "INSERT INTO scans (scan_uuid, started_at, status) VALUES (?, ?, 'running')",
        (scan_uuid, utc_now()),
    )
    if worker_pid:
        try:
            # Liveness anchor: the dashboard duplicate-scan guard can detect
            # a dead worker and close the phantom row immediately instead of
            # waiting out SCAN_STALE_HOURS (2026-12-29 audit lesson).
            conn.execute("UPDATE scans SET worker_pid=? WHERE scan_uuid=?",
                         (int(worker_pid), scan_uuid))
        except sqlite3.OperationalError:
            pass  # legacy DB without the column yet - age-based fallback applies
    conn.commit()
    row = conn.execute("SELECT id FROM scans WHERE scan_uuid=?", (scan_uuid,)).fetchone()
    return int(row["id"])


def complete_scan(conn: sqlite3.Connection, scan_id: int, *, status: str,
                  totals: dict[str, int], error: str | None = None) -> None:
    conn.execute(
        """UPDATE scans SET completed_at=?, status=?, total_users=?, total_repos=?, total_files=?, total_findings=?, error=?
             WHERE id=?""", (utc_now(), status, totals.get(
            "users", 0), totals.get(
            "repos", 0), totals.get(
                "files", 0), totals.get(
                    "findings", 0), error, scan_id), )
    conn.commit()


def get_previous_file_hash(
        conn: sqlite3.Connection,
        repository_id: int,
        file_path: str) -> str | None:
    row = conn.execute(
        """SELECT file_hash_sha256 FROM file_snapshots
             WHERE repository_id=? AND file_path=?
             ORDER BY id DESC LIMIT 1""",
        (repository_id, file_path),
    ).fetchone()
    return str(row["file_hash_sha256"]) if row else None


def insert_file_snapshot(
        conn: sqlite3.Connection,
        *,
        scan_id: int,
        repository_id: int,
        file_path: str,
        commit_sha: str | None,
        blob_sha: str | None,
        file_hash_sha256: str,
        file_size: int | None,
        status: str,
        previous_path: str | None = None) -> None:
    conn.execute(
        """INSERT INTO file_snapshots
             (scan_id, repository_id, file_path, commit_sha, blob_sha, file_hash_sha256,
              file_size, last_seen_at, status, previous_path)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (scan_id, repository_id, file_path, commit_sha, blob_sha, file_hash_sha256, file_size,
         utc_now(), status, previous_path),
    )
    conn.commit()


def record_repository_snapshots(
    conn: sqlite3.Connection,
    *,
    scan_id: int,
    repository_id: int,
    current_files: list[dict[str, Any]],
    commit_sha: str | None,
) -> dict[str, int]:
    """Classify and persist a complete repository snapshot atomically.

    Each current item contains ``file_path``, ``file_hash_sha256`` and may also
    contain ``blob_sha`` and ``file_size``.  Fetch failures must be omitted by
    the caller; callers should only invoke this after a complete tree walk so
    transient blob errors are not mistaken for deletions.
    """
    previous_rows = conn.execute(
        """SELECT fs.file_path, fs.file_hash_sha256, fs.file_size, fs.blob_sha, fs.status
             FROM file_snapshots fs
             JOIN (
                 SELECT file_path, MAX(id) AS latest_id
                 FROM file_snapshots
                 WHERE repository_id=? AND scan_id<>?
                 GROUP BY file_path
             ) latest ON latest.latest_id=fs.id
            WHERE fs.repository_id=?""",
        (repository_id, scan_id, repository_id),
    ).fetchall()
    history_rows = conn.execute(
        """SELECT file_path, file_hash_sha256, status
             FROM file_snapshots WHERE repository_id=? AND scan_id<>?""",
        (repository_id, scan_id),
    ).fetchall()
    previous = [dict(row) for row in previous_rows]
    history = [dict(row) for row in history_rows]
    changes = classify_file_changes(previous, current_files, history)

    now = utc_now()
    conn.execute("BEGIN")
    try:
        for change in changes:
            conn.execute(
                """INSERT INTO file_snapshots
                     (scan_id, repository_id, file_path, commit_sha, blob_sha, file_hash_sha256,
                      file_size, last_seen_at, status, previous_path)
                     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    scan_id,
                    repository_id,
                    change.get("file_path"),
                    commit_sha,
                    change.get("blob_sha"),
                    change.get("file_hash_sha256"),
                    change.get("file_size"),
                    now,
                    change.get("status"),
                    change.get("previous_path"),
                ),
            )
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    return summarize_changes(changes)


def upsert_finding(conn: sqlite3.Connection, finding: dict[str, Any]) -> tuple[int, bool]:
    now = utc_now()

    def _existing():
        return conn.execute(
            "SELECT id, status FROM findings WHERE finding_fingerprint=?",
            (finding["finding_fingerprint"],),
        ).fetchone()

    def _update(existing) -> tuple[int, bool]:
        status = existing["status"]
        if status in ("remediated", "false_positive"):
            status = "reopened"
        conn.execute(
            """UPDATE findings SET scan_id=?, file_hash_sha256=?, evidence_redacted=?, match_count=?, status=?, last_seen_at=?, updated_at=?,
                 detected_at=COALESCE(detected_at, ?)
                 WHERE id=?""",
            (finding["scan_id"],
             finding.get("file_hash_sha256"),
             finding.get("evidence_redacted"),
             finding.get(
                "match_count",
                1),
                status,
                now,
                now,
                finding.get("detected_at") or now,
                existing["id"]),
        )
        conn.commit()
        return int(existing["id"]), False

    existing = _existing()
    if existing:
        return _update(existing)
    try:
        conn.execute(
            """INSERT INTO findings (finding_fingerprint, scan_id, repository_id, monitored_user_id, rule_id, rule_name, category, severity,
                 file_path, file_url, commit_sha, file_hash_sha256, evidence_redacted, match_count, status, first_seen_at, last_seen_at, created_at, updated_at,
                 detected_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'new', ?, ?, ?, ?, ?)""",
            (finding["finding_fingerprint"],
             finding["scan_id"],
             finding["repository_id"],
             finding["monitored_user_id"],
             finding["rule_id"],
             finding["rule_name"],
             finding["category"],
             finding["severity"],
             finding["file_path"],
             finding.get("file_url"),
             finding.get("commit_sha"),
             finding.get("file_hash_sha256"),
             finding.get("evidence_redacted"),
             finding.get(
                "match_count",
                1),
                now,
                now,
                now,
                now,
                finding.get("detected_at") or now,
             ),
        )
        conn.commit()
        row = conn.execute("SELECT id FROM findings WHERE finding_fingerprint=?",
                           (finding["finding_fingerprint"],)).fetchone()
        return int(row["id"]), True
    except sqlite3.IntegrityError:
        # H27 (2026-12-26 audit): SELECT-then-INSERT raced under concurrent
        # scanners against UNIQUE(finding_fingerprint) and crashed the scan
        # with an unhandled IntegrityError. If another writer inserted the
        # same fingerprint in between, fall back to the update path.
        existing = _existing()
        if existing is None:
            raise
        return _update(existing)


def insert_alert(conn: sqlite3.Connection, *, finding_id: int, channel: str, target: str,
                 payload: dict[str, Any], status: str, error: str | None = None) -> None:
    conn.execute(
        """INSERT INTO alerts (finding_id, channel, target, payload_json, status, error, sent_at)
             VALUES (?, ?, ?, ?, ?, ?, ?)""",
        (finding_id, channel, target, json.dumps(payload, ensure_ascii=False),
         status, error, utc_now() if status == "sent" else None),
    )
    conn.commit()


def list_findings(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    rows = conn.execute(
        """
        SELECT f.*, u.company_user_id, u.github_username, u.email as company_email, r.repo_full_name
        FROM findings f
        JOIN monitored_users u ON u.id = f.monitored_user_id
        JOIN repositories r ON r.id = f.repository_id
        ORDER BY f.last_seen_at DESC
        """
    ).fetchall()
    return [dict(r) for r in rows]


def upsert_dark_web_alert(conn: sqlite3.Connection, alert: dict[str, Any]) -> int:
    conn.execute(
        """INSERT INTO dark_web_alerts (provider, provider_alert_id, indicator_type, indicator_value_redacted, confidence, raw_metadata_json, status)
             VALUES (?, ?, ?, ?, ?, ?, 'new')
             ON CONFLICT(provider, provider_alert_id) DO UPDATE SET
                indicator_type=excluded.indicator_type,
                indicator_value_redacted=excluded.indicator_value_redacted,
                confidence=excluded.confidence,
                raw_metadata_json=excluded.raw_metadata_json""",
        (alert.get(
            "provider",
            "manual-import"),
            alert.get("alert_id"),
            alert.get(
            "indicator_type",
            "unknown"),
            alert.get(
            "indicator_value_redacted",
            "***"),
            alert.get("confidence"),
            json.dumps(
            alert.get(
                "raw_metadata",
                alert),
            ensure_ascii=False),
         ),
    )
    conn.commit()
    row = conn.execute(
        "SELECT id FROM dark_web_alerts WHERE provider=? AND provider_alert_id=?",
        (alert.get("provider", "manual-import"), alert.get("alert_id")),
    ).fetchone()
    return int(row["id"])


def insert_dark_web_correlation(
        conn: sqlite3.Connection,
        *,
        dark_web_alert_id: int,
        finding_id: int | None,
        monitored_user_id: int | None,
        reason: str) -> bool:
    """Persist one correlation per alert/finding/reason, returning novelty."""
    existing = conn.execute(
        """SELECT id FROM dark_web_correlations
           WHERE dark_web_alert_id=? AND finding_id IS ? AND correlation_reason=? LIMIT 1""",
        (dark_web_alert_id, finding_id, reason),
    ).fetchone()
    if existing:
        return False
    conn.execute(
        """INSERT INTO dark_web_correlations (dark_web_alert_id, finding_id, monitored_user_id, correlation_reason)
             VALUES (?, ?, ?, ?)""",
        (dark_web_alert_id, finding_id, monitored_user_id, reason),
    )
    conn.execute("UPDATE dark_web_alerts SET status='correlated' WHERE id=?", (dark_web_alert_id,))
    conn.commit()
    return True
