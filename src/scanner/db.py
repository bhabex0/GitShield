import json
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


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
    return conn


def init_db(conn: sqlite3.Connection, schema_path: str | Path) -> None:
    schema = Path(schema_path).read_text(encoding="utf-8")
    conn.executescript(schema)

    # Migration: add risk_score column to findings table if missing (for existing DBs)
    try:
        cols = [row[1] for row in conn.execute("PRAGMA table_info(findings)").fetchall()]
        if "risk_score" not in cols:
            conn.execute("ALTER TABLE findings ADD COLUMN risk_score INTEGER DEFAULT 0")
            conn.commit()
    except Exception:
        pass


def log_event(conn: sqlite3.Connection, *, actor: str, event_type: str, entity_type: str | None = None,
              entity_id: str | None = None, scan_id: int | None = None, finding_id: int | None = None,
              details: dict[str, Any] | None = None) -> None:
    conn.execute(
        """INSERT INTO audit_log (event_time, actor, event_type, entity_type, entity_id, scan_id, finding_id, details_json)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
        (utc_now(), actor, event_type, entity_type, entity_id, scan_id, finding_id,
         json.dumps(details or {}, ensure_ascii=False)),
    )
    conn.commit()


def upsert_user(conn: sqlite3.Connection, user: dict[str, Any]) -> int:
    now = utc_now()
    conn.execute(
        """INSERT INTO monitored_users (company_user_id, github_username, email, department, status, approved_by, approved_at, created_at, updated_at)
             VALUES (?, ?, ?, ?, 'active', ?, ?, ?, ?)
             ON CONFLICT(github_username) DO UPDATE SET
                company_user_id=excluded.company_user_id,
                email=excluded.email,
                department=excluded.department,
                status='active',
                approved_by=excluded.approved_by,
                approved_at=excluded.approved_at,
                updated_at=excluded.updated_at""",
        (
            user.get("company_user_id"),
            user.get("github_username"),
            user.get("email"),
            user.get("department"),
            user.get("approved_by"),
            user.get("approved_at"),
            now, now,
        ),
    )
    conn.commit()
    row = conn.execute("SELECT id FROM monitored_users WHERE github_username = ?", (user.get("github_username"),)).fetchone()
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
        (monitored_user_id, repo["full_name"], repo["html_url"], repo.get("default_branch"), now, now),
    )
    conn.commit()
    row = conn.execute(
        "SELECT id FROM repositories WHERE monitored_user_id=? AND repo_full_name=?",
        (monitored_user_id, repo["full_name"]),
    ).fetchone()
    return int(row["id"])


def create_scan(conn: sqlite3.Connection, scan_uuid: str) -> int:
    conn.execute(
        "INSERT INTO scans (scan_uuid, started_at, status) VALUES (?, ?, 'running')",
        (scan_uuid, utc_now()),
    )
    conn.commit()
    row = conn.execute("SELECT id FROM scans WHERE scan_uuid=?", (scan_uuid,)).fetchone()
    return int(row["id"])


def complete_scan(conn: sqlite3.Connection, scan_id: int, *, status: str, totals: dict[str, int], error: str | None = None) -> None:
    conn.execute(
        """UPDATE scans SET completed_at=?, status=?, total_users=?, total_repos=?, total_files=?, total_findings=?, error=?
             WHERE id=?""",
        (utc_now(), status, totals.get("users", 0), totals.get("repos", 0), totals.get("files", 0), totals.get("findings", 0), error, scan_id),
    )
    conn.commit()


def get_previous_file_hash(conn: sqlite3.Connection, repository_id: int, file_path: str) -> str | None:
    row = conn.execute(
        """SELECT file_hash_sha256 FROM file_snapshots
             WHERE repository_id=? AND file_path=?
             ORDER BY id DESC LIMIT 1""",
        (repository_id, file_path),
    ).fetchone()
    return str(row["file_hash_sha256"]) if row else None


def insert_file_snapshot(conn: sqlite3.Connection, *, scan_id: int, repository_id: int, file_path: str,
                         commit_sha: str | None, blob_sha: str | None, file_hash_sha256: str, file_size: int | None,
                         status: str) -> None:
    conn.execute(
        """INSERT INTO file_snapshots (scan_id, repository_id, file_path, commit_sha, blob_sha, file_hash_sha256, file_size, last_seen_at, status)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (scan_id, repository_id, file_path, commit_sha, blob_sha, file_hash_sha256, file_size, utc_now(), status),
    )
    conn.commit()


def upsert_finding(conn: sqlite3.Connection, finding: dict[str, Any]) -> tuple[int, bool]:
    now = utc_now()
    existing = conn.execute(
        "SELECT id, status FROM findings WHERE finding_fingerprint=?",
        (finding["finding_fingerprint"],),
    ).fetchone()
    if existing:
        status = existing["status"]
        if status in ("remediated", "false_positive"):
            status = "reopened"
        conn.execute(
            """UPDATE findings SET scan_id=?, file_hash_sha256=?, evidence_redacted=?, match_count=?, status=?, last_seen_at=?, updated_at=?
                 WHERE id=?""",
            (finding["scan_id"], finding.get("file_hash_sha256"), finding.get("evidence_redacted"),
             finding.get("match_count", 1), status, now, now, existing["id"]),
        )
        conn.commit()
        return int(existing["id"]), False
    conn.execute(
        """INSERT INTO findings (finding_fingerprint, scan_id, repository_id, monitored_user_id, rule_id, rule_name, category, severity,
             file_path, file_url, commit_sha, file_hash_sha256, evidence_redacted, match_count, status, first_seen_at, last_seen_at, created_at, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'new', ?, ?, ?, ?)""",
        (
            finding["finding_fingerprint"], finding["scan_id"], finding["repository_id"], finding["monitored_user_id"],
            finding["rule_id"], finding["rule_name"], finding["category"], finding["severity"],
            finding["file_path"], finding.get("file_url"), finding.get("commit_sha"), finding.get("file_hash_sha256"),
            finding.get("evidence_redacted"), finding.get("match_count", 1), now, now, now, now,
        ),
    )
    conn.commit()
    row = conn.execute("SELECT id FROM findings WHERE finding_fingerprint=?", (finding["finding_fingerprint"],)).fetchone()
    return int(row["id"]), True


def insert_alert(conn: sqlite3.Connection, *, finding_id: int, channel: str, target: str, payload: dict[str, Any], status: str, error: str | None = None) -> None:
    conn.execute(
        """INSERT INTO alerts (finding_id, channel, target, payload_json, status, error, sent_at)
             VALUES (?, ?, ?, ?, ?, ?, ?)""",
        (finding_id, channel, target, json.dumps(payload, ensure_ascii=False), status, error, utc_now() if status == "sent" else None),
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
        (
            alert.get("provider", "manual-import"),
            alert.get("alert_id"),
            alert.get("indicator_type", "unknown"),
            alert.get("indicator_value_redacted", "***"),
            alert.get("confidence"),
            json.dumps(alert.get("raw_metadata", alert), ensure_ascii=False),
        ),
    )
    conn.commit()
    row = conn.execute(
        "SELECT id FROM dark_web_alerts WHERE provider=? AND provider_alert_id=?",
        (alert.get("provider", "manual-import"), alert.get("alert_id")),
    ).fetchone()
    return int(row["id"])


def insert_dark_web_correlation(conn: sqlite3.Connection, *, dark_web_alert_id: int, finding_id: int | None, monitored_user_id: int | None, reason: str) -> None:
    conn.execute(
        """INSERT INTO dark_web_correlations (dark_web_alert_id, finding_id, monitored_user_id, correlation_reason)
             VALUES (?, ?, ?, ?)""",
        (dark_web_alert_id, finding_id, monitored_user_id, reason),
    )
    conn.execute("UPDATE dark_web_alerts SET status='correlated' WHERE id=?", (dark_web_alert_id,))
    conn.commit()