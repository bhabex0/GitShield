"""Generate synthetic demo data for CEO presentation.

Creates a pre-populated SQLite database with realistic-looking findings
that demonstrate the full GitShield workflow.
"""
import json
import sqlite3
import uuid
from datetime import datetime, timezone, timedelta
from pathlib import Path


def utc_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def create_demo_db(db_path: str = "demo/data/ceo_demo.db"):
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        path.unlink()

    conn = sqlite3.connect(str(path))
    conn.row_factory = sqlite3.Row

    # Create schema
    schema = Path(__file__).resolve().parents[1] / "sql" / "schema.sql"
    conn.executescript(schema.read_text(encoding="utf-8"))
    conn.commit()

    now = utc_iso()
    one_hour_ago = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat().replace("+00:00", "Z")
    one_day_ago = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat().replace("+00:00", "Z")

    # 1. Monitored users (approved)
    users = [
        {"company_user_id": "EMP-1001", "github_username": "sarah-dev", "email": "sarah@company.example", "department": "Engineering", "approved_by": "security-manager", "approved_at": "2026-10-15"},
        {"company_user_id": "EMP-1002", "github_username": "mike-ops", "email": "mike@company.example", "department": "DevOps", "approved_by": "security-manager", "approved_at": "2026-09-20"},
        {"company_user_id": "EMP-1003", "github_username": "jen-analytics", "email": "jen@company.example", "department": "Data Analytics", "approved_by": "data-governance-lead", "approved_at": "2026-08-10"},
    ]
    user_ids = {}
    for u in users:
        conn.execute(
            """INSERT INTO monitored_users (company_user_id, github_username, email, department, status, approved_by, approved_at, created_at, updated_at)
                 VALUES (?, ?, ?, ?, 'active', ?, ?, ?, ?)""",
            (u["company_user_id"], u["github_username"], u["email"], u["department"], u["approved_by"], u["approved_at"], now, now),
        )
        row = conn.execute("SELECT id FROM monitored_users WHERE github_username=?", (u["github_username"],)).fetchone()
        user_ids[u["github_username"]] = row["id"]
    conn.commit()

    # 2. Repositories
    repos_data = [
        ("sarah-dev", "sarah-dev/infrastructure-scripts", "https://github.com/sarah-dev/infrastructure-scripts", "main"),
        ("sarah-dev", "sarah-dev/customer-export-tool", "https://github.com/sarah-dev/customer-export-tool", "main"),
        ("mike-ops", "mike-ops/deployment-configs", "https://github.com/mike-ops/deployment-configs", "main"),
        ("jen-analytics", "jen-analytics/customer-segmentation", "https://github.com/jen-analytics/customer-segmentation", "main"),
    ]
    repo_ids = {}
    for owner, full_name, html_url, branch in repos_data:
        uid = user_ids[owner]
        conn.execute(
            """INSERT INTO repositories (monitored_user_id, repo_full_name, html_url, default_branch, visibility, last_scanned_at, created_at, updated_at)
                 VALUES (?, ?, ?, ?, 'public', ?, ?, ?)""",
            (uid, full_name, html_url, branch, now, now, now),
        )
        row = conn.execute("SELECT id FROM repositories WHERE repo_full_name=?", (full_name,)).fetchone()
        repo_ids[full_name] = row["id"]
    conn.commit()

    # 3. Scan record
    scan_id = conn.execute(
        "INSERT INTO scans (scan_uuid, started_at, completed_at, status, total_users, total_repos, total_files, total_findings) VALUES (?, ?, ?, 'completed', 3, 4, 47, 6)",
        (str(uuid.uuid4()), one_hour_ago, now),
    ).fetchone()["id"] if False else None
    # Use explicit insert
    conn.execute(
        "INSERT INTO scans (scan_uuid, started_at, completed_at, status, total_users, total_repos, total_files, total_findings) VALUES (?, ?, ?, 'completed', 3, 4, 47, 6)",
        (str(uuid.uuid4()), one_hour_ago, now),
    )
    scan_row = conn.execute("SELECT id FROM scans ORDER BY id DESC LIMIT 1").fetchone()
    scan_id = scan_row["id"]
    conn.commit()

    # 4. Findings (realistic leak scenarios)
    findings = [
        {
            "company_user_id": "EMP-1001",
            "github_username": "sarah-dev",
            "repo": "sarah-dev/infrastructure-scripts",
            "file_path": "config/prod.env",
            "rule_id": "SEC-001",
            "rule_name": "AWS Access Key",
            "category": "secret",
            "severity": "critical",
            "evidence": "AKIAIOSFODNN7EXAMPLE",
            "hash": "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2",
            "status": "new",
        },
        {
            "company_user_id": "EMP-1001",
            "github_username": "sarah-dev",
            "repo": "sarah-dev/customer-export-tool",
            "file_path": "scripts/export_customers.py",
            "rule_id": "CUS-001",
            "rule_name": "Customer ID Pattern",
            "category": "customer_data",
            "severity": "high",
            "evidence": "CUST-99283746",
            "hash": "b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3",
            "status": "new",
        },
        {
            "company_user_id": "EMP-1002",
            "github_username": "mike-ops",
            "repo": "mike-ops/deployment-configs",
            "file_path": "k8s/secrets.yaml",
            "rule_id": "SEC-003",
            "rule_name": "GitHub Token",
            "category": "secret",
            "severity": "high",
            "evidence": "ghp_" + "16Kuejs7v8y9B5j4h2m3n5p7q8r9s0t1u2v3w",
            "hash": "c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4",
            "status": "triaged",
        },
        {
            "company_user_id": "EMP-1003",
            "github_username": "jen-analytics",
            "repo": "jen-analytics/customer-segmentation",
            "file_path": "notebooks/analysis.ipynb",
            "rule_id": "CUS-002",
            "rule_name": "Email Address",
            "category": "pii",
            "severity": "medium",
            "evidence": "customer-list@company.example",
            "hash": "d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5",
            "status": "notified",
        },
        {
            "company_user_id": "EMP-1002",
            "github_username": "mike-ops",
            "repo": "mike-ops/deployment-configs",
            "file_path": "docker/db-backup.env",
            "rule_id": "SEC-002",
            "rule_name": "Generic Private Key",
            "category": "secret",
            "severity": "critical",
            "evidence": "-----BEGIN RSA PRIVATE KEY-----",
            "hash": "e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7",
            "status": "new",
        },
        {
            "company_user_id": "EMP-1003",
            "github_username": "jen-analytics",
            "repo": "jen-analytics/customer-segmentation",
            "file_path": "data/sample_customers.csv",
            "rule_id": "COMP-001",
            "rule_name": "Internal Domain",
            "category": "company_confidential",
            "severity": "medium",
            "evidence": "api.internal.company.example",
            "hash": "f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8",
            "status": "false_positive",
        },
    ]

    for f in findings:
        uid = user_ids[f["github_username"]]
        rid = repo_ids[f["repo"]]
        fp = str(uuid.uuid4())[:16]
        conn.execute(
            """INSERT INTO findings (finding_fingerprint, scan_id, repository_id, monitored_user_id, rule_id, rule_name, category, severity,
                 file_path, file_url, commit_sha, file_hash_sha256, evidence_redacted, match_count, status, first_seen_at, last_seen_at, created_at, updated_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?)""",
            (
                fp, scan_id, rid, uid, f["rule_id"], f["rule_name"], f["category"], f["severity"],
                f["file_path"], f"https://github.com/{f['repo']}/blob/main/{f['file_path']}",
                "abc123def456", f["hash"], f["evidence"][:4] + "****" + f["evidence"][-4:],
                f["status"], one_hour_ago, one_hour_ago, now, now,
            ),
        )
    conn.commit()

    # 4b. Alerts for new/high findings
    alert_findings = conn.execute(
        """SELECT f.id, f.finding_fingerprint, f.severity FROM findings f
             WHERE f.severity IN ('critical', 'high') AND f.status != 'false_positive'"""
    ).fetchall()
    for af in alert_findings:
        conn.execute(
            """INSERT INTO alerts (finding_id, channel, target, payload_json, status, sent_at, created_at)
                 VALUES (?, 'email', 'irm-team@company.example', ?, 'sent', ?, ?)""",
            (af["id"], json.dumps({"finding_id": af["finding_fingerprint"], "severity": af["severity"]}), now, now),
        )
    conn.commit()

    # 4c. Audit log entries
    audit_events = [
        ("system", "scan_started", "scan", str(scan_id), {"users": 3, "repos": 4}),
        ("system", "finding_created", "finding", "1", {"rule_id": "SEC-001", "severity": "critical", "repo": "sarah-dev/infrastructure-scripts"}),
        ("system", "finding_created", "finding", "2", {"rule_id": "CUS-001", "severity": "high", "repo": "sarah-dev/customer-export-tool"}),
        ("system", "finding_created", "finding", "3", {"rule_id": "SEC-003", "severity": "high", "repo": "mike-ops/deployment-configs"}),
        ("system", "alert_sent", "alert", "1", {"channel": "email", "target": "irm-team@company.example"}),
        ("system", "alert_sent", "alert", "2", {"channel": "email", "target": "irm-team@company.example"}),
        ("analyst", "finding_status_changed", "finding", "3", {"new_status": "triaged", "analyst": "irm-analyst"}),
        ("analyst", "finding_status_changed", "finding", "4", {"new_status": "notified", "analyst": "irm-analyst"}),
        ("analyst", "finding_status_changed", "finding", "6", {"new_status": "false_positive", "analyst": "data-governance-lead"}),
    ]
    for actor, event_type, entity_type, entity_id, details in audit_events:
        conn.execute(
            """INSERT INTO audit_log (event_time, actor, event_type, entity_type, entity_id, details_json)
                 VALUES (?, ?, ?, ?, ?, ?)""",
            (now, actor, event_type, entity_type, entity_id, json.dumps(details)),
        )
    conn.commit()

    # 5. Dark web alerts (simulated approved-provider import)
    dw_alerts = [
        {"provider": "ZeroFox", "alert_id": "ZF-2026-00123", "indicator_type": "file_hash", "indicator_value_redacted": "hash:****a1b2", "confidence": "high", "raw_metadata": {"source": "dark_web_marketplace", "file_hash_sha256": findings[0]["hash"]}},
        {"provider": "SpyCloud", "alert_id": "SC-2026-00456", "indicator_type": "credential", "indicator_value_redacted": "****", "confidence": "high", "raw_metadata": {"source": "infostealer_log", "file_hash_sha256": findings[4]["hash"]}},
    ]
    for dw in dw_alerts:
        conn.execute(
            """INSERT INTO dark_web_alerts (provider, provider_alert_id, indicator_type, indicator_value_redacted, confidence, raw_metadata_json, status)
                 VALUES (?, ?, ?, ?, ?, ?, 'correlated')""",
            (dw["provider"], dw["alert_id"], dw["indicator_type"], dw["indicator_value_redacted"], dw["confidence"], json.dumps(dw["raw_metadata"])),
        )
        dw_row = conn.execute("SELECT id FROM dark_web_alerts WHERE provider_alert_id=?", (dw["alert_id"],)).fetchone()
        # Correlate with finding 1 (AWS key) and finding 5 (private key)
        finding_id = 1 if dw["provider"] == "ZeroFox" else 5
        conn.execute(
            """INSERT INTO dark_web_correlations (dark_web_alert_id, finding_id, monitored_user_id, correlation_reason)
                 VALUES (?, ?, ?, 'file_hash_match')""",
            (dw_row["id"], finding_id, user_ids["sarah-dev"] if dw["provider"] == "ZeroFox" else user_ids["mike-ops"]),
        )
    conn.commit()

    conn.close()
    print(f"Demo database created: {path}")
    print(f"Findings: 6 (1 critical, 2 high, 2 medium, 1 false_positive)")
    print(f"Dark web correlations: 2")
    print(f"Audit events: {len(audit_events)}")


if __name__ == "__main__":
    create_demo_db()