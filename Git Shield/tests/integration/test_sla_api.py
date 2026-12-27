import sqlite3
from pathlib import Path

from fastapi import FastAPI
from fastapi.testclient import TestClient

from src.dashboard.operations import register_operations


def insert_finding(conn, finding_id, fingerprint, severity, status, exposure, detected, remediated):
    conn.execute(
        """INSERT INTO findings
           (id, finding_fingerprint, scan_id, repository_id, monitored_user_id,
            rule_id, rule_name, category, severity, file_path, status,
            exposure_at, detected_at, first_seen_at, last_seen_at,
            remediated_at, updated_at)
           VALUES (?, ?, 1, 1, 1, 'SEC-TEST', 'Test secret', 'secret', ?, 'test.env', ?,
                   ?, ?, ?, ?, ?, '2030-01-01T00:00:00Z')""",
        (finding_id, fingerprint, severity, status, exposure, detected, detected, detected, remediated),
    )


def test_sla_report_uses_persistent_timestamps_and_counts_open_and_late(tmp_path, monkeypatch):
    monkeypatch.setenv("DEMO_MODE", "true")
    db_path = tmp_path / "sla.db"
    conn = sqlite3.connect(db_path)
    conn.executescript((Path(__file__).parents[2] / "sql" / "schema.sql").read_text(encoding="utf-8"))
    conn.execute(
        """INSERT INTO monitored_users
           (id, company_user_id, github_username, status, approved_by, approved_at)
           VALUES (1, 'EMP-1', 'approved-user', 'active', 'manager', '2026-01-01')"""
    )
    conn.execute(
        """INSERT INTO repositories (id, monitored_user_id, repo_full_name, html_url)
           VALUES (1, 1, 'approved-user/repo', 'https://github.com/approved-user/repo')"""
    )
    conn.execute(
        """INSERT INTO scans (id, scan_uuid, started_at, status)
           VALUES (1, 'sla-test', '2026-01-01T00:00:00Z', 'completed')"""
    )
    insert_finding(
        conn, 1, "late-critical", "critical", "remediated",
        "2020-01-01T00:00:00Z", "2020-01-01T00:10:00Z", "2020-01-01T00:20:00Z",
    )
    insert_finding(
        conn, 2, "open-high", "high", "triaged",
        "2020-01-01T00:00:00Z", "2020-01-01T00:05:00Z", None,
    )
    conn.commit()
    conn.close()

    def db_connection():
        connection = sqlite3.connect(db_path)
        connection.row_factory = sqlite3.Row
        return connection

    app = FastAPI()
    register_operations(app, db_connection)
    with TestClient(app) as client:
        response = client.get("/api/sla/report")

    assert response.status_code == 200, response.text
    report = response.json()
    assert report["thresholds_hours"]["critical"] == 0.25
    assert report["thresholds_hours"]["high"] == 1.0
    assert report["average_mttd_hours"] == 0.125
    assert report["average_mttr_hours"] == 0.3333
    assert report["findings_breached_sla"] == 2
    assert report["open_findings_breached_sla"] == 1
    assert report["late_remediated_findings"] == 1
    assert report["breaches_by_severity"] == {
        "critical": 1, "high": 1, "medium": 0, "low": 0,
    }
