import os
import tempfile

from src.scanner.db import (
    connect,
    create_scan,
    complete_scan,
    init_db,
    upsert_user,
    upsert_repo,
    upsert_finding,
    list_findings,
    log_event,
    insert_alert,
    upsert_dark_web_alert,
    insert_dark_web_correlation,
    utc_now,
)
from src.scanner.hasher import sha256_text, finding_fingerprint


def _temp_db_path():
    fd, path = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    return f"sqlite:///{path}"


def test_full_db_flow():
    db_url = _temp_db_path()
    conn = connect(db_url)
    try:
        init_db(conn, "sql/schema.sql")

        user_id = upsert_user(conn, {
            "company_user_id": "EMP-T1",
            "github_username": "testuser",
            "email": "t@company.example",
            "department": "Engineering",
            "approved_by": "sec",
            "approved_at": utc_now(),
        })
        assert user_id > 0

        repo_id = upsert_repo(conn, user_id, {
            "full_name": "testuser/repo1",
            "html_url": "https://github.com/testuser/repo1",
            "default_branch": "main",
        })
        assert repo_id > 0

        scan_id = create_scan(conn, "scan-demo-1")

        file_hash = sha256_text("test content")
        fp = finding_fingerprint({
            "rule_id": "R1", "repo": "testuser/repo1", "file_path": "a.py",
            "category": "secret", "evidence": "***",
        })
        finding_id, is_new = upsert_finding(conn, {
            "finding_fingerprint": fp,
            "scan_id": scan_id,
            "repository_id": repo_id,
            "monitored_user_id": user_id,
            "rule_id": "R1",
            "rule_name": "Test Rule",
            "category": "secret",
            "severity": "high",
            "file_path": "a.py",
            "file_url": "https://github.com/testuser/repo1/blob/main/a.py",
            "commit_sha": "abc",
            "file_hash_sha256": file_hash,
            "evidence_redacted": "***",
            "match_count": 1,
        })
        assert is_new is True
        assert finding_id > 0

        # Re-upsert same fingerprint -> should update, not create new
        finding_id2, is_new2 = upsert_finding(conn, {
            "finding_fingerprint": fp,
            "scan_id": scan_id,
            "repository_id": repo_id,
            "monitored_user_id": user_id,
            "rule_id": "R1",
            "rule_name": "Test Rule",
            "category": "secret",
            "severity": "high",
            "file_path": "a.py",
            "file_url": "https://github.com/testuser/repo1/blob/main/a.py",
            "commit_sha": "abc",
            "file_hash_sha256": file_hash,
            "evidence_redacted": "***",
            "match_count": 2,
        })
        assert is_new2 is False
        assert finding_id2 == finding_id

        # List findings
        rows = list_findings(conn)
        assert len(rows) == 1
        assert rows[0]["company_user_id"] == "EMP-T1"
        assert rows[0]["github_username"] == "testuser"
        assert rows[0]["repo_full_name"] == "testuser/repo1"

        # Alert
        insert_alert(conn, finding_id=finding_id, channel="email", target="irm@company.example", payload={"x": 1}, status="sent")

        # Audit log
        log_event(conn, actor="system", event_type="finding_created", entity_type="finding", entity_id=str(finding_id), scan_id=scan_id, finding_id=finding_id, details={})

        # Dark web alert + correlation
        dw_id = upsert_dark_web_alert(conn, {
            "provider": "test-provider", "alert_id": "DW-1", "indicator_type": "file_hash",
            "indicator_value_redacted": "hash:demo", "confidence": "high",
            "raw_metadata": {"file_hash_sha256": file_hash},
        })
        assert dw_id > 0
        insert_dark_web_correlation(conn, dark_web_alert_id=dw_id, finding_id=finding_id, monitored_user_id=user_id, reason="file_hash_match")

        complete_scan(conn, scan_id, status="completed", totals={"users": 1, "repos": 1, "files": 1, "findings": 1})

        # Verify counts
        scans = conn.execute("SELECT COUNT(*) c FROM scans").fetchone()["c"]
        findings = conn.execute("SELECT COUNT(*) c FROM findings").fetchone()["c"]
        alerts = conn.execute("SELECT COUNT(*) c FROM alerts").fetchone()["c"]
        audit = conn.execute("SELECT COUNT(*) c FROM audit_log").fetchone()["c"]
        dw = conn.execute("SELECT COUNT(*) c FROM dark_web_alerts").fetchone()["c"]
        dwc = conn.execute("SELECT COUNT(*) c FROM dark_web_correlations").fetchone()["c"]
        assert scans == 1
        assert findings == 1
        assert alerts == 1
        assert audit == 1  # finding_created (alert audit logged at service layer in main.py)
        assert dw == 1
        assert dwc == 1
    finally:
        conn.close()