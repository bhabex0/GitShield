"""Tests for the evidence-first audit path.

Covers the guarantee that every sensitive dashboard action is written twice:

* ``audit_log``       - the operational trail
* ``evidence_ledger`` - the hash-chained, tamper-evident trail

and the evidence tuple carried by every finding (hash, URL, rule, timestamps).
"""

from __future__ import annotations

import sqlite3

import pytest

from dashboard.audit import write_audit
from scanner.db import upsert_finding
from scanner.detector import detect_text
from scanner.entropy import detect_high_entropy_strings
from scanner.evidence_ledger import EvidenceLedger
from scanner.rules import builtin_rules


@pytest.fixture()
def audit_conn(tmp_path):
    conn = sqlite3.connect(str(tmp_path / "audit.db"))
    conn.row_factory = sqlite3.Row
    conn.execute(
        """CREATE TABLE audit_log (
               id INTEGER PRIMARY KEY AUTOINCREMENT,
               event_time TEXT NOT NULL,
               actor TEXT NOT NULL,
               event_type TEXT NOT NULL,
               entity_type TEXT,
               entity_id TEXT,
               details_json TEXT
           )""")
    conn.commit()
    yield conn
    conn.close()


# ---------------------------------------------------------------------------
# shared audit writer
# ---------------------------------------------------------------------------

def test_write_audit_records_the_action_in_the_audit_log(audit_conn):
    write_audit(audit_conn, "admin", "thing_changed", "thing", "42", {"x": 1})
    row = audit_conn.execute(
        "SELECT actor, event_type, entity_type, entity_id, details_json "
        "FROM audit_log").fetchone()
    assert row["actor"] == "admin"
    assert row["event_type"] == "thing_changed"
    assert row["entity_type"] == "thing"
    assert row["entity_id"] == "42"
    assert '"x": 1' in row["details_json"]


def test_write_audit_also_appends_to_the_hash_chained_ledger(audit_conn):
    write_audit(audit_conn, "admin", "first_action", "thing", "1", {})
    write_audit(audit_conn, "admin", "second_action", "thing", "2", {})
    rows = audit_conn.execute(
        "SELECT event_type, prev_hash, entry_hash FROM evidence_ledger ORDER BY id").fetchall()
    assert len(rows) == 2
    assert rows[0]["prev_hash"] == ""
    assert rows[1]["prev_hash"] == rows[0]["entry_hash"]
    assert [r["event_type"] for r in rows] == ["first_action", "second_action"]


def test_the_live_ledger_verifies_after_audit_writes(audit_conn):
    for i in range(5):
        write_audit(audit_conn, "analyst", f"action_{i}", "thing", str(i), {"i": i})
    result = EvidenceLedger(audit_conn).verify_chain()
    assert result["valid"] is True
    assert result["entries"] == 5


def test_tampering_with_a_ledger_row_is_detected(audit_conn):
    write_audit(audit_conn, "analyst", "action_0", "thing", "0", {"i": 0})
    write_audit(audit_conn, "analyst", "action_1", "thing", "1", {"i": 1})
    audit_conn.execute("UPDATE evidence_ledger SET payload_json='{\"i\":999}' WHERE id=2")
    audit_conn.commit()
    result = EvidenceLedger(audit_conn).verify_chain()
    assert result["valid"] is False
    assert result["broken_at"] == 2


def test_audit_write_never_breaks_when_the_ledger_is_unavailable(audit_conn, monkeypatch):
    import dashboard.audit as audit_module

    class BrokenLedger:
        def __init__(self, conn):
            raise RuntimeError("ledger unavailable")

    monkeypatch.setattr(
        "scanner.evidence_ledger.EvidenceLedger", BrokenLedger, raising=True)
    write_audit(audit_conn, "admin", "still_recorded", "thing", "9", {})
    row = audit_conn.execute(
        "SELECT event_type FROM audit_log WHERE event_type='still_recorded'").fetchone()
    assert row is not None


# ---------------------------------------------------------------------------
# evidence tuple on findings
# ---------------------------------------------------------------------------

def test_upsert_finding_sets_the_detection_timestamp(tmp_path):
    conn = sqlite3.connect(str(tmp_path / "findings.db"))
    conn.row_factory = sqlite3.Row
    conn.execute(
        """CREATE TABLE findings (
               id INTEGER PRIMARY KEY AUTOINCREMENT,
               finding_fingerprint TEXT, scan_id INTEGER, repository_id INTEGER,
               monitored_user_id INTEGER, rule_id TEXT, rule_name TEXT, category TEXT,
               severity TEXT, file_path TEXT, file_url TEXT, commit_sha TEXT,
               file_hash_sha256 TEXT, evidence_redacted TEXT, match_count INTEGER,
               status TEXT, first_seen_at TEXT, last_seen_at TEXT, created_at TEXT,
               updated_at TEXT, detected_at TEXT
           )""")
    conn.commit()
    finding = {
        "finding_fingerprint": "fp-1", "scan_id": 1, "repository_id": 1,
        "monitored_user_id": 1, "rule_id": "SEC-001", "rule_name": "AWS Access Key",
        "category": "secret", "severity": "critical", "file_path": "config/prod.env",
        "file_url": "https://example.test/repo/blob/main/config/prod.env",
        "commit_sha": "abc123", "file_hash_sha256": "d" * 64,
        "evidence_redacted": "AKIA****MPLE", "match_count": 1,
    }
    finding_id, is_new = upsert_finding(conn, finding)
    assert is_new is True
    row = conn.execute(
        "SELECT detected_at, first_seen_at, file_url, file_hash_sha256, commit_sha "
        "FROM findings WHERE id=?", (finding_id,)).fetchone()
    assert row["detected_at"]
    assert row["detected_at"] == row["first_seen_at"]
    assert row["file_url"].endswith("config/prod.env")
    assert row["file_hash_sha256"] == "d" * 64
    assert row["commit_sha"] == "abc123"

    # a re-scan must not move the original detection timestamp
    upsert_finding(conn, dict(finding))
    row2 = conn.execute(
        "SELECT detected_at FROM findings WHERE id=?", (finding_id,)).fetchone()
    assert row2["detected_at"] == row["detected_at"]
    conn.close()


def test_regex_findings_carry_the_file_path():
    findings = detect_text("AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n",
                            "config/prod.env", builtin_rules(), [])
    assert findings
    assert findings[0]["file_path"] == "config/prod.env"


def test_entropy_findings_carry_the_file_path():
    import base64

    token = base64.b64encode(b"Zx9!kQ2mXv7Lp4Rt8Wn3Yb6Hd1Fs5Gj0Ce2Ai7Uk9Ml").decode()
    findings = detect_high_entropy_strings(f"api_secret = {token}\n", "config/creds.env")
    assert findings
    assert findings[0]["file_path"] == "config/creds.env"


def test_findings_still_expose_the_full_evidence_tuple():
    findings = detect_text("AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n",
                            "config/prod.env", builtin_rules(), [])
    finding = findings[0]
    for key in ("rule_id", "rule_name", "category", "severity", "file_path",
                "evidence_redacted", "evidence_sha256", "match_count"):
        assert finding.get(key) not in (None, "")
    assert len(finding["evidence_sha256"]) == 64
    assert "AKIAIOSFODNN7EXAMPLE" not in json_dump(finding)


def json_dump(value) -> str:
    import json

    return json.dumps(value)
