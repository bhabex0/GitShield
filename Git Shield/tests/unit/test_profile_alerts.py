"""Phase-2 alert wiring tests for monitoring profiles (2026-12-30).

Covers the confirmed-discovery alert path WITHOUT any network or SMTP:
  * severity mapping (hash-verified = critical, else confidence band)
  * finding-shaped alert payload (the shared Notifier's contract)
  * delivery logging + alert-once dedupe (re-triage/re-run never double-alerts)
  * honest skipped_disabled when alerting is not configured (and a later
    enabled notifier can still alert - a disabled attempt never blocks it)
  * failed channel results are logged and remain retryable
  * pending_auto_alerts selects ONLY untriaged hash-verified high-confidence
    discoveries that were never alerted
  * the auto_alert_verified column: default 1, and the guarded additive
    migration works on a legacy table that predates the column
"""
import sqlite3
from pathlib import Path

import pytest

from src.scanner.profile_discovery import (
    _upsert_discovery,
    already_alerted,
    discovery_to_alert_payload,
    ensure_profile_tables,
    pending_auto_alerts,
    send_discovery_alert,
    severity_for_discovery,
)

_counter = {"n": 0}


@pytest.fixture
def conn():
    c = sqlite3.connect(":memory:")
    c.row_factory = sqlite3.Row
    schema = Path(__file__).resolve().parents[2] / "sql" / "schema.sql"
    c.executescript(schema.read_text(encoding="utf-8"))
    ensure_profile_tables(c)
    yield c
    c.close()


class FakeNotifier:
    """Duck-typed Notifier double: records sends, returns canned results."""

    def __init__(self, enabled=True, results=None):
        self._enabled = enabled
        self._results = results if results is not None else [
            {"channel": "email", "target": "soc@acme.example",
             "status": "sent", "error": None}]
        self.sent = []

    def is_enabled(self):
        return self._enabled

    def send(self, payload):
        self.sent.append(payload)
        return list(self._results)


def _setup(c):
    c.execute(
        """INSERT INTO monitoring_profiles
               (profile_key, client_name, status, created_at, updated_at)
           VALUES ('acme','Acme Corp','active','2026-01-01T00:00:00Z',
                   '2026-01-01T00:00:00Z')""")
    c.commit()
    pid = int(c.execute(
        "SELECT id FROM monitoring_profiles WHERE profile_key='acme'"
    ).fetchone()["id"])
    prof = dict(c.execute(
        "SELECT * FROM monitoring_profiles WHERE id=?", (pid,)).fetchone())
    return pid, prof


def _add_discovery(c, pid, status="new", **over):
    _counter["n"] += 1
    n = _counter["n"]
    rec = {
        "profile_id": pid,
        "discovery_fingerprint": f"fp-alert-test-{n}",
        "id_type": "file_hash",
        "matched_identifier": "a" * 64,
        "source_repo": "evil/repo",
        "source_commit": None,
        "source_file": "dump.sql",
        "source_url": "https://github.com/evil/repo/blob/main/dump.sql",
        "author_email": None,
        "author_login": "evil",
        "evidence_redacted": "dump****.sql",
        "evidence_sha256": "b" * 64,
        "confidence": 0.97,
        "confidence_band": "high",
        "verification_method": "hash_verified",
        "matched_roster_user_id": None,
        "notes": None,
    }
    rec.update(over)
    _id, _ = _upsert_discovery(c, rec)
    if status != "new":
        c.execute("UPDATE profile_discoveries SET status=? WHERE id=?",
                  (status, _id))
        c.commit()
    return dict(c.execute(
        "SELECT * FROM profile_discoveries WHERE id=?", (_id,)).fetchone())


# --------------------------------------------------------------------------
# Pure mappings
# --------------------------------------------------------------------------

def test_severity_mapping():
    assert severity_for_discovery(
        {"verification_method": "hash_verified", "confidence_band": "medium"}
    ) == "critical"
    assert severity_for_discovery(
        {"verification_method": "search_candidate", "confidence_band": "high"}
    ) == "high"
    assert severity_for_discovery({"confidence_band": "medium"}) == "medium"
    assert severity_for_discovery({"confidence_band": "low"}) == "low"
    assert severity_for_discovery({}) == "medium"


def test_payload_shape(conn):
    pid, prof = _setup(conn)
    d = _add_discovery(conn, pid)
    payload = discovery_to_alert_payload(prof, d, "u-101")
    for key in ("rule_name", "category", "severity", "github_user",
                "repository", "file_path", "file_url", "evidence_redacted",
                "recommended_action", "company_user_id"):
        assert key in payload, f"missing notifier contract key {key}"
    assert payload["severity"] == "critical"       # hash_verified
    assert payload["category"] == "monitoring_profile"
    assert payload["profile_key"] == "acme"
    assert payload["company_user_id"] == "u-101"
    assert payload["repository"] == "evil/repo"
    assert payload["discovery_id"] == d["id"]


# --------------------------------------------------------------------------
# Send + log + dedupe
# --------------------------------------------------------------------------

def test_send_alert_logs_delivery_and_dedupes(conn):
    pid, prof = _setup(conn)
    d = _add_discovery(conn, pid)
    nf = FakeNotifier()
    results = send_discovery_alert(conn, prof, d, nf)
    assert len(nf.sent) == 1
    assert results[0]["status"] == "sent"
    assert already_alerted(conn, d["id"])
    rows = conn.execute(
        "SELECT * FROM profile_discovery_alerts WHERE discovery_id=?",
        (d["id"],)).fetchall()
    assert len(rows) == 1
    assert rows[0]["status"] == "sent"
    assert rows[0]["sent_at"]
    assert rows[0]["channel"] == "email"
    # a re-triage / re-run must NOT alert twice
    again = send_discovery_alert(conn, prof, d, nf)
    assert len(nf.sent) == 1
    assert again[0]["status"] == "skipped_already_alerted"


def test_disabled_alerting_is_honest_and_retryable(conn):
    pid, prof = _setup(conn)
    d = _add_discovery(conn, pid)
    nf_off = FakeNotifier(enabled=False)
    results = send_discovery_alert(conn, prof, d, nf_off)
    assert nf_off.sent == []
    assert results[0]["status"] == "skipped_disabled"
    row = conn.execute(
        "SELECT status, sent_at FROM profile_discovery_alerts "
        "WHERE discovery_id=?", (d["id"],)).fetchone()
    assert row["status"] == "skipped_disabled"
    assert row["sent_at"] is None
    # notifier=None behaves the same
    assert send_discovery_alert(conn, prof, d, None)[0]["status"] == \
        "skipped_disabled"
    # a disabled attempt never blocks a later real alert
    nf_on = FakeNotifier()
    assert send_discovery_alert(conn, prof, d, nf_on)[0]["status"] == "sent"
    assert len(nf_on.sent) == 1


def test_failed_channel_logged_and_retryable(conn):
    pid, prof = _setup(conn)
    d = _add_discovery(conn, pid)
    nf = FakeNotifier(results=[
        {"channel": "email", "target": "soc@acme.example",
         "status": "failed", "error": "SMTP connection refused"}])
    results = send_discovery_alert(conn, prof, d, nf)
    assert results[0]["status"] == "failed"
    assert not already_alerted(conn, d["id"])  # failed != sent
    row = conn.execute(
        "SELECT status, sent_at, error FROM profile_discovery_alerts "
        "WHERE discovery_id=?", (d["id"],)).fetchone()
    assert row["status"] == "failed"
    assert row["sent_at"] is None
    assert "SMTP" in (row["error"] or "")
    # retry with a working notifier succeeds
    nf2 = FakeNotifier()
    assert send_discovery_alert(conn, prof, d, nf2)[0]["status"] == "sent"


# --------------------------------------------------------------------------
# Auto-alert selection
# --------------------------------------------------------------------------

def test_pending_auto_alerts_selection(conn):
    pid, prof = _setup(conn)
    d_hash = _add_discovery(conn, pid)  # hash_verified + high + new
    _add_discovery(conn, pid, verification_method="search_candidate")
    _add_discovery(conn, pid, confidence_band="medium")
    _add_discovery(conn, pid, status="confirmed")  # already triaged
    pending = pending_auto_alerts(conn, pid)
    assert [p["id"] for p in pending] == [d_hash["id"]]
    # once alerted, it drops out of the pending set
    send_discovery_alert(conn, prof, d_hash, FakeNotifier())
    assert pending_auto_alerts(conn, pid) == []


def test_alert_table_created_by_ensure(conn):
    rows = conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' "
        "AND name='profile_discovery_alerts'").fetchall()
    assert len(rows) == 1


def test_legacy_table_gets_auto_alert_column():
    """A deployment that created monitoring_profiles BEFORE the phase-2
    column existed must gain it additively (no data loss, no crash)."""
    c = sqlite3.connect(":memory:")
    c.row_factory = sqlite3.Row
    c.execute("""CREATE TABLE monitoring_profiles (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        profile_key TEXT NOT NULL UNIQUE,
        client_name TEXT NOT NULL,
        description TEXT,
        status TEXT NOT NULL DEFAULT 'active',
        created_by TEXT, approved_by TEXT, approved_at TEXT,
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)""")
    c.execute("INSERT INTO monitoring_profiles (profile_key, client_name) "
              "VALUES ('legacy','Legacy Corp')")
    c.commit()
    ensure_profile_tables(c)
    cols = [r[1] for r in
            c.execute("PRAGMA table_info(monitoring_profiles)").fetchall()]
    assert "auto_alert_verified" in cols
    row = c.execute("SELECT auto_alert_verified FROM monitoring_profiles "
                    "WHERE profile_key='legacy'").fetchone()
    assert row["auto_alert_verified"] == 1  # default on, additive
    c.close()
