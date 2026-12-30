"""Email daily-quota guard tests (2026-12-30, Gmail ~500/day protection).

Hermetic: temp DATA_DIR, no real SMTP (a FakeSMTP double stands in for the
success path; unconfigured paths must fail honestly). Covers the counter,
the hard-limit queueing (non-critical only), the critical bypass, the UTC
rollover digest flush (success AND failure-keeps-queue), and the snapshot.
"""
import json
import smtplib
from datetime import datetime, timezone

import pytest

from src.scanner import notifier as nt


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)  # DATA_DIR default ./data -> tmp_path/data
    (tmp_path / "data").mkdir()
    for var in ("SMTP_HOST", "SMTP_PORT", "SMTP_USER", "SMTP_PASSWORD",
                "SMTP_FROM", "IRM_EMAIL_TO", "ALERT_EMAILS", "EMAIL_ENABLED",
                "EMAIL_DAILY_SOFT_LIMIT", "EMAIL_DAILY_HARD_LIMIT"):
        monkeypatch.delenv(var, raising=False)
    return tmp_path


def _today():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")


def _state_file(tmp_path):
    return tmp_path / "data" / "email_usage.json"


def _write_state(tmp_path, date, sent, queue=None):
    _state_file(tmp_path).write_text(json.dumps(
        {"date": date, "sent": sent, "digest_queue": queue or []}),
        encoding="utf-8")


def _read_state(tmp_path):
    return json.loads(_state_file(tmp_path).read_text(encoding="utf-8"))


class FakeSMTP:
    """smtplib.SMTP double: records messages, never touches the network."""
    sent = []

    def __init__(self, host, port, timeout=None, **kw):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def starttls(self):
        pass

    def login(self, u, p):
        pass

    def send_message(self, msg):
        FakeSMTP.sent.append(msg)


def _smtp_env(monkeypatch):
    monkeypatch.setenv("SMTP_HOST", "smtp.test.local")
    monkeypatch.setenv("SMTP_PORT", "587")
    monkeypatch.setenv("IRM_EMAIL_TO", "soc@test.local")
    FakeSMTP.sent = []
    monkeypatch.setattr(smtplib, "SMTP", FakeSMTP)


def _payload(sev="medium"):
    return {"severity": sev, "rule_name": "Test rule", "category": "secret",
            "github_user": "u1", "repository": "o/r", "file_path": "f.py",
            "evidence_redacted": "test****t"}


# --------------------------------------------------------------------------

def test_under_limit_unconfigured_fails_honestly(env):
    """No SMTP configured and under the limit: honest 'failed', and NO state
    is invented (the counter stays absent/zero)."""
    n = nt.Notifier({})
    r = n._send_email(_payload())
    assert r["status"] == "failed"
    assert "not configured" in r["error"]
    assert not _state_file(env).exists()


def test_over_hard_limit_queues_non_critical(env, monkeypatch):
    monkeypatch.setenv("EMAIL_DAILY_SOFT_LIMIT", "4")
    monkeypatch.setenv("EMAIL_DAILY_HARD_LIMIT", "5")
    _write_state(env, _today(), 5)
    n = nt.Notifier({})
    r = n._send_email(_payload("medium"))
    assert r["status"] == "queued_digest"
    st = _read_state(env)
    assert st["sent"] == 5  # counter untouched by a queued alert
    assert len(st["digest_queue"]) == 1
    assert st["digest_queue"][0]["rule_name"] == "Test rule"
    assert st["digest_queue"][0]["severity"] == "medium"


def test_critical_bypasses_hard_limit(env, monkeypatch):
    """Critical alerts are NEVER queued - they attempt delivery even at the
    hard limit (here: honestly fail, SMTP unconfigured)."""
    monkeypatch.setenv("EMAIL_DAILY_HARD_LIMIT", "5")
    _write_state(env, _today(), 5)
    n = nt.Notifier({})
    r = n._send_email(_payload("critical"))
    assert r["status"] == "failed"
    assert "not configured" in r["error"]
    assert _read_state(env)["digest_queue"] == []


def test_success_increments_counter(env, monkeypatch):
    _smtp_env(monkeypatch)
    n = nt.Notifier({})
    r = n._send_email(_payload())
    assert r["status"] == "sent"
    assert _read_state(env)["sent"] == 1
    assert len(FakeSMTP.sent) == 1


def test_rollover_flushes_digest(env, monkeypatch):
    """New UTC day + a stale queue: the counter resets and yesterday's queued
    alerts go out as ONE digest email, then today's alert sends normally."""
    _smtp_env(monkeypatch)
    _write_state(env, "2026-12-29", 999, [{
        "severity": "medium", "rule_name": "Old queued", "repository": "o/r",
        "github_user": "u", "file_path": "f", "queued_at": "2026-12-29T00:00:00Z"}])
    n = nt.Notifier({})
    r = n._send_email(_payload())
    assert r["status"] == "sent"
    assert len(FakeSMTP.sent) == 2  # digest + today's alert
    subjects = [str(m["Subject"]) for m in FakeSMTP.sent]
    assert any("Digest" in s for s in subjects)
    st = _read_state(env)
    assert st["date"] == _today()
    assert st["digest_queue"] == []
    assert st["sent"] == 2  # digest flush + payload both count


def test_flush_failure_keeps_queue(env):
    """SMTP unconfigured at rollover: the flush is skipped honestly and the
    queue is KEPT for the next attempt - queued alerts are never dropped."""
    _write_state(env, "2026-12-29", 99, [{
        "severity": "high", "rule_name": "Kept", "repository": "",
        "github_user": "", "file_path": "", "queued_at": "x"}])
    n = nt.Notifier({})
    r = n._send_email(_payload())
    assert r["status"] == "failed"  # today's alert: SMTP unconfigured
    st = _read_state(env)
    assert st["date"] == _today()  # counter still rolled over
    assert len(st["digest_queue"]) == 1
    assert st["digest_queue"][0]["rule_name"] == "Kept"


def test_usage_snapshot(env, monkeypatch):
    monkeypatch.setenv("EMAIL_DAILY_SOFT_LIMIT", "400")
    monkeypatch.setenv("EMAIL_DAILY_HARD_LIMIT", "450")
    snap = nt.email_usage_snapshot()
    assert snap["soft_limit"] == 400
    assert snap["hard_limit"] == 450
    assert snap["sent_today"] == 0
    assert snap["remaining_to_hard"] == 450
    assert snap["digest_queue"] == 0
    assert "500" in snap["note"]  # the provider-cap rationale is documented


def test_hard_limit_never_below_soft(env, monkeypatch):
    monkeypatch.setenv("EMAIL_DAILY_SOFT_LIMIT", "400")
    monkeypatch.setenv("EMAIL_DAILY_HARD_LIMIT", "10")
    assert nt.email_hard_limit() == 400  # clamped: hard >= soft
