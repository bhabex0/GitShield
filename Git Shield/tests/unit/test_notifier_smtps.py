"""Notifier SMTPS/465 selection tests (2026-12-28).

Port 465 must use smtplib.SMTP_SSL (implicit TLS); 587 keeps
SMTP + starttls. Networks that drop the STARTTLS upgrade rely on 465.
"""
import smtplib

from src.scanner.notifier import Notifier


class _StubSMTP:
    def __init__(self, *args, **kwargs):
        self.args = args
        self.kwargs = kwargs
        self.calls = []

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def starttls(self, *a, **k):
        self.calls.append("starttls")

    def login(self, u, p):
        self.calls.append("login")

    def send_message(self, msg):
        self.calls.append("send_message")

    def quit(self):
        pass


def _run_port(monkeypatch, port, tmp_path):
    created = []

    def factory(name):
        def _make(*args, **kwargs):
            stub = _StubSMTP(*args, **kwargs)
            stub.calls.append(f"ctor:{name}")
            created.append(stub)
            return stub
        return _make

    # ISOLATE the email-quota state (2026-12-31): without this the guard
    # reads/writes the REAL data/email_usage.json - once production crossed
    # the hard limit these tests got 'queued_digest' instead of 'sent' AND
    # wrote their test payloads into the production digest queue.
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    monkeypatch.setattr(smtplib, "SMTP", factory("SMTP"))
    monkeypatch.setattr(smtplib, "SMTP_SSL", factory("SMTP_SSL"))
    monkeypatch.setenv("SMTP_HOST", "smtp.example.com")
    monkeypatch.setenv("SMTP_PORT", str(port))
    monkeypatch.setenv("SMTP_USER", "user@example.com")
    monkeypatch.setenv("SMTP_PASSWORD", "app-password")
    monkeypatch.setenv("SMTP_FROM", "user@example.com")
    monkeypatch.setenv("IRM_EMAIL_TO", "dest@example.com")
    notifier = Notifier({"alerting": {"enabled": True, "channels": {"email": {"enabled": True}}}})
    result = notifier._send_email({"severity": "high", "rule_name": "Test rule",
                                   "github_user": "tester", "repository": "org/repo",
                                   "file_path": "f.py", "evidence_redacted": "REDACTED"})
    return result, created


def test_port_465_uses_implicit_tls(monkeypatch, tmp_path):
    result, created = _run_port(monkeypatch, 465, tmp_path)
    assert result["status"] == "sent", result
    assert len(created) == 1
    assert "ctor:SMTP_SSL" in created[0].calls
    assert "starttls" not in created[0].calls  # implicit TLS: no upgrade step
    assert "login" in created[0].calls and "send_message" in created[0].calls
    assert created[0].args[0] == "smtp.example.com" and created[0].args[1] == 465


def test_port_587_keeps_starttls(monkeypatch, tmp_path):
    result, created = _run_port(monkeypatch, 587, tmp_path)
    assert result["status"] == "sent", result
    assert len(created) == 1
    assert "ctor:SMTP" in created[0].calls
    assert "starttls" in created[0].calls
    assert "login" in created[0].calls and "send_message" in created[0].calls
    assert created[0].args[1] == 587