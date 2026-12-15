import hashlib
import hmac
import json
import sqlite3
from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from src.dashboard import operations


SECRET = "webhook-test-secret"
AFTER = "b" * 40


class FakeGitHub:
    def __init__(self, contents=None):
        self.contents = contents or {}
        self.calls = []

    def get_file_at_ref(self, full_name, path, ref, max_bytes=None):
        self.calls.append((full_name, path, ref, max_bytes))
        text = self.contents.get(path)
        if text is not None and max_bytes is not None and len(text.encode()) > max_bytes:
            return None
        return text


class FakeNotifier:
    def __init__(self):
        self.payloads = []

    def send(self, payload):
        self.payloads.append(payload)
        return [{"channel": "console", "target": "stdout", "status": "sent", "error": None}]


def push_payload(paths=None):
    paths = paths or {"added": ["config/prod.env"], "modified": []}
    return {
        "ref": "refs/heads/main",
        "before": "a" * 40,
        "after": AFTER,
        "repository": {
            "full_name": "approved-user/approved-repo",
            "private": False,
            "owner": {"login": "approved-user"},
        },
        "sender": {"login": "approved-user"},
        "pusher": {"name": "approved-user"},
        "commits": [{
            "id": AFTER,
            "message": "deploy configuration",
            "timestamp": "2026-12-14T10:00:00Z",
            **paths,
        }],
        "head_commit": {
            "id": AFTER,
            "message": "deploy configuration",
            "timestamp": "2026-12-14T10:00:00Z",
            **paths,
        },
    }


@pytest.fixture
def webhook_app(tmp_path, monkeypatch):
    db_path = tmp_path / "webhooks.db"
    conn = sqlite3.connect(db_path)
    conn.executescript((Path(__file__).parents[2] / "sql" / "schema.sql").read_text(encoding="utf-8"))
    conn.execute(
        """INSERT INTO monitored_users
           (id, company_user_id, github_username, status, approved_by, approved_at)
           VALUES (1, 'EMP-1', 'approved-user', 'active', 'security-manager', '2026-01-01T00:00:00Z')"""
    )
    conn.execute(
        """INSERT INTO repositories
           (id, monitored_user_id, repo_full_name, html_url, default_branch)
           VALUES (1, 1, 'approved-user/approved-repo',
                   'https://github.com/approved-user/approved-repo', 'main')"""
    )
    conn.commit()
    conn.close()

    def db_connection():
        connection = sqlite3.connect(db_path)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        return connection

    github = FakeGitHub({"config/prod.env": "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE"})
    notifier = FakeNotifier()
    monkeypatch.setattr(operations, "GitHubClient", lambda **kwargs: github)
    monkeypatch.setattr(operations, "Notifier", lambda config: notifier)
    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", SECRET)

    app = FastAPI()
    operations.register_operations(app, db_connection)
    with TestClient(app) as client:
        yield client, db_path, github, notifier, monkeypatch


def signed_post(client, body, delivery="delivery-1", event="push", secret=SECRET, signature=True):
    raw = body if isinstance(body, bytes) else json.dumps(body, separators=(",", ":")).encode()
    headers = {
        "Content-Type": "application/json",
        "X-GitHub-Event": event,
        "X-GitHub-Delivery": delivery,
    }
    if signature:
        digest = hmac.new(secret.encode(), raw, hashlib.sha256).hexdigest()
        headers["X-Hub-Signature-256"] = f"sha256={digest}"
    return client.post("/api/webhooks/github", content=raw, headers=headers)


def test_missing_secret_returns_clear_503(webhook_app):
    client, _, github, notifier, monkeypatch = webhook_app
    monkeypatch.delenv("GITHUB_WEBHOOK_SECRET")

    response = signed_post(client, push_payload())

    assert response.status_code == 503
    assert "GITHUB_WEBHOOK_SECRET" in response.json()["detail"]
    assert github.calls == []
    assert notifier.payloads == []


@pytest.mark.parametrize("signature", [False, True])
def test_missing_or_invalid_signature_fails_closed(webhook_app, signature):
    client, _, github, notifier, _ = webhook_app
    kwargs = {"signature": signature}
    response = signed_post(client, push_payload(), secret="wrong-secret", **kwargs)

    assert response.status_code == 401
    assert github.calls == []
    assert notifier.payloads == []


def test_signed_malformed_json_is_rejected(webhook_app):
    client, db_path, github, notifier, _ = webhook_app

    response = signed_post(client, b'{"repository":')

    assert response.status_code == 400
    assert "Malformed JSON" in response.json()["detail"]
    assert github.calls == []
    assert notifier.payloads == []
    conn = sqlite3.connect(db_path)
    assert conn.execute("SELECT COUNT(*) FROM webhook_deliveries").fetchone()[0] == 0
    conn.close()


def test_unapproved_repository_scope_is_rejected(webhook_app):
    client, _, github, notifier, _ = webhook_app
    payload = push_payload()
    payload["repository"]["full_name"] = "attacker/not-approved"
    payload["repository"]["owner"]["login"] = "attacker"

    response = signed_post(client, payload)

    assert response.status_code == 403
    assert "approved monitored scope" in response.json()["detail"]
    assert github.calls == []
    assert notifier.payloads == []


def test_delivery_id_is_required_for_replay_protection(webhook_app):
    client, _, _, _, _ = webhook_app
    raw = json.dumps(push_payload()).encode()
    signature = "sha256=" + hmac.new(SECRET.encode(), raw, hashlib.sha256).hexdigest()
    response = client.post("/api/webhooks/github", content=raw, headers={
        "X-GitHub-Event": "push", "X-Hub-Signature-256": signature,
    })
    assert response.status_code == 400
    assert "X-GitHub-Delivery" in response.json()["detail"]


def test_push_scans_real_changed_content_at_after_sha_and_persists(webhook_app):
    client, db_path, github, notifier, _ = webhook_app

    response = signed_post(client, push_payload())

    assert response.status_code == 200, response.text
    result = response.json()
    assert result["status"] == "processed"
    assert result["files_scanned"] == 1
    assert result["findings_count"] >= 1
    assert result["notified"] is True
    assert github.calls[0][:3] == ("approved-user/approved-repo", "config/prod.env", AFTER)
    assert {payload["rule_id"] for payload in notifier.payloads} >= {"SEC-001", "ENT-001"}
    regex_alert = next(payload for payload in notifier.payloads if payload["rule_id"] == "SEC-001")
    assert regex_alert["commit_sha"] == AFTER
    assert "AKIAIOSFODNN7EXAMPLE" not in regex_alert["evidence_redacted"]

    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    finding = conn.execute("SELECT * FROM findings WHERE rule_id='SEC-001'").fetchone()
    assert finding is not None
    assert finding["commit_sha"] == AFTER
    assert finding["exposure_at"] == "2026-12-14T10:00:00Z"
    assert finding["detected_at"] is not None
    assert finding["first_triaged_at"] is None
    snapshot = conn.execute("SELECT * FROM file_snapshots").fetchone()
    assert snapshot["file_path"] == "config/prod.env"
    assert snapshot["commit_sha"] == AFTER
    assert conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0] == 1
    assert conn.execute(
        "SELECT COUNT(*) FROM audit_log WHERE event_type='github_webhook_scan_completed'"
    ).fetchone()[0] == 1
    conn.close()


def test_replay_is_deduplicated_before_fetch_or_notification(webhook_app):
    client, db_path, github, notifier, _ = webhook_app
    payload = push_payload()

    first = signed_post(client, payload)
    calls_after_first = len(github.calls)
    notifications_after_first = len(notifier.payloads)
    replay = signed_post(client, payload)

    assert first.status_code == 200
    assert replay.status_code == 200
    assert replay.json()["status"] == "duplicate"
    assert replay.json()["notified"] is False
    assert len(github.calls) == calls_after_first
    assert len(notifier.payloads) == notifications_after_first
    conn = sqlite3.connect(db_path)
    assert conn.execute("SELECT COUNT(*) FROM webhook_deliveries").fetchone()[0] == 1
    conn.close()


def test_clean_push_and_non_push_activity_do_not_notify(webhook_app):
    client, _, github, notifier, _ = webhook_app
    github.contents["config/prod.env"] = "print('hello world')"

    clean = signed_post(client, push_payload(), delivery="clean-push")
    activity = signed_post(client, {
        "repository": push_payload()["repository"],
        "sender": {"login": "approved-user"},
        "ref_type": "branch",
        "ref": "feature",
    }, delivery="create-1", event="create")

    assert clean.status_code == 200
    assert clean.json()["findings_count"] == 0
    assert clean.json()["notified"] is False
    assert activity.status_code == 200
    assert activity.json()["notified"] is False
    assert notifier.payloads == []


def test_push_file_limit_is_enforced(webhook_app):
    client, _, github, notifier, monkeypatch = webhook_app
    monkeypatch.setenv("GITHUB_WEBHOOK_MAX_FILES", "1")
    github.contents.update({
        "one.txt": "first",
        "two.txt": "second",
    })
    payload = push_payload({"added": ["one.txt", "two.txt"], "modified": []})

    response = signed_post(client, payload)

    assert response.status_code == 200
    assert response.json()["files_scanned"] == 1
    assert response.json()["files_skipped"] == 1
    assert len(github.calls) == 1
    assert notifier.payloads == []


def test_push_total_byte_limit_is_enforced(webhook_app):
    client, _, github, notifier, monkeypatch = webhook_app
    monkeypatch.setenv("GITHUB_WEBHOOK_MAX_TOTAL_KB", "1")
    github.contents.update({
        "one.txt": "a" * 800,
        "two.txt": "b" * 800,
    })
    payload = push_payload({"added": ["one.txt", "two.txt"], "modified": []})

    response = signed_post(client, payload)

    assert response.status_code == 200
    assert response.json()["files_scanned"] == 1
    assert response.json()["files_skipped"] == 1
    assert response.json()["bytes_scanned"] == 800
    assert len(github.calls) == 2
    assert notifier.payloads == []
