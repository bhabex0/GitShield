"""Response-extras integration tests (2026-12-28).

Covers: semi-automated rotation case from a real finding (+ RBAC),
takedown templates + draft generation (auto-inference, validation, audit),
brand token config + on-demand exposure checks (stubbed GitHub search:
ok / rate-limited / error statuses are all honest, never invented).
"""
import sqlite3
from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from src.dashboard import response_extras
from src.dashboard.response_extras import register_response_extras

SCHEMA = (Path(__file__).parents[2] / "sql" / "schema.sql").read_text(encoding="utf-8")


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("DEMO_MODE", "true")
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    monkeypatch.delenv("GITHUB_API_TOKEN", raising=False)
    monkeypatch.setenv("BRAND_TOKENS", "acmecorp, acme-payments")
    db_path = tmp_path / "extras.db"
    conn = sqlite3.connect(db_path)
    conn.executescript(SCHEMA)
    # minimal real fixtures: user + repo + finding (dangling-free)
    conn.execute(
        """INSERT INTO monitored_users (id, company_user_id, github_username, status, approved_by, approved_at)
           VALUES (1, 'EMP-1', 'approved-user', 'active', 'manager', '2026-01-01')"""
    )
    conn.execute(
        """INSERT INTO repositories (id, monitored_user_id, repo_full_name, html_url)
           VALUES (1, 1, 'approved-user/webapp', 'https://github.com/approved-user/webapp')"""
    )
    conn.execute(
        """INSERT INTO findings
           (id, finding_fingerprint, scan_id, repository_id, monitored_user_id,
            rule_id, rule_name, category, severity, file_path, status,
            risk_score, credential_provider, evidence_redacted, file_hash_sha256,
            first_seen_at, last_seen_at, detected_at, updated_at)
           VALUES (1, 'fp-test-0001', 1, 1, 1,
                   'aws-access-key', 'AWS access key exposed', 'secret', 'critical',
                   'config/prod.env', 'triaged', 92, 'AWS',
                   'AKIA################', 'abc123hash',
                   '2026-12-20T10:00:00Z', '2026-12-20T10:05:00Z', '2026-12-20T10:05:00Z', '2026-12-20T10:05:00Z')"""
    )
    conn.commit()
    conn.close()

    def factory():
        c = sqlite3.connect(db_path)
        c.row_factory = sqlite3.Row
        return c

    app = FastAPI()
    register_response_extras(app, factory)
    headers_admin = {"Authorization": "Bearer irm-super-admin-token"}
    headers_analyst = {"Authorization": "Bearer irm-analyst-token"}
    headers_viewer = {"Authorization": "Bearer irm-viewer-token"}
    with TestClient(app) as client:
        yield client, headers_admin, headers_analyst, headers_viewer, db_path


def _rows(db_path, sql):
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    try:
        return [dict(r) for r in conn.execute(sql).fetchall()]
    finally:
        conn.close()


# ------------------------------------------------------- rotation from finding
def test_rotation_case_from_finding_opens_and_is_idempotent(env):
    client, _, headers_analyst, _, db_path = env
    r = client.post("/api/rotation/cases/from-finding/1", headers=headers_analyst)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["status"] == "opened"
    assert body["provider"] == "AWS"            # from credential_provider column
    assert body["credential_type"] == "api_key"  # category 'secret'
    assert body["case_id"].startswith("ROT-")
    cases = _rows(db_path, "SELECT * FROM rotation_cases")
    assert len(cases) == 1
    assert cases[0]["repository"] == "approved-user/webapp"
    assert cases[0]["github_user"] == "approved-user"
    assert cases[0]["status"] == "new"
    # second call returns the existing case (idempotent)
    r2 = client.post("/api/rotation/cases/from-finding/1", headers=headers_analyst)
    assert r2.status_code == 200 and r2.json()["status"] == "exists"
    assert len(_rows(db_path, "SELECT * FROM rotation_cases")) == 1


def test_rotation_case_provider_inference_fallback(env):
    client, headers_admin, headers_analyst, _, db_path = env
    # a finding with NO credential_provider -> inferred from rule_name
    conn = sqlite3.connect(db_path)
    conn.execute(
        """INSERT INTO findings
           (id, finding_fingerprint, scan_id, repository_id, monitored_user_id,
            rule_id, rule_name, category, severity, file_path, status,
            first_seen_at, last_seen_at, detected_at, updated_at)
           VALUES (2, 'fp-test-0002', 1, 1, 1,
                   'slack-webhook', 'Slack incoming webhook URL', 'secret', 'high',
                   'src/hooks.py', 'new',
                   '2026-12-21T10:00:00Z', '2026-12-21T10:01:00Z', '2026-12-21T10:01:00Z', '2026-12-21T10:01:00Z')"""
    )
    conn.commit()
    conn.close()
    r = client.post("/api/rotation/cases/from-finding/2", headers=headers_analyst)
    assert r.status_code == 200
    assert r.json()["provider"] == "Slack"


def test_rotation_from_finding_rbac_and_404(env):
    client, _, _, headers_viewer, _ = env
    assert client.post("/api/rotation/cases/from-finding/1", headers=headers_viewer).status_code == 403
    headers_analyst = {"Authorization": "Bearer irm-analyst-token"}
    assert client.post("/api/rotation/cases/from-finding/999", headers=headers_analyst).status_code == 404


def test_rotation_case_opened_is_audited(env):
    client, _, headers_analyst, _, db_path = env
    client.post("/api/rotation/cases/from-finding/1", headers=headers_analyst)
    audit = _rows(db_path, "SELECT * FROM audit_log WHERE event_type = 'rotation_case_opened'")
    assert len(audit) == 1


# ------------------------------------------------------------ takedown drafts
def test_takedown_templates_listed(env):
    client, _, _, headers_viewer, _ = env
    r = client.get("/api/remediation/takedown-templates", headers=headers_viewer)
    assert r.status_code == 200
    data = r.json()
    assert data["total"] == 5
    ids = [t["id"] for t in data["templates"]]
    assert ids == ["github_repo", "cloud_provider", "paste_site", "registrar_hosting", "general_legal"]


def test_takedown_draft_auto_infers_github_template_and_includes_evidence(env):
    client, _, headers_analyst, _, _ = env
    r = client.post("/api/remediation/takedown-draft", headers=headers_analyst,
                    json={"finding_id": 1})
    assert r.status_code == 200, r.text
    data = r.json()
    assert data["template"]["id"] == "github_repo"   # repo_full_name present -> GitHub
    draft = data["draft"]
    assert "approved-user/webapp" in draft["text"]
    assert "config/prod.env" in draft["text"]
    assert "abc123hash" in draft["text"]              # file hash reference
    assert "fp-test-0001" in draft["text"]            # fingerprint reference
    assert "URGENT" in draft["urgency"]               # critical severity
    assert draft["human_action_required"]             # never auto-sent
    assert data["evidence_refs"]["finding_fingerprint"] == "fp-test-0001"


def test_takedown_draft_explicit_template_and_validation(env):
    client, _, headers_analyst, _, _ = env
    r = client.post("/api/remediation/takedown-draft", headers=headers_analyst,
                    json={"finding_id": 1, "template_id": "cloud_provider"})
    assert r.status_code == 200
    assert r.json()["template"]["id"] == "cloud_provider"
    # unknown template -> 400, missing finding -> 404, missing id -> 400
    assert client.post("/api/remediation/takedown-draft", headers=headers_analyst,
                       json={"finding_id": 1, "template_id": "nope"}).status_code == 400
    assert client.post("/api/remediation/takedown-draft", headers=headers_analyst,
                       json={"finding_id": 999}).status_code == 404
    assert client.post("/api/remediation/takedown-draft", headers=headers_analyst,
                       json={}).status_code == 400
    # viewer cannot draft
    headers_viewer = {"Authorization": "Bearer irm-viewer-token"}
    assert client.post("/api/remediation/takedown-draft", headers=headers_viewer,
                       json={"finding_id": 1}).status_code == 403


def test_takedown_draft_is_audited(env):
    client, _, headers_analyst, _, db_path = env
    client.post("/api/remediation/takedown-draft", headers=headers_analyst,
                json={"finding_id": 1})
    audit = _rows(db_path, "SELECT * FROM audit_log WHERE event_type = 'takedown_draft_generated'")
    assert len(audit) == 1


# ------------------------------------------------------------- brand exposure
def test_brand_tokens_env_config(env):
    client, _, _, headers_viewer, _ = env
    r = client.get("/api/brand/tokens", headers=headers_viewer)
    assert r.status_code == 200
    data = r.json()
    assert data["tokens"] == ["acmecorp", "acme-payments"]
    assert data["configured"] is True


def test_brand_exposure_requires_github_token_honestly(env):
    client, _, headers_analyst, _, _ = env
    r = client.get("/api/brand/exposure", headers=headers_analyst)
    assert r.status_code == 400
    assert "GITHUB_TOKEN" in r.json()["detail"]
    # no tokens configured + no terms -> honest empty message, never invented
    import src.dashboard.response_extras as re_mod
    r2 = client.get("/api/brand/exposure?terms=", headers=headers_analyst)
    # configured BRAND_TOKENS from fixture are used, so still 400 (no gh token)
    assert r2.status_code == 400


def test_brand_exposure_stubbed_results_are_honest(env, monkeypatch):
    client, _, headers_analyst, _, db_path = env
    monkeypatch.setenv("GITHUB_TOKEN", "test-token")

    class StubClient:
        def __init__(self, token):
            self.token = token

        def _get(self, url, params=None):
            term = (params or {}).get("q", "").split(" ")[0]
            if term == "acmecorp":
                return {"total_count": 42, "items": [
                    {"full_name": "evil/acmecorp-keys", "html_url": "https://github.com/evil/acmecorp-keys",
                     "stargazers_count": 3, "pushed_at": "2026-12-01T00:00:00Z"}]}
            raise RuntimeError("GitHub API 403 for https://api.github.com/search/repositories: rate limit exceeded")

    monkeypatch.setattr(response_extras, "GitHubClient", StubClient, raising=False)
    # the module imports GitHubClient inside the function from scanner.github_client
    import src.scanner.github_client as gc
    monkeypatch.setattr(gc, "GitHubClient", StubClient)

    r = client.get("/api/brand/exposure?terms=acmecorp,acme-payments", headers=headers_analyst)
    assert r.status_code == 200
    data = r.json()
    results = {x["term"]: x for x in data["results"]}
    assert results["acmecorp"]["status"] == "ok"
    assert results["acmecorp"]["total_count"] == 42
    assert results["acmecorp"]["top"][0]["full_name"] == "evil/acmecorp-keys"
    assert results["acme-payments"]["status"] == "rate_limited"   # honest, not invented
    assert "rate limit" in results["acme-payments"]["error"]
    audit = _rows(db_path, "SELECT * FROM audit_log WHERE event_type = 'brand_exposure_check'")
    assert len(audit) == 1


def test_brand_exposure_rbac(env):
    client, _, _, headers_viewer, _ = env
    assert client.get("/api/brand/exposure?terms=x", headers=headers_viewer).status_code == 403
    assert client.get("/api/brand/tokens", headers=headers_viewer).status_code == 200  # read-only info


def test_brand_exposure_term_cap(env, monkeypatch):
    client, _, headers_analyst, _, _ = env
    monkeypatch.setenv("GITHUB_TOKEN", "test-token")
    called = []

    class StubClient:
        def __init__(self, token): pass

        def _get(self, url, params=None):
            called.append((params or {}).get("q", ""))
            return {"total_count": 0, "items": []}

    import src.scanner.github_client as gc
    monkeypatch.setattr(gc, "GitHubClient", StubClient)
    terms = ",".join(f"term{i}" for i in range(9))
    r = client.get(f"/api/brand/exposure?terms={terms}", headers=headers_analyst)
    assert r.status_code == 200
    assert len(called) == 5   # hard cap: max 5 search calls per request (quota politeness)