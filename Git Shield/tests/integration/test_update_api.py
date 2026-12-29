"""Zip-upload self-update integration tests (2026-12-30).

Everything runs against a THROWAWAY fake code tree (GITSHIELD_CODE_ROOT ->
tmp dir): the real repository, database and backups are never touched.
Zips are built in memory with TEST-NET-ish dummy content. The enabled
restart path is NEVER exercised (it would kill the test process) - only
its guards are.
"""
import io
import sqlite3
import zipfile
from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from src.dashboard import update_api
from src.dashboard.update_api import router

SA_HEADERS = {"Authorization": "Bearer irm-super-admin-token"}
AN_HEADERS = {"Authorization": "Bearer irm-analyst-token"}
VI_HEADERS = {"Authorization": "Bearer irm-viewer-token"}


def _make_live_tree(root: Path) -> None:
    """Minimal fake GitShield installation (no git -> fallback walker)."""
    (root / "src" / "dashboard").mkdir(parents=True)
    (root / "src" / "a.py").write_text("# v1\nVALUE = 1\n", encoding="utf-8")
    (root / "src" / "deleteme.py").write_text("# gone upstream\n", encoding="utf-8")
    (root / "src" / "dashboard" / "app.py").write_text("# marker\n", encoding="utf-8")
    (root / "requirements.txt").write_text("fastapi==0.0.0\n", encoding="utf-8")
    # The platform's OWN state - must survive every operation untouched:
    (root / "src" / "config.yaml").write_text("LOCAL: instance\n", encoding="utf-8")
    (root / ".env").write_text("SECRET=local-secret-value\n", encoding="utf-8")
    db = root / "data" / "gitshield.db"
    db.parent.mkdir(parents=True)
    conn = sqlite3.connect(db)
    conn.execute("CREATE TABLE audit_log (id INTEGER PRIMARY KEY AUTOINCREMENT, "
                 "event_time TEXT, actor TEXT, event_type TEXT, entity_type TEXT, "
                 "entity_id TEXT, details_json TEXT)")
    conn.commit()
    conn.close()


def _build_zip(wrapper: str = "GitShield-main/",
               a_v2: bool = True, include_deleteme: bool = False,
               extra_members: dict | None = None) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        def put(name, content):
            zf.writestr(wrapper + name, content)
        if a_v2:
            put("src/a.py", "# v2\nVALUE = 2\n")
        else:
            put("src/a.py", "# v1\nVALUE = 1\n")
        put("src/new_module.py", "# brand new\n")
        put("src/dashboard/app.py", "# marker\n")
        put("requirements.txt", "fastapi==0.0.0\n")  # unchanged
        # The zip ALSO carries copies of the platform's own state - they
        # must be SKIPPED as protected, never applied:
        put("src/config.yaml", "UPSTREAM: example only\n")
        put(".env", "SECRET=should-never-apply\n")
        put("data/gitshield.db", "not-a-real-db")
        if include_deleteme:
            put("src/deleteme.py", "# still here\n")
        for name, content in (extra_members or {}).items():
            zf.writestr(name, content)
    return buf.getvalue()


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("DEMO_MODE", "true")
    monkeypatch.setenv("GITSHIELD_CODE_ROOT", str(tmp_path))
    monkeypatch.setenv("GITSHIELD_UPDATE_RESTART_DISABLED", "1")
    root = tmp_path
    _make_live_tree(root)
    app = FastAPI()
    app.include_router(router)
    with TestClient(app) as client:
        yield client, root


# ---------------------------------------------------------------- RBAC

def test_update_endpoints_are_super_admin_only(env):
    client, root = env
    for method, path, kwargs in (
        ("get", "/api/system/update/status", {}),
        ("post", "/api/system/update/apply", {"json": {"staging_id": "staging_1", "confirm": "APPLY"}}),
        ("post", "/api/system/update/rollback", {"json": {}}),
        ("post", "/api/system/update/install-deps", {"json": {}}),
        ("post", "/api/system/update/restart", {}),
    ):
        r = getattr(client, method)(path, headers=VI_HEADERS, **kwargs)
        assert r.status_code == 403, f"{path} viewer -> {r.status_code}"
        r2 = getattr(client, method)(path, headers=AN_HEADERS, **kwargs)
        assert r2.status_code == 403, f"{path} analyst -> {r2.status_code}"


def test_status_reports_honest_state(env):
    client, root = env
    r = client.get("/api/system/update/status", headers=SA_HEADERS)
    assert r.status_code == 200
    d = r.json()
    assert d["code_root"] == str(root)
    assert d["last_update"] is None
    assert d["code_backups"] == []
    assert d["restart_disabled"] is True
    assert any("data/" in p for p in d["protected_never_touched"])


# ---------------------------------------------------------------- upload/diff

def test_upload_rejects_non_gitshield_zip(env):
    client, root = env
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("random-project/README.md", "# not gitshield\n")
    r = client.post("/api/system/update/upload",
                    files={"file": ("junk.zip", buf.getvalue(), "application/zip")},
                    headers=SA_HEADERS)
    assert r.status_code == 400
    assert "not a GitShield repo" in r.json()["detail"]


def test_upload_rejects_garbage_zip(env):
    client, root = env
    r = client.post("/api/system/update/upload",
                    files={"file": ("broken.zip", b"this is not a zip", "application/zip")},
                    headers=SA_HEADERS)
    assert r.status_code == 400


def test_upload_diff_classifies_every_file_honestly(env):
    client, root = env
    r = client.post("/api/system/update/upload",
                    files={"file": ("repo.zip", _build_zip(), "application/zip")},
                    headers=SA_HEADERS)
    assert r.status_code == 200, r.text
    diff = r.json()
    c = diff["counts"]
    assert c["changed"] == 1            # src/a.py v1 -> v2
    assert c["added"] == 1              # src/new_module.py
    assert c["unchanged"] == 2          # requirements.txt + src/dashboard/app.py
    assert c["deleted_reported"] == 1   # src/deleteme.py (report only!)
    assert c["skipped_protected"] == 3  # src/config.yaml, .env, data/gitshield.db
    assert diff["requirements_changed"] is False
    assert diff["deleted_reported"] == ["src/deleteme.py"]
    # nothing has been applied yet - live tree untouched
    assert (root / "src" / "a.py").read_text(encoding="utf-8").startswith("# v1")
    assert not (root / "src" / "new_module.py").exists()


def test_upload_nested_repo_layout_and_outside_root_skipped(env):
    """The real GitHub zip of this repo nests the project under
    'GitShield-main/Git Shield/' (workspace root = repo). Root detection
    must find it, and workspace-level members (.github/, root AGENTS.md)
    must be skipped - an update only touches the project directory."""
    client, root = env
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("GitShield-main/Git Shield/src/a.py", "# v2\nVALUE = 2\n")
        zf.writestr("GitShield-main/Git Shield/src/dashboard/app.py", "# marker\n")
        zf.writestr("GitShield-main/Git Shield/requirements.txt", "fastapi==0.0.0\n")
        # workspace-level members OUTSIDE the project root:
        zf.writestr("GitShield-main/.github/workflows/ci.yml", "on: push\n")
        zf.writestr("GitShield-main/AGENTS.md", "# workspace rules\n")
    r = client.post("/api/system/update/upload",
                    files={"file": ("nested.zip", buf.getvalue(), "application/zip")},
                    headers=SA_HEADERS)
    assert r.status_code == 200, r.text
    diff = r.json()
    assert diff["counts"]["changed"] == 1        # src/a.py v1 -> v2
    assert diff["counts"]["skipped_outside_root"] == 2
    assert any(p.endswith(".github/workflows/ci.yml")
               for p in diff["skipped_outside_root_list"])
    assert any(p.endswith("AGENTS.md") for p in diff["skipped_outside_root_list"])
    # apply must NOT create workspace-level junk inside the project
    staging = diff["staging_id"]
    r2 = client.post("/api/system/update/apply",
                     json={"staging_id": staging, "confirm": "APPLY"},
                     headers=SA_HEADERS)
    assert r2.status_code == 200
    assert not (root / ".github").exists()
    assert not (root / "AGENTS.md").exists()
    assert (root / "src" / "a.py").read_text(encoding="utf-8").startswith("# v2")


def test_upload_ambiguous_marker_rejected(env):
    client, root = env
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("a/src/dashboard/app.py", "# marker\n")
        zf.writestr("b/src/dashboard/app.py", "# marker\n")
    r = client.post("/api/system/update/upload",
                    files={"file": ("ambiguous.zip", buf.getvalue(), "application/zip")},
                    headers=SA_HEADERS)
    assert r.status_code == 400
    assert "ambiguous" in r.json()["detail"]


def test_upload_zip_slip_members_are_rejected(env):
    client, root = env
    # Escape attempts relative to the wrapper folder (a crafted zip can
    # place ".." members anywhere; these must never be extracted).
    evil = {"GitShield-main/../evil.txt": "escaped\n",
            "GitShield-main/src/../../evil2.txt": "escaped2\n"}
    r = client.post("/api/system/update/upload",
                    files={"file": ("slip.zip", _build_zip(extra_members=evil),
                                    "application/zip")},
                    headers=SA_HEADERS)
    assert r.status_code == 200  # safe members still staged; evil ones rejected
    diff = r.json()
    assert diff["counts"]["skipped_unsafe"] >= 2
    assert not (root.parent / "evil.txt").exists()
    assert not (root.parent.parent / "evil.txt").exists()
    assert not (root / "evil.txt").exists()


# ---------------------------------------------------------------- apply/rollback

def test_apply_backs_up_then_writes_then_rollback_restores(env):
    client, root = env
    up = client.post("/api/system/update/upload",
                     files={"file": ("repo.zip", _build_zip(), "application/zip")},
                     headers=SA_HEADERS)
    staging = up.json()["staging_id"]

    # apply without the exact confirm string -> honest 400
    r = client.post("/api/system/update/apply",
                    json={"staging_id": staging, "confirm": "yes"},
                    headers=SA_HEADERS)
    assert r.status_code == 400

    # real apply
    r = client.post("/api/system/update/apply",
                    json={"staging_id": staging, "confirm": "APPLY"},
                    headers=SA_HEADERS)
    assert r.status_code == 200, r.text
    res = r.json()
    assert res["status"] == "applied"
    assert res["applied_files"] == 2
    assert res["restart_required"] is True

    # code updated
    assert (root / "src" / "a.py").read_text(encoding="utf-8").startswith("# v2")
    assert (root / "src" / "new_module.py").exists()
    # deletions NEVER applied
    assert (root / "src" / "deleteme.py").exists()
    # protected state UNTOUCHED
    assert (root / ".env").read_text(encoding="utf-8") == "SECRET=local-secret-value\n"
    assert (root / "src" / "config.yaml").read_text(encoding="utf-8") == "LOCAL: instance\n"
    conn = sqlite3.connect(root / "data" / "gitshield.db")
    assert conn.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0] >= 0
    conn.close()
    # automatic backups exist
    backups = list((root / "data" / "updates").glob("code_backup_*"))
    assert len(backups) == 1
    manifest = (backups[0] / "manifest.json")
    assert manifest.exists()
    assert (backups[0] / "src" / "a.py").read_text(encoding="utf-8").startswith("# v1")
    db_backups = list((root / "data" / "backups").glob("gitshield_pre_update_*.db"))
    assert len(db_backups) == 1

    # rollback restores v1 and removes the added file
    r = client.post("/api/system/update/rollback", json={}, headers=SA_HEADERS)
    assert r.status_code == 200, r.text
    res = r.json()
    assert res["restored_files"] == 1
    assert res["removed_added_files"] == ["src/new_module.py"]
    assert (root / "src" / "a.py").read_text(encoding="utf-8").startswith("# v1")
    assert not (root / "src" / "new_module.py").exists()
    # protected state STILL untouched after rollback
    assert (root / ".env").read_text(encoding="utf-8") == "SECRET=local-secret-value\n"


def test_apply_rejects_staging_traversal(env):
    client, root = env
    r = client.post("/api/system/update/apply",
                    json={"staging_id": "staging_../evil", "confirm": "APPLY"},
                    headers=SA_HEADERS)
    assert r.status_code == 400


# ---------------------------------------------------------------- deps + restart guards

def test_install_deps_runs_pip_explicitly(env, monkeypatch):
    client, root = env
    calls = {}

    class R:
        returncode = 0
        stdout = "installed ok"
        stderr = ""

    def fake_run(cmd, **kwargs):
        calls["cmd"] = cmd
        calls["cwd"] = kwargs.get("cwd")
        return R()

    monkeypatch.setattr(update_api.subprocess, "run", fake_run)
    r = client.post("/api/system/update/install-deps", json={}, headers=SA_HEADERS)
    assert r.status_code == 200
    assert r.json()["status"] == "ok"
    assert any("pip" in str(c) for c in calls["cmd"])
    assert any("requirements.txt" in str(c) for c in calls["cmd"])


def test_restart_guard_disabled_is_honest(env):
    client, root = env  # fixture sets GITSHIELD_UPDATE_RESTART_DISABLED=1
    r = client.post("/api/system/update/restart", headers=SA_HEADERS)
    assert r.status_code == 503
    assert "disabled" in r.json()["detail"]


def test_restart_refuses_invalid_python_path(env, monkeypatch):
    client, root = env
    monkeypatch.delenv("GITSHIELD_UPDATE_RESTART_DISABLED")
    monkeypatch.setattr(update_api.sys, "executable",
                        str(root / "no-such-python.exe"))
    r = client.post("/api/system/update/restart", headers=SA_HEADERS)
    assert r.status_code == 400
    assert "refusing" in r.json()["detail"].lower()