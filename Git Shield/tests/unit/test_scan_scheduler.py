"""Auto-scan scheduler unit tests (2026-12-29).

Covers the helpers the scheduler and the manual trigger share:
  _scan_interval_hours  - env override, config fallback, floor clamp
  _live_running_scan    - phantom (dead worker) closure, live detection,
                          empty-state None

No threads are started (SCAN_SCHEDULER_DISABLED + no TestClient context);
dead-pid fixtures use a spawned-and-reaped subprocess (deterministic).
"""
import os
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest


@pytest.fixture
def app_env(tmp_path, monkeypatch):
    db_path = tmp_path / "gitshield-test.db"
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_path.as_posix()}")
    monkeypatch.setenv("DEMO_MODE", "false")
    monkeypatch.setenv("GITSHIELD_ANALYST_TOKEN", "test-analyst-token")
    monkeypatch.setenv("SCAN_SCHEDULER_DISABLED", "1")
    monkeypatch.delenv("SCAN_INTERVAL_HOURS", raising=False)
    conn = sqlite3.connect(db_path)
    schema = Path(__file__).resolve().parents[2] / "sql" / "schema.sql"
    conn.executescript(schema.read_text(encoding="utf-8"))
    conn.commit()
    conn.close()

    from src.dashboard import app as app_module
    # Point BASE_DIR at an empty tmp dir so the config.yaml fallback is
    # deterministic (the real machine has a config.yaml; CI does not).
    empty_dir = tmp_path / "basedir"
    empty_dir.mkdir()
    monkeypatch.setattr(app_module, "BASE_DIR", empty_dir)
    return app_module, db_path


def _insert_scan(db_path, status="running", worker_pid=None, started=None):
    conn = sqlite3.connect(db_path)
    conn.execute(
        "INSERT INTO scans (scan_uuid, started_at, status, worker_pid) "
        "VALUES (?, ?, ?, ?)",
        (f"uuid-{status}-{worker_pid}-{started or 'x'}",
         started or "2026-12-29T10:00:00Z", status, worker_pid))
    conn.commit()
    conn.close()


def test_interval_env_override_and_floor(app_env, monkeypatch):
    module, _ = app_env
    monkeypatch.setenv("SCAN_INTERVAL_HOURS", "3")
    assert module._scan_interval_hours() == 3.0
    monkeypatch.setenv("SCAN_INTERVAL_HOURS", "0.01")
    assert module._scan_interval_hours() == 0.25  # floor clamp
    monkeypatch.setenv("SCAN_INTERVAL_HOURS", "garbage")
    # unparseable env -> falls through to config/default, never crashes
    assert module._scan_interval_hours() == 6.0


def test_interval_config_fallback_and_default(app_env, monkeypatch):
    module, _ = app_env
    # BASE_DIR points at an empty dir (no config.yaml) -> default 6.0
    assert module._scan_interval_hours() == 6.0


def test_live_running_scan_none_when_empty(app_env):
    module, db_path = app_env
    assert module._live_running_scan() is None


def test_live_running_scan_closes_phantom_dead_worker(app_env):
    module, db_path = app_env
    # Deterministic DEAD pid: spawn a subprocess, let it exit, keep the pid.
    proc = subprocess.Popen([sys.executable, "-c", "pass"])
    dead_pid = proc.pid
    proc.wait()
    _insert_scan(db_path, status="running", worker_pid=dead_pid)

    result = module._live_running_scan()
    assert result is None  # phantom closed -> safe to start

    conn = sqlite3.connect(db_path)
    row = conn.execute(
        "SELECT status, error FROM scans WHERE worker_pid=?", (dead_pid,)
    ).fetchone()
    conn.close()
    assert row[0] == "failed"
    assert "no longer running" in row[1]


def test_live_running_scan_detects_live_worker(app_env):
    module, db_path = app_env
    # Our OWN pid is definitionly alive.
    _insert_scan(db_path, status="running", worker_pid=os.getpid())
    result = module._live_running_scan()
    assert result is not None
    assert result["worker_pid"] == os.getpid()
    # Row must NOT have been touched.
    conn = sqlite3.connect(db_path)
    status = conn.execute(
        "SELECT status FROM scans WHERE worker_pid=?", (os.getpid(),)
    ).fetchone()[0]
    conn.close()
    assert status == "running"


def test_spawn_worker_keeps_handle_open_through_popen(app_env, monkeypatch):
    """Regression (live-caught 2026-12-29): the log handle must still be
    OPEN when Popen receives it - a `with` block closing before spawn made
    Popen raise 'I/O operation on closed file' and no worker started."""
    module, _ = app_env
    captured = {}

    class FakePopen:
        pid = 424242

        def __init__(self, cmd, **kwargs):
            captured["closed_at_spawn"] = kwargs.get("stdout").closed
            captured["cmd"] = cmd

    monkeypatch.setattr(module.subprocess, "Popen", FakePopen)
    info = module._spawn_scan_worker("unit-test")
    assert info["pid"] == 424242
    assert captured["closed_at_spawn"] is False  # the exact live bug


def test_live_running_scan_legacy_row_without_pid_is_busy(app_env):
    module, db_path = app_env
    # Legacy row (no worker_pid): liveness unknown -> treated as BUSY
    # (conservative: the scheduler never stacks onto an unknown scan).
    _insert_scan(db_path, status="running", worker_pid=None)
    result = module._live_running_scan()
    assert result is not None
    assert result["worker_pid"] is None