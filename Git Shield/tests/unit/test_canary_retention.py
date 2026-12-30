"""Canary IP retention tests (policy 2026-12-30: 30-day automatic purge).

Canary hit records (timestamp/ip/user_agent/referrer) are personal data.
The retention purge deletes records past the window, rewrites a config file
ONLY when something was removed, keeps + reports records whose timestamp
cannot be parsed (never destroy data we cannot age), and reports honestly.
"""
import json
from datetime import datetime, timedelta, timezone

import pytest

from src.dashboard import traffic_intel as ti


@pytest.fixture
def tracking_dir(tmp_path, monkeypatch):
    d = tmp_path / "download_tracking"
    d.mkdir()
    monkeypatch.setattr(ti, "TRACKING_DIR", d)
    monkeypatch.delenv("CANARY_RETENTION_DAYS", raising=False)
    return d


def _write_cfg(tracking_dir, name, downloads):
    cfg = {"id": name, "repo_url": "https://example.invalid/r",
           "honeytoken": "HT", "track_anonymous": True,
           "alert_on_download": True,
           "created_at": "2026-01-01T00:00:00+00:00", "created_by": "test",
           "downloads": downloads}
    p = tracking_dir / f"{name}.json"
    p.write_text(json.dumps(cfg, indent=2), encoding="utf-8")
    return p


def _rec(days_ago, ip="1.2.3.4"):
    ts = (datetime.now(timezone.utc) - timedelta(days=days_ago)).isoformat()
    return {"timestamp": ts, "ip": ip, "user_agent": "UA", "referrer": None}


def test_old_records_purged_new_kept(tracking_dir):
    p = _write_cfg(tracking_dir, "dt_old",
                   [_rec(45), _rec(31), _rec(29), _rec(1)])
    summary = ti.purge_expired_canary_hits()
    assert summary["files_scanned"] == 1
    assert summary["files_pruned"] == 1
    assert summary["records_removed"] == 2  # the 45- and 31-day-old records
    data = json.loads(p.read_text(encoding="utf-8"))
    assert len(data["downloads"]) == 2      # the 29- and 1-day-old records
    # config identity survives the rewrite
    assert data["id"] == "dt_old"
    assert data["honeytoken"] == "HT"


def test_fresh_records_not_rewritten(tracking_dir):
    p = _write_cfg(tracking_dir, "dt_fresh", [_rec(1), _rec(2)])
    before = p.read_text(encoding="utf-8")
    summary = ti.purge_expired_canary_hits()
    assert summary["files_pruned"] == 0
    assert summary["records_removed"] == 0
    assert p.read_text(encoding="utf-8") == before  # untouched on disk


def test_unparseable_timestamps_kept_and_reported(tracking_dir):
    _write_cfg(tracking_dir, "dt_weird", [
        {"timestamp": "not-a-date", "ip": "9.9.9.9",
         "user_agent": "UA", "referrer": None},
        _rec(60),
        {"timestamp": None, "ip": "8.8.8.8", "user_agent": "UA",
         "referrer": None},
    ])
    summary = ti.purge_expired_canary_hits()
    assert summary["records_removed"] == 1        # only the 60-day-old record
    assert summary["records_kept_unparseable"] == 2


def test_retention_override_and_env(tracking_dir, monkeypatch):
    _write_cfg(tracking_dir, "dt_x", [_rec(10)])
    s1 = ti.purge_expired_canary_hits(retention_days=5)
    assert s1["retention_days"] == 5
    assert s1["records_removed"] == 1
    _write_cfg(tracking_dir, "dt_y", [_rec(10)])
    monkeypatch.setenv("CANARY_RETENTION_DAYS", "7")
    s2 = ti.purge_expired_canary_hits()
    assert s2["retention_days"] == 7
    assert s2["records_removed"] == 1


def test_missing_dir_honest_empty(tmp_path, monkeypatch):
    monkeypatch.setattr(ti, "TRACKING_DIR", tmp_path / "nope")
    summary = ti.purge_expired_canary_hits()
    assert summary["files_scanned"] == 0
    assert summary["records_removed"] == 0
    assert summary["errors"] == []


def test_corrupt_file_honest_error(tracking_dir):
    (tracking_dir / "dt_bad.json").write_text("{not json", encoding="utf-8")
    summary = ti.purge_expired_canary_hits()
    assert len(summary["errors"]) == 1
    assert "dt_bad.json" in summary["errors"][0]
