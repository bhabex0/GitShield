"""History-scan throttle tests (2026-12-30 zombie-server hardening).

The 35-scan wave zombied the server by running multi-minute GitHub walks on
the event loop. scan_throttle adds the two guards: a global concurrency cap
and a per-actor sliding-window hourly quota. These tests lock the guard
logic (pure, no FastAPI, no network).
"""
import pytest

from src.dashboard import scan_throttle as st


@pytest.fixture(autouse=True)
def _reset_state():
    st._active = 0
    st._actor_windows.clear()
    yield
    st._active = 0
    st._actor_windows.clear()


def test_concurrency_cap_blocks_and_frees(monkeypatch):
    monkeypatch.setenv("HISTORY_SCAN_MAX_CONCURRENT", "2")
    st.acquire_scan_slot("a", apply_quota=False)
    st.acquire_scan_slot("b", apply_quota=False)
    assert st.active_scans() == 2
    with pytest.raises(st.HistoryScanThrottled) as ei:
        st.acquire_scan_slot("c", apply_quota=False)
    assert ei.value.retry_after >= 1
    st.release_scan_slot()
    st.acquire_scan_slot("c", apply_quota=False)  # freed slot accepted
    assert st.active_scans() == 2


def test_hourly_quota_is_per_actor(monkeypatch):
    monkeypatch.setenv("HISTORY_SCAN_HOURLY_QUOTA", "3")
    for _ in range(3):
        st.acquire_scan_slot("alice")
        st.release_scan_slot()
    with pytest.raises(st.HistoryScanThrottled):
        st.acquire_scan_slot("alice")
    st.acquire_scan_slot("bob")  # a different actor is unaffected
    st.release_scan_slot()


def test_quota_can_be_exempted(monkeypatch):
    monkeypatch.setenv("HISTORY_SCAN_HOURLY_QUOTA", "1")
    st.acquire_scan_slot("alice", apply_quota=False)
    st.release_scan_slot()
    st.acquire_scan_slot("alice", apply_quota=False)  # exemption honored
    st.release_scan_slot()


def test_quota_window_slides(monkeypatch):
    monkeypatch.setenv("HISTORY_SCAN_HOURLY_QUOTA", "2")
    fake_now = [1000.0]
    monkeypatch.setattr(st.time, "monotonic", lambda: fake_now[0])
    st.acquire_scan_slot("alice")
    st.release_scan_slot()
    st.acquire_scan_slot("alice")
    st.release_scan_slot()
    with pytest.raises(st.HistoryScanThrottled):
        st.acquire_scan_slot("alice")
    fake_now[0] += 3601  # first window entry ages out
    st.acquire_scan_slot("alice")
    st.release_scan_slot()


def test_release_never_goes_negative():
    st.release_scan_slot()
    st.release_scan_slot()
    assert st.active_scans() == 0


def test_no_actor_still_concurrency_capped(monkeypatch):
    # actor=None skips the quota but NEVER the concurrency cap
    monkeypatch.setenv("HISTORY_SCAN_MAX_CONCURRENT", "1")
    st.acquire_scan_slot(None)
    with pytest.raises(st.HistoryScanThrottled):
        st.acquire_scan_slot(None)
    st.release_scan_slot()


def test_endpoints_are_sync_defs():
    """The zombie root cause was `async def` handlers blocking the event
    loop. Guard the fix at the source: the four history-scan endpoints must
    be sync defs (FastAPI thread-pool execution)."""
    import inspect

    from src.dashboard import monitor_actions, operations
    # operations.register_operations / monitor_actions.register_monitor_actions
    # define the routes inside registration closures; inspect via source text
    ops_src = inspect.getsource(operations)
    mon_src = inspect.getsource(monitor_actions)

    assert "async def history_scan" not in ops_src
    assert "def history_scan(" in ops_src
    for name in ("trigger_scan", "retry_scan", "scan_repository"):
        assert f"async def {name}" not in mon_src, f"{name} is still async"
        assert f"def {name}(" in mon_src
