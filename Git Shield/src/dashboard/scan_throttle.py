"""Concurrency + quota guard for the history-scan endpoints (2026-12-30).

Root cause of the 2026-12-30 zombie server: the history-scan endpoints were
``async def`` handlers running multi-minute GitHub history walks directly on
the event loop; a wave of 35 queued scans (audit trail: actor irm-analyst,
08:09-09:10Z) starved the loop for an hour and the server stopped answering
health checks - the watchdog had to replace it.

Two defenses, both needed:
  1. The endpoints run as sync ``def`` handlers -> FastAPI/Starlette executes
     them on the worker-thread pool, so the event loop (and the watchdog
     health check) stays responsive no matter how many scans are in flight.
  2. A global concurrency cap plus a per-actor sliding-window hourly quota
     turn scan waves into honest HTTP 429s instead of a dead server.

Env knobs:
  HISTORY_SCAN_MAX_CONCURRENT  (default 3)   global simultaneous history scans
  HISTORY_SCAN_HOURLY_QUOTA    (default 30)  repo scans per actor per hour

The full-inventory trigger (``POST /api/scans/trigger`` without a repository)
is an explicit admin bulk action: it skips the per-actor quota but still runs
on the thread pool and still holds a concurrency slot, so the server stays
healthy while it works.
"""
from __future__ import annotations

import os
import threading
import time
from collections import defaultdict, deque
from typing import Deque, Dict

_lock = threading.Lock()
_active = 0
_actor_windows: Dict[str, Deque[float]] = defaultdict(deque)


class HistoryScanThrottled(Exception):
    """Raised when a history scan must not start right now."""

    def __init__(self, message: str, retry_after: int):
        super().__init__(message)
        self.message = message
        self.retry_after = max(1, int(retry_after))


def max_concurrent() -> int:
    return max(1, int(os.getenv("HISTORY_SCAN_MAX_CONCURRENT", "3")))


def hourly_quota() -> int:
    return max(1, int(os.getenv("HISTORY_SCAN_HOURLY_QUOTA", "30")))


def active_scans() -> int:
    with _lock:
        return _active


def acquire_scan_slot(actor: str | None = None, apply_quota: bool = True) -> None:
    """Register one history scan. Raises :class:`HistoryScanThrottled` at the
    concurrency cap or the actor's hourly quota; the caller MUST call
    :func:`release_scan_slot` when done (finally block)."""
    global _active
    with _lock:
        cap = max_concurrent()
        if _active >= cap:
            raise HistoryScanThrottled(
                f"History-scan concurrency cap reached ({cap} concurrent "
                f"scans). Wait for one to finish, then retry.", 30)
        if apply_quota and actor:
            now = time.monotonic()
            window = _actor_windows[str(actor)]
            while window and now - window[0] > 3600.0:
                window.popleft()
            quota = hourly_quota()
            if len(window) >= quota:
                retry = int(3600.0 - (now - window[0])) + 5
                raise HistoryScanThrottled(
                    f"Hourly history-scan quota reached for this account "
                    f"({quota}/hour). Retry in ~{max(1, retry // 60)} "
                    f"minute(s).", retry)
            window.append(now)
        _active += 1


def release_scan_slot() -> None:
    global _active
    with _lock:
        if _active > 0:
            _active -= 1
