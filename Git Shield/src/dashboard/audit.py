"""Single write path for sensitive-action audit records.

Every sensitive action in the dashboard is recorded twice on purpose:

* ``audit_log``    - the operational trail (append-only by convention).
* ``evidence_ledger`` - the tamper-evident trail.  Each entry stores the
  SHA-256 of its own payload plus the hash of the previous entry, and an
  optional HMAC signature, so a row that is edited or deleted after the fact
  is detectable via ``GET /api/evidence/ledger/verify``.

The plain ``audit_log`` write is authoritative and must never fail because of
the ledger; a ledger problem is logged and swallowed so the audit trail still
records the action.
"""
from __future__ import annotations

import json
import logging
import sqlite3
from datetime import datetime, timezone
from typing import Any

logger = logging.getLogger(__name__)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def write_audit(
    conn: sqlite3.Connection,
    actor: str,
    event_type: str,
    entity_type: str,
    entity_id: str,
    details: dict[str, Any] | None = None,
    *,
    conn_ops: bool = True,
) -> None:
    """Record one sensitive action in the audit log and the evidence ledger.

    ``conn_ops`` mirrors the previous behaviour of the individual dashboard
    helpers: when true the connection is committed after the plain audit row
    is written.  The ledger append commits as well.
    """
    payload = details or {}
    conn.execute(
        """INSERT INTO audit_log (event_time, actor, event_type, entity_type, entity_id, details_json)
           VALUES (?, ?, ?, ?, ?, ?)""",
        (_now(),
         actor,
         event_type,
         entity_type,
         entity_id,
         json.dumps(payload, default=str)),
    )
    if conn_ops:
        conn.commit()
    _append_to_ledger(conn, actor, event_type, entity_type, entity_id, payload)


def _append_to_ledger(
    conn: sqlite3.Connection,
    actor: str,
    event_type: str,
    entity_type: str,
    entity_id: str,
    payload: dict[str, Any],
) -> None:
    """Append the same event to the hash-chained evidence ledger."""
    try:
        try:
            from ..scanner.evidence_ledger import EvidenceLedger
        except ImportError:  # imported as a top-level package (tests, tools)
            from scanner.evidence_ledger import EvidenceLedger

        EvidenceLedger(conn).append_event(
            event_type,
            actor=str(actor or "system"),
            entity_type=str(entity_type or ""),
            entity_id=str(entity_id or ""),
            payload=payload,
        )
    except Exception as exc:  # pragma: no cover - defensive
        logger.warning("evidence ledger append failed for %s: %s", event_type, exc)
