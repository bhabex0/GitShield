"""Tamper-evident evidence ledger (hash-chained audit log).

The existing ``audit_log`` table is append-only by convention only - a user
with database access can still edit or delete rows. Enterprise IRM platforms
(Drata, Vanta, GitGuardian) solve this with a **hash chain**: each entry
stores the SHA-256 of its own payload plus the hash of the previous entry, so
any modification or deletion breaks the chain and is detectable.

This module provides:

* ``append_event`` - append a chained entry to ``evidence_ledger``.
* ``verify_chain``  - recompute the whole chain and report the first break.
* ``anchor``        - periodically anchor the chain head into
  ``evidence_anchors`` with an optional HMAC signature, so even the anchor
  table cannot be silently rewritten.
* ``export_ledger`` - signed JSON export for auditors.

Pure standard library; safe to run on SQLite or PostgreSQL-backed schemas
that support the same statements.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import sqlite3
from datetime import datetime, timezone
from typing import Any


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _canonical(payload: dict[str, Any]) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)


class EvidenceLedger:
    """Hash-chained, optionally HMAC-signed evidence ledger."""

    def __init__(self, conn: sqlite3.Connection | None = None, *,
                 signing_key: str | None = None) -> None:
        self.conn = conn
        self.signing_key = signing_key if signing_key is not None else os.getenv(
            "GITSHIELD_EVIDENCE_SIGNING_KEY", "")
        self._ensure_schema()

    def _ensure_schema(self) -> None:
        if self.conn is None:
            return
        self.conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS evidence_ledger (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_time TEXT NOT NULL,
                actor TEXT NOT NULL DEFAULT 'system',
                event_type TEXT NOT NULL,
                entity_type TEXT,
                entity_id TEXT,
                payload_json TEXT NOT NULL,
                prev_hash TEXT NOT NULL DEFAULT '',
                entry_hash TEXT NOT NULL,
                signature TEXT,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS evidence_anchors (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                anchored_at TEXT NOT NULL,
                ledger_head_hash TEXT NOT NULL,
                entry_count INTEGER NOT NULL,
                signature TEXT,
                metadata_json TEXT
            );

            CREATE INDEX IF NOT EXISTS idx_ledger_event_time ON evidence_ledger(event_time);
            CREATE INDEX IF NOT EXISTS idx_ledger_entity ON evidence_ledger(entity_type, entity_id);
            """
        )
        try:
            self.conn.commit()
        except Exception:
            pass

    # ---------------------------------------------------------------- write

    def head_hash(self) -> str:
        if self.conn is None:
            return ""
        row = self.conn.execute(
            "SELECT entry_hash FROM evidence_ledger ORDER BY id DESC LIMIT 1").fetchone()
        return row[0] if row else ""

    def append_event(
        self,
        event_type: str,
        *,
        actor: str = "system",
        entity_type: str = "",
        entity_id: str = "",
        payload: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Append a hash-chained event. Returns the stored entry metadata."""
        if self.conn is None:
            return {"status": "skipped", "reason": "no_database"}
        payload = payload or {}
        prev = self.head_hash()
        body = {
            "event_time": _now(),
            "actor": actor,
            "event_type": event_type,
            "entity_type": entity_type,
            "entity_id": entity_id,
            "payload": payload,
            "prev_hash": prev,
        }
        entry_hash = hashlib.sha256(_canonical(body).encode("utf-8")).hexdigest()
        signature = None
        if self.signing_key:
            signature = hmac.new(self.signing_key.encode("utf-8"),
                                 entry_hash.encode("utf-8"), hashlib.sha256).hexdigest()
        self.conn.execute(
            """INSERT INTO evidence_ledger
                (event_time, actor, event_type, entity_type, entity_id, payload_json, prev_hash, entry_hash, signature, created_at)
               VALUES (?,?,?,?,?,?,?,?,?,?)""",
            (
                body["event_time"], actor, event_type, entity_type, entity_id,
                json.dumps(payload, sort_keys=True,
                           default=str), prev, entry_hash, signature, _now(),
            ),
        )
        self.conn.commit()
        return {
            "status": "appended",
            "entry_hash": entry_hash,
            "prev_hash": prev,
            "signature": signature,
            "event_time": body["event_time"],
        }

    # ---------------------------------------------------------------- read

    def list_events(self, limit: int = 100, event_type: str = "",
                    entity_type: str = "") -> list[dict[str, Any]]:
        if self.conn is None:
            return []
        q = "SELECT id, event_time, actor, event_type, entity_type, entity_id, payload_json, prev_hash, entry_hash, signature FROM evidence_ledger"
        where: list[str] = []
        params: list[Any] = []
        if event_type:
            where.append("event_type=?")
            params.append(event_type)
        if entity_type:
            where.append("entity_type=?")
            params.append(entity_type)
        if where:
            q += " WHERE " + " AND ".join(where)
        q += " ORDER BY id DESC LIMIT ?"
        params.append(max(1, min(int(limit), 1000)))
        rows = self.conn.execute(q, params).fetchall()
        return [
            {
                "id": r[0],
                "event_time": r[1],
                "actor": r[2],
                "event_type": r[3],
                "entity_type": r[4],
                "entity_id": r[5],
                "payload": json.loads(r[6]) if r[6] else {},
                "prev_hash": r[7],
                "entry_hash": r[8],
                "signature": r[9],
            }
            for r in rows
        ]

    # --------------------------------------------------------------- verify

    def verify_chain(self) -> dict[str, Any]:
        """Recompute the chain and report any tampering."""
        if self.conn is None:
            return {"status": "skipped"}
        rows = self.conn.execute(
            """SELECT id, event_time, actor, event_type, entity_type, entity_id,
                      payload_json, prev_hash, entry_hash, signature
               FROM evidence_ledger ORDER BY id ASC"""
        ).fetchall()
        if not rows:
            return {
                "status": "ok",
                "entries": 0,
                "valid": True,
                "broken_at": None,
                "message": "Ledger empty"}
        prev = ""
        for index, row in enumerate(rows):
            body = {
                "event_time": row[1],
                "actor": row[2],
                "event_type": row[3],
                "entity_type": row[4],
                "entity_id": row[5],
                "payload": json.loads(row[6]) if row[6] else {},
                "prev_hash": row[6 - 6],  # placeholder replaced below
            }
            body["prev_hash"] = row[7]
            expected = hashlib.sha256(_canonical(body).encode("utf-8")).hexdigest()
            if row[7] != prev:
                return {
                    "status": "broken",
                    "valid": False,
                    "entries": len(rows),
                    "broken_at": row[0],
                    "broken_at_index": index,
                    "reason": "prev_hash_mismatch",
                    "expected_prev": prev,
                    "stored_prev": row[7],
                }
            if expected != row[8]:
                return {
                    "status": "broken",
                    "valid": False,
                    "entries": len(rows),
                    "broken_at": row[0],
                    "broken_at_index": index,
                    "reason": "entry_hash_mismatch",
                    "expected": expected,
                    "stored": row[8],
                }
            if self.signing_key and row[9]:
                expected_sig = hmac.new(self.signing_key.encode(
                    "utf-8"), row[8].encode("utf-8"), hashlib.sha256).hexdigest()
                if not hmac.compare_digest(expected_sig, row[9]):
                    return {
                        "status": "broken",
                        "valid": False,
                        "entries": len(rows),
                        "broken_at": row[0],
                        "broken_at_index": index,
                        "reason": "signature_mismatch",
                    }
            prev = row[8]
        return {
            "status": "ok",
            "valid": True,
            "entries": len(rows),
            "head_hash": prev,
            "signing_enabled": bool(self.signing_key),
            "message": "Hash chain verified - no tampering detected",
        }

    # --------------------------------------------------------------- anchor

    def anchor(self, metadata: dict[str, Any] | None = None) -> dict[str, Any]:
        """Anchor the current chain head into the anchors table."""
        if self.conn is None:
            return {"status": "skipped"}
        row = self.conn.execute("SELECT COUNT(*) FROM evidence_ledger").fetchone()
        count = row[0] if row else 0
        head = self.head_hash()
        signature = None
        if self.signing_key:
            signature = hmac.new(
                self.signing_key.encode("utf-8"),
                f"{head}|{count}".encode("utf-8"),
                hashlib.sha256,
            ).hexdigest()
        self.conn.execute(
            """INSERT INTO evidence_anchors (anchored_at, ledger_head_hash, entry_count, signature, metadata_json)
               VALUES (?,?,?,?,?)""",
            (_now(), head, count, signature, json.dumps(metadata or {}, default=str)),
        )
        self.conn.commit()
        return {
            "status": "anchored",
            "head_hash": head,
            "entry_count": count,
            "signature": signature}

    def list_anchors(self, limit: int = 50) -> list[dict[str, Any]]:
        if self.conn is None:
            return []
        rows = self.conn.execute(
            "SELECT anchored_at, ledger_head_hash, entry_count, signature, metadata_json FROM evidence_anchors ORDER BY id DESC LIMIT ?",
            (max(1, min(int(limit), 500)),),
        ).fetchall()
        return [
            {
                "anchored_at": r[0],
                "ledger_head_hash": r[1],
                "entry_count": r[2],
                "signature": r[3],
                "metadata": json.loads(r[4]) if r[4] else {},
            }
            for r in rows
        ]

    def export_ledger(self, limit: int = 1000) -> dict[str, Any]:
        """Signed export of the ledger for audit / regulator delivery."""
        events = list(self.list_events(limit=limit))
        export = {
            "export_version": "1.0",
            "exported_at": _now(),
            "signing_enabled": bool(self.signing_key),
            "verification": self.verify_chain(),
            "anchors": self.list_anchors(),
            "events": list(reversed(events)),
        }
        canonical = _canonical({k: v for k, v in export.items() if k != "export_signature"})
        export["export_sha256"] = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        if self.signing_key:
            export["export_signature"] = {
                "algorithm": "HMAC-SHA256",
                "value": hmac.new(
                    self.signing_key.encode("utf-8"),
                    canonical.encode("utf-8"),
                    hashlib.sha256).hexdigest(),
            }
        return export
