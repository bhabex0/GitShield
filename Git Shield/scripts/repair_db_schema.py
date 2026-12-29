#!/usr/bin/env python3
"""One-time schema-drift repair for self-hosted SQLite deployments.

Problem (found 2026-12-29): early deployments created tables from an older
sql/schema.sql that lacked DEFAULT clauses / had stricter NOT NULLs than the
current schema. CREATE TABLE IF NOT EXISTS never repairs an existing table,
so current code (written against the current schema, relying on its defaults)
crashes at runtime - e.g. scans.total_users NOT NULL without default killed
every scan with IntegrityError.

SQLite cannot add a DEFAULT to an existing column in place; the safe repair
is the documented table-rebuild procedure per drifted table:
  PRAGMA foreign_keys=OFF; PRAGMA legacy_alter_table=ON;
  ALTER TABLE t RENAME TO t__rebuild_old;   (FK refs elsewhere still say "t")
  CREATE TABLE t (<current schema.sql DDL>);
  INSERT INTO t (common cols) SELECT ... FROM t__rebuild_old;
  DROP TABLE t__rebuild_old;
then the full schema script runs (idempotent: recreates indexes etc.).

Safety: full DB backup first (data/backups/), row-count verification per
table before/after, transactional per table, dry-run mode supported.

Usage (from the "Git Shield" directory):
    .\\git-shield\\.venv\\Scripts\\python.exe scripts\\repair_db_schema.py [--dry-run]
"""
from __future__ import annotations

import os
import re
import shutil
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = ROOT / "sql" / "schema.sql"
DB = Path(os.getenv("GITSHIELD_REPAIR_DB", str(ROOT / "data" / "gitshield.db")))
DRY_RUN = "--dry-run" in sys.argv


def parse_schema(text: str) -> dict[str, dict]:
    """name -> {'ddl': full CREATE statement, 'cols': {col: (notnull, has_default)}}"""
    tables = {}
    for m in re.finditer(
        r"(CREATE TABLE IF NOT EXISTS (\w+)\s*\(.*?\)\s*;)", text, re.S
    ):
        stmt, name = m.group(1), m.group(2)
        cols = {}
        body = stmt[stmt.index("(") + 1: stmt.rindex(")")]
        for line in body.splitlines():
            line = re.sub(r"\s*--.*$", "", line.strip()).strip().rstrip(",")
            if not line:
                continue
            parts = re.split(r"[\s,]+", line, maxsplit=1)
            cname = parts[0]
            rest = parts[1] if len(parts) > 1 else ""
            if cname.upper() in ("CONSTRAINT", "FOREIGN", "PRIMARY", "UNIQUE", "CHECK"):
                continue
            cols[cname] = (
                "NOT NULL" in rest.upper(),
                "DEFAULT" in rest.upper() or "PRIMARY KEY" in rest.upper(),
            )
        tables[name] = {"ddl": stmt, "cols": cols}
    return tables


def live_cols(conn: sqlite3.Connection, table: str) -> dict[str, tuple[bool, bool]]:
    out = {}
    for r in conn.execute(f"PRAGMA table_info({table})").fetchall():
        cid, name, ctype, notnull, default, pk = r
        out[name] = (bool(notnull), default is not None or bool(pk))
    return out


def drifted_tables(conn: sqlite3.Connection, schema: dict[str, dict]) -> dict[str, list[str]]:
    drift = {}
    for t, meta in schema.items():
        live = live_cols(conn, t)
        if not live:
            continue  # absent - CREATE TABLE IF NOT EXISTS handles it
        mines = []
        for c, (ln, ld) in live.items():
            if c not in meta["cols"]:
                continue
            en, ed = meta["cols"][c]
            if ln and not ld and (not en or ed):
                mines.append(c)
        if mines:
            drift[t] = mines
    return drift


def rebuild_table(conn: sqlite3.Connection, table: str, meta: dict) -> tuple[int, int]:
    """Rebuild one table with the current DDL, preserving rows. Returns (before, after).

    NOTE: must run inside an explicit BEGIN/COMMIT with conn.isolation_level
    set to None (autocommit-off, manual control). conn.executescript() would
    implicitly COMMIT the pending transaction first, so a failed INSERT could
    not be rolled back and the RENAME would leave an orphan table (bug hit
    2026-12-29). Single statements via conn.execute() keep everything in the
    transaction.
    """
    before = conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
    live = live_cols(conn, table)
    common = [c for c in live if c in meta["cols"]]
    old = f"{table}__rebuild_old"
    conn.execute(f"ALTER TABLE {table} RENAME TO {old}")
    conn.execute(meta["ddl"].rstrip().rstrip(";"))
    collist = ", ".join(common)
    conn.execute(f"INSERT INTO {table} ({collist}) SELECT {collist} FROM {old}")
    conn.execute(f"DROP TABLE {old}")
    after = conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
    if before != after:
        raise RuntimeError(f"row count changed for {table}: {before} -> {after}")
    return before, after


def main() -> int:
    if not DB.exists():
        print(f"database not found: {DB}")
        return 1
    schema_text = SCHEMA.read_text(encoding="utf-8")
    schema = parse_schema(schema_text)

    # backup first - always
    backup_dir = ROOT / "data" / "backups"
    backup_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    backup_path = backup_dir / f"gitshield_pre_repair_{stamp}.db"
    src = sqlite3.connect(DB, isolation_level=None)  # manual BEGIN/COMMIT control
    dst = sqlite3.connect(backup_path)
    with dst:
        src.backup(dst)
    dst.close()
    print(f"backup written: {backup_path.relative_to(ROOT)}")

    drift = drifted_tables(src, schema)
    if not drift:
        print("no schema drift detected - nothing to repair")
        src.close()
        return 0
    print(f"\ndrifted tables ({len(drift)}):")
    for t, cols in drift.items():
        print(f"  {t}: {cols}")
    if DRY_RUN:
        print("\n--dry-run: no changes made")
        src.close()
        return 0

    # FK safety: legacy rename keeps other tables' FK references pointing at
    # the ORIGINAL name while we rebuild underneath it.
    src.execute("PRAGMA foreign_keys=OFF")
    src.execute("PRAGMA legacy_alter_table=ON")
    total_rows = 0
    for t, cols in drift.items():
        src.execute("BEGIN")
        try:
            before, after = rebuild_table(src, t, schema[t])
            src.execute("COMMIT")
            total_rows += after
            print(f"  rebuilt {t}: {before} rows preserved")
        except Exception:
            src.execute("ROLLBACK")
            raise
    src.execute("PRAGMA legacy_alter_table=OFF")

    # idempotent sweep: recreate any missing indexes/tables from the current schema
    src.executescript(schema_text)
    src.commit()

    # verify: no drift remains + integrity
    drift_after = drifted_tables(src, schema)
    integrity = src.execute("PRAGMA integrity_check").fetchone()[0]
    print(f"\npost-repair drift: {len(drift_after)} tables | integrity: {integrity}")
    print(f"rows preserved across rebuilds: {total_rows}")
    src.close()
    if drift_after or integrity != "ok":
        return 1
    print("REPAIR COMPLETE")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())