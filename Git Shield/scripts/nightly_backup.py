"""Nightly SQLite backup with rotation (2026-12-30 resilience package).

Backs up data/gitshield.db via the sqlite3 ONLINE-BACKUP API (safe while
the server runs - no locking surprises), verifies the copy, and rotates:

    data/backups/gitshield_nightly_YYYYMMDD.db   (newest KEEP_NIGHTLY kept)
    data/backups/archive/                        (older nightlies MOVED here)

Rotation MOVES - it never deletes (project rule: nothing inside
`Git Shield/` is deleted). When the archive grows past ARCHIVE_WARN_GB
the script logs a disk-usage warning; pruning the archive is a human
decision.

Runs as a daily scheduled task (scripts/install_autostart.ps1, 03:30) or
manually:  .\\git-shield\\.venv\\Scripts\\python.exe scripts\\nightly_backup.py
Logs to data/logs/backup.log. Exit 0 = success, 1 = failure.
"""
from __future__ import annotations

import os
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DB = ROOT / "data" / "gitshield.db"
BACKUPS = ROOT / "data" / "backups"
ARCHIVE = BACKUPS / "archive"
LOG_DIR = ROOT / "data" / "logs"
LOG_FILE = LOG_DIR / "backup.log"

KEEP_NIGHTLY = int(os.getenv("GITSHIELD_KEEP_NIGHTLY", "14"))
ARCHIVE_WARN_GB = float(os.getenv("GITSHIELD_ARCHIVE_WARN_GB", "5"))
PREFIX = "gitshield_nightly_"


def log(msg: str) -> None:
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")
    line = f"{stamp} {msg}"
    try:
        with open(LOG_FILE, "a", encoding="utf-8") as fh:
            fh.write(line + "\n")
    except OSError:
        pass
    print(line, flush=True)


def rotate() -> list[str]:
    """Move nightlies older than the newest KEEP_NIGHTLY into archive/."""
    moved: list[str] = []
    nightlies = sorted(BACKUPS.glob(f"{PREFIX}*.db"))
    if len(nightlies) <= KEEP_NIGHTLY:
        return moved
    ARCHIVE.mkdir(parents=True, exist_ok=True)
    for old in nightlies[:-KEEP_NIGHTLY]:
        dest = ARCHIVE / old.name
        try:
            old.rename(dest)  # same volume: atomic move, never a delete
            moved.append(old.name)
        except OSError as exc:
            log(f"rotation move FAILED for {old.name}: {exc}")
    return moved


def archive_size_gb() -> float:
    if not ARCHIVE.exists():
        return 0.0
    total = sum(f.stat().st_size for f in ARCHIVE.glob("*.db"))
    return total / 1e9


def main() -> int:
    BACKUPS.mkdir(parents=True, exist_ok=True)
    if not DB.exists():
        log(f"ABORT: database not found at {DB}")
        return 1

    stamp = datetime.now(timezone.utc).strftime("%Y%m%d")
    dest = BACKUPS / f"{PREFIX}{stamp}.db"
    # Same-day re-run: back up over today's file (the newest state wins).
    try:
        src = sqlite3.connect(str(DB), timeout=60)
        dst = sqlite3.connect(str(dest), timeout=60)
        with dst:
            src.backup(dst)  # online-backup API: consistent even while live
        src.close()
        dst.close()
    except sqlite3.Error as exc:
        log(f"BACKUP FAILED: {exc}")
        return 1

    # Verify the copy is readable and structurally sound.
    try:
        chk = sqlite3.connect(str(dest), timeout=30)
        result = chk.execute("PRAGMA quick_check").fetchone()[0]
        chk.close()
    except sqlite3.Error as exc:
        log(f"BACKUP written but VERIFY FAILED: {exc}")
        return 1
    if result != "ok":
        log(f"BACKUP verify reported: {result}")
        return 1

    size_mb = dest.stat().st_size / 1e6
    moved = rotate()
    log(f"backup OK: {dest.name} ({size_mb:.1f} MB, quick_check=ok)")
    if moved:
        log(f"rotated {len(moved)} older nightly backup(s) to archive/: "
            + ", ".join(moved))
    warn = archive_size_gb()
    if warn > ARCHIVE_WARN_GB:
        log(f"WARNING: archive is {warn:.1f} GB (> {ARCHIVE_WARN_GB} GB) - "
            "pruning data/backups/archive/ is a human decision")
    return 0


if __name__ == "__main__":
    sys.exit(main())
