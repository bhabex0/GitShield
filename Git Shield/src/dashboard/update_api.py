"""Zip-upload self-update for GitShield (2026-12-30) - SUPER ADMIN ONLY.

Flow (built around the user's question: "upload the repo zip in settings,
platform auto-upgrades, file by file, without changing/removing anything"):

  1. POST /api/system/update/upload   - upload a GitHub repo zip; it is
     extracted to a STAGING area (never the live tree) with full safety
     guards (zip-slip, symlinks, size/count caps, protected paths skipped)
     and diffed FILE BY FILE against the live code tree.
  2. The diff report classifies every file: CHANGED / ADDED / UNCHANGED /
     DELETED (report-only!) / PROTECTED-SKIPPED. "Filter by own" = the
     platform's own state (.env, src/config.yaml, data/, git-shield/,
     AGENTS.md) is ALWAYS protected: never overwritten, never deleted.
  3. POST /api/system/update/apply    - explicit confirm("APPLY") required.
     Automatic backups first (DB via the sqlite backup API + every file
     that will be overwritten), then CHANGED+ADDED files are written.
     Upstream DELETIONS are reported but NEVER applied ("without removing
     anything" - the user's rule).
  4. POST /api/system/update/rollback - restore overwritten files from the
     backup and remove files the update added. The running database is
     NEVER overwritten in place (additive migrations are backward
     compatible; DB backups are kept in data/backups/ for a stopped-server
     restore).
  5. POST /api/system/update/install-deps - SEPARATE explicit action (pip
     installs are code execution; never bundled into apply).
  6. POST /api/system/update/restart  - best-effort detached restart
     (validated paths; GITSHIELD_UPDATE_RESTART_DISABLED=1 turns it off).

Every action is audited. RBAC: super_admin only. Nothing is ever faked:
bad zips, bad confirms, missing backups and failed restarts all report
honestly.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import sqlite3
import stat
import subprocess
import sys
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, File, HTTPException, UploadFile
from pydantic import BaseModel

from .auth import require_super_admin

router = APIRouter(prefix="/api/system/update", tags=["system-update"])

# --------------------------------------------------------------------------
# Safety constants (env-overridable mainly for tests)
# --------------------------------------------------------------------------
UPLOAD_MAX_MB = int(os.getenv("UPDATE_MAX_UPLOAD_MB", "200"))
EXTRACT_MAX_MB = int(os.getenv("UPDATE_MAX_EXTRACT_MB", "500"))
EXTRACT_MAX_FILES = int(os.getenv("UPDATE_MAX_FILES", "20000"))
KEEP_STAGING = 3

# The platform's OWN state - never overwritten, never deleted, ever.
# (src/config.yaml is the INSTANCE config with real identities - the zip's
# example config must never replace it. Enforced in code, tested.)
PROTECTED_EXACT = {"AGENTS.md", "src/config.yaml"}
PROTECTED_PREFIXES = ("data/", "git-shield/", ".git/", ".venv/", "node_modules/")
_JUNK_SEGMENTS = {"__pycache__", "node_modules", ".venv", ".git"}

_FALLBACK_CODE_DIRS = ("src", "sql", "scripts", "tests", "docs")
_FALLBACK_CODE_FILES = (
    "requirements.txt", "pyproject.toml", "setup.py", "Makefile",
    "Dockerfile", "pytest.ini", ".gitignore", "SECURITY.md", "README.md",
    "LICENSE",
)


def _code_root() -> Path:
    """The live GitShield code root (env-overridable for tests)."""
    return Path(os.getenv("GITSHIELD_CODE_ROOT",
                          str(Path(__file__).resolve().parents[2])))


def _updates_dir() -> Path:
    d = _code_root() / "data" / "updates"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _backups_dir() -> Path:
    d = _code_root() / "data" / "backups"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _is_protected(rel: str) -> bool:
    rel = rel.replace("\\", "/").lstrip("/")
    while rel.startswith("./"):
        rel = rel[2:]
    if rel in PROTECTED_EXACT:
        return True
    if rel.startswith(PROTECTED_PREFIXES):
        return True
    base = rel.rsplit("/", 1)[-1]
    if base.startswith(".env") and base != ".env.example":
        return True
    if "__pycache__" in rel or base.endswith(".pyc"):
        return True
    return False


def _is_junk(rel: str) -> bool:
    return any(seg in _JUNK_SEGMENTS for seg in rel.replace("\\", "/").split("/"))


def _safe_member_name(name: str) -> Optional[str]:
    """Normalize a zip member name; None = unsafe/reject."""
    n = name.replace("\\", "/")
    if not n or n.startswith("/") or "\\" in name:
        # Windows drive letters / absolute paths are rejected outright
        if len(n) > 1 and n[1] == ":" or n.startswith("/"):
            return None
    if os.path.isabs(n) or (len(n) > 1 and n[1] == ":"):
        return None
    parts = [p for p in n.split("/") if p not in ("", ".")]
    if any(p == ".." for p in parts):
        return None
    return "/".join(parts)


def _sha256_file(path: Path, cap_mb: int = 64) -> str:
    h = hashlib.sha256()
    total = 0
    with path.open("rb") as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
            total += len(chunk)
            if total > cap_mb * 1024 * 1024:
                return "oversize"  # huge files: treat as changed without full hash
    return h.hexdigest()


def _normalized_sha256(path: Path) -> Optional[str]:
    """sha256 of CRLF-normalized content; None when too big to read fully.

    Windows checkouts store CRLF while GitHub zips carry LF - identical
    content must NOT be classified as an update (line-ending noise would
    make every text file look changed)."""
    try:
        if path.stat().st_size > 16 * 1024 * 1024:
            return None
        data = path.read_bytes().replace(b"\r\n", b"\n")
    except OSError:
        return None
    return hashlib.sha256(data).hexdigest()


def _git(root: Path, *args: str) -> str:
    try:
        r = subprocess.run(["git", "-C", str(root), *args],
                           capture_output=True, text=True, timeout=30,
                           encoding="utf-8", errors="replace")
        return r.stdout.strip() if r.returncode == 0 else ""
    except Exception:
        return ""


def _tracked_files(root: Path) -> set:
    """Files that are part of the CODEBASE (tracked, or fallback walk).
    Untracked local state (data/, .venv/, git-shield/, ...) is never part
    of this set - it can never be classified as 'deleted upstream'."""
    out = _git(root, "ls-files", "-z")
    if out:
        names = {p for p in out.split("\0") if p}
        if names:
            return names
    fallback = set()
    for d in _FALLBACK_CODE_DIRS:
        dp = root / d
        if dp.exists():
            for p in dp.rglob("*"):
                if p.is_file() and not _is_junk(p.relative_to(root).as_posix()):
                    fallback.add(p.relative_to(root).as_posix())
    for f in _FALLBACK_CODE_FILES:
        if (root / f).exists():
            fallback.add(f)
    return fallback


def _cleanup_old_staging() -> None:
    stages = sorted(_updates_dir().glob("staging_*"), reverse=True)
    for old in stages[KEEP_STAGING:]:
        shutil.rmtree(old, ignore_errors=True)


def _audit(actor: str, event: str, entity_id: str, details: dict) -> None:
    try:
        from .audit import write_audit
        conn = sqlite3.connect(str(_code_root() / "data" / "gitshield.db"),
                               timeout=30)
        try:
            write_audit(conn, actor, event, "system_update", entity_id, details)
        finally:
            conn.close()
    except Exception:
        pass  # audit must never break the operation itself (logged upstream)


def _actor(current_user: dict) -> str:
    return str(current_user.get("id") or current_user.get("username") or "unknown")


def _validate_staging_id(staging_id: str) -> Path:
    if not staging_id or not staging_id.startswith("staging_"):
        raise HTTPException(status_code=400, detail="invalid staging id")
    tail = staging_id[len("staging_"):]
    if not tail.replace("_", "").isdigit():
        raise HTTPException(status_code=400, detail="invalid staging id")
    p = _updates_dir() / staging_id
    real = p.resolve()
    if not str(real).startswith(str(_updates_dir().resolve())) or not real.is_dir():
        raise HTTPException(status_code=404, detail="staging area not found")
    return p


# --------------------------------------------------------------------------
# Status
# --------------------------------------------------------------------------

@router.get("/status")
def update_status(current_user: dict = Depends(require_super_admin)):
    """Current version, last update, rollback points, staging areas."""
    root = _code_root()
    commit = _git(root, "rev-parse", "--short", "HEAD")
    branch = _git(root, "rev-parse", "--abbrev-ref", "HEAD")
    dirty = len([ln for ln in _git(root, "status", "--porcelain").splitlines()
                 if ln.strip()]) if _git(root, "rev-parse", "--git-dir") else -1
    last_update = None
    lu_path = _updates_dir() / "last_update.json"
    if lu_path.exists():
        try:
            last_update = json.loads(lu_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            last_update = {"error": "last_update.json unreadable"}
    code_backups = []
    for d in sorted(_updates_dir().glob("code_backup_*"), reverse=True):
        manifest = {}
        mpath = d / "manifest.json"
        if mpath.exists():
            try:
                manifest = json.loads(mpath.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                pass
        code_backups.append({
            "id": d.name,
            "at": manifest.get("at"),
            "changed": len(manifest.get("changed", [])),
            "added": len(manifest.get("added", [])),
            "db_backup": manifest.get("db_backup"),
        })
    db_backups = []
    for f in sorted(_backups_dir().glob("gitshield_pre_update_*.db"), reverse=True)[:5]:
        db_backups.append({"name": f.name,
                           "size_mb": round(f.stat().st_size / (1024 * 1024), 1),
                           "modified": datetime.fromtimestamp(
                               f.stat().st_mtime, tz=timezone.utc
                           ).strftime("%Y-%m-%dT%H:%M:%SZ")})
    staging = []
    for d in sorted(_updates_dir().glob("staging_*"), reverse=True):
        summary = {}
        dpath = d / "diff.json"
        if dpath.exists():
            try:
                diff = json.loads(dpath.read_text(encoding="utf-8"))
                summary = {"staging_id": d.name, "at": diff.get("at"),
                           "counts": diff.get("counts", {}),
                           "requirements_changed": diff.get("requirements_changed")}
            except (OSError, json.JSONDecodeError):
                summary = {"staging_id": d.name, "error": "diff.json unreadable"}
        else:
            summary = {"staging_id": d.name, "error": "no diff report"}
        staging.append(summary)
    return {
        "code_root": str(root),
        "commit": commit or None,
        "branch": branch or None,
        "dirty_files": dirty,
        "last_update": last_update,
        "code_backups": code_backups[:5],
        "db_backups": db_backups,
        "staging": staging,
        "protected_never_touched": sorted(PROTECTED_EXACT | set(PROTECTED_PREFIXES))
        + [".env* (except .env.example)", "__pycache__/, *.pyc"],
        "restart_disabled": os.getenv("GITSHIELD_UPDATE_RESTART_DISABLED") == "1",
        "caps": {"upload_mb": UPLOAD_MAX_MB, "extract_mb": EXTRACT_MAX_MB,
                 "extract_max_files": EXTRACT_MAX_FILES},
    }


# --------------------------------------------------------------------------
# Upload + diff preview
# --------------------------------------------------------------------------

@router.post("/upload")
async def upload_update(file: UploadFile = File(...),
                        current_user: dict = Depends(require_super_admin)):
    """Upload a repo zip -> safe staging extraction -> file-by-file diff."""
    ts = _stamp()
    incoming = _updates_dir() / f"incoming_{ts}.zip"
    total = 0
    try:
        with incoming.open("wb") as out:
            while True:
                chunk = await file.read(1 << 20)
                if not chunk:
                    break
                total += len(chunk)
                if total > UPLOAD_MAX_MB * 1024 * 1024:
                    out.close()
                    incoming.unlink(missing_ok=True)
                    raise HTTPException(
                        status_code=413,
                        detail=f"zip exceeds the {UPLOAD_MAX_MB} MB upload cap")
                out.write(chunk)
    except HTTPException:
        raise
    except Exception as exc:
        incoming.unlink(missing_ok=True)
        raise HTTPException(status_code=400,
                            detail=f"upload failed: {type(exc).__name__}: {exc}")

    try:
        zf = zipfile.ZipFile(incoming)
    except zipfile.BadZipFile:
        incoming.unlink(missing_ok=True)
        raise HTTPException(status_code=400,
                            detail="not a valid zip file - download the repo "
                                   "zip from GitHub (Code -> Download ZIP)")
    try:
        names = [n.replace("\\", "/") for n in zf.namelist()]
        # Locate the project root INSIDE the zip via the marker file. This
        # handles every real shape: a plain zip (root = ""), GitHub's
        # wrapper folder ("GitShield-main/") AND the nested layout of this
        # repo ("GitShield-main/Git Shield/" - the workspace root is the
        # GitHub repo, the project lives in a subfolder). Exactly ONE
        # candidate prefix is accepted; zero or several = honest refusal.
        marker = "src/dashboard/app.py"
        prefixes = set()
        for nn in names:
            if nn == marker or nn.endswith("/" + marker):
                # keep the trailing slash: "GitShield-main/" style prefixes
                prefixes.add("" if nn == marker else nn[: -len(marker)])
        if len(prefixes) == 1:
            root_prefix = next(iter(prefixes))
        elif not prefixes:
            # (the finally clause below closes zf and removes the incoming
            # file - unlinking here would hit a Windows lock, WinError 32)
            raise HTTPException(
                status_code=400,
                detail="this zip is not a GitShield repo (no folder contains "
                       "src/dashboard/app.py) - refusing to stage it")
        else:
            raise HTTPException(
                status_code=400,
                detail="ambiguous zip: the GitShield marker appears under "
                       "multiple folders - refusing to guess the project root")

        staging = _updates_dir() / f"staging_{ts}"
        staging.mkdir(parents=True, exist_ok=True)
        extracted = 0
        extracted_bytes = 0
        skipped_protected: List[str] = []
        skipped_unsafe: List[str] = []
        skipped_symlink: List[str] = []
        skipped_junk: List[str] = []
        skipped_outside_root: List[str] = []
        max_bytes = EXTRACT_MAX_MB * 1024 * 1024
        staging_real = staging.resolve()
        for member in zf.infolist():
            if member.is_dir():
                continue
            if extracted >= EXTRACT_MAX_FILES:
                skipped_unsafe.append(member.filename + " (file count cap)")
                continue
            # Strip the project root inside the zip (GitHub wrapper folder
            # and/or the nested "Git Shield/" layout) so staged paths match
            # the live tree. Members OUTSIDE the root (workspace-level files
            # like .github/ or a root AGENTS.md in a full-repo zip) are
            # skipped - an update only ever touches the project directory.
            raw = member.filename.replace("\\", "/")
            if root_prefix:
                if not raw.startswith(root_prefix):
                    skipped_outside_root.append(raw)
                    continue
                raw = raw[len(root_prefix):]
            rel = _safe_member_name(raw)
            if rel is None:
                skipped_unsafe.append(member.filename)
                continue
            if _is_junk(rel):
                skipped_junk.append(rel)
                continue
            if _is_protected(rel):
                skipped_protected.append(rel)
                continue
            # symlink members are never extracted (zip-slip class attack)
            mode = member.external_attr >> 16
            if mode and stat.S_ISLNK(mode):
                skipped_symlink.append(rel)
                continue
            extracted_bytes += member.file_size
            if extracted_bytes > max_bytes:
                skipped_unsafe.append(rel + " (size cap)")
                continue
            target = (staging / rel).resolve()
            if not str(target).startswith(str(staging_real) + os.sep):
                skipped_unsafe.append(member.filename + " (path escape)")
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(member) as src, open(target, "wb") as dst:
                shutil.copyfileobj(src, dst, 1 << 20)
            extracted += 1

        # ---- file-by-file diff against the live tree ----
        live = _code_root()
        tracked = _tracked_files(live)
        zip_rels = set()
        for p in staging.rglob("*"):
            if p.is_file():
                zip_rels.add(p.relative_to(staging).as_posix())
        changed, added, unchanged = [], [], []
        for rel in sorted(zip_rels):
            if _is_protected(rel) or _is_junk(rel):
                continue  # defensive: never diff-apply protected paths
            zpath = staging / rel
            lpath = live / rel
            if not lpath.exists():
                added.append(rel)
                continue
            if _sha256_file(zpath) == _sha256_file(lpath):
                unchanged.append(rel)
                continue
            # Secondary line-ending-insensitive check (CRLF vs LF is not an
            # update); genuine content differences still classify as changed.
            zn, ln = _normalized_sha256(zpath), _normalized_sha256(lpath)
            if zn is not None and zn == ln:
                unchanged.append(rel)
            else:
                changed.append(rel)
        deleted_reported = sorted(
            rel for rel in (tracked - zip_rels)
            if not _is_protected(rel) and not _is_junk(rel))
        requirements_changed = ("requirements.txt" in changed
                                or "requirements.txt" in added)
        diff = {
            "at": _utc_now(),
            "staging_id": staging.name,
            "zip_name": file.filename,
            "zip_bytes": total,
            "extracted_files": extracted,
            "counts": {
                "changed": len(changed), "added": len(added),
                "unchanged": len(unchanged),
                "deleted_reported": len(deleted_reported),
                "skipped_protected": len(skipped_protected),
                "skipped_unsafe": len(skipped_unsafe),
                "skipped_symlink": len(skipped_symlink),
                "skipped_outside_root": len(skipped_outside_root),
            },
            "changed": changed[:500], "added": added[:500],
            "deleted_reported": deleted_reported[:500],
            "skipped_protected_list": skipped_protected[:100],
            "skipped_unsafe_list": skipped_unsafe[:100],
            "skipped_outside_root_list": skipped_outside_root[:100],
            "requirements_changed": requirements_changed,
            "policy": {
                "deleted_files": "REPORTED ONLY - never removed (the user's "
                                 "'without removing anything' rule)",
                "protected": ".env*, src/config.yaml, data/**, git-shield/**, "
                             "AGENTS.md are never overwritten or deleted",
                "deps": "pip install is a SEPARATE explicit action",
            },
        }
        (staging / "diff.json").write_text(json.dumps(diff, indent=1),
                                           encoding="utf-8")
    finally:
        # The ZipFile handle MUST be closed before removing the incoming
        # file - Windows locks open files (WinError 32 otherwise). Runs on
        # every path: success, HTTPException (bad marker), unexpected error.
        try:
            zf.close()
        except Exception:
            pass
        incoming.unlink(missing_ok=True)
    _cleanup_old_staging()
    _audit(_actor(current_user), "system_update_uploaded", staging.name,
           {"zip": file.filename, "bytes": total,
            "counts": diff["counts"]})
    return diff


# --------------------------------------------------------------------------
# Apply
# --------------------------------------------------------------------------

class ApplyRequest(BaseModel):
    staging_id: str
    confirm: str


@router.post("/apply")
def apply_update(body: ApplyRequest,
                 current_user: dict = Depends(require_super_admin)):
    """Apply a staged update: backup first, then write CHANGED+ADDED files.
    Never deletes anything. Requires confirm == 'APPLY' (explicit intent)."""
    if body.confirm != "APPLY":
        raise HTTPException(
            status_code=400,
            detail="confirm must be exactly 'APPLY' - this action overwrites "
                   "code files (after automatic backups)")
    staging = _validate_staging_id(body.staging_id)
    diff_path = staging / "diff.json"
    if not diff_path.exists():
        raise HTTPException(status_code=400,
                            detail="no diff report in this staging area - "
                                   "upload the zip first")
    diff = json.loads(diff_path.read_text(encoding="utf-8"))
    live = _code_root()
    ts = _stamp()
    backup_dir = _updates_dir() / f"code_backup_{ts}"
    commit_before = _git(live, "rev-parse", "--short", "HEAD") or None

    # ---- automatic backups (DB + every file about to be overwritten) ----
    db_backup_name = None
    db_path = live / "data" / "gitshield.db"
    if db_path.exists():
        db_backup_name = f"gitshield_pre_update_{ts}.db"
        try:
            src = sqlite3.connect(str(db_path), timeout=30)
            dst = sqlite3.connect(str(_backups_dir() / db_backup_name))
            with dst:
                src.backup(dst)
            dst.close()
            src.close()
        except sqlite3.Error as exc:
            raise HTTPException(
                status_code=500,
                detail=f"database backup FAILED - refusing to apply without "
                       f"a backup: {exc}")
    backup_dir.mkdir(parents=True, exist_ok=True)
    changed = [r for r in diff.get("changed", []) if not _is_protected(r)]
    added = [r for r in diff.get("added", []) if not _is_protected(r)]
    backed_up = 0
    for rel in changed:
        src = live / rel
        if src.exists():
            dst = backup_dir / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst)
            backed_up += 1
    manifest = {
        "at": _utc_now(), "staging_id": staging.name,
        "commit_before": commit_before, "changed": changed, "added": added,
        "db_backup": db_backup_name,
        "counts": {"changed": len(changed), "added": len(added),
                   "backed_up": backed_up},
    }
    (backup_dir / "manifest.json").write_text(json.dumps(manifest, indent=1),
                                              encoding="utf-8")

    # ---- apply: write CHANGED + ADDED (never delete) ----
    applied = 0
    errors = []
    for rel in changed + added:
        src = staging / rel
        dst = live / rel
        try:
            if not src.exists():
                errors.append(f"{rel}: missing in staging")
                continue
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst)
            applied += 1
        except OSError as exc:
            errors.append(f"{rel}: {exc}")

    last = {
        "applied_at": _utc_now(), "staging_id": staging.name,
        "applied_files": applied, "counts": manifest["counts"],
        "commit_before": commit_before,
        "commit_after": _git(live, "rev-parse", "--short", "HEAD") or None,
        "db_backup": db_backup_name, "backup_dir": backup_dir.name,
        "restart_required": True,
        "deps_install_required": bool(diff.get("requirements_changed")),
        "errors": errors[:50],
    }
    (_updates_dir() / "last_update.json").write_text(
        json.dumps(last, indent=1), encoding="utf-8")
    _audit(_actor(current_user), "system_update_applied", staging.name,
           {"applied": applied, "changed": len(changed), "added": len(added),
            "db_backup": db_backup_name, "errors": len(errors)})
    return {
        "status": "applied" if not errors else "applied_with_errors",
        "applied_files": applied,
        "changed": len(changed), "added": len(added),
        "deleted_files_policy": "nothing was deleted (report-only)",
        "db_backup": db_backup_name, "backup_dir": backup_dir.name,
        "restart_required": True,
        "deps_install_required": bool(diff.get("requirements_changed")),
        "errors": errors[:50],
    }


# --------------------------------------------------------------------------
# Dependencies (separate explicit action - pip installs are code execution)
# --------------------------------------------------------------------------

@router.post("/install-deps")
def install_deps(body: Optional[dict] = None,
                 current_user: dict = Depends(require_super_admin)):
    """pip install -r requirements.txt from the LIVE tree. Explicit action,
    separate from apply, because installing packages executes code."""
    req = _code_root() / "requirements.txt"
    if not req.exists():
        raise HTTPException(status_code=400,
                            detail="requirements.txt not found in the live tree")
    try:
        r = subprocess.run(
            [sys.executable, "-m", "pip", "install", "-r", str(req)],
            cwd=str(_code_root()), capture_output=True, text=True,
            timeout=int(os.getenv("UPDATE_PIP_TIMEOUT", "900")),
            encoding="utf-8", errors="replace")
        tail = ((r.stdout or "") + (r.stderr or ""))[-3000:]
        _audit(_actor(current_user), "system_update_deps", "requirements.txt",
               {"returncode": r.returncode})
        return {"status": "ok" if r.returncode == 0 else "failed",
                "returncode": r.returncode, "output_tail": tail}
    except subprocess.TimeoutExpired:
        raise HTTPException(status_code=504,
                            detail="pip install timed out - check manually")
    except Exception as exc:
        raise HTTPException(status_code=500,
                            detail=f"{type(exc).__name__}: {exc}")


# --------------------------------------------------------------------------
# Rollback
# --------------------------------------------------------------------------

class RollbackRequest(BaseModel):
    backup_id: Optional[str] = None


@router.post("/rollback")
def rollback(body: RollbackRequest,
             current_user: dict = Depends(require_super_admin)):
    """Restore the code state from a pre-update backup.

    - CHANGED files: restored from the backup copy
    - ADDED files: removed (they did not exist before the update)
    - DELETED files: were never removed by apply, nothing to do
    - DATABASE: never overwritten while the server runs (additive
      migrations are backward compatible). DB backups are kept in
      data/backups/ - restore one manually with the server STOPPED if a
      future version ever needs it.
    """
    updates = _updates_dir()
    if body.backup_id:
        backup_dir = updates / body.backup_id
        if not body.backup_id.startswith("code_backup_"):
            raise HTTPException(status_code=400, detail="invalid backup id")
    else:
        candidates = sorted(updates.glob("code_backup_*"), reverse=True)
        if not candidates:
            raise HTTPException(status_code=404,
                                detail="no rollback points available")
        backup_dir = candidates[0]
    manifest_path = backup_dir / "manifest.json"
    if not manifest_path.exists():
        raise HTTPException(status_code=404,
                            detail="backup has no manifest - not restorable")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    live = _code_root()
    restored, removed, errors = 0, [], []
    for rel in manifest.get("changed", []):
        src = backup_dir / rel
        dst = live / rel
        try:
            if src.exists():
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src, dst)
                restored += 1
            else:
                errors.append(f"{rel}: backup copy missing")
        except OSError as exc:
            errors.append(f"{rel}: {exc}")
    for rel in manifest.get("added", []):
        dst = live / rel
        try:
            if dst.exists():
                dst.unlink()
                removed.append(rel)
        except OSError as exc:
            errors.append(f"{rel}: {exc}")
    _audit(_actor(current_user), "system_update_rolled_back", backup_dir.name,
           {"restored": restored, "removed": len(removed),
            "errors": len(errors)})
    return {
        "status": "rolled_back" if not errors else "rolled_back_with_errors",
        "backup_id": backup_dir.name,
        "restored_files": restored,
        "removed_added_files": removed[:100],
        "database": "untouched (backups kept in data/backups/ - restore with "
                    "the server stopped if ever needed)",
        "restart_required": True,
        "errors": errors[:50],
    }


# --------------------------------------------------------------------------
# Restart (best-effort, validated, disableable)
# --------------------------------------------------------------------------

@router.post("/restart")
def restart_server(current_user: dict = Depends(require_super_admin)):
    """Best-effort detached restart. The helper validates the python path
    and cwd BEFORE killing this process; on any doubt it refuses and the
    server keeps running (honest failure, no brick)."""
    if os.getenv("GITSHIELD_UPDATE_RESTART_DISABLED") == "1":
        raise HTTPException(
            status_code=503,
            detail="restart is disabled on this deployment "
                   "(GITSHIELD_UPDATE_RESTART_DISABLED=1) - restart manually")
    python = sys.executable
    if not Path(python).exists():
        raise HTTPException(status_code=400,
                            detail=f"python executable '{python}' not found - "
                                   "refusing to restart into a dead state")
    cwd = os.getcwd()
    if not Path(cwd).is_dir():
        raise HTTPException(status_code=400,
                            detail=f"working directory '{cwd}' not found")
    cmdline = _get_command_line()
    if not cmdline:
        raise HTTPException(
            status_code=500,
            detail="cannot determine the startup command line - restart "
                   "manually (the update is already on disk)")
    exe, args = _split_command_line(cmdline)
    if not Path(exe).exists():
        raise HTTPException(status_code=400,
                            detail=f"launcher '{exe}' not found - refusing")
    pid = os.getpid()
    bat = _updates_dir() / f"restart_{pid}.bat"
    bat.write_text(
        "@echo off\r\n"
        "timeout /t 3 /nobreak >nul\r\n"
        f"taskkill /PID {pid} /F\r\n"
        "timeout /t 2 /nobreak >nul\r\n"
        f'cd /d "{cwd}"\r\n'
        f'"{exe}" {args}\r\n',
        encoding="utf-8")
    try:
        creationflags = 0x00000008 | 0x00000200  # DETACHED | NEW_PROCESS_GROUP
        subprocess.Popen(["cmd.exe", "/c", str(bat)], creationflags=creationflags,
                         close_fds=True, cwd=cwd)
    except OSError as exc:
        bat.unlink(missing_ok=True)
        raise HTTPException(status_code=500,
                            detail=f"could not start restart helper: {exc}")
    _audit(_actor(current_user), "system_update_restart", str(pid), {})
    return {
        "status": "restarting",
        "note": "the server restarts in ~3 seconds; reload this page after "
                "it answers again. If it does not come back, start it "
                "manually - the update is safely on disk.",
    }


def _get_command_line() -> Optional[str]:
    if os.name == "nt":
        try:
            import ctypes
            GetCommandLineW = ctypes.windll.kernel32.GetCommandLineW
            GetCommandLineW.restype = ctypes.c_wchar_p
            return GetCommandLineW()
        except Exception:
            return None
    try:
        with open("/proc/self/cmdline", "rb") as f:
            return f.read().replace(b"\0", b" ").decode("utf-8", "replace").strip()
    except Exception:
        return None


def _split_command_line(cmdline: str):
    """Split '"exe" args' or 'exe args' into (exe, args)."""
    cmdline = cmdline.strip()
    if cmdline.startswith('"'):
        end = cmdline.find('"', 1)
        if end != -1:
            return cmdline[1:end], cmdline[end + 1:].strip()
    parts = cmdline.split(" ", 1)
    return parts[0], (parts[1] if len(parts) > 1 else "")