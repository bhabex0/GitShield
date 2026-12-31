"""Client Monitoring Profile leak-discovery engine (2026-12-30).

This module powers the "monitoring profile" feature: a client company
authorizes a *watchlist* of its own identifiers (email addresses / domains,
usernames, names, keywords, acronyms, repo names, file paths and known
sensitive-file hashes) plus an optional roster of its own users. GitShield
then hunts **public GitHub** for anything matching those identifiers and
records what it finds, so the client learns about an exposure *before* the
client's own users do.

Scope boundary (deliberate, 2026-12-30):
  * We detect **leaked client/company data** on public GitHub. Every record
    here is derived from public GitHub data (search results, commit metadata,
    file content) - nothing is invented.
  * We do **not** build a pipeline that resolves "does human X have a GitHub
    account?" for an arbitrary population. That is unreliable (GitHub exposes
    no public email->account resolver) and would be individual profiling,
    which this platform does not do. Attribution happens *reactively*: when a
    leak is found, the public commit/repo metadata (author email, GitHub
    login) is recorded, and the client matches the leaked data against its own
    authorized roster below.

Identifier types and how each is discovered:
  email         -> GitHub commit search ``author-email:<addr>`` (the account
                   actually committed publicly with that address). HIGH.
  email_domain  -> code search for the ``@domain`` string (configs, dumps,
                   docs). MEDIUM (a domain in public code is a candidate, not
                   proof of a leak).
  username      -> GitHub user search; the account's public repos become
                   candidate leak sources. MEDIUM.
  name          -> user search by display name. LOW (very ambiguous).
  keyword       -> code search + repo search. MEDIUM.
  acronym       -> code search + repo search. MEDIUM (short tokens are noisy).
  repo_name     -> repo search. MEDIUM.
  file_path     -> code search scoped to the path. MEDIUM.
  file_hash     -> the strongest true-positive signal: a candidate file's
                   content is fetched and SHA-256 compared against the
                   profile's known sensitive-file hashes. HIGH on exact match.
  data_pattern  -> accepted into the watchlist but honestly reported as
                   *deferred* (it belongs to the regex rules engine, which runs
                   over scanned repos, not GitHub search). Phase 2.

Honesty contract: without a configured GitHub token nothing is fetched and the
run reports ``skipped_no_token``; per-identifier-type failures are reported
per-type; empty results are an honest empty state. Evidence is always stored
redacted + hashed, never raw.
"""
from __future__ import annotations

import json
import logging
import os
import re
import sqlite3
import time
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Tuple

from .hasher import (finding_fingerprint, raw_evidence_digest, redact_evidence,
                     sha256_text)

_logger = logging.getLogger("gitshield.scanner.profile_discovery")

# --------------------------------------------------------------------------
# Identifier taxonomy
# --------------------------------------------------------------------------

IDENTIFIER_TYPES: Tuple[str, ...] = (
    "email", "email_domain", "username", "name", "keyword",
    "acronym", "repo_name", "file_path", "file_hash", "data_pattern",
)

# Types the discovery engine can actually act on via GitHub search today.
_SEARCHABLE_TYPES = frozenset(IDENTIFIER_TYPES) - {"data_pattern"}

_BASE_CONFIDENCE: Dict[str, float] = {
    "email": 0.90,          # the address itself committed publicly
    "email_domain": 0.62,   # domain string present in public code
    "username": 0.60,
    "name": 0.40,           # display names collide constantly
    "keyword": 0.55,
    "acronym": 0.48,        # short tokens are noisy
    "repo_name": 0.60,
    "file_path": 0.55,
    "file_hash": 0.97,      # exact content match - the true-positive anchor
    "data_pattern": 0.0,    # deferred
}

# Confidence band thresholds.
_BAND_HIGH = 0.80
_BAND_MEDIUM = 0.50

# Tiered pools for large watchlists (2026-12-31, the 10k+ scale requirement):
# TIER 1 = high-precision signals (exact-email commit attribution, account
# existence) - scanned EVERY run, up to half the query budget. TIER 2 = the
# other searchable types - rotated via persisted cursors with the remaining
# budget, so a 10k-identifier watchlist gets full coverage over successive
# runs instead of the same head-of-list identifiers starving the tail.
# file_hash is in neither pool: it rides the verification + audit passes.
_TIER1_TYPES = ("email", "username")

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

# Politeness / rate-limit budget for a single discovery run. GitHub's search
# endpoints are rate limited (30 req/min authenticated); we keep each run well
# under that and sleep between search calls.
_DEFAULT_MAX_QUERIES = 40
_SEARCH_SLEEP_SECONDS = 2.0


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


# --------------------------------------------------------------------------
# Schema (kept in sync with sql/schema.sql; ensure_profile_tables is the
# runtime safety net so the feature works on already-deployed databases)
# --------------------------------------------------------------------------

PROFILE_TABLES_DDL: Tuple[str, ...] = (
    """CREATE TABLE IF NOT EXISTS monitoring_profiles (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        profile_key TEXT NOT NULL UNIQUE,
        client_name TEXT NOT NULL,
        description TEXT,
        status TEXT NOT NULL DEFAULT 'active',
        auto_alert_verified INTEGER NOT NULL DEFAULT 1,
        last_discovery_at TEXT,
        last_discovery_new INTEGER DEFAULT 0,
        last_discovery_status TEXT,
        discovery_cursor_a INTEGER DEFAULT 0,
        discovery_cursor_b INTEGER DEFAULT 0,
        created_by TEXT,
        approved_by TEXT,
        approved_at TEXT,
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )""",
    """CREATE TABLE IF NOT EXISTS profile_identifiers (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        profile_id INTEGER NOT NULL,
        id_type TEXT NOT NULL,
        value TEXT NOT NULL,
        normalized_value TEXT NOT NULL,
        confidence_weight REAL NOT NULL DEFAULT 1.0,
        notes TEXT,
        active INTEGER NOT NULL DEFAULT 1,
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        UNIQUE(profile_id, id_type, normalized_value),
        FOREIGN KEY (profile_id) REFERENCES monitoring_profiles(id)
    )""",
    """CREATE INDEX IF NOT EXISTS idx_profile_identifiers_profile
        ON profile_identifiers(profile_id)""",
    """CREATE TABLE IF NOT EXISTS profile_user_roster (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        profile_id INTEGER NOT NULL,
        company_user_id TEXT NOT NULL,
        full_name TEXT,
        email TEXT,
        department TEXT,
        active INTEGER NOT NULL DEFAULT 1,
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        UNIQUE(profile_id, company_user_id),
        FOREIGN KEY (profile_id) REFERENCES monitoring_profiles(id)
    )""",
    """CREATE INDEX IF NOT EXISTS idx_profile_roster_profile
        ON profile_user_roster(profile_id)""",
    """CREATE INDEX IF NOT EXISTS idx_profile_roster_email
        ON profile_user_roster(email)""",
    """CREATE TABLE IF NOT EXISTS profile_discoveries (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        profile_id INTEGER NOT NULL,
        discovery_fingerprint TEXT NOT NULL UNIQUE,
        id_type TEXT NOT NULL,
        matched_identifier TEXT NOT NULL,
        source_repo TEXT,
        source_commit TEXT,
        source_file TEXT,
        source_url TEXT,
        author_email TEXT,
        author_login TEXT,
        evidence_redacted TEXT,
        evidence_sha256 TEXT,
        confidence REAL NOT NULL DEFAULT 0,
        confidence_band TEXT NOT NULL DEFAULT 'low',
        verification_method TEXT,
        status TEXT NOT NULL DEFAULT 'new',
        matched_roster_user_id INTEGER,
        notes TEXT,
        first_seen_at TEXT NOT NULL,
        last_seen_at TEXT NOT NULL,
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (profile_id) REFERENCES monitoring_profiles(id),
        FOREIGN KEY (matched_roster_user_id) REFERENCES profile_user_roster(id)
    )""",
    """CREATE INDEX IF NOT EXISTS idx_profile_discoveries_profile
        ON profile_discoveries(profile_id)""",
    """CREATE INDEX IF NOT EXISTS idx_profile_discoveries_status
        ON profile_discoveries(status)""",
    # Phase 2 (2026-12-30): alert-delivery log for confirmed / auto-alerted
    # discoveries. The core `alerts` table is findings-scoped (finding_id NOT
    # NULL); profile discoveries keep their own additive log so nothing in the
    # findings schema is abused.
    """CREATE TABLE IF NOT EXISTS profile_discovery_alerts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        profile_id INTEGER NOT NULL,
        discovery_id INTEGER NOT NULL,
        channel TEXT NOT NULL,
        target TEXT,
        status TEXT NOT NULL,
        error TEXT,
        payload_json TEXT,
        sent_at TEXT,
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (profile_id) REFERENCES monitoring_profiles(id),
        FOREIGN KEY (discovery_id) REFERENCES profile_discoveries(id)
    )""",
    """CREATE INDEX IF NOT EXISTS idx_profile_discovery_alerts_discovery
        ON profile_discovery_alerts(discovery_id)""",
    # Phase 2 (2026-12-31): direct-repo audit - repos the client points the
    # profile at for SHA-256 content comparison (the strongest true-positive
    # path; no keyword candidate source needed).
    """CREATE TABLE IF NOT EXISTS profile_audit_repos (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        profile_id INTEGER NOT NULL,
        repo_full_name TEXT NOT NULL,
        active INTEGER NOT NULL DEFAULT 1,
        last_audited_at TEXT,
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        UNIQUE(profile_id, repo_full_name),
        FOREIGN KEY (profile_id) REFERENCES monitoring_profiles(id)
    )""",
    """CREATE INDEX IF NOT EXISTS idx_profile_audit_repos_profile
        ON profile_audit_repos(profile_id)""",
)


def _ensure_column(conn: sqlite3.Connection, table: str, column: str,
                   ddl: str) -> None:
    """Additive column migration for already-deployed databases."""
    try:
        cols = [r[1] for r in conn.execute(f"PRAGMA table_info({table})").fetchall()]
        if column not in cols:
            conn.execute(ddl)
    except sqlite3.Error:
        pass  # table not created yet - the DDL above handles it


def ensure_profile_tables(conn: sqlite3.Connection) -> None:
    """Idempotently create the monitoring-profile tables (additive-only)."""
    for ddl in PROFILE_TABLES_DDL:
        try:
            conn.execute(ddl)
        except sqlite3.Error:  # pragma: no cover - defensive
            _logger.warning("Could not ensure monitoring-profile table: %s", ddl[:60])
    _ensure_column(
        conn, "monitoring_profiles", "auto_alert_verified",
        "ALTER TABLE monitoring_profiles ADD COLUMN auto_alert_verified "
        "INTEGER NOT NULL DEFAULT 1")
    # Phase-2 delta tracking (scheduled discovery) - additive on deployed DBs.
    _ensure_column(
        conn, "monitoring_profiles", "last_discovery_at",
        "ALTER TABLE monitoring_profiles ADD COLUMN last_discovery_at TEXT")
    _ensure_column(
        conn, "monitoring_profiles", "last_discovery_new",
        "ALTER TABLE monitoring_profiles ADD COLUMN last_discovery_new "
        "INTEGER DEFAULT 0")
    _ensure_column(
        conn, "monitoring_profiles", "last_discovery_status",
        "ALTER TABLE monitoring_profiles ADD COLUMN last_discovery_status TEXT")
    # Phase-3 scale (2026-12-31): tiered-pool cursors for large watchlists.
    _ensure_column(
        conn, "monitoring_profiles", "discovery_cursor_a",
        "ALTER TABLE monitoring_profiles ADD COLUMN discovery_cursor_a "
        "INTEGER DEFAULT 0")
    _ensure_column(
        conn, "monitoring_profiles", "discovery_cursor_b",
        "ALTER TABLE monitoring_profiles ADD COLUMN discovery_cursor_b "
        "INTEGER DEFAULT 0")
    conn.commit()


# --------------------------------------------------------------------------
# Identifier normalization
# --------------------------------------------------------------------------

def normalize_identifier(id_type: str, value: str) -> str:
    """Canonicalize an identifier for storage + dedupe.

    Raises ``ValueError`` for empty or structurally invalid values (e.g. a
    file_hash that is not 64 hex chars) so callers can reject honestly.
    """
    if id_type not in IDENTIFIER_TYPES:
        raise ValueError(f"unknown identifier type: {id_type!r}")
    raw = str(value or "").strip()
    if not raw:
        raise ValueError("identifier value is empty")

    if id_type == "email":
        norm = raw.lower()
        if "@" not in norm:
            raise ValueError(f"email identifier missing '@': {raw!r}")
        return norm

    if id_type == "email_domain":
        # Accept either a bare domain or a full address; keep the domain.
        norm = raw.lower()
        if "@" in norm:
            norm = norm.split("@")[-1]
        norm = norm.lstrip("@").strip()
        if not norm or "." not in norm:
            raise ValueError(f"email_domain identifier invalid: {raw!r}")
        return norm

    if id_type == "username":
        return raw.lstrip("@").lower()

    if id_type == "name":
        return " ".join(raw.split()).lower()

    if id_type in ("keyword", "acronym"):
        return " ".join(raw.split()).lower()

    if id_type == "repo_name":
        norm = raw.lower().strip("/")
        # Accept "owner/name" or a bare name; normalize to lowercase.
        return norm

    if id_type == "file_path":
        return raw.replace("\\", "/").strip("/").lower()

    if id_type == "file_hash":
        norm = raw.lower()
        if not _SHA256_RE.match(norm):
            raise ValueError(
                "file_hash must be a 64-char SHA-256 hex digest: "
                f"{raw!r}")
        return norm

    if id_type == "data_pattern":
        # Stored as-is (deferred engine); just case-fold + trim.
        return raw.lower()

    raise ValueError(f"unhandled identifier type: {id_type!r}")  # pragma: no cover


def confidence_band(confidence: float) -> str:
    if confidence >= _BAND_HIGH:
        return "high"
    if confidence >= _BAND_MEDIUM:
        return "medium"
    return "low"


# --------------------------------------------------------------------------
# Roster attribution (client's own authorized user list - the legitimate
# "confirm against the 10k+ users" step; matching happens here, on data the
# client supplied, never by resolving arbitrary people to GitHub accounts)
# --------------------------------------------------------------------------

def _build_roster_index(conn: sqlite3.Connection, profile_id: int) -> Dict[str, int]:
    """Map normalized email / full-name -> roster row id for one profile."""
    index: Dict[str, int] = {}
    ensure_profile_tables(conn)
    rows = conn.execute(
        """SELECT id, full_name, email FROM profile_user_roster
           WHERE profile_id=? AND active=1""",
        (profile_id,),
    ).fetchall()
    for row in rows:
        email = str(row["email"] or "").strip().lower()
        if email:
            index.setdefault(f"email::{email}", int(row["id"]))
        name = " ".join(str(row["full_name"] or "").split()).lower()
        if name:
            index.setdefault(f"name::{name}", int(row["id"]))
    return index


def attribute_to_roster(index: Dict[str, int], author_email: Optional[str],
                        author_name: Optional[str] = None) -> Optional[int]:
    """Return the roster row id a discovery's author maps to, or None."""
    if author_email:
        hit = index.get(f"email::{str(author_email).strip().lower()}")
        if hit is not None:
            return hit
    if author_name:
        name = " ".join(str(author_name).split()).lower()
        hit = index.get(f"name::{name}")
        if hit is not None:
            return hit
    return None


# --------------------------------------------------------------------------
# Discovery record construction + persistence
# --------------------------------------------------------------------------

def _discovery_fingerprint(profile_id: int, id_type: str, matched: str,
                           source_repo: Optional[str], source_commit: Optional[str],
                           source_file: Optional[str], evidence_sha256: str) -> str:
    payload = {
        "kind": "profile_discovery",
        "profile_id": profile_id,
        "id_type": id_type,
        "matched_identifier": matched,
        "source_repo": source_repo or "",
        "source_commit": source_commit or "",
        "source_file": source_file or "",
        "evidence_sha256": evidence_sha256,
    }
    return finding_fingerprint(payload)


def _upsert_discovery(conn: sqlite3.Connection, rec: Dict[str, Any]) -> Tuple[int, bool]:
    """Insert or refresh a discovery. Triage status is never downgraded by a
    re-run (confirmed/false_positive/ignored survive; last_seen refreshes)."""
    ensure_profile_tables(conn)
    now = utc_now()
    existing = conn.execute(
        "SELECT id, status FROM profile_discoveries WHERE discovery_fingerprint=?",
        (rec["discovery_fingerprint"],),
    ).fetchone()
    if existing:
        conn.execute(
            """UPDATE profile_discoveries
                   SET last_seen_at=?, evidence_redacted=?, evidence_sha256=?,
                       confidence=?, confidence_band=?, source_repo=?, source_commit=?,
                       source_file=?, source_url=?, author_email=?, author_login=?,
                       verification_method=?,
                       matched_roster_user_id=COALESCE(?, matched_roster_user_id),
                       updated_at=?
                 WHERE id=?""",
            (now, rec.get("evidence_redacted"), rec.get("evidence_sha256"),
             rec.get("confidence", 0.0), rec.get("confidence_band", "low"),
             rec.get("source_repo"), rec.get("source_commit"), rec.get("source_file"),
             rec.get("source_url"), rec.get("author_email"), rec.get("author_login"),
             rec.get("verification_method"), rec.get("matched_roster_user_id"),
             now, int(existing["id"])),
        )
        conn.commit()
        return int(existing["id"]), False
    # Named parameters: the status column is a literal 'new' and positional
    # ?-counting here is error-prone (21 columns, one literal), so we bind by
    # name - a miscount would fail loudly instead of silently shifting values.
    conn.execute(
        """INSERT INTO profile_discoveries
               (profile_id, discovery_fingerprint, id_type, matched_identifier,
                source_repo, source_commit, source_file, source_url, author_email,
                author_login, evidence_redacted, evidence_sha256, confidence,
                confidence_band, verification_method, status, matched_roster_user_id,
                notes, first_seen_at, last_seen_at, updated_at)
               VALUES (:profile_id, :discovery_fingerprint, :id_type,
                       :matched_identifier, :source_repo, :source_commit,
                       :source_file, :source_url, :author_email, :author_login,
                       :evidence_redacted, :evidence_sha256, :confidence,
                       :confidence_band, :verification_method, 'new',
                       :matched_roster_user_id, :notes, :first_seen_at,
                       :last_seen_at, :updated_at)""",
        {
            "profile_id": rec["profile_id"],
            "discovery_fingerprint": rec["discovery_fingerprint"],
            "id_type": rec["id_type"],
            "matched_identifier": rec["matched_identifier"],
            "source_repo": rec.get("source_repo"),
            "source_commit": rec.get("source_commit"),
            "source_file": rec.get("source_file"),
            "source_url": rec.get("source_url"),
            "author_email": rec.get("author_email"),
            "author_login": rec.get("author_login"),
            "evidence_redacted": rec.get("evidence_redacted"),
            "evidence_sha256": rec.get("evidence_sha256"),
            "confidence": rec.get("confidence", 0.0),
            "confidence_band": rec.get("confidence_band", "low"),
            "verification_method": rec.get("verification_method"),
            "matched_roster_user_id": rec.get("matched_roster_user_id"),
            "notes": rec.get("notes"),
            "first_seen_at": now,
            "last_seen_at": now,
            "updated_at": now,
        },
    )
    conn.commit()
    row = conn.execute(
        "SELECT id FROM profile_discoveries WHERE discovery_fingerprint=?",
        (rec["discovery_fingerprint"],),
    ).fetchone()
    return int(row["id"]), True


def _make_record(profile_id: int, id_type: str, matched: str, hit: Dict[str, Any],
                 confidence: float, verification: str,
                 roster_index: Dict[str, int]) -> Dict[str, Any]:
    raw_evidence = str(hit.get("evidence") or hit.get("source_url")
                       or hit.get("source_repo") or "")
    author_email = hit.get("author_email")
    author_name = hit.get("author_name")
    return {
        "profile_id": profile_id,
        "id_type": id_type,
        "matched_identifier": matched,
        "source_repo": hit.get("source_repo"),
        "source_commit": hit.get("source_commit"),
        "source_file": hit.get("source_file"),
        "source_url": hit.get("source_url") or hit.get("html_url"),
        "author_email": author_email,
        "author_login": hit.get("author_login"),
        "evidence_redacted": redact_evidence(raw_evidence),
        "evidence_sha256": raw_evidence_digest(raw_evidence),
        "confidence": round(min(max(confidence, 0.0), 1.0), 3),
        "confidence_band": confidence_band(confidence),
        "verification_method": verification,
        "matched_roster_user_id": attribute_to_roster(
            roster_index, author_email, author_name),
        "discovery_fingerprint": _discovery_fingerprint(
            profile_id, id_type, matched, hit.get("source_repo"),
            hit.get("source_commit"), hit.get("source_file"),
            raw_evidence_digest(raw_evidence)),
    }


# --------------------------------------------------------------------------
# Per-type candidate generators (each yields hit dicts)
# --------------------------------------------------------------------------

def _candidates_email(gh: Any, value: str, budget: Dict[str, int]) -> Iterable[Dict[str, Any]]:
    if budget["queries"] <= 0:
        return
    budget["queries"] -= 1
    commits = gh.search_commits(f"author-email:{value}", max_pages=1)
    for c in commits:
        yield {
            "source_repo": c.get("repo_full_name"),
            "source_commit": c.get("sha"),
            "source_file": None,
            "source_url": c.get("html_url"),
            "author_email": c.get("author_email"),
            "author_name": c.get("author_name"),
            "author_login": c.get("author_login"),
            "evidence": c.get("message"),
        }


def _candidates_code(gh: Any, query: str, budget: Dict[str, int],
                     max_pages: int = 1) -> Iterable[Dict[str, Any]]:
    if budget["queries"] <= 0:
        return
    budget["queries"] -= 1
    for item in gh.search_code(query, max_pages=max_pages):
        yield {
            "source_repo": item.get("repo_full_name"),
            "source_commit": None,
            "source_file": item.get("path"),
            "source_url": item.get("html_url"),
            "author_email": None,
            "author_login": item.get("repo_owner"),
            "evidence": f"code match in {item.get('repo_full_name')}/{item.get('path')}",
            "_blob_sha": item.get("sha"),
        }


def _candidates_username(gh: Any, value: str, budget: Dict[str, int]) -> Iterable[Dict[str, Any]]:
    if budget["queries"] <= 0:
        return
    budget["queries"] -= 1
    for user in gh.search_users_and_orgs(value, limit=5):
        yield {
            "source_repo": None,
            "source_commit": None,
            "source_file": None,
            "source_url": user.get("html_url"),
            "author_email": None,
            "author_login": user.get("login"),
            "evidence": f"github account '{user.get('login')}' matches username "
                        f"({user.get('public_repos')} public repos)",
        }


def _candidates_repo_name(gh: Any, value: str, budget: Dict[str, int]) -> Iterable[Dict[str, Any]]:
    if budget["queries"] <= 0:
        return
    budget["queries"] -= 1
    for repo in gh.search_repos(value, per_page=10):
        yield {
            "source_repo": repo.get("full_name"),
            "source_commit": None,
            "source_file": None,
            "source_url": repo.get("html_url"),
            "author_email": None,
            "author_login": (repo.get("full_name") or "/").split("/")[0],
            "evidence": f"repo '{repo.get('full_name')}' matches repo_name "
                        f"({(repo.get('description') or '')[:80]})",
        }


# --------------------------------------------------------------------------
# File-hash verification (the true-positive anchor)
# --------------------------------------------------------------------------

def verify_candidate_hashes(conn: sqlite3.Connection, gh: Any, profile_id: int,
                            budget: Dict[str, int]) -> List[Dict[str, Any]]:
    """Fetch the content of code-search candidate blobs and compare SHA-256
    against the profile's known sensitive-file hashes. Returns high-confidence
    discovery records for exact matches."""
    ensure_profile_tables(conn)
    hashes = [r["normalized_value"] for r in conn.execute(
        """SELECT normalized_value FROM profile_identifiers
           WHERE profile_id=? AND id_type='file_hash' AND active=1""",
        (profile_id,),
    ).fetchall()]
    if not hashes:
        return []
    hash_set = set(hashes)
    roster_index = _build_roster_index(conn, profile_id)

    verified: List[Dict[str, Any]] = []
    # Candidate blobs: recent code-search hits already stored as discoveries is
    # not enough (we need the blob sha). Re-run a bounded code search across the
    # profile's keyword/repo_name/path identifiers to collect candidate blobs.
    cand_ids = conn.execute(
        """SELECT id_type, normalized_value FROM profile_identifiers
           WHERE profile_id=? AND id_type IN ('keyword','repo_name','file_path')
             AND active=1 LIMIT 5""", (profile_id,),
    ).fetchall()
    for cid in cand_ids:
        if budget["queries"] <= 0:
            break
        query = _search_query_for(cid["id_type"], cid["normalized_value"])
        if not query:
            continue
        budget["queries"] -= 1
        try:
            hits = gh.search_code(query, max_pages=1)
        except Exception as exc:  # honest per-query error
            _logger.warning("hash-verify candidate search failed: %s", exc)
            continue
        for item in hits[:20]:
            blob_sha = item.get("sha")
            repo = item.get("repo_full_name")
            if not blob_sha or not repo:
                continue
            if budget["queries"] <= 0:
                break
            try:
                content = gh.get_blob_text(repo, blob_sha)
            except Exception:
                content = None
            if content is None:
                continue
            digest = sha256_text(content)  # top-level import (hasher)
            if digest in hash_set:
                hit = {
                    "source_repo": repo,
                    "source_commit": None,
                    "source_file": item.get("path"),
                    "source_url": item.get("html_url"),
                    "author_email": None,
                    "author_login": (repo or "/").split("/")[0],
                    "evidence": f"exact SHA-256 match of a known sensitive file "
                                f"({item.get('path')})",
                }
                verified.append(_make_record(
                    profile_id, "file_hash", digest, hit,
                    _BASE_CONFIDENCE["file_hash"], "hash_verified", roster_index))
    return verified


def _search_query_for(id_type: str, value: str) -> Optional[str]:
    if id_type == "keyword":
        return f'"{value}"'
    if id_type == "repo_name":
        return value
    if id_type == "file_path":
        return f"path:{value}"
    return None


# --------------------------------------------------------------------------
# Orchestrator
# --------------------------------------------------------------------------

def run_profile_discovery(conn: sqlite3.Connection, gh: Any, profile_id: int,
                          max_queries: int = _DEFAULT_MAX_QUERIES,
                          token: Optional[str] = None) -> Dict[str, Any]:
    """Run one discovery pass for a monitoring profile. Returns an honest
    summary; never fabricates results. ``gh`` is any object exposing
    search_commits / search_code / search_users_and_orgs / search_repos /
    get_blob_text (the real GitHubClient, or a test double)."""
    ensure_profile_tables(conn)
    profile = conn.execute(
        "SELECT * FROM monitoring_profiles WHERE id=?", (profile_id,)
    ).fetchone()
    if profile is None:
        raise ValueError(f"monitoring profile {profile_id} not found")

    summary: Dict[str, Any] = {
        "profile_id": profile_id,
        "profile_key": profile["profile_key"],
        "client_name": profile["client_name"],
        "ran_at": utc_now(),
        "identifiers_total": 0,
        "identifiers_by_type": {},
        "queries_executed": 0,
        "new_discoveries": 0,
        "refreshed_discoveries": 0,
        "by_confidence": {"high": 0, "medium": 0, "low": 0},
        "roster_matched": 0,
        "by_type": {},
        "notes": [],
    }

    if str(profile["status"]).lower() != "active":
        summary["notes"].append("profile is not active - nothing was scanned")
        return summary

    id_rows = conn.execute(
        """SELECT id_type, value, normalized_value, confidence_weight
           FROM profile_identifiers WHERE profile_id=? AND active=1
           ORDER BY id_type, id""", (profile_id,),
    ).fetchall()
    summary["identifiers_total"] = len(id_rows)
    n_audit_repos = int(conn.execute(
        "SELECT COUNT(*) FROM profile_audit_repos "
        "WHERE profile_id=? AND active=1", (profile_id,)).fetchone()[0])
    if not id_rows and n_audit_repos == 0:
        summary["notes"].append(
            "no active identifiers on this profile - nothing to hunt for")
        return summary

    by_type: Dict[str, List[Dict[str, Any]]] = {}
    for row in id_rows:
        by_type.setdefault(row["id_type"], []).append(dict(row))
        summary["identifiers_by_type"][row["id_type"]] = \
            summary["identifiers_by_type"].get(row["id_type"], 0) + 1

    roster_index = _build_roster_index(conn, profile_id)
    budget = {"queries": max_queries}

    # No token -> honest no-op (never touch the network, never simulate).
    if token is None or gh is None:
        for t in by_type:
            summary["by_type"][t] = {"candidates": 0, "status": "skipped_no_token",
                                     "error": "GITHUB_TOKEN not configured"}
        summary["notes"].append(
            "No GITHUB_TOKEN configured - nothing was fetched; nothing is "
            "simulated. Configure a token to run discovery.")
        return summary

    # Per-type honest statuses first (deferred / unsupported), then the
    # searchable types are processed through the tiered pools below.
    for id_type in by_type:
        type_summary: Dict[str, Any] = {"candidates": 0, "status": "ok", "error": None}
        summary["by_type"][id_type] = type_summary
        if id_type == "data_pattern":
            type_summary["status"] = "deferred"
            type_summary["error"] = (
                "data_pattern rules belong to the regex rules engine over "
                "scanned repos, not GitHub search; deferred to phase 2")
        elif id_type not in _SEARCHABLE_TYPES:
            type_summary["status"] = "error"
            type_summary["error"] = f"unsupported identifier type {id_type!r}"

    # ---- Tiered pools + cursor rotation (10k+ scale, 2026-12-31) ----
    # Tier 1 (email/username): high-precision, EVERY run, up to half the
    # budget. Tier 2 (the other searchable types; file_hash rides the
    # verification/audit passes instead): rotated via persisted cursors with
    # the remaining budget. Small watchlists (< budget) are fully scanned
    # every run exactly as before - the pools only bite at scale.
    tier1_rows: List[Dict[str, Any]] = []
    tier2_rows: List[Dict[str, Any]] = []
    for id_type, rows in by_type.items():
        if id_type not in _SEARCHABLE_TYPES or id_type == "data_pattern":
            continue
        if id_type in _TIER1_TYPES:
            tier1_rows.extend(rows)
        elif id_type != "file_hash":
            tier2_rows.extend(rows)

    def _process_row(row: Dict[str, Any]) -> None:
        id_type = row["id_type"]
        type_summary = summary["by_type"].get(
            id_type) or {"candidates": 0, "status": "ok", "error": None}
        summary["by_type"][id_type] = type_summary
        matched = row["normalized_value"]
        weight = float(row.get("confidence_weight") or 1.0)
        base = _BASE_CONFIDENCE.get(id_type, 0.5)
        try:
            if id_type == "email":
                gen = _candidates_email(gh, matched, budget)
            elif id_type == "email_domain":
                gen = _candidates_code(gh, f'"{matched}"', budget)
            elif id_type == "username":
                gen = _candidates_username(gh, matched, budget)
            elif id_type == "name":
                gen = _candidates_username(gh, matched, budget)
            elif id_type in ("keyword", "acronym"):
                gen = _candidates_code(gh, f'"{matched}"', budget)
            elif id_type == "repo_name":
                gen = _candidates_repo_name(gh, matched, budget)
            elif id_type == "file_path":
                gen = _candidates_code(gh, f"path:{matched}", budget)
            else:  # pragma: no cover - guarded above
                return
            for hit in gen:
                if budget["queries"] < 0:
                    break
                rec = _make_record(profile_id, id_type, matched, hit,
                                   base * weight, "search_candidate",
                                   roster_index)
                _id, is_new = _upsert_discovery(conn, rec)
                type_summary["candidates"] += 1
                summary["new_discoveries" if is_new else "refreshed_discoveries"] += 1
                summary["by_confidence"][rec["confidence_band"]] += 1
                if rec["matched_roster_user_id"] is not None:
                    summary["roster_matched"] += 1
                time.sleep(_SEARCH_SLEEP_SECONDS)
        except Exception as exc:  # honest per-identifier error, keep going
            type_summary["status"] = "error"
            type_summary["error"] = str(exc)[:200]
            _logger.warning("discovery %s=%s failed: %s", id_type, matched, exc)

    def _run_pool(rows: List[Dict[str, Any]], cursor: int, cap: int
                  ) -> Tuple[int, int]:
        """Process up to `cap` rows starting at `cursor` (wrapping), bounded
        by the shared query budget. Returns (processed, new_cursor)."""
        if not rows:
            return 0, 0
        n = len(rows)
        idx = int(cursor or 0) % n
        processed = 0
        for _ in range(min(cap, n)):
            if budget["queries"] <= 0:
                break
            _process_row(rows[idx])
            idx = (idx + 1) % n
            processed += 1
        return processed, idx

    a_cap = min(len(tier1_rows), max(1, max_queries // 2)) if tier1_rows else 0
    a_processed, new_cursor_a = _run_pool(
        tier1_rows, profile["discovery_cursor_a"], a_cap)
    b_processed, new_cursor_b = _run_pool(
        tier2_rows, profile["discovery_cursor_b"], len(tier2_rows))
    conn.execute(
        """UPDATE monitoring_profiles SET discovery_cursor_a=?,
               discovery_cursor_b=?, updated_at=? WHERE id=?""",
        (new_cursor_a, new_cursor_b, utc_now(), profile_id))
    conn.commit()
    if budget["queries"] <= 0 and (a_processed + b_processed) < \
            (len(tier1_rows) + len(tier2_rows)):
        summary["notes"].append(
            "query budget exhausted mid-run - the remaining identifiers keep "
            "their place in the rotation and are picked up next run")
    summary["coverage"] = {
        "tier1_total": len(tier1_rows),
        "tier1_scanned": a_processed,
        "tier1_cursor": new_cursor_a,
        "tier2_total": len(tier2_rows),
        "tier2_scanned": b_processed,
        "tier2_cursor": new_cursor_b,
        "budget": max_queries,
        "queries_left": budget["queries"],
    }

    # Hash verification pass (strongest true-positive signal).
    try:
        verified = verify_candidate_hashes(conn, gh, profile_id, budget)
        for rec in verified:
            _id, is_new = _upsert_discovery(conn, rec)
            summary["new_discoveries" if is_new else "refreshed_discoveries"] += 1
            summary["by_confidence"][rec["confidence_band"]] += 1
            if rec["matched_roster_user_id"] is not None:
                summary["roster_matched"] += 1
            summary["by_type"].setdefault(
                "file_hash", {"candidates": 0, "status": "ok", "error": None})
            summary["by_type"]["file_hash"]["candidates"] += 1
    except Exception as exc:  # honest
        summary["notes"].append(f"hash-verification pass failed: {str(exc)[:160]}")

    # Phase 2 (2026-12-31): direct-repo audit - repos the client pointed this
    # profile at get a full SHA-256 content comparison (no candidate source
    # needed). Honest per-repo status; bounded by PROFILE_AUDIT_MAX_BLOBS.
    try:
        audit_summary = audit_profile_repos(conn, gh, profile_id)
        if audit_summary.get("audit_repos"):
            summary["audit"] = audit_summary
            summary["new_discoveries"] += int(audit_summary.get("new_matches", 0))
            summary["by_confidence"]["high"] += int(audit_summary.get("matches", 0))
    except Exception as exc:  # honest
        summary["notes"].append(f"audit pass failed: {str(exc)[:160]}")

    summary["queries_executed"] = max_queries - budget["queries"]
    return summary


# --------------------------------------------------------------------------
# Phase 2 (2026-12-30): confirmed-discovery alerting
#
# Alerts go through the SAME multi-channel Notifier the main scan pipeline
# uses (email / Slack / Teams / webhook, same config + env). Delivery is
# logged in profile_discovery_alerts (additive) because the core `alerts`
# table is findings-scoped. A discovery alerts ONCE: a 'sent' row suppresses
# re-alerting on later re-runs / re-triages.
# --------------------------------------------------------------------------

def severity_for_discovery(discovery: Dict[str, Any]) -> str:
    """Map a discovery to an alert severity. An exact SHA-256 content match
    of a known sensitive file is the strongest true-positive signal we have
    and alerts as critical; everything else follows the confidence band."""
    if (discovery.get("verification_method") or "") == "hash_verified":
        return "critical"
    # Unknown/missing band -> conservative "medium" (never silently under-alert)
    band = str(discovery.get("confidence_band") or "").lower()
    return {"high": "high", "medium": "medium", "low": "low"}.get(band, "medium")


def discovery_to_alert_payload(profile: Dict[str, Any],
                               discovery: Dict[str, Any],
                               company_user_id: Optional[str] = None) -> Dict[str, Any]:
    """Finding-shaped payload for Notifier.send (the email/Slack/Teams/webhook
    builders read these keys). Evidence stays redacted; the raw match is never
    included - only the (client-supplied) identifier and redacted evidence."""
    file_path = (discovery.get("source_file")
                 or (f"commit {(discovery.get('source_commit') or '')[:12]}"
                     if discovery.get("source_commit") else "n/a"))
    return {
        "rule_name": f"Monitoring profile discovery: {discovery.get('id_type')}",
        "category": "monitoring_profile",
        "severity": severity_for_discovery(discovery),
        "company_user_id": company_user_id or "",
        "github_user": discovery.get("author_login") or "",
        "repository": discovery.get("source_repo") or "",
        "file_path": file_path,
        "file_url": discovery.get("source_url") or "",
        "commit_sha": discovery.get("source_commit") or "",
        "file_hash_sha256": discovery.get("evidence_sha256") or "",
        "evidence_redacted": discovery.get("evidence_redacted") or "***REDACTED***",
        "recommended_action": ("Review the exposure; request removal from the "
                               "repository owner; rotate any credentials found "
                               "in the leaked content."),
        "event_type": "profile_discovery",
        "source": "monitoring_profile",
        "profile_key": profile.get("profile_key"),
        "profile_id": discovery.get("profile_id"),
        "discovery_id": discovery.get("id"),
        "matched_identifier": discovery.get("matched_identifier"),
        "confidence_band": discovery.get("confidence_band"),
        "verification_method": discovery.get("verification_method") or "",
    }


def already_alerted(conn: sqlite3.Connection, discovery_id: int) -> bool:
    """True when this discovery already has a SENT alert (no re-alerting)."""
    ensure_profile_tables(conn)
    row = conn.execute(
        """SELECT 1 FROM profile_discovery_alerts
           WHERE discovery_id=? AND status='sent' LIMIT 1""",
        (discovery_id,)).fetchone()
    return row is not None


def pending_auto_alerts(conn: sqlite3.Connection, profile_id: int,
                        limit: int = 20) -> List[Dict[str, Any]]:
    """Hash-verified high-confidence discoveries that have never been alerted
    and are still untriaged ('new'). Capped per run to protect the channel."""
    ensure_profile_tables(conn)
    rows = conn.execute(
        """SELECT d.* FROM profile_discoveries d
           WHERE d.profile_id=?
             AND d.verification_method='hash_verified'
             AND d.confidence_band='high'
             AND d.status='new'
             AND d.id NOT IN (SELECT discovery_id FROM profile_discovery_alerts
                              WHERE status='sent')
           ORDER BY d.confidence DESC, d.id LIMIT ?""",
        (profile_id, max(1, min(int(limit), 100))),
    ).fetchall()
    return [dict(r) for r in rows]


def send_discovery_alert(conn: sqlite3.Connection, profile: Dict[str, Any],
                         discovery: Dict[str, Any],
                         notifier: Any) -> List[Dict[str, Any]]:
    """Alert on one discovery through the shared Notifier and log delivery.

    ``notifier`` is injected (the real Notifier, or a test double). Honest
    statuses: skipped_already_alerted (dedupe), skipped_disabled (alerting
    not configured - recorded, nothing sent), plus per-channel sent/failed
    results from the notifier itself.
    """
    ensure_profile_tables(conn)
    discovery_id = int(discovery["id"])
    now = utc_now()

    if already_alerted(conn, discovery_id):
        return [{"channel": "-", "target": "-",
                 "status": "skipped_already_alerted", "error": None}]

    company_user_id = None
    if discovery.get("matched_roster_user_id"):
        row = conn.execute(
            "SELECT company_user_id FROM profile_user_roster WHERE id=?",
            (discovery["matched_roster_user_id"],)).fetchone()
        company_user_id = row["company_user_id"] if row else None
    payload = discovery_to_alert_payload(profile, discovery, company_user_id)
    payload_json = json.dumps(payload, ensure_ascii=False)[:20000]

    def _log(channel: str, target: str, status: str,
             error: Optional[str], sent_at: Optional[str]) -> None:
        conn.execute(
            """INSERT INTO profile_discovery_alerts
                   (profile_id, discovery_id, channel, target, status, error,
                    payload_json, sent_at, created_at)
               VALUES (?,?,?,?,?,?,?,?,?)""",
            (int(profile["id"]), discovery_id, channel, target, status, error,
             payload_json, sent_at, now),
        )
        conn.commit()

    if notifier is None or not notifier.is_enabled():
        _log("-", "-", "skipped_disabled",
             "alerting not configured/enabled (check alerting config + SMTP/webhooks)",
             None)
        return [{"channel": "-", "target": "-", "status": "skipped_disabled",
                 "error": "alerting not enabled"}]

    results: List[Dict[str, Any]] = []
    try:
        results = notifier.send(payload)
    except Exception as exc:  # honest failure, logged per channel below
        _log("-", "-", "failed", str(exc)[:300], None)
        return [{"channel": "-", "target": "-", "status": "failed",
                 "error": str(exc)[:300]}]
    for r in results:
        status = str(r.get("status") or "failed")
        _log(str(r.get("channel") or "-"), str(r.get("target") or "-"),
             status, (r.get("error") and str(r.get("error"))[:300]) or None,
             now if status == "sent" else None)
    return results


# --------------------------------------------------------------------------
# Phase 2 (2026-12-31): scheduled delta discovery + direct-repo audit
# --------------------------------------------------------------------------

def auto_alert_verified(conn: sqlite3.Connection, profile: Dict[str, Any],
                        notifier_factory: Any, limit: int = 20) -> int:
    """Auto-alert untriaged hash-verified high-confidence discoveries - the
    strongest true positives - without waiting for human triage. Returns the
    number of discoveries that received a SENT alert. The notifier is built
    lazily (only when there is something to alert). Shared by the API
    discovery endpoint and the scheduled loop so both behave identically."""
    pid = int(profile["id"])
    count = 0
    notifier = None
    for disc in pending_auto_alerts(conn, pid, limit=limit):
        if notifier is None:
            notifier = notifier_factory()
        results = send_discovery_alert(conn, profile, disc, notifier)
        if any(r.get("status") == "sent" for r in results):
            count += 1
    return count


def audit_profile_repos(conn: sqlite3.Connection, gh: Any, profile_id: int,
                        max_blobs: Optional[int] = None,
                        max_file_kb: Optional[int] = None) -> Dict[str, Any]:
    """Direct-repo audit: for every repo the client pointed this profile at,
    fetch the default-branch tree and SHA-256-compare file contents against
    the profile's known sensitive-file hashes. This is the strongest
    true-positive path and needs no keyword candidate source.

    Boundaries and honesty:
      * blobs are deduped by git blob sha within a run (content-addressed -
        identical files are fetched once);
      * files over PROFILE_AUDIT_MAX_FILE_KB (default 1024) are skipped and
        counted; the whole run is capped at PROFILE_AUDIT_MAX_BLOBS
        (default 1500) - a capped run is reported 'partial', never silently
        complete;
      * binary/unreadable blobs are skipped and counted (hash comparison is
        over UTF-8-decoded content);
      * GitHub-truncated trees are reported per repo.
    """
    ensure_profile_tables(conn)
    max_blobs = max_blobs or max(1, int(os.getenv("PROFILE_AUDIT_MAX_BLOBS", "1500")))
    max_file_kb = max_file_kb or max(1, int(os.getenv("PROFILE_AUDIT_MAX_FILE_KB", "1024")))
    summary: Dict[str, Any] = {
        "status": "ok", "audit_repos": 0, "repos": [], "blobs_scanned": 0,
        "blobs_deduped": 0, "blobs_skipped_oversize": 0,
        "blobs_skipped_binary_or_unreadable": 0, "matches": 0,
        "new_matches": 0, "truncated_repos": 0, "blob_cap": max_blobs,
        "notes": []}

    audit_rows = conn.execute(
        """SELECT * FROM profile_audit_repos WHERE profile_id=? AND active=1
           ORDER BY id""", (profile_id,)).fetchall()
    summary["audit_repos"] = len(audit_rows)
    if not audit_rows:
        summary["status"] = "no_audit_repos"
        return summary

    hashes = [r["normalized_value"] for r in conn.execute(
        """SELECT normalized_value FROM profile_identifiers
           WHERE profile_id=? AND id_type='file_hash' AND active=1""",
        (profile_id,)).fetchall()]
    if not hashes:
        summary["status"] = "no_file_hashes"
        summary["notes"].append(
            "audit repos configured but no active file_hash identifiers - "
            "nothing to compare against")
        return summary

    hash_set = set(hashes)
    roster_index = _build_roster_index(conn, profile_id)
    # blob sha -> sha256 of content (or None when the fetch failed). Git blobs
    # are content-addressed: the same sha in another repo IS the same content,
    # so the digest is cached and the blob fetched once per run - but EVERY
    # repo still gets its own discovery record (a shared file leaked in two
    # repos is two findings, not one).
    digest_cache: Dict[str, Optional[str]] = {}
    budget = max_blobs

    for arepo in audit_rows:
        repo = str(arepo["repo_full_name"])
        entry: Dict[str, Any] = {"repo": repo, "status": "ok", "blobs": 0,
                                 "truncated": False, "error": None}
        summary["repos"].append(entry)
        try:
            details = gh.get_repo_details(repo)
            branch = details.get("default_branch") or "main"
            head_sha = gh.get_default_branch_sha(repo, branch)
            if not head_sha:
                entry["status"] = "error"
                entry["error"] = "no default-branch sha (empty or private repo?)"
                continue
            tree, truncated = _list_tree_full(gh, repo, head_sha)
            if truncated:
                entry["truncated"] = True
                summary["truncated_repos"] += 1
                summary["notes"].append(
                    f"{repo}: GitHub truncated the tree (>100k entries) - "
                    f"audit coverage for this repo is incomplete")
            for blob in tree:
                if blob.get("type") != "blob":
                    continue
                if budget <= 0:
                    entry["status"] = "partial"
                    summary["notes"].append(
                        f"{repo}: blob cap ({max_blobs}) reached - coverage "
                        f"incomplete for this run")
                    break
                bsha = blob.get("sha")
                if not bsha:
                    continue
                try:
                    size = int(blob.get("size") or 0)
                except (TypeError, ValueError):
                    size = 0
                if size > max_file_kb * 1024:
                    summary["blobs_skipped_oversize"] += 1
                    continue
                if bsha in digest_cache:
                    summary["blobs_deduped"] += 1
                    digest = digest_cache[bsha]
                    entry["blobs"] += 1
                else:
                    digest_cache[bsha] = None  # pessimistic; replaced on success
                    budget -= 1
                    try:
                        content = gh.get_blob_text(repo, bsha)
                    except Exception:
                        content = None
                    if content is None:
                        summary["blobs_skipped_binary_or_unreadable"] += 1
                        continue
                    digest = sha256_text(content)
                    digest_cache[bsha] = digest
                    summary["blobs_scanned"] += 1
                    entry["blobs"] += 1
                if digest and digest in hash_set:
                    hit = {
                        "source_repo": repo,
                        "source_commit": None,
                        "source_file": blob.get("path"),
                        "source_url": (f"https://github.com/{repo}/blob/"
                                       f"{branch}/{blob.get('path')}"),
                        "author_email": None,
                        "author_login": (repo or "/").split("/")[0],
                        "evidence": (f"exact SHA-256 match of a known "
                                     f"sensitive file ({blob.get('path')}) "
                                     f"in audited repo"),
                    }
                    rec = _make_record(profile_id, "file_hash", digest, hit,
                                       _BASE_CONFIDENCE["file_hash"],
                                       "hash_verified", roster_index)
                    _id, is_new = _upsert_discovery(conn, rec)
                    summary["matches"] += 1
                    if is_new:
                        summary["new_matches"] += 1
            conn.execute(
                "UPDATE profile_audit_repos SET last_audited_at=? WHERE id=?",
                (utc_now(), int(arepo["id"])))
            conn.commit()
        except Exception as exc:  # honest per-repo error, keep going
            entry["status"] = "error"
            entry["error"] = str(exc)[:200]
            _logger.warning("audit repo %s failed: %s", repo, exc)
    return summary


def _list_tree_full(gh: Any, repo: str, sha: str) -> Tuple[List[dict], bool]:
    """Tree + truncation flag. Uses the client's list_tree_full when present
    (returns the flag); otherwise falls back to list_tree and reports
    truncation as unknown (False) - honest degradation for test doubles."""
    if hasattr(gh, "list_tree_full"):
        return gh.list_tree_full(repo, sha)
    return gh.list_tree(repo, sha), False


def _record_run(conn: sqlite3.Connection, profile_id: int, new_count: int,
                status: str) -> None:
    now = utc_now()
    conn.execute(
        """UPDATE monitoring_profiles SET last_discovery_at=?,
               last_discovery_new=?, last_discovery_status=?, updated_at=?
           WHERE id=?""",
        (now, int(new_count), status, now, profile_id))
    conn.commit()


def run_scheduled_discovery(conn: sqlite3.Connection, gh: Any,
                            token: Optional[str] = None,
                            notifier_factory: Any = None
                            ) -> List[Dict[str, Any]]:
    """One scheduled discovery cycle (2026-12-31): for every ACTIVE profile
    with a watchlist or audit repos, run discovery + auto-alert + delta
    tracking. Returns per-profile results. Honest no-op without a token
    (skipped_no_token recorded per profile, nothing fetched). Profiles with
    nothing to hunt are skipped silently (honest idle). Used by the
    dashboard background loop."""
    ensure_profile_tables(conn)
    results: List[Dict[str, Any]] = []
    profiles = conn.execute(
        "SELECT * FROM monitoring_profiles WHERE status='active' ORDER BY id"
    ).fetchall()
    for prof in profiles:
        pid = int(prof["id"])
        n_ids = int(conn.execute(
            "SELECT COUNT(*) FROM profile_identifiers "
            "WHERE profile_id=? AND active=1", (pid,)).fetchone()[0])
        n_audit = int(conn.execute(
            "SELECT COUNT(*) FROM profile_audit_repos "
            "WHERE profile_id=? AND active=1", (pid,)).fetchone()[0])
        if n_ids == 0 and n_audit == 0:
            continue  # nothing to hunt - honest idle
        entry: Dict[str, Any] = {
            "profile_key": prof["profile_key"], "profile_id": pid,
            "new_discoveries": 0, "auto_alerted": 0,
            "status": "ok", "error": None}
        if not token or gh is None:
            entry["status"] = "skipped_no_token"
            _record_run(conn, pid, 0, "skipped_no_token")
            results.append(entry)
            continue
        try:
            summary = run_profile_discovery(conn, gh, pid, token=token)
            entry["new_discoveries"] = int(summary.get("new_discoveries") or 0)
            auto_on = (bool(prof["auto_alert_verified"])
                       if "auto_alert_verified" in prof.keys() else True)
            if auto_on and notifier_factory is not None:
                entry["auto_alerted"] = auto_alert_verified(
                    conn, dict(prof), notifier_factory)
            _record_run(conn, pid, entry["new_discoveries"], "ok")
        except Exception as exc:  # honest per-profile error, keep going
            entry["status"] = "error"
            entry["error"] = str(exc)[:200]
            _record_run(conn, pid, 0, "error")
            _logger.warning("scheduled discovery failed for profile %s: %s",
                            prof["profile_key"], exc)
        results.append(entry)
    return results
