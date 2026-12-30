#!/usr/bin/env python3
"""Deployment integrity checker - run on ANY machine, before/after deploys.

Answers "is this installation complete and healthy?" honestly:

  * code      - git commit, branch, dirty state, remote configured
  * runtime   - python version + every core dependency imports
  * secrets   - .env PRESENCE of required/optional key NAMES (values are
                never printed, never hashed - names only)
  * config    - src/config.yaml present (else the example fallback applies)
  * database  - integrity_check, foreign-key violations, schema drift
                (reuses repair_db_schema's drift detector), row counts
  * geo       - GeoLite2 / self-hosted geo DB presence (what's enabled)
  * extras    - legacy monitor shell (git-shield/), React build (frontend/dist)
  * server    - optional live /api/health probe (--health URL)

Exit code: 0 = no failures, 1 = at least one failure. Warnings are honest
degradations (documented), never errors.

Usage (from the "Git Shield" directory):
    .\\git-shield\\.venv\\Scripts\\python.exe scripts\\deploy_check.py
    python scripts/deploy_check.py --health http://127.0.0.1:8080/api/health
"""
from __future__ import annotations

import argparse
import os
import sqlite3
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

PASS, WARN, FAIL, INFO = "PASS", "WARN", "FAIL", "INFO"
_results: list[tuple[str, str, str]] = []


def report(status: str, area: str, msg: str) -> None:
    _results.append((status, area, msg))
    print(f"  [{status}] {area}: {msg}")


def check_git() -> None:
    def git(*args: str) -> str:
        r = subprocess.run(["git", *args], cwd=ROOT, capture_output=True,
                           text=True, encoding="utf-8", errors="replace")
        return r.stdout.strip() if r.returncode == 0 else ""

    commit = git("rev-parse", "--short", "HEAD")
    branch = git("rev-parse", "--abbrev-ref", "HEAD")
    remote = git("remote", "get-url", "origin")
    if commit:
        report(PASS, "code", f"commit {commit} on branch {branch}")
    else:
        report(FAIL, "code", "not a git repository (or empty) - clone the repo here")
        return
    dirty = git("status", "--porcelain")
    # Only paths under this project count; workspace-root artifacts
    # (AGENTS.md, other dirs) and the intentionally-local nested
    # git-shield/ tree are not "uncommitted code".
    dirty_lines = [ln for ln in dirty.splitlines()
                   if ln.strip()
                   and "Git Shield/" in ln
                   and "Git Shield/git-shield/" not in ln]
    if dirty_lines:
        report(WARN, "code", f"{len(dirty_lines)} uncommitted change(s) - "
               "commit or stash before upgrading/rolling back")
    else:
        report(PASS, "code", "working tree clean")
    report(PASS if remote else WARN, "code",
           f"remote: {remote or 'NONE - rollback/pull from another machine will not work'}")


def check_runtime() -> None:
    v = sys.version_info
    if v >= (3, 12):
        report(PASS, "runtime", f"python {v.major}.{v.minor}.{v.micro}")
    else:
        report(FAIL, "runtime",
               f"python {v.major}.{v.minor} - 3.12+ required "
               "(codebase uses PEP 701 multi-line f-strings)")
    core = ["fastapi", "uvicorn", "pydantic", "requests", "yaml", "dotenv",
            "maxminddb", "geoip2"]
    optional = {"sklearn": "ML detection (scanner falls back to heuristic)",
                "numpy": "UEBA stream processor",
                "jwt": "token auth helpers"}
    missing = []
    for mod in core:
        try:
            __import__(mod)
        except ImportError:
            missing.append(mod)
    if missing:
        report(FAIL, "runtime", f"missing core deps: {', '.join(missing)} - "
               "run: pip install -r requirements.txt")
    else:
        report(PASS, "runtime", f"all core deps import ({len(core)} checked)")
    for mod, why in optional.items():
        try:
            __import__(mod)
        except ImportError:
            report(WARN, "runtime", f"optional dep missing: {mod} ({why})")


def check_env() -> None:
    env_path = ROOT / ".env"
    if not env_path.exists():
        report(FAIL, "secrets", ".env MISSING - copy it from your secured backup "
               "(it is gitignored BY DESIGN and never travels through git)")
        return
    found: dict[str, str] = {}
    for ln in env_path.read_text(encoding="utf-8", errors="ignore").splitlines():
        ln = ln.strip()
        if ln and not ln.startswith("#") and "=" in ln:
            key, _, val = ln.partition("=")
            found[key.strip()] = val.strip().strip('"').strip("'")
    report(PASS, "secrets", ".env present (values never printed)")
    required_alert = ["SMTP_HOST", "SMTP_USER", "SMTP_PASSWORD", "IRM_EMAIL_TO"]
    missing_alert = [k for k in required_alert if not found.get(k)]
    if missing_alert:
        report(WARN, "secrets", f"alerting keys missing: {', '.join(missing_alert)} "
               "- email alerts disabled (dashboard still works)")
    if not found.get("GITHUB_TOKEN"):
        report(WARN, "secrets", "GITHUB_TOKEN missing - scans run unauthenticated "
               "(60 req/hr limit; monitoring will crawl)")
    for k in ("ABUSE_CH_API_KEY", "GEOLITE2_ACCOUNT_ID", "GEOLITE2_LICENSE_KEY"):
        if found.get(k):
            report(PASS, "secrets", f"{k}: configured")
        else:
            report(INFO, "secrets", f"{k}: not set (ThreatFox/URLhaus + MaxMind "
                   "auto-download stay disabled; self-hosted geo DB still works "
                   "if the .mmdb/CSVs are in data/)")


def check_config() -> None:
    cfg = ROOT / "src" / "config.yaml"
    ex = ROOT / "src" / "config.example.yaml"
    if cfg.exists():
        report(PASS, "config", "src/config.yaml present (instance config - "
               "gitignored, copy it between machines manually)")
    elif ex.exists():
        report(WARN, "config", "src/config.yaml missing - the EXAMPLE config is "
               "used (example identities, low alert floor). Copy your real "
               "config.yaml from backup.")
    else:
        report(FAIL, "config", "neither config.yaml nor config.example.yaml found")


def check_database() -> None:
    db_path = ROOT / "data" / "gitshield.db"
    if not db_path.exists():
        report(WARN, "database", "data/gitshield.db missing - a fresh database "
               "will be created on first scan/startup (empty dashboard). To "
               "migrate existing data, copy data/ from the old machine.")
        return
    conn = sqlite3.connect(db_path)
    try:
        integrity = conn.execute("PRAGMA integrity_check").fetchone()[0]
        if integrity == "ok":
            report(PASS, "database", "integrity_check: ok")
        else:
            report(FAIL, "database", f"integrity_check: {integrity}")
        fk = conn.execute("PRAGMA foreign_key_check").fetchall()
        if fk:
            report(WARN, "database", f"{len(fk)} foreign-key violation(s)")
        else:
            report(PASS, "database", "no foreign-key violations")
        counts = {}
        for t in ("findings", "iocs", "monitored_users", "repositories",
                  "scans", "alerts", "threat_feed_syncs"):
            try:
                counts[t] = conn.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
            except sqlite3.Error:
                counts[t] = None
        summary = ", ".join(f"{k}={v if v is not None else 'absent'}"
                            for k, v in counts.items())
        report(INFO, "database", summary)
        sent = None
        try:
            sent = conn.execute(
                "SELECT COUNT(*) FROM alerts WHERE status='sent'").fetchone()[0]
        except sqlite3.Error:
            pass
        if sent is not None:
            report(INFO, "database", f"alert emails sent (all time): {sent}")
    finally:
        conn.close()
    # schema drift via the repair tool's own detector
    try:
        sys.path.insert(0, str(ROOT / "scripts"))
        from repair_db_schema import drifted_tables, parse_schema  # noqa: E402
        schema = parse_schema((ROOT / "sql" / "schema.sql").read_text(encoding="utf-8"))
        conn = sqlite3.connect(db_path)
        try:
            drift = drifted_tables(conn, schema)
        finally:
            conn.close()
        if drift:
            report(WARN, "database", f"schema drift in {len(drift)} table(s) - "
                   "run scripts/repair_db_schema.py (backs up first)")
        else:
            report(PASS, "database", "no schema drift (code <-> database aligned)")
    except ImportError:
        report(WARN, "database", "drift check skipped (repair_db_schema not importable)")


def check_geo_assets() -> None:
    data = ROOT / "data"
    city_mmdb = data / "GeoLite2-City.mmdb"
    own_db = data / "geolocation_own.db"
    asn_mmdb = data / "GeoLite2-ASN.mmdb"
    if own_db.exists():
        report(PASS, "geo", f"self-hosted city DB present ({own_db.stat().st_size // (1024*1024)} MB) - "
               "city-level geolocation ENABLED (no key needed)")
    elif city_mmdb.exists():
        report(PASS, "geo", f"GeoLite2-City.mmdb present - city-level geolocation ENABLED")
    else:
        report(WARN, "geo", "no GeoLite2 City DB (mmdb or self-hosted) - indicator "
               "details will show 'geolocation not configured' (honest, never guessed)")
    if asn_mmdb.exists():
        report(PASS, "geo", "GeoLite2-ASN.mmdb present - ASN enrichment enabled")
    csvs = list(data.glob("GeoLite2-City-Blocks-*.csv"))
    if csvs and not (own_db.exists() or city_mmdb.exists()):
        report(INFO, "geo", "GeoLite2 CSVs present but no built DB - run: "
               "python -m scanner.geo_own_db build (from src/) ")


def check_extras() -> None:
    nested = ROOT / "git-shield" / "src" / "dashboard" / "static"
    if nested.exists():
        report(PASS, "extras", "legacy monitor shell assets present (git-shield/)")
    else:
        report(WARN, "extras", "git-shield/ nested tree absent - the main monitor "
               "(/monitor, threat_map) works fine; only the LEGACY monitor shell "
               "is unavailable. It is not in git - copy it manually if needed.")
    react = ROOT / "frontend" / "dist"
    if react.exists():
        report(INFO, "extras", "React build present (frontend/dist)")
    else:
        report(INFO, "extras", "no React build (frontend/dist) - /app pages need "
               "a build; core monitor/dashboard unaffected")


def check_server(health_url: str | None) -> None:
    if not health_url:
        return
    try:
        import json
        import urllib.request
        req = urllib.request.Request(health_url)
        with urllib.request.urlopen(req, timeout=6) as r:
            payload = json.loads(r.read())
        report(PASS, "server", f"{health_url} -> healthy, version "
               f"{payload.get('version', '?')}")
    except Exception as exc:
        report(WARN, "server", f"{health_url} unreachable ({type(exc).__name__}) - "
               "fine on a fresh machine before first start")


def main() -> int:
    ap = argparse.ArgumentParser(description="GitShield deployment integrity check")
    ap.add_argument("--health", default=None,
                    help="optional live health URL to probe")
    args = ap.parse_args()

    print(f"GitShield deploy check - {ROOT}\n")
    print("== code ==");      check_git()
    print("== runtime ==");   check_runtime()
    print("== secrets/config =="); check_env(); check_config()
    print("== database ==");  check_database()
    print("== geo assets =="); check_geo_assets()
    print("== extras ==");    check_extras()
    print("== server ==");    check_server(args.health)

    fails = sum(1 for s, _, _ in _results if s == FAIL)
    warns = sum(1 for s, _, _ in _results if s == WARN)
    passes = sum(1 for s, _, _ in _results if s == PASS)
    print(f"\nSUMMARY: {passes} pass / {warns} warn / {fails} fail")
    if fails:
        print("RESULT: NOT READY - fix the FAIL items above before deploying.")
    elif warns:
        print("RESULT: READY with honest degradations (WARN items are optional "
              "features in a degraded state - documented, not errors).")
    else:
        print("RESULT: FULLY READY.")
    return 1 if fails else 0


if __name__ == "__main__":
    raise SystemExit(main())