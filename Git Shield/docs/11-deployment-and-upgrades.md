# 11 — Deployment, Migration & Safe Upgrades

How to move GitShield to another machine, and how to add new modules,
features and functions in the future **without changing or removing
anything that already works** — with all existing data and configuration
intact.

## 1. The core principle: code travels through git, state stays on the machine

| What | Where it lives | Travels via |
|---|---|---|
| **Code** (every module, router, UI, scanner) | git repo (`github.com/bhabex0/GitShield`) | clone / pull / checkout |
| **Secrets** (GitHub token, SMTP, abuse.ch key, MaxMind creds) | `Git Shield/.env` — gitignored BY DESIGN | manual secure copy only |
| **Instance config** (monitored users, alert floor, rules) | `Git Shield/src/config.yaml` — gitignored (real identities must never ship) | manual secure copy only |
| **All state** (findings, indicators, scans, users, alerts, audit) | `Git Shield/data/gitshield.db` — gitignored | manual copy of `data/` |
| **Geo assets** (GeoLite2 mmdb/CSVs, self-hosted city DB) | `Git Shield/data/` — gitignored | manual copy (or re-download) |
| **DB backups** | `Git Shield/data/backups/` | comes along with `data/` |
| **Runtime settings** (dashboard toggles, allowlists, custom rules) | `data/dashboard_settings.json`, `data/allowlist.json`, `data/custom_rules.json` | manual copy |

Rule of thumb: **git never carries secrets; machines carry state; upgrades
only change code.**

## 2. Migrating to a NEW machine

From the old machine (secure channel — never email/cloud-sync the `.env`):

1. `Git Shield/.env`
2. `Git Shield/src/config.yaml`
3. The whole `Git Shield/data/` folder (database + geo assets + backups)
4. Optional: `Git Shield/git-shield/` — the legacy monitor shell. It is a
   local-only nested repo, **not in git**; without it the main monitor
   (`/monitor`, threat map) works fine and only the legacy shell 404s.

On the new machine:

```powershell
git clone https://github.com/bhabex0/GitShield.git
cd GitShield
python -m venv .venv            # or reuse any 3.12+ venv
.\.venv\Scripts\pip install -r requirements.txt
# place .env, src/config.yaml and data/ exactly where they were
# start the server (DATABASE_URL/DEMO_MODE as on the old machine)
.\.venv\Scripts\python.exe -m uvicorn src.dashboard.app:app --host 127.0.0.1 --port 8080
.\.venv\Scripts\python.exe scripts\deploy_check.py --health http://127.0.0.1:8080/api/health
```

The schema **auto-migrates on startup/first scan** (additive-only — see §4).
`deploy_check.py` then tells you honestly what is ready: code, runtime,
secrets presence (names only, never values), config, DB integrity + drift,
geo assets, and the live health probe. Fix any FAIL; WARNs are documented
degradations.

Smoke test after migration: log in → monitor page renders → Threat Feeds
card shows live status → trigger a scan (or wait for the scheduler) →
findings appear.

**LAN exposure (optional):** binding `--host 0.0.0.0` exposes the dashboard
to your network. Keep DEMO_MODE off, use strong tokens, and restrict by
firewall. Loopback-only (the default) needs none of this.

## 3. Upgrading in the future (new modules / features / fixes)

Precondition: clean working tree (`deploy_check.py` says so) and a DB
backup.

```powershell
# 1. BACKUP (30 seconds, saves everything)
Copy-Item "data\gitshield.db" "data\backups\gitshield_pre_upgrade_$(Get-Date -Format yyyyMMdd_HHmmss).db"

# 2. UPDATE CODE
git pull origin main            # or: git checkout <tested-tag/commit>

# 3. UPDATE DEPENDENCIES (new modules may add some)
.\.venv\Scripts\pip install -r requirements.txt

# 4. RESTART the server -> additive schema migrations apply automatically

# 5. VERIFY
.\.venv\Scripts\python.exe scripts\deploy_check.py --health http://127.0.0.1:8080/api/health
.\.venv\Scripts\python.exe -m pytest tests -q     # full suite must stay green
```

**Rollback** (if a new version misbehaves):

```powershell
git checkout <previous-commit>   # code back
# data: restore the backup copy if the new version touched it
Copy-Item "data\backups\gitshield_pre_upgrade_<stamp>.db" "data\gitshield.db"
# restart the server
```

Because migrations are additive-only (§4), old code generally still reads
a DB migrated by new code — but the backup is the guaranteed undo.

## 3b. Self-update from a repo zip (in-app, Super Admin)

For machines without git access (or when you prefer the zip flow),
**Super Admin → Settings → Updates**:

1. **Upload** a GitHub repo zip (Code → Download ZIP). The engine stages it
   safely — zip-slip/path-escape members rejected, symlinks skipped, size
   and file-count caps, non-GitShield zips refused (marker check).
2. **File-by-file diff preview**: CHANGED / ADDED / UNCHANGED /
   DELETED-upstream / PROTECTED-skipped counts + file lists.
   - `requirements.txt` changes are flagged (install is a separate step).
   - Line-ending-aware: a CRLF Windows checkout vs an LF zip is NOT an update.
3. **Apply** (requires typing the confirm word): automatic backups first —
   database (sqlite backup API) + every file that will be overwritten —
   then changed+added files are written. **Upstream deletions are reported
   but NEVER applied.** Protected paths (`.env*`, `src/config.yaml`,
   `data/**`, `git-shield/**`, `AGENTS.md`) are never touched.
4. **Install dependencies** — separate explicit button (pip installs execute
   code; never bundled into apply).
5. **Restart server** — best-effort detached restart (validated paths; the
   server refuses to restart into a dead state; `GITSHIELD_UPDATE_RESTART_DISABLED=1`
   turns the button off entirely).
6. **Rollback** — restores overwritten files from the backup and removes
   files the update added. The running database is never overwritten in
   place (additive migrations are backward compatible; DB backups are kept
   in `data/backups/` for a stopped-server restore).

Every action is RBAC-gated (Super Admin) and audited
(`system_update_uploaded / _applied / _rolled_back / _deps / _restart`).
APIs: `GET /api/system/update/status`, `POST /upload`, `/apply`,
`/install-deps`, `/rollback`, `/restart`. Tests:
`tests/integration/test_update_api.py` (round-trip on a throwaway tree).

> **Audit note (2026-12-30):** the codebase now requires **Python 3.12+**
> (PEP 701 multi-line f-strings) — run `scripts/deploy_check.py` before and
> after an update; it enforces the floor. `requirements.txt` was realigned
> the same day (pins matched to tested reality; `jinja2`, `cryptography` and
> `croniter` newly declared), so any update that crosses it **must** be
> followed by the **Install dependencies** button — otherwise the new code
> runs against an environment missing its dependencies.

## 4. Why nothing breaks: the compatibility guarantees

Every guarantee below is enforced by code + tests, not policy:

1. **Additive-only schema evolution.** Every migration is `ADD COLUMN` or
   `CREATE TABLE IF NOT EXISTS` — never `DROP`, never a changed existing
   column. Mechanisms: `init_db()` LIGHT_MIGRATIONS (drift-tolerant,
   retries once), `ensure_intel_schema()`, per-module self-healing DDL
   (SocRadar modules, `profile_geo_cache`, `threat_feed_syncs`).
2. **Old data is never rewritten.** New columns start NULL and fill in on
   the next sync/scan (e.g. `geo_*` enrich progressively). Findings,
   indicators, users, audit history survive every upgrade untouched.
3. **Drift is detected, not discovered.** `deploy_check.py` and
   `repair_db_schema.py` compare live tables against `sql/schema.sql` and
   report/repair drift (with backup) before it becomes a crash.
4. **Optional parts degrade honestly.** Conditional mounts (`git-shield/`,
   `frontend/dist`), optional keys (abuse.ch, MaxMind) and absent features
   produce WARN/INFO + honest UI empty states — never startup failures,
   never faked data.
5. **Config is forward-compatible.** New env keys/config fields default
   when absent (`THREAT_FEED_SYNC_HOURS=6`, `SCAN_STALE_HOURS=12`, …);
   old configs keep working on new code.
6. **Tests guard every step.** The suite (287+) runs before any push;
   upgrades that break contracts fail CI-style locally first.

## 5. Recipe: adding a NEW module safely

(Exactly the path the SocRadar modules took — proven in production.)

1. New file(s) under `src/scanner/` (logic) and/or `src/dashboard/` (API router).
2. **Self-healing schema**: `CREATE TABLE IF NOT EXISTS …` in the module's
   init; if it touches shared tables (`iocs`, `scans`, …), add ONLY
   additive migrations (LIGHT_MIGRATIONS / `ensure_*`) + the canonical
   `sql/schema.sql` definition.
3. Register the router in `app.py` (one `include_router` line) — existing
   routes are untouched.
4. Tests with RFC 5737 TEST-NET fixtures, zero network.
5. `deploy_check.py` green + full suite green → commit → push.

Existing data, config and features are unaffected by construction.

## 6. What you must NEVER do

- **Never commit `.env` / `src/config.yaml`** — secrets and real identities
  (gitignored on purpose; verified absent from full git history 2026-12-29).
- **Never delete `data/`** — it is the only copy of findings, indicators,
  users and the audit trail.
- **Never run old code against a DB that new code migrated, without the
  backup** — rollback = `git checkout` + restore backup.
- **Never hand-edit the DB schema while the server runs** — use the repair
  tool (it backs up first).