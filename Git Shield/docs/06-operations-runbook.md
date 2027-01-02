# 06 - Operations Runbook

## Daily Operations
- Verify scheduled scan completed.
- Review new high/critical findings.
- Confirm alert delivery to IRM channels.
- Check GitHub API rate limit/errors.
- Triage false positives and update allowlist/rules.

## Alert Triage
1. **Receive alert** - IRM gets finding ID, user, repo, file, rule, hash, evidence.
2. **Validate** - confirm file is public, evidence is real, not test/allowlisted.
3. **Classify** - secret, PII, company confidential, false positive.
4. **Contain** - contact repo owner/company user; remove file; rotate/revoke secrets; request GitHub takedown/cache purge if needed.
5. **Assess impact** - determine customer/company exposure; involve legal/privacy.
6. **Track** - update finding status: `open`, `triaged`, `contained`, `remediated`, `false_positive`, `accepted_risk`.
7. **Close** - record remediation evidence and post-incident notes.

## Finding Status Model
- `new` - detected, not reviewed.
- `triaged` - analyst reviewed.
- `notified` - IRM/user notified.
- `remediated` - confirmed removed/rotated.
- `false_positive` - suppressed with reason.
- `reopened` - reappeared in later scan.

## Audit Events
Log these events with timestamp, actor, scan/finding ID, old/new value:
- scan_started, scan_completed, scan_failed
- finding_created, finding_updated, finding_reopened
- alert_sent, alert_failed, alert_acknowledged
- analyst_status_change, rule_changed, allowlist_changed

## Metrics
- Scans completed/failed.
- Findings by severity/rule/category.
- Mean time to detect (MTTD).
- Mean time to remediate (MTTR).
- False-positive rate.
- Reopened findings.

## Security & Maintenance
- Rotate GitHub tokens and webhook secrets.
- Patch dependencies monthly.
- Review rules quarterly.
- Review monitored user inventory on onboarding/offboarding.
- Test backup/restore and audit log integrity.

## Automation & Monitoring Console (2026-12-29)

**Auto-scan scheduler** — a server-side daemon thread runs a real scan
every `monitoring.scan_interval_hours` from `src/config.yaml` (default 6;
`SCAN_INTERVAL_HOURS` env overrides). It NEVER stacks scans: the shared
`_live_running_scan()` guard (same liveness rules as the manual trigger)
closes phantom rows from dead workers and starts fresh. Disable with
`SCAN_SCHEDULER_DISABLED=1` (tests/CI). Worker output: `data/scan_worker.log`
(markers say `by scan-scheduler` vs `by <user>`).

**Threat-feed auto-sync** — every `THREAT_FEED_SYNC_HOURS` (default 6):
Spamhaus DROP, blocklist.de, Feodo C2 always; ThreatFox/URLhaus with
`ABUSE_CH_API_KEY`. See docs/10.

**Monitor console** (`monitor.localhost:8080`) — zoom/pan world map with
real geo-located indicator pins (city precision via the self-hosted
GeoLite2 DB or MaxMind .mmdb), actor dossiers, findings layer (account
pins at self-declared profile locations), ⌕ Hunt pivot, ⚑ Findings
browser, ⛨ Indicators browser, ⇩ Export (MISP/STIX/CSV/Elastic/JSON),
and the **◈ SocRadar console**: Vulnerability Intel (CISA KEV sync + NVD
enrich), Attack Surface Management (domains/assets/discovery), Digital
Risk Protection (brands/typosquat detection), and Threat Hunting (rules +
runs) — reads for all roles, mutations analyst+ (role-gated buttons).

**Alert honesty** — critical-only emails during first bulk scan
(`min_severity` in dashboard settings); dedup + rate limiting (50/10 min)
+ circuit breaker. Intentional-repo floods (CTF/pentest collections) are
a known triage topic: findings stay visible on the dashboard regardless.

## Resilience & Self-Healing (2026-12-30 audit package)

**Incremental scans** — after every COMPLETE repo walk the scan stores the
repo's HEAD commit sha (`repositories.last_commit_sha`). The next scan
**skips repos whose HEAD is unchanged** (the blob walk is the expensive
part), so quiet inventories go from hours to minutes. Partial walks
(blob-fetch failures) never advance the sha — failed scans are retried.
The scan summary counts `repos_unchanged`. The FIRST scan after this
change is a full walk (it seeds the shas); every scan afterwards is
incremental.

**Watchdog (auto-restart)** — `scripts/watchdog.py` health-polls
`/api/health` every 30s and restarts uvicorn when it dies (crash or
reboot); if it cannot start the server twice in a row it emails an alert
(hourly cooldown). It never kills a process it did not start; a "zombie"
server (port open, health failing) is logged + emailed for human
follow-up. Log: `data/logs/watchdog.log`. `--check` mode prints a single
health verdict (safe for monitoring/tests).

**Nightly backup** — `scripts/nightly_backup.py` takes an online-backup-API
copy of `data/gitshield.db` (safe while the server runs), verifies it
(`PRAGMA quick_check`), keeps the newest 14 nightlies in `data/backups/`
and MOVES older ones to `data/backups/archive/` (rotation never deletes —
project rule). Log: `data/logs/backup.log`.

**Scheduled tasks** — `scripts/install_autostart.ps1` registers (idempotent;
current user; watchdog at logon, backup daily 03:30):
`GitShield-Watchdog` + `GitShield-NightlyBackup`. Verify:
`Get-ScheduledTask -TaskName GitShield-*`; remove: `Unregister-ScheduledTask`.
Limitation (honest): the tasks run only when the user is logged on — after
a reboot with no logon the platform stays down until logon (the watchdog
then starts it). Unattended boot coverage needs auto-logon or a
stored-credential task (admin decision).

## Hardening batch (2026-12-30/31) — knobs & endpoints

**History-scan throttle** — the zombie-server class (35 queued history
scans starving the event loop, 2026-12-30) is closed two ways: the scan
endpoints run on the worker-thread pool (never block the loop), and
`scan_throttle` caps load. Knobs: `HISTORY_SCAN_MAX_CONCURRENT` (default 3
global simultaneous scans), `HISTORY_SCAN_HOURLY_QUOTA` (default 30 repo
scans per actor per hour). At cap/quota the API answers **429 +
Retry-After** — a wave becomes honest throttling, not a dead server. The
full-inventory trigger (`POST /api/scans/trigger`, no repository) is an
explicit admin bulk action: no per-actor quota, still capped + threaded.

**Repo-level allowlist** — `data/allowlist.json` entries with a `repo` key
(`owner/name` or `owner/*`, optional `expires_at`) skip that whole
repository in scans, before any API call (known-good noise: test fixtures).
Adding one does NOT invalidate incremental-scan state (other repos'
outcomes are unchanged). Detection-level entries (rule/path/evidence) still
fingerprint as before.

**Email daily-quota guard** — protects the Gmail ~500/day cap. Knobs:
`EMAIL_DAILY_SOFT_LIMIT` (default 400 — warning logged, sending continues),
`EMAIL_DAILY_HARD_LIMIT` (default 450 — non-critical alerts QUEUE to a
digest; **critical alerts are never queued**). State:
`data/email_usage.json` (per-UTC-day, shared by scanner + dashboard). The
queue flushes as ONE digest email at day rollover; a failed flush keeps the
queue (never dropped). Status: `GET /api/alerting/email-usage` (viewer).

**Canary IP retention (policy: 30 days)** — canary download records hold
visitor IPs (personal data). `CANARY_RETENTION_DAYS` (default 30). Purge is
lazy (before every `/api/traffic/canary-hits` read, summary in the
response), periodic (background loop, ~6h) and manual (`POST
/api/traffic/canary-purge`, analyst+, audited). Records with unparseable
timestamps are kept + reported — never destroyed on a guess.

## DSPM phase fix (2027-01-02) — knobs & behavior

**Problem**: the scan's DSPM phase re-downloaded EVERY file of EVERY repo on
every scan (no caching). On this inventory (157 repos incl. two 40k+ file
exploit repos) that was a ~29-hour tail per scan; it found 0 assets; and it
is exactly where the 56h scan worker died on 2026-12-31 (long run + staled
DNS resolution = endless grind on a dead connection).

**Fix** (`src/scanner/dspm_discovery.py::discover_assets`, wired into
`run_scan`):

1. **Incremental + resumable** — `dspm_scanned_files` tracker
   (repo, path, blob_sha) skips files already scanned with identical
   content. Repeat scans fetch only new/changed files. Progress commits in
   batches (every 500 files), so an interrupted run RESUMES where it left
   off instead of restarting from zero.
2. **Consecutive-failure breaker** — `DSPM_MAX_CONSECUTIVE_FAILURES`
   (default 50). Aborts the phase after N straight blob-fetch failures
   (dead connection) instead of grinding forever. Logged, summarized, the
   scan continues (SLA/on-call phases still run).
3. **Wall-clock phase budget** — `DSPM_PHASE_MAX_HOURS` (default 6). Caps
   the phase per run; also keeps each scan worker process short, avoiding
   the long-run DNS degradation that killed the 56h worker.

**Honesty**: abort is reported in the summary and the
`dspm_discovery_complete` audit event (`aborted`, `abort_reason`,
`skipped_already_scanned`, `scanned_this_run`, `repos_scanned`). Aborting
DSPM never loses scan results — walk/findings/risk-scoring persist before
the phase runs, and the next scan resumes DSPM coverage.

**Ops note**: the first scan after deploying the fix is still a full pass
(the tracker starts empty); every scan after that is incremental. The
tracker table is additive-only (`schema.sql` + runtime-ensured); it can be
cleared to force a full re-scan (`DELETE FROM dspm_scanned_files;`).