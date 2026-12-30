> ⚠️ **HISTORICAL RECORD — PRE-FIX (labeled 2026-12-31):** this report describes
> the codebase *before* the 2026-12-29/30 audit-fix cycle (CI hardening,
> detection-wiring fixes, engine bug fixes, resilience/backup stack, monitoring
> profiles). Items flagged here may already be fixed — check current `docs/`
> and CI status before acting on them. The original content below is preserved
> verbatim.

# GitShield — Deep Code Review Report

**Date:** December 2026
**Scope:** Full `src/` codebase (~40k lines) — dashboard core + security, dashboard API layer, scanner core, enterprise/sprint modules, entry points/config/tests
**Method:** Five parallel read-only review agents; every finding verified against actual code (several verified by execution)

---

## Executive Summary

GitShield has a genuinely healthy core in places: parameterized SQL throughout (no injection found in ~470 routes), fail-closed bearer auth with a real role hierarchy, an honest ML-fallback design, and a test suite that actually passes (**191/193 green, 0 failed**).

But the review found **12 CRITICAL and ~25 HIGH issues** concentrated in three themes:

1. **Broken enforcement layer** — one naive-datetime bug silently disables feature gating and gateway access checks for every RBAC user; rate-limit and CSRF middlewares are defined but never registered; the `/__gw/*` proxy has no auth of its own.
2. **Filesystem trust boundary inverted** — for a data-leakage-*prevention* product, 6+ endpoints accept attacker-controlled paths (`repo_path`, `root`, `rule_id`, `targets[].path`, `report_id`) and read/write/delete server files with raw secrets returned in responses.
3. **Detection quality undermined from both sides** — two false-positive engines (entropy keyword bug, proximity composite rules) bury real leaks while two false-negative engines (redacted-evidence fingerprint collisions, substring stopword suppression) silently swallow some.

Plus **~7,700 LOC of orphaned/duplicated code** (most conspicuously: all of `src/integrations/` ~3,966 LOC, `nhi_store.py` 886 LOC, `remediation_engine.py` 592 LOC — in nearly every duplicated family the *orphan is the more complete implementation*), and a substantial layer of **stub features presented as working** (SLSA verification mathematically impossible to pass, FIPS mode toggling nothing, Kuzu backend unreachable, dark-web vendor adapters with fabricated endpoints).

**Verdict:** safe to demo, not yet safe to trust for severity numbers or enforcement. Fix order in the last section.

---

## CRITICAL

### C1. Auth datetime bug disables login + all feature gating (dashboard core)
`auth.py:158-167` + `rbac.py:428-429` — `rbac._now()` returns naive timestamps; `resolve_token` compares them against `datetime.now(timezone.utc)` → `TypeError` not caught (only `ValueError/AttributeError` caught).
Consequences (all verified): `/api/auth/login` 500s for **every Super-Admin-created user**; `feature_gate.py:96-104` swallows it → per-user feature denials enforced **nowhere**; `gateway.py:346-349` → `service_access_allowed` **bypassed** for all RBAC users.
**Fix:** make `_now()` timezone-aware, parse naive as UTC, catch `TypeError`, centralize feature checks in the auth dependency.

### C2. Cloud-scan INSERT misaligned — raw vault secrets would be exposed (dashboard core)
`app.py:3937-3951` — `/api/scans/cloud` supplies 21 values for 20 placeholders → every cloud scan with ≥1 secret raises "Incorrect number of bindings" (endpoint dead-on-success). If counts were fixed as-is, `secret_value` (the actual AWS/GCP/Azure secret) lands in `file_hash_sha256` and is served to **any viewer** via `/api/findings` + exports.
**Fix:** copy the aligned 20-value tuple (e.g. `app.py:4211-4219`); store redacted evidence only.

### C3. SSRF + credential exfiltration in credential verification (scanner core)
`credential_verifier.py:343-365` — `verification_endpoint` comes from finding metadata with no scheme/host allowlist; the verifier sends `Authorization: Bearer <leaked secret>` to it. `http://169.254.169.254/` or any attacker host receives a live credential.
**Fix:** https-only + host allowlist + block link-private ranges.

### C4. Arbitrary filesystem secret exfiltration via `repo_path` (API layer)
`enterprise_api.py:1170-1238` (+ `:713-764`, `:801-833`, `:1089-1136`) — `POST /api/enterprise-secrets/scan`, `/api/git-history/analyze`, `/api/staged-files/scan`, `/api/leak-attribution/investigate` walk any `repo_path` an analyst supplies and return `matched_content` (first 200 chars of each secret match). Point it at `~\.ssh`, `data/`, or `.env` files → raw secrets in the response.
**Fix:** confine to a configured workspace root or the monitored-repo inventory.

### C5. Entropy keyword bug → false-positive storm (scanner core)
`entropy.py:16-21, 78-91` — keyword alternative ends `...|pem|rsa|ec|openssh`; bare `ec` matches inside "connect", "section", "decode". Every ≥20-char hex string (git SHAs run 3.6–3.9 bits/char) passes the gate → ENT-001 fires on commit SHAs across every repo, drowning real hits.
**Fix:** `\b(...)\b` word boundaries, drop bare `ec`/`rsa`, raise hex-specific threshold.

### C6. Fingerprints built from redacted evidence → findings silently lost (scanner core)
`hasher.py:15-18` used at `main.py:671-677, 801-805` — redaction keeps first4+last4, so two different secrets with same head/tail produce the same `finding_fingerprint`, which is `UNIQUE` (`sql/schema.sql:92`) → the second secret is **merged/lost forever**. `finding_fingerprint_from_raw` exists for exactly this and is unused on the main path. Same dedupe-key flaw in `advanced_detector.py:278-287`.
**Fix:** fingerprint from raw digest everywhere.

### C7. RAG leakage detection always crashes (enterprise)
`llm_security.py:413-414` — `if tokens > 8000:` but the variable is `total_tokens` → `NameError` on **every** call (verified by execution). The headline "RAG Leakage Prevention" feature cannot run.
**Fix:** rename variable.

### C8. UEBA subsystem dead on arrival — missing numpy import (enterprise)
`stream_processor.py` — `np.` used at 10+ sites, numpy never imported (verified). `_recompute_model()` fails every time (swallowed), `get_anomaly_score()` always returns `0.0`, percentile branch raises. The entire "Real-time Egress Monitoring, UEBA" pitch never functions.
**Fix:** `import numpy as np` + add numpy to requirements (see H14).

### C9. Policy gate fails OPEN (scanner core)
`policy_engine.py:813-820` — unknown/disabled `rule_id` returns `ALLOW`. A typo'd rule reference silently permits. Related: NL "require …" policies compile to `allow { true }` (`:505-514, 719`) — "Require MFA" becomes permissive.
**Fix:** DENY (or raise) for unknown rules; reject unimplementable intents.

### C10. Path traversal via `rule_id` — arbitrary write/delete (scanner + API)
`policy_engine.py:760-781` via `enterprise_ext.py:746-773` / `irm_api.py:1035-1066` — `rule_id` from JSON body used unsanitized in `policies_path / f"{rule_id}.rego"` → write/delete attacker content anywhere (`"../../evil"`).
**Fix:** validate `^[A-Za-z0-9_-]+$` + `resolve()` containment check.

### C11. Gateway proxy has zero authentication (dashboard core)
`gateway.py:566-659` — `/__gw/{service_key}/{path}` HTTP+WS proxy has no `Depends(...)`; access control lives only in host-matching middleware. Direct request with any Host header reaches the proxy → forwarded to localhost services with caller's `Authorization`/`Cookie` headers, bypassing `service_access_allowed` and demo-mode auth.
**Fix:** enforce `require_viewer` + `service_access_allowed` inside the proxy handlers.

### C12. Rate-limit + CSRF middlewares never registered (dashboard core)
`app.py:61-129` — both defined, neither attached (only feature_gate + route_enabled are). No rate limiting at all (token brute-force, unbounded CSV import). CSRF logic is also bypassable if wired (`Origin: evil.com` + no Referer passes).
**Fix:** register both, or delete; fix the origin check to deny when neither token nor allowed origin present.

---

## HIGH (grouped by area)

### Dashboard core / security
- **H1.** `app.py:6276-6290` — `/api/findings/{id}/triage` accepts any status string, writes **no audit record** (validate + `write_audit` like `patch_finding`).
- **H2.** Audit trail escapes feature gate: `/api/notifications/recent` returns `audit_log` rows to any viewer; `/api/export/evidence-package` dumps the full audit log (`feature_gate.py:26-52`).
- **H3.** Token expiry never enforced on the main path: `require_role` skips `resolve_token` → "expired" tokens work on every route (`auth.py:181-206`).
- **H4.** `normalize_role("super_admin")` (underscore) silently maps to **viewer**, while the legacy path treats it as admin — privilege depends on which store resolves it (`rbac.py:36-48`).
- **H5.** Dark-web correlation persists secret fragments (80 chars) in `correlation_reason`, exposed via `/api/dark-web/alerts` (`app.py:2363-2418`).
- **H6.** Duplicate CSV-export endpoints with divergent RBAC: `/api/findings/export/csv` requires analyst, `/api/export/csv` serves same data to any viewer (`app.py:2889 vs 6816`). Two parallel schedule systems (DB vs JSON file) shadow each other.
- **H7.** `async def` scan endpoints run blocking network/subprocess/SQLite work → whole dashboard freezes during any scan (`app.py:3883, 4015, 4144, ...`).
- **H8.** `/api/audit` joins `scan_id` to `monitored_users.id` → wrong username beside audit events (`app.py:6091`).
- **H9.** Scheduler thread starts at **import time** → duplicate scans under tests/multi-worker (`app.py:6617-6619`).
- **H10.** Tenant API re-returns `api_keys` on every create/list/get (should be one-time + masked) (`app.py:5226-5335`).

### API layer
- **H11.** `operations.py:338-416` — `_execute_history_scan` raises `NameError` on every error path (`HTTPException` imported only inside `register_operations`) → history-scan errors surface as 500 NameError.
- **H12.** `future_tech_ext.py:320-349` — model-theft ingest reads any existing file <4 KB (SSH keys, small configs); events endpoint is viewer-readable.
- **H13.** `future_tech_ext.py:762-787` → `ft_vault.py:404-440` — rotation `targets[].path` unconfined read-modify-write; `.bak` files leak the **old plaintext secret** beside arbitrary files.
- **H14.** `enterprise_api.py:948-1082` — `report_id`/`tracking_id` traversal via `%5C`; `record_download` writes the resolved file.
- **H15.** `future_tech_ext.py:493-640` — `dlp/scan-tree`, `quantum/scan`, `confidential/assess` accept any `root` → analyst-gated filesystem enumeration.
- **H16.** ReDoS: `POST /api/custom-rules/test` compiles+runs user regex over user content in `async def`, no timeout → one `(a+)+$` hangs the event loop (`enterprise_api.py:439-461`). Uploads have no size cap.
- **H17.** `irm_api.py:855-903` — DAST `target` fetched server-side with no private-range block (169.254.169.254 pivot).
- **H18.** `operations.py:869-894` — `/api/integrations/status` leaks SMTP hosts, SIEM endpoints, Jira/ServiceNow URLs to viewers.
- **H19.** `operations.py:1293-1396` — `/api/activity/collect` skips the approval check its docstring promises → any analyst can track **any** GitHub username (breaks the consent model).
- **H20.** `enterprise_api.py:907-945` — `/api/compliance/report` is a stub writing fake "completed" reports with empty findings, polluting the reports listing.

### Scanner core
- **H21.** `secret_scanner.py:70-83` — `proc` unbound → `NameError`; local TruffleHog scans 100% broken (module currently unimported; `external_scanners.py` duplicates it).
- **H22.** `ml_detector.py:392-404` — model scores **redacted** evidence (`abcd****wxyz`) → ML confirmation/severity escalation of regex findings is meaningless.
- **H23.** `credential_verifier.py:285-289` — Stripe verification uses Bearer auth; Stripe requires Basic → **valid** keys marked "invalid", no rotation case opened.
- **H24.** `github_app.py:41-66` — installation-token cache ignores `installation_id` → wrong-repo token reuse.
- **H25.** `advanced_detector.py:389-406` — composite rules fire `critical` (confidence 0.85) on any base64-ish string near "token/password" within 50-80 chars — git SHAs qualify → FP engine when advanced detection is on.
- **H26.** `github_client.py:135-140` — `list_tree` ignores `truncated` → silent false negatives on big repos; `get_commit_files` silently empty for >300-file commits.
- **H27.** `db.py:353-412` — `upsert_finding` SELECT-then-INSERT race → `IntegrityError` crash mid-scan under concurrency. No WAL/`busy_timeout` (`db.py:14-27`) → "database is locked" under dashboard+scanner concurrency.
- **H28.** `metrics.py:181-265` — `collect()` adds absolute DB counts on **every scrape** → counters grow unboundedly; histograms retain every sample forever.
- **H29.** `baseline.py:29-41` — corrupt baseline silently resets to `{}` → every legacy secret re-fires as new (alert flood); non-atomic save.

### Enterprise / integrations
- **H30.** `external_scanners.py:127, 166, 238, 270` — fields named `evidence_redacted` carry **raw secrets** from gitleaks/trufflehog/detect-secrets/bandit; downstream treats them as safe to store/report. Same in `darkweb_providers.py` (`raw_metadata=item`).
- **H31.** Secrets on command lines: `enterprise_scanners.py:289`, `supply_chain.py:321`, `sprint2_enterprise.py:506` (`--password` argv); `external_scanners.py:108` passes the **GitHub token** as `--repo-config`. `cosign sign-blob` has no `--password` flag → signing fails *and* leaks.
- **H32.** `supply_chain.py:177-187` — SLSA signature check hashes `provenance.__dict__` which **includes the signature** → verification mathematically impossible; trust gate is fake in both directions.
- **H33.** `ft_tee.py:110-113, 306-318` — "no-plaintext-secrets" control is **inverted**: secret found → evidence non-empty → status "pass". A manifest full of hardcoded passwords scores perfectly.
- **H34.** `ft_dlp.py:327-351` — DLP enforcement downgrades blocks: alphabetically-last category wins (pii "review" overwrites pci "block"); severity-threshold check uses overall max → `password=hunter2secret`+email can be **allowed** (verified end-to-end).
- **H35.** `llm_security.py:609-617` — system-prompt leakage detector matches "I cannot provide" → every ordinary refusal = **critical** finding (verified).
- **H36.** `attack_path.py:334` — `KeyError` on any path through a dangling node (group/service nodes never added; verified).

### Entrypoints / config / packaging
- **H37.** **Real PII shipped in templates**: `src/config.example.yaml:10-12` contains a real employee identity (`company_user_id: "43708"`, `github_username: "bhabex0"`, `email: "bhabeshkumar.das@citiustech.com"`); `.env.example:37` has a personal email. The example config is **not inert**: `docker-compose.yml:26` mounts it as production config, `Dockerfile:43` bakes it in. Also `alert_config.py:21` has a personal email in a comment.
- **H38.** `setup_alerts.py:116-125` — "preserve existing values" loop body is `pass`; then opens `.env` with `'w'` → **wipes real GitHub token/SMTP/SIEM config**, replaces with placeholder. Also always writes `smtp.gmail.com` regardless of input.
- **H39.** scikit-learn/joblib missing from `requirements.txt` + `pyproject.toml`, yet `cli.py train-ml` and the ML detector need them (Dockerfile installs `libgomp1` — sklearn's runtime — for a package that isn't there). PyYAML undeclared (works only transitively).
- **H40.** `insert_monitored_user.py` — text-inserts a duplicate `MonitoredUser` class into `src/gitshield/db/models.py`; re-running breaks the package + test conftest. One-shot, already applied — do not re-run.

---

## MEDIUM (abridged — full list in appendix notes)

- **ReDoS/unbounded inputs** in custom-rules test + uploads (H16 overlap); `record_download` unbounded JSON growth + KeyError 500.
- **CWD-dependent storage split-brain**: `enterprise_api.py` uses relative `./data/...` while `app.py` passes absolute `DATA_DIR` to other registrars — launched from a different CWD, file stores vanish and singleton sharing is false.
- **Engine singletons race**: `get_enhanced_engine(repo_path)` caches first instance, ignores later paths; `_git_analyzer`/`_staged_analyzer` are module globals swapped mid-flight by concurrent requests.
- **`custom-rules/export` writes to a client-supplied `file_path`** (admin-gated) — stream as FileResponse instead.
- **Access-log middleware**: new SQLite connection + `CREATE TABLE IF NOT EXISTS` on **every request**, `access_logs` never pruned.
- **CSP allows `'unsafe-inline' 'unsafe-eval'`** — largely negates XSS protection on a dashboard that renders finding evidence.
- **Demo tokens hardcoded** (`irm-admin-token`, `irm-super-admin-token`…) confer admin/super-admin whenever `DEMO_MODE=true`; one misconfigured env var hands out full admin. `run_dashboard.py` defaults demo mode **on** and prints the tokens.
- **`sprint3_enterprise.py`**: tenant path traversal (`tenant_id` unsanitized); "FIPS mode" branches byte-identical (compliance theater).
- **`graph_db.py`**: Kuzu backend write-only/broken (schema init always throws → silent SQLite fallback); visited-check via substring LIKE breaks on `user:1` vs `user:12`.
- **`sprint2_scanners.py:353`** canary email regex unsatisfiable (stray `$` anchor) — dead canary. **`sprint1_scanners.py:226`** S3-encryption rule inverted (flags *encrypted* buckets).
- **`enterprise_orchestrator.py`** — stub cluster: DAST target hardcoded localhost, supply-chain/LLM-sec/remediation stages return empty or `{'status':'configured'}` while reporting as run; attack-path builder created then unused.
- **`darkweb_providers.py`** — 4 vendor adapters (ZeroFox/Recorded Future/SpyCloud/Flare) with endpoints that don't match real vendor APIs; every failure path `return []` → silent zero-results indistinguishable from "no threats". Telegram `getChatHistory` doesn't exist.
- **`ha_dr.py`** — API health check `return True` (can never fail); sync/async replication both `shutil.copy2` of a live SQLite file (corruption-prone); scheduled backups never actually scheduled.
- **main.py**: ~90 lines dead code after `return 0` in `cmd_version()` (botched-merge artifact); duplicate import; DSPM phase re-downloads every blob (doubles GitHub rate-limit exposure); bogus `finding_id=int(fingerprint[:8])` in audit log; **5 contradictory version strings** across 7 files (0.2.0 / 1.0.0 / 1.1.0).
- **Makefile broken on every target** (unterminated quote; invokes `gitshield.cli.commands` which doesn't exist top-level; flake8 undeclared). Two competing pytest configs (pytest.ini silently overrides pyproject coverage gate).
- **requirements.txt hygiene**: pytest/pytest-asyncio as runtime deps; alembic pinned but never imported; installed versions diverge wildly from pins (fastapi 0.163 vs 0.104) yet tests pass — pins stale/unverified.
- **evidence_ledger.py**: chain append not atomic (concurrent appends fork the chain); signature check skipped when `signature` NULL → a DB writer can strip signatures and still pass `verify_chain`.
- **Redaction leaks first4+last4** (most of a ≤16-char secret) in `findings.evidence_redacted`, alerts, SARIF; **four divergent redactors** exist.
- **SARIF export hardcodes `/blob/main/` + `startLine: 1`** → GitHub code-scanning links to wrong refs.
- **model_trainer.py**: `training_accuracy` computed on the training set (no holdout) → misleadingly high confidence.
- **policy_engine OPA server** bound `0.0.0.0:8181` unauthenticated; PIPEs never drained (deadlock risk); `test_policy` validation decorative + writes non-Rego test files that poison the policy dir.
- **`/api/health/detailed` unauthenticated** returns raw DB error strings + disk layout.
- **Gateway proxy strips CSP/X-Frame-Options** from proxied responses; WS relay leaks tasks on disconnect, drops binary frames.
- **~5 verbatim doubled `except HTTPException: raise` blocks**; HA handlers duplicated verbatim between `irm_api.py` and `monitor_actions.py`; `_jsonable`/`_db_connection`/`_now` copy-pasted across 4 files.
- **`DELETE /api/rbac/users/{id}` takes `purge` from a JSON body** — many clients drop DELETE bodies → silent wrong behavior.

---

## Dead Code & Duplication Map (~7,700 LOC orphaned)

Verified by AST import scan of `src/`, `src/dashboard/`, `main.py`, `cli.py`, `tests/`, `scripts/`. "Prod-orphan" = imported only by tests.

| Family | LIVE | ORPHANED (LOC) |
|---|---|---|
| Dark web / TI | `threat_intel.py`, `dark_web_monitor.py`, `darkweb_scanner.py` | `dark_web.py` (~69, self-declared stubs), `darkweb_providers.py` (~231) → **~300** |
| NHI | `nhi_governance.py` (in-memory only) | `nhi.py` (~44), **`nhi_store.py` (~886 — entire SQLite credential store unused)** → **~930** |
| Remediation | `ai_remediation.py` | `remediation.py` (~168), `remediation_engine.py` (~592, **test-only**) → **~760** |
| Ticketing | `ticketing.py` | `ticket_manager.py`, `ticket_base.py`, `jira_integration.py`, `servicenow_integration.py`, `slack_integration.py` → **~580** |
| SIEM | `siem_advanced.py` + `siem_integrations.py` (both live, overlapping) | `siem.py` (~41 stub) |
| Webhooks | `webhook_handler.py` | `github_webhook_handler.py`, `webhooks.py`, `webhook_server.py` → **~120** |
| Alerts | `notifier.py`, `alert_suppressor.py` | `alert_notifier.py` (~448), `alert_config.py` (~68) → **~516** |
| Compliance | **two live engines**: `compliance.py` (~241) vs `compliance_automation.py` (~1187) | — |
| `src/integrations/` | **nothing imports any of it** | `github_app.py` (~556), `jira_integration.py` (~671), `servicenow_integration.py` (~886), `slack_integration.py` (~998), `pagerduty_integration.py` (~855) → **~3,966** |
| Misc orphans | — | `secret_scanner.py` (~239), `verification.py` (~174), `baseline.py` (~52), `sarif_export.py` (~4) → **~470** |

**Notable inversion:** the *smallest* module in each duplicated family is usually the live one (`scanner/github_app.py` 76 LOC beats `integrations/github_app.py` 556; `nhi_governance.py` beats `nhi_store.py` 886) — and the most complete implementations are exactly the ones nothing imports. Decide per family: wire in the better one or delete.

**`src/gitshield/` package:** an older parallel architecture (class-based engine, SQLAlchemy ORM, AlertBus) — nothing under `src/` imports it, **but `tests/conftest.py` does**, so deleting it breaks collection of the entire 193-test suite. Safe deletion procedure: (1) rewrite conftest to drop gitshield imports, (2) delete `tests/unit/test_detector.py` + `tests/integration/test_scan.py`, (3) remove broken Makefile targets, (4) then delete the package. Git tracks none of it — only backup is the copy inside the (now renamed) nested tree.

---

## Stub Features (placeholder presented as working)

| Location | Stub |
|---|---|
| `supply_chain.py:177-187` | SLSA verification "simulate" — can never succeed (H32) |
| `sprint3_scanners.py:723-727` | `_get_ecosystem_deps` returns `[]` → typosquatting detection dead; `_get_cvss` always `None` |
| `attack_path.py:952-974` | `_find_unused_permissions` returns `[]`; risky-combinations can never match (AWS action strings vs edge-type values) |
| `enterprise_orchestrator.py:448-511` | supply-chain/LLM-sec/remediation/attack-path stages return empty or "configured" while reporting as run |
| `enterprise_scanners.py:611-618, 707-710` | workflow-file scan `pass`; `trivy-container` recorded as run without running |
| `sprint3_enterprise.py:136-196` | FIPS mode toggles nothing |
| `graph_db.py:199-210, 296-299` | Kuzu backend broken/unreachable; result parsing "would go here" |
| `ha_dr.py:153-160, 489-490` | API health check always True; scheduled backups never executed |
| `darkweb_providers.py` (whole file) | 4 vendor adapters, fabricated endpoints, swallowed errors |
| `darkweb_scanner.py:221-226, 335-338, 163` | leak-DB source placeholder; nonexistent Telegram API method |
| `sprint2_enterprise.py:794-804, 828` | pdf/html reports produce nothing; recipients never notified |
| `llm_security.py:155-162` | `_load_ml_model` is `pass` |
| `enterprise_api.py:907-945` | compliance report stub writes fake "completed" reports (H20) |

**Positive note:** the `future_tech.py` / `ft_*` family is the best-engineered code in this slice — explicit "honesty boundary" docstrings and `post_quantum_applied: False` flags (despite H33/H34 bugs).

---

## Test Suite Health

- **193 collected → 191 passed, 2 skipped (ML/sklearn missing), 0 failed** in 2m53s.
- Gaps: `src/cli.py` (0 tests), `run_scan` pipeline (only `load_users`), `config_validation.py` (0), `github_client.py` (0), most of the 7,000-line `dashboard/app.py`.
- Root `test_*.py` files (17) are urllib smoke scripts hitting localhost:8080, not pytest tests — misnamed; `test_pipeline.py` targets the old nested copy.
- ~54 of 59 root scripts are disposable one-offs; dangerous ones: `insert_monitored_user.py` (H40) and the `fix_*.py` family (blind source rewriting).
- Only **9 files** are git-tracked under "Git Shield" — everything else untracked; nested copies (`git-shield/` legacy tree, `git-shield-react-scaffold/`, `security-audit-service/`) add ~100k untracked files, none ignored in `.gitignore`.

---

## Recommended Fix Order

**Wave 1 — trust-breaking (do first, mostly small diffs):**
1. C1 datetime bug (auth/feature-gate enforcement) — ~10 lines
2. C2 cloud INSERT tuple — copy the aligned version
3. H11 `HTTPException` import in operations.py — 1 line
4. C7 `tokens`→`total_tokens` — 1 line; C8 `import numpy as np` — 1 line
5. C5 entropy word boundaries; C6 fingerprint-from-raw
6. H37 scrub real PII from `config.example.yaml`/`.env.example`; H38 fix `setup_alerts.py` `.env` wipe
7. C10/H13/H14 path sanitization (`rule_id`, `targets[].path`, `report_id`) — one shared helper
8. C3/C4/H12/H15/H17 confine filesystem/network targets to allowlists

**Wave 2 — enforcement & exposure:**
9. C11 gateway proxy auth; C12 register (or delete) rate-limit/CSRF middlewares
10. H1 triage validation+audit; H2 gate audit-export endpoints; H5 stop persisting secret fragments; H10 mask API keys
11. H30 stop putting raw secrets in `evidence_redacted`; H31 secrets off argv; unify the four redactors
12. H33/H34 invert-fix TEE control + DLP downgrade (severity-ranked, not alphabetical)

**Wave 3 — hygiene:**
13. Delete/consolidate per the dead-code map (~7,700 LOC); decide `src/gitshield/` fate (rewire conftest first)
14. Split `app.py` monolith using the existing `register_*` router pattern; extract a findings-repository helper (the copy-paste INSERT drift caused C2)
15. Version-string unification; Makefile repair; requirements.txt reconciliation (add sklearn/joblib/PyYAML, move dev deps out); `.gitignore` the nested trees
16. Stub features: either implement or mark honestly (the `ft_*` pattern shows how)

---

*Report consolidated from five parallel review agents. All findings verified against source; items marked "(verified)" were confirmed by execution.*
