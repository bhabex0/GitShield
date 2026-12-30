/* ============================================================================
   gsAI Knowledge Base - instant platform intelligence for the gsAI assistant.

   Curated from README.md, docs/, CODE_REVIEW_REPORT.md and the actual source
   tree (audited 2026-12). Platform questions (architecture, code,
   implementation, integrations, config, deployment, CLI, security) are
   answered from memory - NO network round-trip. Live-data questions
   (findings, scans, users) fall through to the API-backed logic in
   dashboard_enhanced_v2.js.

   Public API:
     window.GSAI_KB.search(question) -> { id, title, answer, score } | null
     window.GSAI_KB.entries          -> full entry list
     window.GSAI_KB.topics()         -> [{id,title}] catalogue
   ==========================================================================*/
(function () {
  'use strict';

  var ENTRIES = [
    {
      id: 'overview',
      title: 'What is GitShield',
      keywords: ['what is gitshield', 'about gitshield', 'overview', 'platform', 'purpose', 'what does gitshield', 'gitshield do', 'introduction'],
      answer: 'GitShield is an enterprise-grade, self-hosted GitHub data-leakage monitoring platform built from scratch in Python. It monitors APPROVED employees\u2019 public GitHub accounts for leaked secrets (AWS keys, tokens, private keys), customer data, confidential/internal data and PII \u2014 then alerts, correlates with dark-web threat intel, tracks remediation (MTTD/MTTR SLAs), and generates compliance reports (GDPR/SOC2/HIPAA). Key differentiator: personal-account monitoring, not just org repos. 100% open source (MIT), zero licensing cost.'
    },
    {
      id: 'architecture',
      title: 'Architecture & data flow',
      keywords: ['architecture', 'how does it work', 'data flow', 'design', 'components', 'system design', 'pipeline flow'],
      answer: 'Data flow: (1) GitHub REST API ingestion with rate-limit backoff \u2192 (2) detection engines (regex + entropy + ML + advanced/contextual) scan file contents \u2192 (3) SHA-256 fingerprints deduplicate findings \u2192 (4) snapshot comparison detects new/modified/renamed/deleted files \u2192 (5) alerting via SMTP/Slack/Teams/webhooks with severity thresholds \u2192 (6) dark-web correlation matches MISP/CSV/STIX indicators \u2192 (7) everything lands in SQLite/PostgreSQL with an append-only audit trail \u2192 (8) the FastAPI dashboard serves all of it, plus JSON/CSV/SARIF exports.'
    },
    {
      id: 'tech-stack',
      title: 'Tech stack',
      keywords: ['tech stack', 'built with', 'programming language', 'framework', 'python version', 'what languages', 'dependencies'],
      answer: 'Backend: Python 3.12+, FastAPI + uvicorn, SQLite (MVP) or PostgreSQL (production). Frontend: vanilla HTML/CSS/JS dashboards + a React 18/Vite/TypeScript dashboard (frontend/). Clients: React Native/Expo mobile app (mobile/) and a Chrome/Firefox/Edge browser extension (browser-extension/). Detection: custom regex engine + Shannon entropy + optional scikit-learn TF-IDF/Random-Forest ML. Deployment: Docker, Docker Compose, Kubernetes, Helm. Charts: Chart.js (vendored locally, CSP-safe).'
    },
    {
      id: 'code-structure',
      title: 'Code structure / directories',
      keywords: ['code structure', 'directory structure', 'folder', 'modules', 'source code layout', 'where is', 'repo structure', 'file layout', 'codebase'],
      answer: 'src/main.py = CLI entry; src/cli.py = Click commands; src/scanner/ = the engine (~90 modules): detector.py (regex+entropy), ml_detector.py, github_client.py (API+backoff), hasher.py (SHA-256/fingerprints), db.py, threat_intel.py, dark_web_monitor.py, sarif.py, compliance.py, alert_notifier.py, audit.py, nhi_governance.py, risk_scorer.py, sla_tracker.py, remediation_engine.py, push_protection.py, ft_* future-tech family, policy_engine.py (OPA/Rego), enterprise_orchestrator.py. src/dashboard/ = FastAPI app: app.py (~7000 lines, 452 routes), auth.py (bearer RBAC), rbac.py, gateway.py (single-domain proxy), operations.py, enterprise_api.py, irm_api.py, monitor_actions.py, feature_gate.py, static/ (the UIs). Also: sql/schema.sql, tests/ (194), k8s/, helm/, scripts/, demo/, mobile/, browser-extension/, frontend/ (React).'
    },
    {
      id: 'detection-overview',
      title: 'How detection works',
      keywords: ['how does detection work', 'detection engines', 'how does it find', 'detect secrets', 'scanning process', 'how scanning works', 'analysis engines'],
      answer: 'Four detection layers run per file: (1) REGEX - 50+ built-in patterns (AWS, GitHub, Slack, Stripe, private keys, connection strings, PII, customer/confidential data) plus custom rules you create/test in the UI; (2) ENTROPY - Shannon entropy \u2265 threshold on \u226520-char tokens with keyword context (git-SHA-shaped hex is excluded to kill false positives); (3) ML - optional TF-IDF + Random Forest (scikit-learn) for patterns regex misses, with configurable min confidence; (4) ADVANCED - contextual composite rules (secret keyword near a high-entropy token), base64/hex decoding, and a DLP classifier. Findings are fingerprinted (SHA-256 of raw evidence) for dedup, risk-scored 0-100, and severity-ranked.'
    },
    {
      id: 'regex-rules',
      title: 'Regex detection & custom rules',
      keywords: ['regex', 'regular expression', 'detection rules', 'custom rules', 'patterns', 'rule builder', 'rule tuning'],
      answer: 'Built-in rules live in src/config.example.yaml (detection section) and the security-audit-service pattern library \u2014 covering cloud keys, tokens, private keys, DB URLs, PII and company-confidential patterns. Custom rules: create/test via the Detection Rules UI or POST /api/custom-rules. Rule testing is ReDoS-protected: nested-quantifier patterns are rejected instantly and everything else runs in an isolated child process with a 5s hard kill. Rules support severity, category, and allowlist suppression (rule/path/evidence matching with optional expiry).'
    },
    {
      id: 'entropy',
      title: 'Entropy analysis',
      keywords: ['entropy', 'shannon', 'high entropy', 'randomness', 'entropy threshold'],
      answer: 'Entropy detection (src/scanner/entropy.py) computes Shannon entropy (bits/char) over tokens \u226520 chars. A finding fires when entropy \u2265 threshold (default 3.5, configurable in config.yaml: detection.entropy_threshold) AND there\u2019s a keyword hint nearby (api_key, secret, token, password\u2026) or the token is base64-like/\u226564-hex. Tuned in 2026-12: bare "ec"/"rsa"/"private" keywords removed and hash-shaped hex excluded, so git commit SHAs no longer flood ENT-001 while real high-entropy secrets still fire.'
    },
    {
      id: 'ml-detection',
      title: 'ML-powered detection',
      keywords: ['machine learning', 'ml detection', 'random forest', 'tf-idf', 'ml model', 'train model', 'ai detection'],
      answer: 'Optional ML layer (src/scanner/ml_detector.py): TF-IDF vectorization + Random Forest classifier for secret detection beyond regex. Configure with ML_MODEL_PATH and ML_MIN_CONFIDENCE (default 0.7) env vars; train via the CLI. Requires scikit-learn + joblib (declared as the [ml] extra in pyproject.toml). When sklearn isn\u2019t installed the platform degrades honestly \u2014 regex/entropy/DLP still run and the UI reports ML as unavailable rather than faking results. The model trainer uses a holdout split for honest accuracy numbers.'
    },
    {
      id: 'false-positives',
      title: 'False positives & allowlist',
      keywords: ['false positive', 'allowlist', 'allow list', 'suppression', 'noise', 'tuning false'],
      answer: 'Three layers: (1) ALLOWLIST - persisted suppression rules matching rule_id / file path / evidence substring, with optional expiry; manage via the dashboard Allowlist page or API. (2) One-click "Mark False Positive + Allowlist" directly from any finding (sets status false_positive and creates a suppression). (3) Alert suppression window (alert_suppression) to silence notification floods during triage. Suppression events are recorded in the audit trail, so nothing disappears silently.'
    },
    {
      id: 'risk-scoring',
      title: 'Risk scoring & severity',
      keywords: ['risk score', 'risk scoring', 'severity', 'scoring 0-100', 'how is risk', 'prioritization'],
      answer: 'Every finding gets a 0-100 risk score (src/scanner/risk_scorer.py) from weighted factors: severity, exposure (public repo/branch), credential type sensitivity, verification status, dark-web correlation hits, NHI involvement, and file sensitivity. Severity bands: critical / high / medium / low / info. The dashboard\u2019s risk heatmap and findings table sort by score; bulk triage and campaigns use it for prioritization.'
    },
    {
      id: 'hash-tracking',
      title: 'Hash tracking & change detection',
      keywords: ['hash', 'sha-256', 'sha256', 'change detection', 'snapshot', 'deduplication', 'fingerprint', 'modified renamed'],
      answer: 'Findings are identified by SHA-256 fingerprints computed from RAW evidence (collision-safe; redacted-evidence fingerprints were fixed in the 2026-12 audit). File snapshots (src/scanner/change_tracker.py) hash every scanned file, so each scan classifies files as new/unchanged/modified/renamed/deleted \u2014 catching re-uploaded or moved sensitive content. The findings table uses INSERT\u2026ON CONFLICT upserts (WAL + busy_timeout) so concurrent scanner + dashboard writes never race. Databases are integrity-checked via the evidence ledger (hash-chained, tamper-evident).'
    },
    {
      id: 'monitored-users',
      title: 'Monitored users & onboarding',
      keywords: ['monitored users', 'onboarding', 'approve user', 'add employee', 'monitor account', 'who is monitored', 'user approval'],
      answer: 'Only APPROVED accounts are ever scanned (consent model): add via the Users page or POST /api/monitored-users (company_user_id, github_username, email, department, approved_by). Bulk onboarding: POST /api/monitored-users/import-csv. GitHub handle verification/profile preview before approving: GET /api/github/profile/{username}. The scanner merges DB-approved users with config/CSV users from src/config.example.yaml (monitored_users list with status: active). Offboarded accounts move to the Offboarded section with residual-access tracking; reactivation is one click.'
    },
    {
      id: 'offboarding',
      title: 'Offboarding tracking',
      keywords: ['offboard', 'offboarding', 'employee left', 'residual access', 'deprovision'],
      answer: 'The Offboarded section (Monitor module 23 / Users page) tracks identities that left: their monitored status flips to offboarded, historical findings stay linked for attribution, and residual-access indicators (still-pushed commits, active tokens in leaks) are surfaced so access can be confirmed revoked. Reactivation is supported when someone returns. The activity collector only tracks users whose status is active/approved \u2014 enforced server-side (2026-12 audit fix H19).'
    },
    {
      id: 'alerting',
      title: 'Alerting channels (IRM)',
      keywords: ['alerting', 'alerts', 'notification channels', 'smtp', 'email alerts', 'how are alerts sent', 'alert thresholds'],
      answer: 'Real-time IRM alerting via four channels, each with its own severity threshold in config.yaml (alerting.*): EMAIL/SMTP (SMTP_HOST/PORT/USER/PASSWORD/FROM, IRM_EMAIL_TO recipient), SLACK (SLACK_WEBHOOK_URL), MICROSOFT TEAMS (TEAMS_WEBHOOK_URL), and generic WEBHOOKS. Default thresholds: email=medium, slack=high, teams=high, webhook=critical. Alert config is also editable at runtime in Settings \u2192 Alerting. Failures are reported honestly (channel health is tracked in the channel_health table); test notifications are available from the Integrations page.'
    },
    {
      id: 'siem',
      title: 'SIEM integration',
      keywords: ['siem', 'splunk', 'sentinel', 'elastic', 'security information', 'log forwarding', 'cef'],
      answer: 'SIEM export (src/scanner/siem*.py): events are formatted as JSON, CEF or LEEF (SIEM_TYPE=generic|splunk|sentinel|elastic) and dispatched to SIEM_ENDPOINT over HTTP webhook, or written to file output. Trigger per-scan or on-demand via CLI (--siem-dispatch) or the dashboard Integrations page (test + configure flows). Dispatches are audit-logged. Note: only open-source/generic formats are used by design \u2014 no commercial SIEM agents required.'
    },
    {
      id: 'ticketing',
      title: 'Jira & ServiceNow ticketing',
      keywords: ['jira', 'servicenow', 'ticketing', 'create ticket', 'incident ticket', 'issue tracking'],
      answer: 'Native ticket creation when configured: JIRA_URL + JIRA_EMAIL + JIRA_API_TOKEN, or SERVICENOW_URL/USER/PASSWORD. Findings/incidents can raise tickets from the dashboard (remediation & incident workflows) or via the integrations API; webhook/test flows let you verify connectivity without creating real tickets. Ticket links are stored back on the finding/case for the audit trail. Unconfigured systems are reported as not-configured rather than silently skipped.'
    },
    {
      id: 'dark-web',
      title: 'Dark web & threat intel',
      keywords: ['dark web', 'threat intel', 'misp', 'stix', 'correlation', 'leak database', 'indicators', 'threat actors'],
      answer: 'Dark-web correlation matches findings against imported threat-intel indicators: MISP events, STIX 2.1 bundles, or custom CSV (import via CLI --import-misp / --import-custom-ti or the Dark Web page). Matching keys: file hashes, indicator values (hashes/domains/emails), with one-way digests stored in correlation reasons (raw values never persisted \u2014 2026-12 audit fix H5). Threat-actor tracking (actors, IOCs, campaigns, TTPs/MITRE) lives in the threat_actors/iocs/campaigns tables. Vendor "dark web" adapters are honestly marked unavailable unless a real feed is configured.'
    },
    {
      id: 'nhi',
      title: 'NHI (non-human identity) governance',
      keywords: ['nhi', 'non-human identity', 'machine identity', 'service account', 'api key governance', 'secret lifecycle'],
      answer: 'NHI governance (src/scanner/nhi_governance.py + the encrypted vault) inventories machine credentials found in leaks and configured in the platform: API keys, tokens, service accounts \u2014 with ownership attribution, rotation state, and revocation workflow. The local vault (ft_vault) stores values AES-256-GCM encrypted (never plaintext at rest); rotation rewrites dependent .env/yaml/json target files (confined to the scan root) and no longer keeps plaintext .bak copies. Summary via CLI --nhi-summary or the NHI Governance dashboard section.'
    },
    {
      id: 'compliance',
      title: 'Compliance reporting',
      keywords: ['compliance', 'gdpr', 'soc2', 'hipaa', 'pci', 'audit report', 'evidence package'],
      answer: 'Report generation (src/scanner/compliance.py + compliance_automation.py): GDPR, SOC2 Type II, HIPAA (and PCI-DSS toggles in Settings). Reports reflect REAL findings data \u2014 the fake "completed with empty evidence" stub was replaced in the 2026-12 audit (H20). Evidence packages (ZIP) bundle findings + audit trail + control mappings for auditors. Maps to GDPR Art. 30 records-of-processing and SOC2 CC7.2 monitoring. Generate via dashboard Compliance page, POST /api/compliance/report, or CLI --compliance-report gdpr|soc2|hipaa.'
    },
    {
      id: 'audit-log',
      title: 'Audit trail',
      keywords: ['audit', 'audit log', 'audit trail', 'tamper', 'who did what', 'append only'],
      answer: 'Append-only audit trail (src/dashboard/audit.py): every sensitive action (logins, triage, rule changes, user management, scans, alerts, exports) is recorded twice \u2014 the operational audit_log table AND a hash-chained evidence_ledger (each entry stores the SHA-256 of its payload plus the previous entry\u2019s hash, optional HMAC signature). Tampering is detectable via GET /api/evidence/ledger/verify. Access is role-gated: analyst+ for audit/notifications, admin for access logs and evidence exports (viewer exposure was closed in the 2026-12 audit). Maps to GDPR Art. 30 / SOC2 CC7.2.'
    },
    {
      id: 'rbac',
      title: 'Authentication & RBAC',
      keywords: ['rbac', 'roles', 'viewer', 'analyst', 'admin', 'authentication', 'bearer token', 'permissions', 'role hierarchy', 'access control'],
      answer: 'Bearer-token auth with a role hierarchy: Viewer=0 (read-only), API=0 (machine identity), Analyst=1 (triage, scans, policy), Admin=2 (settings, registry), Super Admin=3 (users, features, gateway, everything). Tokens are stored as SHA-256 digests, shown once at creation, rotatable, and expiry-checked (30-day window, TOKEN_EXPIRY_SECONDS env). Super Admin creates accounts + per-user feature grants (inherit/allow/deny over 39 features). Webhooks use fail-closed HMAC-SHA256 verification. Demo mode (DEMO_MODE=true) is a development-only convenience requiring explicit opt-in at launch.'
    },
    {
      id: 'demo-mode',
      title: 'Demo mode',
      keywords: ['demo mode', 'demo', 'demo tokens', 'try it', 'sandbox', 'no login'],
      answer: 'DEMO_MODE=true is development-only: anonymous requests get the demo-viewer role, and hardcoded demo tokens work (irm-analyst-token, irm-viewer-token, irm-admin-token, irm-super-admin-token, api-service-token). Since the 2026-12 audit, start_server.py REQUIRES an explicit GITSHIELD_ALLOW_DEMO=true acknowledgement and prints a loud warning \u2014 demo mode can never be forced on accidentally. For production: DEMO_MODE=false + RBAC-issued tokens only. Demo tokens are rejected entirely when DEMO_MODE is false.'
    },
    {
      id: 'api',
      title: 'REST API',
      keywords: ['api', 'rest api', 'endpoints', 'openapi', 'swagger', 'http api', 'integration api'],
      answer: 'FastAPI serves ~452 routes, all bearer-token gated except health/liveness and the auth endpoints. Interactive docs at /docs (OpenAPI/Swagger). Major families: /api/findings (list/triage/bulk/export), /api/scans (+/cloud, /trigger), /api/monitored-users (+import-csv), /api/rbac (users/roles/features), /api/settings, /api/gateway (services/config/routes), /api/dark-web (import/actors/correlate), /api/custom-rules (+test/import/export), /api/compliance*, /api/integrations, /api/audit, /api/evidence/*, /api/activity, /api/notifications, /api/webhooks/github (HMAC-verified), /api/health. Sensitive routes (audit, exports, vault, access-logs, detailed health) are analyst/admin-gated.'
    },
    {
      id: 'dashboard-workspaces',
      title: 'Dashboards & workspaces',
      keywords: ['dashboard', 'workspace', 'irm dashboard', 'analyst dashboard', 'viewer dashboard', 'ui', 'which dashboard'],
      answer: 'Five role-gated workspaces on one origin (single-domain gateway, no subdomain hopping): IRM Dashboard (/IRM-dashboard \u2014 full monitoring/triage/response), Analyst (/Analyst-dashboard \u2014 focused investigation), Viewer (/viewer-dashboard \u2014 read-only), Super Admin (/super-admin-dashboard \u2014 control plane), Monitor (/monitor \u2014 the 26-module GitShield monitoring workspace). Plus the React dashboard (/app) and audit workspaces (/audit, /audit-ui). Login routes you by role automatically; every workspace shares the same design system (navy/cyan, SVG icon sprite, command palette).'
    },
    {
      id: 'super-admin',
      title: 'Super Admin control plane',
      keywords: ['super admin', 'control plane', 'feature grants', 'service registry', 'gateway urls', 'create user'],
      answer: 'The Super Admin dashboard is the unified control plane: Users & Roles (create/disable/delete accounts, rotate tokens, per-feature grants over 39 features), Features (master switches per feature), Registry (port/subdomain service registry persisted to data/gateway_services.json), Settings (alerting/detection/compliance), Workspaces (inline-loading of every workspace), Gateway URLs (enable/disable single-domain routes), Services (live health probes), and the Monitor Command Center embedding all 26 monitor modules. Cmd/Ctrl+K opens the command palette to jump anywhere. User management is Super-Admin-only (admin role can view, not mutate).'
    },
    {
      id: 'monitor-workspace',
      title: 'Monitor workspace (26 modules)',
      keywords: ['monitor', 'monitor workspace', '26 modules', 'module catalog', 'monitor sections'],
      answer: 'The Monitor workspace (/monitor, served from the git-shield nested tree) organizes GitShield into 26 sequenced modules in three groups: MONITORING (Dashboard, Findings, Dark Web, User Activity, Alert Suppression, Credential Rotation, Audit Log, Scan History), OPERATIONS (Incident Campaigns, SLA & On-call, Remediation, Integrations, Detection Rules, NHI Governance, Post-Incident Review, Evidence & SBOM, Coverage & Gaps, Observability, Push Protection, Mobile & Extension, CI/CD\u00b7API\u00b7SOC), ADMINISTRATION (Users, Offboarded, Settings, Compliance, Feature Cross-Check). The Super Admin embeds it as an iframe workspace with prev/next stepping.'
    },
    {
      id: 'threat-map',
      title: 'Global Threat Map & live feed',
      keywords: ['threat map', 'global threat map', 'attack map', 'live feed', 'cisa', 'kev', 'feodo', 'c2', 'botnet', 'live attacks', 'threat feed'],
      answer: 'The Global Threat Map (/threat-map, also served at monitor.localhost:8080) is a REAL-intelligence-only operations view. It plots real tracked actor origins (pulsing diamonds with country attribution) and streams a Live Attack & Incident Feed where every entry is source-tagged: CISA KEV (US-Catalog of Known Exploited Vulnerabilities, 6h server-side cache), C2 (abuse.ch Feodo Tracker live botnet IP blocklist with malware family + online/offline + last-seen, 15min cache), GITSHIELD (your real findings/scans/actors), DARK WEB (correlated alerts), INCIDENT (your campaigns). Backend: src/dashboard/threat_feed.py + GET /api/threat-feed/external with honest ok/stale/unavailable statuses, TTL caches, stale-on-error fallback. Nothing is ever simulated - unreachable feeds post an honest STATUS entry and retry; absent intel shows import guidance (MISP/STIX/CSV). Feed health shows in the header (KEV \u2713 \u00b7 Feodo \u2713); refresh at boot, every 5 min, and on tab focus.'
    },
    {
      id: 'env-config',
      title: 'Environment configuration',
      keywords: ['environment variables', 'env config', '.env', 'configuration variables', 'setup config', 'what env'],
      answer: 'Key .env variables: GITHUB_TOKEN (required for real scans), DATABASE_URL (sqlite:///./data/gitshield.db default; postgresql:// for prod), DEMO_MODE, DASHBOARD_HOST/PORT (default 127.0.0.1:8080), LOG_LEVEL, SMTP_HOST/PORT/USER/PASSWORD/FROM + IRM_EMAIL_TO (alerts), SLACK_WEBHOOK_URL, TEAMS_WEBHOOK_URL, SIEM_ENDPOINT + SIEM_TYPE, JIRA_*/SERVICENOW_* (ticketing), THREAT_INTEL_DB, AWS/GITHUB/SLACK_VERIFICATION_ENABLED, ML_MODEL_PATH + ML_MIN_CONFIDENCE. Security knobs added by the audit: TOKEN_EXPIRY_SECONDS (default 30 days), RATE_LIMIT_MAX (100) + RATE_LIMIT_WINDOW (60s), GITSHIELD_SCAN_ROOT (filesystem confinement), GITSHIELD_VERIFICATION_HOSTS (SSRF allowlist), GITSHIELD_DAST_ALLOW_PRIVATE, GITSHIELD_ALLOW_DEMO (demo-mode acknowledgement required by start_server.py). Template: .env.example \u2014 never commit real .env.'
    },
    {
      id: 'yaml-config',
      title: 'YAML configuration',
      keywords: ['config.yaml', 'yaml config', 'scan settings', 'alert thresholds', 'config file', 'config example'],
      answer: 'src/config.example.yaml drives the scanner with four top-level blocks: monitoring (org_name, scan_interval_hours, max_file_size_kb 512, ignore_extensions/ignore_paths, users list with company_user_id/github_username/email/department/approved_by/at, optional users_csv), detection (enable_entropy + entropy_threshold 3.5 bits/char, verify_credentials, external_scanners for gitleaks/trufflehog etc., all off by default), alerting (min_severity + channels: email to-list, slack/teams via webhook_env references), dark_web (enabled/provider, approved providers only). DB-approved users merge with this file at scan time. The file ships with placeholder identities only \u2014 real PII was scrubbed in the 2026-12 audit.'
    },
    {
      id: 'cli',
      title: 'CLI commands',
      keywords: ['cli', 'command line', 'src.main', 'commands', 'terminal', 'run scan cli', 'make targets'],
      answer: 'python -m src.main \u2014 flags: --init-db, --scan, --demo (no token needed), --export-json/--export-csv/--export-sarif, --compliance-report gdpr|soc2|hipaa, --import-misp/--import-custom-ti, --correlate-dark-web, --verify-credentials, --nhi-summary, --risk-score, --campaign-summary, --siem-dispatch, --doctor (health check), --history (scan history). All take --config src/config.example.yaml. Makefile targets: setup, init, test, lint, scan, docker-build, docker-run, deploy, demo, clean. The dashboard launcher is run_dashboard.py (watchdog off by default) or start_server.py (demo mode needs GITSHIELD_ALLOW_DEMO=true).'
    },
    {
      id: 'docker',
      title: 'Docker deployment',
      keywords: ['docker', 'container', 'compose', 'dockerfile', 'image', 'containerize'],
      answer: 'Multi-stage Dockerfile (python:3.11-slim base) builds gitshield:latest; docker-compose.yml runs it with the data volume + .env mounted, hardened (non-root, resource limits). Quick start: make docker-build && make docker-run, or docker run -p 8080:8080 -v $(pwd)/data:/app/data -v $(pwd)/.env:/app/.env gitshield:latest. The container serves the dashboard on 8080 with SQLite at /app/data/gitshield.db (mount a volume to persist). For production prefer PostgreSQL via DATABASE_URL.'
    },
    {
      id: 'kubernetes',
      title: 'Kubernetes & Helm',
      keywords: ['kubernetes', 'k8s', 'helm', 'cluster', 'deploy k8s', 'chart'],
      answer: 'k8s/ holds raw manifests; helm/ is the chart (helm install gitshield ./helm --namespace gitshield --create-namespace). Hardening: non-root securityContext, read-only root filesystem, drop ALL capabilities, seccomp profile, resource requests/limits, no hostNetwork. Secrets go in a gitshield-secrets Secret (GITHUB_TOKEN, SMTP_PASSWORD, SLACK_WEBHOOK_URL, TEAMS_WEBHOOK_URL, JIRA_API_TOKEN, SERVICENOW_API_TOKEN). Known gap (2026-12 audit): the CI deploy job references infra that doesn\u2019t exist yet (deployment/gitshield-worker, registry tags) \u2014 wire it to your cluster before using auto-deploy.'
    },
    {
      id: 'cicd',
      title: 'CI/CD pipeline',
      keywords: ['ci', 'cd', 'continuous integration', 'github actions', 'ci pipeline', 'build pipeline'],
      answer: '.github/workflows/ci.yml runs on push/PR: (1) lint (flake8, line-length 180) + pytest; (2) secret scan with gitleaks + trufflehog on main; (3) multi-arch Docker build pushed to ghcr.io on main; (4) kubectl deploy on main. Local equivalents: make test / make lint / gitleaks detect --source . / trufflehog filesystem . --only-verified. The test suite is 194 tests (unit + integration), runs in ~4 minutes. Audit caveat: the deploy stage needs your registry/cluster config, and CI supply-chain hygiene (pinned action SHAs, permissions blocks) is a recommended follow-up.'
    },
    {
      id: 'storage',
      title: 'Storage & database',
      keywords: ['database', 'sqlite', 'postgres', 'storage', 'schema', 'where is data stored', 'tables'],
      answer: 'SQLite by default (data/gitshield.db, WAL mode + busy_timeout since the 2026-12 audit), PostgreSQL for production via DATABASE_URL. Schema (sql/schema.sql, 70+ tables) covers: findings (UNIQUE fingerprint upserts), scans, monitored_users, repositories, file_snapshots, audit_log, evidence_ledger (hash chain), alerts, dark_web_alerts/correlations, threat_actors, iocs, campaigns, rotation_cases, suppression/alert windows, oncall/escalations, post_incident_reviews, rbac_users, access_logs, activity/alert tables, and the enterprise sprint tables (tenants, dspm, ueba\u2026). Threat intel lives in a separate store (THREAT_INTEL_DB).'
    },
    {
      id: 'push-protection',
      title: 'Push protection / pre-commit',
      keywords: ['push protection', 'pre-commit', 'pre-push', 'prevent leak', 'block commit', 'git hook'],
      answer: 'Prevent leaks BEFORE publish: src/scanner/push_protection.py runs the same detection engines (regex + entropy + ML when available) over staged files or a push payload and returns block/warn decisions. Wire it as a git pre-commit/pre-push hook (scripts/gitshield_pre_commit.py) or via the dashboard Push Protection section to test the gate. GitHub push-protection style integration and the webhook receiver (fail-closed HMAC) cover server-side prevention. Findings from blocked pushes are recorded for the audit trail.'
    },
    {
      id: 'sla',
      title: 'SLA tracking (MTTD/MTTR) & on-call',
      keywords: ['sla', 'mttd', 'mttr', 'on-call', 'escalation', 'response time', 'breach'],
      answer: 'SLA tracker (src/scanner/sla_tracker.py) measures MTTD (detection \u2192 triage) and MTTR (triage \u2192 remediation) per finding, tracks breach thresholds, and drives on-call rotations + escalation workflows (oncall_state/escalations tables). The SLA & On-call dashboard section shows breach reports and the current rotation. Campaigns and remediation actions feed the same timelines, so response performance is auditable over time (SOC2 CC7.x evidence).'
    },
    {
      id: 'incidents',
      title: 'Incident campaigns',
      keywords: ['incident', 'campaign', 'campaigns', 'coordinated response', 'incident workflow', 'group findings'],
      answer: 'Incident campaigns group related findings (same credential, same user, same leak event) into a tracked response effort: assignment to owners, workflow status (new \u2192 triaged \u2192 contained \u2192 remediated \u2192 closed), linked tickets, and timeline events. Security campaigns provide coordinated multi-team response. Campaign summary via CLI --campaign-summary or the dashboard Incidents section. Every state change is audit-logged with actor + timestamp.'
    },
    {
      id: 'remediation',
      title: 'Remediation workflow',
      keywords: ['remediation', 'fix finding', 'auto remediation', 'revoke credential', 'remediate', 'resolution'],
      answer: 'Per-finding remediation: guided playbooks (rotate/revoke the exposed credential, purge history, verify), automated actions where providers support them (AWS IAM via boto3, GitHub token revocation, Slack token revocation \u2014 all open APIs), and webhook/API workflows for custom systems. Remediation actions are tracked (remediation_actions table) with verification status; NHI rotation cases track credential rotation to closure (rotation_cases/rotation_events). Post-incident reviews capture lessons learned. The AI-remediation module is honestly advisory-only: plans are generated, execution is never faked.'
    },
    {
      id: 'post-incident',
      title: 'Post-incident reviews',
      keywords: ['post-incident', 'pir', 'postmortem', 'lessons learned', 'review process'],
      answer: 'Post-Incident Review module (Monitor module 15 / dashboard section): structured PIR records per incident \u2014 timeline, root cause, impact, what went well/poorly, and follow-up actions with owners. Feeds compliance evidence (SOC2 change-management, GDPR breach documentation) and the audit trail. Accessible from the incident/campaign context in the dashboard.'
    },
    {
      id: 'exports',
      title: 'Data exports (JSON/CSV/SARIF)',
      keywords: ['export', 'sarif', 'json export', 'csv export', 'download findings', 'code scanning format'],
      answer: 'Three export formats: JSON (full fidelity), CSV (spreadsheets/BI), and SARIF 2.1.0 (upload to GitHub code scanning / other AST tools \u2014 src/scanner/sarif.py). Triggers: CLI (--export-json/--export-csv/--export-sarif), dashboard export buttons, or GET /api/export/*. Access is role-gated (analyst+ for bulk exports; the evidence-package export \u2014 which embeds the audit log \u2014 is admin-only). Known cosmetic issue: SARIF URLs hardcode /blob/main/ refs.'
    },
    {
      id: 'mobile',
      title: 'Mobile app',
      keywords: ['mobile', 'react native', 'expo app', 'phone', 'ios', 'android'],
      answer: 'React Native/Expo app in mobile/ for IRM visibility on the go: findings lists, triage actions, and notifications against the same bearer-token API (EXPO_PUBLIC_API_BASE_URL config, default http://127.0.0.1:8080). Role gating applies server-side, so a viewer token on mobile behaves exactly like the web viewer. Current state: functional but light-themed with Expo default branding \u2014 brand icon/splash assets are a known TODO (app.json has no icon configured).'
    },
    {
      id: 'browser-extension',
      title: 'Browser extension',
      keywords: ['browser extension', 'chrome extension', 'firefox', 'edge', 'extension popup'],
      answer: 'Manifest V3 extension (browser-extension/) for Chrome/Firefox/Edge: content scripts activate on github.com blob/file views to flag leaked secrets inline, a popup shows quick platform status, and shared.js talks to your GitShield API (default http://127.0.0.1:8080, configurable). All icons ship (16/48/128 PNG). Load unpacked from browser-extension/ in developer mode. Detection reuses the same pattern philosophy as the server engines.'
    },
    {
      id: 'github-api',
      title: 'GitHub API integration',
      keywords: ['github api', 'rate limit', 'github token', 'api quota', 'secondary limit', 'backoff'],
      answer: 'src/scanner/github_client.py wraps the GitHub REST API with: fine-grained PAT auth (GITHUB_TOKEN), exponential backoff + retry on rate-limit and secondary-limit responses, quota-aware pausing, and paginated repo/commit/tree/blob fetching. Truncation honesty: recursive trees GitHub caps at 100k entries and commit file lists capped at 300 now log explicit warnings instead of silently under-scanning. Only PUBLIC repos of APPROVED users are touched (authorized-scope enforcement). A GitHub App identity (JWT \u2192 installation tokens) is supported via src/scanner/github_app.py with per-installation token caching.'
    },
    {
      id: 'github-webhooks',
      title: 'GitHub webhooks (real-time)',
      keywords: ['github webhook', 'push event', 'real-time webhook', 'webhook receiver', 'instant scan'],
      answer: 'Inbound real-time mode: POST /api/webhooks/github receives push/pull_request/create events, verified with fail-closed HMAC-SHA256 (GITHUB_WEBHOOK_SECRET \u2014 unsigned payloads are REJECTED, and when the secret is unset the endpoint returns 503 rather than trusting anything). Replay protection guards deliveries. Verified events can trigger on-demand scans of the pushed content, so leaks surface in minutes instead of waiting for the next scheduled scan. Outbound webhooks (alerting/SIEM) are separate \u2014 see Alerting and SIEM.'
    },
    {
      id: 'security-model',
      title: 'Security & privacy model',
      keywords: ['security model', 'privacy', 'legal', 'authorized use', 'data minimization', 'is it safe', 'compliance privacy'],
      answer: 'Design rules: AUTHORIZED USE ONLY (explicit written approval per monitored account), PUBLIC repos only, data minimization (SHA-256 hashes + redacted evidence \u2014 raw secrets are never persisted; 2026-12 audit closed the remaining paths: cloud-scan INSERT, correlation reasons, external-scanner evidence, vault .bak files). Platform security: bearer RBAC with hashed tokens, fail-closed webhook HMAC, CSRF + rate-limit middleware (registered), security headers + CSP, path-confined file endpoints (scan root), SSRF-guarded verification/DAST targets, ReDoS-isolated rule testing. GitHub ToS compliant. Audit trail is tamper-evident (hash-chained ledger).'
    },
    {
      id: 'testing',
      title: 'Testing',
      keywords: ['tests', 'pytest', 'test suite', 'testing', 'coverage', 'test count'],
      answer: '194 tests (pytest), ~4 minutes: tests/unit (detector, entropy, hasher, db, notifier, rbac, credential verifier, threat intel, webhook security, future-tech engines, stress\u2026) + tests/integration (scan pipeline). Run: make test or pytest -q. ML tests auto-skip when scikit-learn is absent (2 skips). Config lives in pytest.ini (single source of truth after the 2026-12 consolidation). The 2026-12 audit added regression tests for the SSRF guard (credential verifier) and vault confinement (path guard). Stress test: 100 users \u00d7 50 repos.'
    },
    {
      id: 'troubleshooting',
      title: 'Troubleshooting',
      keywords: ['troubleshoot', 'not working', 'error', 'failed', 'debug', 'problem', 'why is', 'fix error'],
      answer: 'Common fixes: (1) GitHub 401/403 \u2192 check GITHUB_TOKEN validity/permissions (fine-grained, repo read). (2) Rate limits \u2192 the client backs off automatically; very large orgs may need longer waits. (3) "database is locked" \u2192 WAL is on by default now; if you see it, check for stale processes holding data/gitshield.db. (4) Dashboard 401s \u2192 token expired (30d window) \u2014 rotate via Super Admin. (5) Demo tokens rejected \u2192 DEMO_MODE must be true (and start_server.py needs GITSHIELD_ALLOW_DEMO=true). (6) python -m src.main --doctor runs a full system health check. (7) ML unavailable \u2192 pip install scikit-learn joblib (or: pip install ".[ml]").'
    },
    {
      id: 'gsai-help',
      title: 'What gsAI can do',
      keywords: ['what can you do', 'help', 'gsai', 'assistant', 'who are you', 'your abilities', 'ask you'],
      answer: 'I\u2019m gsAI, the GitShield platform assistant. Instantly (no network needed): platform architecture, code structure, detection engines, integrations (SIEM/Slack/Teams/Jira/ServiceNow/dark web), configuration, CLI, deployment (Docker/K8s/Helm), security model, troubleshooting \u2014 just ask about the platform. Live from your database: findings counts/severities, recent leaks, scan stats, user activity. Try: "how does detection work", "explain the architecture", "how do I integrate SIEM", "how many critical findings?"'
    },
    {
      id: 'enterprise-scanners',
      title: 'External scanner integrations',
      keywords: ['gitleaks', 'trufflehog', 'external scanners', 'bandit', 'semgrep', 'detect-secrets', 'pip-audit', 'hadolint'],
      answer: 'GitShield orchestrates open-source scanners when their binaries are installed (enable in config external_scanners): gitleaks + trufflehog (secrets), semgrep (SAST), detect-secrets, bandit (Python lint), safety + pip-audit (dependency vulns), reposilint, hadolint (Dockerfiles). Honesty contract (2026-12 audit): missing/failed tools are LOGGED and reported via get_last_run_status() instead of silently returning zero findings, and their raw outputs are redacted before storage \u2014 a scanner that didn\u2019t run can never masquerade as a clean scan. The dashboard Settings \u2192 Environment card shows which binaries are actually installed.'
    },
    {
      id: 'credential-verification',
      title: 'Credential verification',
      keywords: ['verify credentials', 'verification', 'is the key valid', 'check credential', 'live verification'],
      answer: 'Optional live verification (AWS/GitHub/Slack-style providers in credential_verifier.py) tests whether a leaked credential is still active, so you prioritize real exposure. Security (2026-12 audit C3): generic bearer verification is SSRF-guarded \u2014 https-only, host must be in GITSHIELD_VERIFICATION_HOSTS allowlist, private/link-local ranges refused, redirects disabled; without configuration the credential is simply not sent anywhere (reported honestly). Enable per provider: AWS_VERIFICATION_ENABLED / GITHUB_VERIFICATION_ENABLED / SLACK_VERIFICATION_ENABLED. CLI: --verify-credentials.'
    },
    {
      id: 'scan-scheduling',
      title: 'Scan scheduling',
      keywords: ['schedule', 'scheduled scans', 'cron', 'recurring scan', 'automation', 'periodic'],
      answer: 'Recurring scans: configure schedules in the dashboard (Scan Schedules section, scan_schedules table) or via SCAN_SCHEDULE_CRON in .env (e.g. "0 */6 * * *" = every 6 hours). Each scheduled run goes through the full pipeline (ingest \u2192 detect \u2192 dedup \u2192 snapshot \u2192 alert \u2192 correlate) and is recorded in scan history (--history). The GitHub-webhook receiver complements scheduling for minute-level real-time coverage. Note: the in-app scheduler thread only runs when the dashboard process is up \u2014 for serverless scheduling use cron/systemd timers against the CLI.'
    },
    {
      id: 'evidence-sbom',
      title: 'Evidence & SBOM',
      keywords: ['evidence', 'sbom', 'software bill of materials', 'provenance', 'evidence package', 'slsa'],
      answer: 'Evidence & SBOM (Monitor module 16): every finding carries evidence (redacted snippet + raw-evidence SHA-256 digest) chained into the tamper-evident evidence ledger; compliance evidence packages ZIP the bundle for auditors. SBOM generation (src/scanner/sbom.py) inventories dependencies for supply-chain analysis; SLSA provenance verification exists in supply_chain.py \u2014 rebuilt in the 2026-12 audit to do REAL cryptographic signature verification over the canonical payload (the old check hashed the signature itself and could never pass). Cosign signing passes the key password via COSIGN_PASSWORD env, never argv.'
    },
    {
      id: 'licensing',
      title: 'License & open source',
      keywords: ['license', 'mit', 'open source', 'cost', 'commercial', 'free'],
      answer: 'MIT licensed \u2014 100% open source, zero licensing cost, self-hosted. No commercial dependencies in the detection/alerting/dashboard stack (open-source libs only: FastAPI, requests, boto3, Chart.js, React\u2026). The design philosophy explicitly avoids commercial tools (no Splunk/Sentinel agents, no GitHub Advanced Security, no TruffleHog/Gitleaks as required binaries \u2014 they\u2019re optional orchestrations). Contributing: fork \u2192 branch \u2192 tests (make test + make lint) \u2192 PR. Support: GitHub issues/discussions.'
    },
    {
      id: 'live-data',
      title: 'Live data questions',
      keywords: ['how many findings', 'current findings', 'live data', 'my data', 'recent leaks', 'scan stats', 'my scans'],
      answer: 'For YOUR live data I query the platform APIs directly (findings, scans, stats). Ask things like "how many critical findings?", "show recent leaks", or "what\u2019s the scan status?" and I\u2019ll fetch real numbers from your database. For platform knowledge (code, implementation, integrations, config) I answer instantly from the built-in knowledge base \u2014 no round-trip needed.'
    },
    {
      id: 'threat-feed-sync',
      title: 'Threat-feed auto-sync',
      keywords: ['threat feed', 'feed sync', 'threatfox', 'urlhaus', 'spamhaus', 'blocklist', 'feodo', 'abuse.ch', 'abuse_ch_api_key', 'indicator sync', 'sync feeds', 'iocs', 'indicator store'],
      answer: 'A server daemon syncs 5 REAL public threat feeds at startup and every 6 hours (THREAT_FEED_SYNC_HOURS): Spamhaus DROP (malicious CIDR blocks, no key), blocklist.de (live brute-force attack IPs, no key), abuse.ch Feodo C2 (botnet C2 IPs + malware family, no key), and abuse.ch ThreatFox + URLhaus (IPs, domains, URLs, hashes + malware families - require a FREE ABUSE_CH_API_KEY from auth.abuse.ch; without it they honestly report skipped_no_key and are never faked). Everything lands in the unified iocs store with dedup (value_hash), source tags, first/last seen, and a per-feed registry (threat_feed_syncs) the UI shows live. Your own MISP/STIX/CSV imports dual-write into the same store. Manual sync: the Threat Feeds card button or POST /api/threat-feed/sync (analyst+). Details: docs/10-threat-intel-feeds.md.'
    },
    {
      id: 'geolocation',
      title: 'City-level geolocation',
      keywords: ['geolocation', 'geoip', 'geolite2', 'maxmind', 'city level', 'location', 'geo database', 'asn', 'autonomous system', 'where is the ip', 'geo_own_db'],
      answer: 'Indicator IPs get REAL city-level geolocation with no license key needed: geo_own_db builds a self-hosted database from the GeoLite2-City CSVs in data/ (millions of IPv4/IPv6 network blocks -> city, country, lat/lon), and GeoLite2-ASN.mmdb adds the ASN + organisation. MaxMind .mmdb files work too (drop GeoLite2-City.mmdb in data/, or set GEOLITE2_ACCOUNT_ID + GEOLITE2_LICENSE_KEY for auto-download). Lookup order: own DB first, then .mmdb. Every stored geo records which real database provided it (geo_source). Honesty contract: no database = no coordinates - the UI says "geolocation not configured" and nothing is ever estimated. CIDR blocks are looked up at their base address and labelled approximate. Map pins only appear for indicators with real coordinates.'
    },
    {
      id: 'socradar',
      title: 'SocRadar console',
      keywords: ['socradar', 'attack surface', 'asm', 'digital risk', 'drp', 'typosquat', 'vulnerability intel', 'vuln intel', 'kev sync', 'nvd', 'threat hunting rules', 'hunt rules'],
      answer: 'The SocRadar console (monitor map button + Super Admin) exposes four modules over their APIs: ATTACK SURFACE MANAGEMENT (monitored domains, discovered assets, discovery action), DIGITAL RISK PROTECTION (brand monitoring, typosquatting detection), VULNERABILITY INTEL (CISA KEV sync + per-CVE NVD enrichment, risk-scored records), and THREAT HUNTING (create hunt rules - ioc/keyword/correlation kinds - and run them against your real findings + synced intel, with a results table). Reads work for every role; mutations need analyst+. All data is real module data - honest empty states until you add domains/brands/rules. Endpoints: /api/asm/*, /api/drp/*, /api/vuln/*, /api/hunt/*.'
    },
    {
      id: 'system-update',
      title: 'Self-update from a repo zip',
      keywords: ['update', 'upgrade', 'zip upload', 'self update', 'new version', 'apply update', 'rollback', 'settings updates', 'install dependencies', 'restart server'],
      answer: 'Super Admin -> Settings -> Updates: upload a GitHub repo zip (Code -> Download ZIP). The engine stages it safely (zip-slip/symlink/size defenses, non-GitShield zips refused), then shows a FILE-BY-FILE DIFF (changed / new / unchanged / deleted-upstream / protected-skipped). Apply (confirm word required) takes AUTOMATIC BACKUPS first - database + every overwritten file - then writes only changed+new files. Your .env, src/config.yaml and data/** are NEVER touched; upstream deletions are reported but never applied. Rollback restores the previous code state. Dependency installs (pip) are a separate explicit button. A validated restart button completes the loop. Everything is audited. Full runbook: docs/11-deployment-and-upgrades.md section 3b.'
    },
    {
      id: 'deploy-check',
      title: 'Deployment checker & machine migration',
      keywords: ['deploy check', 'new machine', 'migrate', 'another machine', 'ready', 'integrity check', 'drift', 'is this machine ready'],
      answer: 'scripts/deploy_check.py is the one-command readiness report for ANY machine: git state (commit/branch/dirty), python + core dependencies, .env key NAMES present (values are never printed), config presence, database integrity + foreign keys + schema drift + row counts, geo assets, and an optional live health probe. It answers READY / READY-with-degradations / NOT-READY honestly. Moving to a new machine: copy .env, src/config.yaml and the whole data/ folder (git never carries them - by design), clone the repo, pip install -r requirements.txt, start, then run deploy_check. Upgrades: backup -> git pull -> pip install -> restart (additive-only auto-migrations) -> deploy_check + pytest. Full runbook: docs/11-deployment-and-upgrades.md.'
    },
    {
      id: 'hunt-export',
      title: 'Hunt pivots, browsers & intel exports',
      keywords: ['hunt', 'pivot', 'export indicators', 'misp export', 'stix export', 'elastic export', 'siem push', 'soar', 'webhook push', 'enrichment', 'indicator browser', 'findings browser'],
      answer: 'Threat hunting: the map\u2019s Hunt button (or GET /api/threat-feed/hunt?q=) pivots one query across indicators, findings, actors and campaigns. Browsers: Indicators (searchable, paginated) and Findings (severity filters). Exports (GET /api/threat-feed/export?format=...): MISP event JSON, STIX 2.1 bundle (deterministic UUIDs; generic hashes honestly skipped), round-trip CSV (re-importable), full-fidelity JSON, and Elasticsearch _bulk NDJSON (gitshield-indicators-YYYY.MM, ECS-ish fields). SIEM/SOAR push: POST /api/threat-feed/export/push delivers batches to SIEM_WEBHOOK_URL / SOAR_WEBHOOK_URL (analyst+, audited, honest delivery status). Enrichment: GET /api/threat-feed/enrich?value= returns reputation + live geo/ASN + related findings/actors - the primitive SOAR playbooks call. Details: docs/10-threat-intel-feeds.md.'
    },
    {
      id: 'automation',
      title: 'Automation daemons & self-healing scans',
      keywords: ['automation', 'daemon', 'scheduler', 'auto scan', 'scan interval', 'scheduled', 'phantom', 'self heal', 'worker pid', 'duplicate scan'],
      answer: 'Two in-process daemons run the platform unattended: (1) SCAN SCHEDULER - every monitoring.scan_interval_hours from src/config.yaml (default 6; SCAN_INTERVAL_HOURS overrides; SCAN_SCHEDULER_DISABLED=1 turns it off) starts a real scan, never stacking (a live scan blocks it); (2) FEED SYNC - every THREAT_FEED_SYNC_HOURS (default 6) + ~20s after boot. Self-healing: each scan records its worker PID (scans.worker_pid); if a worker dies (crash/restart), the next trigger or scheduler detects the dead PID, closes the phantom row with an honest error, and starts fresh - no manual cleanup, no lockout. The duplicate-scan guard also refuses overlapping scans (409) so button-mashing can\u2019t stack workers or double-consume the GitHub API rate limit.'
    },
    {
      id: 'usage-tracking',
      title: 'Anonymous usage & leak tracking',
      keywords: ['traffic', 'anonymous tracking', 'clones', 'downloads', 'who downloaded', 'usage stats', 'referrers', 'canary hits', 'leak timeline', 'github traffic', 'incremental scan'],
      answer: 'GitHub\u2019s Traffic API is the only REAL signal for non-logged-in usage: aggregate clone/view counts, unique (anonymized) counts, referrers and popular paths over a rolling 14-day window - per repo, snapshotted daily in repo_traffic_snapshots. GitHub NEVER exposes identities and GitShield never invents them (honesty contract). Endpoints: GET /api/traffic/overview (viewer+), /api/traffic/history, /api/traffic/canary-hits (analyst+ - honeytoken download events with IP/UA; IPs are personal data), /api/traffic/leak-timeline (findings + dark-web + DRP merged), POST /api/traffic/refresh (analyst+, audited; without a token it honestly reports skipped_no_token). UI: dashboard "Usage & Leaks" panel + monitor-map Usage button. What is NOT possible for anyone: identifying anonymous individuals, or tracking on unmonitored surfaces (private channels/encrypted pastes) - only approved-provider feeds. Related: incremental scans skip repos whose HEAD sha is unchanged (partial walks never advance the sha), so quiet inventories scan in minutes.'
    }
  ];

  /* ------------------------------------------------------------- search */
  var STOP_WORDS = {
    'what': 1, 'is': 1, 'the': 1, 'a': 1, 'an': 1, 'of': 1, 'for': 1, 'to': 1,
    'in': 1, 'on': 1, 'and': 1, 'or': 1, 'how': 1, 'does': 1, 'do': 1, 'did': 1,
    'can': 1, 'could': 1, 'would': 1, 'should': 1, 'will': 1, 'about': 1,
    'explain': 1, 'tell': 1, 'me': 1, 'i': 1, 'you': 1, 'it': 1, 'its': 1,
    'this': 1, 'that': 1, 'with': 1, 'from': 1, 'are': 1, 'was': 1, 'were': 1,
    'be': 1, 'been': 1, 'gitshield': 1, 'platform': 0, 'working': 1, 'work': 1
  };

  function tokenize(question) {
    return String(question || '').toLowerCase()
      .split(/[^a-z0-9_.+-]+/)
      .filter(function (t) { return t.length > 1 && !STOP_WORDS[t]; });
  }

  function stems(word) {
    // naive singular/plural + verb-form folding for better recall
    var s = [word];
    if (word.length > 3 && word[word.length - 1] === 's' && word[word.length - 2] !== 's') {
      s.push(word.slice(0, -1));
    }
    if (word.length > 4 && word.endsWith('ing')) s.push(word.slice(0, -3));
    if (word.length > 3 && word.endsWith('ed')) s.push(word.slice(0, -2));
    return s;
  }

  function search(question) {
    var q = String(question || '').toLowerCase();
    if (!q.trim()) return null;
    // NOTE: no early return on empty tokens - "what is gitshield" is all
    // stop words, yet its PHRASE keyword must still match below.
    var tokens = tokenize(q);

    var tokenSet = {};
    tokens.forEach(function (t) {
      stems(t).forEach(function (s) { tokenSet[s] = true; });
    });

    var best = null;
    var bestScore = 0;
    for (var i = 0; i < ENTRIES.length; i++) {
      var entry = ENTRIES[i];
      var score = 0;
      for (var k = 0; k < entry.keywords.length; k++) {
        var kw = entry.keywords[k];
        if (kw.indexOf(' ') >= 0) {
          if (q.indexOf(kw) >= 0) score += 5;      // phrase hit - strong signal
        } else if (tokenSet[kw]) {
          score += 2;                               // single-token hit
        } else {
          var kwStems = stems(kw);
          for (var s2 = 0; s2 < kwStems.length; s2++) {
            if (tokenSet[kwStems[s2]]) { score += 1; break; }
          }
        }
      }
      // title words give a small boost when they appear in the question
      var titleWords = entry.title.toLowerCase().split(/[^a-z0-9]+/);
      for (var t2 = 0; t2 < titleWords.length; t2++) {
        if (titleWords[t2].length > 3 && tokenSet[titleWords[t2]]) score += 1;
      }
      if (score > bestScore) { bestScore = score; best = entry; }
    }

    if (!best || bestScore < 3) return null; // below confidence threshold
    return { id: best.id, title: best.title, answer: best.answer, score: bestScore };
  }

  function topics() {
    return ENTRIES.map(function (e) { return { id: e.id, title: e.title }; });
  }

  window.GSAI_KB = {
    entries: ENTRIES,
    search: search,
    topics: topics,
    version: '1.0.0'
  };
})();