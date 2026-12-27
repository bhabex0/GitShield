# GitShield Platform - Complete Tutorial Video Storyboard
**Full Platform Usage Guide: Setup → Findings → Analysis → Remediation → Continuous Monitoring**

---

## 🎬 VIDEO OVERVIEW

| Property | Value |
|----------|-------|
| **Title** | "GitShield Complete Platform Tutorial - From Zero to Secure" |
| **Duration** | 50-55 minutes (modular chapters, 14 chapters) |
| **Format** | 16:9, 1080p/4K, 60fps |
| **Style** | Live screen recording + motion graphics + voiceover |
| **Audience** | Security Engineers, DevSecOps, SOC Analysts, Engineering Managers, Super Admins, CISOs |
| **Prerequisites** | GitHub/GitLab org access, basic CLI knowledge |

---

## 📚 CHAPTER STRUCTURE

```
INTRO (0:00-2:00)
├── 0.1 What is GitShield? (30s)
├── 0.2 Architecture Overview (45s)
├── 0.3 What You'll Learn (45s)

CHAPTER 1: GETTING STARTED (2:00-9:00)
├── 1.1 Prerequisites & Access (90s)
├── 1.2 First Login & Dashboard Tour (2:00)
├── 1.3 Workspace Selection (60s)
├── 1.4 User Roles & Permissions (Admin vs Super Admin) (90s)
├── 1.5 Navigating 38 Sections (60s)

CHAPTER 2: SOURCE CONTROL INTEGRATION (9:00-16:00)
├── 2.1 GitHub Enterprise Setup (2:30)
├── 2.2 GitLab Cloud/GitLab Self-Hosted (2:00)
├── 2.3 Azure DevOps Integration (1:30)
├── 2.4 Repository Selection Strategy (1:00)

CHAPTER 3: DETECTION CONFIGURATION (16:00-23:00)
├── 3.1 Detection Engine Deep Dive (2:00)
├── 3.2 Entropy Thresholds (90s)
├── 3.3 ML/BERT Detector (90s)
├── 3.4 Custom Regex Patterns (60s)
├── 3.5 Allowlisting & Suppression (60s)

CHAPTER 4: ALERTING & NOTIFICATIONS (23:00-29:00)
├── 4.1 Alert Channels Overview (60s)
├── 4.2 Slack Integration (90s)
├── 4.3 PagerDuty Escalation (90s)
├── 4.4 Jira Ticket Creation (90s)
├── 4.5 Email Digests & Webhooks (60s)

CHAPTER 5: PUSH PROTECTION (29:00-34:00)
├── 5.1 Pre-commit Hooks (90s)
├── 5.2 CI/CD Pipeline Integration (2:00)
├── 5.3 Pre-receive Hooks (Server-side) (90s)
├── 5.4 Auto-Remediation Config (60s)

CHAPTER 6: FINDINGS WORKFLOW (34:00-43:00)
├── 6.1 Findings Dashboard Tour (2:00)
├── 6.2 Filtering & Search (90s)
├── 6.3 Triage Process (2:30)
├── 6.4 Bulk Operations (60s)
├── 6.5 Finding Details & Evidence (90s)

CHAPTER 7: ENTERPRISE DARK WEB & THREAT TRACKING (43:00-62:00) ⭐ NEW
├── 7.1 Dark Web Dashboard & Live Threat Feed (2:00)
├── 7.2 Importing Threat Intelligence (CSV, MISP, STIX) (2:00)
├── 7.3 Correlation Engine (Alerts → Findings → Users) (2:00)
├── 7.4 Threat Actor Dossiers (APT profiling, TTPs, Infrastructure) (2:00)
├── 7.5 IOC & Campaign Timeline Tracking (2:00)
├── 7.6 Watchlist: Track & Untrack Attackers (90s)
├── 7.7 Export: STIX, MISP, YARA, CSV (90s)

CHAPTER 8: ADVANCED THREAT INTELLIGENCE (62:00-72:00) ⭐ NEW
├── 8.1 Threat Intelligence Feeds Management (90s)
├── 8.2 Threat Enrichment (IOC enrichment with 12 sources) (90s)
├── 8.3 Actor Infrastructure Mapping (90s)
├── 8.4 Actor Victimology Tracking (90s)
├── 8.5 Campaign Targets & Prioritization (90s)
├── 8.6 MITRE ATT&CK Mapping per Actor (90s)

CHAPTER 9: INCIDENT RESPONSE (72:00-78:00)
├── 9.1 Creating Incidents (90s)
├── 9.2 Timeline & Evidence (90s)
├── 9.3 SLA Tracking (60s)
├── 9.4 Post-Incident Review (60s)

CHAPTER 10: COMPLIANCE & REPORTING (78:00-84:00)
├── 10.1 GDPR/SOC2/HIPAA/PCI Reports (2:00)
├── 10.2 Evidence Packages (90s)
├── 10.3 SBOM Generation (60s)
├── 10.4 Audit Trail (60s)

CHAPTER 11: SUPER ADMIN & RBAC (84:00-92:00) ⭐ UPDATED
├── 11.1 Admin vs Super Admin Role Separation (90s) ⭐ NEW
├── 11.2 User Management (Create, Edit, Delete, Rename) (2:00)
├── 11.3 Feature Grants & Per-User Overrides (90s)
├── 11.4 Role Configuration (60s)
├── 11.5 Audit Logging (Immutable) (60s)

CHAPTER 12: MONITOR WORKSPACE (92:00-97:00) ⭐ NEW
├── 12.1 Monitor Dashboard Overview (90s)
├── 12.2 Running Leak Scans (90s)
├── 12.3 Monitor Settings (Admin) (90s)

CHAPTER 13: GSAI ASSISTANT (97:00-102:00)
├── 13.1 Widget Overview (60s)
├── 13.2 Natural Language Queries (60s)
├── 13.3 Automated Triage (60s)

OUTRO (102:00-105:00)
├── Best Practices Summary (60s)
├── Resources & Links (30s)
├── Support & Community (30s)
```

---

## 🎯 DETAILED SCENE SCRIPTS

### **INTRO: What is GitShield? (0:00-2:00)**

```
[SCREEN: Terminal recording - git clone + first scan]
VO: "GitShield is a real-time data leakage detection platform that finds secrets, 
     credentials, and sensitive data across your entire software supply chain - 
     before they reach production."

[SCREEN: Architecture diagram animation]
VO: "It combines four detection layers: regex patterns for known formats, 
     Shannon entropy for high-randomness strings, a BERT-based ML model for 
     semantic understanding, and semantic taint tracking through your code's 
     abstract syntax tree."

[SCREEN: Dashboard montage - threat map, findings, incidents, compliance]
VO: "In this tutorial, you'll go from zero to a fully configured, production-ready 
     security posture. We'll cover source control integration, detection tuning, 
     alerting, push protection, incident response, compliance reporting, 
     enterprise Dark Web threat tracking, team management, and gsAI. 
     Let's begin."
```

### **CHAPTER 1: GETTING STARTED (2:00-9:00)**

#### 1.1 Prerequisites & Access
```
[SCREEN: Browser - navigate to http://127.0.0.1:8102]
VO: "First, ensure you have: admin access to your GitHub/GitLab organization, 
     a modern browser, and your GitShield instance URL. If you're self-hosting, 
     you'll need Docker and the license key from your account manager."
```

#### 1.2 First Login & Dashboard Tour
```
[SCREEN: IRM Dashboard loads - narrate each section]
VO: "Welcome to the IRM Dashboard. Top bar: workspace badge, global search 
     (Ctrl+K), notifications, user menu. Left sidebar: 40+ sections organized 
     into Monitoring, Operations, Security & Intelligence, Administration. 
     Center: metric cards showing total findings, critical/high/medium, dark 
     web correlations, avg risk score."
```

#### 1.3 Workspace Selection
```
[SCREEN: Click user avatar → Switch to Analyst → Switch to Viewer → Back to IRM]
VO: "Switch workspaces anytime via the user menu. Analyst hides admin-only 
     sections. Viewer is read-only. Monitor is specialized for GitHub leak 
     monitoring. Super Admin is for platform administration."
```

#### 1.4 User Roles & Permissions (Admin vs Super Admin) ⭐ NEW
```
[SCREEN: Super Admin → Users & Roles → Show Admin vs Super Admin capabilities]
VO: "Four core roles plus Super Admin: Viewer (read-only), Analyst (triage, 
     scans), Admin (full control over settings and integrations), API Service 
     (machine accounts). Super Admin is separate and higher - only Super Admin 
     can create, edit, delete, or rename user accounts and manage RBAC. 
     Admin cannot manage user accounts. This separation ensures 
     least-privilege governance."
```

#### 1.5 Navigating 38 Sections
```
[SCREEN: Sidebar scroll through all 40+ sections]
VO: "Forty-plus sections across four categories: Monitoring, Operations, 
     Security & Intelligence, and Administration. New sections include Dark 
     Web Intelligence, Monitor, Super Admin, and Advanced Dark Web."
```

### **CHAPTER 2: SOURCE CONTROL INTEGRATION (9:00-16:00)**

#### 2.1 GitHub Enterprise Setup
```
[SCREEN: Setup Wizard → Step 1: Connect → GitHub Enterprise]
VO: "Click the setup wizard from the dashboard banner. Step 1: Connect. 
     For GitHub Enterprise, you need: hostname, a GitHub App or PAT with 
     repo:admin, admin:org, admin:repo_hook scopes. We'll use a GitHub App 
     for granular permissions."
```

#### 2.2 GitLab Cloud/Self-Hosted
```
[SCREEN: Add GitLab → Personal Access Token]
VO: "For GitLab: Settings → Access Tokens. Create token with api, read_repository, 
     read_user scopes. In GitShield: select GitLab Cloud or Self-Hosted, 
     enter URL and token."
```

#### 2.3 Azure DevOps
```
[SCREEN: Azure DevOps PAT with Code (Read) scope]
VO: "Azure DevOps: User settings → Personal access tokens → Full access or 
     custom with Code (Read), Project & Team (Read). Enter organization URL 
     and PAT."
```

#### 2.4 Repository Selection Strategy
```
[SCREEN: Step 2: Repos - filter by language, last push]
VO: "Step 2: Select repositories. Filter by language, last activity, size. 
     Best practice: start with production repos, exclude forks, archives, 
     and low-activity repos."
```

### **CHAPTER 3: DETECTION CONFIGURATION (16:00-23:00)**

#### 3.1 Detection Engine Deep Dive
```
[SCREEN: Settings → Security tab]
VO: "Four detection layers work in sequence: Regex patterns (200+ built-in), 
     Entropy, ML/BERT transformer, Semantic Analysis (AST taint tracking)."
```

#### 3.2 Entropy Thresholds
```
[SCREEN: Entropy slider at 4.5 → show examples]
VO: "Default 4.5 bits/char. Lower = more findings/FPs. Higher = fewer findings. 
     Test with your codebase. Most teams settle between 4.0-5.0."
```

#### 3.3 ML/BERT Detector
```
[SCREEN: Toggle ML on/off → show confidence diff]
VO: "ML detector uses fine-tuned BERT. Understands context: test fixture vs 
     production secret. Enable for production."
```

#### 3.4 Custom Regex Patterns
```
[SCREEN: Manage Patterns → Add custom pattern]
VO: "Add org-specific patterns: internal API keys, proprietary token formats. 
     Test against sample code before saving."
```

#### 3.5 Allowlisting & Suppression
```
[SCREEN: Allowlist tab → add test fixtures path]
VO: "Allowlist by file path, repo, or secret value hash. Suppression: dedup, 
     severity gating, rate limits, circuit breakers."
```

### **CHAPTER 4: ALERTING & NOTIFICATIONS (23:00-29:00)**

#### 4.1 Alert Channels Overview
```
[SCREEN: Settings → Integrations → 7 channels]
VO: "Seven channels: Slack, Microsoft Teams, Email, PagerDuty, Jira, Webhook, 
     Splunk. Configure once, route everywhere."
```

#### 4.2 Slack Integration
```
[SCREEN: Add Slack → OAuth → select channels]
VO: "Slack: Install GitShield app. Select channels per severity. Test with 
     'Send Test'."
```

#### 4.3 PagerDuty Escalation
```
[SCREEN: PagerDuty → Integration Key → Escalation Policy]
VO: "PagerDuty: Create service → Events API v2 integration key. Map GitShield 
     severity to PagerDuty urgency."
```

#### 4.4 Jira Ticket Creation
```
[SCREEN: Jira Cloud → OAuth → Project SEC → Auto-create]
VO: "Jira: Connect via OAuth. Select project. Map fields. Status transitions 
     sync back to GitShield."
```

#### 4.5 Email Digests & Webhooks
```
[SCREEN: Email digest config → Daily 8AM → Custom webhook for SIEM]
VO: "Email: daily digest at 8AM, immediate for critical. Custom webhook: 
     POST to your SIEM with JSON payload."
```

### **CHAPTER 5: PUSH PROTECTION (29:00-34:00)**

#### 5.1 Pre-commit Hooks
```
[SCREEN: Terminal - gitshield install-hook]
VO: "Pre-commit: scans staged files before commit. Blocks commit if secrets 
     found."
```

#### 5.2 CI/CD Pipeline Integration
```
[SCREEN: GitHub Actions workflow - gitshield/scan-action@v2]
VO: "CI/CD: Use 'gitshield/scan-action@v2'. Scans on push, PR, schedule. 
     Fails pipeline on findings."
```

#### 5.3 Pre-receive Hooks (Server-side)
```
[SCREEN: GitHub Enterprise → Settings → Pre-receive hooks]
VO: "Server-side: enforces at push time - cannot bypass. Requires GitHub 
     Enterprise."
```

#### 5.4 Auto-Remediation Config
```
[SCREEN: Settings → Security → Auto-remediation toggles]
VO: "Auto-remediation: Rotate compromised keys via cloud APIs. Revoke and 
     replace in one action."
```

### **CHAPTER 6: FINDINGS WORKFLOW (34:00-43:00)**

#### 6.1 Findings Dashboard Tour
```
[SCREEN: Findings section - live data]
VO: "Findings section: toolbar search, severity filter, status filter, 
     export CSV. Click row for detail panel."
```

#### 6.2 Filtering & Search
```
[SCREEN: Search "AWS" → filter Critical → status Open]
VO: "Search supports: type:aws, repo:prod-api, file:config/*, 
     severity:critical, status:open. Save filters as views."
```

#### 6.3 Triage Process
```
[SCREEN: Click finding #1247 → Detail panel → Triage]
VO: "Triage workflow: Review evidence → Verify → Set status → Assign → Add 
     Notes → Link to Jira → Save."
```

#### 6.4 Bulk Operations
```
[SCREEN: Select 5 findings → Bulk Actions → Triaged]
VO: "Bulk: Shift-click range, Ctrl-click individual. Actions: Change Status, 
     Assign, Add Note, Export, Dismiss."
```

#### 6.5 Finding Details & Evidence
```
[SCREEN: Detail panel - Evidence tab → PCAP, Logs, Git Blame]
VO: "Detail tabs: Overview, Code, Evidence, Timeline, Related. Evidence 
     locker: SHA256 chain of custody."
```

### **CHAPTER 7: ENTERPRISE DARK WEB & THREAT TRACKING (43:00-62:00) ⭐ NEW**

#### 7.1 Dark Web Dashboard & Live Threat Feed
```
[SCREEN: Monitoring → Dark Web → Stats bar + Live Threat Feed]
VO: "Dark Web Intelligence: stats bar shows total alerts, critical, matched, 
     new 24h, actors tracked. Live threat feed shows real-time IOCs. Import 
     approved threat intel to activate correlation."
```

#### 7.2 Importing Threat Intelligence (CSV, MISP, STIX)
```
[SCREEN: Dark Web → Import Intel → Paste CSV/MISP/STIX → Import]
VO: "Import approved threat intelligence: CSV, MISP JSON, or STIX 2.1. 
     Wizard: select format → paste content → preview → import."
```

#### 7.3 Correlation Engine (Alerts → Findings → Users)
```
[SCREEN: Dark Web → Correlate All → View correlations]
VO: "Correlate: matches dark web alerts against findings and monitored users. 
     Creates identity and indicator matches. Shows matched findings, reasons, 
     confidence."
```

#### 7.4 Threat Actor Dossiers (APT profiling, TTPs, Infrastructure) ⭐ NEW
```
[SCREEN: Dark Web → Click actor → Threat Actor Profile Modal]
VO: "Threat Actor Dossiers: profile attackers with name, aliases, confidence, 
     motivation, origin. View MITRE ATT&CK TTPs, infrastructure (IPs, domains), 
     victimology, and linked campaigns. Track actors on watchlist."
```

#### 7.5 IOC & Campaign Timeline Tracking ⭐ NEW
```
[SCREEN: Dark Web → IOC table → Campaign timeline]
VO: "IOC tracking: manage indicators of compromise with type, value, source, 
     confidence, tags. Campaign tracking: group IOCs into campaigns with 
     status, start/end dates, events."
```

#### 7.6 Watchlist: Track & Untrack Attackers ⭐ NEW
```
[SCREEN: Dark Web → Actor table → Track button → Watchlist]
VO: "Watchlist: track high-priority actors. Tracked actors appear with 
     'tracked' badge. Untrack to remove. Filter actors by tracked status."
```

#### 7.7 Export: STIX, MISP, YARA, CSV ⭐ NEW
```
[SCREEN: Dark Web → Export → STIX/MISP/YARA/CSV downloads]
VO: "Export: download dark web alerts as CSV, STIX 2.1 bundle, MISP JSON, 
     or YARA rules for SIEM/SOAR integration."
```

### **CHAPTER 8: ADVANCED THREAT INTELLIGENCE (62:00-72:00) ⭐ NEW**

#### 8.1 Threat Intelligence Feeds Management
```
[SCREEN: Dark Web → Threat Intel Feeds → Add Feed Source]
VO: "Threat Intel Feeds: manage external threat intelligence sources. 
     Configure feed type (MISP, STIX, CSV, API), polling interval, 
     trust score, and source URL. GitShield polls automatically."
```

#### 8.2 Threat Enrichment (IOC enrichment with 12 sources) ⭐ NEW
```
[SCREEN: Dark Web → Threat Enrichment → Select IOC → Enrich]
VO: "Threat Enrichment: automatically enrich IOCs with data from 12+ 
     external sources: WHOIS, passive DNS, malware sandbox, AbuseIPDB, 
     AlienVault OTX, IBM X-Force, and more."
```

#### 8.3 Actor Infrastructure Mapping ⭐ NEW
```
[SCREEN: Dark Web → Actor → Infrastructure]
VO: "Actor Infrastructure: track C2 servers, domains, IP addresses, 
     registrars, ASNs, and hosting providers. Each infrastructure item 
     links back to the actor and shows first/last seen timestamps."
```

#### 8.4 Actor Victimology Tracking ⭐ NEW
```
[SCREEN: Dark Web → Actor → Victimology]
VO: "Victimology: track which organizations, sectors, countries, and 
     industries each actor targets. Track confidence levels and first/last 
     compromise dates."
```

#### 8.5 Campaign Targets & Prioritization ⭐ NEW
```
[SCREEN: Dark Web → Campaign → Targets]
VO: "Campaign Targets: identify who each campaign targets, by sector, 
     country, and priority level. Track whether targets are 'targeted', 
     'corrupted', or 'remediated'."
```

#### 8.6 MITRE ATT&CK Mapping per Actor ⭐ NEW
```
[SCREEN: Dark Web → Actor → TTPs]
VO: "MITRE ATT&CK Mapping: map each actor to specific TTPs (T1071, T1021, 
     T1566, etc.) with confidence scores and first/last seen dates."
```

### **CHAPTER 9: INCIDENT RESPONSE (72:00-78:00)**

#### 9.1 Creating Incidents
```
[SCREEN: Incidents → Create Incident → Link findings]
VO: "Incidents group related findings into a campaign. Create from Findings 
     (bulk select → Create Incident) or manually."
```

#### 9.2 Timeline & Evidence
```
[SCREEN: Incident → Timeline tab → Evidence Locker]
VO: "Timeline: Auto-events + manual entries. Evidence locker: drag-drop 
     PCAPs, memory dumps, logs. SHA256 chain of custody."
```

#### 9.3 SLA Tracking
```
[SCREEN: SLA & Readiness → MTTR dashboard]
VO: "SLA: Critical 1hr, High 4hr, Medium 24hr, Low 72hr. Dashboard: MTTR 
     trend, SLA breach rate, on-call rotation."
```

#### 9.4 Post-Incident Review
```
[SCREEN: Post-Incident Review → Create PIR]
VO: "PIR: Structured template - What happened? Root cause. Timeline. Action 
     items with owners/due dates."
```

### **CHAPTER 10: COMPLIANCE & REPORTING (78:00-84:00)**

#### 10.1 GDPR/SOC2/HIPAA/PCI Reports
```
[SCREEN: Compliance → Generate GDPR Report]
VO: "Compliance: One-click reports for GDPR, SOC2, HIPAA, PCI DSS, ISO 27001. 
     Select framework, date range, repos. PDF + JSON + STIX."
```

#### 9.2 Evidence Packages
```
[SCREEN: Evidence Package Export → Legal hold]
VO: "Evidence Package: Tamper-evident zip with findings, PCAPs, logs, chain 
     of custody. Legal hold prevents deletion."
```

#### 9.3 SBOM Generation
```
[SCREEN: Evidence & SBOM → Generate CycloneDX]
VO: "SBOM: CycloneDX 1.5 format. Components: dependencies, licenses, 
     vulnerabilities, secrets found. Sign with cosign."
```

#### 9.4 Audit Trail
```
[SCREEN: Audit Trail → Filter: User BKD, Action: Finding Triage]
VO: "Audit: Immutable log of every action. Filter by user, action, resource, 
     date. Export for SOC2 auditors. Retention: 7 years."
```

### **CHAPTER 11: SUPER ADMIN & RBAC (84:00-92:00) ⭐ UPDATED**

#### 11.1 Admin vs Super Admin Role Separation ⭐ NEW
```
[SCREEN: Super Admin → Users & Roles → Show role levels]
VO: "Role separation: Admin (level 2) controls settings, integrations, push 
     protection. Super Admin (level 3) is higher - only Super Admin can create, 
     edit, delete, rename user accounts and manage RBAC. Admin cannot manage 
     user accounts."
```

#### 11.2 User Management (Create, Edit, Delete, Rename) ⭐ UPDATED
```
[SCREEN: Super Admin → Users & Roles → Create User → Edit → Delete]
VO: "Super Admin: Create users (username, name, email, role). Edit users 
     (change role, status, features). Delete users (purge). Rotate tokens. 
     Bulk import CSV."
```

#### 11.3 Feature Grants & Per-User Overrides ⭐ UPDATED
```
[SCREEN: Features & Grants → Toggle per user/feature → Inherit/Allow/Deny]
VO: "Feature Grants: 38 granular features. Three states: Inherit (from role), 
     Allow, Deny. Per-user overrides. Example: contractor gets findings.view 
     but denied findings.manage and rbac.manage."
```

#### 11.4 Role Configuration ⭐ UPDATED
```
[SCREEN: Roles tab → Edit Analyst role → Custom roles]
VO: "Roles: Viewer, Analyst, Admin, API Service, Super Admin. Customize 
     default features per role. Create custom roles: 'Auditor' = dashboard.view 
     + findings.view + audit.view + compliance.view only."
```

#### 11.5 Audit Logging (Immutable) ⭐ UPDATED
```
[SCREEN: Registry → Audit Log]
VO: "Registry: All admin actions logged - user create/delete, feature grant 
     changes, role edits, settings modifications. Immutable - cannot be deleted 
     by any role."
```

### **CHAPTER 12: MONITOR WORKSPACE (92:00-97:00) ⭐ NEW**

#### 12.1 Monitor Dashboard Overview
```
[SCREEN: /monitor → Dashboard → Stats + Recent Findings]
VO: "Monitor Workspace: specialized GitHub leak monitoring. Stats bar shows 
     total findings, critical, dark web, avg risk score. Recent findings table 
     with severity, finding, repo, file, rule, status."
```

#### 12.2 Running Leak Scans
```
[SCREEN: Monitor → New Scan → Configure → Run]
VO: "Run leak scans: configure entropy, ML detection, verify credentials, 
     external scanners, min severity. Run scan → view results."
```

#### 12.3 Monitor Settings (Admin)
```
[SCREEN: Monitor → Settings → Save]
VO: "Monitor settings: entropy threshold, ML detection, verify credentials, 
     external scanners, min severity for alerts. Admin-only."
```

### **CHAPTER 13: GSAI ASSISTANT (97:00-102:00)**

#### 13.1 Widget Overview
```
[SCREEN: Bottom-right gsAI widget - shield-and-sparkle mark - click to expand]
VO: "gsAI: GitShield's built-in assistant. Bottom-right corner - click to 
     expand, or Ctrl+Shift+A. Eight suggested questions, one click away."
```

#### 13.2 Instant Platform Knowledge
```
[SCREEN: Type "How does detection work?" - answer appears instantly]
VO: "Ask anything about the platform: architecture, code, detection engines, 
     integrations, configuration, deployment. Fifty-three curated topics, 
     answered instantly from a built-in knowledge base - no network, no waiting."
```

#### 13.3 Live Data From Your Database
```
[SCREEN: Type "how many critical findings?" - real counts appear]
VO: "And your live numbers: findings by severity, recent leaks, scan coverage - 
     straight from your database, with the same role-based access control as 
     the dashboards. gsAI informs; it never acts on your behalf without you."
```

### **OUTRO (102:00-105:00)**

```
[SCREEN: GitShield logo animation]
VO: "You now have a complete understanding of GitShield - from source control 
     integration to Dark Web threat tracking, incident response, compliance, 
     and team management. For more resources, visit docs.gitshield.io."
```

---

## 🎥 PRODUCTION SPECIFICATIONS

### **Recording Setup**
```
Screen: 1920x1080 (or 2560x1440 scaled to 1080p)
Frame Rate: 60fps
Audio: 48kHz, 16-bit, cardioid mic
Software: OBS Studio / ScreenFlow / Camtasia
Cursor: Highlighted, 2x scale
Keystrokes: Visual keypress overlay
```

### **Chapter Markers**
```
0:00  Intro
2:00  Chapter 1: Getting Started
9:00  Chapter 2: Source Control Integration
16:00 Chapter 3: Detection Configuration
23:00 Chapter 4: Alerting & Notifications
29:00 Chapter 5: Push Protection
34:00 Chapter 6: Findings Workflow
43:00 Chapter 7: Enterprise Dark Web & Threat Tracking
62:00 Chapter 8: Advanced Threat Intelligence
72:00 Chapter 9: Incident Response
78:00 Chapter 10: Compliance & Reporting
84:00 Chapter 11: Super Admin & RBAC
92:00 Chapter 12: Monitor Workspace
97:00 Chapter 13: gsAI Assistant
102:00 Outro
```

---

## 📋 POST-PRODUCTION CHECKLIST

- [ ] All chapters recorded at 60fps
- [ ] Audio normalized to -16 LUFS
- [ ] Chapter markers added
- [ ] Subtitles/CC generated (English + Spanish)
- [ ] Thumbnail created
- [ ] Description with timestamps & links
- [ ] Shorts/TikTok clips: Dark Web tracking, Super Admin RBAC, gsAI query, MITRE ATT&CK mapping
```
