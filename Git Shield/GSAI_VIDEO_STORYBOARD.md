# GitShield Threat Detection Demo Video - Complete Storyboard

**Duration:** 60 seconds | **Aspect:** 16:9 | **Resolution:** 1080p/4K | **Style:** Dark glassmorphism SOC aesthetic

---

## 🎬 SCENE BREAKDOWN

### **Scene 0: Title Card (0:00-0:03)**
```
[BLACK SCREEN]
↓ Fade in: GitShield logo (animated circuit traces forming shield)
↓ "Intelligent Threat Detection & Response"
↓ Subtitle: "SOC-Grade • AI-Powered • Real-Time"
↓ Particle burst transition →
```

---

### **Scene 1: Global Threat Map (0:03-0:10)**
```
[FULL SCREEN DARK WORLD MAP - Glassmorphism panels]
• Animated attack vectors: curved great-circle arcs from source → target
• Pulsing red dots = active compromises (size = severity)
• Orange dots = suspicious activity
• Yellow dots = scanning/recon
• Top panel: "1,247 Active Threats • 89 Critical • 312 High"
• Bottom ticker: Live threat feed scrolling
• Camera: Slow orbital rotation, zoom into North America cluster
```

**Prompt for video gen:**
> "Dark glassmorphism world map with animated threat vectors, pulsing red/orange/yellow dots indicating attack severity, live data ticker at bottom, slow cinematic camera orbit, 4K cinematic lighting"

---

### **Scene 2: Threat Detection Engine (0:10-0:18)**
```
[SPLIT SCREEN - LEFT: CODE SCANNER | RIGHT: AST ANALYZER]

LEFT PANEL:
  └─ File tree: repo/src/config/prod.yaml → HIGHLIGHTED
  └─ Code view: aws_secret = "AKIA..." → RED WAVE EFFECT
  └─ Regex matches: ENTROPY > 4.5 • PATTERN: AKIA[0-9A-Z]{16}
  └─ ML confidence bar: 94.7% "HIGH CONFIDENCE"

RIGHT PANEL:
  └─ AST graph: nodes = functions/variables, edges = data flow
  └─ Taint tracking: user_input → sanitize? → NO → sink
  └─ Call chain: getParameter() → executeQuery() → SQLi PATH
  └─ Badge: "Semantic Analysis • 3ms scan time"

CENTER OVERLAY: "Multi-Layer Detection: Regex + Entropy + ML + Semantic"
```

**Prompt:**
> "Split screen code security analysis, left panel syntax-highlighted YAML config with animated red wave highlighting detected AWS secret key, right panel abstract syntax tree graph with animated taint flow tracking, dark cyberpunk UI, glassmorphism panels"

---

### **Scene 3: Kill Chain Attribution (0:18-0:26)**
```
[HORIZONTAL TIMELINE - MITRE ATT&CK MATRIX STYLE]

┌─────────────────────────────────────────────────────────────┐
│ INITIAL ACCESS          CREDENTIAL ACCESS      EXFILTRATION │
│ T1190 Exploit Public    T1003 OS Credential    T1041 C2     │
│     App                   Dumping               Channel     │
│        ▼                       ▼                      ▼      │
│  ┌─────────┐            ┌─────────┐             ┌─────────┐ │
│  │  CVE-   │  ──────►   │ LSASS   │  ──────►    │  DNS    │ │
│  │ 2024-   │  lateral   │ dump    │  every 60s  │  to     │ │
│  │  3456   │  movement  │ via     │             │  C2     │ │
│  └─────────┘            │ ProcDump│             │  C2     │ │
│                         └─────────┘             └─────────┘ │
└─────────────────────────────────────────────────────────────┘

• Each node: clickable → expands to evidence (logs, PCAP, memory)
• Red pulse travels along path = attack progression
• Side panel: "Threat Actor: APT29 (Cozy Bear) • Confidence: 87%"
```

**Prompt:**
> "Horizontal MITRE ATT&CK kill chain visualization, nodes for Initial Access → Credential Access → Lateral Movement → Exfiltration, red pulse animation traveling along path, each node glows with MITRE technique IDs (T1190, T1003, T1021, T1041), side panel showing APT29 attribution 87% confidence"

---

### **Scene 4: Threat Intelligence Enrichment (0:26-0:34)**
```
[CASCADING ENRICHMENT CARDS - 3D DEPTH EFFECT]

CENTER: Suspicious IP → 185.220.101.42

CARDS FAN OUT (staggered animation):
┌──────────────┐ ┌──────────────┐ ┌──────────────┐ ┌──────────────┐
│   WHOIS      │ │   PASSIVE    │ │   MALWARE    │ │   REPUTATION │
│  Registrar:  │ │   DNS        │ │  SANDBOX     │ │   AbuseIPDB  │
│  NameCheap   │ │   47 domains │ │  Emotet      │ │   Score: 92/100│
│  Created:    │ │  resolving   │ │  dropper     │ │   Category:  │
│  2024-01-15  │ │  to this IP  │ │  SHA256:     │ │   C2/Proxy   │
└──────────────┘ └──────────────┘ └──────────────┘ └──────────────┘

• Cards float in Z-space, subtle parallax on mouse/camera move
• Connectors show relationships (IP → Domain → Malware → Campaign)
• Bottom: "Enrichment complete in 1.2s • 12 sources queried"
```

**Prompt:**
> "3D cascading threat intelligence cards fanning out from central IP address, each card shows WHOIS, passive DNS, malware sandbox detection, AbuseIPDB reputation score, glassmorphism with depth parallax, connecting lines showing relationships, dark theme"

---

### **Scene 5: Dark Web Crawling (0:34-0:42)**
```
[CRAWLER VISUALIZATION - NETWORK GRAPH]

CENTER: "GitShield Crawler Cluster" (animated hexagonal nodes)

EDGES EXTENDING TO:
  🔴 Tor Onion Services (50+ nodes) - pulsing red
  🟠 Paste Sites (pastebin, ghostbin, etc.) - orange
  🟡 Telegram Channels (monitored) - yellow
  🟢 GitHub Gists / GitLab Snippets - green
  🔵 Code Repositories (public scans) - blue

ANIMATION:
  • Packets flow along edges = crawl requests
  • Return packets = findings (credentials, PII, keys)
  • Real-time counter: "2.4M sources • 147 findings today • 3.2s avg latency"

FINDING POPUP (example):
┌─────────────────────────────────────┐
│ 🔴 CRITICAL: AWS Keys in Pastebin   │
│ Source: pastebin.com/x7K9m2P1       │
│ Age: 4 minutes ago                  │
│ Keys: AKIA... (valid, prod perms)   │
│ Action: [Revoke] [Quarantine] [Ign] │
└─────────────────────────────────────┘
```

**Prompt:**
> "Dark web crawler network graph visualization, central crawler cluster with animated edges extending to Tor, paste sites, Telegram, GitHub, data packets flowing along edges, real-time finding popups with critical alerts, dark cyber aesthetic"

---

### **Scene 6: Continuous Monitoring Setup Wizard (0:42-0:50)**
```
[STEPPER WIZARD - 5 STEPS, SMOOTH TRANSITIONS]

STEP 1: CONNECT
  ┌─────────────────────────────────────┐
  │ GitHub Enterprise  ████████░░ Connected │
  │ GitLab Cloud       ████████░░ Connected │
  │ Azure DevOps       ░░░░░░░░░░ Not connected│
  └─────────────────────────────────────┘

STEP 2: SELECT REPOS (animated checklist)
  ☑ github-org/prod-api          ☑ github-org/mobile-app
  ☑ github-org/infra-terraform   ☐ github-org/legacy-php

STEP 3: CONFIGURE RULES (toggle cards)
  ┌─────────────┐ ┌─────────────┐ ┌─────────────┐
  │ Entropy     │ │ ML Detector │ │ Custom      │
  │ Threshold   │ │ (BERT)      │ │ Regex       │
  │ ████████░░  │ │ ██████████  │ │ ████░░░░░░  │
  │ 4.5 bits    │ │ Enabled     │ │ 12 patterns │
  └─────────────┘ └─────────────┘ └─────────────┘

STEP 4: ALERT CHANNELS
  Slack ████████  PagerDuty ████░░  Jira ████████  Email ████░░
  Webhook ████████  Teams ░░░░░░  Splunk ████░░

STEP 5: PUSH PROTECTION
  ┌─────────────────────────────────────┐
  │ ✅ Pre-commit hook installed        │
  │ ✅ CI/CD pipeline integrated        │
  │ ✅ Pre-receive hook (server-side)   │
  │ ✅ Auto-remediation enabled         │
  └─────────────────────────────────────┘

FINISH: "Monitoring Active • 247 repos • 0 findings"
```

**Prompt:**
> "5-step setup wizard UI with smooth transitions, step 1 source connections, step 2 repo selection with animated checkboxes, step 3 detection rule toggles with progress bars, step 4 alert channel integrations, step 5 push protection checkboxes, glassmorphism dark theme"

---

### **Scene 7: Live SOC Dashboard (0:50-0:56)**
```
[SPLIT VIEW: ANALYST WORKSTATION]

LEFT: FINDINGS QUEUE (real-time updates)
  ┌─ #1247 ▼ CRITICAL  AWS Key  prod-api    2m ago  [TRIAGE]
  ┌─ #1246 ▼ HIGH      GitHub Token mobile   5m ago  [OPEN]
  ┌─ #1245 ▼ MEDIUM    DB Password infra     12m ago [RESOLVED]
  ┌─ #1244 ▼ LOW       API Key    legacy     1h ago  [DISMISSED]

RIGHT: INCIDENT TIMELINE (selected #1247)
  10:23:45 Finding created → auto-enriched
  10:24:12 Analyst 'BKD' claimed
  10:25:33 Evidence captured (PCAP, logs, memory)
  10:26:18 Key rotated via AWS API
  10:27:00 Status: RESOLVED • SLA: 3m 15s

BOTTOM: EVIDENCE LOCKER
  [📁 PCAP] [📁 Memory Dump] [📁 Logs] [🔐 Chain of Custody: SHA256...]
```

**Prompt:**
> "SOC analyst dual-pane workspace, left side real-time findings queue with color-coded severity, right side incident timeline with analyst actions and timestamps, bottom evidence locker with chain of custody, dark glassmorphism, live data updates"

---

### **Scene 8: Attacker Dossier & IOC Export (0:56-1:00)**
```
[ATTACKER PROFILE DOSSIER - INTELLIGENCE REPORT STYLE]

┌────────────────────────────────────────────────────────────┐
│ THREAT ACTOR: APT29 (Cozy Bear / Nobelium)                │
│ CONFIDENCE: 87%  │  FIRST SEEN: 2024-01-15  │  ACTIVE: ✅  │
├────────────────────────────────────────────────────────────┤
│ INFRASTRUCTURE                    │  TTPs (MITRE)          │
│ • 47 C2 domains                   │  T1190, T1003, T1021,  │
│ • 12 proxy layers                 │  T1041, T1567, T1537   │
│ • ASN: AS198942 (bulletproof)     │                          │
├────────────────────────────────────────────────────────────┤
│ VICTIMOLOGY                       │  CAMPAIGN TIMELINE     │
│ • Tech: 34%                       │  Jan 15: Initial exploit│
│ • Finance: 28%                    │  Jan 22: Cred dumping  │
│ • Gov: 19%                        │  Feb 03: Lateral move  │
│ • Healthcare: 12%                 │  Feb 10: Exfil begins  │
├────────────────────────────────────────────────────────────┤
│ [EXPORT IOCs]  [STIX 2.1]  [MISP]  [CSV]  [OpenCTI]  [YARA] │
└────────────────────────────────────────────────────────────┘
```

**Prompt:**
> "Professional threat intelligence dossier, left panel infrastructure (47 C2 domains, 12 proxy layers) and MITRE ATT&CK TTPs, right panel victimology pie chart and campaign timeline, bottom export buttons for STIX 2.1, MISP, CSV, OpenCTI, YARA, professional intelligence report aesthetic, dark theme"

---

### **Scene 9: Closing (1:00-1:03)**
```
[BLACK → GITSHIELD LOGO ANIMATION]
Circuit traces form shield → "GitShield"
Tagline types out: "Detect. Investigate. Respond."
Small text: "github.com/bhabex0/GitShield  •  Enterprise Ready"
Fade to black.
```

---

## 🎨 VISUAL STYLE GUIDE

| Element | Specification |
|---------|---------------|
| **Background** | `#0a0f1a` (near black navy) |
| **Primary Accent** | `#0ea5e9` (sky-500) |
| **Critical** | `#ef4444` (red-500) |
| **High** | `#f97316` (orange-500) |
| **Medium** | `#eab308` (yellow-500) |
| **Low/Info** | `#22c55e` / `#38bdf8` |
| **Glass Panels** | `rgba(15, 23, 42, 0.85)` + `backdrop-filter: blur(20px)` |
| **Borders** | `rgba(148, 163, 184, 0.18)` |
| **Font** | `JetBrains Mono` (code) + `Inter` (UI) |
| **Animations** | Spring physics (cubic-bezier 0.34, 1.56, 0.64, 1) |
| **Particles** | Subtle, 2-3px, low opacity, upward drift |

---

## 🎯 PROMPTS FOR VIDEO GENERATION TOOLS

### **Runway Gen-3 / Pika / Kling / Sora:**

**Scene 1 (Threat Map):**
> "Cinematic 4K dark glassmorphism world map, animated cyber attack vectors as glowing curved lines between countries, pulsing red/orange/yellow dots for threat severity, live data ticker at bottom, slow orbital camera movement, professional SOC monitoring aesthetic"

**Scene 2 (Code Analysis):**
> "Split screen code security analysis, left panel syntax-highlighted YAML config with animated red wave highlighting detected AWS secret key, right panel abstract syntax tree graph with animated taint flow from user input to SQL sink, dark cyberpunk UI, glassmorphism panels"

**Scene 3 (Kill Chain):**
> "Horizontal MITRE ATT&CK kill chain timeline, nodes for Initial Access → Credential Access → Lateral Movement → Exfiltration, red pulse animation traveling along attack path, each node glows with MITRE technique IDs (T1190, T1003, T1021, T1041), side panel showing APT29 attribution"

**Scene 4 (Enrichment):**
> "3D cascading threat intelligence cards fanning out from central malicious IP address, cards showing WHOIS registrar data, passive DNS resolutions, malware sandbox detection, AbuseIPDB reputation score, glassmorphism with depth parallax"

**Scene 5 (Dark Web Crawl):**
> "Dark web crawler network graph, central hexagonal crawler cluster with animated edges extending to Tor onion services, paste sites, Telegram channels, GitHub gists, data packets flowing along edges"

**Scene 6 (Setup Wizard):**
> "5-step continuous monitoring setup wizard, smooth transitions between steps: source connections, repository selection, detection rules, alert channel integrations, push protection checkboxes"

**Scene 7 (SOC Dashboard):**
> "Dual-pane SOC analyst workspace, left side real-time findings queue with color-coded severity badges, right side incident timeline with analyst actions, bottom evidence locker with chain of custody hashes"

**Scene 8 (Attacker Dossier):**
> "Professional threat intelligence dossier, left panel infrastructure (47 C2 domains, 12 proxy layers) and MITRE ATT&CK TTPs, right panel victimology pie chart and campaign timeline, bottom export buttons for STIX 2.1, MISP, CSV, OpenCTI, YARA"

---

## 📹 PRODUCTION NOTES

1. **Frame Rate:** 30fps minimum, 60fps preferred for smooth animations
2. **Transitions:** 0.5-0.8s cross-dissolves between scenes, spring animations within scenes
3. **Audio:** Subtle ambient hum, soft "ping" on findings, keyboard sounds on typing
4. **Text:** All UI text must be legible at 1080p - minimum 14px equivalent
5. **Branding:** GitShield logo in top-right of all scenes (subtle, 5% opacity)
6. **Watermark:** "DEMO ENVIRONMENT" bottom-left for non-prod footage

---

## 🔧 TECHNICAL IMPLEMENTATION (for interactive demo)

See the playable browser demo at **`/gsai-demo`** (`src/dashboard/static/gsai_video_demo.html`) —
it demonstrates all scenes interactively with per-scene deep-dive explanation panels
(what / why / how GitShield does it), auto-play mode, and advanced animations.
Printable companion: `/static/gsai_video_demo.pdf`. Linked from the homepage footer..
```
