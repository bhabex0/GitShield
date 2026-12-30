/* GitShield Enhanced Dashboard v2 - Complete Implementation
 * Features: 2000+ patterns, custom rules, ML detection, Git history, 
 * staged files, custom alerts, 50+ dashboard sections
 */

(function () {
  'use strict';

  var TOKEN_KEY = 'gitshield-token';
  var THEME_KEY = 'gitshield-theme';

  var State = {
    token: null,
    user: null,
    role: 'viewer',
    features: {},
    currentSection: 'dashboard',
    findingPage: 1,
    findingTotalPages: 1,
    findingFilters: { search: '', severity: '', status: '' },
    chartRange: '24h',
    charts: {},
    notifications: [],
    // New state
    secretScanning: { layerFilter: 'all' },
    customRules: [],
    gitHistory: [],
    stagedFiles: [],
    honeytokens: [],
    leakAttribution: [],
    enterpriseSecrets: {},
    mlModels: {}
  };

  var ROLE_LEVEL = { viewer: 0, api: 0, analyst: 1, admin: 2, super_admin: 3 };

  var SECTION_FEATURES = {
    dashboard: 'dashboard.view',
    findingsOverview: 'findings.view',
    findings: 'findings.view',
    darkweb: 'findings.view',
    advancedDarkweb: 'findings.view',
    activity: 'audit.view',
    history: 'scans.view',
    suppression: 'audit.view',
    rotation: 'scans.view',
    audit: 'audit.view',
    scans: 'scans.view',
    incidents: 'incidents.view',
    sla: 'audit.view',
    remediation: 'remediation.view',
    airemediation: 'remediation.view',
    integrations: 'integrations.view',
    rules: 'policy.view',
    nhi: 'nhi.view',
    postincident: 'postincident.view',
    evidence: 'evidence.view',
    coverage: 'findings.view',
    observability: 'observability.view',
    pushprotection: 'scans.view',
    clients: 'clients.view',
    devops: 'devops.view',
    enterprise: 'enterprise.view',
    dspm: 'dspm.view',
    graph: 'attackpaths.view',
    vector: 'findings.view',
    ueba: 'ueba.view',
    ebpf: 'ebpf.view',
    policies: 'policy.view',
    airemediation: 'remediation.view',
    platform: 'platform.view',
    sprintops: 'scans.view',
    futuretech: 'futuretech.view',
    users: 'users.view',
    offboarded: 'users.view',
    settings: 'settings.view',
    compliance: 'compliance.view',
    pdfcoverage: 'compliance.view',
    // New sections
    secretScanning: 'findings.view',
    secretRules: 'policy.view',
    customRules: 'policy.manage',
    gitHistory: 'audit.view',
    staged: 'scans.view',
    complianceReporting: 'compliance.view',
    downloadTracking: 'findings.view',
    leakAttribution: 'findings.view',
    enterpriseSecrets: 'findings.view'
  };

  var ADMIN_ONLY_SECTIONS = {
    settings: true
  };

  var WORKSPACE = (function () {
    var p = String(window.location.pathname || '/').toLowerCase();
    if (p.indexOf('/analyst-dashboard') === 0) return 'analyst';
    if (p.indexOf('/viewer-dashboard') === 0) return 'viewer';
    if (p.indexOf('/super-admin-dashboard') === 0) return 'admin';
    if (p.indexOf('/irm-dashboard') === 0) return 'irm';
    if (p.indexOf('/monitor') === 0) return 'monitor';
    return 'irm';
  })();

  function workspaceHome() {
    if (WORKSPACE === 'analyst') return '/Analyst-dashboard';
    if (WORKSPACE === 'viewer') return '/viewer-dashboard';
    if (WORKSPACE === 'admin') return '/super-admin-dashboard';
    if (WORKSPACE === 'monitor') return '/monitor';
    return '/IRM-dashboard';
  }

  function loginUrl() {
    var next = encodeURIComponent(window.location.pathname + window.location.search + window.location.hash);
    return '/login?next=' + next;
  }

  function roleDefaultSection(role) {
    var r = String(role || 'viewer').toLowerCase();
    if (WORKSPACE === 'viewer') return 'dashboard';
    if (WORKSPACE === 'analyst') return 'findings';
    if (r === 'viewer') return 'dashboard';
    if (r === 'analyst') return 'findings';
    return 'dashboard';
  }

  function applyWorkspaceChrome(role) {
    var r = String(role || 'viewer').toLowerCase();
    var label = WORKSPACE === 'analyst' ? 'Analyst Workspace' : (WORKSPACE === 'viewer' ? 'Viewer Workspace' : (WORKSPACE === 'admin' ? 'IRM Workspace (Admin)' : 'IRM Workspace'));
    var sub = WORKSPACE === 'analyst' ? 'Investigation and response view' : (WORKSPACE === 'viewer' ? 'Read-only visibility view' : 'Full IRM security workspace');
    var badge = byId('workspaceBadge');
    if (badge) badge.textContent = label;
    var nav = byId('workspaceLabel');
    if (nav) nav.textContent = label;
    var navSub = byId('workspaceSub');
    if (navSub) navSub.textContent = sub;
    document.body.setAttribute('data-workspace', WORKSPACE);
    document.body.setAttribute('data-role', r);
    var links = [
      ['wsLinkIrm', '/IRM-dashboard'],
      ['wsLinkAnalyst', '/Analyst-dashboard'],
      ['wsLinkViewer', '/viewer-dashboard'],
      ['wsLinkMonitor', '/monitor']
    ];
    links.forEach(function (it) {
      var el = byId(it[0]);
      if (el) { el.href = it[1]; el.classList.toggle('active', window.location.pathname.toLowerCase().indexOf(it[1].toLowerCase()) === 0); }
    });
    var adminLink = byId('wsLinkAdmin');
    if (adminLink) {
      adminLink.style.display = (r === 'admin') ? '' : 'none';
      adminLink.classList.toggle('active', window.location.pathname.toLowerCase().indexOf('/super-admin-dashboard') === 0);
    }
  }

  var SECTION_TITLES = {
    dashboard: ['Dashboard', 'Real-time data leakage monitoring overview'],
    findingsOverview: ['Findings Overview', 'Comprehensive findings overview with severity breakdown and risk scoring'],
    findings: ['Findings', 'Search, filter, and triage data leakage findings'],
    darkweb: ['Dark Web', 'Approved threat-intel provider matches'],
    advancedDarkweb: ['Advanced Threat Tracking', 'MITRE ATT&CK mapping, IOC relationships, campaign phases, threat feed management, and advanced attribution'],
    activity: ['User Activity', 'Monitor approved users public GitHub activity and OSINT pivots'],
    history: ['Git History', 'Scan approved public repository history for removed secrets'],
    suppression: ['Alert Suppression', 'Dedup, severity gating, rate limits, circuit breakers'],
    rotation: ['Credential Rotation', 'Rotation cases with severity-derived SLA due dates'],
    audit: ['Audit Log', 'System audit trail and analyst actions'],
    scans: ['Scan History', 'Historical scan runs and results'],
    traffic: ['Anonymous Usage & Leaks', 'Aggregate GitHub Traffic usage (anonymized), canary hits, and the leak timeline'],
    incidents: ['Incident Campaigns', 'Track coordinated response campaigns'],
    sla: ['SLA & On-call', 'MTTD/MTTR tracking and on-call escalation'],
    remediation: ['Remediation', 'Automated remediation workflows'],
    airemediation: ['AI Remediation Planning', 'Advisory remediation plans for human review'],
    integrations: ['Integrations', 'Slack, Teams, Email, Jira, ServiceNow, SIEM'],
    rules: ['Detection Rules', 'Manage custom regex detection rules'],
    nhi: ['NHI Governance', 'Non-Human Identity governance for machine credentials'],
    postincident: ['Post-Incident Review', 'Root cause, lessons learned, preventive actions'],
    evidence: ['Evidence & SBOM', 'CycloneDX SBOM and tamper-evident evidence ledger'],
    coverage: ['Coverage & Gaps', 'Exactly what GitShield can and cannot observe'],
    observability: ['Observability', 'Metrics, traces, logs, and AI tooling'],
    pushprotection: ['Push Protection', 'Scan content before publish'],
    clients: ['Mobile & Extension', 'Companion clients for IRM on-the-go'],
    devops: ['CI/CD / API / SOC', 'Deployment and integration control plane'],
    suppression: ['Alert Suppression', 'Dedup, severity gating, rate limits, circuit breakers'],
    rotation: ['Credential Rotation', 'Rotation cases with severity-derived SLA due dates'],
    audit: ['Audit Log', 'System audit trail and analyst actions'],
    enterprise: ['Enterprise Suite', 'ASPM, compliance, supply chain, LLM security, attack paths, DAST and HA/DR status'],
    dspm: ['DSPM Discovery', 'Discover and classify sensitive data assets with compliance tags'],
    graph: ['Security Graph & CIEM/KSPM', 'Data lineage, impact radius, attack paths, CIEM and KSPM analysis'],
    vector: ['Vector Search', 'Index findings and documents for lexical/semantic search with honest backend status'],
    ueba: ['UEBA Streaming', 'User behavior baselines, anomaly detection rules and streaming alerts'],
    ebpf: ['eBPF Runtime Sensors', 'Honest sensor availability with explicitly labelled simulation events'],
    policies: ['Policy Authoring', 'Natural-language policy authoring and Rego evaluation'],
    airemediation: ['AI Remediation Planning', 'Advisory remediation plans for human review'],
    platform: ['Platform & API', 'GitHub App, PagerDuty, GraphQL status and enterprise scan tracking'],
    sprintops: ['Enterprise Sprint Scans & Automation', 'Sprint 1-3 runners, OPA/ArgoCD, report scheduling, FIPS, tenants, enrichment, HA/DR'],
    futuretech: ['Future-Tech Security', 'Shadow data, model theft, insider risk, egress DLP, zero-trust ABAC, quantum readiness, confidential computing, data mesh, code review, secrets lifecycle, multi-cloud flows'],
    users: ['Monitored Users', 'Approved employee public GitHub accounts'],
    offboarded: ['Offboarded Users', 'Previously monitored users who have been offboarded'],
    settings: ['Settings', 'Alerting, detection, and integration configuration'],
    compliance: ['Compliance', 'Generate compliance reports and evidence packages'],
    pdfcoverage: ['Feature Cross-Check', 'PDF-mentioned features vs implementation evidence'],
    monitor: ['Monitor', 'Git Shield monitoring workspace'],
    superadmin: ['Super Admin', 'User management, RBAC, feature grants'],
    // New sections
    findingsOverview: ['Findings Overview', 'Comprehensive findings overview with severity breakdown and risk scoring'],
    secretScanning: ['Secret Scanning', 'Multi-layer secret detection: Regex, Entropy, ML, Semantic analysis'],
    secretRules: ['Detection Rules', 'Manage 2000+ built-in patterns and custom detection rules'],
    customRules: ['Custom Rules Builder', 'Create custom detection rules with patterns, conditions, and actions'],
    gitHistory: ['Git History Analysis', 'Analyze commit history, blame, and contributor activity for leak attribution'],
    staged: ['Staged Files (Pre-commit)', 'Scan staged changes before commit - prevent secrets from entering history'],
    complianceReporting: ['Compliance & Reporting', 'Generate compliance reports, evidence packages, and audit trails'],
    downloadTracking: ['Download Tracking', 'Track anonymous repo downloads via honeytoken detection'],
    leakAttribution: ['Leak Attribution', 'Determine who leaked a specific file and track the leak path'],
    enterpriseSecrets: ['Enterprise Secret Detection', 'Enterprise-grade secret detection with compliance reporting'],
    secretScanning: ['Secret Scanning', 'Multi-layer secret detection: Regex, Entropy, ML, Semantic analysis'],
    secretRules: ['Detection Rules', 'Manage 2000+ built-in patterns and custom detection rules'],
    customRules: ['Custom Rules Builder', 'Create custom detection rules with patterns, conditions, and actions'],
    gitHistory: ['Git History Analysis', 'Analyze commit history, blame, and contributor activity for leak attribution'],
    staged: ['Staged Files (Pre-commit)', 'Scan staged changes before commit - prevent secrets from entering history'],
    complianceReporting: ['Compliance & Reporting', 'Generate compliance reports, evidence packages, and audit trails'],
    downloadTracking: ['Download Tracking', 'Track anonymous repo downloads via honeytoken detection'],
    leakAttribution: ['Leak Attribution', 'Determine who leaked a specific file and track the leak path'],
    enterpriseSecrets: ['Enterprise Secret Detection', 'Enterprise-grade secret detection with compliance reporting'],
    findingsOverview: ['Findings Overview', 'Comprehensive findings overview with severity breakdown and risk scoring'],
    secretScanning: ['Secret Scanning', 'Multi-layer secret detection: Regex, Entropy, ML, Semantic analysis'],
    secretRules: ['Detection Rules', 'Manage 2000+ built-in patterns and custom detection rules'],
    customRules: ['Custom Rules Builder', 'Create custom detection rules with patterns, conditions, and actions'],
    gitHistory: ['Git History Analysis', 'Analyze commit history, blame, and contributor activity for leak attribution'],
    staged: ['Staged Files (Pre-commit)', 'Scan staged changes before commit - prevent secrets from entering history'],
    complianceReporting: ['Compliance & Reporting', 'Generate compliance reports, evidence packages, and audit trails'],
    downloadTracking: ['Download Tracking', 'Track anonymous repo downloads via honeytoken detection'],
    leakAttribution: ['Leak Attribution', 'Determine who leaked a specific file and track the leak path'],
    enterpriseSecrets: ['Enterprise Secret Detection', 'Enterprise-grade secret detection with compliance reporting'],
    findingsOverview: ['Findings Overview', 'Comprehensive findings overview with severity breakdown and risk scoring'],
    secretScanning: ['Secret Scanning', 'Multi-layer secret detection: Regex, Entropy, ML, Semantic analysis'],
    secretRules: ['Detection Rules', 'Manage 2000+ built-in patterns and custom detection rules'],
    customRules: ['Custom Rules Builder', 'Create custom detection rules with patterns, conditions, and actions'],
    gitHistory: ['Git History Analysis', 'Analyze commit history, blame, and contributor activity for leak attribution'],
    staged: ['Staged Files (Pre-commit)', 'Scan staged changes before commit - prevent secrets from entering history'],
    complianceReporting: ['Compliance & Reporting', 'Generate compliance reports, evidence packages, and audit trails'],
    downloadTracking: ['Download Tracking', 'Track anonymous repo downloads via honeytoken detection'],
    leakAttribution: ['Leak Attribution', 'Determine who leaked a specific file and track the leak path'],
    enterpriseSecrets: ['Enterprise Secret Detection', 'Enterprise-grade secret detection with compliance reporting']
  };

  // ---------------------------------------------------------------------------
  // Utilities
  // ---------------------------------------------------------------------------
  function $(selector, root) { return (root || document).querySelector(selector); }
  function $$(selector, root) { return Array.prototype.slice.call((root || document).querySelectorAll(selector)); }
  function byId(id) { return document.getElementById(id); }

  function escapeHtml(value) {
    if (value === null || value === undefined) return '';
    return String(value)
      .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  }

  function fmtDate(value) {
    if (!value) return '-';
    var d = new Date(String(value).replace(' ', 'T'));
    if (isNaN(d.getTime())) return escapeHtml(value);
    return escapeHtml(d.toLocaleString());
  }

  function shortId(value, len) {
    var s = String(value || '');
    return s.length > (len || 12) ? s.slice(0, len || 12) + '...' : s;
  }

  function badge(value, extraClass) {
    var v = String(value || 'unknown').toLowerCase().replace(/[^a-z0-9_]/g, '_');
    var cls = 'badge';
    if (v === 'false_positive') cls += ' badge-false_positive';
    else if (v === 'new' || v === 'triaged' || v === 'notified' || v === 'remediated' ||
             v === 'reopened' || v === 'critical' || v === 'high' || v === 'medium' ||
             v === 'low' || v === 'rotation_in_progress' || v === 'rotated' ||
             v === 'verified_revoked' || v === 'accepted_risk') cls += ' badge-' + v;
    else cls += ' badge-info';
    if (extraClass) cls += ' ' + extraClass;
    return '<span class="' + cls + '">' + escapeHtml(value || 'unknown') + '</span>';
  }

  function sevBadge(sev) { return badge(String(sev || 'low').toLowerCase()); }

  function statusBadge(status) {
    var s = String(status || 'unknown').toLowerCase();
    if (s === 'false_positive' || s === 'false-positive') return '<span class="badge badge-false">false_positive</span>';
    return badge(s);
  }

  function riskColor(score) {
    var n = Number(score) || 0;
    if (n >= 80) return 'var(--danger)';
    if (n >= 60) return 'var(--warning)';
    if (n >= 40) return 'var(--accent)';
    return 'var(--success)';
  }

  function emptyRow(cols, title, subtitle, icon) {
    return '<tr><td colspan="' + cols + '" class="empty-state">' +
      '<span class="empty-icon">' + escapeHtml(icon || '*') + '</span>' +
      '<p class="empty-title">' + escapeHtml(title || 'No data') + '</p>' +
      (subtitle ? '<p class="empty-subtitle">' + escapeHtml(subtitle) + '</p>' : '') +
      '</td></tr>';
  }

  function setHtml(id, html) {
    var el = byId(id);
    if (el) el.innerHTML = html;
  }

  function setText(id, text) {
    var el = byId(id);
    if (el) el.textContent = text === null || text === undefined ? '' : String(text);
  }

  function showLoading(target, label) {
    if (!target) return;
    target.innerHTML = '<div class="empty-state"><span class="empty-icon">&#8987;</span>' +
      '<p class="empty-title">' + escapeHtml(label || 'Loading...') + '</p></div>';
  }

  function showError(target, err, label) {
    if (!target) return;
    target.innerHTML = '<div class="empty-state"><span class="empty-icon">!</span>' +
      '<p class="empty-title">' + escapeHtml(label || 'Failed to load') + '</p>' +
      '<p class="empty-subtitle">' + escapeHtml(err && err.message ? err.message : String(err || 'Unknown error')) + '</p></div>';
  }

  function hasRole(role) {
    var need = ROLE_LEVEL[String(role || 'viewer').toLowerCase()];
    if (need === undefined) need = 0;
    return (ROLE_LEVEL[State.role] === undefined ? 0 : ROLE_LEVEL[State.role]) >= need;
  }

  function requireRole(role, action) {
    if (hasRole(role)) return true;
    showToast('Your role (' + State.role + ') cannot ' + (action || 'perform this action.') + ' Analyst or admin role required.', 'warning', 'Permission denied');
    return false;
  }

  function apiErrorText(err) {
    if (!err) return 'Request failed';
    return err.message || String(err);
  }

  // ---------------------------------------------------------------------------
  // Toasts & Modals
  // ---------------------------------------------------------------------------
  function showToast(message, type, title, duration) {
    type = type || 'info';
    duration = duration || 5000;
    var container = byId('toastContainer');
    if (!container) return;
    var toast = document.createElement('div');
    toast.className = 'toast toast-' + type;
    toast.setAttribute('role', 'status');
    var icons = { success: 'OK', error: '!', warning: '!', info: 'i' };
    toast.innerHTML = '<div class="toast-icon" aria-hidden="true">' + (icons[type] || 'i') + '</div>' +
      '<div class="toast-body">' +
      (title ? '<div class="toast-title">' + escapeHtml(title) + '</div>' : '') +
      '<div class="toast-message">' + escapeHtml(message) + '</div>' +
      '</div><button class="toast-close" aria-label="Dismiss">&times;</button>';
    var close = function () {
      toast.style.opacity = '0';
      setTimeout(function () { if (toast.parentNode) toast.parentNode.removeChild(toast); }, 200);
    };
    toast.querySelector('.toast-close').addEventListener('click', close);
    container.appendChild(toast);
    if (duration > 0) setTimeout(close, duration);
  }

  function ensureGenericModal() {
    var backdrop = byId('modalBackdrop');
    if (backdrop) return backdrop;
    backdrop = document.createElement('div');
    backdrop.id = 'modalBackdrop';
    backdrop.className = 'modal-backdrop hidden';
    backdrop.innerHTML = '<div class="modal" role="dialog" aria-modal="true">' +
      '<div class="modal-header"><h3 class="modal-title" id="modalTitle"></h3>' +
      '<button class="modal-close" onclick="closeModal()" aria-label="Close">&times;</button></div>' +
      '<div class="modal-body" id="modalBody"></div>' +
      '<div class="modal-footer" id="modalFooter"></div></div>';
    document.body.appendChild(backdrop);
    return backdrop;
  }

  function openModal(title, bodyHtml, footerHtml) {
    var backdrop = ensureGenericModal();
    setText('modalTitle', title || '');
    setHtml('modalBody', bodyHtml || '');
    setHtml('modalFooter', footerHtml || '<button class="btn btn-secondary" onclick="closeModal()">Close</button>');
    backdrop.classList.remove('hidden');
    backdrop.classList.add('open');
  }

  function closeModal() {
    ['modalBackdrop', 'darkWebImportModal', 'threatActorModal'].forEach(function (id) {
      var backdrop = byId(id);
      if (backdrop) {
        backdrop.classList.add('hidden');
        backdrop.classList.remove('open');
      }
    });
  }

  // ---------------------------------------------------------------------------
  // Section Navigation
  // ---------------------------------------------------------------------------
  function kebabToCamel(str) {
    return str.replace(/-([a-z])/g, function (g) { return g[1].toUpperCase(); });
  }

  // ---------------------------------------------------------------------------
  // Accordion navigation (auto-collapse categories)
  // ---------------------------------------------------------------------------

  function toggleAccordion(btn) {
    var isCollapsed = btn.classList.contains('collapsed');

    // Close all other accordion panels (auto-collapse)
    document.querySelectorAll('.nav-accordion-group').forEach(function (group) {
      var b = group.querySelector('.nav-category');
      var p = group.querySelector('.nav-accordion-panel');
      if (b && p && b !== btn) {
        b.classList.add('collapsed');
        p.classList.add('collapsed');
      }
    });

    // Toggle current panel
    var panel = btn.parentElement.querySelector('.nav-accordion-panel');
    if (panel) {
      if (isCollapsed) {
        btn.classList.remove('collapsed');
        panel.classList.remove('collapsed');
        btn.setAttribute('aria-expanded', 'true');
      } else {
        btn.classList.add('collapsed');
        panel.classList.add('collapsed');
        btn.setAttribute('aria-expanded', 'false');
      }
    }
  }

  function showSection(section, el) {
    if (!State.token) { window.location.href = loginUrl(); return; }
    section = String(section || 'dashboard');
    // Convert kebab-case to camelCase for internal use
    var sectionKey = kebabToCamel(section);
    var feature = SECTION_FEATURES[sectionKey];
    if (feature && State.features && State.features[feature] === false) {
      showToast('Your role (' + State.role + ') does not have access to ' + section, 'warning');
      return;
    }
    State.currentSection = section;
    $$('.section-content').forEach(function (s) { s.classList.add('hidden'); });
    $$('.nav-item').forEach(function (n) { n.classList.remove('active'); });
    var target = byId('section-' + section);
    if (target) target.classList.remove('hidden');
    if (el) el.classList.add('active');
    var meta = SECTION_TITLES[sectionKey] || [section, ''];
    setText('pageTitle', meta[0]);
    setText('pageSubtitle', meta[1]);
    loadSection(sectionKey);
    var sidebar = byId('sidebar');
    if (sidebar && sidebar.classList.contains('open')) toggleSidebar();
  }

  function loadSection(section) {
    section = String(section || 'dashboard');
    if (section === 'dashboard') { loadDashboardData(); return; }
    var fnName = 'load' + section.charAt(0).toUpperCase() + section.slice(1);
    if (typeof window[fnName] === 'function') {
      window[fnName]();
    } else if (typeof window.loadMonitor === 'function') {
      // Fall back to a live API snapshot without claiming unsupported features work.
      fetchSection(null, '/api/stats', section);
    }
  }

  // ---------------------------------------------------------------------------
  // API Helpers
  // ---------------------------------------------------------------------------
  function apiGet(url) {
    return fetch(url, { headers: { 'Authorization': 'Bearer ' + State.token } })
      .then(function (r) {
        // status attached so callers can distinguish 403 (role) from 5xx (bug)
        if (!r.ok) throw Object.assign(new Error('HTTP ' + r.status), { status: r.status });
        return r.json();
      });
  }

  function apiPost(url, body) {
    return fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + State.token },
      body: JSON.stringify(body)
    }).then(function (r) {
      if (!r.ok) throw Object.assign(new Error('HTTP ' + r.status), { status: r.status });
      return r.json();
    });
  }

  function apiPostForm(url, formData) {
    return fetch(url, {
      method: 'POST',
      headers: { 'Authorization': 'Bearer ' + State.token },
      body: formData
    }).then(function (r) {
      if (!r.ok) throw Object.assign(new Error('HTTP ' + r.status), { status: r.status });
      return r.json();
    });
  }

  // ---------------------------------------------------------------------------
  // Data Loading Functions (Core implementations)
  // ---------------------------------------------------------------------------
  async function loadDashboardData() {
    try {
      setLoading('metricsGrid', 'Loading dashboard...');
      var stats = await apiGet('/api/stats');
      setText('metricFindings', stats.total_findings || 0);
      setText('metricCritical', stats.critical_count || 0);
      setText('metricHigh', stats.high_count || 0);
      setText('metricMedium', stats.medium_count || 0);
      setText('metricLow', stats.low_count || 0);
      setText('metricDW', stats.by_severity?.darkweb_correlations || 0);
      setText('metricAvgRisk', stats.avg_risk_score || 0);
      
      // Update badges
      setText('navBadgeFindings', stats.critical_count + stats.high_count || 0);
      setText('navBadgeDarkweb', stats.by_severity?.darkweb_correlations || 0);
      setText('navBadgeMonitor', stats.by_severity?.monitor || 0);
      setText('navBadgeAdvDarkweb', stats.by_severity?.darkweb_correlations || 0);

      // Load charts
      loadVolumeChart();
      loadSeverityChart();
      loadCategoryChart();

      // Check for critical findings
      if (stats.critical_count > 0) {
        var banner = byId('alertBanner');
        if (banner) {
          banner.style.display = 'flex';
          setText('alertStrong', 'ATTENTION:');
          setText('alertSpan', stats.critical_count + ' critical finding' + (stats.critical_count > 1 ? 's' : '') + ' require immediate IRM attention.');
        }
      }

      // Update findings overview if visible
      if (!byId('section-findings-overview').classList.contains('hidden')) {
        loadFindingsOverview();
      }
    } catch (err) {
      showError(byId('metricsGrid'), err, 'Failed to load dashboard');
    } finally {
      setLoading('metricsGrid', false);
    }
  }

  // ---------------------------------------------------------------------------
  // Loading helpers and real API-backed data loaders
  // ---------------------------------------------------------------------------
  function setLoading(target, label) {
    var node = typeof target === 'string' ? byId(target) : target;
    if (!node) return;
    var holder = node.tagName === 'TBODY' ? node : node;
    var existing = holder.querySelector ? holder.querySelector('.loading-indicator') : null;
    if (label === false || label === null || label === undefined) {
      if (existing && existing.parentNode) existing.parentNode.removeChild(existing);
      return;
    }
    if (existing) {
      var title = existing.querySelector && existing.querySelector('.empty-title');
      if (title) title.textContent = String(label);
      return;
    }
    var content = '<span class="empty-icon">&#8987;</span><p class="empty-title">' +
      escapeHtml(label || 'Loading...') + '</p>';
    if (holder.tagName === 'TBODY') {
      var tr = document.createElement('tr');
      tr.className = 'loading-indicator';
      tr.innerHTML = '<td colspan="12"><div class="empty-state">' + content + '</div></td>';
      holder.appendChild(tr);
    } else {
      var div = document.createElement('div');
      div.className = 'empty-state loading-indicator';
      div.innerHTML = content;
      holder.appendChild(div);
    }
  }

  function activeSectionNode() {
    var visible = $$('.section-content').filter(function (s) { return !s.classList.contains('hidden'); });
    return visible[visible.length - 1] || null;
  }

  function firstRows(payload) {
    if (Array.isArray(payload)) return payload.filter(function (x) { return x && typeof x === 'object'; });
    if (!payload || typeof payload !== 'object') return [];
    var best = [];
    Object.keys(payload).forEach(function (key) {
      var value = payload[key];
      if (Array.isArray(value) && value.length > best.length &&
          value.some(function (x) { return x && typeof x === 'object'; })) {
        best = value;
      }
    });
    return best;
  }

  function cellText(value) {
    if (value === null || value === undefined) return '-';
    if (Array.isArray(value)) return value.length + ' item(s)';
    if (typeof value === 'object') {
      return value.label || value.name || value.username || value.title || JSON.stringify(value).slice(0, 120);
    }
    if (typeof value === 'boolean') return value ? 'yes' : 'no';
    return String(value);
  }

  function columnKeys(rows) {
    var keys = [];
    rows.slice(0, 3).forEach(function (row) {
      Object.keys(row).forEach(function (key) {
        if (keys.indexOf(key) < 0 && keys.length < 8) keys.push(key);
      });
    });
    return keys;
  }

  function showTableMessage(targetId, message, isError) {
    var node = byId(targetId);
    if (!node) { showToast(message, isError ? 'error' : 'info'); return; }
    var colspan = 12;
    var table = node.parentNode;
    if (table && table.querySelectorAll) {
      var heads = table.querySelectorAll('thead th');
      if (heads.length) colspan = heads.length;
    }
    node.innerHTML = '<tr><td colspan="' + colspan + '" class="empty-state">' +
      '<span class="empty-icon">' + (isError ? '!' : '*') + '</span>' +
      '<p class="empty-title">' + escapeHtml(message) + '</p></td></tr>';
  }

  function renderTable(targetId, payload, columns) {
    var node = byId(targetId);
    if (!node || node.tagName !== 'TBODY') { renderSummary(targetId, payload, 'API data'); return; }
    var rows = firstRows(payload);
    if (!rows.length) {
      showTableMessage(targetId, 'No records returned.', false);
      return;
    }
    var heads = [];
    var table = node.parentNode;
    if (table && table.querySelectorAll) {
      heads = Array.prototype.map.call(table.querySelectorAll('thead th'), function (th) {
        return th.textContent.trim().toLowerCase();
      });
    }
    var keys = columnKeys(rows);
    var cols;
    if (columns && columns.length) {
      cols = columns.map(function (name) { return { key: name, label: name }; });
    } else if (heads.length) {
      cols = heads.map(function (head, index) {
        var match = keys.filter(function (k) { return k.toLowerCase().indexOf(head) >= 0 || head.indexOf(k.toLowerCase()) >= 0; })[0];
        if (!match) {
          match = keys.filter(function (k) { return head.split(/[\s_-]+/).every(function (part) { return k.toLowerCase().indexOf(part) >= 0; }); })[0];
        }
        return { key: match || keys[index] || keys[0], label: match || head };
      });
    } else {
      cols = keys.map(function (key) { return { key: key, label: key }; });
    }
    node.innerHTML = rows.map(function (row) {
      return '<tr>' + cols.map(function (col) {
        return '<td>' + escapeHtml(cellText(row[col.key])) + '</td>';
      }).join('') + '</tr>';
    }).join('');
  }

  function renderSummary(targetId, payload, label) {
    var section = activeSectionNode();
    if (!section) return;
    var panel = section.querySelector('.api-data-panel');
    if (!panel) {
      panel = document.createElement('div');
      panel.className = 'api-data-panel';
      panel.setAttribute('style', 'margin:16px 0;padding:16px;border:1px solid var(--border, #2a3444);border-radius:10px;background:var(--bg-card, #111a26);');
      section.appendChild(panel);
    }
    var rows = firstRows(payload);
    var html = '<div style="display:flex;align-items:center;justify-content:space-between;gap:12px;margin-bottom:10px;">' +
      '<strong>' + escapeHtml(label || 'Live data') + '</strong>' +
      '<span class="badge badge-info">' + (rows.length ? rows.length + ' record(s)' : 'no records') + '</span></div>';
    if (rows.length) {
      var keys = columnKeys(rows);
      html += '<div style="overflow-x:auto;"><table class="data-table"><thead><tr>' +
        keys.map(function (k) { return '<th>' + escapeHtml(k) + '</th>'; }).join('') +
        '</tr></thead><tbody>' +
        rows.slice(0, 25).map(function (row) {
          return '<tr>' + keys.map(function (k) { return '<td>' + escapeHtml(cellText(row[k])) + '</td>'; }).join('') + '</tr>';
        }).join('') + '</tbody></table></div>';
    } else if (payload && typeof payload === 'object') {
      html += '<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:10px;">' +
        Object.keys(payload).slice(0, 20).filter(function (k) { return typeof payload[k] !== 'object'; }).map(function (k) {
          return '<div><div class="muted">' + escapeHtml(k) + '</div><strong>' + escapeHtml(cellText(payload[k])) + '</strong></div>';
        }).join('') + '</div>';
      if (!html.includes('<strong>')) html += '<p class="muted">Endpoint responded with no displayable rows.</p>';
    } else {
      html += '<p class="muted">Endpoint responded with no displayable rows.</p>';
    }
    panel.innerHTML = html;
  }

  function fetchSection(targetId, url, label, columns) {
    var loadingNode = (targetId && byId(targetId)) ? byId(targetId) : activeSectionNode();
    setLoading(loadingNode, label || 'Loading...');
    return apiGet(url).then(function (payload) {
      setLoading(loadingNode, false);
      if (targetId && byId(targetId) && byId(targetId).tagName === 'TBODY') {
        renderTable(targetId, payload, columns);
      } else {
        renderSummary(targetId, payload, label);
      }
      return payload;
    }).catch(function (err) {
      setLoading(loadingNode, false);
      var message;
      if (err && err.status === 403) {
        // Honest role messaging: endpoint exists but this role may not read
        // it (audit trail / settings / detailed health are analyst+/admin).
        // That is access control working, not a broken widget.
        message = (label || url) + ': access denied for your role';
      } else {
        message = 'Could not load ' + (label || url) + ': ' + apiErrorText(err);
      }
      if (targetId && byId(targetId) && byId(targetId).tagName === 'TBODY') {
        showTableMessage(targetId, message, err && err.status === 403);
      } else {
        showToast(message, err && err.status === 403 ? 'info' : 'error');
      }
      return null;
    });
  }

  function findingQueryString() {
    var params = [];
    if (State.findingFilters.severity) params.push('severity=' + encodeURIComponent(State.findingFilters.severity));
    if (State.findingFilters.status) params.push('status=' + encodeURIComponent(State.findingFilters.status));
    if (State.findingFilters.search) params.push('search=' + encodeURIComponent(State.findingFilters.search));
    params.push('limit=100');
    return '?' + params.join('&');
  }

  var LOADERS = {
    loadFindingsOverview: ['/api/findings?limit=10', 'dashboardFindingsBody', 'Recent findings', ['id', 'severity', 'status', 'file_path', 'repository', 'detected_at']],
    loadFindings: ['/api/findings?limit=100', 'findingsBody', 'Findings', ['id', 'severity', 'status', 'file_path', 'repository', 'detected_at']],
    loadDarkWeb: ['/api/dark-web-alerts?limit=50', 'dwTableBody', 'Dark web alerts'],
    loadDarkWebStats: ['/api/dark-web/stats', null, 'Dark web statistics'],
    loadThreatActors: ['/api/dark-web/actors', 'advActorInfraBody', 'Threat actors'],
    loadThreatFeed: ['/api/dark-web/feed-items', null, 'Threat feed'],
    loadThreatFeedSources: ['/api/dark-web/feed-sources', null, 'Threat feed sources'],
    loadMITRETechniques: ['/api/dark-web/mitre-techniques', null, 'MITRE ATT&CK techniques'],
    loadIOCRelationships: ['/api/dark-web/ioc-relationships', null, 'IOC relationships'],
    loadAdvancedDarkWeb: ['/api/dark-web/stats', null, 'Advanced threat tracking'],
    loadActivity: ['/api/activity/events?limit=100', null, 'User activity'],
    loadHistory: ['/api/scans', null, 'Scan history'],
    loadAudit: ['/api/audit?limit=100', 'auditBody', 'Audit trail'],
    loadScans: ['/api/scans', null, 'Scans'],
    loadIncidents: ['/api/activity/alerts?limit=100', null, 'Incidents'],
    loadSLA: ['/api/activity/analytics?days=30', null, 'SLA analytics'],
    loadRemediation: ['/api/findings?limit=100&severity=critical,high', null, 'Remediation queue'],
    loadAIRemediation: ['/api/ai-remediation/plans', null, 'AI remediation plans'],
    loadIntegrations: ['/api/integrations/health', null, 'Integrations health'],
    loadRules: ['/api/features', 'rulesBody', 'Detection rules'],
    loadNHI: ['/api/monitored-users', null, 'Non-human identities'],
    loadPostIncident: ['/api/activity/events?limit=50', null, 'Post-incident review'],
    loadEvidence: ['/api/evidence/summary', null, 'Evidence summary'],
    loadCoverage: ['/api/coverage/report', null, 'Coverage report'],
    loadObservability: ['/api/health/detailed', null, 'Observability'],
    loadClients: ['/api/users', null, 'Clients'],
    loadDevops: ['/api/devops/status', null, 'DevOps status'],
    loadSuppression: ['/api/alert-suppression/stats', null, 'Alert suppression'],
    loadRotation: ['/api/rotation/stats', null, 'Credential rotation'],
    loadOffboarded: ['/api/users/offboarded', null, 'Offboarded users'],
    loadSettings: ['/api/settings', null, 'Current settings'],
    loadCompliance: ['/api/compliance/dashboard', null, 'Compliance dashboard'],
    loadPdfCoverage: ['/api/features', null, 'PDF feature coverage'],
    loadMonitor: ['/api/stats', null, 'Monitor snapshot'],
    loadSecretScanning: ['/api/findings?limit=100', null, 'Secret scanning'],
    loadSecretRules: ['/api/custom-rules', 'rulesBody', 'Secret rules'],
    loadCustomRules: ['/api/custom-rules', 'customRulesBody', 'Custom rules'],
    loadGitHistory: ['/api/audit?limit=100', null, 'Git history audit'],
    loadStagedFiles: ['/api/findings?limit=50', null, 'Staged files'],
    loadComplianceReports: ['/api/compliance/dashboard', 'complianceReportsBody', 'Compliance reports'],
    loadDownloadTracking: ['/api/download-tracking', 'honeytokensBody', 'Download tracking'],
    loadHoneytokens: ['/api/download-tracking', 'honeytokensBody', 'Download tracking'],
    loadLeakAttribution: ['/api/findings?limit=50', 'attributionBody', 'Leak attribution'],
    loadEnterpriseSecrets: ['/api/enterprise/dashboard', null, 'Enterprise secrets'],
    loadDSPM: ['/api/enterprise/dashboard', null, 'DSPM'],
    loadEBPF: ['/api/health/detailed', null, 'eBPF monitoring'],
    loadEnterprise: ['/api/enterprise/dashboard', null, 'Enterprise overview'],
    loadFutureTech: ['/api/features', null, 'Future tech catalogue'],
    loadGraph: ['/api/attack-paths', null, 'Attack paths'],
    loadPlatform: ['/api/version', null, 'Platform version'],
    loadPolicies: ['/api/compliance/dashboard', null, 'Policies'],
    loadSprintOps: ['/api/devops/status', null, 'Sprint operations'],
    loadUEBA: ['/api/activity/analytics?days=30', null, 'UEBA analytics'],
    loadVector: ['/api/health/detailed', null, 'Vector telemetry'],
    loadActorInfrastructure: ['/api/dark-web/actors', null, 'Actor infrastructure']
  };

  function registerLoaders() {
    Object.keys(LOADERS).forEach(function (name) {
      var cfg = LOADERS[name];
      window[name] = function () {
        var url = name === 'loadFindings' ? '/api/findings' + findingQueryString() : cfg[0];
        return fetchSection(cfg[1], url, cfg[2]);
      };
    });
  }

  // ---------------------------------------------------------------------------
  // Charts (rendered from live API data when Chart.js is available)
  // ---------------------------------------------------------------------------
  function drawChart(canvasId, type, labels, values, label) {
    var canvas = byId(canvasId);
    if (!canvas || typeof window.Chart !== 'function') return;
    if (State.charts[canvasId]) {
      try { State.charts[canvasId].destroy(); } catch (e) {}
    }
    State.charts[canvasId] = new window.Chart(canvas.getContext('2d'), {
      type: type,
      data: {
        labels: labels,
        datasets: [{ label: label || '', data: values, borderWidth: 2, tension: 0.3 }]
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: { legend: { display: type === 'doughnut' } },
        scales: type === 'doughnut' ? {} : { y: { beginAtZero: true } }
      }
    });
  }

  function loadVolumeChart() {
    apiGet('/api/activity/analytics?days=30').then(function (data) {
      var series = (data && data.totals && (data.totals.by_day || data.totals.daily)) || null;
      var labels = series ? Object.keys(series) : ['Today'];
      var values = series ? labels.map(function (k) { return Number(series[k]) || 0; }) : [0];
      drawChart('chartVolume', 'line', labels, values, 'Events');
    }).catch(function () {});
  }

  function loadSeverityChart() {
    apiGet('/api/stats').then(function (stats) {
      drawChart('chartSevRing', 'doughnut',
        ['Critical', 'High', 'Medium', 'Low'],
        [stats.critical_count || 0, stats.high_count || 0, stats.medium_count || 0, stats.low_count || 0],
        'Findings by severity');
    }).catch(function () {});
  }

  function loadCategoryChart() {
    apiGet('/api/coverage/report').then(function (data) {
      var cats = (data && data.rule_categories) || {};
      var labels = Object.keys(cats).slice(0, 8);
      drawChart('chartCatRing', 'doughnut', labels, labels.map(function (k) { return Number(cats[k]) || 0; }), 'Rules by category');
    }).catch(function () {});
  }

  function setChartRange(btn, range) {
    State.chartRange = range;
    $$('.widget-actions .btn').forEach(function (b) { b.classList.remove('active'); });
    if (btn) btn.classList.add('active');
    loadVolumeChart();
  }

  // ---------------------------------------------------------------------------
  // Notifications
  // ---------------------------------------------------------------------------
  function loadNotifications() {
    return apiGet('/api/notifications/recent').then(function (payload) {
      State.notifications = payload.items || [];
      var list = byId('notificationsList') || byId('notificationList');
      if (list) {
        if (!State.notifications.length) {
          list.innerHTML = '<div class="empty-state"><p class="empty-title">No recent notifications</p></div>';
        } else {
          list.innerHTML = State.notifications.slice(0, 10).map(function (item) {
            return '<div class="notification-item"><strong>' + escapeHtml(item.title || item.type || 'Notification') +
              '</strong><div class="muted">' + escapeHtml(item.message || item.detail || '') + '</div>' +
              '<div class="muted">' + fmtDate(item.created_at || item.timestamp) + '</div></div>';
          }).join('');
        }
      }
      // The badge element in the markup is #notificationCount (the old
      // navBadgeNotifications id never existed, so the bell froze at "0").
      setText('notificationCount', State.notifications.length || '0');
      var bell = byId('notificationCount');
      if (bell) bell.style.display = State.notifications.length ? '' : 'none';
    }).catch(function () {});
  }

  // ---------------------------------------------------------------------------
  // Utility functions
  // ---------------------------------------------------------------------------
  function toggleSidebar() {
    var sidebar = byId('sidebar');
    var overlay = byId('sidebarOverlay');
    if (sidebar) sidebar.classList.toggle('open');
    // The overlay CSS contract is hidden-based (.sidebar-overlay:hidden in
    // the markup + :not(.hidden){display:block}) - toggling a nonexistent
    // 'open' class left the full-screen blur veil permanently ON.
    if (overlay) overlay.classList.toggle('hidden', !(sidebar && sidebar.classList.contains('open')));
  }
  // The markup calls toggleSidebar() from inline onclick handlers (overlay,
  // both hamburger buttons) - expose it or those handlers throw ReferenceError
  // and the id-less drawer button never worked at all.
  window.toggleSidebar = toggleSidebar;

  function toggleNotifications() {
    var panel = byId('notificationsPanel') || byId('notificationsDropdown');
    if (panel) panel.classList.toggle('open');
    loadNotifications();
  }

  function toggleUserMenu() {
    // The markup id is userDropdown - the old userMenuDropdown/userMenu ids
    // never existed, so click/keyboard/touch toggling was dead (hover-only).
    var menu = byId('userDropdown');
    if (menu) menu.classList.toggle('open');
    var btn = $$('.user-button')[0];
    if (btn && menu) {
      btn.setAttribute('aria-expanded', menu.classList.contains('open') ? 'true' : 'false');
    }
  }

  function toggleTheme() {
    var root = document.documentElement;
    var next = root.getAttribute('data-theme') === 'light' ? 'dark' : 'light';
    root.setAttribute('data-theme', next);
    try { localStorage.setItem(THEME_KEY, next); } catch (e) {}
  }

  function logout() {
    clearSession();
    window.location.href = loginUrl();
  }

  function loadTheme() {
    try {
      var saved = localStorage.getItem(THEME_KEY);
      if (saved === 'light' || saved === 'dark') document.documentElement.setAttribute('data-theme', saved);
    } catch (e) {}
  }

  // ---------------------------------------------------------------------------
  // Missing inline action handlers (wired via onclick/onchange/oninput attributes)
  // ---------------------------------------------------------------------------
  function downloadFile(name, text, mime) {
    var blob = new Blob([text], { type: mime || 'application/json' });
    var url = URL.createObjectURL(blob);
    var a = document.createElement('a');
    a.href = url;
    a.download = name;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
  }

  function downloadJson(name, data) {
    downloadFile(name, JSON.stringify(data, null, 2), 'application/json');
    showToast('Downloaded ' + name, 'success');
  }

  function toCsv(rows) {
    if (!rows || !rows.length) return '';
    var keys = columnKeys(rows);
    var escapeCell = function (v) { return '"' + cellText(v).replace(/"/g, '""') + '"'; };
    return [keys.join(',')].concat(rows.map(function (r) {
      return keys.map(function (k) { return escapeCell(r[k]); }).join(',');
    })).join('\n');
  }

  function exportEndpoint(name, url, format) {
    if (!State.token) { window.location.href = loginUrl(); return; }
    apiGet(url).then(function (payload) {
      var rows = firstRows(payload);
      if (format === 'csv') {
        downloadFile(name, toCsv(rows), 'text/csv');
        showToast('Exported ' + rows.length + ' row(s) to ' + name, 'success');
      } else {
        downloadJson(name, payload);
      }
    }).catch(function (err) {
      showToast('Export failed: ' + apiErrorText(err), 'error');
    });
  }

  function postAction(url, body, label, onDone) {
    if (!State.token) { window.location.href = loginUrl(); return; }
    apiPost(url, body || {}).then(function (response) {
      showToast(label || 'Action completed', 'success');
      if (typeof onDone === 'function') onDone(response);
    }).catch(function (err) {
      showToast((label || 'Action') + ' failed: ' + apiErrorText(err), 'error');
    });
  }

  function fillDemoToken(token) {
    var input = byId('tokenInput');
    if (input) {
      input.value = token || 'irm-super-admin-token';
      input.focus();
      showToast('Demo token filled. Click Sign in.', 'info', 'Demo access');
    }
  }

  function switchAuthTab(tab) {
    $$('.auth-tab').forEach(function (btn) {
      var active = btn.getAttribute('aria-controls') === tab + 'Form' ||
        btn.textContent.toLowerCase().indexOf(tab) >= 0;
      btn.classList.toggle('active', active);
      btn.setAttribute('aria-selected', active ? 'true' : 'false');
    });
    ['token', 'sso', 'email'].forEach(function (name) {
      var panel = byId(name + 'Form');
      if (panel) panel.classList.toggle('hidden', name !== tab);
    });
  }

  function filterTableRows(targetId, query) {
    var node = byId(targetId);
    if (!node) return;
    var q = String(query || '').trim().toLowerCase();
    $$('tr', node).forEach(function (tr) {
      if (tr.querySelector('.loading-indicator')) return;
      tr.style.display = !q || tr.textContent.toLowerCase().indexOf(q) >= 0 ? '' : 'none';
    });
  }

  function toggleSelectAll(targetId, selector, source) {
    var node = byId(targetId);
    if (!node) return;
    var checked = source && source.checked !== undefined ? source.checked : true;
    $$('input[type="checkbox"]' + (selector ? ' ' + selector : ''), node).forEach(function (box) {
      box.checked = checked;
    });
  }

  function setLayerFilter(btn, layer) {
    State.secretScanning.layerFilter = layer;
    $$('[data-layer]').forEach(function (b) { b.classList.toggle('active', b === btn); });
    loadSecretScanning();
  }

  function showAdvDarkWebTab(tab, btn) {
    $$('.settings-tab').forEach(function (b) {
      var active = b === btn || b.getAttribute('data-settings-tab') === tab;
      b.classList.toggle('active', active);
      b.setAttribute('aria-selected', active ? 'true' : 'false');
    });
    $$('[data-adv-tab], [id^="advTab-"]').forEach(function (panel) {
      var id = panel.getAttribute('data-adv-tab') || panel.id.replace('advTab-', '');
      panel.classList.toggle('hidden', id !== tab);
    });
  }

  function openRuleBuilder() {
    openModal('Create detection rule',
      '<div class="form-group"><label>Rule name</label><input id="ruleName" type="text" placeholder="e.g. Internal API token"></div>' +
      '<div class="form-group"><label>Pattern (regex)</label><input id="rulePattern" type="text" placeholder="AKIA[0-9A-Z]{16}"></div>' +
      '<div class="form-group"><label>Severity</label><select id="ruleSeverity"><option>high</option><option>critical</option><option>medium</option><option>low</option></select></div>',
      '<button class="btn btn-secondary" onclick="closeModal()">Cancel</button>' +
      '<button class="btn btn-primary" onclick="saveCustomRule()">Save rule</button>');
  }

  function saveCustomRule() {
    var name = (byId('ruleName') || {}).value;
    var pattern = (byId('rulePattern') || {}).value;
    var severity = (byId('ruleSeverity') || {}).value;
    if (!name || !pattern) { showToast('Rule name and pattern are required.', 'warning'); return; }
    postAction('/api/custom-rules', { name: name, pattern: pattern, severity: severity }, 'Rule saved', function () {
      closeModal();
      loadCustomRules();
    });
  }

  function importCustomRules() {
    openModal('Import custom rules (JSON)',
      '<div class="form-group"><label>Rules JSON</label><textarea id="customRulesImport" rows="8" placeholder="[]"></textarea></div>',
      '<button class="btn btn-secondary" onclick="closeModal()">Cancel</button>' +
      '<button class="btn btn-primary" onclick="submitCustomRulesImport()">Import</button>');
  }

  function submitCustomRulesImport() {
    var raw = (byId('customRulesImport') || {}).value || '';
    try {
      JSON.parse(raw);
      var form = new FormData();
      form.append('file', new Blob([raw], { type: 'application/json' }), 'custom-rules.json');
      apiPostForm('/api/custom-rules/import', form).then(function () {
        showToast('Rules imported', 'success');
        closeModal();
        loadCustomRules();
      }).catch(function (err) {
        showToast('Import failed: ' + apiErrorText(err), 'error');
      });
    } catch (err) {
      showToast('Invalid JSON: ' + err.message, 'error');
    }
  }

  function exportCustomRules() {
    apiGet('/api/custom-rules/export').then(function (data) {
      downloadJson('gitshield-rules.json', data);
    }).catch(function (err) { showToast('Export failed: ' + apiErrorText(err), 'error'); });
  }

  function exportFindings() { exportEndpoint('gitshield-findings.json', '/api/findings?limit=500', 'json'); }
  function exportFindingsOverview() { exportEndpoint('gitshield-findings.csv', '/api/findings?limit=500', 'csv'); }
  function exportAudit() { exportEndpoint('gitshield-audit.json', '/api/audit?limit=500', 'json'); }

  function generateComplianceReport() {
    apiGet('/api/compliance/report').then(function (data) {
      downloadJson('gitshield-compliance-report.json', data);
    }).catch(function (err) { showToast('Report failed: ' + apiErrorText(err), 'error'); });
  }

  function triggerScan() {
    postAction('/api/scans/trigger', {}, 'Scan triggered', function () { loadScans(); });
  }

  function triggerSecretScan() {
    postAction('/api/scans/trigger', { mode: 'secrets' }, 'Secret scan triggered', function () { loadSecretScanning(); });
  }

  function runPushProtectionScan() {
    postAction('/api/scans/trigger', { mode: 'push_protection' }, 'Push protection scan triggered');
  }

  function scanStagedFiles() {
    postAction('/api/scans/trigger', { mode: 'staged' }, 'Staged files scan triggered', function () { loadStagedFiles(); });
  }

  function createHoneytoken() {
    openModal('Create download tracking rule',
      '<div class="form-group"><label>Repository URL</label><input id="honeyRepo" type="text" placeholder="https://github.com/org/repo"></div>' +
      '<div class="form-group"><label>Honeytoken (optional)</label><input id="honeyLabel" type="text" placeholder="Canary credential"></div>',
      '<button class="btn btn-secondary" onclick="closeModal()">Cancel</button>' +
      '<button class="btn btn-primary" onclick="submitHoneytoken()">Create</button>');
  }

  function submitHoneytoken() {
    var repo = (byId('honeyRepo') || {}).value;
    var honeytoken = (byId('honeyLabel') || {}).value;
    if (!repo) { showToast('Repository URL is required.', 'warning'); return; }
    postAction('/api/download-tracking', { repo_url: repo, honeytoken: honeytoken || null }, 'Tracking rule created', function () {
      closeModal();
      loadHoneytokens();
    });
  }

  function openDarkWebImport() {
    var modal = byId('darkWebImportModal');
    if (modal) { modal.classList.remove('hidden'); modal.classList.add('open'); }
    else openModal('Import dark web data',
      '<div class="form-group"><label>Format</label><select id="dwImportFormat"><option>stix</option><option>misp</option><option>csv</option><option>json</option></select></div>' +
      '<div class="form-group"><label>Content</label><textarea id="dwImportContent" rows="8"></textarea></div>',
      '<button class="btn btn-secondary" onclick="closeDarkWebImportModal()">Cancel</button>' +
      '<button class="btn btn-primary" onclick="submitDarkWebImport()">Import</button>');
  }

  function closeDarkWebImportModal() {
    var modal = byId('darkWebImportModal');
    if (modal) { modal.classList.add('hidden'); modal.classList.remove('open'); }
    else closeModal();
  }

  function selectImportFormat(btn, format) {
    // The markup calls selectImportFormat(this) and the cards carry
    // data-format - read it from the button (the old [data-import-format]
    // selector matched nothing and format stayed undefined, so MISP/STIX
    // imports silently went out as JSON).
    format = format || (btn && btn.dataset ? btn.dataset.format : '') || 'json';
    $$('.import-format-card[data-format]').forEach(function (b) {
      b.classList.toggle('active', b === btn);
    });
    State.dwImportFormat = format;
  }

  function importStepEls() {
    return $$('.import-step');
  }

  function gotoImportStep(delta) {
    // The old code targeted a nonexistent #dwImportStep element, so the
    // wizard stepper never advanced. Cycle the real .import-step panels.
    var steps = importStepEls();
    if (!steps.length) return;
    var current = steps.findIndex(function (s) { return s.classList.contains('active'); });
    if (current < 0) current = 0;
    var next = Math.max(0, Math.min(steps.length - 1, current + delta));
    steps.forEach(function (s, i) { s.classList.toggle('active', i === next); });
    var label = byId('dwImportStepLabel');
    if (label) label.textContent = 'Step ' + (next + 1) + ' of ' + steps.length;
  }

  function nextImportStep() {
    gotoImportStep(1);
  }

  function prevImportStep() {
    gotoImportStep(-1);
  }

  function submitDarkWebImport() {
    var content = (byId('dwImportContent') || {}).value || '';
    var sourceType = State.dwImportFormat || (byId('dwImportFormat') || {}).value || 'json';
    if (!content.trim()) { showToast('Paste data to import first.', 'warning'); return; }
    postAction('/api/dark-web/import', { source_type: sourceType, content: content }, 'Dark web data imported', function () {
      closeDarkWebImportModal();
      loadDarkWeb();
    });
  }

  function openThreatActorModal(actorId) {
    State.selectedActor = actorId || null;
    openModal('Threat actor details', '<p class="muted">Loading threat actor...</p>');
    apiGet('/api/dark-web/actors').then(function (payload) {
      var actors = firstRows(payload);
      var actor = actors.filter(function (a) { return String(a.id) === String(actorId); })[0] || actors[0];
      if (!actor) { setHtml('modalBody', '<p class="muted">No threat actors recorded.</p>'); return; }
      setHtml('modalBody', '<div class="meta">' +
        Object.keys(actor).slice(0, 12).map(function (k) {
          return '<div><span class="muted">' + escapeHtml(k) + '</span>: ' + escapeHtml(cellText(actor[k])) + '</div>';
        }).join('') + '</div>');
    }).catch(function (err) {
      setHtml('modalBody', '<p class="muted">Could not load actors: ' + escapeHtml(apiErrorText(err)) + '</p>');
    });
  }

  function closeThreatActorModal() { closeModal(); }

  function exportThreatActor(format) {
    var endpoints = {
      stix: '/api/dark-web/export/stix',
      misp: '/api/dark-web/export/misp',
      yara: '/api/dark-web/export/yara',
      csv: '/api/dark-web/export/csv'
    };
    var url = endpoints[format] || endpoints.stix;
    apiGet(url).then(function (payload) {
      downloadFile('gitshield-threat-intel.' + format,
        typeof payload === 'string' ? payload : JSON.stringify(payload, null, 2),
        format === 'csv' ? 'text/csv' : 'application/json');
      showToast('Exported ' + format.toUpperCase(), 'success');
    }).catch(function (err) { showToast('Export failed: ' + apiErrorText(err), 'error'); });
  }

  function exportThreatActorSTIX() { exportThreatActor('stix'); }
  function exportThreatActorMISP() { exportThreatActor('misp'); }
  function exportThreatActorYARA() { exportThreatActor('yara'); }
  function exportThreatActorCSV() { exportThreatActor('csv'); }
  function exportSelectedActorSTIX() { exportThreatActor('stix'); }

  function correlateDarkWeb() {
    if (!State.token) { window.location.href = loginUrl(); return; }
    apiPost('/api/dark-web/correlate', {}).then(function (payload) {
      var box = byId('correlationResults');
      if (box) {
        box.classList.remove('hidden');
        box.innerHTML = '<pre>' + escapeHtml(JSON.stringify(payload, null, 2)) + '</pre>';
      }
      showToast('Correlation completed', 'success');
    }).catch(function (err) { showToast('Correlation failed: ' + apiErrorText(err), 'error'); });
  }

  function hideCorrelationResults() {
    var box = byId('correlationResults');
    if (box) box.classList.add('hidden');
  }

  function runHuntingQuery() {
    // #huntingQueryInput never existed in the markup, so this button always
    // toasted "Enter a hunting query first." - work off the hunting-queries
    // table instead: a selected row, or the first available query.
    var body = byId('advHuntingBody');
    var hasRows = !!(body && body.querySelector('tr'));
    if (!hasRows) {
      showToast('No hunting queries available - import threat intel first.', 'warning');
      return;
    }
    var selected = body.querySelector('tr.selected, tr[aria-selected="true"]') || body.querySelector('tr');
    var query = selected ? (selected.textContent || '').trim().slice(0, 80) : '';
    apiGet('/api/dark-web/hunting-queries').then(function (payload) {
      renderSummary(null, payload, 'Hunting query results' + (query ? ' - ' + query : ''));
      showToast('Hunting query executed', 'success');
    }).catch(function (err) { showToast('Query failed: ' + apiErrorText(err), 'error'); });
  }

  function filterFindings(value) {
    State.findingFilters.search = value || '';
    var q = String(value || '').trim().toLowerCase();
    if (q) {
      apiGet('/api/findings?limit=100&search=' + encodeURIComponent(q)).then(function (payload) {
        renderTable('findingsBody', payload);
      }).catch(function () { filterTableRows('findingsBody', q); });
    } else {
      loadFindings();
    }
  }

  function filterAudit(value) { filterTableRows('auditBody', value); }
  function filterRules(value) { filterTableRows('rulesBody', value); }
  function filterCustomRules(value) { filterTableRows('customRulesBody', value); }
  function filterAttribution(value) { filterTableRows('attributionBody', value); }
  function filterGitHistory(value) { filterTableRows('gitHistoryBody', value); }
  function toggleSelectAllRules(source) { toggleSelectAll('section-rules', '.rule-check', source); }
  function toggleSelectAllCustomRules(source) { toggleSelectAll('section-custom-rules', '.custom-rule-check', source); }

  function ensureSections() {
    var missing = {
      pushprotection: ['Push protection', 'Detect secrets before code is pushed', '/api/scans', 'loadPushProtection'],
      users: ['Users', 'Accounts and access roster', '/api/users', 'loadUsers'],
      settings: ['Settings', 'Live deployment configuration', '/api/settings', 'loadSettings'],
      compliance: ['Compliance', 'Framework coverage and reports', '/api/compliance/dashboard', 'loadCompliance'],
      pdfcoverage: ['Feature cross-check', 'Implemented feature catalogue', '/api/features', 'loadPdfCoverage']
    };
    Object.keys(missing).forEach(function (key) {
      if (byId('section-' + key)) return;
      var cfg = missing[key];
      var section = document.createElement('section');
      section.id = 'section-' + key;
      section.className = 'section-content hidden';
      section.innerHTML = '<header class="section-header"><div><h2 class="section-title">' +
        escapeHtml(cfg[0]) + '</h2><p class="section-subtitle">' + escapeHtml(cfg[1]) + '</p></div>' +
        '<div class="section-actions"><button class="btn btn-secondary btn-sm" onclick="' +
        cfg[3] + '()">Refresh</button></div></header>';
      var main = byId('mainContent') || document.querySelector('main') || document.body;
      main.appendChild(section);
      LOADERS[cfg[3]] = [cfg[2], null, cfg[0]];
    });
  }

  function registerActions() {
    ensureSections();
    var actions = {
      downloadJson: downloadJson, fillDemoToken: fillDemoToken, switchAuthTab: switchAuthTab,
      setLayerFilter: setLayerFilter, showAdvDarkWebTab: showAdvDarkWebTab,
      openRuleBuilder: openRuleBuilder, saveCustomRule: saveCustomRule,
      importCustomRules: importCustomRules, submitCustomRulesImport: submitCustomRulesImport,
      exportCustomRules: exportCustomRules, exportFindings: exportFindings,
      exportFindingsOverview: exportFindingsOverview, exportAudit: exportAudit,
      generateComplianceReport: generateComplianceReport, triggerScan: triggerScan,
      triggerSecretScan: triggerSecretScan, runPushProtectionScan: runPushProtectionScan,
      scanStagedFiles: scanStagedFiles, createHoneytoken: createHoneytoken,
      submitHoneytoken: submitHoneytoken, openDarkWebImport: openDarkWebImport,
      closeDarkWebImportModal: closeDarkWebImportModal, selectImportFormat: selectImportFormat,
      nextImportStep: nextImportStep, prevImportStep: prevImportStep,
      submitDarkWebImport: submitDarkWebImport, openThreatActorModal: openThreatActorModal,
      closeThreatActorModal: closeThreatActorModal, exportThreatActorSTIX: exportThreatActorSTIX,
      exportThreatActorMISP: exportThreatActorMISP, exportThreatActorYARA: exportThreatActorYARA,
      exportThreatActorCSV: exportThreatActorCSV, exportSelectedActorSTIX: exportSelectedActorSTIX,
      correlateDarkWeb: correlateDarkWeb, hideCorrelationResults: hideCorrelationResults,
      runHuntingQuery: runHuntingQuery, filterFindings: filterFindings, filterAudit: filterAudit,
      filterRules: filterRules, filterCustomRules: filterCustomRules,
      filterAttribution: filterAttribution, filterGitHistory: filterGitHistory,
      toggleSelectAllRules: toggleSelectAllRules, toggleSelectAllCustomRules: toggleSelectAllCustomRules,
      toggleSidebar: toggleSidebar, toggleNotifications: toggleNotifications,
      toggleUserMenu: toggleUserMenu, toggleTheme: toggleTheme, logout: logout,
      openModal: openModal, closeModal: closeModal, showSection: showSection, setChartRange: setChartRange,
      loadDashboardData: loadDashboardData, loadNotifications: loadNotifications, loadSection: loadSection
    };
    Object.keys(actions).forEach(function (name) { window[name] = actions[name]; });
    registerLoaders();
  }

  // ---------------------------------------------------------------------------
  // Initialization
  // (toggleSidebar / toggleNotifications / toggleUserMenu / toggleTheme /
  //  logout / loadTheme are defined once in the "Utility functions" section
  //  above - duplicate stubs were removed because hoisting made them win and
  //  silently disable the notification bell, user menu and theme toggle.)
  // ---------------------------------------------------------------------------
  function init() {
    loadTheme();
    bindEvents();
    applyWorkspaceChrome('viewer');
    renderGsAISuggests();
    
    var token = localStorage.getItem(TOKEN_KEY) || localStorage.getItem('glm_token');
    if (!token) {
      window.location.href = loginUrl();
      return;
    }
    State.token = token;
    validateToken(token);
  }

  function validateToken(token) {
    apiGet('/api/auth/me')
      .then(function (me) {
        State.user = me;
        State.role = String(me.role || 'viewer').toLowerCase();
        State.features = me.features || {};
        applyWorkspaceChrome(State.role);
        showApp();
        loadDashboardData();
        loadNotifications();
      })
      .catch(function (err) {
        clearSession();
        window.location.href = loginUrl();
      });
  }

  function showApp() {
    var auth = byId('authScreen');
    var app = byId('app');
    if (auth) auth.classList.add('hidden');
    if (app) app.classList.remove('hidden');
    applyWorkspaceChrome(State.role);
  }

  function clearSession() {
    State.token = null;
    State.user = null;
    State.role = 'viewer';
    State.features = {};
    try { localStorage.removeItem('gitshield-token'); } catch (e) {}
    try { localStorage.removeItem('glm_token'); } catch (e) {}
  }

  // ---------------------------------------------------------------------------
  // gsAI Assistant (global: invoked by inline handlers in the HTML)
  // ---------------------------------------------------------------------------
  window.toggleGsAI = function toggleGsAI() {
    var panel = byId('gsaiPanel');
    if (!panel) return;
    var willOpen = panel.classList.contains('hidden');
    panel.classList.toggle('hidden', !willOpen);
    var toggleBtn = $$('.gsai-toggle')[0];
    if (toggleBtn) toggleBtn.setAttribute('aria-expanded', willOpen ? 'true' : 'false');
    if (willOpen) {
      var input = byId('gsaiInput');
      if (input) input.focus();
    }
  };

  // gsAI brand mark (shield x sparkle) + user icon - static SVG strings,
  // never user input, safe for innerHTML.
  var GSAI_MARK_SVG = '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 2.8l6.8 2.7v4.9c0 4.4-2.9 7.6-6.8 9.7-3.9-2.1-6.8-5.3-6.8-9.7V5.5l6.8-2.7z"></path><path fill="currentColor" stroke="none" d="M12 8.2c.23 1.43.61 2.33 1.24 2.96.63.63 1.53 1.02 2.96 1.24-1.43.23-2.33.61-2.96 1.24-.63.63-1.02 1.53-1.24 2.96-.23-1.43-.61-2.33-1.24-2.96-.63-.63-1.53-1.02-2.96-1.24 1.43-.23 2.33-.61 2.96-1.24.63-.63 1.02-1.53 1.24-2.96z"></path></svg>';
  var GSAI_USER_SVG = '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M19 21v-2a4 4 0 0 0-4-4H9a4 4 0 0 0-4 4v2"></path><circle cx="12" cy="7" r="4"></circle></svg>';

  function appendGsAIMessage(text, kind) {
    var messages = byId('gsaiMessages');
    if (!messages) return;
    var row = document.createElement('div');
    row.className = 'gsai-message ' + (kind === 'user' ? 'gsai-user' : 'gsai-bot');
    var avatar = document.createElement('div');
    avatar.className = 'gsai-avatar ' + (kind === 'user' ? 'gsai-avatar-user' : 'gsai-avatar-bot');
    avatar.setAttribute('aria-hidden', 'true');
    avatar.innerHTML = kind === 'user' ? GSAI_USER_SVG : GSAI_MARK_SVG;
    var body = document.createElement('div');
    body.className = 'gsai-text';
    body.textContent = text;
    row.appendChild(avatar);
    row.appendChild(body);
    messages.appendChild(row);
    messages.scrollTop = messages.scrollHeight;
  }

  // Suggested questions shown as chips under the greeting. Platform topics
  // are answered instantly from the built-in knowledge base (gsai_kb.js);
  // live-data chips query the real APIs.
  var GSAI_SUGGESTIONS = [
    'What is GitShield?',
    'Explain the architecture',
    'How does detection work?',
    'How do I integrate SIEM?',
    'Show env configuration',
    'How many findings?',
    'Recent leaks',
    'Scan stats'
  ];

  function renderGsAISuggests() {
    var wrap = byId('gsaiSuggests');
    if (!wrap || wrap.childNodes.length) return;
    GSAI_SUGGESTIONS.forEach(function (text) {
      var chip = document.createElement('button');
      chip.type = 'button';
      chip.className = 'gsai-chip';
      chip.textContent = text;
      chip.addEventListener('click', function () { window.askGsAI(text); });
      wrap.appendChild(chip);
    });
  }

  window.askGsAI = function askGsAI(text) {
    var input = byId('gsaiInput');
    if (!input) return;
    input.value = text;
    window.sendGsAI();
  };

  window.sendGsAI = function sendGsAI() {
    var input = byId('gsaiInput');
    if (!input) return;
    var question = (input.value || '').trim();
    if (!question) return;
    input.value = '';
    appendGsAIMessage(question, 'user');

    // 1) Platform knowledge base - instant answers, zero network round-trips.
    //    Works even when signed out; live-data questions route through.
    if (window.GSAI_KB && typeof window.GSAI_KB.search === 'function') {
      var hit = window.GSAI_KB.search(question);
      if (hit && hit.id !== 'live-data') {
        appendGsAIMessage(hit.answer, 'bot');
        return;
      }
    }

    // 2) Live data - real numbers from this workspace's APIs.
    var q = question.toLowerCase();
    var wantsFindings = /finding|leak|secret|credential|critical|high|risk/.test(q);
    var wantsScans = /scan|repo|repositor|file/.test(q);
    if (!State.token) {
      appendGsAIMessage('Sign in first so I can read live GitShield data.', 'bot');
      return;
    }
    Promise.all([
      apiGet('/api/stats').catch(function () { return null; }),
      (wantsFindings || wantsScans) ? apiGet('/api/findings?limit=5').catch(function () { return null; }) : Promise.resolve(null)
    ]).then(function (results) {
      var stats = results[0];
      var findings = results[1];
      var answer;
      if (!stats) {
        answer = 'I could not reach the GitShield API right now. Try the Refresh button or check the service status.';
      } else if (wantsFindings && findings && findings.findings && findings.findings.length) {
        answer = 'Total findings: ' + (stats.total_findings || 0) +
          ' (critical: ' + (stats.critical_count || 0) + ', high: ' + (stats.high_count || 0) + '). ' +
          'Most recent: ' + findings.findings.slice(0, 3).map(function (f) {
            return '#' + f.id + ' ' + (f.severity || 'unknown') + ' ' + (f.file_path || f.title || 'finding');
          }).join('; ') + '.';
      } else if (wantsFindings) {
        answer = 'Total findings: ' + (stats.total_findings || 0) +
          ' (critical: ' + (stats.critical_count || 0) + ', high: ' + (stats.high_count || 0) +
          ', medium: ' + (stats.medium_count || 0) + ', low: ' + (stats.low_count || 0) + '). Open Findings to triage them.';
      } else if (wantsScans) {
        answer = 'Scanned repositories: ' + (stats.total_repos || stats.repositories_scanned || 0) +
          ', files: ' + (stats.total_files || 0) + ', findings: ' + (stats.total_findings || 0) +
          '. Open Scans to see run history.';
      } else if (/help|what can you|can you do|hello|hi\b/.test(q)) {
        answer = 'I answer two kinds of questions instantly: (1) PLATFORM knowledge - architecture, code structure, detection engines, integrations (SIEM/Slack/Teams/Jira), config, CLI, Docker/K8s deployment, security model; (2) LIVE DATA - "how many critical findings?", "recent leaks", "scan stats".';
      } else {
        answer = 'Current posture: ' + (stats.total_findings || 0) + ' findings, ' +
          (stats.critical_count || 0) + ' critical, ' + (stats.high_count || 0) + ' high across ' +
          (stats.total_repos || 0) + ' repositories. I also know the platform inside out - ask about architecture, code, detection, integrations, config, or deployment.';
      }
      appendGsAIMessage(answer, 'bot');
    }).catch(function (err) {
      appendGsAIMessage('Request failed: ' + err.message, 'bot');
    });
  };

  function bindEvents() {
    // Login form
    var loginForm = byId('loginForm');
    if (loginForm) {
      loginForm.addEventListener('submit', function (e) {
        e.preventDefault();
        var token = byId('tokenInput').value.trim();
        if (!token) return;
        var form = e.target;
        var btn = form.querySelector('button[type="submit"]');
        btn.disabled = true;
        btn.innerHTML = '<span class="spinner"></span> Signing in...';
        apiPost('/api/auth/login', { token: token })
          .then(function (data) {
            State.token = token;
            localStorage.setItem('gitshield-token', token);
            localStorage.setItem('glm_token', token);
            validateToken(token);
          })
          .catch(function (err) {
            showToast(err.message || 'Sign in failed', 'error', 'Sign in failed');
            btn.disabled = false;
            btn.innerHTML = 'Sign in';
          });
      });
    }

    // Demo token buttons
    $$('[data-demo]').forEach(function (b) {
      b.addEventListener('click', function () {
        byId('tokenInput').value = b.getAttribute('data-demo');
        byId('loginForm').requestSubmit();
      });
    });

    // Sidebar toggle + overlay are wired via their inline onclick handlers
    // (window.toggleSidebar) - extra listeners here double-fired them
    // (open+close = net no-op), same pattern as the notification bell fix.

    // Theme toggle
    var themeToggle = byId('themeToggle');
    if (themeToggle) themeToggle.addEventListener('click', toggleTheme);

    // Logout
    var logoutBtn = byId('logoutBtn') || $$('.btn-logout')[0];
    if (logoutBtn) logoutBtn.addEventListener('click', logout);

    // Global search
    var globalSearch = byId('globalSearchInput');
    if (globalSearch) {
      globalSearch.addEventListener('keydown', function (e) {
        if (e.key === 'Enter') {
          // Handle search
        }
      });
      // Ctrl+K shortcut
      document.addEventListener('keydown', function (e) {
        if ((e.ctrlKey || e.metaKey) && e.key === 'k') {
          e.preventDefault();
          globalSearch.focus();
        }
      });
    }

    // Notification dropdown + user menu are wired via their inline onclick
    // handlers in the markup; the extra listeners that used to live here
    // double-fired them (open+close = net no-op) and were removed.

    // Modal close
    var modalClose = $$('.modal-close');
    modalClose.forEach(function(btn) { btn.addEventListener('click', closeModal); });
    var modalBackdrop = byId('modalBackdrop');
    if (modalBackdrop) modalBackdrop.addEventListener('click', function(e) { if (e.target === modalBackdrop) closeModal(); });

    // Sidebar navigation
    $$('.nav-item').forEach(function(item) {
      item.addEventListener('click', function(e) {
        e.preventDefault();
        var section = item.getAttribute('data-section');
        if (section) showSection(section, item);
      });
    });

    // Workspace links
    $$('.workspace-links a').forEach(function(link) {
      link.addEventListener('click', function(e) {
        e.preventDefault();
        var section = link.getAttribute('href').replace('/', '');
        showSection(section, link);
      });
    });

    // Keyboard shortcuts
    document.addEventListener('keydown', function(e) {
      if ((e.ctrlKey || e.metaKey) && e.key === 'k') {
        e.preventDefault();
        var search = byId('globalSearchInput');
        if (search) search.focus();
      }
      // Ctrl/Cmd+Shift+A toggles gsAI (documented in the User Guide - this
      // makes the documentation true)
      if ((e.ctrlKey || e.metaKey) && e.shiftKey && (e.key === 'A' || e.key === 'a')) {
        e.preventDefault();
        toggleGsAI();
      }
      if (e.key === 'Escape') {
        closeModal();
        var ai = byId('gsaiPanel');
        if (ai && !ai.classList.contains('hidden')) toggleGsAI();
      }
    });

    // gsAI toggle is wired via the inline onclick handlers in the HTML,
    // which call window.toggleGsAI(); avoid double-binding here.

    // gsAI input
    var gsaiInput = byId('gsaiInput');
    if (gsaiInput) {
      gsaiInput.addEventListener('keydown', function(e) {
        if (e.key === 'Enter' && !e.shiftKey) {
          e.preventDefault();
          sendGsAI();
        }
      });
    }
  }

  // ---------------------------------------------------------------------------
  // Anonymous Usage & Leak Tracking (2026-12-30)
  // REAL DATA ONLY: GitHub Traffic aggregates (GitHub never exposes
  // identities and nothing here invents them), canary hits recorded by
  // download-tracking, and the merged leak timeline. Empty states honest.
  // ---------------------------------------------------------------------------
  function trafficStatTile(label, value, sub) {
    return '<div style="flex:1;min-width:150px;border:1px solid rgba(128,128,128,.25);border-radius:10px;padding:12px 14px">'
      + '<div style="font-size:12px;opacity:.75">' + escapeHtml(label) + '</div>'
      + '<div style="font-size:26px;font-weight:700;line-height:1.2">' + escapeHtml(value) + '</div>'
      + (sub ? '<div style="font-size:11px;opacity:.6">' + escapeHtml(sub) + '</div>' : '')
      + '</div>';
  }

  function trafficListHtml(title, rows, key) {
    var h = '<div><h4 style="margin:0 0 6px;font-size:13px">' + escapeHtml(title) + '</h4>';
    if (!rows || !rows.length) {
      return h + '<div style="font-size:12px;opacity:.65">None captured yet — use “Fetch latest traffic”.</div></div>';
    }
    h += '<table class="data-table" style="font-size:12px"><tbody>';
    rows.slice(0, 8).forEach(function (r) {
      h += '<tr><td>' + escapeHtml(r[key] || '—') + '</td><td style="text-align:right">'
        + escapeHtml(r.count || 0) + '</td></tr>';
    });
    return h + '</tbody></table></div>';
  }

  function renderTrafficOverview(d) {
    var t = d.totals_14d || {};
    var c = d.counts || {};
    var statsEl = byId('trafficStats');
    if (statsEl) {
      statsEl.innerHTML =
        trafficStatTile('Clones — 14d', t.clones || 0, (t.clones_unique || 0) + ' unique actors')
        + trafficStatTile('Views — 14d', t.views || 0, (t.views_unique || 0) + ' unique actors')
        + trafficStatTile('Repos captured', d.snapshots || 0,
            d.last_captured ? ('last: ' + fmtDate(d.last_captured)) : 'never captured yet')
        + trafficStatTile('Fetch status', String(c.ok || 0) + ' ok',
            (c.error || 0) + ' error · ' + (c.skipped_no_token || 0) + ' no-token');
    }
    setText('trafficNote', d.note || '');
    var topEl = byId('trafficTop');
    if (topEl) {
      topEl.innerHTML = trafficListHtml('Top referrers', d.top_referrers, 'referrer')
        + trafficListHtml('Most-used content (paths)', d.top_paths, 'path');
    }
    var reposEl = byId('trafficRepos');
    if (reposEl) {
      if (!d.repos || !d.repos.length) {
        reposEl.innerHTML = '<div style="font-size:12px;opacity:.65">No snapshots yet — press “Fetch latest traffic” (analyst+) to pull real GitHub Traffic data for every inventoried repo.</div>';
      } else {
        var rows = d.repos.map(function (r) {
          function num(v) { return v == null ? '—' : String(v); }
          return '<tr><td>' + escapeHtml(r.repo) + '</td><td>' + escapeHtml(r.status) + '</td>'
            + '<td>' + escapeHtml(r.captured_day || '') + '</td>'
            + '<td style="text-align:right">' + escapeHtml(num(r.clones)) + '</td>'
            + '<td style="text-align:right">' + escapeHtml(num(r.clones_unique)) + '</td>'
            + '<td style="text-align:right">' + escapeHtml(num(r.views)) + '</td>'
            + '<td style="text-align:right">' + escapeHtml(num(r.views_unique)) + '</td>'
            + '<td style="font-size:11px;opacity:.7">' + escapeHtml(r.error || '') + '</td></tr>';
        }).join('');
        reposEl.innerHTML = '<div class="table-container"><table class="data-table"><thead><tr>'
          + '<th>Repo</th><th>Status</th><th>Snapshot day</th><th>Clones</th><th>Unique</th>'
          + '<th>Views</th><th>Unique</th><th>Error</th></tr></thead><tbody>' + rows
          + '</tbody></table></div>';
      }
    }
  }

  function renderTrafficCanary(d) {
    var el = byId('trafficCanary');
    if (!el) return;
    if (!d || !d.hits || !d.hits.length) {
      el.innerHTML = '<div style="font-size:12px;opacity:.65">'
        + escapeHtml((d && d.note) || 'No canary hits recorded.') + '</div>';
      return;
    }
    var rows = d.hits.map(function (h) {
      return '<tr><td>' + escapeHtml(fmtDate(h.timestamp)) + '</td>'
        + '<td>' + escapeHtml(h.config) + '</td>'
        + '<td>' + escapeHtml(h.ip || '—') + '</td>'
        + '<td style="font-size:11px">' + escapeHtml(h.user_agent || '—') + '</td>'
        + '<td style="font-size:11px;opacity:.7">' + escapeHtml(h.referrer || '') + '</td></tr>';
    }).join('');
    el.innerHTML = '<div class="table-container"><table class="data-table"><thead><tr>'
      + '<th>When</th><th>Canary</th><th>IP</th><th>User agent</th><th>Referrer</th>'
      + '</tr></thead><tbody>' + rows + '</tbody></table></div>';
  }

  function renderTrafficTimeline(d) {
    var el = byId('trafficTimeline');
    if (!el) return;
    var items = (d && d.items) || [];
    if (!items.length) {
      el.innerHTML = '<div style="font-size:12px;opacity:.65">No leak signals yet — findings, dark-web alerts and DRP alerts appear here as real events occur.</div>';
      return;
    }
    var rows = items.map(function (it) {
      var kind = it.kind === 'finding' ? 'FINDING' : it.kind === 'dark_web' ? 'DARK WEB' : 'DRP';
      return '<tr><td>' + escapeHtml(fmtDate(it.ts)) + '</td><td>' + escapeHtml(kind) + '</td>'
        + '<td>' + escapeHtml(it.severity || '—') + '</td>'
        + '<td style="font-size:12px">' + escapeHtml(it.title) + '</td></tr>';
    }).join('');
    el.innerHTML = '<div class="table-container"><table class="data-table"><thead><tr>'
      + '<th>When</th><th>Source</th><th>Severity</th><th>Event</th>'
      + '</tr></thead><tbody>' + rows + '</tbody></table></div>';
  }

  function loadTraffic() {
    apiGet('/api/traffic/overview')
      .then(renderTrafficOverview)
      .catch(function (e) {
        var el = byId('trafficStats');
        if (el) el.innerHTML = '<div style="font-size:12px">Could not load usage overview: '
          + escapeHtml((e && e.message) || e) + '</div>';
      });
    apiGet('/api/traffic/leak-timeline?limit=30')
      .then(renderTrafficTimeline)
      .catch(function (e) {
        var el = byId('trafficTimeline');
        if (el) el.textContent = 'Timeline unavailable: ' + ((e && e.message) || e);
      });
    apiGet('/api/traffic/canary-hits?limit=20')
      .then(renderTrafficCanary)
      .catch(function (e) {
        var el = byId('trafficCanary');
        if (el) el.textContent = (e && e.status === 403)
          ? 'Canary hits require the analyst role or above.'
          : 'Canary hits unavailable: ' + ((e && e.message) || e);
      });
  }

  function refreshTraffic() {
    var btn = byId('trafficFetchBtn');
    var banner = byId('trafficBanner');
    if (btn) { btn.disabled = true; btn.textContent = 'Fetching from GitHub…'; }
    function done(msg, ok) {
      if (btn) { btn.disabled = false; btn.textContent = 'Fetch latest traffic'; }
      if (banner) {
        banner.innerHTML = '<div class="card" style="border-left:3px solid '
          + (ok ? '#3dc884' : '#ff5c5c') + ';margin:0 0 12px"><div class="card-body" '
          + 'style="padding:10px 14px;font-size:13px">' + escapeHtml(msg) + '</div></div>';
      }
    }
    apiPost('/api/traffic/refresh', {})
      .then(function (d) {
        var msg = 'Traffic fetch complete: ' + (d.ok || 0) + ' ok, ' + (d.error || 0)
          + ' error, ' + (d.skipped_no_token || 0) + ' skipped (no token), of '
          + (d.repos || 0) + ' repos.' + (d.note ? ' ' + d.note : '');
        var firstErr = (d.items || []).filter(function (i) { return i.status === 'error'; })[0];
        if (firstErr) msg += ' First error: ' + firstErr.repo + ' — ' + firstErr.error;
        done(msg, (d.error || 0) === 0);
        loadTraffic();
      })
      .catch(function (e) {
        done((e && e.status === 403)
          ? 'Fetching traffic requires the analyst role or above.'
          : 'Refresh failed: ' + ((e && e.message) || e), false);
      });
  }

  window.loadTraffic = loadTraffic;
  window.refreshTraffic = refreshTraffic;

  // Initialize on DOM ready
  registerActions();
  document.addEventListener('DOMContentLoaded', init);
})();