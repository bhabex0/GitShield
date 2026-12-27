/* GitShield enhanced dashboard - single clean implementation.
 * Vanilla ES2019 + fetch. Chart.js is optional (graceful fallback when offline).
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
    notifications: []
  };

  var ROLE_LEVEL = { viewer: 0, api: 0, analyst: 1, admin: 2, super_admin: 3 };

  // Sections that map to a feature the Super Admin can grant or deny.
  var SECTION_FEATURES = {
    dashboard: 'dashboard.view',
    findings: 'findings.view',
    scans: 'scans.view',
    history: 'scans.view',
    sprintops: 'scans.view',
    activity: 'audit.view',
    audit: 'audit.view',
    users: 'users.view',
    offboarded: 'users.view',
    settings: 'settings.view',
    compliance: 'compliance.view',
    pdfcoverage: 'compliance.view',
    remediation: 'remediation.view',
    airemediation: 'remediation.view',
    enterprise: 'enterprise.view',
    rules: 'policy.view',
    policies: 'policy.view',
    graph: 'attackpaths.view',
    coverage: 'findings.view'
  };

  // Sections that are always visible to every role (viewer, analyst, admin, super_admin).
  // Super Admin cannot hide these from any authenticated user.
  var ALWAYS_VISIBLE_SECTIONS = {
    dashboard: true,
    findings: true,
    scans: true,
    history: true,
    monitor: true,
    darkweb: true,
    'advanced-darkweb': true,
    rules: true,
    graph: true,
  };

  // Sections that belong to the Super Admin only (platform settings).
  var ADMIN_ONLY_SECTIONS = {
    settings: true
  };

  var WORKSPACE = (function () {
    var p = String(window.location.pathname || '/').toLowerCase();
    if (p.indexOf('/analyst-dashboard') === 0) return 'analyst';
    if (p.indexOf('/viewer-dashboard') === 0) return 'viewer';
    if (p.indexOf('/super-admin-dashboard') === 0) return 'admin';
    if (p.indexOf('/irm-dashboard') === 0) return 'irm';
    return 'irm';
  }

)();

  function workspaceHome() {
    if (WORKSPACE === 'analyst') return '/Analyst-dashboard';
    if (WORKSPACE === 'viewer') return '/viewer-dashboard';
    if (WORKSPACE === 'admin') return '/super-admin-dashboard';
    return '/IRM-dashboard';
  }

  function loginUrl() {
    var next = encodeURIComponent(window.location.pathname + window.location.search + window.location.hash);
    return '/login?next=' + next;
  }

  function roleDefaultSection(role) {
    var r = String(role || 'viewer').toLowerCase();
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
    // workspace links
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
    findings: ['Findings', 'Search, filter, and triage data leakage findings'],
    darkweb: ['Dark Web', 'Approved threat-intel provider matches'],
    activity: ['User Activity', 'Monitor approved users public GitHub activity and OSINT pivots'],
    history: ['Git History', 'Scan approved public repository history for removed secrets'],
    suppression: ['Alert Suppression', 'Dedup, severity gating, rate limits, circuit breakers'],
    rotation: ['Credential Rotation', 'Rotation cases with severity-derived SLA due dates'],
    audit: ['Audit Log', 'System audit trail and analyst actions'],
    scans: ['Scan History', 'Historical scan runs and results'],
    incidents: ['Incident Campaigns', 'Track coordinated response campaigns'],
    sla: ['SLA & On-call', 'MTTD/MTTR tracking and on-call escalation'],
    remediation: ['Remediation', 'Automated remediation workflows'],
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
    enterprise: ['Enterprise Suite', 'ASPM, compliance, supply chain, LLM security, attack paths'],
    dspm: ['DSPM Discovery', 'Discover and classify sensitive data assets with compliance tags'],
    graph: ['Security Graph & CIEM/KSPM', 'Data lineage, impact radius, attack paths, CIEM and KSPM analysis'],
    vector: ['Vector Search', 'Index findings and documents for lexical/semantic search'],
    ueba: ['UEBA Streaming', 'User behavior baselines, anomaly detection and streaming alerts'],
    ebpf: ['eBPF Runtime Sensors', 'Honest sensor availability with labelled simulation events'],
    policies: ['Policy Authoring', 'Natural-language policy authoring and Rego evaluation'],
    airemediation: ['AI Remediation Planning', 'Advisory remediation plans for human review'],
    platform: ['Platform & API', 'GitHub App, PagerDuty, GraphQL status and enterprise scan tracking'],
    sprintops: ['Enterprise Sprint Scans & Automation', 'Sprint 1-3 runners, OPA/ArgoCD, report scheduling, FIPS, tenants, enrichment, HA/DR'],
    futuretech: ['Future-Tech Security', 'Shadow data, model theft, insider risk, egress DLP, ABAC, quantum readiness, TEE, data mesh, code review, secrets lifecycle, multi-cloud flows'],
    users: ['Monitored Users', 'Approved employee public GitHub accounts'],
    offboarded: ['Offboarded Users', 'Previously monitored users who have been offboarded'],
    settings: ['Settings', 'Alerting, detection, and integration configuration'],
    compliance: ['Compliance', 'Generate compliance reports and evidence packages'],
    pdfcoverage: ['Feature Cross-Check', 'PDF-mentioned features vs implementation evidence']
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
  // Toasts & modals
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

  function openModal(title, bodyHtml, footerHtml) {
    setText('modalTitle', title || '');
    setHtml('modalBody', bodyHtml || '');
    setHtml('modalFooter', footerHtml || '<button class="btn btn-secondary" onclick="closeModal()">Close</button>');
    var backdrop = byId('modalBackdrop');
    if (backdrop) backdrop.classList.add('open');
  }

  function closeModal() {
    var backdrop = byId('modalBackdrop');
    if (backdrop) backdrop.classList.remove('open');
  }

  function openDetailModal(title, bodyHtml, footerHtml) {
    setText('detailModalTitle', title || '');
    setHtml('detailModalBody', bodyHtml || '');
    setHtml('detailModalFooter', footerHtml || '<button class="btn btn-secondary" onclick="closeDetailModal()">Close</button>');
    var backdrop = byId('detailModalBackdrop');
    if (backdrop) backdrop.classList.add('open');
  }

  function closeDetailModal() {
    var backdrop = byId('detailModalBackdrop');
    if (backdrop) backdrop.classList.remove('open');
  }

  // ---------------------------------------------------------------------------
  // API wrapper
  // ---------------------------------------------------------------------------
  function authHeaders() {
    var headers = { 'Content-Type': 'application/json' };
    if (State.token) headers['Authorization'] = 'Bearer ' + State.token;
    return headers;
  }

  async function apiRequest(endpoint, options) {
    options = options || {};
    var headers = Object.assign({}, authHeaders(), options.headers || {});
    if (options.body && typeof options.body !== 'string') {
      options.body = JSON.stringify(options.body);
    }
    var response;
    try {
      response = await fetch(endpoint, {
        method: options.method || 'GET',
        headers: headers,
        body: options.body
      });
    } catch (networkErr) {
      var netError = new Error('Network error: ' + networkErr.message);
      netError.status = 0;
      throw netError;
    }
    if (response.status === 401) {
      if (State.token) {
        clearSession();
        showAuthScreen();
        showToast('Session expired or token rejected. Please sign in again.', 'warning', 'Unauthorized');
      }
      var err401 = new Error('Unauthorized');
      err401.status = 401;
      throw err401;
    }
    var text = await response.text();
    var data = null;
    if (text) {
      try { data = JSON.parse(text); } catch (parseErr) { data = text; }
    }
    if (!response.ok) {
      var detail = data && data.detail ? data.detail : (typeof data === 'string' ? data : 'Request failed');
      if (Array.isArray(detail)) {
        detail = detail.map(function (d) { return d.msg || JSON.stringify(d); }).join('; ');
      }
      var err = new Error(detail || ('HTTP ' + response.status));
      err.status = response.status;
      err.data = data;
      throw err;
    }
    return data;
  }

  function apiGet(endpoint) { return apiRequest(endpoint, { method: 'GET' }); }
  function apiPost(endpoint, body) { return apiRequest(endpoint, { method: 'POST', body: body === undefined ? {} : body }); }
  function apiPatch(endpoint, body) { return apiRequest(endpoint, { method: 'PATCH', body: body === undefined ? {} : body }); }
  function apiDelete(endpoint) { return apiRequest(endpoint, { method: 'DELETE' }); }

  async function apiBlob(endpoint) {
    var response = await fetch(endpoint, { method: 'GET', headers: { 'Authorization': 'Bearer ' + (State.token || '') } });
    if (!response.ok) throw new Error('Download failed (HTTP ' + response.status + ')');
    return await response.blob();
  }

  function triggerBrowserDownload(blob, filename) {
    var url = URL.createObjectURL(blob);
    var a = document.createElement('a');
    a.href = url;
    a.download = filename || 'download.json';
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
  }

  // ---------------------------------------------------------------------------
  // Auth & session
  // ---------------------------------------------------------------------------
  function clearSession() {
    State.token = null;
    State.user = null;
    State.role = 'viewer';
    localStorage.removeItem(TOKEN_KEY);
    localStorage.removeItem('glm_token');
    localStorage.removeItem('gitshield-demo');
  }

  function showAuthScreen() {
    var auth = byId('authScreen');
    var app = byId('app');
    if (auth) auth.classList.remove('hidden');
    if (app) app.classList.add('hidden');
    var overlay = byId('sidebarOverlay');
    if (overlay) overlay.classList.remove('open');
    var sidebar = byId('sidebar');
    if (sidebar) sidebar.classList.remove('open');
  }

  function applyUserToChrome(user) {
    var displayName = user.name || user.full_name || user.username || 'User';
    var role = String(user.role || 'viewer').toLowerCase();
    var initials = displayName.split(/\s+/).map(function (w) { return w.charAt(0); }).join('').slice(0, 3).toUpperCase() || 'USR';
    setText('userName', displayName);
    setText('ddUserName', displayName);
    setText('ddUserEmail', user.email || '');
    setText('ddUserRole', role);
    setText('sidebarUser', displayName + ' (' + role + ')');
    setText('userAvatar', initials);
    var avatar = byId('userAvatar');
    if (avatar) avatar.textContent = initials;
    State.features = (user && user.features && typeof user.features === 'object') ? user.features : {};
    applyRoleGating();
    applyFeatureGating();
  }

  // Feature grants decided in the Super Admin control plane. The API stays
  // fail-closed; this only hides what the account is not allowed to use.
  function applyFeatureGating() {
    var features = State.features || {};
    var canAdmin = hasRole('admin');
    $$('.nav-item[data-section]').forEach(function (item) {
      var section = item.getAttribute('data-section');
      var adminOnly = ADMIN_ONLY_SECTIONS[section] === true && !canAdmin;
      // Always-visible sections are never feature-gated.
      if (ALWAYS_VISIBLE_SECTIONS[section] === true) {
        item.style.display = '';
        item.removeAttribute('aria-hidden');
        return;
      }
      var key = SECTION_FEATURES[section];
      if (!key && !adminOnly) return;
      if (adminOnly || features[key] === false) {
        item.style.display = 'none';
        item.setAttribute('aria-hidden', 'true');
      } else {
        item.style.display = '';
        item.removeAttribute('aria-hidden');
      }
    });
    // If the open section is not allowed, fall back to the overview.
    var currentKey = SECTION_FEATURES[State.currentSection];
    var currentAdminOnly = ADMIN_ONLY_SECTIONS[State.currentSection] === true && !canAdmin;
    if (!ALWAYS_VISIBLE_SECTIONS[State.currentSection] && (currentAdminOnly || (currentKey && features[currentKey] === false))) {
      var fallback = document.querySelector('.nav-item[data-section="dashboard"]');
      if (fallback && fallback.style.display !== 'none') {
        showSection('dashboard', fallback);
      }
    }
  }

  function applyRoleGating() {
    var canAnalyst = hasRole('analyst');
    var canAdmin = hasRole('admin');
    // Platform settings and the Super Admin control plane belong to the
    // Super Admin only - non-admins do not get the entries at all.
    var adminLink = byId('navSuperAdmin');
    if (adminLink) {
      adminLink.style.display = canAdmin ? '' : 'none';
      if (canAdmin) adminLink.removeAttribute('aria-hidden');
      else adminLink.setAttribute('aria-hidden', 'true');
    }
    if (!canAdmin && State.currentSection === 'settings') {
      var fallback = document.querySelector('.nav-item[data-section="dashboard"]');
      if (fallback) showSection('dashboard', fallback);
    }    $$('[data-requires-role]').forEach(function (el) {
      var need = el.getAttribute('data-requires-role');
      el.disabled = !hasRole(need);
      el.style.opacity = hasRole(need) ? '' : '0.55';
    });
    // Disable obvious mutating controls for read-only viewers (still visible, with tooltip).
    $$('button[onclick]').forEach(function (btn) {
      var handler = btn.getAttribute('onclick') || '';
      var analystOnly = /(triggerScan|addMonitoredUser|importMonitoredUsersCsv|saveSettings|importDarkWebIndicators|runPushProtectionScan|runCloudScan|runSprint1Scan|runSprint2Scan|runSprint2Changes|runSprint3Scan|runSprint2Policy|runArgoSync|fipsHash|fipsEncrypt|fipsDecrypt|enrichAlertSubmit|updateThreatFeeds|addAllowlistEntry|deleteAllowlistEntry|addScanSchedule|ftShadowScan|ftModelTheft|ftInsiderRisk|ftEgressScan|ftQuantumScan|ftConfidentialAssess|ftDataMeshValidate|ftCodeReview|ftSecretsPlan)\(/.test(handler);
      var adminOnly = /(registerUser|offboardUser|enableFips|enterpriseHaBackup|enterpriseHaFailover|runEnterpriseScan|scheduleSprint2Report|deleteSprint2Report|scheduleHaBackup|syncHaReplication|createTenant|generateTenantKey|addThreatFeed|ftAbacAddPolicy|ftAbacDeletePolicy|ftSecretsRotate)\(/.test(handler);
      if (analystOnly && !canAnalyst) {
        btn.disabled = true;
        btn.title = 'Requires analyst or admin role';
      }
      if (adminOnly && !canAdmin) {
        btn.disabled = true;
        btn.title = 'Requires admin role';
      }
    });
  }

  function showApp() {
    var auth = byId('authScreen');
    var app = byId('app');
    if (auth) auth.classList.add('hidden');
    if (app) app.classList.remove('hidden');
    applyUserToChrome(State.user || {});
    loadDashboardData();
    loadNotifications();
  }

  async function validateStoredToken(token) {
    State.token = token;
    var me = await apiGet('/api/auth/me');
    State.user = me;
    State.role = String(me.role || 'viewer').toLowerCase();
    State.features = (me && me.features && typeof me.features === 'object') ? me.features : {};
    return me;
  }

  async function loginWithToken(token) {
    var raw = String(token || '').trim();
    if (!raw) {
      showToast('Enter a bearer token to sign in.', 'warning', 'Token required');
      return;
    }
    var result;
    try {
      result = await apiPost('/api/auth/login', { token: raw });
    } catch (err) {
      showToast(apiErrorText(err), 'error', 'Sign-in failed');
      return;
    }
    State.token = raw;
    try {
      var me = await validateStoredToken(raw);
      localStorage.setItem(TOKEN_KEY, raw);
      // Shared token key lets the embedded /monitor dashboard reuse this session.
      localStorage.setItem('glm_token', raw);
      localStorage.removeItem('gitshield-demo');
      var authErr = byId('authError') || byId('loginError');
      if (authErr) authErr.textContent = '';
      showApp();
      showToast('Signed in as ' + (me.name || me.username || me.id || 'user') + ' (' + State.role + ')', 'success', 'Welcome');
    } catch (err) {
      clearSession();
      showToast(apiErrorText(err), 'error', 'Sign-in failed');
    }
  }

  function fillDemoToken(token) {
    var input = byId('tokenInput');
    if (input) {
      input.value = token;
      input.dispatchEvent(new Event('input', { bubbles: true }));
    }
  }

  function switchAuthTab() {
    // Signup removed: Super Admin manages accounts.
    var tokenTab = byId('tokenTab');
    var loginForm = byId('loginForm');
    if (tokenTab) { tokenTab.classList.add('active'); tokenTab.setAttribute('aria-selected', 'true'); }
    if (loginForm) loginForm.style.display = 'block';
  }

  async function logout() {
    try {
      if (State.token) await apiPost('/api/auth/logout', {});
    } catch (e) { /* stateless logout; ignore */ }
    localStorage.removeItem('gitshield-demo');
    clearSession();
    window.location.replace('/login');
  }

  // ---------------------------------------------------------------------------
  // Sidebar, theme, notifications, user menu, command palette
  // ---------------------------------------------------------------------------
  function toggleSidebar() {
    var sidebar = byId('sidebar');
    var overlay = byId('sidebarOverlay');
    if (!sidebar) return;
    var open = sidebar.classList.toggle('open');
    // hidden-based CSS contract (matches :not(.hidden){display:block}) -
    // the old 'open' toggle left the blur veil permanently visible
    if (overlay) overlay.classList.toggle('hidden', !open);
    var toggles = $$('.sidebar-toggle');
    toggles.forEach(function (t) { t.setAttribute('aria-expanded', open ? 'true' : 'false'); });
  }

  function toggleTheme() {
    var next = document.documentElement.getAttribute('data-theme') === 'light' ? 'dark' : 'light';
    document.documentElement.setAttribute('data-theme', next);
    localStorage.setItem(THEME_KEY, next);
    showToast('Theme switched to ' + next, 'info', '', 2000);
  }

  function loadTheme() {
    var saved = localStorage.getItem(THEME_KEY);
    if (saved === 'light' || saved === 'dark') document.documentElement.setAttribute('data-theme', saved);
  }

  function setThemePreference(theme) {
    var value = String(theme || 'dark').toLowerCase() === 'light' ? 'light' : 'dark';
    document.documentElement.setAttribute('data-theme', value);
    try { localStorage.setItem(THEME_KEY, value); } catch (e) {}
    showToast('Theme set to ' + value, 'info', '', 1800);
  }

  function showSettingsTab(tab, el) {
    var name = String(tab || 'general');
    $$('[data-settings-tab]').forEach(function (btn) {
      var active = btn.getAttribute('data-settings-tab') === name;
      btn.classList.toggle('active', active);
      btn.setAttribute('aria-selected', active ? 'true' : 'false');
    });
    $$('[data-settings-pane]').forEach(function (pane) {
      pane.classList.toggle('hidden', pane.getAttribute('data-settings-pane') !== name);
    });
    if (el && el.focus) { try { el.focus(); } catch (e) {} }
  }

  function sectionFromHash() {
    var h = String(window.location.hash || '');
    if (h.indexOf('#section-') !== 0) return '';
    var id = h.slice('#section-'.length);
    return id && byId('section-' + id) ? id : '';
  }

  function toggleNotifications(force) {
    var panel = byId('notificationPanel');
    if (!panel) return;
    var shouldOpen = force !== undefined ? force : !panel.classList.contains('open');
    panel.classList.toggle('open', shouldOpen);
    var btn = $('.notification-button');
    if (btn) btn.setAttribute('aria-expanded', shouldOpen ? 'true' : 'false');
    if (shouldOpen) loadNotifications();
  }

  function toggleUserMenu(force) {
    var dropdown = byId('userDropdown');
    if (!dropdown) return;
    var shouldOpen = force !== undefined ? force : !dropdown.classList.contains('open');
    $$('.dropdown-menu.open').forEach(function (d) { d.classList.remove('open'); });
    if (shouldOpen) dropdown.classList.add('open');
  }

  function clearAllNotifications() {
    State.notifications = [];
    renderNotifications();
    showToast('All notifications cleared from this view.', 'info');
  }

  function renderNotifications() {
    var list = byId('notificationList');
    if (!list) return;
    // WCAG 2.5.3 Label in Name: the badge shows the count as visible text, so
    // the accessible name has to contain it.
    var bell = document.querySelector('.notification-button');
    if (!State.notifications.length) {
      list.innerHTML = '<div class="empty-state"><span class="empty-icon">&#128276;</span>' +
        '<p class="empty-title">No notifications</p><p class="empty-subtitle">Recent audit events appear here</p></div>';
      setText('notificationCount', '0');
      if (bell) bell.setAttribute('aria-label', 'Notifications (0)');
      return;
    }
    setText('notificationCount', String(State.notifications.length));
    if (bell) bell.setAttribute('aria-label', 'Notifications (' + State.notifications.length + ')');
    list.innerHTML = State.notifications.map(function (n) {
      return '<div class="notification-item">' +
        '<div class="notification-title">' + escapeHtml(n.event_type || 'Notification') + '</div>' +
        '<div class="notification-message">' + escapeHtml(n.actor || 'system') + ' &middot; ' +
        escapeHtml(n.entity_type || '') + ' ' + escapeHtml(n.entity_id || '') +
        (n.details_json ? '<br><code style="font-size:11px">' + escapeHtml(shortId(n.details_json, 120)) + '</code>' : '') + '</div>' +
        '<div class="notification-time">' + fmtDate(n.event_time) + '</div>' +
        '</div>';
    }).join('');
  }

  async function loadNotifications() {
    try {
      var data = await apiGet('/api/notifications/recent?limit=20');
      State.notifications = (data && data.items) || [];
      renderNotifications();
    } catch (e) {
      renderNotifications();
    }
  }

  // Command palette
  var COMMANDS = [
    { label: 'Dashboard', section: 'dashboard' },
    { label: 'Findings', section: 'findings' },
    { label: 'Dark Web', section: 'darkweb' },
    { label: 'User Activity & OSINT', section: 'activity' },
    { label: 'Git History', section: 'history' },
    { label: 'Alert Suppression', section: 'suppression' },
    { label: 'Credential Rotation', section: 'rotation' },
    { label: 'Audit Log', section: 'audit' },
    { label: 'Scan History', section: 'scans' },
    { label: 'Incident Campaigns', section: 'incidents' },
    { label: 'SLA & On-call', section: 'sla' },
    { label: 'Remediation', section: 'remediation' },
    { label: 'Integrations', section: 'integrations' },
    { label: 'Detection Rules', section: 'rules' },
    { label: 'NHI Governance', section: 'nhi' },
    { label: 'Post-Incident Reviews', section: 'postincident' },
    { label: 'Evidence & SBOM', section: 'evidence' },
    { label: 'Coverage & Gaps', section: 'coverage' },
    { label: 'Observability', section: 'observability' },
    { label: 'Push Protection', section: 'pushprotection' },
    { label: 'Mobile & Extension', section: 'clients' },
    { label: 'CI/CD / API / SOC', section: 'devops' },
    { label: 'Enterprise Suite', section: 'enterprise' },
    { label: 'DSPM Discovery', section: 'dspm' },
    { label: 'Security Graph & CIEM/KSPM', section: 'graph' },
    { label: 'Vector Search', section: 'vector' },
    { label: 'UEBA Streaming', section: 'ueba' },
    { label: 'eBPF Sensors', section: 'ebpf' },
    { label: 'Policy Authoring', section: 'policies' },
    { label: 'AI Remediation Planning', section: 'airemediation' },
    { label: 'Platform & API', section: 'platform' },
    { label: 'Enterprise Sprint Scans & Automation', section: 'sprintops' },
    { label: 'Future-Tech Security', section: 'futuretech' },
    { label: 'Monitored Users', section: 'users' },
    { label: 'Offboarded Users', section: 'offboarded' },
    { label: 'Settings', section: 'settings' },
    { label: 'Compliance', section: 'compliance' },
    { label: 'Feature Cross-Check', section: 'pdfcoverage' },
    { label: 'Refresh current section', action: function () { loadSection(State.currentSection); } },
    { label: 'Sign out', action: logout }
  ];

  function openCommandPalette() {
    var backdrop = byId('commandPaletteBackdrop');
    if (!backdrop) return;
    backdrop.classList.add('open');
    var input = byId('commandInput');
    if (input) { input.value = ''; input.focus(); }
    renderCommands('');
  }

  function closeCommandPalette() {
    var backdrop = byId('commandPaletteBackdrop');
    if (backdrop) backdrop.classList.remove('open');
  }

  function renderCommands(query) {
    var container = byId('commandResults');
    if (!container) return;
    var q = String(query || '').toLowerCase().trim();
    var items = COMMANDS.filter(function (c) { return !q || c.label.toLowerCase().indexOf(q) >= 0; });
    if (!items.length) {
      container.innerHTML = '<div class="empty-state"><p class="empty-title">No matching commands</p></div>';
      return;
    }
    container.innerHTML = items.slice(0, 14).map(function (c, idx) {
      return '<button class="command-item" data-idx="' + idx + '">' +
        '<span>' + escapeHtml(c.label) + '</span><kbd>' + (c.section ? 'Go' : 'Run') + '</kbd></button>';
    }).join('');
    $$('.command-item', container).forEach(function (btn) {
      btn.addEventListener('click', function () {
        var c = items[Number(btn.getAttribute('data-idx'))];
        closeCommandPalette();
        if (!c) return;
        if (c.section) showSection(c.section);
        else if (typeof c.action === 'function') c.action();
      });
    });
  }


  // ---------------------------------------------------------------------------
  // Dashboard
  // ---------------------------------------------------------------------------
  function destroyChart(name) {
    if (State.charts[name]) {
      try { State.charts[name].destroy(); } catch (e) { /* ignore */ }
      delete State.charts[name];
    }
  }

  function renderDonut(canvasId, legendId, valueId, labels, values, colors, total) {
    setText(valueId, String(total));
    var legend = byId(legendId);
    if (legend) {
      legend.innerHTML = labels.map(function (label, i) {
        return '<div class="legend-item"><span class="legend-dot" style="background:' + colors[i % colors.length] + '"></span>' +
          '<span class="legend-label">' + escapeHtml(label) + '</span>' +
          '<span class="legend-value">' + escapeHtml(values[i]) + '</span></div>';
      }).join('') || '<div class="legend-item"><span class="legend-label">No data</span></div>';
    }
    var canvas = byId(canvasId);
    if (!canvas || !window.Chart) return;
    destroyChart(canvasId);
    State.charts[canvasId] = new window.Chart(canvas.getContext('2d'), {
      type: 'doughnut',
      data: { labels: labels, datasets: [{ data: values, backgroundColor: colors, borderWidth: 0 }] },
      options: {
        responsive: true, maintainAspectRatio: true, cutout: '68%',
        plugins: { legend: { display: false }, tooltip: { enabled: true } }
      }
    });
  }

  function renderSeverityChart(bySeverity) {
    bySeverity = bySeverity || {};
    var labels = ['Critical', 'High', 'Medium', 'Low'];
    var keys = ['critical', 'high', 'medium', 'low'];
    var values = keys.map(function (k) { return Number(bySeverity[k] || 0); });
    var total = values.reduce(function (a, b) { return a + b; }, 0);
    var colors = ['#ef4444', '#f59e0b', '#eab308', '#22c55e'];
    renderDonut('chartSevRing', 'chartSevLegend', 'chartSevValue', labels, values, colors, total);
  }

  function renderCategoryChart(byCategory) {
    byCategory = byCategory || {};
    var entries = Object.keys(byCategory).map(function (k) { return [k, Number(byCategory[k] || 0)]; });
    entries.sort(function (a, b) { return b[1] - a[1]; });
    entries = entries.slice(0, 6);
    var labels = entries.map(function (e) { return e[0]; });
    var values = entries.map(function (e) { return e[1]; });
    var total = values.reduce(function (a, b) { return a + b; }, 0);
    var colors = ['#06b6d4', '#8b5cf6', '#f59e0b', '#ef4444', '#22c55e', '#3b82f6'];
    renderDonut('chartCatRing', 'chartCatLegend', 'chartCatValue', labels, values, colors, total);
  }

  async function renderVolumeChart() {
    var canvas = byId('chartVolume');
    if (!canvas) return;
    var rangeHours = State.chartRange === '24h' ? 24 : (State.chartRange === '7d' ? 24 * 7 : 24 * 30);
    var bins = State.chartRange === '24h' ? 24 : (State.chartRange === '7d' ? 28 : 30);
    var labels = [];
    var values = [];
    var now = new Date();
    var binMs = (rangeHours * 3600 * 1000) / bins;
    for (var i = 0; i < bins; i++) values.push(0);
    for (var j = 0; j < bins; j++) {
      var d = new Date(now.getTime() - (bins - 1 - j) * binMs);
      labels.push(State.chartRange === '24h' ? (d.getHours() + ':00') : (d.getMonth() + 1) + '/' + d.getDate());
    }
    try {
      var audit = await apiGet('/api/audit?limit=500');
      var startMs = now.getTime() - rangeHours * 3600 * 1000;
      (audit.items || []).forEach(function (ev) {
        var t = new Date(String(ev.event_time || '').replace(' ', 'T')).getTime();
        if (isNaN(t) || t < startMs) return;
        var idx = Math.min(bins - 1, Math.floor((t - startMs) / binMs));
        if (idx >= 0) values[idx] += 1;
      });
    } catch (e) { /* keep zero chart */ }
    if (!window.Chart) return;
    destroyChart('chartVolume');
    State.charts['chartVolume'] = new window.Chart(canvas.getContext('2d'), {
      type: 'line',
      data: {
        labels: labels,
        datasets: [{
          label: 'Audit events', data: values,
          borderColor: '#22d3ee', backgroundColor: 'rgba(34, 211, 238, 0.12)',
          borderWidth: 2, fill: true, tension: 0.35, pointRadius: 0, pointHoverRadius: 4
        }]
      },
      options: {
        responsive: true, maintainAspectRatio: false,
        plugins: { legend: { display: false } },
        scales: {
          x: { grid: { display: false }, ticks: { maxTicksLimit: 12 } },
          y: { beginAtZero: true, ticks: { precision: 0 } }
        }
      }
    });
  }

  function setChartRange(btn, range) {
    State.chartRange = range || '24h';
    if (btn && btn.parentElement) {
      $$('.btn', btn.parentElement).forEach(function (b) { b.classList.remove('active'); });
      btn.classList.add('active');
    }
    renderVolumeChart();
  }

  function findingRowCells(f, includeAction) {
    return '<td>' + sevBadge(f.severity) + '</td>' +
      '<td><span style="color:' + riskColor(f.risk_score) + ';font-weight:700">' + escapeHtml(f.risk_score || 0) + '</span></td>' +
      '<td>' + escapeHtml(f.company_user_id || '-') + '</td>' +
      '<td>' + escapeHtml(f.github_username || '-') + '</td>' +
      '<td>' + escapeHtml(f.repo_full_name || '-') + '</td>' +
      '<td title="' + escapeHtml(f.file_path || '') + '">' + escapeHtml(shortId(f.file_path || '-', 28)) + '</td>' +
      '<td>' + escapeHtml(f.rule_name || f.rule_id || '-') + '</td>' +
      '<td>' + statusBadge(f.status) + '</td>' +
      '<td>' + fmtDate(f.first_seen_at || f.created_at) + '</td>' +
      (includeAction ? '<td><button class="btn btn-secondary btn-sm" onclick="openFindingDetail(' + Number(f.id) + ')">View</button></td>' : '');
  }

  async function loadDashboardData() {
    if (!State.token) return;
    try {
      var results = await Promise.all([
        apiGet('/api/stats/summary'),
        apiGet('/api/findings/stats').catch(function () { return null; }),
        apiGet('/api/dark-web/alerts').catch(function () { return { items: [] }; }),
        apiGet('/api/features').catch(function () { return {}; }),
        apiGet('/api/enterprise/status').catch(function () { return {}; }),
        apiGet('/api/enterprise/scans?limit=5').catch(function () { return {}; })
      ]);
      renderFeatureMatrix(results[3] || {}, results[4] || {}, results[5] || {});
      var summary = results[0] || {};
      var stats = results[1] || {};
      var dw = results[2] || {};
      var sev = summary.by_severity || stats.by_severity || {};
      var total = summary.total_findings || stats.total_findings || 0;
      setText('metricFindings', total);
      setText('metricCritical', sev.critical || 0);
      setText('metricHigh', sev.high || 0);
      setText('metricMedium', sev.medium || 0);
      setText('metricDW', dw.total !== undefined ? dw.total : (dw.items || []).length);
      var avgRisk = stats.avg_risk_score;
      if (avgRisk === undefined || avgRisk === null) {
        var recent = summary.recent_findings || [];
        avgRisk = recent.length ? (recent.reduce(function (s, f) { return s + (Number(f.risk_score) || 0); }, 0) / recent.length).toFixed(1) : '0.0';
      }
      setText('metricAvgRisk', Number(avgRisk).toFixed ? Number(avgRisk).toFixed(1) : avgRisk);
      setText('navBadgeDashboard', total);
      setText('navBadgeFindings', stats.open_findings !== undefined ? stats.open_findings : total);
      setText('navBadgeDarkweb', dw.total !== undefined ? dw.total : (dw.items || []).length);

      var banner = byId('alertBanner');
      if (banner) {
        if ((sev.critical || 0) > 0) {
          banner.style.display = 'flex';
          setText('alertSpan', (sev.critical || 0) + ' critical finding(s) require immediate IRM attention.');
        } else {
          banner.style.display = 'none';
        }
      }

      renderSeverityChart(sev);
      renderCategoryChart(summary.by_category || stats.by_category || {});
      renderVolumeChart();

      var tbody = byId('findingsTable');
      if (tbody) {
        var recent = summary.recent_findings || [];
        var high = recent.filter(function (f) {
          return String(f.severity).toLowerCase() === 'critical' || String(f.severity).toLowerCase() === 'high';
        }).slice(0, 10);
        tbody.innerHTML = high.length
          ? high.map(function (f) {
              return '<tr style="cursor:pointer" onclick="openFindingDetail(' + Number(f.id) + ')">' + findingRowCells(f, false) + '</tr>';
            }).join('')
          : emptyRow(9, 'No critical or high findings', 'Run a scan to detect data leakage', '&#128269;');
      }
      loadNotifications();
      loadGatewayStatus();
    } catch (err) {
      showToast(apiErrorText(err), 'error', 'Dashboard refresh failed');
    }
  }

  async function loadGatewayStatus() {
    // The gateway registry is control-plane data - only the Super Admin reads it.
    if (!hasRole('admin')) return;
    try {
      var payload = await apiGet('/api/gateway/services');
      var services = payload.services || [];
      setText('navBadgeServices', services.length);
      var link = byId('navSuperAdmin');
      if (link) {
        var config = await apiGet('/api/gateway/config').catch(function () { return null; });
        if (config && config.subdomain_super_admin_url) {
          link.href = config.subdomain_super_admin_url;
          link.title = 'Super Admin control plane (' + services.length + ' services registered)';
        }
      }
    } catch (err) {
      /* gateway is optional - never break the dashboard because of it */
    }
  }

  async function triggerScan() {
    if (!requireRole('analyst', 'trigger scans.')) return;
    try {
      showToast('Starting scan in background...', 'info', 'Scan');
      var res = await apiPost('/api/scan/trigger', {});
      showToast((res && res.message) || 'Scan initiated in background (PID ' + (res && res.pid) + ')', 'success', 'Scan started');
      setTimeout(function () { if (State.currentSection === 'scans') loadScans(); else loadDashboardData(); }, 2500);
    } catch (err) {
      showToast(apiErrorText(err), 'error', 'Scan trigger failed');
    }
  }

  // ---------------------------------------------------------------------------
  // Findings
  // ---------------------------------------------------------------------------
  function readingFindingFilters() {
    State.findingFilters.search = ((byId('findingSearch') || {}).value || '').trim();
    State.findingFilters.severity = (byId('severityFilter') || {}).value || '';
    State.findingFilters.status = (byId('statusFilter') || {}).value || '';
  }

  async function loadFindings(resetPage) {
    if (!State.token) return;
    readingFindingFilters();
    if (resetPage) State.findingPage = 1;
    var params = new URLSearchParams();
    params.set('page', String(State.findingPage));
    params.set('per_page', '15');
    if (State.findingFilters.severity) params.set('severity', State.findingFilters.severity);
    if (State.findingFilters.status) params.set('status', State.findingFilters.status);
    if (State.findingFilters.search) params.set('search', State.findingFilters.search);
    var tbody = byId('findingsTable2');
    if (tbody) tbody.innerHTML = emptyRow(10, 'Loading findings...', '', '');
    try {
      var data = await apiGet('/api/findings?' + params.toString());
      var items = data.findings || data.items || [];
      State.findingPage = data.page || State.findingPage;
      State.findingTotalPages = data.total_pages || 1;
      setText('findingResultCount', (data.total !== undefined ? data.total : items.length) + ' results');
      setText('findingPageInfo', 'Page ' + State.findingPage + ' of ' + State.findingTotalPages);
      if (tbody) {
        tbody.innerHTML = items.length
          ? items.map(function (f) {
              return '<tr>' + findingRowCells(f, true) + '</tr>';
            }).join('')
          : emptyRow(10, 'No findings found', 'Run a scan or adjust your filters', '&#128269;');
      }
      var pag = $('.pagination-controls');
      if (pag) {
        var buttons = $$('button', pag);
        if (buttons[0]) buttons[0].disabled = State.findingPage <= 1;
        if (buttons[1]) buttons[1].disabled = State.findingPage >= State.findingTotalPages;
      }
    } catch (err) {
      if (tbody) showError(tbody, err, 'Failed to load findings');
      showToast(apiErrorText(err), 'error', 'Findings load failed');
    }
  }

  function changeFindingPage(delta) {
    var next = State.findingPage + Number(delta || 0);
    if (next < 1 || next > State.findingTotalPages) return;
    State.findingPage = next;
    loadFindings(false);
  }

  async function exportFindingsCsv() {
    try {
      var blob = await apiBlob('/api/export/csv');
      triggerBrowserDownload(blob, 'gitshield-findings.csv');
      showToast('Findings CSV downloaded', 'success');
    } catch (err) {
      showToast(apiErrorText(err), 'error', 'CSV export failed');
    }
  }

  async function openFindingDetail(id) {
    try {
      var f = await apiGet('/api/findings/' + encodeURIComponent(id));
      var canTriage = hasRole('analyst');
      var statusOptions = ['new', 'triaged', 'notified', 'remediated', 'false_positive', 'reopened', 'accepted_risk'];
      var body =
        '<div class="detail-row"><span class="detail-label">Severity</span><span class="detail-value">' + sevBadge(f.severity) + '</span></div>' +
        '<div class="detail-row"><span class="detail-label">Risk Score</span><span class="detail-value" style="color:' + riskColor(f.risk_score) + ';font-weight:700">' + escapeHtml(f.risk_score || 0) + '</span></div>' +
        '<div class="detail-row"><span class="detail-label">Status</span><span class="detail-value">' + statusBadge(f.status) + '</span></div>' +
        '<div class="detail-row"><span class="detail-label">Rule</span><span class="detail-value">' + escapeHtml((f.rule_id || '') + ' - ' + (f.rule_name || '')) + '</span></div>' +
        '<div class="detail-row"><span class="detail-label">Category</span><span class="detail-value">' + escapeHtml(f.category || '-') + '</span></div>' +
        '<div class="detail-row"><span class="detail-label">Repository</span><span class="detail-value">' + escapeHtml(f.repo_full_name || '-') + '</span></div>' +
        '<div class="detail-row"><span class="detail-label">File</span><span class="detail-value">' + escapeHtml(f.file_path || '-') + '</span></div>' +
        '<div class="detail-row"><span class="detail-label">Owner</span><span class="detail-value">' + escapeHtml((f.github_username || '-') + ' / ' + (f.company_user_id || '-')) + '</span></div>' +
        '<div class="detail-row"><span class="detail-label">Evidence</span><span class="detail-value"><code>' + escapeHtml(f.evidence_redacted || '-') + '</code></span></div>' +
        '<div class="detail-row"><span class="detail-label">Fingerprint</span><span class="detail-value"><code style="word-break:break-all">' + escapeHtml(f.finding_fingerprint || '-') + '</code></span></div>' +
        '<div class="detail-row"><span class="detail-label">First Seen</span><span class="detail-value">' + fmtDate(f.first_seen_at) + '</span></div>' +
        '<div class="detail-row"><span class="detail-label">Last Seen</span><span class="detail-value">' + fmtDate(f.last_seen_at) + '</span></div>' +
        (canTriage
          ? '<div class="form-group" style="margin-top:14px"><label class="form-label" for="detailStatusSelect">Update Status</label>' +
            '<select id="detailStatusSelect" class="form-select">' +
            statusOptions.map(function (s) { return '<option value="' + s + '"' + (s === f.status ? ' selected' : '') + '>' + s + '</option>'; }).join('') +
            '</select></div>'
          : '<p class="form-hint" style="margin-top:12px">Your role (' + escapeHtml(State.role) + ') is read-only for triage actions.</p>');
      var footer = '<button class="btn btn-secondary" onclick="closeDetailModal()">Close</button>';
      if (canTriage) {
        footer += '<button class="btn btn-secondary" onclick="escalateFinding(' + Number(f.id) + ')">Escalate</button>' +
          '<button class="btn btn-primary" onclick="remediateFinding(' + Number(f.id) + ')">Remediate</button>' +
          '<button class="btn btn-primary" onclick="updateFindingStatus(' + Number(f.id) + ')">Save Status</button>';
      }
      openDetailModal('Finding: ' + (f.rule_name || f.rule_id || f.id), body, footer);
    } catch (err) {
      showToast(apiErrorText(err), 'error', 'Finding detail failed');
    }
  }

  async function updateFindingStatus(id) {
    if (!requireRole('analyst', 'triage findings.')) return;
    var status = (byId('detailStatusSelect') || {}).value;
    if (!status) return;
    try {
      await apiPatch('/api/findings/' + Number(id), { status: status });
      showToast('Finding #' + id + ' status updated to ' + status, 'success');
      closeDetailModal();
      loadFindings(false);
      if (State.currentSection === 'dashboard') loadDashboardData();
    } catch (err) {
      showToast(apiErrorText(err), 'error', 'Status update failed');
    }
  }

  async function escalateFinding(id) {
    if (!requireRole('analyst', 'escalate findings.')) return;
    try {
      var res = await apiPost('/api/findings/' + Number(id) + '/escalate', {});
      showToast('Finding #' + id + ' escalated' + (res && res.status ? ' (' + res.status + ')' : ''), 'success');
    } catch (err) {
      showToast(apiErrorText(err), 'error', 'Escalation failed');
    }
  }

  async function remediateFinding(id) {
    if (!requireRole('analyst', 'remediate findings.')) return;
    try {
      var res = await apiPost('/api/findings/' + Number(id) + '/remediate', { action: 'mark_remediated', actor: State.user && State.user.id });
      showToast('Finding #' + id + ' marked remediated', 'success');
      closeDetailModal();
      loadFindings(false);
      if (State.currentSection === 'dashboard') loadDashboardData();
    } catch (err) {
      showToast(apiErrorText(err), 'error', 'Remediation failed');
    }
  }

  async function bulkUpdateFindings(ids, status) {
    if (!requireRole('analyst', 'bulk update findings.')) return;
    try {
      var res = await apiPost('/api/findings/bulk', { ids: ids || [], status: status || 'triaged' });
      showToast('Updated ' + (res.updated || 0) + ' finding(s) to ' + status, 'success');
      loadFindings(false);
    } catch (err) {
      showToast(apiErrorText(err), 'error', 'Bulk update failed');
    }
  }

  // ---------------------------------------------------------------------------
  // Dark Web
  // ---------------------------------------------------------------------------
  async function loadDarkWeb() {
    var tbody = byId('dwTableBody');
    if (!tbody) return;
    try {
      var data = await apiGet('/api/dark-web/alerts?limit=200');
      var items = data.items || [];
      setText('navBadgeDarkweb', data.total !== undefined ? data.total : items.length);
      if (!items.length) {
        tbody.innerHTML = emptyRow(6, 'No dark web alerts', 'Import threat intelligence to enable correlation', '&#127760;');
        return;
      }
      tbody.innerHTML = items.map(function (a) {
        var matched = Array.isArray(a.matched_finding_ids) ? a.matched_finding_ids.join(', ') : (a.matched_finding_ids || '-');
        return '<tr>' +
          '<td>' + escapeHtml(a.provider || '-') + '</td>' +
          '<td>' + escapeHtml(shortId(a.provider_alert_id || a.id, 18)) + '</td>' +
          '<td>' + escapeHtml(a.indicator_type || '-') + '</td>' +
          '<td>' + (matched !== '-' ? '<a href="#" onclick="openFindingDetail(' + Number((a.matched_finding_ids || [])[0]) + ');return false;">' + escapeHtml(shortId(matched, 30)) + '</a>' : '<span class="badge badge-info">unmatched</span>') + '</td>' +
          '<td>' + escapeHtml(a.confidence || '-') + '</td>' +
          '<td><button class="btn btn-secondary btn-sm" onclick="correlateDarkWeb(' + Number(a.id) + ')">Correlate</button></td>' +
          '</tr>';
      }).join('');
    } catch (err) {
      tbody.innerHTML = emptyRow(6, 'Failed to load dark web alerts', apiErrorText(err), '!');
    }
  }

  async function correlateDarkWeb(alertId) {
    if (!requireRole('analyst', 'correlate dark web alerts.')) return;
    try {
      var body = alertId ? { alert_id: alertId } : {};
      var res = await apiPost('/api/dark-web/correlate', body);
      showToast('Correlation complete: ' + JSON.stringify(res && (res.created !== undefined ? { created: res.created, matched_alerts: res.matched_alerts } : res)).slice(0, 160), 'success');
      loadDarkWeb();
    } catch (err) {
      showToast(apiErrorText(err), 'error', 'Correlation failed');
    }
  }

  async function importDarkWebIndicators() {
    if (!requireRole('analyst', 'import dark web indicators.')) return;
    var sourceType = (byId('darkWebSourceType') || {}).value || 'csv';
    var content = ((byId('darkWebImportContent') || {}).value || '').trim();
    var resultEl = byId('darkWebImportResult');
    if (!content) {
      showToast('Paste CSV, MISP JSON, or STIX JSON content first.', 'warning');
      return;
    }
    try {
      var res = await apiPost('/api/dark-web/import', { source_type: sourceType, content: content });
      if (resultEl) resultEl.textContent = 'Imported: ' + JSON.stringify(res).slice(0, 240);
      showToast('Threat intel imported', 'success');
      loadDarkWeb();
    } catch (err) {
      if (resultEl) resultEl.textContent = 'Error: ' + apiErrorText(err);
      showToast(apiErrorText(err), 'error', 'Import failed');
    }
  }

  // ---------------------------------------------------------------------------
  // Dark Web import wizard (modal)
  // ---------------------------------------------------------------------------
  var DWState = { format: 'csv', step: 1, actorId: null };

  function openDarkWebImport() {
    var modal = byId('darkWebImportModal');
    if (!modal) return;
    DWState.format = 'csv'; DWState.step = 1;
    $$('[data-format]').forEach(function (el) {
      el.classList.toggle('selected', el.getAttribute('data-format') === DWState.format);
    });
    byId('dwImportContent').value = '';
    byId('importPreview').style.display = 'none';
    byId('importPreview2').innerHTML = '';
    byId('dwImportStep1').classList.add('active');
    byId('dwImportStep2').classList.remove('active');
    byId('dwImportSubmit').style.display = 'none';
    modal.classList.remove('hidden');
    modal.setAttribute('aria-modal', 'true');
  }

  function closeDarkWebImportModal() {
    var modal = byId('darkWebImportModal');
    if (!modal) return;
    modal.classList.add('hidden');
    modal.removeAttribute('aria-modal');
  }

  function selectImportFormat(el) {
    DWState.format = el.getAttribute('data-format') || 'csv';
    $$('[data-format]').forEach(function (e) {
      e.classList.toggle('selected', e.getAttribute('data-format') === DWState.format);
    });
  }

  function nextImportStep() {
    if (DWState.step === 1) {
      var content = (byId('dwImportContent') || {}).value || '';
      if (!content.trim()) { showToast('Paste threat intelligence content first.', 'warning'); return; }
      try {
        var preview = '';
        if (DWState.format === 'csv') {
          var lines = content.trim().split(/\r?\n/);
          preview = '<div class="import-preview"><div class="import-preview-rows">' +
            lines.slice(0, 6).map(function (l) {
              return '<div class="import-preview-row">' + l.split(',').map(function (c) {
                return '<span class="import-preview-cell">' + escapeHtml(c.trim()) + '</span>';
              }).join('') + '</div>';
            }).join('') + '</div></div>';
        } else {
          preview = '<div class="import-preview"><p class="text-dim">Parsed ' + DWState.format.toUpperCase() +
            ' content (' + content.length + ' chars). Ready to import.</p></div>';
        }
        byId('importPreview2').innerHTML = preview;
        byId('dwImportStep1').classList.remove('active');
        byId('dwImportStep2').classList.add('active');
        byId('dwImportSubmit').style.display = 'inline-block';
        DWState.step = 2;
      } catch (e) { showToast('Preview failed: ' + apiErrorText(e), 'error'); }
    }
  }

  function prevImportStep() {
    byId('dwImportStep2').classList.remove('active');
    byId('dwImportStep1').classList.add('active');
    byId('dwImportSubmit').style.display = 'none';
    DWState.step = 1;
  }

  async function submitDarkWebImport() {
    if (!requireRole('analyst', 'import dark web indicators.')) return;
    var content = (byId('dwImportContent') || {}).value || '';
    if (!content.trim()) { showToast('Paste threat intelligence content first.', 'warning'); return; }
    try {
      var res = await apiPost('/api/dark-web/import', { source_type: DWState.format, content: content });
      closeDarkWebImportModal();
      showToast('Threat intel imported (' + (res.imported || 0) + ' indicators).', 'success');
      loadDarkWebStats();
      loadDarkWeb();
    } catch (err) {
      showToast(apiErrorText(err), 'error', 'Import failed');
    }
  }

  // ---------------------------------------------------------------------------
  // Dark Web stats + live feed
  // ---------------------------------------------------------------------------
  async function loadDarkWebStats() {
    try {
      var data = await apiGet('/api/dark-web/stats');
      setText('dwStatTotal', data.total || 0);
      setText('dwStatCritical', data.critical || 0);
      setText('dwStatMatched', data.matched || 0);
      setText('dwStatNew', data.new_24h || 0);
      setText('dwStatActors', data.actors || 0);
    } catch (e) { /* stats are best-effort */ }
  }

  async function loadThreatFeed() {
    var list = byId('threatFeedList') || byId('threatFeedListLive');
    if (!list) return;
    try {
      var data = await apiGet('/api/dark-web/alerts?limit=10');
      var items = data.items || [];
      if (!items.length) {
        list.innerHTML = '<div class="empty-state" style="padding:16px;"><span class="empty-icon">&#127760;</span>' +
          '<p class="empty-title">No live threats</p><p class="empty-subtitle">Import threat intelligence to activate live feed</p></div>';
        return;
      }
      list.innerHTML = items.map(function (a) {
        var sev = a.confidence || 'medium';
        return '<div class="threat-feed-item" style="display:flex;gap:10px;padding:10px;border-bottom:1px solid var(--border-strong);align-items:center;">' +
          '<div style="width:32px;height:32px;border-radius:8px;background:var(--bg-input);display:flex;align-items:center;justify-content:center;font-size:16px;">&#127760;</div>' +
          '<div class="flex-1"><div style="font-size:12px;font-weight:700;color:var(--text-primary);">' +
          escapeHtml(a.provider || 'Unknown') + '</div>' +
          '<div style="font-size:11px;color:var(--text-muted);">' + escapeHtml(a.indicator_type || '-') + ' &middot; ' +
          escapeHtml(shortId(a.provider_alert_id || a.id, 16)) + '</div></div>' +
          '<span class="badge badge-' + (sev || 'info') + '">' + escapeHtml(sev) + '</span>' +
          '</div>';
      }).join('');
    } catch (e) {
      list.innerHTML = '<div class="empty-state" style="padding:16px;"><p class="empty-title">Feed unavailable</p></div>';
    }
  }

  // ---------------------------------------------------------------------------
  // Threat actors / dossier
  // ---------------------------------------------------------------------------
  async function loadThreatActors() {
    var tbody = byId('dwActorTable');
    if (!tbody) return;
    try {
      var data = await apiGet('/api/dark-web/actors?limit=200');
      var items = data.items || [];
      tbody.innerHTML = items.map(function (a) {
        var tracked = a.tracked ? ' <span class="badge badge-info">tracked</span>' : '';
        return '<tr>' +
          '<td><div class="threat-actor-row"><div class="threat-actor-avatar">' +
          escapeHtml((a.name || '?').charAt(0)).toUpperCase() + '</div>' +
          '<div class="threat-actor-meta"><div style="font-weight:700;color:var(--text-primary);font-size:13px;">' +
          escapeHtml(a.name) + '</div><div style="font-size:11px;color:var(--text-muted);">' +
          escapeHtml((a.aliases || []).slice(0, 2).join(', ') || '-') + '</div></div></div></td>' +
          '<td>' + escapeHtml(a.confidence || '-') + '</td>' +
          '<td>' + escapeHtml(a.origin || '-') + '</td>' +
          '<td>' + (a.tracked ? 'Yes' : 'No') + tracked + '</td>' +
          '<td><button class="btn btn-secondary btn-sm" onclick="openThreatActorModal(' + Number(a.id) + ')">Profile</button></td>' +
          '</tr>';
      }).join('') || emptyRow(5, 'No threat actors', 'Create or import threat actor profiles to begin tracking', '&#128100;');
    } catch (err) {
      tbody.innerHTML = emptyRow(5, 'Failed to load actors', apiErrorText(err), '!');
    }
  }

  async function openThreatActorModal(actorId) {
    DWState.actorId = actorId;
    var modal = byId('threatActorModal');
    if (!modal) return;
    byId('taModalContent').innerHTML = '<div class="empty-state" style="padding:24px;"><p class="empty-title">Loading actor profile...</p></div>';
    modal.classList.remove('hidden');
    modal.setAttribute('aria-modal', 'true');
    loadActorDossier(actorId);
  }

  function closeThreatActorModal() {
    var modal = byId('threatActorModal');
    if (!modal) return;
    modal.classList.add('hidden');
    modal.removeAttribute('aria-modal');
    DWState.actorId = null;
  }

  async function loadActorDossier(actorId) {
    try {
      var data = await apiGet('/api/dark-web/actors/' + actorId);
      var right = byId('taName');
      if (right) right.textContent = data.name || 'Unknown';
      var aliases = byId('taAliases');
      if (aliases) aliases.textContent = (Array.isArray(data.aliases) && data.aliases.length ? data.aliases.join(', ') : '-');
      var meta = byId('taMeta');
      if (meta) meta.innerHTML = '<span style="margin-right:12px;"><b>Confidence:</b> ' + escapeHtml(data.confidence || '-') + '</span>' +
        '<span style="margin-right:12px;"><b>Origin:</b> ' + escapeHtml(data.origin || '-') + '</span>' +
        '<span><b>Motivation:</b> ' + escapeHtml(data.motivation || '-') + '</span>';
      var conf = byId('taConfidenceValue');
      if (conf) conf.textContent = data.confidence || '-';
      var avatar = byId('taAvatar');
      if (avatar) avatar.textContent = (data.name || '?').charAt(0).toUpperCase();
      // TTPs
      var ttp = byId('taTTPs');
      if (ttp) {
        var tags = Array.isArray(data.ttp_tags) ? data.ttp_tags : [];
        ttp.innerHTML = tags.length ? tags.map(function (t) {
          return '<span class="badge badge-info" style="font-size:11px;padding:4px 8px;margin-right:6px;">' + escapeHtml(t) + '</span>';
        }).join('') : '<span class="text-dim">No TTPs recorded</span>';
      }
      // Infrastructure
      var infra = byId('taInfra');
      if (infra) {
        var inf = Array.isArray(data.infrastructure) ? data.infrastructure : [];
        infra.innerHTML = inf.length ? inf.map(function (x) {
          return '<div class="threat-actor-list-item">' + escapeHtml(x) + '</div>';
        }).join('') : '<span class="text-dim">No infrastructure recorded</span>';
      }
      // Victimology
      var vic = byId('taVictimology');
      if (vic) {
        var v = Array.isArray(data.victimology) ? data.victimology : [];
        vic.innerHTML = v.length ? v.map(function (x) {
          return '<div class="threat-actor-list-item">' + escapeHtml(x) + '</div>';
        }).join('') : '<span class="text-dim">No victimology recorded</span>';
      }
      // Campaign timeline
      var tl = byId('taTimeline');
      if (tl) {
        var camps = Array.isArray(data.campaigns) ? data.campaigns : [];
        tl.innerHTML = camps.length ? camps.map(function (c) {
          return '<div class="threat-actor-list-item"><b>' + escapeHtml(c.name) + '</b> <span style="color:var(--text-muted);font-size:11px;">(' + escapeHtml(c.status || 'active') + ')</span></div>';
        }).join('') : '<span class="text-dim">No campaigns linked</span>';
      }
      // also refresh the actors table + modal actor list
      await loadThreatActors();
    } catch (err) {
      byId('taModalContent').innerHTML = '<div class="empty-state" style="padding:24px;"><p class="empty-title">Failed to load profile</p><p class="empty-subtitle">' + apiErrorText(err) + '</p></div>';
    }
  }

  function hideCorrelationResults() {
    var el = byId('correlationResults');
    if (el) el.style.display = 'none';
  }

  // ---------------------------------------------------------------------------
  // Threat actor exports + watchlist tracking
  // ---------------------------------------------------------------------------
  async function exportThreatActor(format) {
    if (!DWState.actorId) { showToast('No actor selected.', 'warning'); return; }
    try {
      var headers = Object.assign({}, authHeaders());
      delete headers['Content-Type'];
      var resp = await fetch('/api/dark-web/export/' + format, { method: 'GET', headers: headers });
      if (!resp.ok) { var txt = await resp.text(); throw new Error(txt || 'Export failed (' + resp.status + ')'); }
      var blob = await resp.blob();
      var url = URL.createObjectURL(blob);
      var cd = resp.headers.get('content-disposition') || '';
      var m = cd.match(/filename[^;\n]=((["']).*?\2|[^;\n]*)/);
      var fname = (m && m[1] ? m[1].replace(/["']/g, '') : 'darkweb_export.' + format);
      var a = document.createElement('a');
      a.href = url; a.download = fname; document.body.appendChild(a);
      a.click(); document.body.removeChild(a); URL.revokeObjectURL(url);
      showToast(format.toUpperCase() + ' export downloaded for actor #' + DWState.actorId, 'success');
    } catch (err) {
      showToast(apiErrorText(err), 'error', 'Export failed');
    }
  }

  function exportThreatActorSTIX() { exportThreatActor('stix'); }
  function exportThreatActorMISP() { exportThreatActor('misp'); }
  function exportThreatActorCSV() { exportThreatActor('csv'); }
  function exportThreatActorYARA() { exportThreatActor('yara'); }

  async function exportSelectedActorSTIX() { exportThreatActor('stix'); }

  async function trackThreatActor(actorId) {
    if (!requireRole('analyst', 'track threat actors.')) return;
    try {
      await apiPost('/api/dark-web/watchlist/track', { actor_id: actorId });
      showToast('Actor added to watchlist.', 'success');
      if (DWState.actorId === actorId) loadActorDossier(actorId);
      await loadThreatActors();
      await loadDarkWebStats();
    } catch (err) { showToast(apiErrorText(err), 'error', 'Track failed'); }
  }

  async function untrackThreatActor(actorId) {
    if (!requireRole('analyst', 'untrack threat actors.')) return;
    try {
      await apiPost('/api/dark-web/watchlist/untrack', { actor_id: actorId });
      showToast('Actor removed from watchlist.', 'info');
      if (DWState.actorId === actorId) loadActorDossier(actorId);
      await loadThreatActors();
      await loadDarkWebStats();
    } catch (err) { showToast(apiErrorText(err), 'error', 'Untrack failed'); }
  }

  async function loadPushProtection() {
    var target = byId('pushContent');
    if (!target) return;
    try {
      // Non-destructive refresh of the push-protection view (does not trigger a scan).
      target.focus();
      showToast('Push protection view refreshed.', 'info');
    } catch (err) {
      showToast(apiErrorText(err), 'error', 'Push protection refresh failed');
    }
  }


  // ---------------------------------------------------------------------------
  // Super Admin - User & RBAC Management
  // ---------------------------------------------------------------------------
  async function loadSuperAdmin() {
    if (!hasRole('admin', 'access super admin dashboard.')) {
      showToast('Super Admin access required.', 'warning');
      return;
    }
    await loadSuperAdminUsers();
    await loadSuperAdminRoles();
    await loadSuperAdminStats();
  }

  async function loadSuperAdminUsers() {
    var tbody = byId('saUsersTableBody');
    if (!tbody) return;
    try {
      var data = await apiGet('/api/rbac/users');
      var users = data.items || data.users || [];
      setText('saStatUsers', users.length);
      var admins = users.filter(function(u){ return u.role === 'admin'; }).length;
      var analysts = users.filter(function(u){ return u.role === 'analyst'; }).length;
      var viewers = users.filter(function(u){ return u.role === 'viewer'; }).length;
      setText('saStatAdmins', admins);
      setText('saStatAnalysts', analysts);
      setText('saStatViewers', viewers);
      if (!users.length) {
        tbody.innerHTML = '<tr><td colspan="6"><div class="empty-state" style="padding:32px; margin:0;"><span class="empty-icon" aria-hidden="true"><svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"></path><circle cx="9" cy="7" r="4"></circle></svg></span><p class="empty-title">No users found</p><p class="empty-subtitle">Create user accounts to get started</p></div></td></tr>';
        return;
      }
      tbody.innerHTML = users.map(function (u) {
        var roleClass = 'badge badge-' + (u.role === 'admin' ? 'danger' : u.role === 'analyst' ? 'warning' : 'info');
        var statusClass = 'badge badge-' + (u.status === 'active' ? 'low' : 'danger');
        return '<tr>' +
          '<td><strong>' + escapeHtml(u.username || u.name || '-') + '</strong></td>' +
          '<td>' + escapeHtml(u.email || '-') + '</td>' +
          '<td><span class="' + roleClass + '">' + escapeHtml(u.role || '-') + '</span></td>' +
          '<td><span class="' + statusClass + '">' + escapeHtml(u.status || '-') + '</span></td>' +
          '<td><code style="font-size:10px; color:var(--text-muted);">' + escapeHtml((u.token || '').slice(0, 20) + (u.token && u.token.length > 20 ? '...' : '')) + '</code></td>' +
          '<td>' +
          '<button class="btn btn-secondary btn-sm" onclick="openUserEditModal(' + Number(u.id) + ', \'' + escapeJs(u.username || '') + '\', \'' + escapeJs(u.email || '') + '\', \'' + escapeJs(u.role || '') + '\', \'' + escapeJs(u.status || '') + '\')">Edit</button> ' +
          (u.role !== 'admin' ? '<button class="btn btn-danger btn-sm" onclick="deleteUser(' + Number(u.id) + ', \'' + escapeJs(u.username || '') + '\')">Delete</button>' : '<span class="text-dim">protected</span>') +
          '</td>' +
          '</tr>';
      }).join('');
    } catch (err) {
      tbody.innerHTML = '<tr><td colspan="6">Failed to load users: ' + apiErrorText(err) + '</td></tr>';
    }
  }

  async function loadSuperAdminRoles() {
    var tbody = byId('saRolesTableBody');
    if (!tbody) return;
    try {
      var data = await apiGet('/api/rbac/roles');
      var roles = data.items || data.roles || [];
      if (!roles.length) {
        tbody.innerHTML = '<tr><td colspan="3"><div class="empty-state" style="padding:24px; margin:0;"><p class="empty-title">No roles found</p></div></td></tr>';
        return;
      }
      tbody.innerHTML = roles.map(function (r) {
        return '<tr>' +
          '<td><strong>' + escapeHtml(r.name || '-') + '</strong></td>' +
          '<td>' + escapeHtml((r.features || []).join(', ') || '-') + '</td>' +
          '<td>' + escapeHtml(r.user_count || 0) + '</td>' +
          '</tr>';
      }).join('');
    } catch (err) {
      tbody.innerHTML = '<tr><td colspan="3">Failed to load roles: ' + apiErrorText(err) + '</td></tr>';
    }
  }

  async function loadSuperAdminStats() {
    try {
      var data = await apiGet('/api/rbac/users');
      var users = data.items || data.users || [];
      setText('saStatUsers', users.length);
      setText('saStatAdmins', users.filter(function(u){ return u.role === 'admin'; }).length);
      setText('saStatAnalysts', users.filter(function(u){ return u.role === 'analyst'; }).length);
      setText('saStatViewers', users.filter(function(u){ return u.role === 'viewer'; }).length);
    } catch (e) { /* stats best-effort */ }
  }

  // User Create Modal
  function openUserCreateModal() {
    if (!hasRole('super_admin', 'create users.')) return;
    byId('suNewUsername').value = '';
    byId('suNewEmail').value = '';
    byId('suNewRole').value = 'analyst';
    byId('suNewStatus').value = 'active';
    byId('userCreateModal').classList.remove('hidden');
    byId('userCreateModal').setAttribute('aria-modal', 'true');
  }

  function closeUserCreateModal() {
    byId('userCreateModal').classList.add('hidden');
    byId('userCreateModal').removeAttribute('aria-modal');
  }

  async function submitUserCreate() {
    if (!hasRole('admin', 'create users.')) return;
    var username = (byId('suNewUsername') || {}).value || '';
    var email = (byId('suNewEmail') || {}).value || '';
    var role = (byId('suNewRole') || {}).value || 'analyst';
    var status = (byId('suNewStatus') || {}).value || 'active';
    if (!username || !email) {
      showToast('Username and email are required.', 'warning');
      return;
    }
    try {
      await apiPost('/api/rbac/users', { username: username, email: email, role: role, status: status });
      closeUserCreateModal();
      showToast('User created successfully.', 'success');
      loadSuperAdminUsers();
      loadSuperAdminStats();
    } catch (err) {
      showToast(apiErrorText(err), 'error', 'Create user failed');
    }
  }

  // User Edit Modal
  function openUserEditModal(id, username, email, role, status) {
    if (!hasRole('super_admin', 'edit users.')) return;
    byId('suEditUserId').value = id;
    byId('suEditUsername').value = username;
    byId('suEditEmail').value = email;
    byId('suEditRole').value = role;
    byId('suEditStatus').value = status;
    byId('userEditModal').classList.remove('hidden');
    byId('userEditModal').setAttribute('aria-modal', 'true');
  }

  function closeUserEditModal() {
    byId('userEditModal').classList.add('hidden');
    byId('userEditModal').removeAttribute('aria-modal');
  }

  async function submitUserEdit() {
    if (!hasRole('admin', 'modify users.')) return;
    var id = byId('suEditUserId').value;
    var username = (byId('suEditUsername') || {}).value || '';
    var email = (byId('suEditEmail') || {}).value || '';
    var role = (byId('suEditRole') || {}).value || 'analyst';
    var status = (byId('suEditStatus') || {}).value || 'active';
    if (!username || !email) {
      showToast('Username and email are required.', 'warning');
      return;
    }
    try {
      await apiPost('/api/rbac/users/' + id, { username: username, email: email, role: role, status: status });
      closeUserEditModal();
      showToast('User updated successfully.', 'success');
      loadSuperAdminUsers();
      loadSuperAdminStats();
    } catch (err) {
      showToast(apiErrorText(err), 'error', 'Update user failed');
    }
  }

  async function deleteUserFromEdit() {
    var id = byId('suEditUserId').value;
    var username = (byId('suEditUsername') || {}).value || 'this user';
    deleteUser(id, username);
  }

  async function deleteUser(id, username) {
    if (!hasRole('super_admin', 'delete users.')) return;
    if (!confirm('Are you sure you want to delete user "' + username + '"?')) return;
    try {
      await apiPost('/api/rbac/users/' + id + '/delete', { id: id });
      closeUserEditModal();
      showToast('User deleted successfully.', 'success');
      loadSuperAdminUsers();
      loadSuperAdminStats();
    } catch (err) {
      showToast(apiErrorText(err), 'error', 'Delete user failed');
    }
  }

  // Helper: escape single quotes for inline onclick
  function escapeJs(s) {
    return String(s || '').replace(/\\/g, '\\').replace(/'/g, "\\'");
  }


  // ---------------------------------------------------------------------------
  // Advanced Dark Web - Enterprise Threat / Attacker Tracking
  // ---------------------------------------------------------------------------
  var AdvDWState = { currentTab: 'adv-actors' };

  function showAdvDarkWebTab(tabName, el) {
    AdvDWState.currentTab = tabName;
    // Hide all panels
    $$('[data-settings-pane]').forEach(function (pane) {
      if (pane.getAttribute('data-settings-pane') && pane.getAttribute('data-settings-pane').startsWith('adv-')) {
        pane.style.display = 'none';
      }
    });
    // Deactivate all tabs
    $$('[data-settings-tab]').forEach(function (btn) {
      if (btn.getAttribute('data-settings-tab') && btn.getAttribute('data-settings-tab').startsWith('adv-')) {
        btn.classList.remove('active');
        btn.setAttribute('aria-selected', 'false');
      }
    });
    // Activate selected tab and show panel
    var target = byId(tabName);
    if (target) {
      target.style.display = 'block';
    }
    if (el) {
      el.classList.add('active');
      el.setAttribute('aria-selected', 'true');
    }
    // Load data for the tab
    switch (tabName) {
      case 'adv-actors': loadActorInfrastructure(); break;
      case 'adv-victims': loadAdvVictims(); break;
      case 'adv-campaign-targets': loadAdvCampaignTargets(); break;
      case 'adv-attribution': loadAdvAttribution(); break;
      case 'adv-hunting': loadAdvHuntingQueries(); break;
      case 'adv-playbooks': loadAdvPlaybooks(); break;
      case 'adv-landscape': loadAdvLandscapeMetrics(); break;
    }
  }

  async function loadAdvancedDarkWeb() {
    try {
      await Promise.all([
        loadMITRETechniques().catch(function(){}),
        loadIOCRelationships().catch(function(){}),
        loadThreatFeedSources().catch(function(){}),
        loadActorInfrastructure().catch(function(){}),
        loadAdvLandscapeMetrics().catch(function(){})
      ]);
      showToast('Advanced Dark Web data loaded', 'success');
    } catch (err) {
      showToast('Failed to load advanced dark web data', 'error');
    }
  }

  // --- MITRE ATT&CK ---
  async function loadMITRETechniques() {
    try {
      var data = await apiGet('/api/dark-web/mitre-techniques');
      var items = data.items || [];
      // Group by tactic for display
      var byTactic = {};
      items.forEach(function (t) {
        var tactic = t.tactic || 'unknown';
        if (!byTactic[tactic]) byTactic[tactic] = [];
        byTactic[tactic].push(t);
      });
      var html = '<div class="metrics-grid" style="margin-bottom:16px;">';
      Object.keys(byTactic).forEach(function (tactic) {
        html += '<article class="metric-card"><div class="metric-label">' + tactic + '</div><div class="metric-value">' + byTactic[tactic].length + '</div></article>';
      });
      html += '</div>';
      // Also show in a table for detail
      html += '<div class="table-container"><table class="data-table"><thead><tr><th>Technique ID</th><th>Name</th><th>Tactic</th><th>Sub-technique</th></tr></thead><tbody>';
      items.forEach(function (t) {
        html += '<tr><td>' + escapeHtml(t.technique_id) + '</td><td>' + escapeHtml(t.technique_name) + '</td><td>' + escapeHtml(t.tactic) + '</td><td>' + escapeHtml(t.sub_technique_name || '-') + '</td></tr>';
      });
      html += '</tbody></table></div>';
      // Find a place to show MITRE - for now, just log
      console.log('MITRE techniques loaded:', items.length);
    } catch (err) {
      console.error('Failed to load MITRE techniques:', err);
    }
  }

  // --- IOC Relationships ---
  async function loadIOCRelationships() {
    try {
      var data = await apiGet('/api/dark-web/ioc-relationships');
      var items = data.items || [];
      console.log('IOC relationships loaded:', items.length);
      // Could display in a dedicated section
    } catch (err) {
      console.error('Failed to load IOC relationships:', err);
    }
  }

  // --- Threat Feed Sources ---
  async function loadThreatFeedSources() {
    try {
      var data = await apiGet('/api/dark-web/feed-sources');
      var items = data.items || [];
      console.log('Threat feed sources loaded:', items.length);
    } catch (err) {
      console.error('Failed to load threat feed sources:', err);
    }
  }

  // --- Actor Infrastructure ---
  async function loadActorInfrastructure() {
    var tbody = byId('advActorInfraBody');
    if (!tbody) return;
    try {
      var data = await apiGet('/api/dark-web/actor-infrastructure');
      var items = data.items || [];
      if (!items.length) {
        tbody.innerHTML = '<tr><td colspan="8">No infrastructure data available.</td></tr>';
        return;
      }
      tbody.innerHTML = items.map(function (a) {
        return '<tr>' +
          '<td>' + escapeHtml(a.actor_id) + '</td>' +
          '<td>' + escapeHtml(a.infra_type) + '</td>' +
          '<td>' + escapeHtml(a.value) + '</td>' +
          '<td>' + escapeHtml(a.first_seen || '-') + '</td>' +
          '<td>' + escapeHtml(a.last_seen || '-') + '</td>' +
          '<td>' + escapeHtml(a.confidence || '-') + '</td>' +
          '<td><span class="badge badge-' + (a.is_active ? 'low' : 'danger') + '">' + (a.is_active ? 'Active' : 'Inactive') + '</span></td>' +
          '<td>' + escapeHtml(a.source || '-') + '</td>' +
          '</tr>';
      }).join('');
    } catch (err) {
      tbody.innerHTML = '<tr><td colspan="8">Error loading infrastructure: ' + escapeHtml(apiErrorText(err)) + '</td></tr>';
    }
  }

  // --- Victimology ---
  async function loadAdvVictims() {
    var tbody = byId('advVictimBody');
    if (!tbody) return;
    try {
      var data = await apiGet('/api/dark-web/actor-victims');
      var items = data.items || [];
      if (!items.length) {
        tbody.innerHTML = '<tr><td colspan="8">No victimology data available.</td></tr>';
        return;
      }
      tbody.innerHTML = items.map(function (v) {
        return '<tr>' +
          '<td>' + escapeHtml(v.actor_id) + '</td>' +
          '<td>' + escapeHtml(v.victim_type) + '</td>' +
          '<td>' + escapeHtml(v.victim_name || '-') + '</td>' +
          '<td>' + escapeHtml(v.sector || '-') + '</td>' +
          '<td>' + escapeHtml(v.country || '-') + '</td>' +
          '<td>' + escapeHtml(v.impact_level || '-') + '</td>' +
          '<td>' + escapeHtml(v.first_compromised || '-') + '</td>' +
          '<td>' + escapeHtml(v.last_compromised || '-') + '</td>' +
          '</tr>';
      }).join('');
    } catch (err) {
      tbody.innerHTML = '<tr><td colspan="8">Error loading victimology: ' + escapeHtml(apiErrorText(err)) + '</td></tr>';
    }
  }

  // --- Campaign Targets ---
  async function loadAdvCampaignTargets() {
    var tbody = byId('advCampaignTargetBody');
    if (!tbody) return;
    try {
      var data = await apiGet('/api/dark-web/campaign-targets');
      var items = data.items || [];
      if (!items.length) {
        tbody.innerHTML = '<tr><td colspan="7">No campaign targets available.</td></tr>';
        return;
      }
      tbody.innerHTML = items.map(function (t) {
        return '<tr>' +
          '<td>' + escapeHtml(t.campaign_id) + '</td>' +
          '<td>' + escapeHtml(t.target_type) + '</td>' +
          '<td>' + escapeHtml(t.target_name || '-') + '</td>' +
          '<td>' + escapeHtml(t.sector || '-') + '</td>' +
          '<td>' + escapeHtml(t.country || '-') + '</td>' +
          '<td><span class="badge badge-' + (t.priority === 'critical' ? 'danger' : t.priority === 'high' ? 'warning' : 'info') + '">' + escapeHtml(t.priority) + '</span></td>' +
          '<td><span class="badge badge-' + (t.status === 'compromised' ? 'danger' : t.status === 'remediated' ? 'low' : 'info') + '">' + escapeHtml(t.status) + '</span></td>' +
          '</tr>';
      }).join('');
    } catch (err) {
      tbody.innerHTML = '<tr><td colspan="7">Error loading campaign targets: ' + escapeHtml(apiErrorText(err)) + '</td></tr>';
    }
  }

  // --- Attribution Scores ---
  async function loadAdvAttribution() {
    var tbody = byId('advAttributionBody');
    if (!tbody) return;
    try {
      var data = await apiGet('/api/dark-web/attribution-scores');
      var items = data.items || [];
      if (!items.length) {
        tbody.innerHTML = '<tr><td colspan="6">No attribution scores available.</td></tr>';
        return;
      }
      tbody.innerHTML = items.map(function (a) {
        var scoreColor = a.score >= 70 ? 'danger' : a.score >= 40 ? 'warning' : 'info';
        return '<tr>' +
          '<td>' + escapeHtml(a.actor_id) + '</td>' +
          '<td>' + escapeHtml(a.score_type) + '</td>' +
          '<td><span class="badge badge-' + scoreColor + '">' + escapeHtml(a.score) + '</span></td>' +
          '<td>' + escapeHtml(a.confidence) + '</td>' +
          '<td>' + escapeHtml(a.assessed_by || '-') + '</td>' +
          '<td>' + escapeHtml(a.assessed_at || '-') + '</td>' +
          '</tr>';
      }).join('');
    } catch (err) {
      tbody.innerHTML = '<tr><td colspan="6">Error loading attribution scores: ' + escapeHtml(apiErrorText(err)) + '</td></tr>';
    }
  }

  // --- Threat Hunting Queries ---
  async function loadAdvHuntingQueries() {
    var tbody = byId('advHuntingBody');
    if (!tbody) return;
    try {
      var data = await apiGet('/api/dark-web/hunting-queries');
      var items = data.items || [];
      if (!items.length) {
        tbody.innerHTML = '<tr><td colspan="5">No hunting queries available.</td></tr>';
        return;
      }
      tbody.innerHTML = items.map(function (q) {
        return '<tr>' +
          '<td>' + escapeHtml(q.name) + '</td>' +
          '<td>' + escapeHtml(q.query_type) + '</td>' +
          '<td><code style="font-size:10px">' + escapeHtml((q.query_text || '').substring(0, 50)) + '</code></td>' +
          '<td>' + escapeHtml(q.last_run || '-') + '</td>' +
          '<td>' + escapeHtml(q.last_run_result || '-') + '</td>' +
          '</tr>';
      }).join('');
    } catch (err) {
      tbody.innerHTML = '<tr><td colspan="5">Error loading hunting queries: ' + escapeHtml(apiErrorText(err)) + '</td></tr>';
    }
  }

  async function runHuntingQuery() {
    showToast('Hunting query execution coming in next release', 'info');
  }

  // --- Playbook Executions ---
  async function loadAdvPlaybooks() {
    var tbody = byId('advPlaybookBody');
    if (!tbody) return;
    try {
      var data = await apiGet('/api/dark-web/playbook-executions');
      var items = data.items || [];
      if (!items.length) {
        tbody.innerHTML = '<tr><td colspan="6">No playbook executions available.</td></tr>';
        return;
      }
      tbody.innerHTML = items.map(function (p) {
        return '<tr>' +
          '<td>' + escapeHtml(p.playbook_name) + '</td>' +
          '<td>' + escapeHtml(p.playbook_version) + '</td>' +
          '<td>' + escapeHtml(p.trigger_type) + '</td>' +
          '<td><span class="badge badge-' + (p.status === 'completed' ? 'low' : p.status === 'failed' ? 'danger' : 'warning') + '">' + escapeHtml(p.status) + '</span></td>' +
          '<td>' + escapeHtml(p.started_at || '-') + '</td>' +
          '<td>' + escapeHtml(p.completed_at || '-') + '</td>' +
          '</tr>';
      }).join('');
    } catch (err) {
      tbody.innerHTML = '<tr><td colspan="6">Error loading playbook executions: ' + escapeHtml(apiErrorText(err)) + '</td></tr>';
    }
  }

  // --- Landscape Metrics ---
  async function loadAdvLandscapeMetrics() {
    try {
      var data = await apiGet('/api/dark-web/landscape-summary');
      // Update metric cards
      setText('advMetricActorsCritical', data.actors_by_confidence ? data.actors_by_confidence.critical : 0);
      setText('advMetricActorsHigh', data.actors_by_confidence ? data.actors_by_confidence.high : 0);
      setText('advMetricIOCsTotal', data.total_iocs || 0);
      setText('advMetricCorr7d', data.correlations_7d || 0);
      setText('advMetricTrackedActors', data.tracked_actors || 0);
      // Campaigns active - need separate query or use from summary
      var tbody = byId('advLandscapeBody');
      if (tbody) {
        tbody.innerHTML = '<tr><td colspan="4">Summary metrics displayed above.</td></tr>';
      }
    } catch (err) {
      console.error('Failed to load landscape metrics:', err);
    }
  }

  // ---------------------------------------------------------------------------
  // User Activity & OSINT
  // ---------------------------------------------------------------------------
  // ---------------------------------------------------------------------------
  // User Activity & OSINT
  // ---------------------------------------------------------------------------
  async function loadActivity() {
    var target = byId('activityContent');
    if (!target) return;
    showLoading(target, 'Loading user activity...');
    try {
      var results = await Promise.all([
        apiGet('/api/activity/analytics?days=30').catch(function () { return {}; }),
        apiGet('/api/activity/events?limit=100').catch(function () { return { items: [] }; }),
        apiGet('/api/activity/alerts?limit=100').catch(function () { return { items: [] }; }),
        apiGet('/api/osint/leads').catch(function () { return { items: [] }; })
      ]);
      var analytics = results[0] || {};
      var events = (results[1] && results[1].items) || [];
      var alerts = (results[2] && results[2].items) || [];
      var leads = (results[3] && results[3].items) || [];
      var totals = analytics.totals || {};
      var canAnalyst = hasRole('analyst');

      var analyticsRows = (analytics.by_user || []).map(function (u) {
        return '<tr><td>' + escapeHtml(u.github_username || '-') + '</td><td>' + escapeHtml(u.total_events || 0) + '</td>' +
          '<td>' + escapeHtml(u.high_risk_events || 0) + '</td><td>' + escapeHtml(u.notified_events || 0) + '</td><td>' + fmtDate(u.last_event_at) + '</td></tr>';
      }).join('') || emptyRow(5, 'No activity in the last 30 days', 'Collect public GitHub activity for an approved user', 'ACT');

      var eventRows = events.slice(0, 50).map(function (e) {
        return '<tr><td>' + fmtDate(e.event_time || e.created_at) + '</td><td>' + escapeHtml(e.github_username || '-') + '</td>' +
          '<td>' + escapeHtml(e.event_type || '-') + '</td><td>' + escapeHtml(e.repo_full_name || '-') + '</td>' +
          '<td>' + escapeHtml(e.risk_level || '-') + '</td><td title="' + escapeHtml(e.message || '') + '">' + escapeHtml(shortId(e.message || '-', 60)) + '</td></tr>';
      }).join('') || emptyRow(6, 'No collected events', 'Use Collect Activity with an approved GitHub username', 'ACT');

      var alertRows = alerts.slice(0, 50).map(function (a) {
        return '<tr><td>' + fmtDate(a.event_time || a.created_at) + '</td><td>' + escapeHtml(a.github_username || '-') + '</td>' +
          '<td>' + escapeHtml(a.event_type || '-') + '</td><td>' + escapeHtml(a.repo_full_name || '-') + '</td>' +
          '<td>' + sevBadge(a.risk_level || 'medium') + '</td><td>' + statusBadge(a.status || 'unknown') + '</td></tr>';
      }).join('') || emptyRow(6, 'No activity alerts', 'Risky public events and test notifications appear here', 'ACT');

      var leadRows = leads.slice(0, 50).map(function (l) {
        return '<tr><td>' + fmtDate(l.created_at) + '</td><td>' + escapeHtml(l.github_username || '-') + '</td>' +
          '<td>' + escapeHtml(l.source || '-') + '</td><td>' + escapeHtml(l.display_name || '-') + '</td>' +
          '<td>' + escapeHtml(l.location || '-') + '</td><td>' + escapeHtml(l.confidence || '-') + '</td>' +
          '<td>' + (l.profile_url ? '<a href="' + escapeHtml(l.profile_url) + '" target="_blank" rel="noopener">link</a>' : '-') + '</td></tr>';
      }).join('') || emptyRow(7, 'No OSINT leads', 'Save a reviewed public pivot as a lead', 'ACT');

      target.innerHTML =
        '<div class="metrics-grid" style="margin-bottom:16px">' +
          '<article class="metric-card"><div class="metric-label">Total Events (30d)</div><div class="metric-value">' + escapeHtml(totals.total_events || 0) + '</div></article>' +
          '<article class="metric-card"><div class="metric-label">High Risk</div><div class="metric-value" style="color:var(--danger)">' + escapeHtml(totals.high_risk_events || 0) + '</div></article>' +
          '<article class="metric-card"><div class="metric-label">Notified</div><div class="metric-value" style="color:var(--info)">' + escapeHtml(totals.notified_events || 0) + '</div></article>' +
          '<article class="metric-card"><div class="metric-label">OSINT Leads</div><div class="metric-value">' + escapeHtml(leads.length) + '</div></article>' +
        '</div>' +
        '<article class="card" style="margin-bottom:16px"><header class="card-header"><h3 class="card-title">Collect & Simulate</h3></header><div class="card-body">' +
          '<div class="inline-form">' +
            '<input id="activityGithub" class="form-input" placeholder="Approved GitHub username" aria-label="GitHub username">' +
            '<button class="btn btn-primary" onclick="collectUserActivity()"' + (canAnalyst ? '' : ' disabled') + '>Collect Activity</button>' +
            '<button class="btn btn-secondary" onclick="simulateGithubEvent()"' + (canAnalyst ? '' : ' disabled') + '>Simulate Event</button>' +
            '<button class="btn btn-secondary" onclick="sendTestNotification()"' + (canAnalyst ? '' : ' disabled') + '>Send Test Notification</button>' +
          '</div>' +
          '<div class="inline-form" style="margin-top:10px">' +
            '<input id="osintUsername" class="form-input" placeholder="GitHub username for OSINT profile" aria-label="OSINT username">' +
            '<button class="btn btn-secondary" onclick="verifyOsintProfile()">Lookup Public Pivots</button>' +
            '<button class="btn btn-primary" onclick="saveOsintLead()"' + (canAnalyst ? '' : ' disabled') + '>Save Lead</button>' +
          '</div>' +
          '<div id="osintPreview" style="margin-top:12px"></div>' +
          '<p class="form-hint" style="margin-top:8px">Public OSINT pivots only. Analyst review required. No VPN bypass or private-IP deanonymization.</p>' +
        '</div></article>' +
        '<article class="card" style="margin-bottom:16px"><header class="card-header"><h3 class="card-title">Activity by User (30 days)</h3></header><div class="card-body"><div class="table-container"><table>' +
          '<thead><tr><th>GitHub User</th><th>Total Events</th><th>High Risk</th><th>Notified</th><th>Last Event</th></tr></thead><tbody>' + analyticsRows + '</tbody></table></div></div></article>' +
        '<article class="card" style="margin-bottom:16px"><header class="card-header"><h3 class="card-title">Collected Public Events</h3></header><div class="card-body"><div class="table-container"><table>' +
          '<thead><tr><th>Time</th><th>User</th><th>Event</th><th>Repo</th><th>Risk</th><th>Message</th></tr></thead><tbody>' + eventRows + '</tbody></table></div></div></article>' +
        '<article class="card" style="margin-bottom:16px"><header class="card-header"><h3 class="card-title">Activity Alerts</h3></header><div class="card-body"><div class="table-container"><table>' +
          '<thead><tr><th>Time</th><th>User</th><th>Event</th><th>Repo</th><th>Risk</th><th>Status</th></tr></thead><tbody>' + alertRows + '</tbody></table></div></div></article>' +
        '<article class="card"><header class="card-header"><h3 class="card-title">OSINT Leads</h3></header><div class="card-body"><div class="table-container"><table>' +
          '<thead><tr><th>Time</th><th>GitHub User</th><th>Source</th><th>Display Name</th><th>Location</th><th>Confidence</th><th>Profile</th></tr></thead><tbody>' + leadRows + '</tbody></table></div></div></article>';
      if (State._lastOsint) renderOsintPreview(State._lastOsint);
    } catch (err) {
      showError(target, err, 'Failed to load activity');
    }
  }

  async function collectUserActivity() {
    if (!requireRole('analyst', 'collect user activity.')) return;
    var username = ((byId('activityGithub') || {}).value || '').trim();
    if (!username) { showToast('Enter an approved GitHub username.', 'warning'); return; }
    try {
      var res = await apiPost('/api/activity/collect', { github_username: username });
      showToast('Collected activity for ' + username + ' (' + JSON.stringify(res).slice(0, 120) + ')', 'success');
      loadActivity();
    } catch (err) {
      showToast(apiErrorText(err), 'error', 'Activity collection failed');
    }
  }

  async function simulateGithubEvent() {
    if (!requireRole('analyst', 'simulate GitHub events.')) return;
    var username = ((byId('activityGithub') || {}).value || 'test-user').trim();
    try {
      var res = await apiPost('/api/simulate-github-event', { event_type: 'push', repo: 'bhabex0/GitShield', username: username, github_username: username });
      showToast('Simulated push event: ' + JSON.stringify(res).slice(0, 140), 'success');
      loadActivity();
    } catch (err) {
      showToast(apiErrorText(err), 'error', 'Event simulation failed');
    }
  }

  async function sendTestNotification() {
    if (!requireRole('analyst', 'send test notifications.')) return;
    var username = ((byId('activityGithub') || {}).value || 'test-user').trim();
    try {
      var res = await apiPost('/api/integrations/test-notification', { github_username: username, repository: 'bhabex0/GitShield', severity: 'medium' });
      showToast('Test notification processed: ' + JSON.stringify(res).slice(0, 160), 'success');
      loadActivity();
    } catch (err) {
      showToast(apiErrorText(err), 'error', 'Test notification failed');
    }
  }

  function renderOsintPreview(data) {
    var el = byId('osintPreview');
    if (!el || !data) return;
    var profile = data.profile || {};
    var pivots = data.public_pivots || {};
    el.innerHTML = '<div class="card" style="padding:12px"><div class="detail-row"><span class="detail-label">Name</span><span class="detail-value">' + escapeHtml(profile.name || '-') + '</span></div>' +
      '<div class="detail-row"><span class="detail-label">Login</span><span class="detail-value">' + escapeHtml(profile.login || '-') + '</span></div>' +
      '<div class="detail-row"><span class="detail-label">Location</span><span class="detail-value">' + escapeHtml(profile.location || '-') + '</span></div>' +
      '<div class="detail-row"><span class="detail-label">Public Repos</span><span class="detail-value">' + escapeHtml(profile.public_repos !== undefined ? profile.public_repos : '-') + '</span></div>' +
      '<div class="detail-row"><span class="detail-label">Pivots</span><span class="detail-value">' +
        ['github', 'linkedin_search_url', 'x_search_url', 'google_search_url'].filter(function (k) { return pivots[k]; }).map(function (k) {
          return '<a href="' + escapeHtml(pivots[k]) + '" target="_blank" rel="noopener">' + escapeHtml(k) + '</a>';
        }).join(' &middot; ') + '</span></div>' +
      '<p class="form-hint">' + escapeHtml(data.note || '') + '</p></div>';
  }

  async function verifyOsintProfile() {
    var username = ((byId('osintUsername') || {}).value || '').trim();
    if (!username) { showToast('Enter a GitHub username.', 'warning'); return; }
    try {
      var data = await apiGet('/api/osint/profile/' + encodeURIComponent(username));
      State._lastOsint = data;
      renderOsintPreview(data);
    } catch (err) {
      var el = byId('osintPreview');
      if (el) el.innerHTML = '<p class="form-hint" style="color:var(--danger)">' + escapeHtml(apiErrorText(err)) + '</p>';
      showToast(apiErrorText(err), 'error', 'OSINT lookup failed');
    }
  }

  async function saveOsintLead() {
    if (!requireRole('analyst', 'save OSINT leads.')) return;
    var data = State._lastOsint;
    var username = ((byId('osintUsername') || {}).value || '').trim().toLowerCase();
    if (!username) { showToast('Enter and look up a GitHub username first.', 'warning'); return; }
    var profile = (data && data.profile) || {};
    try {
      await apiPost('/api/osint/leads', {
        github_username: username,
        source: 'github_public_profile',
        profile_url: profile.html_url || ('https://github.com/' + username),
        display_name: profile.name || username,
        location: profile.location || '',
        confidence: 'medium',
        notes: 'Saved from public OSINT pivot preview.'
      });
      showToast('OSINT lead saved for ' + username, 'success');
      loadActivity();
    } catch (err) {
      showToast(apiErrorText(err), 'error', 'Save lead failed');
    }
  }

  // ---------------------------------------------------------------------------
  // Git History
  // ---------------------------------------------------------------------------
  async function loadHistory() {
    var target = byId('historyContent');
    if (!target) return;
    try {
      var scan = await apiGet('/api/scans?limit=20');
      var scans = (scan.items || []).slice(0, 20);
      setText('historyContent', '');
      target.innerHTML = '<article class="card"><header class="card-header"><h3 class="card-title">Recent Repository Scans</h3></header><div class="card-body">' +
        '<p class="form-hint" style="margin-bottom:10px">History scans use POST /api/history/scan for approved public repositories. Deep git history requires a cloned local repository path, so scans remain scoped to approved inventory.</p>' +
        '<div class="table-container"><table><thead><tr><th>Scan ID</th><th>Started</th><th>Status</th><th>Findings</th></tr></thead><tbody>' +
        (scans.length ? scans.map(function (s) {
          return '<tr><td>' + escapeHtml(shortId(s.scan_uuid || s.id, 16)) + '</td><td>' + fmtDate(s.started_at) + '</td><td>' + statusBadge(s.status) + '</td><td>' + escapeHtml(s.total_findings || 0) + '</td></tr>';
        }).join('') : emptyRow(4, 'No scans yet', 'Run a history scan for an approved public repository', 'HST')) +
        '</tbody></table></div></div></article>';
    } catch (err) {
      showError(target, err, 'Failed to load history');
    }
  }

  async function runHistoryScan() {
    if (!requireRole('analyst', 'run history scans.')) return;
    var repo = ((byId('historyRepoInput') || {}).value || '').trim();
    var result = byId('historyScanResult');
    if (repo.indexOf('/') < 0) {
      showToast("Repository must be 'owner/name'.", 'warning');
      return;
    }
    if (result) result.textContent = 'Scanning history for ' + repo + '...';
    try {
      var res = await apiPost('/api/history/scan', { repository: repo });
      if (result) result.textContent = 'Result: ' + JSON.stringify(res).slice(0, 400);
      showToast('History scan complete for ' + repo, 'success');
      loadHistory();
    } catch (err) {
      if (result) result.textContent = 'Error: ' + apiErrorText(err);
      showToast(apiErrorText(err), 'error', 'History scan failed');
    }
  }


  // ---------------------------------------------------------------------------
  // Audit & Scans
  // ---------------------------------------------------------------------------
  async function loadAudit() {
    var tbody = byId('auditTable');
    if (!tbody) return;
    tbody.innerHTML = emptyRow(6, 'Loading audit log...', '', '');
    try {
      var data = await apiGet('/api/audit?limit=200');
      var items = data.items || [];
      tbody.innerHTML = items.length ? items.map(function (ev) {
        return '<tr>' +
          '<td>' + fmtDate(ev.event_time) + '</td>' +
          '<td>' + escapeHtml(ev.actor || '-') + '</td>' +
          '<td>' + escapeHtml(ev.event_type || '-') + '</td>' +
          '<td>' + escapeHtml(ev.entity_type || '-') + '</td>' +
          '<td>' + escapeHtml(shortId(ev.entity_id || '-', 20)) + '</td>' +
          '<td title="' + escapeHtml(ev.details_json || '') + '">' + escapeHtml(shortId(ev.details_json || '-', 50)) + '</td>' +
          '</tr>';
      }).join('') : emptyRow(6, 'No audit events', '', '&#128203;');
    } catch (err) {
      tbody.innerHTML = emptyRow(6, 'Failed to load audit log', apiErrorText(err), '!');
    }
  }

  async function loadScans() {
    var tbody = byId('scansTable');
    if (!tbody) return;
    tbody.innerHTML = emptyRow(7, 'Loading scan history...', '', '');
    try {
      var data = await apiGet('/api/scans');
      var items = data.items || [];
      tbody.innerHTML = items.length ? items.map(function (s) {
        return '<tr>' +
          '<td><code>' + escapeHtml(shortId(s.scan_uuid || s.id, 16)) + '</code></td>' +
          '<td>' + fmtDate(s.started_at) + '</td>' +
          '<td>' + statusBadge(s.status || 'unknown') + (s.error ? '<br><span class="form-hint" style="color:var(--danger)">' + escapeHtml(shortId(s.error, 60)) + '</span>' : '') + '</td>' +
          '<td>' + escapeHtml(s.total_users || 0) + '</td>' +
          '<td>' + escapeHtml(s.total_repos || 0) + '</td>' +
          '<td>' + escapeHtml(s.total_files || 0) + '</td>' +
          '<td>' + escapeHtml(s.total_findings || 0) + '</td>' +
          '</tr>';
      }).join('') : emptyRow(7, 'No scan history', 'Run your first scan to see history', '&#128269;');
    } catch (err) {
      tbody.innerHTML = emptyRow(7, 'Failed to load scan history', apiErrorText(err), '!');
    }
  }

  // ---------------------------------------------------------------------------
  // Monitored Users & Offboarded
  // ---------------------------------------------------------------------------
  async function loadUsers() {
    var tbody = byId('usersTable');
    if (!tbody) return;
    tbody.innerHTML = emptyRow(7, 'Loading monitored users...', '', '');
    try {
      var data = await apiGet('/api/monitored-users');
      var items = data.items || [];
      var canOffboard = hasRole('analyst');
      tbody.innerHTML = items.length ? items.map(function (u) {
        return '<tr>' +
          '<td>' + escapeHtml(u.company_user_id || '-') + '</td>' +
          '<td><strong>' + escapeHtml(u.github_username || '-') + '</strong></td>' +
          '<td>' + escapeHtml(u.email || '-') + '</td>' +
          '<td>' + escapeHtml(u.department || '-') + '</td>' +
          '<td>' + statusBadge(u.status || 'active') + '</td>' +
          '<td>' + escapeHtml(u.finding_count || 0) + '</td>' +
          '<td>' + (canOffboard && String(u.status).toLowerCase() === 'active'
            ? '<button class="btn btn-secondary btn-sm" onclick="offboardUser(' + Number(u.id) + ', \'offboard\')">Offboard</button>'
            : (canOffboard ? '<button class="btn btn-secondary btn-sm" onclick="offboardUser(' + Number(u.id) + ', \'reactivate\')">Reactivate</button>' : '<span class="form-hint">read-only</span>')) + '</td>' +
          '</tr>';
      }).join('') : emptyRow(7, 'No monitored users', 'Add approved GitHub accounts to start monitoring', '&#128101;');
    } catch (err) {
      tbody.innerHTML = emptyRow(7, 'Failed to load monitored users', apiErrorText(err), '!');
    }
  }

  async function offboardUser(userId, action) {
    if (!requireRole('analyst', 'offboard or reactivate users.')) return;
    if (action === 'offboard' && !window.confirm('Offboard this monitored user? They will no longer be in the active scan scope.')) return;
    try {
      var res = await apiPost('/api/users/' + Number(userId) + '/offboard', { action: action || 'offboard' });
      showToast('User ' + (res.github_username || userId) + ' status: ' + (res.status || action), 'success');
      loadUsers();
      if (State.currentSection === 'offboarded') loadOffboarded();
    } catch (err) {
      showToast(apiErrorText(err), 'error', 'User update failed');
    }
  }

  async function loadOffboarded() {
    var target = byId('offboardedContent');
    if (!target) return;
    showLoading(target, 'Loading offboarded users...');
    try {
      var data = await apiGet('/api/users/offboarded');
      var items = data.items || [];
      var canAnalyst = hasRole('analyst');
      target.innerHTML = '<article class="card"><header class="card-header"><h3 class="card-title">Offboarded / Inactive Users</h3></header><div class="card-body"><div class="table-container"><table>' +
        '<thead><tr><th>Company User ID</th><th>GitHub Username</th><th>Email</th><th>Department</th><th>Status</th><th>Approved By</th><th>Findings</th><th>Actions</th></tr></thead><tbody>' +
        (items.length ? items.map(function (u) {
          return '<tr><td>' + escapeHtml(u.company_user_id || '-') + '</td><td>' + escapeHtml(u.github_username || '-') + '</td>' +
            '<td>' + escapeHtml(u.email || '-') + '</td><td>' + escapeHtml(u.department || '-') + '</td>' +
            '<td>' + statusBadge(u.status || 'offboarded') + '</td><td>' + escapeHtml(u.approved_by || '-') + '</td>' +
            '<td>' + escapeHtml(u.finding_count || 0) + '</td>' +
            '<td>' + (canAnalyst ? '<button class="btn btn-secondary btn-sm" onclick="offboardUser(' + Number(u.id) + ', \'reactivate\')">Reactivate</button>' : '-') + '</td></tr>';
        }).join('') : emptyRow(8, 'No offboarded users', 'Offboarded monitored users appear here', '&#128682;')) +
        '</tbody></table></div></div></article>';
    } catch (err) {
      showError(target, err, 'Failed to load offboarded users');
    }
  }

  // --- Missing section loaders added during regression fix ---

  async function loadCompliance() {
    var target = byId('complianceReports');
    if (!target) return;
    target.innerHTML = '<p class="form-hint">Select a framework above to generate a compliance report.</p>';
  }

  function exportFindings() { exportFindingsCsv(); }
  function exportAudit() { showToast('Export audit not yet implemented', 'info'); }

  function showUserImport() {
    var modal = byId('userImportModal');
    if (modal) modal.classList.remove('hidden');
  }

  function applyTheme(theme) {
    if (theme === 'system') theme = window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
    document.documentElement.setAttribute('data-theme', theme);
    localStorage.setItem('theme', theme);
  }

  function addIntegrationConfig() {
    var container = byId('integrationConfigs');
    if (!container) return;
    var div = document.createElement('div');
    div.className = 'integration-config-row';
    div.innerHTML = '<input type="text" class="form-input" placeholder="Integration Name" aria-label="Name">' +
      '<input type="text" class="form-input" placeholder="Webhook URL" aria-label="URL">' +
      '<select class="form-select"><option value="slack">Slack</option><option value="teams">Teams</option><option value="email">Email</option><option value="jira">Jira</option><option value="servicenow">ServiceNow</option><option value="siem">SIEM</option></select>' +
      '<button class="btn btn-secondary btn-sm" onclick="this.parentElement.remove()">Remove</button>';
    container.appendChild(div);
  }

  function closeUserImportModal() {
    var modal = byId('userImportModal');
    if (modal) modal.classList.add('hidden');
  }

  async function submitUserImport() {
    var fileInput = byId('userCsvFile');
    if (!fileInput || !fileInput.files.length) { showToast('Select a CSV file', 'warning'); return; }
    var formData = new FormData();
    formData.append('file', fileInput.files[0]);
    try {
      var res = await fetch('/api/monitored-users/import-csv', { method: 'POST', body: formData, headers: { 'Authorization': 'Bearer ' + State.token } });
      var data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.detail || data.message || 'Import failed');
      showToast('Imported ' + (data.imported || 0) + ' users', 'success');
      closeUserImportModal();
      loadUsers();
    } catch (err) {
      showToast(apiErrorText(err), 'error', 'Import failed');
    }
  }

  async function verifyGithubHandle() {
    var username = ((byId('monitorGithub') || {}).value || '').trim();
    var preview = byId('githubProfilePreview');
    if (!username) { showToast('Enter a GitHub username first.', 'warning'); return; }
    if (preview) preview.innerHTML = '<p class="form-hint">Checking GitHub profile for ' + escapeHtml(username) + '...</p>';
    try {
      var res = await apiGet('/api/github/profile/' + encodeURIComponent(username));
      if (!res.exists) {
        if (preview) preview.innerHTML = '<p class="form-hint" style="color:var(--warning)">GitHub handle not found: ' + escapeHtml(username) + '</p>';
        return;
      }
      var p = res.profile || {};
      if (preview) {
        preview.innerHTML = '<div class="card" style="padding:12px;margin-top:10px">' +
          '<div class="detail-row"><span class="detail-label">Login</span><span class="detail-value">' + escapeHtml(p.login || username) + '</span></div>' +
          '<div class="detail-row"><span class="detail-label">Name</span><span class="detail-value">' + escapeHtml(p.name || '-') + '</span></div>' +
          '<div class="detail-row"><span class="detail-label">Public Repos</span><span class="detail-value">' + escapeHtml(p.public_repos !== undefined ? p.public_repos : '-') + '</span></div>' +
          '<div class="detail-row"><span class="detail-label">Profile</span><span class="detail-value"><a href="' + escapeHtml(p.html_url || ('https://github.com/' + username)) + '" target="_blank" rel="noopener">' + escapeHtml(p.html_url || '') + '</a></span></div>' +
          '</div>';
      }
    } catch (err) {
      if (preview) preview.innerHTML = '<p class="form-hint" style="color:var(--danger)">' + escapeHtml(apiErrorText(err)) + '</p>';
    }
  }

  async function addMonitoredUser() {
    if (!requireRole('analyst', 'add monitored users.')) return;
    var githubUsername = ((byId('monitorGithub') || {}).value || '').trim().toLowerCase();
    if (!githubUsername) { showToast('GitHub username is required.', 'warning'); return; }
    var body = {
      github_username: githubUsername,
      company_user_id: ((byId('monitorCompanyId') || {}).value || '').trim(),
      email: ((byId('monitorEmail') || {}).value || '').trim(),
      department: ((byId('monitorDept') || {}).value || '').trim(),
      approved_by: ((byId('monitorApprovedBy') || {}).value || '').trim()
    };
    try {
      var res = await apiPost('/api/monitored-users', body);
      showToast('Monitored user added: ' + (res.github_username || githubUsername), 'success');
      ['monitorGithub', 'monitorCompanyId', 'monitorEmail', 'monitorDept', 'monitorApprovedBy'].forEach(function (id) {
        var el = byId(id); if (el) el.value = '';
      });
      setHtml('githubProfilePreview', '');
      loadUsers();
    } catch (err) {
      showToast(apiErrorText(err), 'error', 'Add user failed');
    }
  }

  async function importMonitoredUsersCsv() {
    if (!requireRole('analyst', 'import monitored users.')) return;
    var csvText = ((byId('monitorCsvInput') || {}).value || '').trim();
    var result = byId('csvImportResult');
    if (!csvText) { showToast('Paste CSV rows first.', 'warning'); return; }
    try {
      var res = await apiPost('/api/monitored-users/import-csv', { csv_text: csvText });
      var msg = 'Imported ' + (res.imported || 0) + ' user(s)' + ((res.errors || []).length ? ', ' + res.errors.length + ' error(s)' : '');
      if (result) { result.textContent = msg; result.style.color = 'var(--success)'; }
      showToast(msg, 'success');
      loadUsers();
    } catch (err) {
      if (result) { result.textContent = 'Error: ' + apiErrorText(err); result.style.color = 'var(--danger)'; }
      showToast(apiErrorText(err), 'error', 'CSV import failed');
    }
  }

  // ---------------------------------------------------------------------------
  // Settings
  // ---------------------------------------------------------------------------

  // ---------------------------------------------------------------------------
  // Monitor Dashboard - Git Shield Monitoring
  // ---------------------------------------------------------------------------
  async function loadMonitor() {
    if (!State.token) return;
    try {
      await loadMonitorStats();
      await loadMonitorFindings();
      // Show settings section only for admin
      var settingsSec = byId('monSettingsSection');
      if (settingsSec) {
        settingsSec.style.display = hasRole('admin') ? 'block' : 'none';
      }
    } catch (err) {
      showToast(apiErrorText(err), 'error', 'Monitor load failed');
    }
  }

  async function loadMonitorStats() {
    try {
      var data = await apiGet('/api/monitored-users');
      var users = data.items || data.users || [];
      setText('navBadgeMonitor', users.length);

      // Get findings count from findings API
      var findings = await apiGet('/api/findings?limit=1000').catch(function() { return { items: [] }; });
      var findingItems = findings.items || [];
      setText('monStatFindings', findingItems.length);

      var critical = findingItems.filter(function(f) { return f.severity === 'critical'; }).length;
      setText('monStatCritical', critical);

      var darkweb = await apiGet('/api/dark-web/alerts?limit=1000').catch(function() { return { items: [] }; });
      var dwItems = darkweb.items || [];
      setText('monStatDarkweb', dwItems.length);

      var avgRisk = 0;
      if (findingItems.length) {
        var scores = findingItems.map(function(f) { return Number(f.risk_score || 0); });
        avgRisk = Math.round(scores.reduce(function(a, b) { return a + b; }, 0) / findingItems.length);
      }
      setText('monStatRisk', avgRisk);
    } catch (err) {
      setText('navBadgeMonitor', '0');
      setText('monStatFindings', '0');
      setText('monStatCritical', '0');
      setText('monStatDarkweb', '0');
      setText('monStatRisk', '0');
    }
  }

  async function loadMonitorFindings() {
    var tbody = byId('monFindingsTableBody');
    if (!tbody) return;
    try {
      var data = await apiGet('/api/findings?limit=50');
      var items = data.items || [];
      if (!items.length) {
        tbody.innerHTML = '<tr><td colspan="7"><div class="empty-state" style="padding:32px; margin:0;"><span class="empty-icon" aria-hidden="true"><svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M21 12a9 9 0 0 1-9-9 9.75 9.75 0 0 1-6.74 2.74L3 8"></path><path d="M3 3v5h5L3 12l2 2M16 11.37A4 4 0 1 1 12.63 8 4 4 0 0 1 16 11.37z"></path><line x1="17" y1="7" x2="17" y2="7"></line></svg></span><p class="empty-title">No findings yet</p><p class="empty-subtitle">Run a scan to detect data leakage</p></div></td></tr>';
        return;
      }
      tbody.innerHTML = items.map(function (f) {
        var sevClass = 'badge badge-' + (f.severity || 'low');
        var statusClass = 'badge badge-' + (f.status || 'unknown');
        return '<tr>' +
          '<td><span class="' + sevClass + '">' + escapeHtml(f.severity || '-') + '</span></td>' +
          '<td>' + escapeHtml(f.title || f.rule || '-') + '</td>' +
          '<td>' + escapeHtml(f.repository || f.repo || '-') + '</td>' +
          '<td><code style="font-size:10px">' + escapeHtml(f.file_path || f.file || '-') + '</code></td>' +
          '<td>' + escapeHtml(f.rule_id || f.rule || '-') + '</td>' +
          '<td><span class="' + statusClass + '">' + escapeHtml(f.status || '-') + '</span></td>' +
          '<td>' + fmtDate(f.first_seen_at || f.created_at || '-') + '</td>' +
          '</tr>';
      }).join('');
    } catch (err) {
      tbody.innerHTML = '<tr><td colspan="7">Failed to load findings: ' + apiErrorText(err) + '</td></tr>';
    }
  }

  async function runMonitorScan() {
    if (!hasRole('analyst', 'run monitor scan.')) return;
    try {
      var res = await apiPost('/api/scans/trigger', {});
      showToast('Scan triggered: ' + (res.scan_id || 'started'), 'success');
      loadMonitor();
    } catch (err) {
      showToast(apiErrorText(err), 'error', 'Scan failed');
    }
  }

  async function saveMonitorSettings() {
    if (!hasRole('admin', 'change monitor settings.')) return;
    try {
      var settings = {
        entropy_threshold: Number((byId('monEntropyThreshold') || {}).value || 4.5),
        ml_detection: (byId('monMLDetection') || {}).value,
        verify_credentials: (byId('monVerifyCredentials') || {}).value,
        external_scanners: (byId('monExternalScanners') || {}).value,
        min_severity: (byId('monMinSeverity') || {}).value
      };
      await apiPost('/api/settings', settings);
      showToast('Monitor settings saved', 'success');
    } catch (err) {
      showToast(apiErrorText(err), 'error', 'Save settings failed');
    }
  }

  function cancelMonitorSettings() {
    byId('monSettingsSection').style.display = 'none';
  }

  // ---------------------------------------------------------------------------
  // Settings
  // ---------------------------------------------------------------------------
  async function loadSettings() {
    if (!State.token) return;
    try {
      var results = await Promise.all([
        apiGet('/api/settings'),
        apiGet('/api/integrations/status').catch(function () { return {}; }),
        apiGet('/api/ebpf/status').catch(function () { return {}; }),
        apiGet('/api/graphql/status').catch(function () { return {}; }),
        apiGet('/api/enterprise/status').catch(function () { return {}; })
      ]);
      var s = results[0] || {};
      var integrations = results[1] || {};
      var ebpf = results[2] || {};
      var graphql = results[3] || {};
      var ext = results[4] || {};
      State._settings = s;
      var alerting = s.alerting || {};
      var detection = s.detection || {};
      var channels = s.notifications || {};
      var canAnalyst = hasRole('analyst');
      var setChecked = function (id, val) { var el = byId(id); if (el) el.checked = !!val; };
      var setValue = function (id, val) { var el = byId(id); if (el && val !== undefined && val !== null) el.value = val; };
      setChecked('setEntropy', detection.enable_entropy !== false);
      setValue('setEntropyThreshold', detection.entropy_threshold !== undefined ? detection.entropy_threshold : 3.5);
      setChecked('setMLDetection', detection.enable_ml_detection !== false);
      setValue('setMLConfidence', detection.ml_min_confidence !== undefined ? detection.ml_min_confidence : 0.7);
      setValue('setMaxFileSize', detection.max_file_size_kb !== undefined ? detection.max_file_size_kb : 512);
      setChecked('setVerifyCreds', detection.verify_credentials === true);
      setChecked('setExternalScanners', detection.enable_external_scanners === true);
      setValue('setMinSeverity', alerting.min_severity || 'medium');
      setChecked('setAlertingEnabled', alerting.enabled !== false);
      setChecked('setEmailAlerts', alerting.email_enabled !== false);
      setChecked('setSlackAlerts', channels.slack_enabled === true);
      setChecked('setTeamsAlerts', channels.teams_enabled === true);
      setChecked('setWebhookAlerts', channels.webhook_enabled === true);

      var roleNote = byId('settingsRoleNote');
      if (roleNote) roleNote.textContent = canAnalyst ? ('Signed in as ' + State.role + ': changes are saved immediately.') : ('Read-only: role ' + State.role + ' can view settings but cannot change them.');
      ['setEntropy','setEntropyThreshold','setMLDetection','setMLConfidence','setMaxFileSize','setVerifyCreds','setExternalScanners','setMinSeverity','setAlertingEnabled','setEmailAlerts','setSlackAlerts','setTeamsAlerts','setWebhookAlerts'].forEach(function (id) {
        var el = byId(id); if (el) el.disabled = !canAnalyst;
      });
      var saveBtn = byId('settingsSaveBtn'); if (saveBtn) saveBtn.disabled = !canAnalyst;

      var note = byId('settingsPersistenceNote');
      var noteText = (s.persisted ? 'Settings loaded from saved dashboard_settings.json' + (s.updated_at ? ' (updated ' + fmtDate(s.updated_at) + ')' : '') + '.' : 'No dashboard_settings.json yet; showing environment/default settings.') +
        ' External scanners currently available: ' + availableScannersText((s.external_scanners || {}).available || {});
      if (!note) {
        var card = byId('section-settings');
        if (card) {
          var hint = document.createElement('p');
          hint.id = 'settingsPersistenceNote';
          hint.className = 'form-hint';
          hint.style.marginTop = '10px';
          hint.textContent = noteText;
          card.appendChild(hint);
        }
      } else {
        note.textContent = noteText;
      }

      var target = byId('settingsIntegrations');
      if (target) {
        var names = Object.keys(integrations || {});
        var rows = names.length ? names.map(function (name) {
          var info = integrations[name] || {};
          var details = Object.keys(info).filter(function (k) { return k !== 'configured'; }).map(function (k) {
            return k + ': ' + (typeof info[k] === 'object' ? JSON.stringify(info[k]) : String(info[k]));
          }).join(', ');
          return '<tr><td><strong>' + escapeHtml(name) + '</strong></td><td>' + (info.configured ? '<span class="badge badge-remediated">configured</span>' : '<span class="badge badge-false">not configured</span>') + '</td><td>' + escapeHtml(shortId(details || '-', 60)) + '</td><td><button class="btn btn-secondary btn-sm" onclick="testIntegration(\'' + escapeHtml(name) + '\')"' + (canAnalyst ? '' : ' disabled') + '>Test</button></td></tr>';
        }).join('') : emptyRow(4, 'No integrations reported', '', '&#128268;');
        target.innerHTML =
          '<div class="metrics-grid" style="margin-bottom:12px">' +
            '<article class="metric-card"><div class="metric-label">eBPF Mode</div><div class="metric-value" style="font-size:16px">' + escapeHtml(ebpf.mode || 'unavailable') + '</div><div class="change-neutral">available: ' + (ebpf.available ? 'yes' : 'no') + '</div></article>' +
            '<article class="metric-card"><div class="metric-label">GraphQL</div><div class="metric-value" style="font-size:16px">' + (graphql.available ? 'available' : 'not enabled') + '</div><div class="change-neutral">schema: ' + ((graphql.schema) ? 'yes' : 'no') + '</div></article>' +
            '<article class="metric-card"><div class="metric-label">DSPM Assets</div><div class="metric-value">' + escapeHtml((ext.dspm || {}).assets || 0) + '</div></article>' +
            '<article class="metric-card"><div class="metric-label">Policies</div><div class="metric-value">' + escapeHtml((ext.policies || {}).count || 0) + '</div><div class="change-neutral">OPA: ' + ((ext.policies || {}).opa_available ? 'available' : 'local subset') + '</div></article>' +
          '</div>' +
          '<div class="table-container"><table><thead><tr><th>Integration</th><th>Status</th><th>Details</th><th>Action</th></tr></thead><tbody>' + rows + '</tbody></table></div>' +
          '<div id="settingsIntegrationResult" class="form-hint" style="margin-top:8px">' + escapeHtml(ebpf.note || '') + '</div>';
      }
    } catch (err) {
      showToast(apiErrorText(err), 'error', 'Settings load failed');
    }
  }

  function availableScannersText(available) {
    var names = Object.keys(available || {}).filter(function (k) { return available[k]; });
    return names.length ? names.join(', ') : 'none detected on PATH';
  }

  async function saveSettings() {
    if (!requireRole('analyst', 'change settings.')) { loadSettings(); return; }
    try {
      var body = {
        alerting: {
          enabled: !!((byId('setAlertingEnabled') || {}).checked),
          min_severity: (byId('setMinSeverity') || {}).value || 'medium',
          email_enabled: !!((byId('setEmailAlerts') || {}).checked)
        },
        detection: {
          enable_entropy: !!((byId('setEntropy') || {}).checked),
          entropy_threshold: Number(((byId('setEntropyThreshold') || {}).value) || 3.5),
          enable_ml_detection: !!((byId('setMLDetection') || {}).checked),
          ml_min_confidence: Number(((byId('setMLConfidence') || {}).value) || 0.7),
          max_file_size_kb: Number(((byId('setMaxFileSize') || {}).value) || 512),
          verify_credentials: !!((byId('setVerifyCreds') || {}).checked),
          enable_external_scanners: !!((byId('setExternalScanners') || {}).checked)
        },
        notifications: {
          slack_enabled: !!((byId('setSlackAlerts') || {}).checked),
          teams_enabled: !!((byId('setTeamsAlerts') || {}).checked),
          webhook_enabled: !!((byId('setWebhookAlerts') || {}).checked)
        }
      };
      await apiPost('/api/settings/alert', body);
      showToast('Settings saved. Detection changes apply to new scanner runs; channel toggles are stored preferences.', 'success', 'Settings');
      loadSettings();
    } catch (err) {
      showToast(apiErrorText(err), 'error', 'Settings save failed');
    }
  }

  // ---------------------------------------------------------------------------
  // Compliance & Evidence Export
  // ---------------------------------------------------------------------------
  function renderComplianceReport(r) {
    var target = byId('complianceResult');
    if (!target) return;
    var sum = r.summary || {};
    var recs = r.recommendations || [];
    var critical = r.critical_findings_detail || [];
    target.innerHTML =
      '<div class="card" style="padding:14px">' +
        '<div class="detail-row"><span class="detail-label">Framework</span><span class="detail-value">' + escapeHtml(r.framework || '-') + '</span></div>' +
        '<div class="detail-row"><span class="detail-label">Generated</span><span class="detail-value">' + fmtDate(r.generated_at) + '</span></div>' +
        '<div class="detail-row"><span class="detail-label">Status</span><span class="detail-value">' + badge(r.compliance_status || 'unknown') + '</span></div>' +
        '<div class="detail-row"><span class="detail-label">Total Findings</span><span class="detail-value">' + escapeHtml(sum.total_findings || 0) + '</span></div>' +
        '<div class="detail-row"><span class="detail-label">Critical / High</span><span class="detail-value">' + escapeHtml(sum.critical_findings || 0) + ' / ' + escapeHtml(sum.high_findings || 0) + '</span></div>' +
        '<div class="detail-row"><span class="detail-label">Remediated</span><span class="detail-value">' + escapeHtml(sum.remediated_findings || 0) + ' (' + escapeHtml(sum.remediation_rate || 0) + '%)</span></div>' +
        '<div class="detail-row"><span class="detail-label">False Positives</span><span class="detail-value">' + escapeHtml(sum.false_positive_findings || 0) + '</span></div>' +
        '<div class="detail-row"><span class="detail-label">Critical Detail</span><span class="detail-value">' + (critical.length ? critical.map(function (c) { return escapeHtml((c.rule_name || '-') + ' @ ' + (c.file_path || '-') + ' (' + (c.github_username || 'unknown') + ')'); }).join('<br>') : 'None') + '</span></div>' +
        (recs.length ? '<div style="margin-top:10px"><strong>Recommendations</strong><ul style="margin:6px 0 0 18px;color:var(--text-secondary)">' + recs.map(function (rec) { return '<li>' + escapeHtml(rec) + '</li>'; }).join('') + '</ul></div>' : '') +
        '<p class="form-hint" style="margin-top:8px">' + escapeHtml(r.note || '') + '</p>' +
      '</div>';
  }

  async function generateComplianceReport() {
    var framework = (byId('complianceFramework') || {}).value || 'gdpr';
    var start = (byId('complianceStart') || {}).value || null;
    var end = (byId('complianceEnd') || {}).value || null;
    var target = byId('complianceResult');
    if (target) showLoading(target, 'Generating ' + framework.toUpperCase() + ' report...');
    try {
      var report = await apiPost('/api/compliance-report', { framework: framework, period_start: start, period_end: end });
      renderComplianceReport(report);
      showToast(framework.toUpperCase() + ' compliance report generated', 'success');
    } catch (err) {
      if (target) showError(target, err, 'Report generation failed');
      showToast(apiErrorText(err), 'error', 'Report generation failed');
    }
  }

  async function exportEvidencePackage() {
    try {
      var pkg = await apiGet('/api/export/evidence-package');
      downloadJsonObject(pkg, 'gitshield-evidence-package.json');
      showToast('Evidence package downloaded (JSON)', 'success');
    } catch (err) {
      showToast(apiErrorText(err), 'error', 'Evidence export failed');
    }
  }

  function downloadJsonObject(data, filename) {
    var blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
    triggerBrowserDownload(blob, filename || 'download.json');
  }

  async function downloadJson(endpoint, filename) {
    try {
      var data = await apiGet(endpoint);
      downloadJsonObject(data, filename);
      showToast('Downloaded ' + (filename || 'JSON'), 'success');
    } catch (err) {
      showToast(apiErrorText(err), 'error', 'Download failed');
    }
  }

  // ---------------------------------------------------------------------------
  // Push Protection
  // ---------------------------------------------------------------------------
  async function runPushProtectionScan() {
    var filePath = ((byId('pushFilePath') || {}).value || 'sample.txt').trim() || 'sample.txt';
    var content = (byId('pushContent') || {}).value || '';
    var result = byId('pushResult');
    var findingsEl = byId('pushFindings');
    if (!content.trim()) {
      showToast('Paste content to scan first.', 'warning');
      return;
    }
    if (result) result.textContent = 'Scanning ' + filePath + '...';
    try {
      var res = await apiPost('/api/push-protection/scan', { file_path: filePath, content: content });
      var blocked = res.blocked === true;
      if (result) {
        result.textContent = (blocked ? 'BLOCKED: ' : 'ALLOWED: ') + (res.message || '') + ' (' + ((res.findings || []).length) + ' finding(s))';
        result.style.color = blocked ? 'var(--danger)' : 'var(--success)';
      }
      if (findingsEl) {
        var fs = res.findings || [];
        findingsEl.textContent = fs.length ? JSON.stringify(fs, null, 2) : 'No secrets detected in the provided content.';
      }
      showToast(blocked ? 'Push blocked by push protection.' : 'Push allowed: no blocking secrets.', blocked ? 'error' : 'success');
    } catch (err) {
      if (result) { result.textContent = 'Error: ' + apiErrorText(err); result.style.color = 'var(--danger)'; }
      showToast(apiErrorText(err), 'error', 'Push protection scan failed');
    }
  }


  // ---------------------------------------------------------------------------
  // CI/CD / API / SOC
  // ---------------------------------------------------------------------------
  async function loadDevops() {
    var target = byId('devopsContent');
    if (!target) return;
    showLoading(target, 'Loading deployment status...');
    try {
      var results = await Promise.all([
        apiGet('/api/devops/status'),
        apiGet('/api/integrations/status').catch(function () { return {}; })
      ]);
      var d = results[0] || {};
      var integrations = results[1] || {};
      var configuredChannels = Object.keys(integrations).filter(function (k) { return integrations[k] && integrations[k].configured; });
      var socReady = ['slack', 'teams', 'email', 'siem'].filter(function (k) { return integrations[k] && integrations[k].configured; });
      setText('devCicd', d.cicd && d.cicd.available ? 'Available' : 'Missing');
      setText('devDocker', d.docker && d.docker.dockerfile ? (d.docker.compose ? 'Compose + Dockerfile' : 'Dockerfile') : 'Missing');
      setText('devApi', d.api && d.api.base_url ? 'Ready' : 'Unavailable');
      setText('devSoc', socReady.length ? socReady.join('/') + ' configured' : 'Not configured');

      var stages = (d.cicd && d.cicd.stages) || [];
      var endpoints = (d.api && d.api.key_endpoints) || [];
      var notify = d.notifications || {};
      target.innerHTML =
        '<article class="card" style="margin-bottom:16px"><header class="card-header"><h3 class="card-title">Pipeline &amp; Containers</h3></header><div class="card-body">' +
          '<div class="detail-row"><span class="detail-label">CI/CD</span><span class="detail-value">' + escapeHtml((d.cicd && d.cicd.provider) || '-') + ' &middot; ' + escapeHtml((d.cicd && d.cicd.path) || '-') + '</span></div>' +
          '<div class="detail-row"><span class="detail-label">Pipeline Stages</span><span class="detail-value">' + (stages.length ? stages.map(escapeHtml).join(' &rarr; ') : '-') + '</span></div>' +
          '<div class="detail-row"><span class="detail-label">Docker</span><span class="detail-value">Dockerfile: ' + (d.docker && d.docker.dockerfile ? 'yes' : 'no') + ' &middot; Compose: ' + (d.docker && d.docker.compose ? 'yes' : 'no') + ' &middot; Services: ' + escapeHtml(((d.docker && d.docker.compose_services) || []).join(', ') || '-') + '</span></div>' +
          '<div class="detail-row"><span class="detail-label">Quick Start</span><span class="detail-value"><code>' + escapeHtml((d.docker && d.docker.quick_start) || '-') + '</code></span></div>' +
          '<div class="detail-row"><span class="detail-label">Kubernetes</span><span class="detail-value">Manifests: ' + (d.kubernetes && d.kubernetes.k8s_manifests ? 'yes' : 'no') + ' &middot; Helm chart: ' + (d.kubernetes && d.kubernetes.helm_chart ? 'yes' : 'no') + ' &middot; Paths: ' + escapeHtml(((d.kubernetes && d.kubernetes.paths) || []).join(', ') || '-') + '</span></div>' +
          '<div class="detail-row"><span class="detail-label">Auth</span><span class="detail-value">' + escapeHtml((d.api && d.api.auth) || '-') + '</span></div>' +
          '<div class="detail-row"><span class="detail-label">Configured Integrations</span><span class="detail-value">' + (configuredChannels.length ? configuredChannels.map(escapeHtml).join(', ') : 'none') + '</span></div>' +
        '</div></article>' +
        '<article class="card" style="margin-bottom:16px"><header class="card-header"><h3 class="card-title">Key API Endpoints</h3></header><div class="card-body"><div class="table-container"><table>' +
          '<thead><tr><th>Method</th><th>Path</th><th>Description</th></tr></thead><tbody>' +
          (endpoints.length ? endpoints.map(function (e) {
            return '<tr><td>' + badge(e.method || 'GET') + '</td><td><code>' + escapeHtml(e.path || '') + '</code></td><td>' + escapeHtml(e.desc || '') + '</td></tr>';
          }).join('') : emptyRow(3, 'No endpoint metadata', '', 'OPS')) +
        '</tbody></table></div></div></article>' +
        '<article class="card"><header class="card-header"><h3 class="card-title">SOC / SIEM Notification Channels</h3></header><div class="card-body"><div class="table-container"><table>' +
          '<thead><tr><th>Channel</th><th>Environment Variables</th><th>Type</th><th>Purpose</th></tr></thead><tbody>' +
          (Object.keys(notify).length ? Object.keys(notify).map(function (k) {
            var n = notify[k] || {};
            return '<tr><td>' + escapeHtml(k) + '</td><td><code>' + escapeHtml(n.env || '-') + '</code></td><td>' + escapeHtml(n.type || (n.types || []).join(', ') || '-') + '</td><td>' + escapeHtml(n.purpose || '-') + '</td></tr>';
          }).join('') : emptyRow(4, 'No notification metadata', '', 'OPS')) +
        '</tbody></table></div></div></article>';
    } catch (err) {
      showError(target, err, 'Failed to load devops status');
    }
  }

  // ---------------------------------------------------------------------------
  // NHI Governance
  // ---------------------------------------------------------------------------
  async function loadNHI() {
    var target = byId('nhiContent');
    if (!target) return;
    showLoading(target, 'Loading NHI governance...');
    try {
      var results = await Promise.all([
        apiGet('/api/nhi/summary').catch(function () { return {}; }),
        apiGet('/api/nhi/inventory').catch(function () { return { items: [] }; }),
        apiGet('/api/nhi/governance-report').catch(function () { return null; })
      ]);
      var s = results[0] || {};
      var items = (results[1] && results[1].items) || [];
      var report = results[2];
      var html = '<div class="metrics-grid" style="margin-bottom:16px">' +
        '<article class="metric-card"><div class="metric-label">Total Credentials</div><div class="metric-value">' + escapeHtml(s.total_credentials || 0) + '</div></article>' +
        '<article class="metric-card"><div class="metric-label">Active Live</div><div class="metric-value" style="color:var(--danger)">' + escapeHtml(s.active_live || 0) + '</div></article>' +
        '<article class="metric-card"><div class="metric-label">Critical</div><div class="metric-value" style="color:var(--warning)">' + escapeHtml(s.critical || 0) + '</div></article>' +
        '<article class="metric-card"><div class="metric-label">Due for Rotation</div><div class="metric-value" style="color:var(--info)">' + escapeHtml(s.due_for_rotation || 0) + '</div></article>' +
        '</div>' +
        '<article class="card" style="margin-bottom:16px"><header class="card-header"><h3 class="card-title">NHI Inventory</h3></header><div class="card-body"><div class="table-container"><table>' +
        '<thead><tr><th>NHI ID</th><th>Name</th><th>Type</th><th>Owner Service</th><th>Owner Team</th><th>Criticality</th><th>Live</th><th>Revoked</th><th>Rotation Due</th></tr></thead><tbody>' +
        (items.length ? items.map(function (c) {
          return '<tr><td><code>' + escapeHtml(shortId(c.nhi_id || '-', 18)) + '</code></td><td>' + escapeHtml(c.name || '-') + '</td>' +
            '<td>' + escapeHtml(c.credential_type || '-') + '</td><td>' + escapeHtml(c.owner_service || '-') + '</td>' +
            '<td>' + escapeHtml(c.owner_team || '-') + '</td><td>' + sevBadge(c.criticality || 'low') + '</td>' +
            '<td>' + (c.is_live ? '<span class="badge badge-reopened">live</span>' : 'no') + '</td>' +
            '<td>' + (c.revoked ? 'yes' : 'no') + '</td><td>' + fmtDate(c.rotation_due) + '</td></tr>';
        }).join('') : emptyRow(9, 'No NHI credentials inventoried', 'Non-human credentials discovered from findings appear here', '&#129302;')) +
        '</tbody></table></div></div></article>';
      if (report) {
        html += '<article class="card"><header class="card-header"><h3 class="card-title">Governance Report</h3></header><div class="card-body">' +
          '<pre style="white-space:pre-wrap;font-size:12px;color:#d8dde5;max-height:320px;overflow:auto">' + escapeHtml(JSON.stringify(report, null, 2)) + '</pre></div></article>';
      }
      target.innerHTML = html;
    } catch (err) {
      showError(target, err, 'Failed to load NHI governance');
    }
  }

  // ---------------------------------------------------------------------------
  // Incident Campaigns
  // ---------------------------------------------------------------------------
  async function loadIncidents() {
    var target = byId('incidentsContent');
    if (!target) return;
    showLoading(target, 'Loading incident campaigns...');
    try {
      var data = await apiGet('/api/incidents');
      var items = data.items || [];
      var canAnalyst = hasRole('analyst');
      target.innerHTML =
        '<article class="card" style="margin-bottom:16px"><header class="card-header"><h3 class="card-title">Create Campaign</h3></header><div class="card-body">' +
          '<div class="inline-form">' +
            '<input id="incidentName" class="form-input" placeholder="Campaign name" aria-label="Campaign name">' +
            '<input id="incidentDescription" class="form-input" placeholder="Description" aria-label="Description">' +
            '<select id="incidentPriority" class="form-select" aria-label="Priority"><option value="medium">Medium</option><option value="high">High</option><option value="critical">Critical</option><option value="low">Low</option></select>' +
            '<button class="btn btn-primary" onclick="createIncident()"' + (canAnalyst ? '' : ' disabled') + '>Create</button>' +
          '</div>' +
          '<p class="form-hint" style="margin-top:8px">Campaigns group related findings for coordinated response. Creating a campaign requires analyst or admin role.</p>' +
        '</div></article>' +
        '<article class="card"><header class="card-header"><h3 class="card-title">Campaigns</h3></header><div class="card-body"><div class="table-container"><table>' +
        '<thead><tr><th>ID</th><th>Name</th><th>Status</th><th>Priority</th><th>Assignee</th><th>Progress</th><th>Open</th><th>Overdue</th><th>Created</th><th>Action</th></tr></thead><tbody>' +
        (items.length ? items.map(function (c) {
          return '<tr><td>' + escapeHtml(c.id) + '</td><td>' + escapeHtml(c.name || '-') + '</td>' +
            '<td>' + statusBadge(c.status || 'open') + '</td><td>' + sevBadge(c.priority || 'medium') + '</td>' +
            '<td>' + escapeHtml(c.assignee || '-') + '</td>' +
            '<td>' + escapeHtml(c.remediated_findings || 0) + '/' + escapeHtml(c.total_findings || 0) + ' (' + escapeHtml(c.remediation_rate || 0) + '%)</td>' +
            '<td>' + escapeHtml(c.open_findings || 0) + '</td>' +
            '<td>' + (c.overdue ? '<span class="badge badge-reopened">overdue</span>' : 'no') + '</td>' +
            '<td>' + fmtDate(c.created_at) + '</td>' +
            '<td><button class="btn btn-secondary btn-sm" onclick="openIncidentDetail(' + Number(c.id) + ')">View</button></td></tr>';
        }).join('') : emptyRow(10, 'No incident campaigns', 'Create a campaign to coordinate remediation', '&#127919;')) +
        '</tbody></table></div></div></article>';
    } catch (err) {
      showError(target, err, 'Failed to load incident campaigns');
    }
  }

  async function createIncident() {
    if (!requireRole('analyst', 'create incident campaigns.')) return;
    var name = ((byId('incidentName') || {}).value || '').trim();
    if (!name) { showToast('Campaign name is required.', 'warning'); return; }
    try {
      var res = await apiPost('/api/incidents', {
        name: name,
        description: ((byId('incidentDescription') || {}).value || '').trim(),
        priority: (byId('incidentPriority') || {}).value || 'medium',
        sla_days: 7
      });
      showToast('Incident campaign created', 'success');
      loadIncidents();
    } catch (err) {
      showToast(apiErrorText(err), 'error', 'Create campaign failed');
    }
  }

  async function openIncidentDetail(campaignId) {
    try {
      var data = await apiGet('/api/incidents/' + Number(campaignId));
      var c = data.campaign || {};
      var findings = data.findings || [];
      var body = '<div class="detail-row"><span class="detail-label">Name</span><span class="detail-value">' + escapeHtml(c.name || '-') + '</span></div>' +
        '<div class="detail-row"><span class="detail-label">Status</span><span class="detail-value">' + statusBadge(c.status || '-') + '</span></div>' +
        '<div class="detail-row"><span class="detail-label">Priority</span><span class="detail-value">' + sevBadge(c.priority || 'medium') + '</span></div>' +
        '<div class="detail-row"><span class="detail-label">Assignee</span><span class="detail-value">' + escapeHtml(c.assignee || '-') + '</span></div>' +
        '<div class="detail-row"><span class="detail-label">Progress</span><span class="detail-value">' + escapeHtml(c.remediated_findings || 0) + '/' + escapeHtml(c.total_findings || 0) + ' remediated</span></div>' +
        '<div class="detail-row"><span class="detail-label">Description</span><span class="detail-value">' + escapeHtml(c.description || '-') + '</span></div>' +
        '<h4 style="margin:14px 0 8px">Findings (' + findings.length + ')</h4>' +
        (findings.length ? '<div class="table-container"><table><thead><tr><th>Finding</th><th>Rule</th><th>Status</th></tr></thead><tbody>' +
          findings.map(function (f) {
            return '<tr><td>#' + escapeHtml(f.finding_id || f.id || '-') + '</td><td>' + escapeHtml(f.rule_name || f.rule_id || '-') + '</td><td>' + statusBadge(f.status || f.campaign_status || 'open') + '</td></tr>';
          }).join('') + '</tbody></table></div>' : '<p class="form-hint">No findings attached yet.</p>');
      openDetailModal('Campaign: ' + (c.name || campaignId), body);
    } catch (err) {
      showToast(apiErrorText(err), 'error', 'Campaign detail failed');
    }
  }

  // ---------------------------------------------------------------------------
  // SLA & On-call
  // ---------------------------------------------------------------------------
  async function loadSLA() {
    var target = byId('slaContent');
    if (!target) return;
    showLoading(target, 'Loading SLA report...');
    try {
      var results = await Promise.all([
        apiGet('/api/sla/report').catch(function () { return null; }),
        apiGet('/api/on-call').catch(function () { return null; })
      ]);
      var r = results[0];
      var oncall = results[1];
      var canAnalyst = hasRole('analyst');
      var html = '';
      if (r) {
        var bySev = r.by_severity || {};
        var breaches = r.breaches_by_severity || {};
        var thresholds = r.thresholds_hours || {};
        html += '<div class="metrics-grid" style="margin-bottom:16px">' +
          '<article class="metric-card"><div class="metric-label">Avg MTTD (h)</div><div class="metric-value">' + (r.average_mttd_hours !== null && r.average_mttd_hours !== undefined ? Number(r.average_mttd_hours).toFixed(2) : '-') + '</div></article>' +
          '<article class="metric-card"><div class="metric-label">Avg MTTR (h)</div><div class="metric-value">' + (r.average_mttr_hours !== null && r.average_mttr_hours !== undefined ? Number(r.average_mttr_hours).toFixed(2) : '-') + '</div></article>' +
          '<article class="metric-card"><div class="metric-label">SLA Compliance</div><div class="metric-value" style="color:var(--warning)">' + escapeHtml(r.sla_compliance_rate || 0) + '%</div></article>' +
          '<article class="metric-card"><div class="metric-label">Open Breaches</div><div class="metric-value" style="color:var(--danger)">' + escapeHtml(r.open_findings_breached_sla || 0) + '</div></article>' +
          '</div>' +
          '<article class="card" style="margin-bottom:16px"><header class="card-header"><h3 class="card-title">SLA by Severity</h3></header><div class="card-body"><div class="table-container"><table>' +
          '<thead><tr><th>Severity</th><th>Findings</th><th>Breaches</th><th>Threshold (hours)</th></tr></thead><tbody>' +
          ['critical', 'high', 'medium', 'low'].map(function (sev) {
            return '<tr><td>' + sevBadge(sev) + '</td><td>' + escapeHtml(bySev[sev] || 0) + '</td><td>' + escapeHtml(breaches[sev] || 0) + '</td><td>' + escapeHtml(thresholds[sev] !== undefined ? thresholds[sev] : '-') + '</td></tr>';
          }).join('') +
          '</tbody></table></div><p class="form-hint" style="margin-top:8px">Totals: ' + escapeHtml(r.total_findings || 0) + ' findings, ' + escapeHtml(r.findings_breached_sla || 0) + ' breached SLA, ' + escapeHtml(r.late_remediated_findings || 0) + ' late remediations.</p></div></article>';
      } else {
        html += '<article class="card"><div class="card-body"><p class="form-hint">SLA report unavailable.</p></div></article>';
      }
      if (oncall) {
        html += '<article class="card"><header class="card-header"><h3 class="card-title">On-call &amp; Escalations</h3>' +
          '<div class="card-actions"><button class="btn btn-secondary btn-sm" onclick="rotateOncall()"' + (canAnalyst ? '' : ' disabled') + '>Rotate On-call</button></div></header><div class="card-body">' +
          '<div class="detail-row"><span class="detail-label">Current On-call</span><span class="detail-value">' + escapeHtml(oncall.current_oncall || '-') + '</span></div>' +
          '<div class="detail-row"><span class="detail-label">Next On-call</span><span class="detail-value">' + escapeHtml(oncall.next_oncall || '-') + '</span></div>' +
          '<div class="detail-row"><span class="detail-label">Members</span><span class="detail-value">' + escapeHtml((oncall.members || []).join(', ') || '-') + '</span></div>' +
          '<div class="detail-row"><span class="detail-label">Last Rotated</span><span class="detail-value">' + fmtDate(oncall.last_rotated_at) + '</span></div>' +
          '<h4 style="margin:12px 0 8px">Open Escalations (' + ((oncall.open_escalations || []).length) + ')</h4>' +
          '<div class="table-container"><table><thead><tr><th>Finding</th><th>Rule</th><th>Severity</th><th>Level</th><th>Status</th></tr></thead><tbody>' +
          ((oncall.open_escalations || []).length ? oncall.open_escalations.map(function (e) {
            return '<tr><td>#' + escapeHtml(e.finding_id || '-') + '</td><td>' + escapeHtml(e.rule_name || '-') + '</td><td>' + sevBadge(e.severity || 'medium') + '</td><td>' + escapeHtml(e.level || e.escalation_level || '-') + '</td><td>' + statusBadge(e.status || 'open') + '</td></tr>';
          }).join('') : emptyRow(5, 'No open escalations', '', '&#9201;')) +
          '</tbody></table></div></div></article>';
      }
      target.innerHTML = html;
    } catch (err) {
      showError(target, err, 'Failed to load SLA report');
    }
  }

  async function rotateOncall() {
    if (!requireRole('analyst', 'rotate on-call assignment.')) return;
    try {
      var res = await apiPost('/api/on-call/rotate', {});
      showToast('On-call rotated (index ' + (res && res.current_index) + ')', 'success');
      loadSLA();
    } catch (err) {
      showToast(apiErrorText(err), 'error', 'On-call rotation failed');
    }
  }

  // ---------------------------------------------------------------------------
  // Remediation
  // ---------------------------------------------------------------------------
  async function loadRemediation() {
    var target = byId('remediationContent');
    if (!target) return;
    showLoading(target, 'Loading remediation actions...');
    try {
      var data = await apiGet('/api/remediation/actions');
      var items = data.items || [];
      var canAnalyst = hasRole('analyst');
      target.innerHTML =
        '<article class="card" style="margin-bottom:16px"><header class="card-header"><h3 class="card-title">Create Remediation Plan</h3></header><div class="card-body">' +
          '<div class="inline-form">' +
            '<input id="remediationFindingId" class="form-input" type="number" min="1" placeholder="Finding ID" aria-label="Finding ID">' +
            '<input id="remediationNotes" class="form-input" placeholder="Notes (optional)" aria-label="Notes">' +
            '<button class="btn btn-primary" onclick="createRemediationPlan()"' + (canAnalyst ? '' : ' disabled') + '>Create Plan</button>' +
          '</div>' +
          '<p class="form-hint" style="margin-top:8px">Requests are sent to REMEDIATION_WEBHOOK_URL when configured; otherwise the plan is recorded as manual_required.</p>' +
        '</div></article>' +
        '<article class="card"><header class="card-header"><h3 class="card-title">Remediation Actions</h3></header><div class="card-body"><div class="table-container"><table>' +
        '<thead><tr><th>ID</th><th>Finding</th><th>Rule</th><th>Severity</th><th>Repo</th><th>File</th><th>Status</th><th>Detail</th><th>Created</th></tr></thead><tbody>' +
        (items.length ? items.map(function (a) {
          return '<tr><td>' + escapeHtml(a.id || a.action_id || '-') + '</td><td>#' + escapeHtml(a.finding_id || '-') + '</td>' +
            '<td>' + escapeHtml(a.rule_name || '-') + '</td><td>' + sevBadge(a.severity || 'low') + '</td>' +
            '<td>' + escapeHtml(a.repo_full_name || '-') + '</td><td>' + escapeHtml(a.file_path || '-') + '</td>' +
            '<td>' + statusBadge(a.status || 'unknown') + '</td>' +
            '<td title="' + escapeHtml(a.detail || a.message || '') + '">' + escapeHtml(shortId(a.detail || a.message || a.action_type || '-', 50)) + '</td>' +
            '<td>' + fmtDate(a.created_at) + '</td></tr>';
        }).join('') : emptyRow(9, 'No remediation actions', 'Create a remediation plan for a finding', '&#128295;')) +
        '</tbody></table></div></div></article>';
    } catch (err) {
      showError(target, err, 'Failed to load remediation actions');
    }
  }

  async function createRemediationPlan() {
    if (!requireRole('analyst', 'create remediation plans.')) return;
    var fid = Number(((byId('remediationFindingId') || {}).value || '').trim());
    if (!fid) { showToast('Enter a valid finding ID.', 'warning'); return; }
    try {
      var res = await apiPost('/api/findings/' + fid + '/remediate', { action: 'mark_remediated', notes: ((byId('remediationNotes') || {}).value || '').trim(), actor: State.user && State.user.id });
      showToast('Remediation plan recorded for finding #' + fid + (res && res.status ? ' (' + res.status + ')' : ''), 'success');
      loadRemediation();
    } catch (err) {
      showToast(apiErrorText(err), 'error', 'Remediation plan failed');
    }
  }

  // ---------------------------------------------------------------------------
  // Integrations
  // ---------------------------------------------------------------------------
  async function loadIntegrations() {
    var target = byId('integrationsContent');
    if (!target) return;
    showLoading(target, 'Loading integration status...');
    try {
      var data = await apiGet('/api/integrations/status');
      var names = Object.keys(data || {});
      var canAnalyst = hasRole('analyst');
      target.innerHTML =
        '<article class="card" style="margin-bottom:16px"><header class="card-header"><h3 class="card-title">Delivery Channels</h3>' +
          '<div class="card-actions"><button class="btn btn-primary btn-sm" onclick="testAllIntegrations()"' + (canAnalyst ? '' : ' disabled') + '>Test All</button></div></header>' +
          '<div class="card-body"><div class="table-container"><table>' +
          '<thead><tr><th>Channel</th><th>Configured</th><th>Details</th><th>Action</th></tr></thead><tbody>' +
          (names.length ? names.map(function (name) {
            var info = data[name] || {};
            var details = Object.keys(info).filter(function (k) { return k !== 'configured'; }).map(function (k) {
              return k + ': ' + (typeof info[k] === 'object' ? JSON.stringify(info[k]) : String(info[k]));
            }).join(', ');
            return '<tr><td><strong>' + escapeHtml(name) + '</strong></td><td>' + (info.configured ? '<span class="badge badge-remediated">configured</span>' : '<span class="badge badge-false">not configured</span>') + '</td>' +
              '<td>' + escapeHtml(shortId(details || '-', 70)) + '</td>' +
              '<td><button class="btn btn-secondary btn-sm" onclick="testIntegration(\'' + escapeHtml(name) + '\')"' + (canAnalyst ? '' : ' disabled') + '>Test</button></td></tr>';
          }).join('') : emptyRow(4, 'No integrations reported', '', '&#128268;')) +
          '</tbody></table></div><div id="integrationTestResult" class="form-hint" style="margin-top:10px"></div></div></article>';
    } catch (err) {
      showError(target, err, 'Failed to load integrations');
    }
  }

  async function testIntegration(name) {
    if (!requireRole('analyst', 'test integrations.')) return;
    var out = byId('integrationTestResult');
    if (out) out.textContent = 'Testing ' + name + '...';
    try {
      var res = await apiPost('/api/integrations/test', { channel: name });
      var text = (res && res.message) || JSON.stringify(res);
      if (out) out.textContent = text;
      var settingsOut = byId('settingsIntegrationResult');
      if (settingsOut) settingsOut.textContent = name + ': ' + text;
      showToast(text, 'info', 'Integration test');
    } catch (err) {
      if (out) out.textContent = 'Error: ' + apiErrorText(err);
      showToast(apiErrorText(err), 'error', 'Integration test failed');
    }
  }

  async function testAllIntegrations() {
    if (!requireRole('analyst', 'test integrations.')) return;
    var out = byId('integrationTestResult');
    if (out) out.textContent = 'Testing all channels...';
    try {
      var res = await apiPost('/api/integrations/test', { channel: 'all' });
      if (out) out.textContent = (res && res.message) || JSON.stringify(res);
      showToast((res && res.message) || 'Integration tests complete', 'info', 'Integration test');
    } catch (err) {
      if (out) out.textContent = 'Error: ' + apiErrorText(err);
      showToast(apiErrorText(err), 'error', 'Integration test failed');
    }
  }

  // ---------------------------------------------------------------------------
  // Detection Rules
  // ---------------------------------------------------------------------------
  async function loadRules() {
    var target = byId('rulesContent');
    if (!target) return;
    showLoading(target, 'Loading detection rules...');
    try {
      var data = await apiGet('/api/detection/rules');
      var items = data.items || [];
      var customCount = data.custom_rules_count || 0;
      var canAnalyst = hasRole('analyst');
      target.innerHTML =
        '<div class="metrics-grid" style="margin-bottom:16px">' +
          '<article class="metric-card"><div class="metric-label">Total Rules</div><div class="metric-value">' + escapeHtml(items.length) + '</div></article>' +
          '<article class="metric-card"><div class="metric-label">Custom Rules</div><div class="metric-value">' + escapeHtml(customCount) + '</div></article>' +
        '</div>' +
        '<article class="card" style="margin-bottom:16px"><header class="card-header"><h3 class="card-title">Create Custom Rule</h3></header><div class="card-body">' +
          '<div class="inline-form">' +
            '<input id="ruleId" class="form-input" placeholder="Rule ID (e.g. CUST-001)" aria-label="Rule ID">' +
            '<input id="ruleName" class="form-input" placeholder="Name" aria-label="Name">' +
            '<input id="ruleCategory" class="form-input" placeholder="Category" aria-label="Category">' +
            '<select id="ruleSeverity" class="form-select" aria-label="Severity"><option value="low">Low</option><option value="medium">Medium</option><option value="high">High</option><option value="critical">Critical</option></select>' +
            '<input id="rulePattern" class="form-input" placeholder="Regex pattern" aria-label="Pattern">' +
            '<button class="btn btn-primary" onclick="createRule()"' + (canAnalyst ? '' : ' disabled') + '>Add Rule</button>' +
          '</div>' +
          '<div class="inline-form" style="margin-top:10px">' +
            '<input id="ruleTestContent" class="form-input" placeholder="Sample content to test all rules" aria-label="Sample content">' +
            '<button class="btn btn-secondary" onclick="testRuleContent()">Test Detection</button>' +
          '</div>' +
          '<div id="ruleTestResult" class="form-hint" style="margin-top:8px"></div>' +
        '</div></article>' +
        '<article class="card"><header class="card-header"><h3 class="card-title">Rules</h3></header><div class="card-body"><div class="table-container"><table>' +
        '<thead><tr><th>ID</th><th>Name</th><th>Category</th><th>Severity</th><th>Pattern</th></tr></thead><tbody>' +
        (items.length ? items.map(function (r) {
          return '<tr><td><code>' + escapeHtml(r.id || '-') + '</code></td><td>' + escapeHtml(r.name || '-') + '</td>' +
            '<td>' + escapeHtml(r.category || '-') + '</td><td>' + sevBadge(r.severity || 'low') + '</td>' +
            '<td><code title="' + escapeHtml(r.pattern || '') + '">' + escapeHtml(shortId(r.pattern || '-', 70)) + '</code></td></tr>';
        }).join('') : emptyRow(5, 'No detection rules', '', '&#129514;')) +
        '</tbody></table></div></div></article>';
    } catch (err) {
      showError(target, err, 'Failed to load detection rules');
    }
  }

  async function createRule() {
    if (!requireRole('analyst', 'create detection rules.')) return;
    var body = {
      id: ((byId('ruleId') || {}).value || '').trim(),
      name: ((byId('ruleName') || {}).value || '').trim(),
      category: ((byId('ruleCategory') || {}).value || '').trim(),
      severity: ((byId('ruleSeverity') || {}).value || 'medium'),
      pattern: ((byId('rulePattern') || {}).value || '').trim()
    };
    if (!body.id || !body.name || !body.category || !body.pattern) {
      showToast('Rule ID, name, category, and pattern are required.', 'warning');
      return;
    }
    try {
      await apiPost('/api/detection/rules', body);
      showToast('Custom rule created', 'success');
      loadRules();
    } catch (err) {
      showToast(apiErrorText(err), 'error', 'Rule creation failed');
    }
  }

  async function testRuleContent() {
    var content = ((byId('ruleTestContent') || {}).value || '').trim();
    var out = byId('ruleTestResult');
    if (!content) { showToast('Enter sample content to test.', 'warning'); return; }
    try {
      var res = await apiPost('/api/detection/rules/test', { content: content, file_path: 'sample.txt' });
      var findings = res.findings || [];
      if (out) out.textContent = 'Matches: ' + (res.count || findings.length) + (findings.length ? ' - ' + findings.map(function (f) { return (f.rule_name || f.rule_id || 'match'); }).join(', ') : '');
      showToast('Detection test complete: ' + (res.count || findings.length) + ' match(es)', 'info');
    } catch (err) {
      if (out) out.textContent = 'Error: ' + apiErrorText(err);
      showToast(apiErrorText(err), 'error', 'Detection test failed');
    }
  }

  // ---------------------------------------------------------------------------
  // Post-Incident Reviews
  // ---------------------------------------------------------------------------
  async function loadPostIncident() {
    var target = byId('postincidentContent');
    if (!target) return;
    showLoading(target, 'Loading post-incident reviews...');
    try {
      var data = await apiGet('/api/post-incident-reviews');
      var items = data.items || [];
      var canAnalyst = hasRole('analyst');
      target.innerHTML =
        '<article class="card" style="margin-bottom:16px"><header class="card-header"><h3 class="card-title">New Post-Incident Review</h3></header><div class="card-body">' +
          '<div class="inline-form">' +
            '<input id="pirTitle" class="form-input" placeholder="Incident title" aria-label="Incident title">' +
            '<select id="pirSeverity" class="form-select" aria-label="Severity"><option value="high">High</option><option value="critical">Critical</option><option value="medium">Medium</option><option value="low">Low</option></select>' +
            '<input id="pirFindingId" class="form-input" type="number" min="1" placeholder="Finding ID (optional)" aria-label="Finding ID">' +
          '</div>' +
          '<div class="inline-form" style="margin-top:10px">' +
            '<input id="pirRootCause" class="form-input" placeholder="Root cause" aria-label="Root cause">' +
            '<input id="pirLessons" class="form-input" placeholder="Lessons learned" aria-label="Lessons learned">' +
            '<input id="pirActions" class="form-input" placeholder="Preventive actions" aria-label="Preventive actions">' +
            '<button class="btn btn-primary" onclick="createPIR()"' + (canAnalyst ? '' : ' disabled') + '>Save Review</button>' +
          '</div>' +
        '</div></article>' +
        '<article class="card"><header class="card-header"><h3 class="card-title">Reviews</h3></header><div class="card-body"><div class="table-container"><table>' +
        '<thead><tr><th>Review ID</th><th>Title</th><th>Severity</th><th>Status</th><th>Root Cause</th><th>Lessons Learned</th><th>Preventive Actions</th><th>Created</th></tr></thead><tbody>' +
        (items.length ? items.map(function (r) {
          return '<tr><td><code>' + escapeHtml(shortId(r.review_id || '-', 14)) + '</code></td><td>' + escapeHtml(r.incident_title || '-') + '</td>' +
            '<td>' + sevBadge(r.severity || 'medium') + '</td><td>' + statusBadge(r.status || 'open') + '</td>' +
            '<td>' + escapeHtml(shortId(r.root_cause || '-', 45)) + '</td><td>' + escapeHtml(shortId(r.lessons_learned || '-', 45)) + '</td>' +
            '<td>' + escapeHtml(shortId(r.preventive_actions || '-', 45)) + '</td><td>' + fmtDate(r.created_at) + '</td></tr>';
        }).join('') : emptyRow(8, 'No post-incident reviews', 'Capture root cause and preventive actions after an incident', 'PIR')) +
        '</tbody></table></div></div></article>';
    } catch (err) {
      showError(target, err, 'Failed to load post-incident reviews');
    }
  }

  async function createPIR() {
    if (!requireRole('analyst', 'create post-incident reviews.')) return;
    var title = ((byId('pirTitle') || {}).value || '').trim();
    if (!title) { showToast('Incident title is required.', 'warning'); return; }
    var fidRaw = ((byId('pirFindingId') || {}).value || '').trim();
    try {
      await apiPost('/api/post-incident-reviews', {
        incident_title: title,
        severity: (byId('pirSeverity') || {}).value || 'high',
        finding_id: fidRaw ? Number(fidRaw) : null,
        root_cause: ((byId('pirRootCause') || {}).value || '').trim(),
        lessons_learned: ((byId('pirLessons') || {}).value || '').trim(),
        preventive_actions: ((byId('pirActions') || {}).value || '').trim(),
        status: 'open'
      });
      showToast('Post-incident review saved', 'success');
      loadPostIncident();
    } catch (err) {
      showToast(apiErrorText(err), 'error', 'Save review failed');
    }
  }


  // ---------------------------------------------------------------------------
  // Evidence & SBOM
  // ---------------------------------------------------------------------------
  async function loadEvidence() {
    var target = byId('evidenceContent');
    if (!target) return;
    showLoading(target, 'Loading evidence summary and ledger...');
    try {
      var results = await Promise.all([
        apiGet('/api/evidence/summary').catch(function () { return {}; }),
        apiGet('/api/evidence/ledger?limit=50').catch(function () { return { items: [] }; }),
        apiGet('/api/evidence/ledger/verify').catch(function () { return null; })
      ]);
      var s = results[0] || {};
      var ledger = (results[1] && results[1].items) || [];
      var verify = results[2];
      var canAnalyst = hasRole('analyst');
      var verifyHtml = verify
        ? '<div class="detail-row"><span class="detail-label">Chain Status</span><span class="detail-value">' +
          (verify.valid === false ? '<span class="badge badge-reopened">BROKEN at ' + escapeHtml(verify.broken_at) + '</span>' : '<span class="badge badge-remediated">' + escapeHtml(verify.status || 'verified') + '</span>') +
          ' &middot; ' + escapeHtml(verify.entries !== undefined ? verify.entries : 0) + ' entries &middot; ' + escapeHtml(verify.message || '') + '</span></div>'
        : '<div class="detail-row"><span class="detail-label">Chain Status</span><span class="detail-value">unavailable</span></div>';
      target.innerHTML =
        '<div class="metrics-grid" style="margin-bottom:16px">' +
          '<article class="metric-card"><div class="metric-label">Findings With SHA-256</div><div class="metric-value">' + escapeHtml(s.with_sha256_hash || 0) + '</div><div class="change-neutral">' + escapeHtml(s.hash_coverage_pct || 0) + '% coverage</div></article>' +
          '<article class="metric-card"><div class="metric-label">Audit Events</div><div class="metric-value">' + escapeHtml(s.audit_events || 0) + '</div></article>' +
          '<article class="metric-card"><div class="metric-label">File Snapshots</div><div class="metric-value">' + escapeHtml(s.file_snapshots || 0) + '</div></article>' +
          '<article class="metric-card"><div class="metric-label">Repositories</div><div class="metric-value">' + escapeHtml(s.repositories || 0) + '</div></article>' +
        '</div>' +
        '<article class="card" style="margin-bottom:16px"><header class="card-header"><h3 class="card-title">Evidence &amp; Ledger Integrity</h3>' +
          '<div class="card-actions">' +
            '<button class="btn btn-secondary btn-sm" onclick="verifyEvidenceLedger()">Verify Chain</button>' +
            '<button class="btn btn-secondary btn-sm" onclick="anchorEvidenceLedger()"' + (canAnalyst ? '' : ' disabled') + '>Anchor Head</button>' +
            '<button class="btn btn-secondary btn-sm" onclick="downloadJson(\'/api/evidence/ledger/export\',\'gitshield-evidence-ledger.json\')">Export Ledger</button>' +
          '</div></header><div class="card-body">' +
          '<div class="detail-row"><span class="detail-label">Signing</span><span class="detail-value">' + (s.signing_enabled ? 'enabled (HMAC)' : 'disabled (no EVENTS_SIGNING_KEY)') + '</span></div>' +
          '<div class="detail-row"><span class="detail-label">Generated</span><span class="detail-value">' + fmtDate(s.generated_at) + '</span></div>' +
          verifyHtml +
          '<div id="evidenceActionOutput" class="form-hint" style="margin-top:8px"></div>' +
        '</div></article>' +
        '<article class="card"><header class="card-header"><h3 class="card-title">Tamper-Evident Evidence Ledger</h3></header><div class="card-body"><div class="table-container"><table>' +
        '<thead><tr><th>ID</th><th>Time</th><th>Actor</th><th>Event</th><th>Entity</th><th>Entry Hash</th><th>Prev Hash</th><th>Signature</th></tr></thead><tbody>' +
        (ledger.length ? ledger.map(function (e) {
          return '<tr><td>' + escapeHtml(e.id) + '</td><td>' + fmtDate(e.event_time) + '</td><td>' + escapeHtml(e.actor || '-') + '</td>' +
            '<td>' + escapeHtml(e.event_type || '-') + '</td><td>' + escapeHtml((e.entity_type || '-') + ' ' + (e.entity_id || '')) + '</td>' +
            '<td><code title="' + escapeHtml(e.entry_hash || '') + '">' + escapeHtml(shortId(e.entry_hash || '-', 14)) + '</code></td>' +
            '<td><code title="' + escapeHtml(e.prev_hash || '') + '">' + escapeHtml(shortId(e.prev_hash || '-', 14)) + '</code></td>' +
            '<td>' + escapeHtml(e.signature ? shortId(e.signature, 12) : '-') + '</td></tr>';
        }).join('') : emptyRow(8, 'Ledger is empty', 'Anchor or record evidence events to populate the chain', 'EVD')) +
        '</tbody></table></div></div></article>';
    } catch (err) {
      showError(target, err, 'Failed to load evidence');
    }
  }

  async function verifyEvidenceLedger() {
    var out = byId('evidenceActionOutput');
    try {
      var res = await apiGet('/api/evidence/ledger/verify');
      var msg = 'Chain ' + (res.valid === false ? 'BROKEN at entry ' + res.broken_at : 'valid') + ' (' + (res.entries || 0) + ' entries). ' + (res.message || '');
      if (out) out.textContent = msg;
      showToast(msg, res.valid === false ? 'error' : 'success');
      loadEvidence();
    } catch (err) {
      if (out) out.textContent = 'Error: ' + apiErrorText(err);
      showToast(apiErrorText(err), 'error', 'Ledger verification failed');
    }
  }

  async function anchorEvidenceLedger() {
    if (!requireRole('analyst', 'anchor the evidence ledger.')) return;
    try {
      var res = await apiPost('/api/evidence/ledger/anchor', { metadata: { note: 'Dashboard anchor' } });
      var out = byId('evidenceActionOutput');
      if (out) out.textContent = 'Anchored: ' + JSON.stringify(res).slice(0, 200);
      showToast('Ledger head anchored', 'success');
      loadEvidence();
    } catch (err) {
      showToast(apiErrorText(err), 'error', 'Ledger anchor failed');
    }
  }

  // ---------------------------------------------------------------------------
  // Coverage & Gaps
  // ---------------------------------------------------------------------------
  async function loadCoverage() {
    var target = byId('coverageContent');
    if (!target) return;
    showLoading(target, 'Loading coverage report...');
    try {
      var r = await apiGet('/api/coverage/report');
      var v = r.verification || {};
      var blind = r.blind_spots || [];
      target.innerHTML =
        '<div class="metrics-grid" style="margin-bottom:16px">' +
          '<article class="metric-card"><div class="metric-label">Monitored Users</div><div class="metric-value">' + escapeHtml(r.monitored_users || 0) + '</div></article>' +
          '<article class="metric-card"><div class="metric-label">Repositories</div><div class="metric-value">' + escapeHtml(r.repositories || 0) + '</div><div class="change-neutral">' + escapeHtml(r.repositories_with_scans || 0) + ' with scans</div></article>' +
          '<article class="metric-card"><div class="metric-label">Files Scanned</div><div class="metric-value">' + escapeHtml(r.files_scanned || 0) + '</div></article>' +
          '<article class="metric-card"><div class="metric-label">Rules</div><div class="metric-value">' + escapeHtml(r.rule_count || 0) + '</div><div class="change-neutral">' + escapeHtml((r.rule_categories || []).length) + ' categories</div></article>' +
        '</div>' +
        '<div class="detail-row" style="margin-bottom:12px"><span class="detail-label">Verification Coverage</span><span class="detail-value">' + escapeHtml(v.verified_live || 0) + ' verified live / ' + escapeHtml(v.checked || 0) + ' checked (' + escapeHtml(v.coverage_pct || 0) + '%)</span></div>' +
        '<div class="detail-row" style="margin-bottom:12px"><span class="detail-label">History Coverage</span><span class="detail-value">' + escapeHtml(r.history_repository_coverage || 0) + ' repositories</span></div>' +
        '<div class="detail-row" style="margin-bottom:12px"><span class="detail-label">Generated</span><span class="detail-value">' + fmtDate(r.generated_at) + '</span></div>' +
        '<article class="card" style="margin-bottom:16px"><header class="card-header"><h3 class="card-title">Visible</h3></header><div class="card-body"><ul style="margin:0 0 0 18px;color:var(--text-secondary)">' +
          (r.visible || []).map(function (item) { return '<li>' + escapeHtml(item) + '</li>'; }).join('') +
        '</ul></div></article>' +
        '<article class="card"><header class="card-header"><h3 class="card-title">Blind Spots &amp; Mitigations</h3></header><div class="card-body"><div class="table-container"><table>' +
        '<thead><tr><th>Area</th><th>Reason</th><th>Mitigation</th></tr></thead><tbody>' +
        (blind.length ? blind.map(function (b) {
          return '<tr><td><strong>' + escapeHtml(b.area || '-') + '</strong></td><td>' + escapeHtml(b.reason || '-') + '</td><td>' + escapeHtml(b.mitigation || '-') + '</td></tr>';
        }).join('') : emptyRow(3, 'No coverage gaps reported', '', 'COV')) +
        '</tbody></table></div></div></article>';
    } catch (err) {
      showError(target, err, 'Failed to load coverage report');
    }
  }

  // ---------------------------------------------------------------------------
  // Observability & AI Agents
  // ---------------------------------------------------------------------------
  async function loadObservability() {
    var target = byId('observabilityContent');
    if (!target) return;
    showLoading(target, 'Loading observability data...');
    try {
      var results = await Promise.all([
        apiGet('/api/metrics').catch(function () { return {}; }),
        apiGet('/api/health/detailed').catch(function () { return {}; }),
        apiGet('/api/mcp/manifest').catch(function () { return { tools: [] }; })
      ]);
      var metrics = results[0] || {};
      var health = results[1] || {};
      var manifest = results[2] || {};
      var tools = manifest.tools || [];
      var checks = health.checks || {};
      target.innerHTML =
        '<div class="metrics-grid" style="margin-bottom:16px">' +
          '<article class="metric-card"><div class="metric-label">Findings</div><div class="metric-value">' + escapeHtml((metrics.counts || {}).findings || 0) + '</div></article>' +
          '<article class="metric-card"><div class="metric-label">Dark Web Alerts</div><div class="metric-value">' + escapeHtml((metrics.counts || {}).dark_web_alerts || 0) + '</div></article>' +
          '<article class="metric-card"><div class="metric-label">Service Health</div><div class="metric-value" style="font-size:18px">' + escapeHtml(health.status || '-') + '</div><div class="change-neutral">v' + escapeHtml(health.version || '-') + '</div></article>' +
          '<article class="metric-card"><div class="metric-label">AI Agent Tools</div><div class="metric-value">' + escapeHtml(tools.length) + '</div><div class="change-neutral">MCP-compatible</div></article>' +
        '</div>' +
        '<article class="card" style="margin-bottom:16px"><header class="card-header"><h3 class="card-title">Health Checks</h3></header><div class="card-body"><div class="table-container"><table>' +
          '<thead><tr><th>Check</th><th>Status</th><th>Details</th></tr></thead><tbody>' +
          (Object.keys(checks).length ? Object.keys(checks).map(function (k) {
            var c = checks[k] || {};
            return '<tr><td>' + escapeHtml(k) + '</td><td>' + badge(c.status || 'unknown') + '</td><td>' + escapeHtml(shortId(JSON.stringify(c), 120)) + '</td></tr>';
          }).join('') : emptyRow(3, 'No health checks reported', '', 'OBS')) +
        '</tbody></table></div><p class="form-hint" style="margin-top:8px">Prometheus metrics are exposed at <code>/api/metrics/prometheus</code> (Bearer auth required). Logs are emitted to stdout by the dashboard process.</p></div></article>' +
        '<article class="card"><header class="card-header"><h3 class="card-title">MCP / AI Agent Manifest</h3></header><div class="card-body">' +
          '<div class="detail-row"><span class="detail-label">Protocol</span><span class="detail-value">' + escapeHtml((manifest.protocol || '-') + ' ' + (manifest.protocol_version || '')) + '</span></div>' +
          '<div class="detail-row"><span class="detail-label">Transport</span><span class="detail-value">' + escapeHtml((manifest.transport || '-') + ' @ ' + (manifest.endpoint || '-')) + '</span></div>' +
          '<div class="table-container" style="margin-top:10px"><table><thead><tr><th>Tool</th><th>Description</th><th>Input Schema</th></tr></thead><tbody>' +
          (tools.length ? tools.map(function (t) {
            return '<tr><td><code>' + escapeHtml(t.name || '-') + '</code></td><td>' + escapeHtml(t.description || '-') + '</td><td><code>' + escapeHtml(shortId(JSON.stringify(t.inputSchema || {}), 90)) + '</code></td></tr>';
          }).join('') : emptyRow(3, 'No MCP tools exposed', '', 'OBS')) +
        '</tbody></table></div></div></article>';
    } catch (err) {
      showError(target, err, 'Failed to load observability data');
    }
  }

  // ---------------------------------------------------------------------------
  // Companion Clients
  // ---------------------------------------------------------------------------
  async function loadClients() {
    var target = byId('clientsContent');
    if (!target) return;
    showLoading(target, 'Checking companion clients...');
    try {
      var results = await Promise.all([
        apiGet('/api/mobile/status').catch(function (e) { return { available: false, error: apiErrorText(e) }; }),
        apiGet('/api/extension/status').catch(function (e) { return { available: false, error: apiErrorText(e) }; })
      ]);
      var mobile = results[0] || {};
      var ext = results[1] || {};
      target.innerHTML =
        '<div class="widget-grid">' +
          '<article class="card"><header class="card-header"><h3 class="card-title">Mobile App</h3></header><div class="card-body">' +
            '<div class="detail-row"><span class="detail-label">Available</span><span class="detail-value">' + (mobile.available ? '<span class="badge badge-remediated">yes</span>' : '<span class="badge badge-false">no</span>') + '</span></div>' +
            '<div class="detail-row"><span class="detail-label">Path</span><span class="detail-value"><code>' + escapeHtml(mobile.path || '-') + '</code></span></div>' +
            '<div class="detail-row"><span class="detail-label">Platform</span><span class="detail-value">' + escapeHtml(mobile.platform || '-') + '</span></div>' +
            '<div class="detail-row"><span class="detail-label">Start</span><span class="detail-value"><code>' + escapeHtml(mobile.start || mobile.error || '-') + '</code></span></div>' +
            '<p class="form-hint" style="margin-top:8px">Companion clients call the same authenticated REST API. They are not embedded in this browser dashboard.</p>' +
          '</div></article>' +
          '<article class="card"><header class="card-header"><h3 class="card-title">Browser Extension</h3></header><div class="card-body">' +
            '<div class="detail-row"><span class="detail-label">Available</span><span class="detail-value">' + (ext.available ? '<span class="badge badge-remediated">yes</span>' : '<span class="badge badge-false">no</span>') + '</span></div>' +
            '<div class="detail-row"><span class="detail-label">Path</span><span class="detail-value"><code>' + escapeHtml(ext.path || '-') + '</code></span></div>' +
            '<div class="detail-row"><span class="detail-label">Name</span><span class="detail-value">' + escapeHtml(ext.name || '-') + '</span></div>' +
            '<div class="detail-row"><span class="detail-label">Version</span><span class="detail-value">' + escapeHtml(ext.version || '-') + '</span></div>' +
            '<div class="detail-row"><span class="detail-label">Browsers</span><span class="detail-value">' + escapeHtml((ext.browsers || []).join(', ') || '-') + '</span></div>' +
          '</div></article>' +
        '</div>';
    } catch (err) {
      showError(target, err, 'Failed to load companion clients');
    }
  }

  // ---------------------------------------------------------------------------
  // PDF Feature Cross-Check
  // ---------------------------------------------------------------------------
  async function loadPdfCoverage() {
    var target = byId('pdfcoverageContent');
    if (!target) return;
    showLoading(target, 'Loading feature cross-check...');
    try {
      var data = await apiGet('/api/features');
      var features = data.features || [];
      target.innerHTML =
        '<div class="metrics-grid" style="margin-bottom:16px">' +
          '<article class="metric-card"><div class="metric-label">PDF Features</div><div class="metric-value">' + escapeHtml(data.total || 0) + '</div></article>' +
          '<article class="metric-card"><div class="metric-label">Implemented</div><div class="metric-value" style="color:var(--success)">' + escapeHtml(data.implemented || 0) + '</div></article>' +
          '<article class="metric-card"><div class="metric-label">Coverage</div><div class="metric-value">' + escapeHtml(data.coverage_pct || 0) + '%</div></article>' +
          '<article class="metric-card"><div class="metric-label">Enterprise Ready</div><div class="metric-value" style="font-size:18px">' + (data.enterprise_ready ? 'reported yes' : 'no') + '</div><div class="change-neutral">See external tool status</div></article>' +
        '</div>' +
        '<article class="card" style="margin-bottom:16px"><header class="card-header"><h3 class="card-title">Design Principles</h3></header><div class="card-body"><ul style="margin:0 0 0 18px;color:var(--text-secondary)">' +
          (data.design_principles || []).map(function (p) { return '<li>' + escapeHtml(p) + '</li>'; }).join('') +
        '</ul><p class="form-hint" style="margin-top:8px">Source: ' + escapeHtml(data.source_pdf || '-') + '. "Implemented" means an endpoint/UI/workflow exists; external binaries and cloud credentials still need to be provisioned separately.</p></div></article>' +
        '<article class="card"><header class="card-header"><h3 class="card-title">Feature Evidence</h3></header><div class="card-body"><div class="table-container"><table>' +
        '<thead><tr><th>Feature</th><th>Status</th><th>Dashboard</th><th>Evidence</th><th>Controls</th><th>Notes</th></tr></thead><tbody>' +
        (features.length ? features.map(function (f) {
          return '<tr><td>' + escapeHtml(f.name || '-') + '</td><td>' + badge(f.status || 'unknown') + '</td>' +
            '<td>' + (f.dashboard ? 'yes' : 'no') + '</td>' +
            '<td>' + ((f.evidence || []).map(function (e) { return '<code>' + escapeHtml(e) + '</code>'; }).join('<br>') || '-') + '</td>' +
            '<td>' + escapeHtml((f.controls || []).join(', ') || '-') + '</td>' +
            '<td>' + escapeHtml(f.notes || '-') + '</td></tr>';
        }).join('') : emptyRow(6, 'No features listed', '', 'PDF')) +
        '</tbody></table></div></div></article>';
    } catch (err) {
      showError(target, err, 'Failed to load feature cross-check');
    }
  }

  // ---------------------------------------------------------------------------
  // Alert Suppression
  // ---------------------------------------------------------------------------
  async function loadSuppression() {
    var target = byId('suppressionContent');
    if (!target) return;
    showLoading(target, 'Loading suppression stats...');
    try {
      var results = await Promise.all([
        apiGet('/api/alert-suppression/stats').catch(function () { return {}; }),
        apiGet('/api/alert-suppression/events?limit=100').catch(function () { return { items: [] }; })
      ]);
      var s = results[0] || {};
      var events = (results[1] && results[1].items) || [];
      var config = s.config || {};
      var canAnalyst = hasRole('analyst');
      var cfgRows = Object.keys(config).map(function (k) {
        return '<tr><td>' + escapeHtml(k) + '</td><td><code>' + escapeHtml(config[k]) + '</code></td></tr>';
      }).join('') || emptyRow(2, 'No config', '', 'NSL');
      target.innerHTML =
        '<div class="metrics-grid" style="margin-bottom:16px">' +
          '<article class="metric-card"><div class="metric-label">Total Events</div><div class="metric-value">' + escapeHtml(s.total_events || 0) + '</div></article>' +
          '<article class="metric-card"><div class="metric-label">Suppressed</div><div class="metric-value" style="color:var(--info)">' + escapeHtml(s.suppressed_events || 0) + '</div></article>' +
          '<article class="metric-card"><div class="metric-label">Suppression Rate</div><div class="metric-value">' + escapeHtml(s.suppression_rate_pct || 0) + '%</div></article>' +
          '<article class="metric-card"><div class="metric-label">Enabled</div><div class="metric-value" style="font-size:18px">' + (s.enabled ? 'yes' : 'no') + '</div><div class="change-neutral">min: ' + escapeHtml(s.min_severity || '-') + '</div></article>' +
        '</div>' +
        '<article class="card" style="margin-bottom:16px"><header class="card-header"><h3 class="card-title">Test Suppression Decision</h3></header><div class="card-body">' +
          '<div class="inline-form">' +
            '<input id="suppressionTestFingerprint" class="form-input" placeholder="Finding fingerprint" value="test-fingerprint" aria-label="Fingerprint">' +
            '<input id="suppressionTestRule" class="form-input" placeholder="Rule ID" value="TEST-001" aria-label="Rule ID">' +
            '<select id="suppressionTestSeverity" class="form-select" aria-label="Severity"><option value="high">High</option><option value="critical">Critical</option><option value="medium">Medium</option><option value="low">Low</option></select>' +
            '<button class="btn btn-secondary" onclick="runSuppressionTest()"' + (canAnalyst ? '' : ' disabled') + '>Evaluate</button>' +
          '</div>' +
          '<div id="suppressionTestResult" class="form-hint" style="margin-top:8px"></div>' +
        '</div></article>' +
        '<div class="widget-grid" style="margin-bottom:16px">' +
          '<article class="card"><header class="card-header"><h3 class="card-title">Suppression Reasons</h3></header><div class="card-body"><div class="table-container"><table><thead><tr><th>Reason</th><th>Count</th></tr></thead><tbody>' +
            ((s.by_reason || []).length ? s.by_reason.map(function (x) { return '<tr><td>' + escapeHtml(x.reason || x.suppression_reason || '-') + '</td><td>' + escapeHtml(x.count || x.total || 0) + '</td></tr>'; }).join('') : emptyRow(2, 'No suppressions yet', '', 'NSL')) +
          '</tbody></table></div></div></article>' +
          '<article class="card"><header class="card-header"><h3 class="card-title">Channel Health</h3></header><div class="card-body"><div class="table-container"><table><thead><tr><th>Channel</th><th>State</th><th>Failures</th></tr></thead><tbody>' +
            ((s.channel_health || []).length ? s.channel_health.map(function (c) { return '<tr><td>' + escapeHtml(c.channel || '-') + '</td><td>' + escapeHtml(c.state || c.status || '-') + '</td><td>' + escapeHtml(c.failures || c.failure_count || 0) + '</td></tr>'; }).join('') : emptyRow(3, 'No channel state', '', 'NSL')) +
          '</tbody></table></div></div></article>' +
        '</div>' +
        '<article class="card" style="margin-bottom:16px"><header class="card-header"><h3 class="card-title">Configuration</h3></header><div class="card-body"><div class="table-container"><table><thead><tr><th>Setting</th><th>Value</th></tr></thead><tbody>' + cfgRows + '</tbody></table></div></div></article>' +
        '<article class="card"><header class="card-header"><h3 class="card-title">Suppression Events</h3></header><div class="card-body"><div class="table-container"><table>' +
        '<thead><tr><th>Time</th><th>Fingerprint</th><th>Reason</th><th>Channel</th><th>Severity</th></tr></thead><tbody>' +
        (events.length ? events.map(function (e) {
          return '<tr><td>' + fmtDate(e.event_time || e.created_at) + '</td><td><code>' + escapeHtml(shortId(e.finding_fingerprint || e.fingerprint || '-', 20)) + '</code></td>' +
            '<td>' + escapeHtml(e.reason || e.suppression_reason || '-') + '</td><td>' + escapeHtml(e.channel || '-') + '</td><td>' + sevBadge(e.severity || 'low') + '</td></tr>';
        }).join('') : emptyRow(5, 'No suppression events', 'Suppressed alerts are logged here', 'NSL')) +
        '</tbody></table></div></div></article>';
    } catch (err) {
      showError(target, err, 'Failed to load alert suppression');
    }
  }

  async function runSuppressionTest() {
    if (!requireRole('analyst', 'test suppression decisions.')) return;
    var out = byId('suppressionTestResult');
    try {
      var res = await apiPost('/api/alert-suppression/test', {
        finding_fingerprint: ((byId('suppressionTestFingerprint') || {}).value || 'test-fingerprint'),
        rule_id: ((byId('suppressionTestRule') || {}).value || 'TEST-001'),
        repository: 'test/repo', file_path: 'test.py', github_user: 'test-user',
        severity: (byId('suppressionTestSeverity') || {}).value || 'high', channel: 'email'
      });
      if (out) out.textContent = 'Decision: ' + JSON.stringify(res);
      showToast('Suppression decision evaluated', 'info');
    } catch (err) {
      if (out) out.textContent = 'Error: ' + apiErrorText(err);
      showToast(apiErrorText(err), 'error', 'Suppression test failed');
    }
  }

  // ---------------------------------------------------------------------------
  // Credential Rotation
  // ---------------------------------------------------------------------------
  async function loadRotation() {
    var target = byId('rotationContent');
    if (!target) return;
    showLoading(target, 'Loading rotation cases...');
    try {
      var results = await Promise.all([
        apiGet('/api/rotation/stats').catch(function () { return {}; }),
        apiGet('/api/rotation/cases?limit=200').catch(function () { return { items: [] }; })
      ]);
      var s = results[0] || {};
      var cases = (results[1] && results[1].items) || [];
      var canAnalyst = hasRole('analyst');
      target.innerHTML =
        '<div class="metrics-grid" style="margin-bottom:16px">' +
          '<article class="metric-card"><div class="metric-label">Total Cases</div><div class="metric-value">' + escapeHtml(s.total_cases || 0) + '</div></article>' +
          '<article class="metric-card"><div class="metric-label">Open</div><div class="metric-value">' + escapeHtml(s.open_cases || 0) + '</div></article>' +
          '<article class="metric-card"><div class="metric-label">Overdue</div><div class="metric-value" style="color:var(--danger)">' + escapeHtml(s.overdue_cases || 0) + '</div></article>' +
          '<article class="metric-card"><div class="metric-label">Due Soon (24h)</div><div class="metric-value" style="color:var(--warning)">' + escapeHtml(s.due_soon_24h || 0) + '</div><div class="change-neutral">' + escapeHtml(s.completion_rate_pct || 0) + '% complete</div></article>' +
        '</div>' +
        (s.avg_rotation_hours !== null && s.avg_rotation_hours !== undefined ? '<div class="detail-row" style="margin-bottom:10px"><span class="detail-label">Avg Rotation Time</span><span class="detail-value">' + escapeHtml(s.avg_rotation_hours) + ' hours</span></div>' : '') +
        '<article class="card"><header class="card-header"><h3 class="card-title">Rotation Cases</h3></header><div class="card-body"><div class="table-container"><table>' +
        '<thead><tr><th>Case ID</th><th>Finding</th><th>Severity</th><th>Status</th><th>Due</th><th>Repository</th><th>Owner</th><th>Created</th><th>Action</th></tr></thead><tbody>' +
        (cases.length ? cases.map(function (c) {
          return '<tr><td><code>' + escapeHtml(shortId(c.case_id || '-', 14)) + '</code></td><td>#' + escapeHtml(c.finding_id || '-') + '</td>' +
            '<td>' + sevBadge(c.severity || 'medium') + '</td><td>' + statusBadge(c.status || 'new') + '</td>' +
            '<td>' + fmtDate(c.due_at) + '</td><td>' + escapeHtml(c.repository || '-') + '</td><td>' + escapeHtml(c.owner || '-') + '</td>' +
            '<td>' + fmtDate(c.created_at) + '</td>' +
            '<td><button class="btn btn-secondary btn-sm" onclick="openRotationCaseDetail(\'' + escapeHtml(String(c.case_id || '')) + '\')">View</button></td></tr>';
        }).join('') : emptyRow(9, 'No rotation cases', 'Rotation cases are opened from finding lifecycle workflows', 'ROT')) +
        '</tbody></table></div></div></article>';
    } catch (err) {
      showError(target, err, 'Failed to load rotation cases');
    }
  }

  async function openRotationCaseDetail(caseId) {
    try {
      var data = await apiGet('/api/rotation/cases/' + encodeURIComponent(caseId));
      var c = data.case || {};
      var events = data.events || [];
      var canAnalyst = hasRole('analyst');
      var statuses = ['new', 'rotation_in_progress', 'rotated', 'verified_revoked', 'accepted_risk', 'false_positive'];
      var body =
        '<div class="detail-row"><span class="detail-label">Case ID</span><span class="detail-value"><code>' + escapeHtml(c.case_id || caseId) + '</code></span></div>' +
        '<div class="detail-row"><span class="detail-label">Finding</span><span class="detail-value">#' + escapeHtml(c.finding_id || '-') + '</span></div>' +
        '<div class="detail-row"><span class="detail-label">Severity</span><span class="detail-value">' + sevBadge(c.severity || 'medium') + '</span></div>' +
        '<div class="detail-row"><span class="detail-label">Status</span><span class="detail-value">' + statusBadge(c.status || '-') + '</span></div>' +
        '<div class="detail-row"><span class="detail-label">Due</span><span class="detail-value">' + fmtDate(c.due_at) + '</span></div>' +
        '<div class="detail-row"><span class="detail-label">Repository</span><span class="detail-value">' + escapeHtml(c.repository || '-') + '</span></div>' +
        '<div class="detail-row"><span class="detail-label">File</span><span class="detail-value">' + escapeHtml(c.file_path || '-') + '</span></div>' +
        '<div class="detail-row"><span class="detail-label">Notes</span><span class="detail-value">' + escapeHtml(c.rotation_notes || '-') + '</span></div>' +
        (canAnalyst
          ? '<div class="inline-form" style="margin-top:12px"><select id="rotationStatusSelect" class="form-select">' +
            statuses.map(function (st) { return '<option value="' + st + '"' + (st === c.status ? ' selected' : '') + '>' + st + '</option>'; }).join('') +
            '</select><input id="rotationStatusNotes" class="form-input" placeholder="Status notes" aria-label="Status notes">' +
            '<button class="btn btn-primary" onclick="updateRotationCase(\'' + escapeHtml(String(caseId)) + '\')">Update Status</button></div>' +
            '<div class="inline-form" style="margin-top:8px"><input id="rotationNoteInput" class="form-input" placeholder="Add a note" aria-label="Note">' +
            '<button class="btn btn-secondary" onclick="addRotationNote(\'' + escapeHtml(String(caseId)) + '\')">Add Note</button></div>'
          : '<p class="form-hint" style="margin-top:10px">Read-only role: rotation updates require analyst or admin.</p>') +
        '<h4 style="margin:14px 0 8px">Events (' + events.length + ')</h4>' +
        (events.length ? '<div class="table-container"><table><thead><tr><th>Time</th><th>Event</th><th>Actor</th><th>From</th><th>To</th></tr></thead><tbody>' +
          events.map(function (e) {
            return '<tr><td>' + fmtDate(e.event_time) + '</td><td>' + escapeHtml(e.event_type || '-') + '</td><td>' + escapeHtml(e.actor || '-') + '</td><td>' + escapeHtml(e.from_status || '-') + '</td><td>' + escapeHtml(e.to_status || '-') + '</td></tr>';
          }).join('') + '</tbody></table></div>' : '<p class="form-hint">No events recorded.</p>');
      openDetailModal('Rotation Case ' + shortId(caseId, 14), body);
    } catch (err) {
      showToast(apiErrorText(err), 'error', 'Rotation case detail failed');
    }
  }

  async function updateRotationCase(caseId) {
    if (!requireRole('analyst', 'update rotation cases.')) return;
    var status = (byId('rotationStatusSelect') || {}).value;
    var notes = (byId('rotationStatusNotes') || {}).value || '';
    try {
      await apiPost('/api/rotation/cases/' + encodeURIComponent(caseId) + '/status', { status: status, notes: notes });
      showToast('Rotation case updated to ' + status, 'success');
      closeDetailModal();
      loadRotation();
    } catch (err) {
      showToast(apiErrorText(err), 'error', 'Rotation update failed');
    }
  }

  async function addRotationNote(caseId) {
    if (!requireRole('analyst', 'add rotation notes.')) return;
    var note = ((byId('rotationNoteInput') || {}).value || '').trim();
    if (!note) { showToast('Enter a note first.', 'warning'); return; }
    try {
      await apiPost('/api/rotation/cases/' + encodeURIComponent(caseId) + '/note', { note: note });
      showToast('Note added to rotation case', 'success');
      openRotationCaseDetail(caseId);
      loadRotation();
    } catch (err) {
      showToast(apiErrorText(err), 'error', 'Add note failed');
    }
  }

  // ---------------------------------------------------------------------------
  // Enterprise Suite
  // ---------------------------------------------------------------------------
  async function loadEnterprise() {
    var target = byId('enterpriseContent');
    if (!target) return;
    showLoading(target, 'Loading enterprise dashboard...');
    try {
      var results = await Promise.all([
        apiGet('/api/enterprise/dashboard').catch(function (e) { return { error: apiErrorText(e) }; }),
        apiGet('/api/enterprise/sprint1/tools/status').catch(function () { return {}; }),
        apiGet('/api/enterprise/dast/tools/status').catch(function () { return {}; }),
        apiGet('/api/enterprise/ha/status').catch(function () { return {}; })
      ]);
      var d = results[0] || {};
      if (d.error) {
        showError(target, d, 'Enterprise dashboard unavailable');
        return;
      }
      var s1 = results[1] || {};
      var dast = results[2] || {};
      var ha = results[3] || {};
      var aspm = d.aspm || {};
      var aspmSum = aspm.summary || {};
      var comp = d.compliance || {};
      var compSum = comp.summary || {};
      var supply = d.supply_chain || {};
      var supplySum = supply.summary || {};
      var llm = d.llm_security || {};
      var paths = d.attack_paths || {};
      var fwRows = Object.keys(comp.by_framework || {}).map(function (fw) {
        var f = comp.by_framework[fw] || {};
        return '<tr><td>' + escapeHtml(fw) + '</td><td>' + escapeHtml(f.controls || 0) + '</td><td>' + escapeHtml(f.compliant || 0) + '</td></tr>';
      }).join('') || emptyRow(3, 'No frameworks', '', 'ENT');
      var toolRows = function (obj) {
        var keys = Object.keys(obj || {});
        return keys.length ? keys.map(function (k) {
          return '<tr><td>' + escapeHtml(k) + '</td><td>' + (obj[k] ? '<span class="badge badge-remediated">available</span>' : '<span class="badge badge-false">missing</span>') + '</td></tr>';
        }).join('') : emptyRow(2, 'No tool status', '', 'ENT');
      };
      var pathRows = (paths.paths || []).length ? paths.paths.map(function (p, i) {
        return '<tr><td>' + (i + 1) + '</td><td>' + escapeHtml(JSON.stringify(p).slice(0, 200)) + '</td></tr>';
      }).join('') : emptyRow(2, 'No attack paths computed', paths.note || 'Load cloud/K8s graph data to populate.', 'ENT');
      var canAdmin = hasRole('admin');
      var canAnalyst = hasRole('analyst');

      target.innerHTML =
        '<div class="metrics-grid" style="margin-bottom:16px">' +
          '<article class="metric-card"><div class="metric-label">ASPM Findings</div><div class="metric-value">' + escapeHtml(aspmSum.total_findings || 0) + '</div><div class="change-neutral">' + escapeHtml(aspmSum.open_findings || 0) + ' open</div></article>' +
          '<article class="metric-card"><div class="metric-label">Compliance Score</div><div class="metric-value" style="color:var(--success)">' + escapeHtml(compSum.average_score || 0) + '%</div><div class="change-neutral">' + escapeHtml(compSum.compliant || 0) + '/' + escapeHtml(compSum.total_controls || 0) + ' controls</div></article>' +
          '<article class="metric-card"><div class="metric-label">Supply Chain Findings</div><div class="metric-value">' + escapeHtml(supplySum.total_findings || 0) + '</div><div class="change-neutral">' + escapeHtml(supplySum.total_dependencies || 0) + ' dependencies</div></article>' +
          '<article class="metric-card"><div class="metric-label">LLM Security Findings</div><div class="metric-value">' + escapeHtml(llm.total_findings || 0) + '</div><div class="change-neutral">' + escapeHtml(llm.total_interactions || 0) + ' interactions</div></article>' +
          '<article class="metric-card"><div class="metric-label">Attack Paths</div><div class="metric-value" style="color:var(--warning)">' + escapeHtml(paths.total || 0) + '</div><div class="change-neutral">' + escapeHtml(paths.high_risk || 0) + ' high risk</div></article>' +
        '</div>' +
        '<div class="widget-grid" style="margin-bottom:16px">' +
          '<article class="card"><header class="card-header"><h3 class="card-title">Compliance Controls by Framework</h3></header><div class="card-body"><div class="table-container"><table><thead><tr><th>Framework</th><th>Controls</th><th>Compliant</th></tr></thead><tbody>' + fwRows + '</tbody></table></div>' +
            '<p class="form-hint" style="margin-top:8px">Evidence items: ' + escapeHtml((comp.evidence_stats && comp.evidence_stats.total_evidence) || 0) + '</p></div></article>' +
          '<article class="card"><header class="card-header"><h3 class="card-title">Attack Paths</h3></header><div class="card-body"><div class="table-container"><table><thead><tr><th>#</th><th>Path</th></tr></thead><tbody>' + pathRows + '</tbody></table></div>' +
            '<p class="form-hint" style="margin-top:8px">' + escapeHtml(paths.note || '') + '</p></div></article>' +
        '</div>' +
        '<div class="widget-grid" style="margin-bottom:16px">' +
          '<article class="card"><header class="card-header"><h3 class="card-title">Sprint 1 Scanner Tools</h3></header><div class="card-body"><div class="table-container"><table><thead><tr><th>Tool</th><th>Status</th></tr></thead><tbody>' + toolRows(s1.tools) + '</tbody></table></div></div></article>' +
          '<article class="card"><header class="card-header"><h3 class="card-title">DAST Tools</h3></header><div class="card-body"><div class="table-container"><table><thead><tr><th>Tool</th><th>Status</th></tr></thead><tbody>' + toolRows(dast.tools) + '</tbody></table></div>' +
            '<div class="inline-form" style="margin-top:10px"><input id="dastTargetUrl" class="form-input" placeholder="https://target.example.com" aria-label="DAST target URL">' +
            '<button class="btn btn-primary btn-sm" onclick="runDastScan()"' + (canAnalyst ? '' : ' disabled') + '>Run DAST Scan</button></div>' +
            '<div id="dastScanResult" class="form-hint" style="margin-top:8px"></div></div></article>' +
        '</div>' +
        '<article class="card" style="margin-bottom:16px"><header class="card-header"><h3 class="card-title">High Availability &amp; Recovery</h3>' +
          '<div class="card-actions">' +
            '<button class="btn btn-secondary btn-sm" onclick="enterpriseHaBackup()"' + (canAdmin ? '' : ' disabled') + '>Create Backup</button>' +
            '<button class="btn btn-secondary btn-sm" onclick="enterpriseHaFailover()"' + (canAdmin ? '' : ' disabled') + '>Failover</button>' +
            '<button class="btn btn-secondary btn-sm" onclick="enableFips()"' + (canAdmin ? '' : ' disabled') + '>Attempt FIPS Enable</button>' +
          '</div></header><div class="card-body">' +
          '<div class="detail-row"><span class="detail-label">Node</span><span class="detail-value">' + escapeHtml((ha.node_id || '-') + ' (' + (ha.role || '-') + ')') + '</span></div>' +
          '<div class="detail-row"><span class="detail-label">Overall Healthy</span><span class="detail-value">' + (ha.health && ha.health.overall_healthy ? 'yes' : 'no') + '</span></div>' +
          '<div class="detail-row"><span class="detail-label">Replicas</span><span class="detail-value">' + escapeHtml(((ha.replicas || []).length)) + '</span></div>' +
          '<div class="detail-row"><span class="detail-label">Backup Jobs</span><span class="detail-value">' + escapeHtml(ha.backup_jobs || 0) + '</span></div>' +
          '<div id="enterpriseActionOutput" class="form-hint" style="margin-top:8px">FIPS mode requires a validated FIPS provider on the host; GitShield reports availability honestly rather than simulating compliance. HA here is single-host SQLite file-copy, not multi-node replication.</div>' +
        '</div></article>' +
        '<article class="card"><header class="card-header"><h3 class="card-title">LLM Security Summary</h3></header><div class="card-body">' +
          '<div class="detail-row"><span class="detail-label">Interactions Analyzed</span><span class="detail-value">' + escapeHtml(llm.total_interactions || 0) + '</span></div>' +
          '<div class="detail-row"><span class="detail-label">Known Prompt Library</span><span class="detail-value">' + escapeHtml(llm.known_prompts || 0) + '</span></div>' +
          '<div class="detail-row"><span class="detail-label">Findings by Severity</span><span class="detail-value">' + escapeHtml(JSON.stringify(llm.by_severity || {})) + '</span></div>' +
          '<div class="detail-row"><span class="detail-label">By Threat Type</span><span class="detail-value">' + escapeHtml(Object.keys(llm.by_threat_type || {}).filter(function (k) { return llm.by_threat_type[k]; }).map(function (k) { return k + ': ' + llm.by_threat_type[k]; }).join(', ') || 'none') + '</span></div>' +
          '<p class="form-hint" style="margin-top:8px">LLM security uses regex and heuristic detectors; no model call is made by this panel.</p>' +
        '</div></article>';
    } catch (err) {
      showError(target, err, 'Failed to load enterprise dashboard');
    }
  }

  async function runDastScan() {
    if (!requireRole('analyst', 'run DAST scans.')) return;
    var url = ((byId('dastTargetUrl') || {}).value || '').trim();
    var out = byId('dastScanResult');
    if (!/^https?:\/\//i.test(url)) {
      showToast('Enter an http(s) target URL.', 'warning');
      return;
    }
    if (out) out.textContent = 'Running DAST scan...';
    try {
      var res = await apiPost('/api/enterprise/dast/scan', { target_url: url, repo: '', use_zap: false, use_custom: true });
      if (out) out.textContent = 'Scan result: ' + JSON.stringify(res).slice(0, 350);
      showToast('DAST scan complete', 'success');
    } catch (err) {
      if (out) out.textContent = 'Error: ' + apiErrorText(err);
      showToast(apiErrorText(err), 'error', 'DAST scan failed');
    }
  }

  async function enterpriseHaBackup() {
    if (!requireRole('admin', 'create HA backups.')) return;
    if (!window.confirm('Create an HA backup snapshot on this host?')) return;
    var out = byId('enterpriseActionOutput');
    try {
      var res = await apiPost('/api/enterprise/ha/backup', {});
      if (out) out.textContent = 'Backup: ' + JSON.stringify(res).slice(0, 240);
      showToast('Backup created', 'success');
    } catch (err) {
      if (out) out.textContent = 'Error: ' + apiErrorText(err);
      showToast(apiErrorText(err), 'error', 'Backup failed');
    }
  }

  async function enterpriseHaFailover() {
    if (!requireRole('admin', 'perform HA failover.')) return;
    if (!window.confirm('Perform HA failover? This is a state-changing operation on this single-host deployment.')) return;
    var out = byId('enterpriseActionOutput');
    try {
      var res = await apiPost('/api/enterprise/ha/failover', {});
      if (out) out.textContent = 'Failover: ' + JSON.stringify(res).slice(0, 240);
      showToast('Failover request completed', 'success');
    } catch (err) {
      if (out) out.textContent = 'Error: ' + apiErrorText(err);
      showToast(apiErrorText(err), 'error', 'Failover failed');
    }
  }

  async function enableFips() {
    if (!requireRole('admin', 'change FIPS mode.')) return;
    var out = byId('enterpriseActionOutput');
    try {
      var res = await apiPost('/api/enterprise/sprint3/fips/enable', {});
      var msg = 'FIPS enabled: ' + res.fips_enabled + ', available: ' + res.fips_available;
      if (out) out.textContent = msg;
      showToast(msg, res.fips_available ? 'success' : 'warning');
    } catch (err) {
      if (out) out.textContent = 'Error: ' + apiErrorText(err);
      showToast(apiErrorText(err), 'error', 'FIPS enable failed');
    }
  }


  // ---------------------------------------------------------------------------
  // Feature coverage matrix
  // ---------------------------------------------------------------------------
  var TRACK_ICON_PATHS = {
    db: '<ellipse cx="12" cy="5" rx="9" ry="3"></ellipse><path d="M21 12c0 1.66-4 3-9 3s-9-1.34-9-3"></path><path d="M3 5v14c0 1.66 4 3 9 3s9-1.34 9-3V5"></path>',
    graph: '<circle cx="18" cy="5" r="3"></circle><circle cx="6" cy="12" r="3"></circle><circle cx="18" cy="19" r="3"></circle><line x1="8.59" y1="13.51" x2="15.42" y2="17.49"></line><line x1="15.41" y1="6.51" x2="8.59" y2="10.49"></line>',
    search: '<circle cx="11" cy="11" r="8"></circle><line x1="21" y1="21" x2="16.65" y2="16.65"></line>',
    activity: '<polyline points="22 12 18 12 15 21 9 3 6 12 2 12"></polyline>',
    cpu: '<rect x="4" y="4" width="16" height="16" rx="2"></rect><rect x="9" y="9" width="6" height="6"></rect>',
    shield: '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"></path>',
    bot: '<rect x="3" y="11" width="18" height="10" rx="2"></rect><circle cx="12" cy="5" r="2"></circle><path d="M12 7v4"></path>',
    branch: '<circle cx="18" cy="6" r="3"></circle><circle cx="6" cy="18" r="3"></circle><path d="M18 9a9 9 0 0 1-9 9"></path><line x1="6" y1="15" x2="6" y2="9"></line>',
    bell: '<path d="M18 8A6 6 0 0 0 6 8c0 7-3 9-3 9h18s-3-2-3-9"></path><path d="M13.73 21a2 2 0 0 1-3.46 0"></path>',
    server: '<rect x="2" y="2" width="20" height="8" rx="2"></rect><rect x="2" y="14" width="20" height="8" rx="2"></rect><line x1="6" y1="6" x2="6.01" y2="6"></line><line x1="6" y1="18" x2="6.01" y2="18"></line>'
  };
  function trackIconSvg(key) {
    return '<svg class="track-icon" width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' + (TRACK_ICON_PATHS[key] || TRACK_ICON_PATHS.server) + '</svg>';
  }
  function renderFeatureMatrix(featuresData, extStatus, scansData) {
    var target = byId('featureMatrix');
    if (!target) return;
    var feats = (featuresData && featuresData.features) || [];
    var counts = { implemented: 0, partial: 0, not_implemented: 0 };
    feats.forEach(function (f) {
      var st = String(f.status || 'unknown').toLowerCase().replace(/[^a-z_]/g, '_');
      if (counts[st] === undefined) counts[st] = 0;
      counts[st] += 1;
    });
    var st = extStatus || {};
    var track = [
      ['DSPM assets', (st.dspm || {}).assets !== undefined ? st.dspm.assets : 0, 'db'],
      ['Graph nodes', (st.graph || {}).nodes !== undefined ? st.graph.nodes : 0, 'graph'],
      ['Graph edges', (st.graph || {}).edges !== undefined ? st.graph.edges : 0, 'graph'],
      ['Vector collections', (st.vector || {}).collections !== undefined ? st.vector.collections : 0, 'search'],
      ['UEBA baselines', (st.ueba || {}).baselines !== undefined ? st.ueba.baselines : 0, 'activity'],
      ['UEBA rules', (st.ueba || {}).rules !== undefined ? st.ueba.rules : 0, 'activity'],
      ['eBPF mode', (st.ebpf || {}).mode || 'unavailable', 'cpu'],
      ['Policies', (st.policies || {}).count !== undefined ? st.policies.count : 0, 'shield'],
      ['OPA engine', (st.policies || {}).opa_available ? 'available' : 'local subset', 'shield'],
      ['AI remediation', (st.ai_remediation || {}).mode || 'advisory', 'bot'],
      ['GitHub App', (st.github_app || {}).configured ? 'configured' : 'not configured', 'branch'],
      ['PagerDuty', (st.pagerduty || {}).configured ? 'configured' : 'not configured', 'bell'],
      ['GraphQL', (st.graphql || {}).available ? 'available' : 'not enabled', 'server']
    ];
    var trackHtml = track.map(function (t) {
      return '<div class="track-item" title="' + escapeHtml(t[0] + ': ' + t[1]) + '">' + trackIconSvg(t[2]) +
        '<span class="track-label">' + escapeHtml(t[0]) + '</span><span class="track-value">' + escapeHtml(t[1]) + '</span></div>';
    }).join('');
    var chips = feats.map(function (f) {
      var status = String(f.status || 'unknown').toLowerCase();
      var cls = status === 'implemented' ? 'is-ok' : (status === 'partial' ? 'is-partial' : 'is-missing');
      var sym = status === 'implemented' ? '✓' : (status === 'partial' ? '!' : '×');
      var shortState = status === 'implemented' ? 'ok' : (status === 'partial' ? 'partial' : 'gap');
      return '<span class="feature-chip ' + cls + '" title="' + escapeHtml(f.name + ' — ' + status + (f.notes ? ' | ' + f.notes : '')) + '">' +
        '<span class="feature-dot" aria-hidden="true">' + sym + '</span><span class="feature-name">' + escapeHtml(f.name) + '</span>' +
        '<span class="feature-state">' + escapeHtml(shortState) + '</span></span>';
    }).join('');
    var scans = (scansData && scansData.items) || [];
    var scanRows = scans.length ? scans.slice(0, 5).map(function (sc) {
      return '<tr><td>' + escapeHtml(shortId(sc.scan_id, 18)) + '</td><td>' + badge(sc.status) + '</td><td>' + fmtDate(sc.started_at) + '</td><td>' + escapeHtml(JSON.stringify(sc.summary || {}).slice(0, 90)) + '</td></tr>';
    }).join('') : emptyRow(4, 'No enterprise scans tracked yet', 'Run an enterprise scan from the Enterprise Suite section.', 'ENT');
    target.innerHTML =
      '<div class="feature-summary">' +
        '<span class="feature-summary-item"><strong>' + escapeHtml(featuresData.total !== undefined ? featuresData.total : feats.length) + '</strong> tracked features</span>' +
        '<span class="feature-summary-item is-ok"><strong>' + counts.implemented + '</strong> implemented</span>' +
        '<span class="feature-summary-item is-partial"><strong>' + counts.partial + '</strong> partial</span>' +
        '<span class="feature-summary-item is-missing"><strong>' + counts.not_implemented + '</strong> not implemented</span>' +
        '<span class="feature-summary-item">Coverage <strong>' + escapeHtml(featuresData.coverage_pct !== undefined ? featuresData.coverage_pct : 0) + '%</strong></span>' +
      '</div>' +
      '<div class="track-grid">' + trackHtml + '</div>' +
      '<div class="feature-chip-grid">' + (chips || '<div class="empty-state"><p class="empty-title">No feature metadata returned</p></div>') + '</div>' +
      '<details class="feature-scans"><summary>Recent enterprise scans (' + scans.length + ')</summary><div class="table-container"><table><thead><tr><th>Scan</th><th>Status</th><th>Started</th><th>Summary</th></tr></thead><tbody>' + scanRows + '</tbody></table></div></details>';
  }

  // ---------------------------------------------------------------------------
  // Advanced: DSPM, Graph/CIEM, Vector, UEBA, eBPF, Policies, AI, Platform
  // ---------------------------------------------------------------------------
  async function loadDSPM() {
    var target = byId('dspmContent');
    if (!target) return;
    showLoading(target, 'Loading DSPM posture...');
    try {
      var results = await Promise.all([
        apiGet('/api/dspm/summary').catch(function (e) { return { error: apiErrorText(e) }; }),
        apiGet('/api/dspm/assets').catch(function () { return { items: [] }; })
      ]);
      var sum = results[0] || {};
      var items = (results[1] || {}).items || [];
      if (sum.error) { showError(target, { message: sum.error }, 'DSPM unavailable'); return; }
      var canWrite = hasRole('analyst');
      var rows = items.length ? items.map(function (a) {
        return '<tr><td>' + badge(a.sensitivity || 'unknown') + '</td><td>' + escapeHtml(a.data_type || '-') + '</td><td>' + escapeHtml(a.asset_type || '-') + '</td><td>' + escapeHtml(a.file_path || a.asset_id || '-') + '</td><td>' + escapeHtml(a.repo_name || '-') + '</td><td>' + escapeHtml(a.exposure_score || 0) + '</td><td>' + escapeHtml((a.compliance_tags || []).join ? (a.compliance_tags || []).join(', ') : JSON.stringify(a.compliance_tags || [])) + '</td></tr>';
      }).join('') : emptyRow(7, 'No sensitive assets discovered yet', 'Scan content below or run repository scans with DSPM enabled.', 'DSP');
      target.innerHTML =
        '<div class="metrics-grid" style="margin-bottom:12px">' +
          '<article class="metric-card"><div class="metric-label">Assets</div><div class="metric-value">' + escapeHtml(sum.total_assets || 0) + '</div></article>' +
          '<article class="metric-card"><div class="metric-label">Avg Exposure</div><div class="metric-value">' + escapeHtml(sum.average_exposure_score || 0) + '</div></article>' +
          '<article class="metric-card"><div class="metric-label">Sensitivities</div><div class="metric-value" style="font-size:14px">' + escapeHtml(Object.keys(sum.by_sensitivity || {}).map(function (k) { return k + ':' + sum.by_sensitivity[k]; }).join(' ') || '-') + '</div></article>' +
          '<article class="metric-card"><div class="metric-label">Compliance Tags</div><div class="metric-value" style="font-size:14px">' + escapeHtml(Object.keys(sum.compliance_coverage || {}).map(function (k) { return k + ':' + (sum.compliance_coverage[k] || {}).covered; }).join(' ') || '-') + '</div></article>' +
        '</div>' +
        '<article class="card" style="margin-bottom:12px"><header class="card-header"><h3 class="card-title">Scan Content for Sensitive Data</h3></header><div class="card-body">' +
          '<div class="inline-form" style="margin-bottom:8px">' +
            '<input id="dspmFilePath" class="form-input" placeholder="File path (e.g. app/.env)" aria-label="File path">' +
            '<input id="dspmRepoName" class="form-input" placeholder="Repository / source" aria-label="Repository">' +
          '</div>' +
          '<textarea id="dspmContentInput" class="form-textarea" rows="3" placeholder="Paste content to classify (e.g. AWS key, customer PII, credentials)"></textarea>' +
          '<div style="margin-top:8px"><button class="btn btn-primary btn-sm" onclick="dspmScan()"' + (canWrite ? '' : ' disabled') + '>Scan Content</button> <span id="dspmScanResult" class="form-hint"></span></div>' +
        '</div></article>' +
        '<article class="card"><header class="card-header"><h3 class="card-title">Discovered Data Assets</h3></header><div class="card-body"><div class="table-container"><table><thead><tr><th>Sensitivity</th><th>Data Type</th><th>Asset Type</th><th>File</th><th>Repository</th><th>Exposure</th><th>Compliance</th></tr></thead><tbody>' + rows + '</tbody></table></div></div></article>';
    } catch (err) {
      showError(target, err, 'Failed to load DSPM posture');
    }
  }

  async function dspmScan() {
    if (!requireRole('analyst', 'run DSPM scans.')) return;
    var content = ((byId('dspmContentInput') || {}).value || '').trim();
    var out = byId('dspmScanResult');
    if (!content) { showToast('Enter content to scan.', 'warning'); return; }
    try {
      var res = await apiPost('/api/dspm/scan', {
        content: content,
        file_path: ((byId('dspmFilePath') || {}).value || 'inline').trim(),
        repo_name: ((byId('dspmRepoName') || {}).value || 'manual').trim()
      });
      if (out) out.textContent = res.sensitive ? ('Asset classified: ' + res.asset.sensitivity + ' / ' + res.asset.data_type) : (res.message || 'No sensitive data pattern matched.');
      showToast(res.sensitive ? 'Sensitive asset classified' : (res.message || 'No sensitive data matched'), res.sensitive ? 'success' : 'info');
      loadDSPM();
    } catch (err) {
      if (out) out.textContent = 'Error: ' + apiErrorText(err);
      showToast(apiErrorText(err), 'error', 'DSPM scan failed');
    }
  }

  async function loadGraph() {
    var target = byId('graphContent');
    if (!target) return;
    showLoading(target, 'Loading security graph...');
    try {
      var results = await Promise.all([
        apiGet('/api/graph/summary').catch(function () { return {}; }),
        apiGet('/api/graph/nodes?limit=100').catch(function () { return { nodes: [] }; }),
        apiGet('/api/graph/edges?limit=100').catch(function () { return { edges: [] }; }),
        apiGet('/api/graph/attack-paths').catch(function () { return { paths: [], note: 'Entry points and crown jewels are required for attack-path queries.' }; })
      ]);
      var sum = results[0] || {};
      var nodes = (results[1] || {}).nodes || [];
      var edges = (results[2] || {}).edges || [];
      var canWrite = hasRole('analyst');
      var nodeRows = nodes.length ? nodes.slice(0, 30).map(function (n) {
        return '<tr><td>' + escapeHtml(n.id || '-') + '</td><td>' + escapeHtml(n.type || '-') + '</td><td>' + escapeHtml(JSON.stringify(n.properties || {}).slice(0, 80)) + '</td></tr>';
      }).join('') : emptyRow(3, 'Graph is empty', 'Add nodes/edges via API or import a graph JSON.', 'GRF');
      var edgeRows = edges.length ? edges.slice(0, 30).map(function (e) {
        return '<tr><td>' + escapeHtml(e.source || '-') + '</td><td>' + escapeHtml(e.target || '-') + '</td><td>' + escapeHtml(e.type || '-') + '</td></tr>';
      }).join('') : emptyRow(3, 'No edges', '', 'GRF');
      var exampleGraph = JSON.stringify({ nodes: [{ id: 'user:alice', type: 'User', name: 'alice' }, { id: 'role:admin', type: 'Role', name: 'admin' }, { id: 'bucket:data', type: 'S3Bucket', name: 'data' }], edges: [{ source: 'user:alice', target: 'role:admin', type: 'HAS_ROLE' }, { source: 'role:admin', target: 'bucket:data', type: 'CAN_READ' }] });
      target.innerHTML =
        '<div class="metrics-grid" style="margin-bottom:12px">' +
          '<article class="metric-card"><div class="metric-label">Nodes</div><div class="metric-value">' + escapeHtml(sum.nodes || 0) + '</div><div class="change-neutral">backend: ' + escapeHtml(sum.backend || '-') + '</div></article>' +
          '<article class="metric-card"><div class="metric-label">Edges</div><div class="metric-value">' + escapeHtml(sum.edges || 0) + '</div></article>' +
          '<article class="metric-card"><div class="metric-label">Node Types</div><div class="metric-value" style="font-size:13px">' + escapeHtml(Object.keys(sum.node_types || {}).map(function (k) { return k + ':' + sum.node_types[k]; }).join(' ') || '-') + '</div></article>' +
          '<article class="metric-card"><div class="metric-label">Edge Types</div><div class="metric-value" style="font-size:13px">' + escapeHtml(Object.keys(sum.edge_types || {}).map(function (k) { return k + ':' + sum.edge_types[k]; }).join(' ') || '-') + '</div></article>' +
        '</div>' +
        '<div class="widget-grid" style="margin-bottom:12px">' +
          '<article class="card"><header class="card-header"><h3 class="card-title">Nodes</h3></header><div class="card-body"><div class="table-container"><table><thead><tr><th>ID</th><th>Type</th><th>Properties</th></tr></thead><tbody>' + nodeRows + '</tbody></table></div></div></article>' +
          '<article class="card"><header class="card-header"><h3 class="card-title">Edges</h3></header><div class="card-body"><div class="table-container"><table><thead><tr><th>Source</th><th>Target</th><th>Type</th></tr></thead><tbody>' + edgeRows + '</tbody></table></div></div></article>' +
        '</div>' +
        '<article class="card" style="margin-bottom:12px"><header class="card-header"><h3 class="card-title">Lineage &amp; Impact Lookup</h3></header><div class="card-body">' +
          '<div class="inline-form"><input id="graphNodeId" class="form-input" placeholder="Node ID (e.g. user:alice)" aria-label="Node ID">' +
          '<button class="btn btn-secondary btn-sm" onclick="graphLineage()">Lineage</button>' +
          '<button class="btn btn-secondary btn-sm" onclick="graphImpact()">Impact Radius</button></div>' +
          '<div id="graphLookupResult" class="form-hint" style="margin-top:8px"></div>' +
        '</div></article>' +
        '<article class="card" style="margin-bottom:12px"><header class="card-header"><h3 class="card-title">CIEM / KSPM Analyze (explicit graph payload)</h3></header><div class="card-body">' +
          '<textarea id="graphAnalyzeInput" class="form-textarea" rows="3" aria-label="Graph JSON">' + escapeHtml(exampleGraph) + '</textarea>' +
          '<div style="margin-top:8px"><button class="btn btn-secondary btn-sm" onclick="graphAnalyze(\'ciem\')">Analyze CIEM</button> <button class="btn btn-secondary btn-sm" onclick="graphAnalyze(\'kspm\')">Analyze KSPM</button>' +
          (canWrite ? ' <button class="btn btn-primary btn-sm" onclick="graphImport()">Import Graph (admin)</button>' : '') + '</div>' +
          '<div id="graphAnalyzeResult" class="form-hint" style="margin-top:8px">CIEM/KSPM analysis uses only the graph supplied here; empty graph returns zero findings.</div>' +
        '</div></article>';
    } catch (err) {
      showError(target, err, 'Failed to load security graph');
    }
  }

  async function graphLineage() {
    var node = ((byId('graphNodeId') || {}).value || '').trim();
    var out = byId('graphLookupResult');
    if (!node) { showToast('Enter a node ID.', 'warning'); return; }
    try {
      var res = await apiGet('/api/graph/lineage/' + encodeURIComponent(node));
      if (out) out.textContent = 'Lineage: ' + JSON.stringify(res).slice(0, 700);
      showToast('Lineage loaded', 'success');
    } catch (err) {
      if (out) out.textContent = 'Error: ' + apiErrorText(err);
      showToast(apiErrorText(err), 'error', 'Lineage lookup failed');
    }
  }

  async function graphImpact() {
    var node = ((byId('graphNodeId') || {}).value || '').trim();
    var out = byId('graphLookupResult');
    if (!node) { showToast('Enter a node ID.', 'warning'); return; }
    try {
      var res = await apiGet('/api/graph/impact/' + encodeURIComponent(node));
      if (out) out.textContent = 'Impacted nodes: ' + JSON.stringify(res.impacted || []).slice(0, 700);
      showToast('Impact radius loaded', 'success');
    } catch (err) {
      if (out) out.textContent = 'Error: ' + apiErrorText(err);
      showToast(apiErrorText(err), 'error', 'Impact lookup failed');
    }
  }

  async function graphAnalyze(kind) {
    var out = byId('graphAnalyzeResult');
    var raw = ((byId('graphAnalyzeInput') || {}).value || '{}').trim();
    var payload;
    try { payload = JSON.parse(raw || '{}'); } catch (e) { showToast('Graph payload must be valid JSON.', 'warning'); return; }
    try {
      var res = await apiPost('/api/' + kind + '/analyze', payload);
      if (out) out.textContent = kind.toUpperCase() + ': ' + (res.total || 0) + ' findings. ' + JSON.stringify((res.findings || []).slice(0, 5)).slice(0, 600);
      showToast(kind.toUpperCase() + ' analysis complete (' + (res.total || 0) + ' findings)', 'success');
    } catch (err) {
      if (out) out.textContent = 'Error: ' + apiErrorText(err);
      showToast(apiErrorText(err), 'error', kind.toUpperCase() + ' analysis failed');
    }
  }

  async function graphImport() {
    if (!requireRole('admin', 'import graph data.')) return;
    var raw = ((byId('graphAnalyzeInput') || {}).value || '').trim();
    if (!raw) { showToast('Enter graph JSON first.', 'warning'); return; }
    try { JSON.parse(raw); } catch (e) { showToast('Graph payload must be valid JSON.', 'warning'); return; }
    try {
      var res = await apiPost('/api/graph/import', { data: raw });
      showToast('Graph import: ' + (res.status || 'ok'), res.status === 'ok' ? 'success' : 'warning');
      loadGraph();
    } catch (err) {
      showToast(apiErrorText(err), 'error', 'Graph import failed');
    }
  }

  async function loadVector() {
    var target = byId('vectorContent');
    if (!target) return;
    showLoading(target, 'Loading vector search...');
    try {
      var data = await apiGet('/api/vector/collections').catch(function (e) { return { error: apiErrorText(e) }; });
      if (data.error) { showError(target, { message: data.error }, 'Vector search unavailable'); return; }
      var cols = data.collections || [];
      var canWrite = hasRole('analyst');
      var rows = cols.length ? cols.map(function (c) {
        return '<tr><td>' + escapeHtml(c.name || '-') + '</td><td>' + escapeHtml(c.description || '-') + '</td><td>' + escapeHtml(c.document_count !== undefined ? c.document_count : 0) + '</td></tr>';
      }).join('') : emptyRow(3, 'No collections yet', 'Index findings or a document to create the first collection.', 'VEC');
      target.innerHTML =
        '<div class="metrics-grid" style="margin-bottom:12px">' +
          '<article class="metric-card"><div class="metric-label">Collections</div><div class="metric-value">' + escapeHtml(cols.length) + '</div></article>' +
          '<article class="metric-card"><div class="metric-label">Embedding Backend</div><div class="metric-value" style="font-size:15px">' + escapeHtml(data.embedding_backend || '-') + '</div><div class="change-neutral">' + escapeHtml(data.index_backend || '-') + '</div></article>' +
        '</div>' +
        '<p class="form-hint" style="margin-bottom:10px">' + escapeHtml(data.note || '') + '</p>' +
        '<div class="widget-grid" style="margin-bottom:12px">' +
          '<article class="card"><header class="card-header"><h3 class="card-title">Search</h3></header><div class="card-body">' +
            '<div class="inline-form"><input id="vectorQuery" class="form-input" placeholder="Query (e.g. aws secret)" aria-label="Vector query">' +
            '<input id="vectorCollection" class="form-input" placeholder="Collection (optional)" aria-label="Collection" style="max-width:160px">' +
            '<button class="btn btn-primary btn-sm" onclick="vectorSearch()">Search</button></div>' +
            '<div id="vectorSearchResult" style="margin-top:10px"></div>' +
          '</div></article>' +
          '<article class="card"><header class="card-header"><h3 class="card-title">Index Content</h3></header><div class="card-body">' +
            '<textarea id="vectorDocContent" class="form-textarea" rows="2" placeholder="Document content to index" aria-label="Document content to index"></textarea>' +
            '<div class="inline-form" style="margin-top:8px"><input id="vectorDocId" class="form-input" placeholder="Document ID (optional)" aria-label="Document ID">' +
            '<input id="vectorDocCollection" class="form-input" placeholder="Collection (default default)" aria-label="Collection">' +
            '<button class="btn btn-secondary btn-sm" onclick="vectorIndexDoc()"' + (canWrite ? '' : ' disabled') + '>Index Document</button>' +
            '<button class="btn btn-primary btn-sm" onclick="vectorIndexFindings()"' + (canWrite ? '' : ' disabled') + '>Index Findings</button></div>' +
            '<div id="vectorIndexResult" class="form-hint" style="margin-top:8px"></div>' +
          '</div></article>' +
        '</div>' +
        '<article class="card"><header class="card-header"><h3 class="card-title">Collections</h3></header><div class="card-body"><div class="table-container"><table><thead><tr><th>Collection</th><th>Description</th><th>Documents</th></tr></thead><tbody>' + rows + '</tbody></table></div></div></article>';
    } catch (err) {
      showError(target, err, 'Failed to load vector search');
    }
  }

  async function vectorSearch() {
    var q = ((byId('vectorQuery') || {}).value || '').trim();
    var collection = ((byId('vectorCollection') || {}).value || '').trim();
    var out = byId('vectorSearchResult');
    if (!q) { showToast('Enter a search query.', 'warning'); return; }
    try {
      var body = { query: q, k: 10 };
      if (collection) body.collection = collection;
      var res = await apiPost('/api/vector/search', body);
      var items = res.results || [];
      if (out) out.innerHTML = items.length ? '<div class="table-container"><table><thead><tr><th>Score</th><th>Document</th><th>Content</th></tr></thead><tbody>' + items.map(function (r) {
        return '<tr><td>' + escapeHtml(r.score) + '</td><td>' + escapeHtml(r.id || '-') + '</td><td>' + escapeHtml(shortId(r.content || '', 120)) + '</td></tr>';
      }).join('') + '</tbody></table></div>' : '<p class="form-hint">No matches returned.</p>';
      showToast('Vector search complete (' + items.length + ' results)', 'success');
    } catch (err) {
      if (out) out.textContent = 'Error: ' + apiErrorText(err);
      showToast(apiErrorText(err), 'error', 'Vector search failed');
    }
  }

  async function vectorIndexDoc() {
    if (!requireRole('analyst', 'index documents.')) return;
    var content = ((byId('vectorDocContent') || {}).value || '').trim();
    var out = byId('vectorIndexResult');
    if (!content) { showToast('Enter content to index.', 'warning'); return; }
    try {
      var body = { content: content, id: ((byId('vectorDocId') || {}).value || '').trim() || undefined, collection: ((byId('vectorDocCollection') || {}).value || 'default').trim() || 'default' };
      var res = await apiPost('/api/vector/index', body);
      if (out) out.textContent = 'Indexed ' + res.id + ' in ' + res.collection;
      showToast('Document indexed', 'success');
      loadVector();
    } catch (err) {
      if (out) out.textContent = 'Error: ' + apiErrorText(err);
      showToast(apiErrorText(err), 'error', 'Index failed');
    }
  }

  async function vectorIndexFindings() {
    if (!requireRole('analyst', 'index findings.')) return;
    var out = byId('vectorIndexResult');
    try {
      var res = await apiPost('/api/vector/index-findings', { limit: 200 });
      if (out) out.textContent = 'Indexed ' + res.indexed + ' of ' + res.requested + ' findings.';
      showToast('Indexed ' + res.indexed + ' findings', 'success');
      loadVector();
    } catch (err) {
      if (out) out.textContent = 'Error: ' + apiErrorText(err);
      showToast(apiErrorText(err), 'error', 'Findings indexing failed');
    }
  }

  async function loadUEBA() {
    var target = byId('uebaContent');
    if (!target) return;
    showLoading(target, 'Loading UEBA streaming...');
    try {
      var results = await Promise.all([
        apiGet('/api/ueba/stats').catch(function () { return {}; }),
        apiGet('/api/ueba/alerts?limit=50').catch(function () { return { alerts: [] }; }),
        apiGet('/api/ueba/baselines?limit=50').catch(function () { return { baselines: [] }; }),
        apiGet('/api/ueba/anomalies?threshold=3.0').catch(function () { return { anomalies: [] }; })
      ]);
      var stats = results[0] || {};
      var alerts = results[1].alerts || [];
      var baselines = results[2].baselines || [];
      var anomalies = results[3].anomalies || [];
      var canWrite = hasRole('analyst');
      var ruleRows = (stats.rules || []).length ? stats.rules.map(function (r) {
        return '<tr><td>' + escapeHtml(r.rule_id) + '</td><td>' + escapeHtml(r.name) + '</td><td>' + badge(r.severity) + '</td><td>' + escapeHtml(r.min_occurrences) + '</td><td>' + (r.enabled ? 'yes' : 'no') + '</td></tr>';
      }).join('') : emptyRow(5, 'No UEBA rules loaded', '', 'UEB');
      var alertRows = alerts.length ? alerts.map(function (a) {
        return '<tr><td>' + escapeHtml(a.rule_id || a.rule_name || '-') + '</td><td>' + escapeHtml(a.user_id || a.source || '-') + '</td><td>' + badge(a.severity || 'unknown') + '</td><td>' + escapeHtml(shortId(a.message || JSON.stringify(a), 100)) + '</td></tr>';
      }).join('') : emptyRow(4, 'No alerts yet', 'Ingest events below to trigger rules.', 'UEB');
      var baselineRows = baselines.length ? baselines.map(function (b) {
        return '<tr><td>' + escapeHtml(b.user_id) + '</td><td>' + escapeHtml(Number(b.anomaly_score || 0).toFixed ? Number(b.anomaly_score || 0).toFixed(2) : b.anomaly_score) + '</td><td>' + escapeHtml(JSON.stringify(b.details || {}).slice(0, 100)) + '</td></tr>';
      }).join('') : emptyRow(3, 'No baselines yet', '', 'UEB');
      var sample = '[{"event_type":"data_download","source":"alice","target":"customer_export.csv"},{"event_type":"data_download","source":"alice","target":"customer_export2.csv"},{"event_type":"data_download","source":"alice","target":"customer_export3.csv"}]';
      target.innerHTML =
        '<div class="metrics-grid" style="margin-bottom:12px">' +
          '<article class="metric-card"><div class="metric-label">Baselines</div><div class="metric-value">' + escapeHtml(stats.baselines || 0) + '</div></article>' +
          '<article class="metric-card"><div class="metric-label">Alerts</div><div class="metric-value">' + escapeHtml(stats.alerts || 0) + '</div></article>' +
          '<article class="metric-card"><div class="metric-label">Rules</div><div class="metric-value">' + escapeHtml((stats.rules || []).length) + '</div></article>' +
          '<article class="metric-card"><div class="metric-label">Anomalous Users</div><div class="metric-value" style="color:var(--warning)">' + escapeHtml(anomalies.length) + '</div></article>' +
        '</div>' +
        '<article class="card" style="margin-bottom:12px"><header class="card-header"><h3 class="card-title">Ingest Stream Events</h3></header><div class="card-body">' +
          '<textarea id="uebaEventsInput" class="form-textarea" rows="3" aria-label="UEBA events JSON">' + escapeHtml(sample) + '</textarea>' +
          '<div style="margin-top:8px"><button class="btn btn-primary btn-sm" onclick="uebaIngest()"' + (canWrite ? '' : ' disabled') + '>Ingest Events</button> <span id="uebaIngestResult" class="form-hint"></span></div>' +
          '<p class="form-hint">' + escapeHtml(stats.mode || '') + '</p>' +
        '</div></article>' +
        '<div class="widget-grid" style="margin-bottom:12px">' +
          '<article class="card"><header class="card-header"><h3 class="card-title">Detection Rules</h3></header><div class="card-body"><div class="table-container"><table><thead><tr><th>ID</th><th>Name</th><th>Severity</th><th>Min Occ</th><th>Enabled</th></tr></thead><tbody>' + ruleRows + '</tbody></table></div></div></article>' +
          '<article class="card"><header class="card-header"><h3 class="card-title">Recent Alerts</h3></header><div class="card-body"><div class="table-container"><table><thead><tr><th>Rule</th><th>User</th><th>Severity</th><th>Message</th></tr></thead><tbody>' + alertRows + '</tbody></table></div></div></article>' +
        '</div>' +
        '<article class="card"><header class="card-header"><h3 class="card-title">User Baselines</h3></header><div class="card-body"><div class="table-container"><table><thead><tr><th>User</th><th>Anomaly Score</th><th>Details</th></tr></thead><tbody>' + baselineRows + '</tbody></table></div></div></article>';
    } catch (err) {
      showError(target, err, 'Failed to load UEBA data');
    }
  }

  async function uebaIngest() {
    if (!requireRole('analyst', 'ingest UEBA events.')) return;
    var raw = ((byId('uebaEventsInput') || {}).value || '').trim();
    var out = byId('uebaIngestResult');
    var payload;
    try { payload = JSON.parse(raw); } catch (e) { showToast('Events must be valid JSON array.', 'warning'); return; }
    var events = Array.isArray(payload) ? payload : (payload.events || []);
    try {
      var res = await apiPost('/api/ueba/events', { events: events });
      if (out) out.textContent = 'Ingested ' + (res.ingested || 0) + ' events; alerts: ' + ((res.alerts || []).length) + ', anomalies: ' + ((res.anomalies || []).length);
      showToast('UEBA events processed', 'success');
      loadUEBA();
    } catch (err) {
      if (out) out.textContent = 'Error: ' + apiErrorText(err);
      showToast(apiErrorText(err), 'error', 'UEBA ingest failed');
    }
  }

  async function loadEBPF() {
    var target = byId('ebpfContent');
    if (!target) return;
    showLoading(target, 'Loading eBPF sensor status...');
    try {
      var results = await Promise.all([
        apiGet('/api/ebpf/status').catch(function (e) { return { error: apiErrorText(e) }; }),
        apiGet('/api/ebpf/events?limit=50').catch(function () { return { events: [] }; })
      ]);
      var st = results[0] || {};
      var events = (results[1] || {}).events || [];
      if (st.error) { showError(target, { message: st.error }, 'eBPF status unavailable'); return; }
      var canAnalyst = hasRole('analyst');
      var rows = events.length ? events.map(function (ev) {
        return '<tr><td>' + escapeHtml(ev.event_type || ev.type || '-') + '</td><td>' + escapeHtml(ev.process || ev.pid || '-') + '</td><td>' + escapeHtml(ev.path || ev.target || '-') + '</td><td>' + escapeHtml(ev.timestamp || '-') + '</td><td>' + (ev.simulated ? '<span class="badge badge-medium">simulated</span>' : '<span class="badge badge-info">live</span>') + '</td></tr>';
      }).join('') : emptyRow(5, 'No runtime events yet', 'Start simulation below to generate labelled synthetic telemetry.', 'EBP');
      var stats = st.stats || {};
      target.innerHTML =
        '<div class="metrics-grid" style="margin-bottom:12px">' +
          '<article class="metric-card"><div class="metric-label">Available</div><div class="metric-value" style="font-size:16px">' + (st.available ? 'yes' : 'no') + '</div></article>' +
          '<article class="metric-card"><div class="metric-label">Mode</div><div class="metric-value" style="font-size:16px">' + escapeHtml(st.mode || 'stopped') + '</div></article>' +
          '<article class="metric-card"><div class="metric-label">Running</div><div class="metric-value" style="font-size:16px">' + (st.running ? 'yes' : 'no') + '</div></article>' +
          '<article class="metric-card"><div class="metric-label">Events</div><div class="metric-value">' + escapeHtml(stats.total_events !== undefined ? stats.total_events : events.length) + '</div></article>' +
        '</div>' +
        '<div class="inline-form" style="margin-bottom:10px">' +
          '<button class="btn btn-primary btn-sm" onclick="ebpfStart(false)"' + (canAnalyst ? '' : ' disabled') + '>Start Real</button>' +
          '<button class="btn btn-secondary btn-sm" onclick="ebpfStart(true)"' + (canAnalyst ? '' : ' disabled') + '>Start Simulation</button>' +
          '<button class="btn btn-danger btn-sm" onclick="ebpfStop()"' + (canAnalyst ? '' : ' disabled') + '>Stop</button>' +
          '<span id="ebpfActionResult" class="form-hint"></span>' +
        '</div>' +
        '<p class="form-hint" style="margin-bottom:10px">' + escapeHtml(st.note || '') + '</p>' +
        '<article class="card"><header class="card-header"><h3 class="card-title">Recent Events</h3></header><div class="card-body"><div class="table-container"><table><thead><tr><th>Type</th><th>Process</th><th>Path / Target</th><th>Timestamp</th><th>Source</th></tr></thead><tbody>' + rows + '</tbody></table></div></div></article>';
    } catch (err) {
      showError(target, err, 'Failed to load eBPF status');
    }
  }

  async function ebpfStart(simulate) {
    if (!requireRole('analyst', 'control eBPF sensors.')) return;
    var out = byId('ebpfActionResult');
    try {
      var res = await apiPost('/api/ebpf/start', { simulate: !!simulate });
      if (out) out.textContent = 'Started in mode: ' + (res.mode || '-');
      showToast('eBPF sensor: ' + (res.mode || 'started'), res.simulation ? 'info' : 'success');
      loadEBPF();
    } catch (err) {
      if (out) out.textContent = 'Error: ' + apiErrorText(err);
      showToast(apiErrorText(err), 'error', 'eBPF start failed');
    }
  }

  async function ebpfStop() {
    if (!requireRole('analyst', 'control eBPF sensors.')) return;
    var out = byId('ebpfActionResult');
    try {
      var res = await apiPost('/api/ebpf/stop', {});
      if (out) out.textContent = 'Stopped; mode: ' + (res.mode || '-');
      showToast('eBPF sensor stopped', 'success');
      loadEBPF();
    } catch (err) {
      if (out) out.textContent = 'Error: ' + apiErrorText(err);
      showToast(apiErrorText(err), 'error', 'eBPF stop failed');
    }
  }

  async function loadPolicies() {
    var target = byId('policiesContent');
    if (!target) return;
    showLoading(target, 'Loading policies...');
    try {
      var data = await apiGet('/api/policies').catch(function (e) { return { error: apiErrorText(e) }; });
      if (data.error) { showError(target, { message: data.error }, 'Policy engine unavailable'); return; }
      var policies = data.policies || [];
      var canAnalyst = hasRole('analyst');
      var canAdmin = hasRole('admin');
      var rows = policies.length ? policies.map(function (p) {
        return '<tr><td>' + escapeHtml(p.rule_id) + '</td><td>' + escapeHtml(p.name || '-') + '</td><td>' + badge(p.decision || 'unknown') + '</td><td>' + escapeHtml(p.scope || '-') + '</td><td>' + badge(p.severity || 'unknown') + '</td><td>' + escapeHtml(shortId(p.natural_language || p.description || '-', 70)) + '</td><td><button class="btn btn-secondary btn-sm" onclick="policyEvaluate(\'' + escapeHtml(p.rule_id) + '\')">Eval</button> ' + (canAdmin ? '<button class="btn btn-danger btn-sm" onclick="policyDelete(\'' + escapeHtml(p.rule_id) + '\')">Delete</button>' : '') + '</td></tr>';
      }).join('') : emptyRow(7, 'No policies yet', 'Create a policy from natural language below.', 'POL');
      target.innerHTML =
        '<div class="metrics-grid" style="margin-bottom:12px">' +
          '<article class="metric-card"><div class="metric-label">Policies</div><div class="metric-value">' + escapeHtml(data.total || 0) + '</div></article>' +
          '<article class="metric-card"><div class="metric-label">Engine</div><div class="metric-value" style="font-size:16px">' + escapeHtml(data.engine || '-') + '</div><div class="change-neutral">OPA available: ' + (data.opa_available ? 'yes' : 'no') + '</div></article>' +
        '</div>' +
        '<p class="form-hint" style="margin-bottom:10px">' + escapeHtml(data.note || '') + '</p>' +
        '<div class="widget-grid" style="margin-bottom:12px">' +
          '<article class="card"><header class="card-header"><h3 class="card-title">Author Policy from Text</h3></header><div class="card-body">' +
            '<textarea id="policyTextInput" class="form-textarea" rows="2" placeholder="e.g. Deny production deploys when critical severity findings exist">Deny production access when critical secrets are exposed</textarea>' +
            '<div class="inline-form" style="margin-top:8px"><input id="policyRuleId" class="form-input" placeholder="Rule ID (optional)" aria-label="Rule ID">' +
            '<select id="policySeverity" class="form-select" style="max-width:120px" aria-label="Severity"><option value="medium">Medium</option><option value="high">High</option><option value="critical">Critical</option></select>' +
            '<button class="btn btn-primary btn-sm" onclick="policyFromText()"' + (canAnalyst ? '' : ' disabled') + '>Generate policy</button></div>' +
            '<div id="policyActionResult" class="form-hint" style="margin-top:8px"></div>' +
          '</div></article>' +
          '<article class="card"><header class="card-header"><h3 class="card-title">Evaluate Policy</h3></header><div class="card-body">' +
            '<div class="inline-form" style="margin-bottom:6px"><input id="policyEvalRuleId" class="form-input" placeholder="Rule ID (blank = all)" aria-label="Rule ID"></div>' +
            '<textarea id="policyEvalInput" class="form-textarea" rows="2" aria-label="Policy input JSON">{"severity":"critical","environment":"prod","role":"analyst","resource":"secret","action":"read"}</textarea>' +
            '<div style="margin-top:8px"><button class="btn btn-secondary btn-sm" onclick="policyEvaluate()"' + (canAnalyst ? '' : ' disabled') + '>Evaluate</button></div>' +
            '<div id="policyEvalResult" class="form-hint" style="margin-top:8px"></div>' +
          '</div></article>' +
        '</div>' +
        '<article class="card"><header class="card-header"><h3 class="card-title">Policy Library</h3></header><div class="card-body"><div class="table-container"><table><thead><tr><th>Rule ID</th><th>Name</th><th>Decision</th><th>Scope</th><th>Severity</th><th>Description</th><th>Actions</th></tr></thead><tbody>' + rows + '</tbody></table></div></div></article>';
    } catch (err) {
      showError(target, err, 'Failed to load policies');
    }
  }

  async function policyFromText() {
    if (!requireRole('analyst', 'author policies.')) return;
    var text = ((byId('policyTextInput') || {}).value || '').trim();
    var out = byId('policyActionResult');
    if (!text) { showToast('Enter policy text.', 'warning'); return; }
    try {
      var body = { text: text, severity: ((byId('policySeverity') || {}).value || 'medium') };
      var rid = ((byId('policyRuleId') || {}).value || '').trim();
      if (rid) body.rule_id = rid;
      var res = await apiPost('/api/policies/from-text', body);
      if (out) out.textContent = 'Created ' + ((res.policy || {}).rule_id || 'policy') + '. Rego: ' + String((res.policy || {}).rego || '').slice(0, 200);
      showToast('Policy created from text', 'success');
      loadPolicies();
    } catch (err) {
      if (out) out.textContent = 'Error: ' + apiErrorText(err);
      showToast(apiErrorText(err), 'error', 'Policy authoring failed');
    }
  }

  async function policyEvaluate(ruleId) {
    if (!requireRole('analyst', 'evaluate policies.')) return;
    var rid = ruleId || ((byId('policyEvalRuleId') || {}).value || '').trim();
    var raw = ((byId('policyEvalInput') || {}).value || '{}').trim();
    var out = byId('policyEvalResult');
    var input;
    try { input = JSON.parse(raw || '{}'); } catch (e) { showToast('Policy input must be valid JSON.', 'warning'); return; }
    try {
      var body = { input: input };
      if (rid) body.rule_id = rid;
      var res = await apiPost('/api/policies/evaluate', body);
      var results = res.results || [];
      var text = results.map(function (r) { return (r.rule_id || r.policy_name || 'policy') + ': ' + (r.decision || 'review') + ' (' + (r.engine || res.engine || '') + ') ' + JSON.stringify(r.messages || r.message || '').slice(0, 180); }).join(' | ');
      if (out) out.textContent = text || JSON.stringify(res).slice(0, 500);
      showToast('Policy evaluated (' + results.length + ' result(s))', 'success');
    } catch (err) {
      if (out) out.textContent = 'Error: ' + apiErrorText(err);
      showToast(apiErrorText(err), 'error', 'Policy evaluation failed');
    }
  }

  async function policyDelete(ruleId) {
    if (!requireRole('admin', 'delete policies.')) return;
    if (!window.confirm('Delete policy ' + ruleId + '?')) return;
    try {
      await apiDelete('/api/policies/' + encodeURIComponent(ruleId));
      showToast('Policy deleted', 'success');
      loadPolicies();
    } catch (err) {
      showToast(apiErrorText(err), 'error', 'Policy delete failed');
    }
  }

  async function loadAIRemediation() {
    var target = byId('airemediationContent');
    if (!target) return;
    showLoading(target, 'Loading AI remediation...');
    try {
      var results = await Promise.all([
        apiGet('/api/ai-remediation/status').catch(function () { return {}; }),
        apiGet('/api/ai-remediation/plans').catch(function () { return { plans: [] }; }),
        apiGet('/api/ai-remediation/actions').catch(function () { return { actions: [] }; })
      ]);
      var status = results[0] || {};
      var plans = results[1].plans || [];
      var actions = results[2].actions || [];
      var canAnalyst = hasRole('analyst');
      var canAdmin = hasRole('admin');
      var planRows = plans.length ? plans.map(function (p) {
        return '<tr><td>' + escapeHtml(p.plan_id) + '</td><td>' + escapeHtml(p.finding_id || '-') + '</td><td>' + escapeHtml(p.title || p.finding_type || '-') + '</td><td>' + escapeHtml(p.remediation_type || '-') + '</td><td>' + escapeHtml(p.risk_level || '-') + '</td><td><button class="btn btn-secondary btn-sm" onclick="aiCreateAction(\'' + escapeHtml(p.plan_id) + '\')"' + (canAnalyst ? '' : ' disabled') + '>Create action</button></td></tr>';
      }).join('') : emptyRow(6, 'No remediation plans yet', 'Generate a plan from a finding ID above.', 'AIR');
      var actionRows = actions.length ? actions.map(function (a) {
        return '<tr><td>' + escapeHtml(a.action_id || a.id || '-') + '</td><td>' + escapeHtml(a.plan_id || '-') + '</td><td>' + badge(a.status || 'pending') + '</td><td>' + escapeHtml(shortId(a.error_message || a.message || '-', 70)) + '</td><td><button class="btn btn-secondary btn-sm" onclick="aiExecuteAction(\'' + escapeHtml(a.action_id || a.id) + '\')"' + (canAdmin ? '' : ' disabled') + '>Execute</button> <button class="btn btn-secondary btn-sm" onclick="aiRollbackAction(\'' + escapeHtml(a.action_id || a.id) + '\')"' + (canAdmin ? '' : ' disabled') + '>Rollback</button></td></tr>';
      }).join('') : emptyRow(5, 'No remediation actions yet', 'Create an action from a plan.', 'AIR');
      target.innerHTML =
        '<div class="metrics-grid" style="margin-bottom:12px">' +
          '<article class="metric-card"><div class="metric-label">Mode</div><div class="metric-value" style="font-size:16px">' + escapeHtml(status.mode || 'advisory') + '</div></article>' +
          '<article class="metric-card"><div class="metric-label">Execution</div><div class="metric-value" style="font-size:16px">' + (status.execution_available ? 'available' : 'not available') + '</div></article>' +
          '<article class="metric-card"><div class="metric-label">Plans</div><div class="metric-value">' + escapeHtml(plans.length) + '</div></article>' +
          '<article class="metric-card"><div class="metric-label">Actions</div><div class="metric-value">' + escapeHtml(actions.length) + '</div></article>' +
        '</div>' +
        '<p class="form-hint" style="margin-bottom:10px">' + escapeHtml(status.note || '') + '</p>' +
        '<article class="card" style="margin-bottom:12px"><header class="card-header"><h3 class="card-title">Generate Plan from Finding ID</h3></header><div class="card-body">' +
          '<div class="inline-form"><input id="aiFindingId" class="form-input" type="number" min="1" placeholder="Finding ID" aria-label="Finding ID" style="max-width:160px">' +
          '<button class="btn btn-primary btn-sm" onclick="aiCreatePlan()"' + (canAnalyst ? '' : ' disabled') + '>Generate Plan</button><span id="aiPlanResult" class="form-hint"></span></div>' +
        '</div></article>' +
        '<div class="widget-grid" style="margin-bottom:12px">' +
          '<article class="card"><header class="card-header"><h3 class="card-title">Plans</h3></header><div class="card-body"><div class="table-container"><table><thead><tr><th>Plan</th><th>Finding</th><th>Title</th><th>Type</th><th>Risk</th><th>Action</th></tr></thead><tbody>' + planRows + '</tbody></table></div></div></article>' +
          '<article class="card"><header class="card-header"><h3 class="card-title">Actions</h3></header><div class="card-body"><div class="table-container"><table><thead><tr><th>Action</th><th>Plan</th><th>Status</th><th>Message</th><th>Controls</th></tr></thead><tbody>' + actionRows + '</tbody></table></div><div id="aiActionResult" class="form-hint" style="margin-top:8px"></div></div></article>' +
        '</div>';
    } catch (err) {
      showError(target, err, 'Failed to load AI remediation');
    }
  }

  async function aiCreatePlan() {
    if (!requireRole('analyst', 'generate remediation plans.')) return;
    var fid = ((byId('aiFindingId') || {}).value || '').trim();
    var out = byId('aiPlanResult');
    if (!fid) { showToast('Enter a finding ID.', 'warning'); return; }
    try {
      var res = await apiPost('/api/ai-remediation/plan', { finding_id: Number(fid) });
      var p = res.plan || {};
      if (out) out.textContent = 'Plan ' + (p.plan_id || '') + ': ' + (p.title || '') + ' - ' + (res.note || '');
      showToast('Remediation plan generated', 'success');
      loadAIRemediation();
    } catch (err) {
      if (out) out.textContent = 'Error: ' + apiErrorText(err);
      showToast(apiErrorText(err), 'error', 'Plan generation failed');
    }
  }

  async function aiCreateAction(planId) {
    if (!requireRole('analyst', 'create remediation actions.')) return;
    var out = byId('aiActionResult');
    try {
      var res = await apiPost('/api/ai-remediation/actions', { plan_id: planId });
      if (out) out.textContent = 'Action created: ' + ((res.action || {}).action_id || '');
      showToast('Remediation action created', 'success');
      loadAIRemediation();
    } catch (err) {
      if (out) out.textContent = 'Error: ' + apiErrorText(err);
      showToast(apiErrorText(err), 'error', 'Action creation failed');
    }
  }

  async function aiExecuteAction(actionId) {
    if (!requireRole('admin', 'execute remediation actions.')) return;
    var out = byId('aiActionResult');
    try {
      var res = await apiPost('/api/ai-remediation/actions/' + encodeURIComponent(actionId) + '/execute', {});
      if (out) out.textContent = 'Execute status: ' + (res.status || '-') + ' - ' + (res.message || '');
      showToast(res.message || ('Execute status: ' + res.status), res.status === 'completed' ? 'success' : 'warning');
      loadAIRemediation();
    } catch (err) {
      if (out) out.textContent = 'Error: ' + apiErrorText(err);
      showToast(apiErrorText(err), 'error', 'Execute failed');
    }
  }

  async function aiRollbackAction(actionId) {
    if (!requireRole('admin', 'rollback remediation actions.')) return;
    var out = byId('aiActionResult');
    try {
      var res = await apiPost('/api/ai-remediation/actions/' + encodeURIComponent(actionId) + '/rollback', {});
      if (out) out.textContent = 'Rollback: ' + (res.status || '-') + ' - ' + (res.note || '');
      showToast(res.note || ('Rollback: ' + res.status), 'info');
      loadAIRemediation();
    } catch (err) {
      if (out) out.textContent = 'Error: ' + apiErrorText(err);
      showToast(apiErrorText(err), 'error', 'Rollback failed');
    }
  }

  async function loadPlatform() {
    var target = byId('platformContent');
    if (!target) return;
    showLoading(target, 'Loading platform integration status...');
    try {
      var results = await Promise.all([
        apiGet('/api/github-app/status').catch(function () { return {}; }),
        apiGet('/api/pagerduty/status').catch(function () { return {}; }),
        apiGet('/api/graphql/status').catch(function () { return {}; }),
        apiGet('/api/enterprise/status').catch(function () { return {}; }),
        apiGet('/api/enterprise/scans?limit=20').catch(function () { return { items: [] }; })
      ]);
      var gh = results[0] || {}, pd = results[1] || {}, gql = results[2] || {}, ext = results[3] || {}, scans = results[4] || {};
      var canAnalyst = hasRole('analyst');
      var scanRows = (scans.items || []).length ? scans.items.map(function (sc) {
        return '<tr><td>' + escapeHtml(shortId(sc.scan_id, 20)) + '</td><td>' + badge(sc.status) + '</td><td>' + fmtDate(sc.started_at) + '</td><td>' + fmtDate(sc.completed_at) + '</td><td>' + escapeHtml(JSON.stringify(sc.summary || {}).slice(0, 120)) + '</td></tr>';
      }).join('') : emptyRow(5, 'No enterprise scans recorded yet', 'Run an enterprise scan from the Enterprise Suite section.', 'PLT');
      target.innerHTML =
        '<div class="widget-grid" style="margin-bottom:12px">' +
          '<article class="card"><header class="card-header"><h3 class="card-title">GitHub App</h3><div class="card-actions">' + (gh.configured ? '<span class="badge badge-remediated">configured</span>' : '<span class="badge badge-false">not configured</span>') + '</div></header><div class="card-body">' +
            '<div class="detail-row"><span class="detail-label">App ID</span><span class="detail-value">' + escapeHtml(gh.app_id || '-') + '</span></div>' +
            '<div class="detail-row"><span class="detail-label">Installation</span><span class="detail-value">' + escapeHtml(gh.installation_id || '-') + '</span></div>' +
            '<div class="detail-row"><span class="detail-label">Private key source</span><span class="detail-value">' + escapeHtml(gh.private_key_source || '-') + '</span></div>' +
            '<div class="detail-row"><span class="detail-label">PyJWT available</span><span class="detail-value">' + (gh.jwt_available ? 'yes' : 'no') + '</span></div>' +
            '<div class="detail-row"><span class="detail-label">PAT fallback</span><span class="detail-value">' + (gh.pat_fallback_configured ? 'configured' : 'not configured') + '</span></div>' +
            '<div style="margin-top:8px"><button class="btn btn-secondary btn-sm" onclick="platformGithubInstallations()"' + (canAnalyst ? '' : ' disabled') + '>List Installations</button></div>' +
            '<p class="form-hint" style="margin-top:6px">' + escapeHtml(gh.note || '') + '</p><div id="platformActionResult" class="form-hint"></div>' +
          '</div></article>' +
          '<article class="card"><header class="card-header"><h3 class="card-title">PagerDuty</h3><div class="card-actions">' + (pd.configured ? '<span class="badge badge-remediated">configured</span>' : '<span class="badge badge-false">not configured</span>') + '</div></header><div class="card-body">' +
            '<div class="detail-row"><span class="detail-label">Mode</span><span class="detail-value">' + escapeHtml(pd.mode || 'not_configured') + '</span></div>' +
            '<div class="detail-row"><span class="detail-label">Events API v2</span><span class="detail-value">' + (pd.events_api ? 'enabled' : 'disabled') + '</span></div>' +
            '<div class="detail-row"><span class="detail-label">REST API</span><span class="detail-value">' + (pd.rest_api ? 'enabled' : 'disabled') + '</span></div>' +
            '<div style="margin-top:8px"><button class="btn btn-secondary btn-sm" onclick="platformPagerDutyTest()"' + (canAnalyst ? '' : ' disabled') + '>Test PagerDuty</button></div>' +
            '<p class="form-hint" style="margin-top:6px">' + escapeHtml(pd.note || '') + '</p>' +
          '</div></article>' +
          '<article class="card"><header class="card-header"><h3 class="card-title">GraphQL API</h3><div class="card-actions">' + (gql.available ? '<span class="badge badge-info">available</span>' : '<span class="badge badge-false">not enabled</span>') + '</div></header><div class="card-body">' +
            '<div class="detail-row"><span class="detail-label">Endpoint</span><span class="detail-value">' + escapeHtml(gql.endpoint || '/graphql') + '</span></div>' +
            '<div class="detail-row"><span class="detail-label">Schema registered</span><span class="detail-value">' + (gql.schema ? 'yes' : 'no') + '</span></div>' +
            '<p class="form-hint" style="margin-top:6px">' + escapeHtml(gql.note || '') + '</p>' +
          '</div></article>' +
        '</div>' +
        '<article class="card"><header class="card-header"><h3 class="card-title">Enterprise Scan Tracking</h3></header><div class="card-body"><div class="table-container"><table><thead><tr><th>Scan</th><th>Status</th><th>Started</th><th>Completed</th><th>Summary</th></tr></thead><tbody>' + scanRows + '</tbody></table></div></div></article>';
    } catch (err) {
      showError(target, err, 'Failed to load platform status');
    }
  }

  async function platformGithubInstallations() {
    if (!requireRole('analyst', 'list GitHub App installations.')) return;
    var out = byId('platformActionResult');
    try {
      var res = await apiPost('/api/github-app/installations', {});
      if (out) out.textContent = 'Installations: ' + JSON.stringify(res.installations || []).slice(0, 500);
      showToast('GitHub App installations loaded', 'success');
    } catch (err) {
      if (out) out.textContent = 'Error: ' + apiErrorText(err);
      showToast(apiErrorText(err), 'error', 'GitHub App request failed');
    }
  }

  async function platformPagerDutyTest() {
    if (!requireRole('analyst', 'test PagerDuty.')) return;
    var out = byId('platformActionResult');
    try {
      var res = await apiPost('/api/pagerduty/test', {});
      if (out) out.textContent = 'PagerDuty: ' + (res.status || '-') + ' ' + (res.message || '');
      showToast('PagerDuty: ' + (res.status || '-'), res.status === 'sent' ? 'success' : 'info');
    } catch (err) {
      if (out) out.textContent = 'Error: ' + apiErrorText(err);
      showToast(apiErrorText(err), 'error', 'PagerDuty test failed');
    }
  }

  // ---------------------------------------------------------------------------
  // Section routing & loaders
  // ---------------------------------------------------------------------------
  function loadSection(section) {
    switch (section) {
      case 'dashboard': loadDashboardData(); break;
      case 'findings': loadFindings(true); break;
      case 'darkweb': loadDarkWeb(); loadDarkWebStats(); loadThreatFeed(); loadThreatActors(); break;
      case 'advanced-darkweb': loadAdvancedDarkWeb(); break;
      case 'activity': loadActivity(); break;
      case 'history': loadHistory(); break;
      case 'suppression': loadSuppression(); break;
      case 'rotation': loadRotation(); break;
      case 'audit': loadAudit(); break;
      case 'scans': loadScans(); break;
      case 'incidents': loadIncidents(); break;
      case 'sla': loadSLA(); break;
      case 'remediation': loadRemediation(); break;
      case 'integrations': loadIntegrations(); break;
      case 'rules': loadRules(); break;
      case 'nhi': loadNHI(); break;
      case 'postincident': loadPostIncident(); break;
      case 'evidence': loadEvidence(); break;
      case 'coverage': loadCoverage(); break;
      case 'observability': loadObservability(); break;
      case 'clients': loadClients(); break;
      case 'devops': loadDevops(); break;
      case 'enterprise': loadEnterprise(); break;
      case 'dspm': loadDSPM(); break;
      case 'graph': loadGraph(); break;
      case 'vector': loadVector(); break;
      case 'ueba': loadUEBA(); break;
      case 'ebpf': loadEBPF(); break;
      case 'policies': loadPolicies(); break;
      case 'airemediation': loadAIRemediation(); break;
      case 'platform': loadPlatform(); break;
      case 'sprintops': loadSprintOps(); break;
      case 'futuretech': loadFutureTech(); break;
      case 'users': loadUsers(); break;
      case 'super-admin': loadSuperAdmin(); break;
      case 'offboarded': loadOffboarded(); break;
      case 'settings': loadSettings(); break;
      case 'monitor': loadMonitor(); break;
      case 'compliance':
        if (byId('complianceResult') && !byId('complianceResult').innerHTML.trim()) generateComplianceReport();
        break;
      case 'pdfcoverage': loadPdfCoverage(); break;
      case 'pushprotection':
        var pf = byId('pushContent'); if (pf) pf.focus();
        break;
      default: break;
    }
  }

  
  function toggleAccordion(btn) {
    var isCollapsed = btn.classList.contains('collapsed');
    document.querySelectorAll('.nav-accordion-group').forEach(function (group) {
      var b = group.querySelector('.nav-category');
      var p = group.querySelector('.nav-accordion-panel');
      if (b && p && b !== btn) {
        b.classList.add('collapsed');
        p.classList.add('collapsed');
      }
    });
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
    if (!State.token) return;
    section = String(section || 'dashboard');
    // Platform settings belong to the Super Admin only.
    if (section === 'settings' && !hasRole('admin')) {
      showToast('Settings are managed by the Super Admin only.', 'warning');
      return;
    }
    State.currentSection = section;
    try {
      if (window.location.hash !== '#section-' + section) {
        window.history.replaceState(null, '', '#section-' + section);
      }
    } catch (e) {}
    var target = byId('section-' + section);
    if (!target) {
      showToast('Section "' + section + '" is not available in this dashboard.', 'warning');
      return;
    }
    $$('.section-content').forEach(function (s) { s.classList.add('hidden'); });
    target.classList.remove('hidden');

    var navItem = el || $('.nav-item[data-section="' + section + '"]');
    $$('.nav-item').forEach(function (n) { n.classList.remove('active'); });
    if (navItem && navItem.classList && navItem.classList.contains('nav-item')) navItem.classList.add('active');

    var meta = SECTION_TITLES[section] || [section, ''];
    setText('pageTitle', meta[0]);
    setText('pageSubtitle', meta[1]);

    var sidebar = byId('sidebar');
    if (sidebar && sidebar.classList.contains('open') && window.innerWidth <= 1024) toggleSidebar();
    toggleNotifications(false);
    toggleUserMenu(false);

    loadSection(section);
  }

  // ---------------------------------------------------------------------------
  // Event bindings & init
  // ---------------------------------------------------------------------------
  function bindEvents() {
    var loginForm = byId('loginForm');
    if (loginForm) {
      loginForm.addEventListener('submit', function (ev) {
        ev.preventDefault();
        loginWithToken((byId('tokenInput') || {}).value || '');
      });
    }
    var findingSearch = byId('findingSearch');
    if (findingSearch) {
      var timer = null;
      findingSearch.addEventListener('input', function () {
        if (timer) clearTimeout(timer);
        timer = setTimeout(function () { loadFindings(true); }, 300);
      });
    }
    var sevFilter = byId('severityFilter');
    if (sevFilter) sevFilter.addEventListener('change', function () { loadFindings(true); });
    var statusFilter = byId('statusFilter');
    if (statusFilter) statusFilter.addEventListener('change', function () { loadFindings(true); });

    var globalSearch = byId('globalSearchInput');
    if (globalSearch) {
      globalSearch.addEventListener('focus', function () {
        openCommandPalette();
        var ci = byId('commandInput');
        if (ci) { ci.value = globalSearch.value || ''; renderCommands(ci.value); }
        globalSearch.blur();
      });
      globalSearch.addEventListener('keydown', function (ev) {
        if (ev.key === 'Enter') {
          ev.preventDefault();
          openCommandPalette();
          var ci = byId('commandInput');
          if (ci) { ci.value = globalSearch.value || ''; renderCommands(ci.value); }
        }
      });
    }

    var commandInput = byId('commandInput');
    if (commandInput) {
      commandInput.addEventListener('input', function () { renderCommands(commandInput.value); });
      commandInput.addEventListener('keydown', function (ev) {
        if (ev.key === 'Enter') {
          ev.preventDefault();
          var first = $('#commandResults .command-item');
          if (first) first.click();
        } else if (ev.key === 'Escape') {
          closeCommandPalette();
        }
      });
    }

    document.addEventListener('keydown', function (ev) {
      if ((ev.ctrlKey || ev.metaKey) && ev.key.toLowerCase() === 'k') {
        ev.preventDefault();
        openCommandPalette();
      } else if (ev.key === 'Escape') {
        closeCommandPalette();
        closeModal();
        closeDetailModal();
        toggleNotifications(false);
        toggleUserMenu(false);
      }
    });

    document.addEventListener('click', function (ev) {
      var target = ev.target;
      if (target && target.closest) {
        if (!target.closest('.user-menu')) {
          var dropdown = byId('userDropdown');
          if (dropdown) dropdown.classList.remove('open');
        }
        if (!target.closest('.notification-panel') && !target.closest('.notification-button')) {
          var panel = byId('notificationPanel');
          if (panel) panel.classList.remove('open');
        }
      }
    });
  }

  async function init() {
    loadTheme();
    bindEvents();
    applyWorkspaceChrome('viewer');
    // legacy path redirect: / served by host router; keep hash/section support
    var token = localStorage.getItem(TOKEN_KEY);
    if (!token) {
      // unified login page on same origin
      window.location.replace(loginUrl());
      return;
    }
    try {
      await validateStoredToken(token);
      applyWorkspaceChrome(State.role);
      // if user landed on a workspace not meant for their role, route to their default
      var r = String(State.role || 'viewer').toLowerCase();
      if (WORKSPACE === 'admin' && r !== 'admin') { window.location.replace(destForRoleSafe(r)); return; }
      if (WORKSPACE === 'analyst' && r === 'viewer') { window.location.replace('/viewer-dashboard'); return; }
      showApp();
      var target = sectionFromHash() || roleDefaultSection(r);
      if (target && target !== 'dashboard') {
        showSection(target, document.querySelector('.nav-item[data-section="' + target + '"]'));
      }
    } catch (err) {
      clearSession();
      window.location.replace(loginUrl());
    }
  }

  function destForRoleSafe(role) {
    role = String(role || 'viewer').toLowerCase();
    if (role === 'admin' || role === 'super_admin') return '/super-admin-dashboard';
    if (role === 'analyst') return '/Analyst-dashboard';
    return '/viewer-dashboard';
  }

  // ---------------------------------------------------------------------------
  // Enterprise Sprints & automation (Sprint 1/2/3 scans, OPA/ArgoCD, reports,
  // FIPS, tenants, enrichment, HA/DR, release utilities)
  // ---------------------------------------------------------------------------
  function soVal(id) { var el = byId(id); return el ? String(el.value || '').trim() : ''; }
  function soSet(id, value) {
    var el = byId(id);
    if (!el) return;
    el.textContent = typeof value === 'string' ? value : JSON.stringify(value, null, 2);
  }
  function soParseJson(id, fallback) {
    var raw = soVal(id);
    if (!raw) return fallback;
    try { return JSON.parse(raw); } catch (e) { throw new Error('Invalid JSON in ' + id + ': ' + e.message); }
  }
  function soDisabled(allowed) { return allowed ? '' : ' disabled title="Requires analyst or admin role"'; }
  function soDisabledAdmin(allowed) { return allowed ? '' : ' disabled title="Requires admin role"'; }
  function soCard(title, body) {
    return '<article class="card" style="margin-bottom:14px"><header class="card-header"><h3 class="card-title">' +
      title + '</h3></header><div class="card-body">' + body + '</div></article>';
  }
  function soItemsTable(items, cols) {
    if (!items || !items.length) return emptyRow(cols.length, 'No records', '', 'SPR');
    return '<div class="table-container"><table><thead><tr>' +
      cols.map(function (c) { return '<th>' + escapeHtml(c) + '</th>'; }).join('') +
      '</tr></thead><tbody>' +
      items.map(function (item) {
        return '<tr>' + cols.map(function (c) {
          var key = c.toLowerCase().replace(/\s+/g, '_');
          var val = item[key];
          if (val === undefined && c === 'Scan ID') val = item.scan_id || item.id;
          if (val === undefined && c === 'Started') val = item.started_at || item.created_at || item.scanned_at;
          if (val === undefined && c === 'Status') val = item.status || item.report_type || '';
          if (val === undefined && c === 'Findings') val = item.total_findings !== undefined ? item.total_findings : item.findings_count;
          if (val === undefined) val = item[c] !== undefined ? item[c] : '';
          if (typeof val === 'object' && val !== null) val = JSON.stringify(val);
          return '<td>' + escapeHtml(val === null || val === undefined || val === '' ? '-' : String(val)) + '</td>';
        }).join('') + '</tr>';
      }).join('') + '</tbody></table></div>';
  }

  async function loadSprintOps() {
    var target = byId('sprintOpsContent');
    if (!target) return;
    showLoading(target, 'Loading sprint operations...');
    var canA = hasRole('analyst'), canAdm = hasRole('admin');
    try {
      var res = await Promise.all([
        apiGet('/api/scans/cloud?limit=5').catch(function () { return {}; }),
        apiGet('/api/scans/sprint1?limit=5').catch(function () { return {}; }),
        apiGet('/api/scans/sprint2?limit=5').catch(function () { return {}; }),
        apiGet('/api/scans/sprint3?limit=5').catch(function () { return {}; }),
        apiGet('/api/enterprise/sprint2/api/versions').catch(function () { return {}; }),
        apiGet('/api/enterprise/sprint2/reports').catch(function () { return {}; }),
        canAdm ? apiGet('/api/enterprise/sprint3/tenants').catch(function () { return {}; }) : Promise.resolve(null),
        apiGet('/api/enterprise/ha/health').catch(function () { return {}; }),
        apiGet('/api/enterprise/ha/replication/lag').catch(function () { return {}; }),
        apiGet('/api/enterprise/ha/backups').catch(function () { return {}; }),
        apiGet('/api/verification/summary').catch(function () { return {}; }),
        apiGet('/api/sbom/platform').catch(function () { return {}; }),
        canA ? apiGet('/api/allowlist').catch(function () { return {}; }) : Promise.resolve(null),
        canA ? apiGet('/api/scan/schedules').catch(function () { return {}; }) : Promise.resolve(null)
      ]);
      var cloudH = res[0], s1H = res[1], s2H = res[2], s3H = res[3], apiVersions = res[4],
          reports = res[5], tenants = res[6], haHealth = res[7], haLag = res[8], backups = res[9],
          verification = res[10], sbom = res[11], allowlist = res[12], schedules = res[13];

      var versionItems = (apiVersions && (apiVersions.versions || apiVersions.supported_versions)) || [];
      var reportItems = (reports && (reports.reports || reports.items)) || [];
      var tenantItems = (tenants && (tenants.tenants || tenants.items)) || [];
      var backupItems = (backups && backups.backups) || [];
      var allowItems = Array.isArray(allowlist) ? allowlist : ((allowlist && (allowlist.entries || allowlist.items)) || []);
      var schedItems = (schedules && (schedules.schedules || schedules.items)) || [];

      target.innerHTML =
        soCard('Sprint 1-3 Scan Runners',
          '<p class="form-hint">Cloud/AWS/GCP/Azure secrets, GitHub Actions, Terraform, containers, git history, SBOM/VEX, SAST and compliance scans. Repository scans run against a local filesystem path on the server.</p>' +
          '<div class="inline-form">' +
            '<div class="form-group"><label class="form-label" for="soRepoPath">Repo path</label><input id="soRepoPath" class="form-input" placeholder="C:\\\\path\\\\to\\\\repo" value="' + escapeHtml(soVal('soRepoPath')) + '"></div>' +
            '<div class="form-group"><label class="form-label" for="soRepoName">Repo label</label><input id="soRepoName" class="form-input" placeholder="owner/repo" value="' + escapeHtml(soVal('soRepoName')) + '"></div>' +
            '<div class="form-group"><label class="form-label" for="soBranch">Branch</label><input id="soBranch" class="form-input" placeholder="main" value="' + escapeHtml(soVal('soBranch') || 'main') + '"></div>' +
            '<div class="form-group"><label class="form-label" for="soBaseCommit">Base commit (changes)</label><input id="soBaseCommit" class="form-input" placeholder="optional"></div>' +
            '<div class="form-group"><label class="form-label" for="soHeadCommit">Head commit (changes)</label><input id="soHeadCommit" class="form-input" placeholder="optional"></div>' +
            '<div class="form-group"><label class="form-label" for="soCloudProviders">Cloud providers</label><input id="soCloudProviders" class="form-input" placeholder="aws,gcp,azure" value="aws,gcp,azure"></div>' +
          '</div>' +
          '<div class="btn-group" style="flex-wrap:wrap">' +
            '<button class="btn btn-primary btn-sm" onclick="runCloudScan()"' + soDisabled(canA) + '>Run cloud secret scan</button>' +
            '<button class="btn btn-primary btn-sm" onclick="runSprint1Scan()"' + soDisabled(canA) + '>Run Sprint 1 scan</button>' +
            '<button class="btn btn-primary btn-sm" onclick="runSprint2Scan()"' + soDisabled(canA) + '>Run Sprint 2 scan</button>' +
            '<button class="btn btn-secondary btn-sm" onclick="runSprint2Changes()"' + soDisabled(canA) + '>Sprint 2 changed files</button>' +
            '<button class="btn btn-primary btn-sm" onclick="runSprint3Scan()"' + soDisabled(canA) + '>Run Sprint 3 scan</button>' +
          '</div>' +
          '<pre id="soScanOut" class="code-block" style="margin-top:8px;max-height:220px;overflow:auto"></pre>' +
          '<div class="section-label" style="margin-top:10px">Recent scan history</div>' +
          '<div class="metrics-grid">' +
            '<div class="stat-card"><span class="stat-label">Cloud</span><span class="stat-value">' + ((cloudH.items || []).length) + '</span></div>' +
            '<div class="stat-card"><span class="stat-label">Sprint 1</span><span class="stat-value">' + ((s1H.items || []).length) + '</span></div>' +
            '<div class="stat-card"><span class="stat-label">Sprint 2</span><span class="stat-value">' + ((s2H.items || []).length) + '</span></div>' +
            '<div class="stat-card"><span class="stat-label">Sprint 3</span><span class="stat-value">' + ((s3H.items || []).length) + '</span></div>' +
          '</div>') +

        soCard('OPA Policy Evaluation, ArgoCD GitOps &amp; API Versions',
          '<div class="inline-form">' +
            '<div class="form-group"><label class="form-label" for="soPolicyName">OPA policy name (blank = all)</label><input id="soPolicyName" class="form-input" placeholder="all"></div>' +
            '<div class="form-group"><label class="form-label" for="soPolicyInput">Policy input JSON</label><textarea id="soPolicyInput" class="form-textarea" rows="2">{"severity":"critical","environment":"prod"}</textarea></div>' +
          '</div>' +
          '<div class="btn-group"><button class="btn btn-primary btn-sm" onclick="runSprint2Policy()"' + soDisabled(canA) + '>Evaluate OPA/Rego</button>' +
          '<input id="soArgoApp" class="form-input" style="max-width:200px" placeholder="argocd app name" aria-label="Argo CD application">' +
          '<button class="btn btn-secondary btn-sm" onclick="runArgoSync()"' + soDisabled(canA) + '>ArgoCD sync</button>' +
          '<button class="btn btn-secondary btn-sm" onclick="runArgoStatus()">ArgoCD status</button></div>' +
          '<pre id="soPolicyOut" class="code-block" style="margin-top:8px;max-height:180px;overflow:auto"></pre>' +
          '<div class="section-label" style="margin-top:10px">API versions</div>' +
          '<pre class="code-block" style="max-height:120px;overflow:auto">' + escapeHtml(JSON.stringify(versionItems.length ? versionItems : apiVersions, null, 2).slice(0, 1200)) + '</pre>') +

        soCard('Automated Report Scheduling',
          '<div class="inline-form">' +
            '<div class="form-group"><label class="form-label" for="soReportName">Report name</label><input id="soReportName" class="form-input" placeholder="Weekly SOC2"></div>' +
            '<div class="form-group"><label class="form-label" for="soReportCron">Cron expression</label><input id="soReportCron" class="form-input" value="0 2 * * *"></div>' +
            '<div class="form-group"><label class="form-label" for="soReportType">Report type</label><select id="soReportType" class="form-select"><option value="compliance">compliance</option><option value="findings">findings</option><option value="executive">executive</option><option value="sla">sla</option></select></div>' +
            '<div class="form-group"><label class="form-label" for="soReportFormat">Format</label><select id="soReportFormat" class="form-select"><option value="json">json</option><option value="csv">csv</option><option value="pdf">pdf</option></select></div>' +
            '<div class="form-group"><label class="form-label" for="soReportRecipients">Recipients (comma separated)</label><input id="soReportRecipients" class="form-input" placeholder="soc@example.com"></div>' +
          '</div>' +
          '<button class="btn btn-primary btn-sm" onclick="scheduleSprint2Report()"' + soDisabledAdmin(canAdm) + '>Schedule report</button>' +
          '<div id="soReportOut" class="form-hint" style="margin:6px 0"></div>' +
          soItemsTable(reportItems.map(function (r) { return { report_id: r.report_id || '-', name: r.name || '-', schedule: r.cron_expression || r.schedule || '-', type: r.report_type || '-', enabled: r.enabled === false ? 'no' : 'yes', next_run: r.next_run || '-' }; }), ['Report Id', 'Name', 'Schedule', 'Type', 'Enabled', 'Next Run']) +
          (reportItems.length && canAdm ? '<div class="btn-group" style="margin-top:6px;flex-wrap:wrap">' + reportItems.map(function (r) { return '<button class="btn btn-danger btn-sm" onclick="deleteSprint2Report(\'' + escapeHtml(String(r.report_id || r.id || '')) + '\')">Delete ' + escapeHtml(String(r.name || r.report_id || '')) + '</button>'; }).join('') + '</div>' : '')) +

        soCard('FIPS 140-2 Mode &amp; Multi-tenant Administration',
          '<p class="form-hint">FIPS activation requires a validated FIPS provider on the host. When unavailable the API reports this honestly. Tenant routes require admin.</p>' +
          '<div class="inline-form">' +
            '<div class="form-group"><label class="form-label" for="soFipsData">Data to hash</label><input id="soFipsData" class="form-input" placeholder="sample data"></div>' +
            '<div class="form-group"><label class="form-label" for="soFipsPlaintext">Plaintext to encrypt</label><input id="soFipsPlaintext" class="form-input" placeholder="secret plaintext"></div>' +
            '<div class="form-group"><label class="form-label" for="soFipsKey">Key (optional base64)</label><input id="soFipsKey" class="form-input" placeholder="auto-generated if blank"></div>' +
            '<div class="form-group"><label class="form-label" for="soFipsCiphertext">Ciphertext JSON (decrypt)</label><input id="soFipsCiphertext" class="form-input" placeholder="result from encrypt"></div>' +
          '</div>' +
          '<div class="btn-group" style="flex-wrap:wrap">' +
            '<button class="btn btn-secondary btn-sm" onclick="enableFips()"' + soDisabledAdmin(canAdm) + '>Attempt FIPS enable</button>' +
            '<button class="btn btn-secondary btn-sm" onclick="fipsHash()"' + soDisabled(canA) + '>FIPS hash</button>' +
            '<button class="btn btn-secondary btn-sm" onclick="fipsEncrypt()"' + soDisabled(canA) + '>FIPS encrypt</button>' +
            '<button class="btn btn-secondary btn-sm" onclick="fipsDecrypt()"' + soDisabled(canA) + '>FIPS decrypt</button>' +
          '</div>' +
          '<pre id="soFipsOut" class="code-block" style="margin-top:8px;max-height:180px;overflow:auto"></pre>' +
          '<div class="section-label" style="margin-top:10px">Tenants</div>' +
          (canAdm ? (
            '<div class="inline-form"><div class="form-group"><label class="form-label" for="soTenantName">Tenant name</label><input id="soTenantName" class="form-input" placeholder="Acme Corp"></div>' +
            '<div class="form-group"><label class="form-label" for="soTenantDomain">Domain</label><input id="soTenantDomain" class="form-input" placeholder="acme.example"></div></div>' +
            '<button class="btn btn-primary btn-sm" onclick="createTenant()">Create tenant</button> ' +
            soItemsTable(tenantItems.map(function (t) { return { tenant_id: t.tenant_id || '-', name: t.name || '-', domain: t.domain || '-', status: t.status || '-', api_keys: (t.api_keys || []).length }; }), ['Tenant Id', 'Name', 'Domain', 'Status', 'Api Keys']) +
            (tenantItems.length ? '<div class="btn-group" style="margin-top:6px;flex-wrap:wrap">' + tenantItems.map(function (t) { return '<button class="btn btn-secondary btn-sm" onclick="generateTenantKey(\'' + escapeHtml(String(t.tenant_id || '')) + '\')">New API key: ' + escapeHtml(String(t.tenant_id || '')) + '</button>'; }).join('') + '</div>' : '')
          ) : '<p class="form-hint">Admin role required to list/create tenants and manage API keys.</p>') +
          '<div id="soTenantOut" class="form-hint" style="margin-top:6px"></div>') +

        soCard('Alert Enrichment &amp; Threat Intelligence Feeds',
          '<div class="form-group"><label class="form-label" for="soEnrichAlert">Alert JSON to enrich</label><textarea id="soEnrichAlert" class="form-textarea" rows="2">{"indicator":"8.8.8.8","type":"ip"}</textarea></div>' +
          '<button class="btn btn-primary btn-sm" onclick="enrichAlertSubmit()"' + soDisabled(canA) + '>Enrich alert (VirusTotal / AbuseIPDB)</button>' +
          '<div class="inline-form" style="margin-top:8px">' +
            '<div class="form-group"><label class="form-label" for="soFeedId">Feed id</label><input id="soFeedId" class="form-input" placeholder="misp-main"></div>' +
            '<div class="form-group"><label class="form-label" for="soFeedName">Feed name</label><input id="soFeedName" class="form-input" placeholder="Internal MISP"></div>' +
            '<div class="form-group"><label class="form-label" for="soFeedUrl">Feed URL</label><input id="soFeedUrl" class="form-input" placeholder="https://misp.example/feed.json"></div>' +
          '</div>' +
          '<div class="btn-group"><button class="btn btn-secondary btn-sm" onclick="addThreatFeed()"' + soDisabledAdmin(canAdm) + '>Add threat feed</button>' +
          '<button class="btn btn-secondary btn-sm" onclick="updateThreatFeeds()"' + soDisabled(canA) + '>Update threat feeds</button></div>' +
          '<pre id="soEnrichOut" class="code-block" style="margin-top:8px;max-height:180px;overflow:auto"></pre>') +

        soCard('HA / DR Health, Replication &amp; Backups',
          '<div class="metrics-grid">' +
            '<div class="stat-card"><span class="stat-label">Overall healthy</span><span class="stat-value">' + escapeHtml(String(haHealth.overall_healthy === true ? 'yes' : (haHealth.overall_healthy === false ? 'no' : (haHealth.status || '-')))) + '</span></div>' +
            '<div class="stat-card"><span class="stat-label">Node role</span><span class="stat-value">' + escapeHtml(String(haHealth.role || haHealth.node_role || '-')) + '</span></div>' +
            '<div class="stat-card"><span class="stat-label">Backups</span><span class="stat-value">' + backupItems.length + '</span></div>' +
            '<div class="stat-card"><span class="stat-label">Replication lag</span><span class="stat-value">' + escapeHtml(String((haLag.replication_lag && (haLag.replication_lag.max_lag_seconds !== undefined ? haLag.replication_lag.max_lag_seconds : JSON.stringify(haLag.replication_lag).slice(0, 40))) || '-')) + '</span></div>' +
          '</div>' +
          '<div class="inline-form" style="margin-top:8px">' +
            '<div class="form-group"><label class="form-label" for="soBackupCron">Backup schedule cron</label><input id="soBackupCron" class="form-input" value="0 2 * * *"></div>' +
            '<div class="form-group"><label class="form-label" for="soBackupDest">Backup destination</label><input id="soBackupDest" class="form-input" value="./backups"></div>' +
          '</div>' +
          '<div class="btn-group" style="flex-wrap:wrap">' +
            '<button class="btn btn-secondary btn-sm" onclick="enterpriseHaBackup()"' + soDisabled(canA) + '>Run backup now</button>' +
            '<button class="btn btn-secondary btn-sm" onclick="scheduleHaBackup()"' + soDisabledAdmin(canAdm) + '>Schedule backup</button>' +
            '<button class="btn btn-secondary btn-sm" onclick="syncHaReplication()"' + soDisabledAdmin(canAdm) + '>Trigger replication sync</button>' +
            '<button class="btn btn-secondary btn-sm" onclick="enterpriseHaFailover()"' + soDisabledAdmin(canAdm) + '>Failover</button>' +
          '</div>' +
          '<pre id="soHaOut" class="code-block" style="margin-top:8px;max-height:180px;overflow:auto"></pre>' +
          soItemsTable(backupItems.map(function (b) { return { backup_id: b.backup_id || b.job_id || b.id || '-', name: b.name || '-', status: b.status || '-', created_at: b.created_at || b.started_at || '-', destination: b.destination || '-' }; }), ['Backup Id', 'Name', 'Status', 'Created At', 'Destination'])) +

        soCard('Verification, SBOM, Allowlist, Scan Schedules &amp; SARIF',
          '<div class="metrics-grid">' +
            '<div class="stat-card"><span class="stat-label">Verifiable findings</span><span class="stat-value">' + escapeHtml(String(verification.verifiable || verification.total_verifiable || (verification.summary && verification.summary.total) || 0)) + '</span></div>' +
            '<div class="stat-card"><span class="stat-label">Verified live</span><span class="stat-value">' + escapeHtml(String(verification.verified_live || verification.live || 0)) + '</span></div>' +
            '<div class="stat-card"><span class="stat-label">SBOM repositories</span><span class="stat-value">' + escapeHtml(String((sbom.repositories && sbom.repositories.length) || sbom.total || 0)) + '</span></div>' +
            '<div class="stat-card"><span class="stat-label">Allowlist entries</span><span class="stat-value">' + (allowlist ? allowItems.length : '-') + '</span></div>' +
          '</div>' +
          '<div class="inline-form" style="margin-top:8px">' +
            '<div class="form-group"><label class="form-label" for="soVerifyFinding">Finding ID to verify</label><input id="soVerifyFinding" class="form-input" placeholder="1"></div>' +
            '<div class="form-group"><label class="form-label" for="soVerifySecret">Raw secret (optional)</label><input id="soVerifySecret" class="form-input" placeholder="paste secret to verify"></div>' +
          '</div>' +
          '<div class="btn-group"><button class="btn btn-secondary btn-sm" onclick="verifyCredentialSubmit()"' + soDisabled(canA) + '>Verify credential</button>' +
          '<button class="btn btn-secondary btn-sm" onclick="downloadJson(\'/api/export/sarif\', \'gitshield-findings.sarif\')">Export SARIF</button></div>' +
          '<pre id="soReleaseOut" class="code-block" style="margin-top:8px;max-height:160px;overflow:auto"></pre>' +
          (allowlist ? (
            '<div class="section-label" style="margin-top:10px">False-positive allowlist</div>' +
            '<div class="inline-form"><div class="form-group"><label class="form-label" for="soAllowRule">Rule id</label><input id="soAllowRule" class="form-input" placeholder="aws-access-key"></div>' +
            '<div class="form-group"><label class="form-label" for="soAllowPath">File path contains</label><input id="soAllowPath" class="form-input" placeholder="tests/"></div>' +
            '<div class="form-group"><label class="form-label" for="soAllowReason">Reason</label><input id="soAllowReason" class="form-input" placeholder="test fixture"></div></div>' +
            '<button class="btn btn-primary btn-sm" onclick="addAllowlistEntry()"' + soDisabled(canA) + '>Add allowlist entry</button>' +
            soItemsTable(allowItems.map(function (a, i) { var o = typeof a === 'string' ? { rule_id: a, index: i } : Object.assign({ index: i }, a); return { index: o.index, rule_id: o.rule_id || '-', file_path_contains: o.file_path_contains || '-', reason: o.reason || '-', expires_at: o.expires_at || '-' }; }), ['Index', 'Rule Id', 'File Path Contains', 'Reason', 'Expires At']) +
            (allowItems.length ? '<div class="btn-group" style="margin-top:6px;flex-wrap:wrap">' + allowItems.map(function (a, i) { return '<button class="btn btn-danger btn-sm" onclick="deleteAllowlistEntry(' + i + ')"' + soDisabled(canA) + '>Remove #' + i + '</button>'; }).join('') + '</div>' : '')
          ) : '<p class="form-hint">Allowlist management requires analyst or admin role.</p>') +
          '<div class="section-label" style="margin-top:10px">Scan schedules</div>' +
          (schedules ? (
            '<div class="inline-form"><div class="form-group"><label class="form-label" for="soSchedName">Schedule name</label><input id="soSchedName" class="form-input" placeholder="Hourly scan"></div>' +
            '<div class="form-group"><label class="form-label" for="soSchedInterval">Interval minutes</label><input id="soSchedInterval" class="form-input" type="number" value="60"></div></div>' +
            '<button class="btn btn-primary btn-sm" onclick="addScanSchedule()"' + soDisabled(canA) + '>Add schedule</button>' +
            soItemsTable(schedItems.map(function (s) { return { schedule_id: s.schedule_id || s.id || '-', name: s.name || '-', interval_minutes: s.interval_minutes || s.interval || '-', enabled: s.enabled === false ? 'no' : 'yes', next_run: s.next_run || '-' }; }), ['Schedule Id', 'Name', 'Interval Minutes', 'Enabled', 'Next Run']) +
            (schedItems.length ? '<div class="btn-group" style="margin-top:6px;flex-wrap:wrap">' + schedItems.map(function (s) { return '<button class="btn btn-danger btn-sm" onclick="deleteScanSchedule(\'' + escapeHtml(String(s.schedule_id || s.id || '')) + '\')"' + soDisabled(canA) + '>Delete ' + escapeHtml(String(s.name || s.schedule_id || '')) + '</button>'; }).join('') + '</div>' : '')
          ) : '<p class="form-hint">Scan schedule management requires analyst or admin role.</p>'));
    } catch (err) {
      showError(target, err, 'Failed to load sprint operations');
    }
  }

  async function runCloudScan() {
    if (!requireRole('analyst', 'run cloud scans.')) return;
    var providers = soVal('soCloudProviders').split(',').map(function (p) { return p.trim().toLowerCase(); }).filter(Boolean);
    soSet('soScanOut', 'Scanning cloud providers...');
    try {
      var res = await apiPost('/api/scans/cloud', { providers: providers.length ? providers : ['aws', 'gcp', 'azure'] });
      soSet('soScanOut', res);
      showToast('Cloud scan completed: ' + (res.total || 0) + ' finding(s)', 'success');
    } catch (err) { soSet('soScanOut', 'Error: ' + apiErrorText(err)); showToast(apiErrorText(err), 'error', 'Cloud scan failed'); }
  }
  async function runSprint1Scan() {
    if (!requireRole('analyst', 'run Sprint 1 scans.')) return;
    var path = soVal('soRepoPath'); if (!path) { showToast('Enter a repo path first.', 'warning'); return; }
    soSet('soScanOut', 'Running Sprint 1 scanners...');
    try {
      var res = await apiPost('/api/scans/sprint1', { repo_path: path, repo: soVal('soRepoName'), commit_sha: '' });
      soSet('soScanOut', res);
      showToast('Sprint 1 completed: ' + (res.total || 0) + ' finding(s)', 'success');
    } catch (err) { soSet('soScanOut', 'Error: ' + apiErrorText(err)); showToast(apiErrorText(err), 'error', 'Sprint 1 scan failed'); }
  }
  async function runSprint2Scan() {
    if (!requireRole('analyst', 'run Sprint 2 scans.')) return;
    var path = soVal('soRepoPath'); if (!path) { showToast('Enter a repo path first.', 'warning'); return; }
    soSet('soScanOut', 'Running Sprint 2 scanners...');
    try {
      var res = await apiPost('/api/scans/sprint2', { repo_path: path, repo: soVal('soRepoName'), branch: soVal('soBranch') || 'main', scan_history: true, scan_canaries: true, scan_fork: false });
      soSet('soScanOut', res);
      showToast('Sprint 2 completed: ' + (res.total || 0) + ' finding(s)', 'success');
    } catch (err) { soSet('soScanOut', 'Error: ' + apiErrorText(err)); showToast(apiErrorText(err), 'error', 'Sprint 2 scan failed'); }
  }
  async function runSprint2Changes() {
    if (!requireRole('analyst', 'run Sprint 2 change scans.')) return;
    var path = soVal('soRepoPath'); if (!path) { showToast('Enter a repo path first.', 'warning'); return; }
    soSet('soScanOut', 'Scanning changed files...');
    try {
      var res = await apiPost('/api/scans/sprint2/changes', { repo_path: path, repo: soVal('soRepoName'), branch: soVal('soBranch') || 'main', base_commit: soVal('soBaseCommit'), head_commit: soVal('soHeadCommit') });
      soSet('soScanOut', res);
      showToast('Change scan completed: ' + (res.total || 0) + ' finding(s)', 'success');
    } catch (err) { soSet('soScanOut', 'Error: ' + apiErrorText(err)); showToast(apiErrorText(err), 'error', 'Change scan failed'); }
  }
  async function runSprint3Scan() {
    if (!requireRole('analyst', 'run Sprint 3 scans.')) return;
    var path = soVal('soRepoPath'); if (!path) { showToast('Enter a repo path first.', 'warning'); return; }
    soSet('soScanOut', 'Running Sprint 3 SBOM/supply-chain/SAST/compliance scan...');
    try {
      var res = await apiPost('/api/scans/sprint3', { repo_path: path, repo: soVal('soRepoName'), branch: soVal('soBranch') || 'main', generate_sbom: true, scan_license: true, scan_vulns: true, scan_supply_chain: true, scan_sast: true, compliance_frameworks: ['gdpr', 'soc2', 'hipaa', 'pci_dss'] });
      soSet('soScanOut', res);
      showToast('Sprint 3 completed: ' + (res.total_findings || 0) + ' finding(s)', 'success');
    } catch (err) { soSet('soScanOut', 'Error: ' + apiErrorText(err)); showToast(apiErrorText(err), 'error', 'Sprint 3 scan failed'); }
  }
  async function runSprint2Policy() {
    if (!requireRole('analyst', 'evaluate OPA policies.')) return;
    try {
      var input = soParseJson('soPolicyInput', {});
      var res = await apiPost('/api/enterprise/sprint2/policy/evaluate', { policy_name: soVal('soPolicyName') || null, input: input });
      soSet('soPolicyOut', res); showToast('Policy evaluation completed', 'success');
    } catch (err) { soSet('soPolicyOut', 'Error: ' + apiErrorText(err)); showToast(apiErrorText(err), 'error', 'Policy evaluation failed'); }
  }
  async function runArgoSync() {
    if (!requireRole('analyst', 'sync ArgoCD applications.')) return;
    var app = soVal('soArgoApp'); if (!app) { showToast('Enter an ArgoCD application name.', 'warning'); return; }
    try {
      var res = await apiPost('/api/enterprise/sprint2/argocd/sync', { app_name: app, wait: true });
      soSet('soPolicyOut', res); showToast('ArgoCD sync requested', 'success');
    } catch (err) { soSet('soPolicyOut', 'Error: ' + apiErrorText(err)); showToast(apiErrorText(err), 'error', 'ArgoCD sync failed'); }
  }
  async function runArgoStatus() {
    var app = soVal('soArgoApp'); if (!app) { showToast('Enter an ArgoCD application name.', 'warning'); return; }
    try {
      var res = await apiGet('/api/enterprise/sprint2/argocd/status/' + encodeURIComponent(app));
      soSet('soPolicyOut', res);
    } catch (err) { soSet('soPolicyOut', 'Error: ' + apiErrorText(err)); showToast(apiErrorText(err), 'error', 'ArgoCD status failed'); }
  }
  async function scheduleSprint2Report() {
    if (!requireRole('admin', 'schedule reports.')) return;
    try {
      var res = await apiPost('/api/enterprise/sprint2/reports/schedule', {
        name: soVal('soReportName') || 'Scheduled report',
        cron_expression: soVal('soReportCron') || '0 2 * * *',
        report_type: soVal('soReportType') || 'compliance',
        format: soVal('soReportFormat') || 'json',
        recipients: soVal('soReportRecipients').split(',').map(function (s) { return s.trim(); }).filter(Boolean),
        enabled: true
      });
      var out = byId('soReportOut'); if (out) out.textContent = 'Scheduled: ' + JSON.stringify(res).slice(0, 300);
      showToast('Report scheduled', 'success');
      loadSprintOps();
    } catch (err) { showToast(apiErrorText(err), 'error', 'Report schedule failed'); }
  }
  async function deleteSprint2Report(reportId) {
    if (!requireRole('admin', 'delete scheduled reports.')) return;
    if (!reportId || !window.confirm('Delete scheduled report ' + reportId + '?')) return;
    try { await apiDelete('/api/enterprise/sprint2/reports/' + encodeURIComponent(reportId)); showToast('Report deleted', 'success'); loadSprintOps(); }
    catch (err) { showToast(apiErrorText(err), 'error', 'Delete failed'); }
  }
  async function fipsHash() {
    if (!requireRole('analyst', 'use FIPS hashing.')) return;
    try {
      var res = await apiPost('/api/enterprise/sprint3/fips/hash', { data: soVal('soFipsData') || 'sample data', algorithm: 'sha256' });
      soSet('soFipsOut', res);
    } catch (err) { soSet('soFipsOut', 'Error: ' + apiErrorText(err)); showToast(apiErrorText(err), 'error', 'Hash failed'); }
  }
  async function fipsEncrypt() {
    if (!requireRole('analyst', 'use FIPS encryption.')) return;
    try {
      var res = await apiPost('/api/enterprise/sprint3/fips/encrypt', { plaintext: soVal('soFipsPlaintext') || 'sample plaintext', key: soVal('soFipsKey') || undefined });
      soSet('soFipsOut', res);
      var el = byId('soFipsCiphertext'); if (el && res && res.ciphertext) el.value = JSON.stringify({ ciphertext: res.ciphertext, key: res.key, nonce: res.nonce, tag: res.tag });
    } catch (err) { soSet('soFipsOut', 'Error: ' + apiErrorText(err)); showToast(apiErrorText(err), 'error', 'Encrypt failed'); }
  }
  async function fipsDecrypt() {
    if (!requireRole('analyst', 'use FIPS decryption.')) return;
    try {
      var payload;
      try { payload = JSON.parse(soVal('soFipsCiphertext')); } catch (e) { payload = { ciphertext: soVal('soFipsCiphertext'), key: soVal('soFipsKey') }; }
      var res = await apiPost('/api/enterprise/sprint3/fips/decrypt', payload);
      soSet('soFipsOut', res);
    } catch (err) { soSet('soFipsOut', 'Error: ' + apiErrorText(err)); showToast(apiErrorText(err), 'error', 'Decrypt failed'); }
  }
  async function createTenant() {
    if (!requireRole('admin', 'create tenants.')) return;
    try {
      var res = await apiPost('/api/enterprise/sprint3/tenants', { name: soVal('soTenantName') || 'Tenant', domain: soVal('soTenantDomain') });
      var out = byId('soTenantOut'); if (out) out.textContent = 'Created tenant: ' + JSON.stringify(res).slice(0, 300);
      showToast('Tenant created', 'success'); loadSprintOps();
    } catch (err) { showToast(apiErrorText(err), 'error', 'Tenant creation failed'); }
  }
  async function generateTenantKey(tenantId) {
    if (!requireRole('admin', 'generate tenant API keys.')) return;
    try {
      var res = await apiPost('/api/enterprise/sprint3/tenants/' + encodeURIComponent(tenantId) + '/api-keys', {});
      var out = byId('soTenantOut'); if (out) out.textContent = 'New API key: ' + JSON.stringify(res).slice(0, 300);
      showToast('API key generated', 'success');
    } catch (err) { showToast(apiErrorText(err), 'error', 'API key generation failed'); }
  }
  async function enrichAlertSubmit() {
    if (!requireRole('analyst', 'enrich alerts.')) return;
    try {
      var alert = soParseJson('soEnrichAlert', { indicator: '8.8.8.8', type: 'ip' });
      var res = await apiPost('/api/enterprise/sprint3/alerts/enrich', { alert: alert });
      soSet('soEnrichOut', res);
      showToast('Alert enrichment completed', 'success');
    } catch (err) { soSet('soEnrichOut', 'Error: ' + apiErrorText(err)); showToast(apiErrorText(err), 'error', 'Enrichment failed'); }
  }
  async function addThreatFeed() {
    if (!requireRole('admin', 'add threat feeds.')) return;
    try {
      var res = await apiPost('/api/enterprise/sprint3/threat-intel/feeds', { feed_id: soVal('soFeedId') || 'feed-' + Date.now(), name: soVal('soFeedName') || 'Threat feed', url: soVal('soFeedUrl'), format: 'json', interval_hours: 24 });
      soSet('soEnrichOut', res); showToast('Threat feed added', 'success');
    } catch (err) { soSet('soEnrichOut', 'Error: ' + apiErrorText(err)); showToast(apiErrorText(err), 'error', 'Add feed failed'); }
  }
  async function updateThreatFeeds() {
    if (!requireRole('analyst', 'update threat feeds.')) return;
    try {
      var res = await apiPost('/api/enterprise/sprint3/threat-intel/feeds/update', {});
      soSet('soEnrichOut', res); showToast('Threat feed update completed', 'success');
    } catch (err) { soSet('soEnrichOut', 'Error: ' + apiErrorText(err)); showToast(apiErrorText(err), 'error', 'Feed update failed'); }
  }
  async function scheduleHaBackup() {
    if (!requireRole('admin', 'schedule HA backups.')) return;
    try {
      var res = await apiPost('/api/enterprise/ha/backup/schedule', { name: 'Scheduled backup', schedule: soVal('soBackupCron') || '0 2 * * *', destination: soVal('soBackupDest') || './backups', source_paths: ['./data'] });
      soSet('soHaOut', res); showToast('Backup scheduled', 'success');
    } catch (err) { soSet('soHaOut', 'Error: ' + apiErrorText(err)); showToast(apiErrorText(err), 'error', 'Backup schedule failed'); }
  }
  async function syncHaReplication() {
    if (!requireRole('admin', 'sync HA replication.')) return;
    try {
      var res = await apiPost('/api/enterprise/ha/replication/sync', {});
      soSet('soHaOut', res); showToast('Replication sync triggered', 'success');
    } catch (err) { soSet('soHaOut', 'Error: ' + apiErrorText(err)); showToast(apiErrorText(err), 'error', 'Replication sync failed'); }
  }
  async function verifyCredentialSubmit() {
    if (!requireRole('analyst', 'verify credentials.')) return;
    try {
      var payload = {};
      var fid = soVal('soVerifyFinding'); if (fid) payload.finding_id = Number(fid);
      var sec = soVal('soVerifySecret'); if (sec) payload.raw_secret = sec;
      var res = await apiPost('/api/verify-credentials', payload);
      soSet('soReleaseOut', res); showToast('Credential verification completed', 'success');
    } catch (err) { soSet('soReleaseOut', 'Error: ' + apiErrorText(err)); showToast(apiErrorText(err), 'error', 'Verification failed'); }
  }
  async function addAllowlistEntry() {
    if (!requireRole('analyst', 'edit the allowlist.')) return;
    try {
      var res = await apiPost('/api/allowlist', { rule_id: soVal('soAllowRule'), file_path_contains: soVal('soAllowPath') || undefined, reason: soVal('soAllowReason') || undefined });
      showToast('Allowlist entry added', 'success'); loadSprintOps();
    } catch (err) { showToast(apiErrorText(err), 'error', 'Add allowlist entry failed'); }
  }
  async function deleteAllowlistEntry(index) {
    if (!requireRole('analyst', 'edit the allowlist.')) return;
    if (!window.confirm('Remove allowlist entry #' + index + '?')) return;
    try { await apiDelete('/api/allowlist/' + index); showToast('Allowlist entry removed', 'success'); loadSprintOps(); }
    catch (err) { showToast(apiErrorText(err), 'error', 'Remove allowlist entry failed'); }
  }
  async function addScanSchedule() {
    if (!requireRole('analyst', 'create scan schedules.')) return;
    try {
      var res = await apiPost('/api/scan/schedules', { name: soVal('soSchedName') || 'Scheduled scan', interval_minutes: Number(soVal('soSchedInterval') || 60), enabled: true });
      showToast('Scan schedule added', 'success'); loadSprintOps();
    } catch (err) { showToast(apiErrorText(err), 'error', 'Add scan schedule failed'); }
  }
  async function deleteScanSchedule(scheduleId) {
    if (!requireRole('analyst', 'delete scan schedules.')) return;
    if (!scheduleId || !window.confirm('Delete scan schedule ' + scheduleId + '?')) return;
    try { await apiDelete('/api/scan/schedules/' + encodeURIComponent(scheduleId)); showToast('Scan schedule deleted', 'success'); loadSprintOps(); }
    catch (err) { showToast(apiErrorText(err), 'error', 'Delete scan schedule failed'); }
  }

  // ---------------------------------------------------------------------------
  // Future-Tech Security (shadow data, model theft, insider risk, egress DLP,
  // zero-trust ABAC, quantum readiness, confidential computing, data mesh,
  // security code review, secrets lifecycle, multi-cloud flows)
  // ---------------------------------------------------------------------------
  function ftVal(id) { var el = byId(id); return el ? String(el.value || '').trim() : ''; }
  function ftSet(id, value) {
    var el = byId(id);
    if (!el) return;
    el.textContent = typeof value === 'string' ? value : JSON.stringify(value, null, 2);
  }
  function ftParse(id, fallback) {
    var raw = ftVal(id);
    if (!raw) return fallback;
    try { return JSON.parse(raw); } catch (e) { throw new Error('Invalid JSON in ' + id + ': ' + e.message); }
  }
  function ftBtn(label, handler, allowed, css) {
    return '<button class="btn ' + (css || 'btn-primary') + ' btn-sm" onclick="' + handler + '()"' +
      (allowed ? '' : ' disabled title="Requires analyst or admin role"') + '>' + label + '</button>';
  }
  function ftCapabilityRows(caps) {
    if (!caps || !caps.length) return '<p class="form-hint">No capability information available.</p>';
    return '<div class="table-container"><table><thead><tr><th>Capability</th><th>Status</th><th>Mode</th></tr></thead><tbody>' +
      caps.map(function (c) {
        var cls = c.status === 'implemented' ? 'badge-success' : 'badge-warning';
        return '<tr><td>' + escapeHtml(c.name) + '</td><td><span class="badge badge-sm ' + cls + '">' + escapeHtml(c.status) + '</span></td><td>' + escapeHtml(c.mode || '-') + '</td></tr>';
      }).join('') + '</tbody></table></div>';
  }
  function ftFindingsList(items, titleKey, detailKey) {
    if (!items || !items.length) return '<p class="form-hint">No findings recorded yet.</p>';
    return '<div class="table-container"><table><thead><tr><th>Severity</th><th>' + escapeHtml(titleKey || 'Item') + '</th><th>Details</th></tr></thead><tbody>' +
      items.slice(0, 25).map(function (f) {
        var detail = f[detailKey || 'detail'] || f.reasons || f.reasons_text || f.indicators || f.kinds || f.remediation || f.message || '';
        if (Array.isArray(detail)) detail = detail.join('; ');
        return '<tr><td><span class="badge badge-sm badge-' + escapeHtml(String(f.severity || f.status || 'info')) + '">' + escapeHtml(String(f.severity || f.status || '-')) + '</span></td><td>' +
          escapeHtml(String(f[titleKey || 'title'] || f.actor || f.user || f.name || f.asset || f.path || f.subject || f.rule_id || '-')) + '</td><td>' + escapeHtml(String(detail || '-')) + '</td></tr>';
      }).join('') + '</tbody></table></div>';
  }

  async function loadFutureTech() {
    var target = byId('futureTechContent');
    if (!target) return;
    showLoading(target, 'Loading future-tech security assessments...');
    var canA = hasRole('analyst'); var canAdm = hasRole('admin');
    try {
      var res = await Promise.all([
        apiGet('/api/futuretech/status').catch(function (e) { return { error: apiErrorText(e) }; }),
        apiGet('/api/futuretech/shadow-data').catch(function () { return {}; }),
        apiGet('/api/futuretech/model-theft').catch(function () { return {}; }),
        apiGet('/api/futuretech/insider-risk').catch(function () { return {}; }),
        apiGet('/api/futuretech/egress/alerts?limit=15').catch(function () { return {}; }),
        apiGet('/api/futuretech/abac/policies').catch(function () { return {}; }),
        apiGet('/api/futuretech/quantum').catch(function () { return {}; }),
        apiGet('/api/futuretech/confidential').catch(function () { return {}; }),
        apiGet('/api/futuretech/data-mesh').catch(function () { return {}; }),
        apiGet('/api/futuretech/code-review').catch(function () { return {}; }),
        apiGet('/api/futuretech/secrets-lifecycle').catch(function () { return {}; }),
        apiGet('/api/futuretech/multicloud/flow').catch(function () { return {}; })
      ]);
      var st = res[0], shadow = res[1], theft = res[2], insider = res[3], egress = res[4], abac = res[5],
          quantum = res[6], confidential = res[7], mesh = res[8], review = res[9], secrets = res[10], multicloud = res[11];
      var policies = (abac && abac.policies) || [];
      window.__ftPolicies = policies;

      target.innerHTML =
        '<article class="card" style="margin-bottom:14px"><header class="card-header"><h3 class="card-title">Future-Tech Capability Status</h3></header><div class="card-body">' +
        ftCapabilityRows(st.capabilities || []) +
        '<p class="form-hint" style="margin-top:8px">' + escapeHtml(((st.notes || []).join(' ')) || '') + '</p>' +
        (st.error ? '<p class="form-hint">' + escapeHtml(st.error) + '</p>' : '') + '</div></article>' +

        '<article class="card" style="margin-bottom:14px"><header class="card-header"><h3 class="card-title">Shadow Data Detection</h3></header><div class="card-body">' +
        '<p class="form-hint">Unmanaged stores, forgotten backups and production-like data in test/dev/backup environments. Latest risk score: ' + escapeHtml(String(shadow.risk_score !== undefined ? shadow.risk_score : '-')) + ' (' + escapeHtml(String(shadow.total || 0)) + ' finding(s)).</p>' +
        '<textarea id="ftShadowInput" class="form-textarea" rows="4">[{"name":"prod-db-copy","type":"postgres","environment":"test","managed":false,"encrypted":false,"public":true,"contains_pii":true,"owner":""},{"name":"clean-store","type":"s3","environment":"prod","managed":true,"encrypted":true,"public":false,"owner":"data-team"}]</textarea>' +
        '<div class="btn-group" style="margin-top:6px">' + ftBtn('Scan shadow data', 'ftShadowScan', canA) + '</div>' +
        '<div style="margin-top:8px">' + ftFindingsList(shadow.findings || [], 'asset', 'reasons') + '</div></div></article>' +

        '<article class="card" style="margin-bottom:14px"><header class="card-header"><h3 class="card-title">Model Theft / Extraction Detection</h3></header><div class="card-body">' +
        '<p class="form-hint">Ingests gateway/proxy logs (JSON, JSONL, CSV, access-log) and learns a per-actor behavioural baseline. Flagged actors: ' + escapeHtml(String(theft.flagged || 0)) + ' of ' + escapeHtml(String(theft.analyzed_events || 0)) + ' event(s); baselines: ' + escapeHtml(String(theft.baseline_actors || 0)) + '.</p>' +
        '<div class="inline-form"><div class="form-group"><label class="form-label" for="ftTheftLogPath">Gateway log path</label><input id="ftTheftLogPath" class="form-input" placeholder="C:\\path\\to\\gateway.jsonl"></div></div>' +
        '<div class="btn-group" style="margin-top:6px">' + ftBtn('Ingest gateway logs', 'ftModelTheftIngest', canA) + ftBtn('Analyze model access logs', 'ftModelTheft', canA, 'btn-secondary') + '</div>' +
        '<textarea id="ftTheftInput" class="form-textarea" rows="4" style="margin-top:8px">[{"actor":"scraper-bot","endpoint":"/v1/chat","prompt":"extract example 1","tokens":3500,"model":"gpt-x"},{"actor":"scraper-bot","endpoint":"/v1/chat","prompt":"extract example 2","tokens":3500,"model":"gpt-y"}]</textarea>' +
        '<div style="margin-top:8px">' + ftFindingsList(theft.actors || [], 'actor', 'indicators') + '</div></div></article>' +

        '<article class="card" style="margin-bottom:14px"><header class="card-header"><h3 class="card-title">Insider Risk Scoring</h3></header><div class="card-body">' +
        '<p class="form-hint">Weighted factor model combining access, behaviour, egress and HR lifecycle signals. High risk: ' + escapeHtml(String(insider.high_risk || 0)) + ' of ' + escapeHtml(String(insider.subjects_scored || 0)) + ' subject(s).</p>' +
        '<textarea id="ftInsiderInput" class="form-textarea" rows="4">[{"user":"alice","privileged":true,"sensitive_assets":5,"downloads":10,"exports":4,"egress_alerts":2,"after_hours_events":4,"ueba_anomalies":2,"offboarded":true},{"user":"bob","access_level":"viewer","sensitive_assets":0}]</textarea>' +
        '<div class="btn-group" style="margin-top:6px">' + ftBtn('Score insider risk', 'ftInsiderRisk', canA) + '</div>' +
        '<div style="margin-top:8px">' + ftFindingsList((insider.results || []).map(function (r) { return { severity: r.severity, actor: r.user, indicators: 'Score ' + r.risk_score + ' — ' + (r.recommendations || []).join('; ') }; }), 'actor', 'indicators') + '</div></div></article>' +

        '<article class="card" style="margin-bottom:14px"><header class="card-header"><h3 class="card-title">Data Egress / DLP Monitoring</h3></header><div class="card-body">' +
        '<p class="form-hint">Policy-driven DLP engine: classifies payloads, enforces admin-managed policies and quarantines blocked content. Recorded egress alerts: ' + escapeHtml(String(egress.total || 0)) + '. DLP policies: ' + escapeHtml(String((st.summaries || {}).dlp ? (st.summaries.dlp.policies || 0) : 0)) + ', quarantined: ' + escapeHtml(String((st.summaries || {}).dlp ? (st.summaries.dlp.quarantined || 0) : 0)) + '.</p>' +
        '<div class="inline-form"><div class="form-group"><label class="form-label" for="ftEgressChannel">Channel</label><input id="ftEgressChannel" class="form-input" value="personal_email"></div>' +
        '<div class="form-group"><label class="form-label" for="ftEgressDest">Destination</label><input id="ftEgressDest" class="form-input" placeholder="attacker@gmail.com"></div></div>' +
        '<textarea id="ftEgressContent" class="form-textarea" rows="3">AKIAIOSFODNN7EXAMPLE SSN 123-45-6789 contact test@example.com</textarea>' +
        '<div class="btn-group" style="margin-top:6px">' + ftBtn('Scan egress payload', 'ftEgressScan', canA) + ftBtn('Scan project tree for leaks', 'ftDlpScanTree', canA, 'btn-secondary') + ftBtn('List DLP policies', 'ftDlpPolicies', canA, 'btn-secondary') + '</div>' +
        '<pre id="ftEgressOut" class="code-block" style="margin-top:8px;max-height:160px;overflow:auto"></pre>' +
        '<pre id="ftDlpOut" class="code-block" style="margin-top:8px;max-height:160px;overflow:auto"></pre>' +
        '<div style="margin-top:8px">' + ftFindingsList((egress.items || []).map(function (a) { return { severity: a.verdict, actor: a.channel, indicators: 'risk ' + a.risk_score + ' → ' + (a.destination || 'unknown') + ' (' + (a.categories || []).join(', ') + ')' }; }), 'actor', 'indicators') + '</div></div></article>' +

        '<article class="card" style="margin-bottom:14px"><header class="card-header"><h3 class="card-title">Zero-Trust ABAC Evaluation</h3></header><div class="card-body">' +
        '<p class="form-hint">Deny-overrides attribute-based access evaluation. Default zero-trust policy is built in; custom policies require admin to add or delete.</p>' +
        '<div class="table-container"><table><thead><tr><th>Policy</th><th>Default</th><th>Rules</th><th>Actions</th></tr></thead><tbody>' +
        (policies.length ? policies.map(function (p) {
          return '<tr><td>' + escapeHtml(p.name || p.policy_id) + '<div class="form-hint">' + escapeHtml(p.policy_id) + '</div></td><td>' + escapeHtml(p.default_effect || 'deny') + '</td><td>' + ((p.rules || []).length) + '</td><td>' +
            (p.policy_id !== 'zero-trust-default' && canAdm ? '<button class="btn btn-danger btn-sm" onclick="ftAbacDeletePolicy(\'' + escapeHtml(String(p.policy_id)) + '\')">Delete</button>' : '-') + '</td></tr>';
        }).join('') : emptyRow(4, 'No policies', '', 'ABAC')) + '</tbody></table></div>' +
        '<div class="inline-form" style="margin-top:8px">' +
        '<div class="form-group"><label class="form-label" for="ftAbacSubject">Subject JSON</label><textarea id="ftAbacSubject" class="form-textarea" rows="2">{"id":"u1","role":"analyst","department":"security"}</textarea></div>' +
        '<div class="form-group"><label class="form-label" for="ftAbacResource">Resource JSON</label><textarea id="ftAbacResource" class="form-textarea" rows="2">{"id":"repo:demo","classification":"internal","owner":"u2"}</textarea></div>' +
        '<div class="form-group"><label class="form-label" for="ftAbacContext">Context JSON</label><textarea id="ftAbacContext" class="form-textarea" rows="2">{"mfa":true,"device_trusted":true}</textarea></div>' +
        '<div class="form-group"><label class="form-label" for="ftAbacAction">Action</label><input id="ftAbacAction" class="form-input" value="read"></div>' +
        '</div>' +
        '<div class="btn-group">' + ftBtn('Evaluate access request', 'ftAbacEval', true, 'btn-secondary') + (canAdm ? '<button class="btn btn-primary btn-sm" onclick="ftAbacAddPolicy()">Add custom policy</button>' : '') + '</div>' +
        '<pre id="ftAbacOut" class="code-block" style="margin-top:8px;max-height:180px;overflow:auto"></pre></div></article>' +

        '<article class="card" style="margin-bottom:14px"><header class="card-header"><h3 class="card-title">Quantum-Ready Crypto &amp; Confidential Computing</h3></header><div class="card-body">' +
        '<p class="form-hint">Codebase-wide crypto inventory with an NIST FIPS 203/204/205 migration plan. Quantum readiness: ' + escapeHtml(String(quantum.readiness || 'not-scanned')) + ' (score ' + escapeHtml(String(quantum.readiness_score !== undefined ? quantum.readiness_score : '-')) + ', ' + escapeHtml(String((quantum.migration_plan || {}).total_actions || 0)) + ' migration action(s)). Confidential computing posture: ' + escapeHtml(String(confidential.status || 'not-assessed')) + ' (score ' + escapeHtml(String(confidential.posture_score !== undefined ? confidential.posture_score : '-')) + ', grade ' + escapeHtml(String(confidential.grade || '-')) + ').</p>' +
        '<div class="inline-form"><div class="form-group"><label class="form-label" for="ftPqcLifetime">Data confidentiality lifetime (years)</label><input id="ftPqcLifetime" class="form-input" value="10"></div></div>' +
        '<textarea id="ftCryptoFiles" class="form-textarea" rows="4" style="margin-top:8px">[{"path":"src/tls.py","content":"RSA 1024 legacy TLSv1 MD5"},{"path":"k8s/deploy.yaml","content":"runtimeClassName: kata-tee\nattestation_verify: true"}]</textarea>' +
        '<div class="btn-group" style="margin-top:6px">' + ftBtn('Scan quantum readiness', 'ftQuantumScan', canA) + ftBtn('Assess project code base', 'ftQuantumScanCodebase', canA, 'btn-secondary') + ftBtn('Assess confidential computing', 'ftConfidentialAssess', canA, 'btn-secondary') + ftBtn('Assess project infrastructure', 'ftConfidentialScanInfra', canA, 'btn-secondary') + '</div>' +
        '<div id="ftCryptoOut" style="margin-top:8px">' +
        '<div class="section-label">Quantum findings</div>' + ftFindingsList(quantum.findings || [], 'path', 'impact') +
        '<div class="section-label" style="margin-top:8px">Post-quantum migration plan</div>' + ftFindingsList(((quantum.migration_plan || {}).actions || []), 'primitive', 'action') +
        '<div class="section-label" style="margin-top:8px">Confidential computing gaps</div>' +
        ((confidential.gaps || []).length ? '<ul class="form-hint">' + confidential.gaps.map(function (g) { return '<li>' + escapeHtml(g) + '</li>'; }).join('') + '</ul>' : '<p class="form-hint">No assessment data yet.</p>') +
        '</div></div></article>' +

        '<article class="card" style="margin-bottom:14px"><header class="card-header"><h3 class="card-title">Data Mesh Governance Validation</h3></header><div class="card-body">' +
        '<p class="form-hint">Validates domain ownership, product metadata, classification and least-privilege access grants. Governance score: ' + escapeHtml(String(mesh.governance_score !== undefined ? mesh.governance_score : '-')) + '.</p>' +
        '<textarea id="ftMeshInput" class="form-textarea" rows="4">{"domains":[{"name":"finance","owner":"cfo","products":[{"name":"payments","owner":"fin-team","classification":"pci","schema":{"fields":[]}}]}],"access_grants":[{"principal":"ext-user","product":"payments","role":"admin","external":true,"purpose":""}]}</textarea>' +
        '<div class="btn-group" style="margin-top:6px">' + ftBtn('Validate data mesh', 'ftDataMeshValidate', canA) + '</div>' +
        '<div style="margin-top:8px">' + ftFindingsList(mesh.findings || [], 'subject', 'detail') + '</div></div></article>' +

        '<article class="card" style="margin-bottom:14px"><header class="card-header"><h3 class="card-title">Security Code Review</h3></header><div class="card-body">' +
        '<p class="form-hint">Deterministic rule engine plus a local LLM review (model: ' + escapeHtml(String((review.llm || {}).model || 'not connected')) + ', engine: ' + escapeHtml(String(review.engine || 'not-run')) + '). Latest verdict: ' + escapeHtml(String(review.verdict || 'not-run')) + ' — ' + escapeHtml(String(review.total_comments || 0)) + ' comment(s).</p>' +
        '<textarea id="ftReviewInput" class="form-textarea" rows="5">diff --git a/app.py b/app.py\n--- a/app.py\n+++ b/app.py\n@@ -1,2 +1,4 @@\n import os\n+password = "supersecret123"\n+subprocess.run(cmd, shell=True)\n+verify = False</textarea>' +
        '<div class="btn-group" style="margin-top:6px">' + ftBtn('Review diff', 'ftCodeReview', canA) + ftBtn('Check LLM provider', 'ftLlmStatus', canA, 'btn-secondary') + '</div>' +
        '<pre id="ftLlmOut" class="code-block" style="margin-top:8px;max-height:140px;overflow:auto"></pre>' +
        '<div style="margin-top:8px">' + ftFindingsList(review.comments || [], 'path', 'title') + '</div></div></article>' +

        '<article class="card" style="margin-bottom:14px"><header class="card-header"><h3 class="card-title">Secrets Lifecycle Automation</h3></header><div class="card-body">' +
        '<p class="form-hint">AES-256-GCM encrypted vault with version history; rotation is really executed (new value, target rewrite, old version revoked, audit ledger). Vault secrets: ' + escapeHtml(String((st.summaries || {}).vault ? (st.summaries.vault.secrets || 0) : 0)) + '. Overdue: ' + escapeHtml(String(secrets.overdue || 0)) + ', due soon: ' + escapeHtml(String(secrets.due_soon || 0)) + '.</p>' +
        '<div class="inline-form"><div class="form-group"><label class="form-label" for="ftRotCred">Secret id (vault)</label><input id="ftRotCred" class="form-input" placeholder="secret id"></div>' +
        '<div class="form-group"><label class="form-label" for="ftVaultValue">New secret value</label><input id="ftVaultValue" class="form-input" placeholder="value to store"></div></div>' +
        '<div class="btn-group" style="margin-top:6px">' + ftBtn('Generate rotation plan', 'ftSecretsPlan', canA) +
        ftBtn('List vault secrets', 'ftVaultList', canA, 'btn-secondary') +
        '<button class="btn btn-secondary btn-sm" onclick="ftVaultPut()"' + (canAdm ? '' : ' disabled title="Requires admin role"') + '>Store secret</button>' +
        '<button class="btn btn-secondary btn-sm" onclick="ftVaultRotate()"' + (canAdm ? '' : ' disabled title="Requires admin role"') + '>Rotate secret now</button></div>' +
        '<pre id="ftSecretsOut" class="code-block" style="margin-top:8px;max-height:160px;overflow:auto"></pre>' +
        '<pre id="ftVaultOut" class="code-block" style="margin-top:8px;max-height:160px;overflow:auto"></pre>' +
        '<div style="margin-top:8px">' + ftFindingsList((secrets.tasks || []).map(function (t) { return { severity: t.priority === 'overdue' ? 'high' : (t.priority === 'due-soon' ? 'medium' : 'low'), actor: t.name || t.credential_id, indicators: 'due ' + (t.due_at || '-') + ' — ' + t.execution + ' (' + t.action + ')' }; }), 'actor', 'indicators') + '</div></div></article>' +

        '<article class="card" style="margin-bottom:14px"><header class="card-header"><h3 class="card-title">Multi-Cloud Data Flow Mapping</h3></header><div class="card-body">' +
        '<p class="form-hint">Provider inference across the local security graph or supplied nodes/edges. Cross-provider flows: ' + escapeHtml(String(multicloud.cross_provider_flows || 0)) + ', risk flows: ' + escapeHtml(String(multicloud.risk_flows || 0)) + '. Providers: ' + escapeHtml(JSON.stringify(multicloud.providers || {})) + '.</p>' +
        '<div class="btn-group">' + ftBtn('Refresh from local graph', 'ftMulticloudFlow', true, 'btn-secondary') + '</div>' +
        '<textarea id="ftMultiInput" class="form-textarea" rows="3" style="margin-top:6px">{"nodes":[{"id":"aws:s3:raw","type":"S3Bucket","properties":{"classification":"pii","encrypted":true}},{"id":"gcp:bigquery:analytics","type":"GCPBucket","properties":{"classification":"pii","public":true}}],"edges":[{"source":"aws:s3:raw","target":"gcp:bigquery:analytics","type":"FLOWS_TO"}]}</textarea>' +
        '<button class="btn btn-primary btn-sm" onclick="ftMulticloudCustom()" style="margin-top:6px">Map supplied flows</button>' +
        '<div style="margin-top:8px">' + ftFindingsList(multicloud.risks || [], 'source_name', 'reasons') + '</div></div></article>';
    } catch (err) {
      showError(target, err, 'Failed to load future-tech security');
    }
  }

  async function ftShadowScan() {
    if (!requireRole('analyst', 'run shadow data scans.')) return;
    try { var records = ftParse('ftShadowInput', []); if (!Array.isArray(records)) throw new Error('records must be a JSON array');
      var res = await apiPost('/api/futuretech/shadow-data/scan', { records: records });
      showToast('Shadow data scan: ' + (res.total || 0) + ' finding(s), risk ' + (res.risk_score || 0), 'success'); loadFutureTech();
    } catch (err) { showToast(apiErrorText(err), 'error', 'Shadow data scan failed'); }
  }
  async function ftModelTheft() {
    if (!requireRole('analyst', 'analyze model access logs.')) return;
    try { var events = ftParse('ftTheftInput', []); if (!Array.isArray(events)) throw new Error('events must be a JSON array');
      var res = await apiPost('/api/futuretech/model-theft/analyze', { events: events });
      showToast('Model theft analysis: ' + (res.flagged || 0) + ' flagged actor(s)', 'success'); loadFutureTech();
    } catch (err) { showToast(apiErrorText(err), 'error', 'Model theft analysis failed'); }
  }
  async function ftInsiderRisk() {
    if (!requireRole('analyst', 'score insider risk.')) return;
    try { var subjects = ftParse('ftInsiderInput', []); if (!Array.isArray(subjects)) throw new Error('subjects must be a JSON array');
      var res = await apiPost('/api/futuretech/insider-risk/score', { subjects: subjects });
      showToast('Insider risk scored: ' + (res.subjects_scored || 0) + ' subject(s), ' + (res.high_risk || 0) + ' high risk', 'success'); loadFutureTech();
    } catch (err) { showToast(apiErrorText(err), 'error', 'Insider risk scoring failed'); }
  }
  async function ftEgressScan() {
    if (!requireRole('analyst', 'scan egress payloads.')) return;
    try {
      var res = await apiPost('/api/futuretech/egress/scan', { channel: ftVal('ftEgressChannel') || 'unknown', destination: ftVal('ftEgressDest'), content: ftVal('ftEgressContent'), actor: (State.user && (State.user.username || State.user.id)) || 'analyst' });
      ftSet('ftEgressOut', res); showToast('Egress verdict: ' + res.verdict + ' (risk ' + res.risk_score + ')', res.verdict === 'block' ? 'warning' : 'success');
    } catch (err) { ftSet('ftEgressOut', 'Error: ' + apiErrorText(err)); showToast(apiErrorText(err), 'error', 'Egress scan failed'); }
  }
  async function ftAbacEval() {
    try {
      var payload = { subject: ftParse('ftAbacSubject', {}), resource: ftParse('ftAbacResource', {}), context: ftParse('ftAbacContext', {}), action: ftVal('ftAbacAction') || 'read' };
      var res = await apiPost('/api/futuretech/abac/evaluate', payload);
      ftSet('ftAbacOut', res); showToast('ABAC decision: ' + res.decision, res.decision === 'allow' ? 'success' : 'warning');
    } catch (err) { ftSet('ftAbacOut', 'Error: ' + apiErrorText(err)); showToast(apiErrorText(err), 'error', 'ABAC evaluation failed'); }
  }
  async function ftAbacAddPolicy() {
    if (!requireRole('admin', 'add ABAC policies.')) return;
    var name = window.prompt('Policy name:', 'Custom zero-trust policy');
    if (!name) return;
    try {
      var res = await apiPost('/api/futuretech/abac/policies', {
        name: name,
        description: 'Admin-authored policy',
        default_effect: 'deny',
        continuous_verification: true,
        rules: [
          { rule_id: 'allow-viewer-low', effect: 'allow', subjects: { roles: ['viewer', 'analyst', 'admin'] }, actions: ['read'], resources: { patterns: ['public/*'], classification: ['public'] }, conditions: { mfa: true, device_trusted: true } },
          { rule_id: 'deny-untrusted', effect: 'deny', subjects: { roles: ['*'] }, actions: ['*'], resources: { patterns: ['*'] }, conditions: { device_trusted: false } }
        ]
      });
      showToast('ABAC policy created: ' + (res.policy && res.policy.policy_id), 'success'); loadFutureTech();
    } catch (err) { showToast(apiErrorText(err), 'error', 'Add ABAC policy failed'); }
  }
  async function ftAbacDeletePolicy(policyId) {
    if (!requireRole('admin', 'delete ABAC policies.')) return;
    if (!window.confirm('Delete ABAC policy ' + policyId + '?')) return;
    try { await apiDelete('/api/futuretech/abac/policies/' + encodeURIComponent(policyId)); showToast('ABAC policy deleted', 'success'); loadFutureTech(); }
    catch (err) { showToast(apiErrorText(err), 'error', 'Delete ABAC policy failed'); }
  }
  async function ftQuantumScan() {
    if (!requireRole('analyst', 'run quantum readiness scans.')) return;
    try { var files = ftParse('ftCryptoFiles', []); if (!Array.isArray(files)) throw new Error('files must be a JSON array');
      var res = await apiPost('/api/futuretech/quantum/scan', { files: files });
      showToast('Quantum readiness: ' + res.readiness + ' (' + res.total + ' finding(s))', 'success'); loadFutureTech();
    } catch (err) { showToast(apiErrorText(err), 'error', 'Quantum scan failed'); }
  }
  async function ftConfidentialAssess() {
    if (!requireRole('analyst', 'assess confidential computing.')) return;
    try { var files = ftParse('ftCryptoFiles', []); if (!Array.isArray(files)) throw new Error('files must be a JSON array');
      var res = await apiPost('/api/futuretech/confidential/assess', { files: files, environment: {} });
      showToast('Confidential computing status: ' + res.status, 'success'); loadFutureTech();
    } catch (err) { showToast(apiErrorText(err), 'error', 'Confidential computing assessment failed'); }
  }
  async function ftDataMeshValidate() {
    if (!requireRole('analyst', 'validate data mesh configurations.')) return;
    try { var config = ftParse('ftMeshInput', {});
      var res = await apiPost('/api/futuretech/data-mesh/validate', { config: config });
      showToast('Data mesh validation: ' + (res.total || 0) + ' finding(s), score ' + (res.governance_score || 0), 'success'); loadFutureTech();
    } catch (err) { showToast(apiErrorText(err), 'error', 'Data mesh validation failed'); }
  }
  async function ftCodeReview() {
    if (!requireRole('analyst', 'run security code reviews.')) return;
    try {
      var res = await apiPost('/api/futuretech/code-review', { diff: ftVal('ftReviewInput') });
      showToast('Code review: ' + (res.verdict || 'completed') + ' (' + (res.total_comments || 0) + ' comment(s))', res.blocking ? 'warning' : 'success'); loadFutureTech();
    } catch (err) { showToast(apiErrorText(err), 'error', 'Code review failed'); }
  }
  async function ftSecretsPlan() {
    if (!requireRole('analyst', 'generate rotation plans.')) return;
    try {
      var res = await apiPost('/api/futuretech/secrets-lifecycle/plan', {});
      ftSet('ftSecretsOut', res); showToast('Rotation plan: ' + (res.overdue || 0) + ' overdue, ' + (res.due_soon || 0) + ' due soon', 'success');
    } catch (err) { ftSet('ftSecretsOut', 'Error: ' + apiErrorText(err)); showToast(apiErrorText(err), 'error', 'Rotation plan failed'); }
  }
  async function ftSecretsRotate() {
    if (!requireRole('admin', 'request automated secret rotation.')) return;
    var cid = ftVal('ftRotCred'); if (!cid) { showToast('Enter a credential id first.', 'warning'); return; }
    try {
      var res = await apiPost('/api/futuretech/secrets-lifecycle/rotate', { credential_id: cid });
      ftSet('ftSecretsOut', res);
      showToast(res.executed ? 'Rotation executed' : 'Rotation not executed: ' + (res.status || 'manual_required'), res.executed ? 'success' : 'warning');
    } catch (err) { ftSet('ftSecretsOut', 'Error: ' + apiErrorText(err)); showToast(apiErrorText(err), 'error', 'Rotation request failed'); }
  }
  async function ftMulticloudFlow() {
    try { var res = await apiGet('/api/futuretech/multicloud/flow'); showToast('Mapped ' + (res.risk_flows || 0) + ' risk flow(s) from local graph', 'success'); loadFutureTech(); }
    catch (err) { showToast(apiErrorText(err), 'error', 'Multi-cloud flow mapping failed'); }
  }
  async function ftMulticloudCustom() {
    try { var payload = ftParse('ftMultiInput', {});
      var res = await apiPost('/api/futuretech/multicloud/flow', payload);
      showToast('Cross-provider flows: ' + (res.cross_provider_flows || 0) + ', risk flows: ' + (res.risk_flows || 0), 'success');
    } catch (err) { showToast(apiErrorText(err), 'error', 'Multi-cloud flow mapping failed'); }
  }
  async function ftModelTheftIngest() {
    if (!requireRole('analyst', 'ingest gateway logs.')) return;
    var path = ftVal('ftTheftLogPath');
    if (!path) { showToast('Enter the path of a gateway log file.', 'warning'); return; }
    try {
      var res = await apiPost('/api/futuretech/model-theft/ingest', { path: path });
      showToast('Ingested ' + (res.parsed || 0) + ' event(s) from ' + (res.format || 'log') +
        ' — ' + (res.stored || 0) + ' stored, ' + (res.actors_tracked || 0) + ' actor(s) tracked', 'success');
      loadFutureTech();
    } catch (err) { showToast(apiErrorText(err), 'error', 'Log ingestion failed'); }
  }
  async function ftDlpScanTree() {
    if (!requireRole('analyst', 'scan a directory tree for DLP violations.')) return;
    try {
      var res = await apiPost('/api/futuretech/dlp/scan-tree', {});
      ftSet('ftDlpOut', res);
      showToast('DLP tree scan: ' + (res.scanned || 0) + ' file(s), ' + (res.total || 0) + ' violation(s)',
        (res.total || 0) ? 'warning' : 'success');
    } catch (err) { ftSet('ftDlpOut', 'Error: ' + apiErrorText(err)); showToast(apiErrorText(err), 'error', 'DLP tree scan failed'); }
  }
  async function ftDlpPolicies() {
    try {
      var res = await apiGet('/api/futuretech/dlp/policies');
      ftSet('ftDlpOut', res); showToast(res.total + ' DLP policy(ies) loaded', 'success');
    } catch (err) { ftSet('ftDlpOut', 'Error: ' + apiErrorText(err)); showToast(apiErrorText(err), 'error', 'DLP policy load failed'); }
  }
  async function ftQuantumScanCodebase() {
    if (!requireRole('analyst', 'run quantum readiness scans.')) return;
    try {
      var res = await apiPost('/api/futuretech/quantum/scan', { data_lifetime_years: Number(ftVal('ftPqcLifetime') || 10) });
      showToast('Quantum readiness: ' + res.readiness + ' — ' + (res.files_scanned || 0) + ' file(s), ' +
        ((res.migration_plan || {}).total_actions || 0) + ' migration action(s)', 'success');
      loadFutureTech();
    } catch (err) { showToast(apiErrorText(err), 'error', 'Quantum scan failed'); }
  }
  async function ftConfidentialScanInfra() {
    if (!requireRole('analyst', 'assess confidential computing.')) return;
    try {
      var res = await apiPost('/api/futuretech/confidential/assess', {});
      showToast('Posture: ' + res.status + ' (score ' + res.posture_score + ', grade ' + res.grade + ')', 'success');
      loadFutureTech();
    } catch (err) { showToast(apiErrorText(err), 'error', 'Confidential computing assessment failed'); }
  }
  async function ftLlmStatus() {
    try {
      var res = await apiGet('/api/futuretech/llm/status');
      ftSet('ftLlmOut', res);
      showToast(res.available ? ('LLM available: ' + ((res.provider || {}).model || 'model')) : ('LLM unavailable: ' + (res.detail || '')),
        res.available ? 'success' : 'warning');
    } catch (err) { ftSet('ftLlmOut', 'Error: ' + apiErrorText(err)); showToast(apiErrorText(err), 'error', 'LLM status failed'); }
  }
  async function ftVaultList() {
    try {
      var res = await apiGet('/api/futuretech/vault/secrets');
      ftSet('ftVaultOut', res);
      showToast(res.total + ' secret(s) in the encrypted vault', 'success');
    } catch (err) { ftSet('ftVaultOut', 'Error: ' + apiErrorText(err)); showToast(apiErrorText(err), 'error', 'Vault listing failed'); }
  }
  async function ftVaultPut() {
    if (!requireRole('admin', 'store secrets in the vault.')) return;
    var id = ftVal('ftVaultId'); var value = ftVal('ftVaultValue');
    if (!id || !value) { showToast('Enter a secret id and value.', 'warning'); return; }
    try {
      await apiPost('/api/futuretech/vault/secrets', { secret_id: id, name: id, value: value });
      showToast('Secret stored (AES-256-GCM encrypted)', 'success');
      var valueField = document.getElementById('ftVaultValue');
      if (valueField) valueField.value = '';
      ftVaultList();
    } catch (err) { showToast(apiErrorText(err), 'error', 'Vault write failed'); }
  }
  async function ftVaultRotate() {
    if (!requireRole('admin', 'rotate vault secrets.')) return;
    var id = ftVal('ftRotCred'); if (!id) { showToast('Enter a secret id first.', 'warning'); return; }
    try {
      var res = await apiPost('/api/futuretech/secrets-lifecycle/rotate', { credential_id: id });
      ftSet('ftVaultOut', res);
      showToast(res.executed ? ('Rotated to version ' + res.new_version) : ('Rotation not executed: ' + (res.status || 'failed')),
        res.executed ? 'success' : 'warning');
    } catch (err) { ftSet('ftVaultOut', 'Error: ' + apiErrorText(err)); showToast(apiErrorText(err), 'error', 'Rotation failed'); }
  }

  // Expose handlers used by inline HTML attributes.
  var GLOBAL_HANDLERS = {
    switchAuthTab: switchAuthTab, fillDemoToken: fillDemoToken,
    toggleSidebar: toggleSidebar, showSection: showSection, logout: logout,
    toggleNotifications: toggleNotifications, toggleUserMenu: toggleUserMenu, toggleTheme: toggleTheme,
    setThemePreference: setThemePreference, showSettingsTab: showSettingsTab,
    loadDashboardData: loadDashboardData, triggerScan: triggerScan, setChartRange: setChartRange,
    exportFindingsCsv: exportFindingsCsv, loadFindings: loadFindings, changeFindingPage: changeFindingPage,
    openFindingDetail: openFindingDetail, updateFindingStatus: updateFindingStatus,
    escalateFinding: escalateFinding, remediateFinding: remediateFinding, bulkUpdateFindings: bulkUpdateFindings,
    loadActivity: loadActivity, collectUserActivity: collectUserActivity, simulateGithubEvent: simulateGithubEvent,
    sendTestNotification: sendTestNotification, verifyOsintProfile: verifyOsintProfile, saveOsintLead: saveOsintLead,
    loadHistory: loadHistory, runHistoryScan: runHistoryScan,
    loadDarkWeb: loadDarkWeb, correlateDarkWeb: correlateDarkWeb, importDarkWebIndicators: importDarkWebIndicators,
    loadAudit: loadAudit, loadScans: loadScans, loadUsers: loadUsers, offboardUser: offboardUser,
    loadOffboarded: loadOffboarded, verifyGithubHandle: verifyGithubHandle, addMonitoredUser: addMonitoredUser,
    importMonitoredUsersCsv: importMonitoredUsersCsv, loadSettings: loadSettings, saveSettings: saveSettings,
    generateComplianceReport: generateComplianceReport, exportEvidencePackage: exportEvidencePackage,
    runPushProtectionScan: runPushProtectionScan, loadDevops: loadDevops, loadNHI: loadNHI,
    loadIncidents: loadIncidents, createIncident: createIncident, openIncidentDetail: openIncidentDetail,
    loadSLA: loadSLA, rotateOncall: rotateOncall, loadRemediation: loadRemediation,
    createRemediationPlan: createRemediationPlan, loadIntegrations: loadIntegrations,
    testIntegration: testIntegration, testAllIntegrations: testAllIntegrations,
    loadRules: loadRules, createRule: createRule, testRuleContent: testRuleContent,
    loadPostIncident: loadPostIncident, createPIR: createPIR,
    loadEvidence: loadEvidence, verifyEvidenceLedger: verifyEvidenceLedger, anchorEvidenceLedger: anchorEvidenceLedger,
    loadCoverage: loadCoverage, loadObservability: loadObservability, loadClients: loadClients,
    loadPdfCoverage: loadPdfCoverage, loadSuppression: loadSuppression, runSuppressionTest: runSuppressionTest,
    loadRotation: loadRotation, openRotationCaseDetail: openRotationCaseDetail,
    updateRotationCase: updateRotationCase, addRotationNote: addRotationNote,
    loadEnterprise: loadEnterprise, runDastScan: runDastScan, enterpriseHaBackup: enterpriseHaBackup,
    enterpriseHaFailover: enterpriseHaFailover, enableFips: enableFips,
    loadDSPM: loadDSPM, dspmScan: dspmScan, loadGraph: loadGraph, graphLineage: graphLineage,
    graphImpact: graphImpact, graphAnalyze: graphAnalyze, graphImport: graphImport,
    loadVector: loadVector, vectorSearch: vectorSearch, vectorIndexDoc: vectorIndexDoc, vectorIndexFindings: vectorIndexFindings,
    loadUEBA: loadUEBA, uebaIngest: uebaIngest, loadEBPF: loadEBPF, ebpfStart: ebpfStart, ebpfStop: ebpfStop,
    loadPolicies: loadPolicies, policyFromText: policyFromText, policyEvaluate: policyEvaluate, policyDelete: policyDelete,
    loadAIRemediation: loadAIRemediation, aiCreatePlan: aiCreatePlan, aiCreateAction: aiCreateAction,
    aiExecuteAction: aiExecuteAction, aiRollbackAction: aiRollbackAction,
    loadPlatform: loadPlatform, platformGithubInstallations: platformGithubInstallations, platformPagerDutyTest: platformPagerDutyTest,
    loadSprintOps: loadSprintOps, runCloudScan: runCloudScan, runSprint1Scan: runSprint1Scan, runSprint2Scan: runSprint2Scan,
    runSprint2Changes: runSprint2Changes, runSprint3Scan: runSprint3Scan, runSprint2Policy: runSprint2Policy,
    runArgoSync: runArgoSync, runArgoStatus: runArgoStatus, scheduleSprint2Report: scheduleSprint2Report,
    deleteSprint2Report: deleteSprint2Report, fipsHash: fipsHash, fipsEncrypt: fipsEncrypt, fipsDecrypt: fipsDecrypt,
    createTenant: createTenant, generateTenantKey: generateTenantKey, enrichAlertSubmit: enrichAlertSubmit,
    addThreatFeed: addThreatFeed, updateThreatFeeds: updateThreatFeeds, scheduleHaBackup: scheduleHaBackup,
    syncHaReplication: syncHaReplication, verifyCredentialSubmit: verifyCredentialSubmit,
    addAllowlistEntry: addAllowlistEntry, deleteAllowlistEntry: deleteAllowlistEntry,
    addScanSchedule: addScanSchedule, deleteScanSchedule: deleteScanSchedule,
    loadFutureTech: loadFutureTech, ftShadowScan: ftShadowScan, ftModelTheft: ftModelTheft, ftInsiderRisk: ftInsiderRisk,
    ftEgressScan: ftEgressScan, ftAbacEval: ftAbacEval, ftAbacAddPolicy: ftAbacAddPolicy, ftAbacDeletePolicy: ftAbacDeletePolicy,
    ftQuantumScan: ftQuantumScan, ftConfidentialAssess: ftConfidentialAssess, ftDataMeshValidate: ftDataMeshValidate,
    ftCodeReview: ftCodeReview, ftSecretsPlan: ftSecretsPlan, ftSecretsRotate: ftSecretsRotate,
    ftMulticloudFlow: ftMulticloudFlow, ftMulticloudCustom: ftMulticloudCustom,
    ftModelTheftIngest: ftModelTheftIngest, ftDlpScanTree: ftDlpScanTree, ftDlpPolicies: ftDlpPolicies,
    ftQuantumScanCodebase: ftQuantumScanCodebase, ftConfidentialScanInfra: ftConfidentialScanInfra,
    ftLlmStatus: ftLlmStatus, ftVaultList: ftVaultList, ftVaultPut: ftVaultPut, ftVaultRotate: ftVaultRotate,
    downloadJson: downloadJson, closeCommandPalette: closeCommandPalette, clearAllNotifications: clearAllNotifications,
    closeModal: closeModal, closeDetailModal: closeDetailModal, openModal: openModal, showToast: showToast,
    toggleThemeClick: toggleTheme
  };
  Object.keys(GLOBAL_HANDLERS).forEach(function (name) {
    window[name] = GLOBAL_HANDLERS[name];
  });

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();


// ============================================================================
// gsAI - Intelligent Shell Assistant
// ============================================================================

var gsAI = (function () {
  var widget = null;
  var body = null;
  var notifications = null;
  var input = null;
  var hidden = false;
  var autoHideTimer = null;
  var autoHideDelay = 5000; // 5 seconds of inactivity before auto-hide
  var isHovered = false;
  var notificationId = 0;
  var maxNotifications = 10;

  function escapeHtml(value) {
    if (value === null || value === undefined) return '';
    return String(value)
      .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  }

  function init() {
    widget = document.getElementById('gsai');
    body = document.getElementById('gsaiBody');
    notifications = document.getElementById('gsaiNotifications');
    input = document.getElementById('gsaiInput');

    if (!widget) return;

    // Load saved state
    try {
      hidden = localStorage.getItem('gsaiHidden') === 'true';
      if (hidden) widget.classList.add('hidden');
    } catch (e) {}

    // Mouse enter/leave for auto-hide
    widget.addEventListener('mouseenter', function () {
      isHovered = true;
      cancelAutoHide();
    });

    widget.addEventListener('mouseleave', function () {
      isHovered = false;
      scheduleAutoHide();
    });

    // Input focus cancels auto-hide
    if (input) {
      input.addEventListener('focus', function () {
        cancelAutoHide();
      });
      input.addEventListener('blur', function () {
        scheduleAutoHide();
      });
      input.addEventListener('keydown', function (e) {
        if (e.key === 'Enter' && !e.shiftKey) {
          e.preventDefault();
          send();
        }
        cancelAutoHide();
        scheduleAutoHide();
      });
    }

    // Keyboard shortcut: Ctrl+Shift+A to toggle
    document.addEventListener('keydown', function (e) {
      if (e.ctrlKey && e.shiftKey && e.key === 'A') {
        e.preventDefault();
        toggle();
      }
    });

    // Start auto-hide timer if widget is visible
    if (!hidden) {
      scheduleAutoHide();
    }

    console.log('gsAI initialized');
  }

  function cancelAutoHide() {
    if (autoHideTimer) {
      clearTimeout(autoHideTimer);
      autoHideTimer = null;
    }
  }

  function scheduleAutoHide() {
    cancelAutoHide();
    if (isHovered || hidden) return;
    autoHideTimer = setTimeout(function () {
      hideWithAnimation();
    }, autoHideDelay);
  }

  function hideWithAnimation() {
    widget.classList.add('gsai-hiding');
    setTimeout(function () {
      widget.classList.remove('gsai-hiding');
      hide();
    }, 350);
  }

  function toggle() {
    hidden = !hidden;
    widget.classList.toggle('hidden', hidden);
    try { localStorage.setItem('gsaiHidden', hidden); } catch (e) {}

    if (!hidden) {
      cancelAutoHide();
      setTimeout(function () {
        if (input) input.focus();
        scheduleAutoHide();
      }, 400);
    }
  }

  function hide() {
    if (!hidden) {
      hidden = true;
      widget.classList.add('hidden');
      cancelAutoHide();
      try { localStorage.setItem('gsaiHidden', 'true'); } catch (e) {}
    }
  }

  function show() {
    if (hidden) {
      hidden = false;
      widget.classList.remove('hidden');
      cancelAutoHide();
      try { localStorage.setItem('gsaiHidden', 'false'); } catch (e) {}
      if (input) {
        setTimeout(function () { input.focus(); }, 400);
      }
      scheduleAutoHide();
    }
  }

  function addNotification(options) {
    if (!notifications) return;

    var id = 'gsai-notif-' + (++notificationId);
    var type = options.type || 'info';
    var title = options.title || 'Notification';
    var message = options.message || '';
    var icon = options.icon || getDefaultIcon(type);
    // 0 now means "persistent" (was falsy-collapsed to the 8s default)
    var duration = (options.duration === undefined || options.duration === null) ? 8000 : options.duration;

    var notif = document.createElement('div');
    notif.id = id;
    notif.className = 'gsai-notification';
    notif.innerHTML =
      '<div class="gsai-notification-icon ' + type + '" aria-hidden="true">' + icon + '</div>' +
      '<div class="gsai-notification-content">' +
        '<div class="gsai-notification-title">' + escapeHtml(title) + '</div>' +
        '<div class="gsai-notification-message">' + escapeHtml(message) + '</div>' +
        '<div class="gsai-notification-time" data-ts="' + Date.now() + '">Just now</div>' +
      '</div>';

    notifications.insertBefore(notif, notifications.firstChild);

    // Show widget if hidden when a notification arrives
    if (hidden) {
      show();
    }

    // Limit notifications
    while (notifications.children.length > maxNotifications) {
      removeNotification(notifications.lastChild.id);
    }

    // Auto-remove
    if (duration > 0) {
      setTimeout(function () { removeNotification(id); }, duration);
    }

    return id;
  }

  function getDefaultIcon(type) {
    var icons = {
      vuln: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"></path><line x1="12" y1="9" x2="12" y2="13"></line><line x1="12" y1="17" x2="12.01" y2="17"></line></svg>',
      threat: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"></path></svg>',
      bug: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><circle cx="12" cy="12" r="10"></circle><line x1="12" y1="8" x2="12" y2="12"></line><line x1="12" y1="16" x2="12.01" y2="16"></line></svg>',
      scan: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><circle cx="11" cy="11" r="7"></circle><line x1="20" y1="20" x2="16.65" y2="16.65"></line></svg>',
      install: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"></path><polyline points="7 10 12 15 17 10"></polyline><line x1="12" y1="15" x2="12" y2="3"></line></svg>',
      update: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><path d="M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z"></path><polyline points="16 11 12 15 8 11"></polyline></svg>',
      info: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><circle cx="12" cy="12" r="10"></circle><line x1="12" y1="16" x2="12" y2="12"></line><line x1="12" y1="8" x2="12.01" y2="8"></line></svg>'
    };
    return icons[type] || icons.info;
  }

  function removeNotification(id) {
    var el = document.getElementById(id);
    if (el) {
      el.style.opacity = '0';
      el.style.transform = 'translateX(20px)';
      setTimeout(function () {
        if (el.parentNode) el.parentNode.removeChild(el);
      }, 300);
    }
  }

  function send() {
    var message = input ? input.value : '';
    if (!message.trim()) return;

    // Platform knowledge base first: instant answers, no network round-trip.
    // (The v2 dashboard renders these as a chat panel; this legacy widget
    // surfaces them as a persistent notification card.)
    if (window.GSAI_KB && typeof window.GSAI_KB.search === 'function') {
      var hit = window.GSAI_KB.search(message);
      if (hit && hit.id !== 'live-data') {
        addNotification({
          type: 'info',
          title: 'gsAI \u00b7 ' + hit.title,
          message: hit.answer,
          duration: 0 // persistent until dismissed (capped by maxNotifications)
        });
        if (input) input.value = '';
        cancelAutoHide();
        scheduleAutoHide();
        return;
      }
    }

    addNotification({
      type: 'info',
      title: 'gsAI',
      message: 'No platform-knowledge match. Live questions (findings, scans) are answered on the v2 dashboards; try rephrasing or open /IRM-dashboard.',
      duration: 8000
    });

    if (input) input.value = '';
    cancelAutoHide();
    scheduleAutoHide();
  }

  // Expose public API
  return {
    init: init,
    toggle: toggle,
    hide: hide,
    show: show,
    addNotification: addNotification,
    send: send,
    cancelAutoHide: cancelAutoHide,
    scheduleAutoHide: scheduleAutoHide
  };
})();

// Auto-init on DOM ready (this block was duplicated - init ran twice,
// double-binding every widget listener)
if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', gsAI.init);
} else {
  gsAI.init();
}

// Expose globally
window.gsAI = gsAI;
window.gsai = gsAI;

