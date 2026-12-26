/**
 * GitShield Enhanced Dashboard JavaScript
 * Modern, accessible, interactive dashboard with real-time updates
 */

(function() {
  'use strict';

  // ============================================================================
  // STATE MANAGEMENT
  // ============================================================================

  const State = {
    user: null,
    token: null,
    theme: 'dark',
    currentSection: 'dashboard',
    findingFilters: {
      search: '',
      severity: '',
      status: '',
      page: 1,
      perPage: 50
    },
    charts: {},
    commandPaletteCommands: [],
    notificationCount: 0,
    notifications: [],
    sidebarOpen: false,
    isLoading: false
  };

  // ============================================================================
  // UTILITY FUNCTIONS
  // ============================================================================

  const $ = (selector) => document.querySelector(selector);
  const $$ = (selector) => Array.from(document.querySelectorAll(selector));

  const formatDate = (dateStr) => {
    if (!dateStr) return '-';
    try {
      const date = new Date(dateStr);
      return date.toLocaleString(undefined, {
        year: 'numeric',
        month: 'short',
        day: 'numeric',
        hour: '2-digit',
        minute: '2-digit'
      });
    } catch {
      return dateStr;
    }
  };

  const formatRelativeTime = (dateStr) => {
    if (!dateStr) return '-';
    try {
      const date = new Date(dateStr);
      const now = new Date();
      const diffMs = now - date;
      const diffMins = Math.floor(diffMs / 60000);
      const diffHours = Math.floor(diffMs / 3600000);
      const diffDays = Math.floor(diffMs / 86400000);

      if (diffMins < 1) return 'Just now';
      if (diffMins < 60) return `${diffMins}m ago`;
      if (diffHours < 24) return `${diffHours}h ago`;
      if (diffDays < 7) return `${diffDays}d ago`;
      return formatDate(dateStr);
    } catch {
      return dateStr;
    }
  };

  const truncate = (str, len = 50) => {
    if (!str) return '-';
    return str.length > len ? str.slice(0, len) + '…' : str;
  };

  const debounce = (fn, delay) => {
    let timeoutId;
    return (...args) => {
      clearTimeout(timeoutId);
      timeoutId = setTimeout(() => fn.apply(this, args), delay);
    };
  };

  const throttle = (fn, limit) => {
    let inThrottle;
    return (...args) => {
      if (!inThrottle) {
        fn.apply(this, args);
        inThrottle = true;
        setTimeout(() => inThrottle = false, limit);
      }
    };
  };

  const escapeHtml = (str) => {
    if (!str) return '';
    return String(str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#039;');
  };

  const copyToClipboard = async (text) => {
    try {
      await navigator.clipboard.writeText(text);
      showToast('Copied to clipboard', 'success');
    } catch {
      showToast('Failed to copy', 'danger');
    }
  };

  // ============================================================================
  // API HELPERS
  // ============================================================================

  const API_BASE = '/api';

  const apiRequest = async (endpoint, options = {}) => {
    const headers = {
      'Content-Type': 'application/json',
      ...options.headers
    };

    if (State.token) {
      headers['Authorization'] = `Bearer ${State.token}`;
    }

    const config = {
      ...options,
      headers
    };

    try {
      // The callers pass a full path ('/api/stats') while API_BASE is
      // '/api', so the base is only applied when it is not already there.
      const path = endpoint.indexOf('/api/') === 0 ? endpoint : API_BASE + endpoint;
      const response = await fetch(path, config);
      const data = await response.json();

      if (!response.ok) {
        throw new Error(data.detail || `HTTP ${response.status}`);
      }

      return data;
    } catch (error) {
      console.error(`API Error (${endpoint}):`, error);
      throw error;
    }
  };

  const apiGet = (endpoint) => apiRequest(endpoint, { method: 'GET' });
  const apiPost = (endpoint, body) => apiRequest(endpoint, { method: 'POST', body: JSON.stringify(body) });
  const apiPut = (endpoint, body) => apiRequest(endpoint, { method: 'PUT', body: JSON.stringify(body) });
  const apiDelete = (endpoint) => apiRequest(endpoint, { method: 'DELETE' });

  // ============================================================================
  // TOAST NOTIFICATIONS
  // ============================================================================

  function showToast(message, type = 'info', title = '', duration = 5000) {
    const container = $('#toastContainer');
    if (!container) return;

    const toast = document.createElement('div');
    toast.className = `toast toast-${type}`;
    toast.style.animation = 'toastIn 0.3s ease-out';

    const icons = {
      success: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="20 6 9 17 4 12"></polyline></svg>',
      warning: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"></path><line x1="12" y1="9" x2="12" y2="13"></line><line x1="12" y1="17" x2="12.01" y2="17"></line></svg>',
      danger: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"></circle><line x1="15" y1="9" x2="9" y2="15"></line><line x1="9" y1="9" x2="15" y2="15"></line></svg>',
      info: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"></circle><line x1="12" y1="16" x2="12" y2="12"></line><line x1="12" y1="8" x2="12.01" y2="8"></line></svg>'
    };

    toast.innerHTML = `
      <div class="toast-icon" style="background: var(--${type}-subtle); color: var(--${type});">${icons[type] || icons.info}</div>
      <div class="toast-content">
        ${title ? `<div class="toast-title">${escapeHtml(title)}</div>` : ''}
        <div class="toast-message">${escapeHtml(message)}</div>
      </div>
      <button class="toast-close" onclick="this.parentElement.classList.add('closing'); setTimeout(() => this.parentElement.remove(), 200)" aria-label="Dismiss">
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><line x1="18" y1="6" x2="6" y2="18"></line><line x1="6" y1="6" x2="18" y2="18"></line></svg>
      </div>
      <div class="toast-progress" style="animation: toastProgress ${duration}ms linear forwards;"></div>
    `;

    container.appendChild(toast);

    setTimeout(() => {
      if (toast.parentElement) {
        toast.classList.add('closing');
        setTimeout(() => toast.remove(), 200);
      }
    }, duration);

    return toast;
  }

  // ============================================================================
  // TOAST CONVENIENCE METHODS
  // ============================================================================

  window.showToast = showToast;
  window.showSuccess = (msg, title) => showToast(msg, 'success', title);
  window.showError = (msg, title) => showToast(msg, 'danger', title);
  window.showWarning = (msg, title) => showToast(msg, 'warning', title);
  window.showInfo = (msg, title) => showToast(msg, 'info', title);

  // ============================================================================
  // MODALS
  // ============================================================================

  function openModal(title, bodyHtml, footerHtml = '') {
    const backdrop = $('#modalBackdrop');
    const modal = $('#modal');
    const titleEl = $('#modalTitle');
    const bodyEl = $('#modalBody');
    const footerEl = $('#modalFooter');

    titleEl.textContent = title;
    bodyEl.innerHTML = bodyHtml; // bodyHtml is sanitized by callers via escapeHtml
    footerEl.innerHTML = footerHtml;

    backdrop.classList.add('open');
    document.body.style.overflow = 'hidden';

    // Focus management
    const focusable = modal.querySelector('button, [href], input, select, textarea, [tabindex]:not([tabindex="-1"])');
    if (focusable) focusable.focus();

    // Trap focus
    modal.addEventListener('keydown', trapFocus);
  }

  function closeModal() {
    const backdrop = $('#modalBackdrop');
    backdrop.classList.remove('open');
    document.body.style.overflow = '';
    $('#modal').removeEventListener('keydown', trapFocus);
  }

  function trapFocus(e) {
    if (e.key !== 'Tab') return;
    const modal = $('#modal');
    const focusable = modal.querySelectorAll('button, [href], input, select, textarea, [tabindex]:not([tabindex="-1"])');
    const first = focusable[0];
    const last = focusable[focusable.length - 1];

    if (e.shiftKey && document.activeElement === first) {
      e.preventDefault();
      last.focus();
    } else if (!e.shiftKey && document.activeElement === last) {
      e.preventDefault();
      first.focus();
    }
  }

  // ============================================================================
  // DETAIL MODAL
  // ============================================================================

  function openDetailModal(title, bodyHtml, footerHtml = '') {
    const backdrop = $('#detailModalBackdrop');
    const modal = $('#detailModal');
    const titleEl = $('#detailModalTitle');
    const bodyEl = $('#detailModalBody');
    const footerEl = $('#detailModalFooter');

    titleEl.textContent = title;
    bodyEl.innerHTML = bodyHtml; // bodyHtml is sanitized by callers via escapeHtml
    footerEl.innerHTML = footerHtml;

    backdrop.classList.add('open');
    document.body.style.overflow = 'hidden';
  }

  function closeDetailModal() {
    $('#detailModalBackdrop').classList.remove('open');
    document.body.style.overflow = '';
  }

  // ============================================================================
  // COMMAND PALETTE
  // ============================================================================

  function initCommandPalette() {
    const commands = [
      { id: 'dashboard', title: 'Go to Dashboard', description: 'View main dashboard', shortcut: '1', action: () => showSection('dashboard') },
      { id: 'findings', title: 'View Findings', description: 'Browse and triage findings', shortcut: '2', action: () => showSection('findings') },
      { id: 'darkweb', title: 'Dark Web', description: 'Threat intelligence correlations', shortcut: '3', action: () => showSection('darkweb') },
      { id: 'activity', title: 'User Activity', description: 'Monitor GitHub activity', shortcut: '4', action: () => showSection('activity') },
      { id: 'incidents', title: 'Incident Campaigns', description: 'Manage security campaigns', shortcut: '5', action: () => showSection('incidents') },
      { id: 'sla', title: 'SLA & On-Call', description: 'MTTD/MTTR tracking', shortcut: '6', action: () => showSection('sla') },
      { id: 'remediation', title: 'Remediation', description: 'Automated remediation', shortcut: '7', action: () => showSection('remediation') },
      { id: 'integrations', title: 'Integrations', description: 'Slack, Teams, Jira, SIEM', shortcut: '8', action: () => showSection('integrations') },
      { id: 'rules', title: 'Detection Rules', description: 'Manage regex rules', shortcut: '9', action: () => showSection('rules') },
      { id: 'nhi', title: 'NHI Governance', description: 'Machine credentials', shortcut: '0', action: () => showSection('nhi') },
      { id: 'users', title: 'Users', description: 'Manage monitored users', action: () => showSection('users') },
      { id: 'settings', title: 'Settings', description: 'Configure GitShield', action: () => showSection('settings') },
      { id: 'compliance', title: 'Compliance Reports', description: 'GDPR, SOC2, HIPAA', action: () => showSection('compliance') },
      { id: 'new-scan', title: 'New Scan', description: 'Trigger a new scan', action: () => triggerScan() },
      { id: 'toggle-theme', title: 'Toggle Theme', description: 'Switch dark/light mode', shortcut: '⌘T', action: () => toggleTheme() },
      { id: 'new-scan-api', title: 'New Scan (API)', description: 'Trigger scan via API', action: () => triggerScan() },
      { id: 'darkweb-scan', title: 'Dark Web Scan', description: 'Scan paste sites', action: () => showSection('darkweb') },
      { id: 'export-findings', title: 'Export Findings', description: 'Export as CSV/SARIF', action: () => exportFindingsCsv() },
      { id: 'export-sarif', title: 'Export SARIF', description: 'Export for code scanning', action: () => exportFindingsSarif() },
    ];

    State.commandPaletteCommands = commands;

    const input = $('#commandInput');
    const results = $('#commandResults');
    const backdrop = $('#commandPaletteBackdrop');

    input.addEventListener('input', debounce(filterCommands, 50));

    document.addEventListener('keydown', (e) => {
      if ((e.metaKey || e.ctrlKey) && e.key === 'k') {
        e.preventDefault();
        openCommandPalette();
      }
      if (e.key === 'Escape') {
        closeCommandPalette();
        closeModal();
        closeDetailModal();
        closeCommandPalette();
        toggleNotifications(false);
        toggleUserMenu(false);
      }
    });

    function filterCommands() {
      const query = input.value.toLowerCase().trim();
      const filtered = State.commandPaletteCommands.filter(cmd =>
        cmd.title.toLowerCase().includes(query) ||
        cmd.description.toLowerCase().includes(query) ||
        (cmd.shortcut && cmd.shortcut.toLowerCase().includes(query))
      );

      renderCommandResults(filtered);
    }

    function renderCommandResults(commands) {
      results.innerHTML = commands.map((cmd, i) => `
        <button class="command-item" data-id="${cmd.id}" tabindex="${i === 0 ? '0' : '-1'}" onclick="executeCommand('${cmd.id}'); closeCommandPalette()">
          <div class="command-item-content">
            <div class="command-item-title">${escapeHtml(cmd.title)}</div>
            <div class="command-item-description">${escapeHtml(cmd.description)}</div>
          </div>
          ${cmd.shortcut ? `<kbd class="command-item-shortcut">${escapeHtml(cmd.shortcut)}</kbd>` : ''}
        </button>
      `).join('') || '<div class="command-item" style="padding:16px;color:var(--text-muted);">No commands found</div>';
    }

    window.executeCommand = (id) => {
      const cmd = State.commandPaletteCommands.find(c => c.id === id);
      if (cmd && cmd.action) cmd.action();
    };

    window.openCommandPalette = () => {
      $('#commandInput').value = '';
      $('#commandPaletteBackdrop').classList.add('open');
      $('#commandInput').focus();
      filterCommands();
    };

    window.closeCommandPalette = () => {
      $('#commandPaletteBackdrop').classList.remove('open');
    };
  }

  // ============================================================================
  // NOTIFICATIONS
  // ============================================================================

  function initNotifications() {
    // Click outside to close
    document.addEventListener('click', (e) => {
      if (!e.target.closest('.notification-button') && !e.target.closest('.notification-panel')) {
        toggleNotifications(false);
      }
      if (!e.target.closest('.user-button') && !e.target.closest('.dropdown-menu')) {
        toggleUserMenu(false);
      }
      if (!e.target.closest('.command-palette') && !e.target.closest('#commandInput')) {
        closeCommandPalette();
      }
    });
  }

  function loadNotifications() {
    // In a real app, this would fetch from API
    // For now, we'll use mock data
    State.notifications = [
      { id: 1, title: 'New Critical Finding', message: 'AWS Access Key found in bhabex0/public-scripts', time: new Date(Date.now() - 300000), read: false, type: 'critical' },
      { id: 2, title: 'Scan Completed', message: 'Demo scan completed: 5 findings detected', time: new Date(Date.now() - 600000), read: false, type: 'info' },
      { id: 3, title: 'Dark Web Correlation', message: '2 new correlations found with MISP feed', time: new Date(Date.now() - 1200000), read: true, type: 'info' }
    ];
    renderNotifications();
  }

  function renderNotifications() {
    const list = $('#notificationList');
    const count = State.notifications.filter(n => !n.read).length;
    State.notificationCount = count;

    $('#notificationCount').textContent = count;
    $('#notificationCount').style.display = count > 0 ? 'flex' : 'none';

    list.innerHTML = State.notifications.map(n => `
      <div class="notification-item ${!n.read ? 'unread' : ''}" onclick="markNotificationRead(${n.id})">
        <div class="notification-item-header">
          <strong class="notification-title">${escapeHtml(n.title)}</strong>
          <span class="notification-time">${formatRelativeTime(n.time)}</span>
        </div>
        <div class="notification-message">${escapeHtml(n.message)}</div>
      </div>
    `).join('') || '<div class="empty-state" style="padding:24px"><svg class="icon" width="28" height="28" aria-hidden="true"><use href="#i-bell"/></svg><p class="empty-title">No notifications</p></div>';
  }

  function markNotificationRead(id) {
    const notification = State.notifications.find(n => n.id === id);
    if (notification && !notification.read) {
      notification.read = true;
      renderNotifications();
    }
  }

  function clearAllNotifications() {
    State.notifications = [];
    renderNotifications();
    showToast('All notifications cleared', 'info');
  }

  function toggleNotifications(force) {
    const panel = $('#notificationPanel');
    const isOpen = panel.classList.contains('open');
    const shouldOpen = force !== undefined ? force : !isOpen;

    if (shouldOpen) {
      panel.classList.add('open');
    } else {
      panel.classList.remove('open');
    }
  }

  // ============================================================================
  // USER MENU
  // ============================================================================

  function toggleUserMenu(force) {
    const dropdown = $('#userDropdown');
    const shouldOpen = force !== undefined ? force : !dropdown.classList.contains('open');

    $$('.dropdown-menu.open').forEach(d => d.classList.remove('open'));

    if (shouldOpen) {
      dropdown.classList.add('open');
    } else {
      dropdown.classList.remove('open');
    }
  }

  // ============================================================================
  // THEME
  // ============================================================================

  function initTheme() {
    const saved = localStorage.getItem('gitshield-theme') || 'dark';
    State.theme = saved;
    document.body.dataset.theme = saved;
    updateThemeIcon();
  }

  function toggleTheme() {
    State.theme = State.theme === 'dark' ? 'light' : 'dark';
    document.body.dataset.theme = State.theme;
    localStorage.setItem('gitshield-theme', State.theme);
    updateThemeIcon();
    showToast(`Switched to ${State.theme} mode`, 'info');
  }

  function updateThemeIcon() {
    const btn = $('#themeToggle');
    if (btn) {
      btn.innerHTML = State.theme === 'dark'
        ? '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="5"></circle><line x1="12" y1="1" x2="12" y2="3"></line><line x1="12" y1="21" x2="12" y2="23"></line><line x1="4.22" y1="4.22" x2="5.64" y2="5.64"></line><line x1="18.36" y1="18.36" x2="19.78" y2="19.78"></line><line x1="1" y1="12" x2="3" y2="12"></line><line x1="21" y1="12" x2="23" y2="12"></line><line x1="4.22" y1="19.78" x2="5.64" y2="18.36"></line><line x1="18.36" y1="5.64" x2="19.78" y2="4.22"></line></svg>'
        : '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 12 21a7 7 0 0 0 9-7.79z"></path></svg>';
      btn.title = State.theme === 'dark' ? 'Switch to light mode' : 'Switch to dark mode';
    }
  }

  // ============================================================================
  // SIDEBAR
  // ============================================================================

  function initSidebar() {
    const sidebar = $('#sidebar');
    const toggle = $('#sidebarToggle');
    const overlay = $('#sidebarOverlay');

    toggle.addEventListener('click', () => {
      sidebar.classList.toggle('collapsed');
      toggle.setAttribute('aria-expanded', !sidebar.classList.contains('collapsed'));
    });

    overlay.addEventListener('click', () => {
      $('#sidebar').classList.remove('open');
      $('#sidebarOverlay').classList.remove('open');
    });

    // The narrow layout already has a hamburger in the page header (the
    // `.main-header .sidebar-toggle` button), and it does exactly this job.
    // A second toggle used to be created here and appended to <body>, where
    // it inherited the sidebar edge toggle's `position: absolute; right:
    // -12px` and hung 12 px outside the viewport on every narrow screen.
  }

  function toggleSidebar() {
    const sidebar = $('#sidebar');
    const overlay = $('#sidebarOverlay');
    const isOpen = sidebar.classList.contains('open');

    if (window.innerWidth <= 1024) {
      sidebar.classList.toggle('open');
      overlay.classList.toggle('open');
    } else {
      sidebar.classList.toggle('collapsed');
    }
  }

  // ============================================================================
  // SECTION NAVIGATION
  // ============================================================================

  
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

function showSection(sectionId, clickedLink = null) {
    // Resolve the target first.  A section that is not part of this build
    // must never blank the content area, so the navigation is refused
    // before anything is hidden.
    const target = document.querySelector('#section-' + sectionId);
    if (!target) {
      showToast('The ' + sectionId + ' section is not available in this build.', 'warning');
      return;
    }

    // Update URL hash - the same fragment the sidebar links point at
    window.location.hash = 'section-' + sectionId;

    // Update nav.  Callers that have no element of their own (the "View
    // All" button, the user-menu "Settings" button) still get the right
    // nav entry highlighted.
    $$('.nav-item').forEach(link => link.classList.remove('active'));
    if (!clickedLink) {
      clickedLink = document.querySelector('.nav-item[data-section="' + sectionId + '"]');
    }
    if (clickedLink) clickedLink.classList.add('active');

    // Hide all sections
    $$('.section-content').forEach(section => section.classList.add('hidden'));

    // Show target
    target.classList.remove('hidden');
    State.currentSection = sectionId;

    // Update header
    const titles = {
      dashboard: 'Dashboard',
      findings: 'Active Findings',
      darkweb: 'Dark Web Correlation',
      activity: 'User Activity & OSINT',
      history: 'Git History Scan',
      suppression: 'Alert Suppression',
      rotation: 'Credential Rotation',
      audit: 'Audit Log',
      scans: 'Scan History',
      incidents: 'Incident Campaigns',
      sla: 'SLA & On-Call',
      remediation: 'Remediation',
      integrations: 'Integrations',
      rules: 'Detection Rules',
      nhi: 'NHI Governance',
      postincident: 'Post-Incident Reviews',
      evidence: 'Evidence & SBOM',
      coverage: 'Coverage & Blind Spots',
      observability: 'Observability',
      pushprotection: 'Push Protection',
      clients: 'Mobile & Extension',
      devops: 'CI/CD / API / SOC',
      users: 'Monitored Users',
      offboarded: 'Offboarded Users',
      settings: 'Settings',
      compliance: 'Compliance Reports',
      pdfcoverage: 'Feature Cross-Check',
      suppression: 'Alert Suppression',
      rotation: 'Credential Rotation',
      offboarded: 'Offboarded Users',
      pushprotection: 'Push Protection',
      clients: 'Mobile & Extension',
      devops: 'CI/CD / API / SOC',
      nhi: 'NHI Governance',
      postincident: 'Post-Incident Reviews',
      evidence: 'Evidence & SBOM',
      coverage: 'Coverage & Blind Spots',
      observability: 'Observability',
      pdfcoverage: 'Feature Cross-Check',
      suppression: 'Alert Suppression',
      rotation: 'Credential Rotation'
    };

    const title = titles[sectionId] || sectionId.charAt(0).toUpperCase() + sectionId.slice(1);
    $('#pageTitle').textContent = title;

    const subtitles = {
      dashboard: 'Real-time data leakage monitoring overview',
      findings: 'Search, filter, and triage data leakage findings',
      darkweb: 'Approved threat-intel provider matches',
      activity: 'Monitor approved users\' public GitHub activity',
      history: 'Historical git scans and changes',
      suppression: 'Fingerprint dedup, severity gating, rate limits',
      rotation: 'Rotation cases with severity-derived SLA due dates',
      audit: 'System audit trail and analyst actions',
      scans: 'Historical scan runs and results',
      incidents: 'Track coordinated response campaigns',
      sla: 'MTTD/MTTR tracking and on-call escalation',
      remediation: 'Automated remediation workflows',
      integrations: 'Slack, Teams, Email, Jira, ServiceNow, SIEM',
      rules: 'Manage custom regex detection rules',
      nhi: 'Non-Human Identity governance for machine credentials',
      postincident: 'Capture root cause, lessons learned, preventive actions',
      evidence: 'CycloneDX SBOM, provenance manifests, audit ledger',
      coverage: 'Exactly what GitShield can and cannot observe',
      observability: 'Metrics, traces, logs, and AI-powered analysis',
      pushprotection: 'Scan content before publish',
      clients: 'Companion clients for IRM on-the-go',
      devops: 'Deployment and integration control plane',
      users: 'Approved employee accounts under monitoring',
      offboarded: 'Previously monitored users who have been offboarded',
      settings: 'Configure detection, alerting, and system preferences',
      compliance: 'Generate GDPR, SOC2, HIPAA compliance reports',
      pdfcoverage: 'All PDF-mentioned features cross-checked with implementation',
      suppression: 'Fingerprint dedup, severity gating, rate limits',
      rotation: 'Rotation cases with severity-derived SLA due dates',
      pushprotection: 'Scan content before publish',
      clients: 'Companion clients for IRM on-the-go',
      devops: 'Deployment and integration control plane',
      nhi: 'Non-Human Identity governance',
      postincident: 'Capture root cause, lessons learned',
      evidence: 'CycloneDX SBOM, provenance manifests',
      coverage: 'Exactly what GitShield can and cannot observe',
      observability: 'Metrics, traces, logs, AI analysis',
      suppression: 'Fingerprint dedup, severity gating',
      rotation: 'Rotation cases with SLA due dates'
    };

    $('#pageSubtitle').textContent = subtitles[sectionId] || '';

    // Load section data
    loadSectionData(sectionId);

    // Close mobile sidebar
    $('#sidebar').classList.remove('open');
    $('#sidebarOverlay').classList.remove('open');

    // Scroll to top
    $('.content-wrapper').scrollTop = 0;
  }

  function loadSectionData(sectionId) {
    const loaders = {
      dashboard: loadDashboardData,
      findings: loadFindings,
      darkweb: loadDarkWeb,
      activity: loadActivity,
      history: loadHistory,
      suppression: loadSuppression,
      rotation: loadRotation,
      audit: loadAudit,
      scans: loadScans,
      incidents: loadIncidents,
      sla: loadSLA,
      remediation: loadRemediation,
      integrations: loadIntegrations,
      rules: loadRules,
      nhi: loadNHI,
      postincident: loadPostIncident,
      evidence: loadEvidence,
      coverage: loadCoverage,
      observability: loadObservability,
      pushprotection: loadPushProtection,
      clients: loadClients,
      devops: loadDevops,
      users: loadUsers,
      offboarded: loadOffboarded,
      settings: loadSettings,
      compliance: loadCompliance,
      pdfcoverage: loadPdfCoverage,
      suppression: loadSuppression,
      rotation: loadRotation,
      pushprotection: loadPushProtection,
      clients: loadClients,
      devops: loadDevops,
      nhi: loadNHI,
      postincident: loadPostIncident,
      evidence: loadEvidence,
      coverage: loadCoverage,
      observability: loadObservability,
      suppression: loadSuppression,
      rotation: loadRotation,
      pushprotection: loadPushProtection,
      clients: loadClients,
      devops: loadDevops,
      nhi: loadNHI,
      postincident: loadPostIncident,
      evidence: loadEvidence,
      coverage: loadCoverage,
      observability: loadObservability
    };

    if (loaders[sectionId]) {
      loaders[sectionId]();
    }
  }

  // ============================================================================
  // DATA LOADING FUNCTIONS
  // ============================================================================

  async function loadDashboardData() {
    try {
      setLoading('dashboard', true);

      const [stats, findings] = await Promise.all([
        apiGet('/api/stats'),
        apiGet('/api/findings?limit=10&severity=critical,high')
      ]);

      // Update metrics
      updateMetric('metricFindings', stats.total_findings || 0);
      updateMetric('metricCritical', stats.critical_count || 0, { color: 'var(--danger)' });
      updateMetric('metricHigh', stats.high_count || 0, { color: 'var(--high)' });
      updateMetric('metricMedium', stats.medium_count || 0, { color: 'var(--medium)' });
      updateMetric('metricLow', stats.low_count || 0, { color: 'var(--low)' });
      updateMetric('metricDW', stats.dark_web_count || 0, { color: 'var(--info)' });
      updateMetric('metricAvgRisk', stats.avg_risk_score || 0, { color: 'var(--purple)' });

      // Update findings table (dashboard view)
      renderFindingsTable(findings.findings || [], 'dashboardFindingsTable', true);

      // Load charts
      loadVolumeChart();
      loadSeverityChart();
      loadCategoryChart();

      // Check for critical findings
      const criticalCount = stats.critical_count || 0;
      const alertBanner = $('#alertBanner');
      if (criticalCount > 0) {
        alertBanner.style.display = 'flex';
        $('#alertStrong').textContent = `ATTENTION: ${criticalCount} critical finding${criticalCount > 1 ? 's' : ''}`;
        $('#alertSpan').textContent = 'Critical findings require immediate IRM attention.';
      } else {
        alertBanner.style.display = 'none';
      }

    } catch (error) {
      console.error('Failed to load dashboard:', error);
      showError('Failed to load dashboard data');
    } finally {
      setLoading('dashboard', false);
    }
  }

  async function loadFindings() {
    try {
      setLoading('findings', true);

      const params = new URLSearchParams();
      if (State.findingFilters.search) params.set('search', State.findingFilters.search);
      if (State.findingFilters.severity) params.set('severity', State.findingFilters.severity);
      if (State.findingFilters.status) params.set('status', State.findingFilters.status);
      params.set('page', State.findingFilters.page);
      params.set('per_page', State.findingFilters.perPage);

      const data = await apiGet(`/api/findings?${params}`);

      renderFindingsTable(data.findings || data.items || [], 'findingsTable2', false);
      renderPagination(data, 'finding');

    } catch (error) {
      console.error('Failed to load findings:', error);
      showError('Failed to load findings');
    } finally {
      setLoading('findings', false);
    }
  }

  async function loadDarkWeb() {
    try {
      const data = await apiGet('/api/dark-web-alerts');
      renderDarkWebTable(data.items || []);
    } catch (error) {
      console.error('Failed to load dark web:', error);
    }
  }

  async function loadActivity() {
    const container = $('#activityContent');
    container.innerHTML = `
      <article class="card" style="margin-bottom:16px">
        <header class="card-header">
          <h3 class="card-title"><svg class="icon" width="15" height="15" aria-hidden="true"><use href="#i-globe"/></svg> Collect Public GitHub Activity</h3>
        </header>
        <div class="card-body">
          <div class="inline-form">
            <input id="activityUser" class="form-input" placeholder="GitHub username (approved monitored user)" aria-label="GitHub username">
            <button class="btn btn-primary" onclick="collectUserActivity()">
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"></path><polyline points="7 10 12 15 17 10"></polyline><line x1="12" y1="15" x2="12" y2="3"></line></svg>
              Collect Activity
            </button>
          </div>
          <div id="activityCollectResult" class="form-hint"></div>
          <div id="activityProfile" style="margin-top:8px;font-size:11px;color:var(--text-muted)"></div>
        </div>
      </article>
      <article class="card" style="margin-bottom:16px">
        <header class="card-header">
          <h3 class="card-title"><span class="card-icon" aria-hidden="true"><svg class="icon" width="15" height="15" aria-hidden="true"><use href="#i-zap"/></svg></span> Realtime Event Test</h3>
        </header>
        <div class="card-body">
          <div class="inline-form">
            <select id="simEventType" class="form-select" aria-label="Event type">
              <option value="push">Push (edit / upload)</option>
              <option value="delete">Delete branch / tag</option>
              <option value="create">Create branch / tag</option>
              <option value="fork">Fork</option>
              <option value="public">Repo made public</option>
              <option value="repository">Repo renamed / updated</option>
              <option value="member">Member added</option>
              <option value="pull_request">Pull request opened</option>
            </select>
            <input id="simRepo" class="form-input" placeholder="owner/repo" value="bhabex0/GitShield" aria-label="Repository">
            <button class="btn btn-secondary" onclick="simulateGithubEvent()">Simulate Event</button>
          </div>
          <div class="inline-form" style="margin-top:8px">
            <button class="btn btn-primary" onclick="sendTestNotification()">Send Test Notification</button>
            <span style="font-size:10px;color:var(--text-muted)">Uses configured Email / Teams / Slack / Webhook channels</span>
          </div>
          <div id="simEventResult" class="form-hint"></div>
        </div>
      </article>
      <article class="card" style="margin-bottom:16px">
        <header class="card-header">
          <h3 class="card-title"><span class="card-icon" aria-hidden="true"><svg class="icon" width="15" height="15" aria-hidden="true"><use href="#i-search"/></svg></span> Public OSINT Pivots</h3>
        </header>
        <div class="card-body">
          <div class="inline-form">
            <input id="osintUser" class="form-input" placeholder="GitHub username" aria-label="GitHub username">
            <button class="btn btn-secondary" onclick="loadOsintProfile()">
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="11" cy="11" r="8"></circle><line x1="21" y1="21" x2="16.65" y2="16.65"></line></svg>
              Get Public Pivots
            </button>
          </div>
          <div id="osintPivots" class="form-hint"></div>
          <hr style="margin:16px 0; border-color:var(--border)">
          <div class="inline-form" style="margin-top:8px">
            <input id="osintSource" class="form-input" placeholder="Source (e.g. LinkedIn/public web)" aria-label="Source">
            <input id="osintUrl" class="form-input" placeholder="Public profile URL" aria-label="URL">
            <input id="osintName" class="form-input" placeholder="Display name (public)" aria-label="Display name">
          </div>
          <div class="inline-form" style="margin-top:8px">
            <input id="osintLocation" class="form-input" placeholder="Location (public)" aria-label="Location">
            <select id="osintConfidence" class="form-select"><option value="low">Low confidence</option><option value="medium">Medium</option><option value="high">High</option></select>
            <button class="btn btn-primary" onclick="saveOsintLead()">Save Lead</button>
          </div>
          <div id="osintSaveMsg" class="form-hint"></div>
        </div>
      </article>
    `;

    // Load metrics
    try {
      const [metrics, events] = await Promise.all([
        apiGet('/api/activity/analytics?days=30'),
        apiGet('/api/activity/events?limit=50')
      ]);

      updateMetric('actTotal', metrics.total_events || 0);
      updateMetric('actHighRisk', metrics.high_risk_events || 0, { color: 'var(--danger)' });
      updateMetric('actNotified', metrics.notifications_sent || 0, { color: 'var(--success)' });
      updateMetric('actTopType', metrics.top_event_type || '-', { style: 'font-size:14px' });

      renderActivityTable(events.items || events || []);
    } catch (error) {
      console.error('Failed to load activity:', error);
    }
  }

  async function loadHistory() {
    // Similar structure - load history scanner data
    // Implementation would follow similar patterns
  }

  // ---------------------------------------------------------------------------
  // GENERIC PANEL LOADER
  //
  // The panels below are backed by real API endpoints.  This helper calls
  // the endpoint, renders whatever comes back, and - when the deployment
  // does not implement that endpoint - says so plainly instead of leaving
  // an empty box on the screen.
  // ---------------------------------------------------------------------------
  function apiValue(value) {
    if (value === null || value === undefined) return '-';
    if (typeof value === 'boolean') return value ? 'yes' : 'no';
    if (typeof value === 'object') {
      try { return JSON.stringify(value).slice(0, 120); } catch (e) { return '[object]'; }
    }
    return String(value);
  }

  function apiRows(data) {
    if (Array.isArray(data)) return data;
    if (!data || typeof data !== 'object') return null;
    const keys = ['items', 'results', 'rows', 'records', 'data', 'alerts', 'cases',
                  'actions', 'rules', 'users', 'events', 'features'];
    for (const key of keys) {
      if (Array.isArray(data[key])) return data[key];
    }
    return null;
  }

  function renderApiCard(label, endpoint, data) {
    const rows = apiRows(data);
    let body;
    let summary = '';
    if (data && typeof data === 'object' && !Array.isArray(data)) {
      const scalars = Object.keys(data).filter(key => {
        if (rows && key === Object.keys(data).find(k => Array.isArray(data[k]))) return false;
        const value = data[key];
        return value === null || ['string', 'number', 'boolean'].indexOf(typeof value) >= 0;
      });
      if (scalars.length) {
        summary = '<div class="table-container" style="margin-bottom:16px"><table><tbody>' +
          scalars.map(k => '<tr><th style="width:32%">' + escapeHtml(k) + '</th><td>' +
                   escapeHtml(apiValue(data[k])) + '</td></tr>').join('') +
          '</tbody></table></div>';
      }
    }
    if (rows) {
      const columns = [];
      rows.slice(0, 50).forEach(row => {
        if (row && typeof row === 'object' && !Array.isArray(row)) {
          Object.keys(row).forEach(key => {
            if (columns.indexOf(key) < 0 && columns.length < 8) columns.push(key);
          });
        }
      });
      if (!columns.length) {
        body = '<p class="form-hint">The endpoint returned ' + rows.length +
               ' row(s) with no readable fields.</p>';
      } else {
        body = '<div class="table-container"><table><thead><tr>' +
          columns.map(c => '<th>' + escapeHtml(c) + '</th>').join('') +
          '</tr></thead><tbody>' +
          rows.slice(0, 50).map(row => '<tr>' + columns.map(c => {
            const value = row && typeof row === 'object' ? row[c] : row;
            return '<td>' + escapeHtml(apiValue(value)) + '</td>';
          }).join('') + '</tr>').join('') +
          '</tbody></table></div>';
        if (rows.length > 50) {
          body += '<p class="form-hint" style="margin-top:8px">Showing the first 50 of ' +
                  rows.length + ' rows.</p>';
        }
      }
    } else {
      const entries = data && typeof data === 'object' ? Object.keys(data) : [];
      body = '<div class="table-container"><table><tbody>' +
        entries.map(k => '<tr><th style="width:32%">' + escapeHtml(k) + '</th><td>' +
                 escapeHtml(apiValue(data[k])) + '</td></tr>').join('') +
        '</tbody></table></div>';
    }
    return '<article class="card"><header class="card-header"><h3 class="card-title">' +
      escapeHtml(label) + '</h3></header><div class="card-body">' + summary + body +
      '</div></article>';
  }

  function renderUnavailable(label, endpoint, detail) {
    return '<article class="card"><div class="card-body"><div class="empty-state">' +
      '<span class="empty-icon" aria-hidden="true">!</span>' +
      '<p class="empty-title">' + escapeHtml(label) + ' is not available in this deployment</p>' +
      '<p class="empty-subtitle">This build\'s API does not implement ' + escapeHtml(endpoint) +
      (detail ? ' (' + escapeHtml(detail) + ')' : '') + '.</p>' +
      '</div></div></article>';
  }

  async function loadApiPanel(containerId, endpoint, label) {
    const target = document.getElementById(containerId);
    if (!target) return;
    target.innerHTML = '<article class="card"><div class="card-body"><p class="form-hint">Loading ' +
      escapeHtml(label) + '...</p></div></article>';
    try {
      const data = await apiGet(endpoint);
      target.innerHTML = renderApiCard(label, endpoint, data);
    } catch (error) {
      console.error('Failed to load ' + label + ':', error);
      const message = (error && error.message) ? String(error.message) : 'request failed';
      const unavailable = message.indexOf('404') >= 0 || message.indexOf('Not Found') >= 0;
      target.innerHTML = renderUnavailable(label, endpoint, unavailable ? '' : message.slice(0, 120));
    }
  }

  async function loadPdfCoverage() {
    await loadApiPanel('pdfcoverageContent', '/api/features', 'Feature cross-check');
  }

  async function loadCompliance() {
    await loadApiPanel('complianceResult', '/api/compliance/report', 'Compliance report');
  }

  async function exportEvidencePackage() {
    try {
      const pkg = await apiGet('/api/export/evidence-package');
      downloadJson(pkg, 'gitshield-evidence-package.json');
      showToast('Evidence package downloaded (JSON)', 'success');
    } catch (error) {
      console.error('Failed to export evidence package:', error);
      showToast((error && error.message) || 'Evidence export failed', 'error',
                'Evidence export failed');
    }
  }

  async function loadUsers() {
    const tbody = document.getElementById('usersTable');
    if (!tbody) return;
    tbody.innerHTML = '<tr><td colspan="7" class="empty-state">' +
      '<span class="empty-icon" aria-hidden="true">&#128101;</span>' +
      '<p class="empty-title">Loading monitored users...</p></td></tr>';
    try {
      const data = await apiGet('/api/monitored-users');
      const rows = apiRows(data) || [];
      if (!rows.length) {
        tbody.innerHTML = '<tr><td colspan="7" class="empty-state">' +
          '<span class="empty-icon" aria-hidden="true">&#128101;</span>' +
          '<p class="empty-title">No monitored users</p>' +
          '<p class="empty-subtitle">Add approved GitHub accounts to start monitoring</p>' +
          '</td></tr>';
        return;
      }
      tbody.innerHTML = rows.map(function (user) {
        const status = String(user.status || 'active').toLowerCase();
        const badgeClass = status === 'active' ? 'badge-low'
                         : (status === 'offboarded' || status === 'inactive' ? 'badge-false' : 'badge-info');
        return '<tr>' +
          '<td>' + escapeHtml(user.company_user_id || '-') + '</td>' +
          '<td><strong>' + escapeHtml(user.github_username || '-') + '</strong></td>' +
          '<td>' + escapeHtml(user.email || '-') + '</td>' +
          '<td>' + escapeHtml(user.department || '-') + '</td>' +
          '<td><span class="badge ' + badgeClass + '">' + escapeHtml(status) + '</span></td>' +
          '<td>' + escapeHtml(user.finding_count || 0) + '</td>' +
          '<td><button class="btn btn-secondary btn-sm" onclick="offboardUser(' +
            Number(user.id) + ', \'offboard\')">Offboard</button></td>' +
          '</tr>';
      }).join('');
    } catch (error) {
      console.error('Failed to load monitored users:', error);
      tbody.innerHTML = '<tr><td colspan="7" class="empty-state">' +
        '<span class="empty-icon" aria-hidden="true">!</span>' +
        '<p class="empty-title">Could not load monitored users</p>' +
        '<p class="empty-subtitle">' +
        escapeHtml((error && error.message) || 'request failed') + '</p></td></tr>';
    }
  }

  async function offboardUser(userId, action) {
    if (!window.confirm('Offboard this monitored user? They leave the active scan scope.')) return;
    try {
      const result = await apiPost('/api/users/' + Number(userId) + '/offboard',
                                    { action: action || 'offboard' });
      showToast('User ' + (result.github_username || userId) + ' status: ' +
                (result.status || action), 'success');
      loadUsers();
      loadOffboarded();
    } catch (error) {
      console.error('Failed to offboard user:', error);
      showToast((error && error.message) || 'User update failed', 'error', 'User update failed');
    }
  }

  async function loadOffboarded() {
    await loadApiPanel('offboardedContent', '/api/users/offboarded', 'Offboarded users');
  }

  async function loadSuppression() {
    await loadApiPanel('suppressionContent', '/api/alert-suppression/stats', 'Alert suppression');
  }

  async function loadRotation() {
    await loadApiPanel('rotationContent', '/api/rotation/stats', 'Credential rotation');
  }

  async function loadAudit() {
    try {
      const data = await apiGet('/api/audit?limit=100');
      renderAuditTable(data.items || data || []);
    } catch (error) {
      console.error('Failed to load audit:', error);
    }
  }

  async function loadScans() {
    try {
      const data = await apiGet('/api/scans');
      renderScansTable(data.items || data || []);
    } catch (error) {
      console.error('Failed to load scans:', error);
    }
  }

  async function loadIncidents() {
    await loadApiPanel('incidentsContent', '/api/incidents', 'Incident campaigns');
  }

  async function loadSLA() {
    await loadApiPanel('slaContent', '/api/sla/report', 'SLA and on-call');
  }

  async function loadRemediation() {
    await loadApiPanel('remediationContent', '/api/remediation/actions', 'Remediation');
  }

  async function loadIntegrations() {
    await loadApiPanel('integrationsContent', '/api/integrations/status', 'Integrations');
  }

  async function loadRules() {
    await loadApiPanel('rulesContent', '/api/detection/rules', 'Detection rules');
  }

  async function loadNHI() {
    await loadApiPanel('nhiContent', '/api/nhi/summary', 'NHI governance');
  }

  async function loadPostIncident() {
    await loadApiPanel('postincidentContent', '/api/post-incident-reviews', 'Post-incident reviews');
  }

  async function loadEvidence() {
    await loadApiPanel('evidenceContent', '/api/evidence/summary', 'Evidence and SBOM');
  }

  async function loadCoverage() {
    await loadApiPanel('coverageContent', '/api/coverage/report', 'Coverage and blind spots');
  }

  async function loadObservability() {
    await loadApiPanel('observabilityContent', '/api/health/detailed', 'Observability');
  }

  async function loadClients() {
    await loadApiPanel('clientsContent', '/api/mobile/status', 'Mobile and extension clients');
  }

  async function loadDevops() {
    await loadApiPanel('devopsContent', '/api/devops/status', 'CI/CD, API and SOC');
  }






  async function loadPushProtection() {
    // Load push protection
  }










  // ============================================================================
  // RENDERING HELPERS
  // ============================================================================

  function updateMetric(id, value, options = {}) {
    const el = $(`#${id}`);
    if (!el) return;

    if (typeof value === 'number') {
      el.textContent = value.toLocaleString();
    } else {
      el.textContent = value;
    }

    if (options.color) {
      el.style.color = options.color;
    }
    if (options.style) {
      Object.assign(el.style, options.style);
    }
  }

  function renderFindingsTable(findings, tableId, isDashboard = false) {
    const tbody = $(`#${tableId}`);
    if (!tbody) return;

    if (!findings || findings.length === 0) {
      tbody.innerHTML = `
        <tr>
          <td colspan="${isDashboard ? 8 : 10}" class="empty-state">
            <svg class="icon" width="28" height="28" aria-hidden="true"><use href="#i-search"/></svg>
            <p class="empty-title">No findings found</p>
            <p class="empty-subtitle">${State.currentSection === 'dashboard' ? 'Run a scan to detect data leakage' : 'Adjust your filters or run a scan'}</p>
          </td>
        </tr>
      `;
      return;
    }

    tbody.innerHTML = findings.map(f => `
      <tr class="clickable" onclick="openFindingDetail(${f.id})" style="cursor: pointer;">
        <td><span class="badge badge-${f.severity} badge-sm">${escapeHtml(f.severity)}</span></td>
        <td>${f.risk_score || 0}</td>
        <td>${escapeHtml(f.company_user_id || '-')}</td>
        <td>${escapeHtml(f.github_username || '-')}</td>
        <td>${escapeHtml(f.repo_full_name || '-')}</td>
        <td><code class="hash-cell">${escapeHtml(f.file_path || '-')}</code></td>
        <td>${escapeHtml(f.rule_name || f.rule_id || '-')}</td>
        <td><span class="badge badge-${f.status} badge-sm">${escapeHtml(f.status)}</span></td>
        <td>${formatRelativeTime(f.first_seen_at)}</td>
        ${!isDashboard ? `<td><button class="btn btn-ghost btn-sm" onclick="event.stopPropagation(); openFindingDetail(${f.id})" aria-label="View details"><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"></circle><line x1="12" y1="8" x2="12" y2="16"></line><line x1="8" y1="12" x2="16" y2="12"></line></svg></button></td>` : ''}
      </tr>
    `).join('');
  }

  function renderPagination(data, prefix) {
    const page = data.page || 1;
    const total = data.total || 0;
    const perPage = data.per_page || 50;
    const totalPages = Math.ceil(total / perPage);

    $(`#${prefix}PageInfo`).textContent = `Page ${page} of ${totalPages || 1}`;
    $(`#${prefix}ResultCount`).textContent = `${total} results`;

    // The pagination block has no id of its own; it is the <div class="pagination">
    // that holds the page-info element for this prefix.
    const info = $(`#${prefix}PageInfo`);
    const container = info ? info.closest('.pagination') : null;
    const prevBtn = container ? container.querySelector('.pagination-btn') : null;
    const nextBtn = container ? container.querySelectorAll('.pagination-btn')[1] : null;

    if (prevBtn) prevBtn.disabled = page <= 1;
    if (nextBtn) nextBtn.disabled = page >= totalPages;
  }

  function changeFindingPage(delta) {
    State.findingFilters.page = Math.max(1, State.findingFilters.page + delta);
    loadFindings();
  }

  function applyFindingFilters() {
    State.findingFilters.search = $('#findingSearch').value.toLowerCase();
    State.findingFilters.severity = $('#severityFilter').value;
    State.findingFilters.status = $('#statusFilter').value;
    State.findingFilters.page = 1;
    loadFindings();
  }

  function openFindingDetail(id) {
    // Open detail modal with finding details
    apiGet(`/api/findings/${id}`).then(f => {
      const riskColors = { critical: 'var(--danger)', high: 'var(--warning)', medium: 'var(--warning)', low: 'var(--success)' };
      const riskColor = riskColors[f.severity] || 'var(--text-muted)';

      openDetailModal(
        `Finding: ${escapeHtml(f.rule_name || f.rule_id)}`,
        `
          <div class="detail-row"><span class="detail-label">Severity</span><span class="detail-value"><span class="badge badge-${f.severity}">${escapeHtml(f.severity)}</span></span></div>
          <div class="detail-row"><span class="detail-label">Risk Score</span><span class="detail-value" style="color:${riskColor};font-weight:700">${f.risk_score || 0}</span></div>
          <div class="detail-row"><span class="detail-label">Category</span><span class="detail-value">${escapeHtml(f.category)}</span></div>
          <div class="detail-row"><span class="detail-label">Company User</span><span class="detail-value">${escapeHtml(f.company_user_id)}</span></div>
          <div class="detail-row"><span class="detail-label">GitHub User</span><span class="detail-value">${escapeHtml(f.github_username)}</span></div>
          <div class="detail-row"><span class="detail-label">Repository</span><span class="detail-value">${escapeHtml(f.repo_full_name)}</span></div>
          <div class="detail-row"><span class="detail-label">File</span><span class="detail-value"><code>${escapeHtml(f.file_path)}</code></span></div>
          <div class="detail-row"><span class="detail-label">Rule</span><span class="detail-value">${escapeHtml(f.rule_name)}</span></div>
          <div class="detail-row"><span class="detail-label">Status</span><span class="detail-value"><span class="badge badge-${f.status}">${escapeHtml(f.status)}</span></span></div>
          <div class="detail-row"><span class="detail-label">First Seen</span><span class="detail-value">${formatDate(f.first_seen_at)}</span></div>
          <div class="detail-row"><span class="detail-label">Last Seen</span><span class="detail-value">${formatDate(f.last_seen_at)}</span></div>
          <div class="detail-row"><span class="detail-label">Commit SHA</span><span class="detail-value"><code>${escapeHtml(f.commit_sha)}</code></span></div>
          <div class="detail-row"><span class="detail-label">File Hash</span><span class="detail-value"><code class="hash-cell">${escapeHtml(f.file_hash_sha256)}</code></span></div>
          <div class="detail-row"><span class="detail-label">Evidence (Redacted)</span><span class="detail-value"><code>${escapeHtml(f.evidence_redacted)}</code></span></div>
          <div class="detail-row"><span class="detail-label">Match Count</span><span class="detail-value">${f.match_count}</span></div>
        `,
        `
          <button class="btn btn-secondary" onclick="closeDetailModal()">Close</button>
          <button class="btn btn-primary" onclick="triageFinding(${f.id}, 'triaged'); closeDetailModal()">
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="20 6 9 17 4 12"></polyline></svg>
            Mark Triaged
          </button>
        `
      );
    });
  }

  function triageFinding(id, status) {
    apiPost(`/api/findings/${id}/triage`, { status })
      .then(() => {
        showSuccess(`Finding marked as ${status}`);
        loadFindings();
        if (State.currentSection === 'dashboard') loadDashboardData();
      })
      .catch(err => showError('Failed to triage finding'));
  }

  function renderDarkWebTable(data) {
    const tbody = $('#dwTable');
    if (!tbody) return;

    if (!data || data.length === 0) {
      tbody.innerHTML = `
        <tr>
          <td colspan="6" class="empty-state">
            <span class="empty-icon"><svg class="icon" width="15" height="15" aria-hidden="true"><use href="#i-eye-off"/></svg></span>
            <p class="empty-title">No dark web correlations</p>
            <p class="empty-subtitle">Import threat intelligence to enable correlation</p>
          </td>
        </tr>
      `;
      return;
    }

    tbody.innerHTML = data.map(d => `
      <tr>
        <td>${escapeHtml(d.provider)}</td>
        <td><code>${escapeHtml(d.provider_alert_id)}</code></td>
        <td>${escapeHtml(d.indicator_type)}</td>
        <td>${escapeHtml(d.indicator_value_redacted)}</td>
        <td><span class="badge badge-${d.confidence}">${escapeHtml(d.confidence)}</span></td>
        <td>
          ${d.status === 'correlated'
            ? '<span class="badge badge-success badge-sm">Correlated</span>'
            : '<button class="btn btn-ghost btn-sm" onclick="correlateDarkWeb(' + d.id + ')">Correlate</button>'
          }
        </td>
      </tr>
    `).join('');
  }

  function renderAuditTable(data) {
    const tbody = $('#auditTable');
    if (!tbody) return;

    if (!data || data.length === 0) {
      tbody.innerHTML = '<tr><td colspan="6" class="empty-state"><svg class="icon" width="28" height="28" aria-hidden="true"><use href="#i-scroll-text"/></svg><p class="empty-title">No audit events</p></td></tr>';
      return;
    }

    tbody.innerHTML = data.map(d => `
      <tr>
        <td>${formatDate(d.event_time)}</td>
        <td>${escapeHtml(d.actor)}</td>
        <td><span class="badge badge-info badge-sm">${escapeHtml(d.event_type)}</span></td>
        <td>${escapeHtml(d.entity_type || '-')}</td>
        <td>${escapeHtml(d.entity_id || '-')}</td>
        <td><code style="font-size:10px">${escapeHtml(JSON.stringify(d.details_json || {}))}</code></td>
      </tr>
    `).join('');
  }

  function renderScansTable(data) {
    const tbody = $('#scansTable');
    if (!tbody) return;

    if (!data || data.length === 0) {
      tbody.innerHTML = '<tr><td colspan="7" class="empty-state"><svg class="icon" width="28" height="28" aria-hidden="true"><use href="#i-search"/></svg><p class="empty-title">No scan history</p><p class="empty-subtitle">Run your first scan to see history</p></td></tr>';
      return;
    }

    tbody.innerHTML = data.map(s => `
      <tr>
        <td><code>${escapeHtml(s.scan_uuid?.slice(0, 8))}</code></td>
        <td>${formatDate(s.started_at)}</td>
        <td><span class="badge badge-${s.status}">${escapeHtml(s.status)}</span></td>
        <td>${s.total_users || 0}</td>
        <td>${s.total_repos || 0}</td>
        <td>${s.total_files || 0}</td>
        <td>${s.total_findings || 0}</td>
      </tr>
    `).join('');
  }

  function renderActivityTable(events) {
    const tbody = $('#activityTable');
    if (!tbody) return;

    if (!events || events.length === 0) {
      tbody.innerHTML = '<tr><td colspan="7" class="empty-state"><svg class="icon" width="28" height="28" aria-hidden="true"><use href="#i-activity"/></svg><p class="empty-title">No activity events</p></td></tr>';
      return;
    }

    tbody.innerHTML = events.map(e => `
      <tr>
        <td>${formatRelativeTime(e.timestamp)}</td>
        <td>${escapeHtml(e.github_username)}</td>
        <td><span class="badge badge-${e.risk_level || 'info'} badge-sm">${escapeHtml(e.event_type)}</span></td>
        <td><span class="badge badge-${e.risk_level || 'info'} badge-sm">${escapeHtml(e.risk_level || 'low')}</span></td>
        <td>${escapeHtml(e.repo_name || '-')}</td>
        <td>${truncate(e.message || '')}</td>
        <td><span class="badge ${e.notified ? 'badge-success' : 'badge-info'} badge-sm">${e.notified ? 'Sent' : 'Pending'}</span></td>
      </tr>
    `).join('');
  }

  // ============================================================================
  // CHARTS
  // ============================================================================

  let volumeChart = null;
  let severityChart = null;
  let categoryChart = null;

  function loadVolumeChart() {
    const ctx = document.getElementById('chartVolume');
    if (!ctx) return;

    // Destroy existing
    if (volumeChart) volumeChart.destroy();

    // Mock data - in real app would come from API
    const labels = Array.from({ length: 24 }, (_, i) => {
      const h = new Date();
      h.setHours(h.getHours() - 23 + i);
      return h.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
    });

    const data = labels.map(() => Math.floor(Math.random() * 50) + 10);

    volumeChart = new Chart(ctx, {
      type: 'line',
      data: {
        labels,
        datasets: [{
          label: 'Events',
          data,
          borderColor: 'var(--accent)',
          backgroundColor: 'rgba(34, 211, 238, 0.1)',
          borderWidth: 2,
          fill: true,
          tension: 0.4,
          pointRadius: 0,
          pointHoverRadius: 4
        }]
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: {
          legend: { display: false },
          tooltip: {
            backgroundColor: 'var(--bg-card)',
            titleColor: 'var(--text-main)',
            bodyColor: 'var(--text-secondary)',
            borderColor: 'var(--border)',
            borderWidth: 1,
            padding: 12,
            displayColors: false
          }
        },
        scales: {
          x: {
            grid: { color: 'rgba(255,255,255,0.03)' },
            ticks: { color: 'var(--text-muted)', font: { size: 10 } }
          },
          y: {
            grid: { color: 'rgba(255,255,255,0.03)' },
            ticks: { color: 'var(--text-muted)', font: { size: 10 } },
            beginAtZero: true
          }
        },
        interaction: {
          intersect: false,
          mode: 'index'
        },
        animation: {
          duration: 750,
          easing: 'easeOutQuart'
        }
      }
    });
  }

  function loadSeverityChart() {
    const ctx = document.getElementById('chartSevRing');
    if (!ctx) return;

    if (severityChart) severityChart.destroy();

    // Mock data
    const data = {
      labels: ['Critical', 'High', 'Medium', 'Low'],
      datasets: [{
        data: [5, 15, 45, 35],
        backgroundColor: [
          'rgba(255, 68, 68, 0.8)',
          'rgba(255, 170, 0, 0.8)',
          'rgba(255, 170, 0, 0.6)',
          'rgba(0, 255, 136, 0.8)'
        ],
        borderWidth: 0
      }]
    };

    severityChart = new Chart(ctx, {
      type: 'doughnut',
      data,
      options: {
        responsive: true,
        maintainAspectRatio: true,
        cutout: '68%',
        plugins: {
          legend: { display: false },
          tooltip: {
            backgroundColor: 'var(--bg-card)',
            titleColor: 'var(--text-main)',
            bodyColor: 'var(--text-secondary)',
            borderColor: 'var(--border)',
            borderWidth: 1,
            padding: 12
          }
        }
      }
    });

    // Update center value
    const total = 100;
    $('#chartSevValue').textContent = total;

    // Legend
    const legend = $('#chartSevLegend');
    if (legend) {
      const colors = ['var(--danger)', 'var(--warning)', 'var(--warning)', 'var(--success)'];
      const labels = ['Critical', 'High', 'Medium', 'Low'];
      const values = [5, 15, 45, 35];
      legend.innerHTML = labels.map((label, i) => `
        <div class="legend-item">
          <span class="legend-dot" style="background:${colors[i]}"></span>
          <span>${label}: ${values[i]}%</span>
        </div>
      `).join('');
    }
  }

  function loadCategoryChart() {
    const ctx = document.getElementById('chartCatRing');
    if (!ctx) return;

    if (categoryChart) categoryChart.destroy();

    const data = {
      labels: ['Secret', 'PII', 'Company Confidential', 'Customer Data', 'Potential Secret'],
      datasets: [{
        data: [40, 15, 20, 10, 15],
        backgroundColor: [
          'rgba(255, 68, 68, 0.8)',
          'rgba(255, 170, 0, 0.8)',
          'rgba(99, 102, 241, 0.8)',
          'rgba(0, 153, 255, 0.8)',
          'rgba(255, 170, 0, 0.6)'
        ],
        borderWidth: 0
      }]
    };

    categoryChart = new Chart(ctx, {
      type: 'doughnut',
      data,
      options: {
        responsive: true,
        maintainAspectRatio: true,
        cutout: '68%',
        plugins: {
          legend: { display: false },
          tooltip: {
            backgroundColor: 'var(--bg-card)',
            titleColor: 'var(--text-main)',
            bodyColor: 'var(--text-secondary)',
            borderColor: 'var(--border)',
            borderWidth: 1,
            padding: 12
          }
        }
      }
    });

    $('#chartCatValue').textContent = '90';
    const legend = $('#chartCatLegend');
    if (legend) {
      const colors = ['var(--danger)', 'var(--warning)', 'var(--purple)', 'var(--info)', 'var(--warning)'];
      const labels = ['Secret', 'PII', 'Company Conf.', 'Customer Data', 'Potential Secret'];
      const values = [40, 15, 20, 10, 15];
      legend.innerHTML = labels.map((label, i) => `
        <div class="legend-item">
          <span class="legend-dot" style="background:${colors[i]}"></span>
          <span>${label}: ${values[i]}%</span>
        </div>
      `).join('');
    }
  }

  function setChartRange(btn, range) {
    // Update active button
    btn.parentElement.querySelectorAll('.btn').forEach(b => b.classList.remove('active'));
    btn.classList.add('active');

    // In real app, would reload chart data for the range
    loadVolumeChart();
  }

  // ============================================================================
  // SETTINGS
  // ============================================================================

  function loadSettings() {
    // Load settings from localStorage
    const settings = JSON.parse(localStorage.getItem('gitshield-settings') || '{}');

    $('#setEntropy').checked = settings.enable_entropy !== false;
    $('#setEntropyThreshold').value = settings.entropy_threshold || 3.5;
    $('#setMLDetection').checked = settings.enable_ml_detection !== false;
    $('#setMLConfidence').value = settings.ml_min_confidence || 0.7;
    $('#setVerifyCreds').checked = settings.verify_credentials === true;
    $('#setExternalScanners').checked = settings.enable_external_scanners === true;
    $('#setEmailAlerts').checked = settings.email_enabled !== false;
    $('#setSlackAlerts').checked = settings.slack_enabled === true;
    $('#setTeamsAlerts').checked = settings.teams_enabled === true;
    $('#setWebhookAlerts').checked = settings.webhook_enabled === true;
    $('#setMinSeverity').value = settings.min_severity || 'low';
  }

  function saveSettings() {
    const settings = {
      enable_entropy: $('#setEntropy').checked,
      entropy_threshold: parseFloat($('#setEntropyThreshold').value) || 3.5,
      enable_ml_detection: $('#setMLDetection').checked,
      ml_min_confidence: parseFloat($('#setMLConfidence').value) || 0.7,
      verify_credentials: $('#setVerifyCreds').checked,
      enable_external_scanners: $('#setExternalScanners').checked,
      email_enabled: $('#setEmailAlerts').checked,
      slack_enabled: $('#setSlackAlerts').checked,
      teams_enabled: $('#setTeamsAlerts').checked,
      webhook_enabled: $('#setWebhookAlerts').checked,
      min_severity: $('#setMinSeverity').value
    };

    localStorage.setItem('gitshield-settings', JSON.stringify(settings));
    showSuccess('Settings saved');
  }

  // ============================================================================
  // EXPORTS
  // ============================================================================

  async function exportFindingsCsv() {
    try {
      const data = await apiGet('/api/export/csv');
      downloadBlob(data, 'findings.csv', 'text/csv');
      showSuccess('CSV exported');
    } catch (error) {
      showError('Failed to export CSV');
    }
  }

  async function exportFindingsSarif() {
    try {
      const repo = prompt('Repository name for SARIF:', 'owner/repo');
      if (!repo) return;

      const data = await apiGet(`/api/export/sarif?repo=${encodeURIComponent(repo)}`);
      downloadBlob(data, 'findings.sarif', 'application/sarif+json');
      showSuccess('SARIF exported');
    } catch (error) {
      showError('Failed to export SARIF');
    }
  }

  function downloadBlob(data, filename, type) {
    const blob = typeof data === 'string' ? new Blob([data], { type }) : data;
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
  }

  // ============================================================================
  // ACTIONS
  // ============================================================================

  async function triggerScan() {
    try {
      showInfo('Starting scan...', 'Scan Initiated');
      const result = await apiPost('/api/scan/trigger', {});
      showSuccess('Scan started', 'Scan Started');
      // Poll for completion or just refresh
      setTimeout(() => loadDashboardData(), 5000);
    } catch (error) {
      showError('Failed to start scan');
    }
  }

  async function collectUserActivity() {
    const username = $('#activityUser').value.trim();
    if (!username) {
      showWarning('Enter a GitHub username');
      return;
    }

    try {
      const result = await apiPost('/api/activity/collect', { github_username: username });
      $('#activityCollectResult').textContent = `Collected ${result.events_collected} events for ${username}`;
      showSuccess(`Collected ${result.events_collected} events`);
      loadActivity();
    } catch (error) {
      showError('Failed to collect activity');
    }
  }

  async function verifyGithubHandle() {
    const username = $('#monitorGithub').value.trim();
    if (!username) {
      showWarning('Enter a GitHub username');
      return;
    }

    try {
      const result = await apiGet(`/api/github/profile/${username}`);
      if (result.exists) {
        $('#githubProfilePreview').innerHTML = `
          <div class="alert-banner" style="background:var(--success-subtle); border-color:var(--success-glow);">
            <div class="alert-icon" style="background:var(--success);">✓</div>
            <div class="alert-text"><strong>Verified:</strong> <span>@${escapeHtml(result.profile.login)} - ${escapeHtml(result.profile.name || 'No name')} - ${escapeHtml(result.profile.public_repos)} public repos</span></div>
          </div>
        `;
        showSuccess('GitHub handle verified');
      } else {
        $('#githubProfilePreview').innerHTML = `
          <div class="alert-banner" style="background:var(--warning-subtle); border-color:var(--warning-glow);">
            <div class="alert-icon" style="background:var(--warning);">!</div>
            <div class="alert-text"><strong>Not Found:</strong> <span>GitHub user "${escapeHtml(username)}" does not exist</span></div>
          </div>
        `;
        showWarning('GitHub user not found');
      }
    } catch (error) {
      showError('Failed to verify GitHub handle');
    }
  }

  async function addMonitoredUser() {
    const user = {
      github_username: $('#monitorGithub').value.trim().toLowerCase(),
      company_user_id: $('#monitorCompanyId').value.trim(),
      email: $('#monitorEmail').value.trim() || null,
      department: $('#monitorDept').value.trim() || null,
      approved_by: $('#monitorApprovedBy').value.trim() || 'admin',
      approved_at: new Date().toISOString().split('T')[0],
      status: 'active'
    };

    if (!user.github_username || !user.company_user_id) {
      showWarning('GitHub username and Company User ID are required');
      return;
    }

    try {
      await apiPost('/api/monitored-users', user);
      showSuccess('User added and approved');
      $('#monitorGithub').value = '';
      $('#monitorCompanyId').value = '';
      $('#monitorEmail').value = '';
      $('#monitorDept').value = '';
      $('#monitorApprovedBy').value = '';
      $('#githubProfilePreview').innerHTML = '';
      loadUsers();
    } catch (error) {
      showError('Failed to add user');
    }
  }

  async function importMonitoredUsersCsv() {
    const csv = $('#monitorCsvInput').value.trim();
    if (!csv) {
      showWarning('Paste CSV data');
      return;
    }

    try {
      const result = await apiPost('/api/monitored-users/import-csv', { csv_text: csv });
      $('#csvImportResult').textContent = `Imported: ${result.imported}, Errors: ${result.errors.length}`;
      showSuccess(`Imported ${result.imported} users`);
      loadUsers();
    } catch (error) {
      showError('Failed to import CSV');
    }
  }

  async function importDarkWebIndicators() {
    const content = $('#darkWebImportContent').value.trim();
    const type = $('#darkWebSourceType').value;

    if (!content) {
      showWarning('Paste threat intelligence content');
      return;
    }

    try {
      let result;
      if (type === 'misp') {
        result = await apiPost('/api/dark-web/import', {
          source_type: 'misp',
          misp_json: JSON.parse(content)
        });
      } else if (type === 'csv') {
        result = await apiPost('/api/dark-web/import', {
          source_type: 'csv',
          content
        });
      } else {
        result = await apiPost('/api/dark-web/import', {
          source_type: 'stix',
          content
        });
      }

      $('#darkWebImportResult').innerHTML = `<span class="badge badge-success">Imported ${result.imported} indicators</span>`;
      showSuccess(`Imported ${result.imported} indicators, matched ${result.matched_findings} findings`);
      loadDarkWeb();
    } catch (error) {
      showError('Failed to import: ' + error.message);
    }
  }

  async function correlateDarkWeb(alertId) {
    try {
      await apiPost('/api/dark-web/correlate', { alert_id: alertId });
      showSuccess('Correlation created');
      loadDarkWeb();
    } catch (error) {
      showError('Failed to correlate');
    }
  }

  async function generateComplianceReport() {
    const framework = $('#complianceFramework').value;
    const start = $('#complianceStart').value;
    const end = $('#complianceEnd').value;

    if (!start || !end) {
      showWarning('Select date range');
      return;
    }

    try {
      const result = await apiPost('/api/compliance-report', {
        framework,
        period_start: start,
        period_end: end
      });

      $('#complianceResult').innerHTML = `
        <article class="card">
          <header class="card-header"><h3 class="card-title">Generated Report</h3></header>
          <div class="card-body">
            <pre style="max-height:400px;overflow:auto">${escapeHtml(JSON.stringify(result, null, 2))}</pre>
            <div class="card-footer">
              <button class="btn btn-primary" onclick="downloadJson('${JSON.stringify(result).replace(/'/g, "\\'")}', '${framework}_report.json')">Download JSON</button>
            </div>
          </div>
        </article>
      `;
      showSuccess(`${framework.toUpperCase()} report generated`);
    } catch (error) {
      showError('Failed to generate report');
    }
  }

  function downloadJson(data, filename) {
    const blob = new Blob([typeof data === 'string' ? data : JSON.stringify(data, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
  }

  async function runPushProtectionScan() {
    const filePath = $('#pushFilePath').value.trim();
    const content = $('#pushContent').value;

    if (!content) {
      showWarning('Paste content to scan');
      return;
    }

    try {
      const result = await apiPost('/api/push-protection/scan', {
        file_path: filePath,
        content
      });

      $('#pushResult').innerHTML = `
        <span class="badge badge-${result.blocked ? 'danger' : 'success'} badge-lg">
          ${result.blocked ? 'BLOCKED' : 'ALLOWED'}
        </span>
        ${result.findings > 0 ? ` | ${result.findings} finding(s) detected` : ''}
      `;

      $('#pushFindings').textContent = JSON.stringify(result.details || result, null, 2);
      $('#pushFindings').classList.remove('empty-state');

      if (result.blocked) {
        showError('Push blocked - secrets detected');
      } else {
        showSuccess('Scan passed - no blocking secrets');
      }
    } catch (error) {
      showError('Scan failed');
    }
  }

  async function verifyCredentials() {
    try {
      const result = await apiPost('/api/verify-credentials', {});
      showSuccess(`Verified ${result.verified_count} credentials, ${result.live_count} live`);
      loadFindings();
    } catch (error) {
      showError('Verification failed');
    }
  }

  async function simulateGithubEvent() {
    const type = $('#simEventType').value;
    const repo = $('#simRepo').value.trim();

    try {
      const result = await apiPost('/api/simulate-github-event', { event_type: type, repo });
      $('#simEventResult').innerHTML = `<span class="badge badge-success">Simulated ${type} event for ${repo}</span>`;
      showSuccess('Event simulated');
      loadActivity();
    } catch (error) {
      showError('Simulation failed');
    }
  }

  async function sendTestNotification() {
    try {
      await apiPost('/api/integrations/test', { channel: 'all' });
      showSuccess('Test notification sent');
    } catch (error) {
      showError('Failed to send test notification');
    }
  }

  async function loadOsintProfile() {
    const username = $('#osintUser').value.trim();
    if (!username) {
      showWarning('Enter a GitHub username');
      return;
    }

    try {
      const result = await apiGet(`/api/osint/profile/${username}`);
      $('#osintPivots').innerHTML = `
        <strong>Public pivots for @${escapeHtml(username)}:</strong>
        <ul style="margin:8px 0 0 16px; font-size:11px; color:var(--text-secondary);">
          ${result.pivots?.map(p => `<li>${escapeHtml(p)}</li>`).join('') || '<li>No public pivots found</li>'}
        </ul>
      `;
    } catch (error) {
      showError('Failed to load OSINT profile');
    }
  }

  async function saveOsintLead() {
    const lead = {
      source: $('#osintSource').value.trim(),
      url: $('#osintUrl').value.trim(),
      name: $('#osintName').value.trim(),
      location: $('#osintLocation').value.trim(),
      confidence: $('#osintConfidence').value
    };

    if (!lead.source || !lead.url || !lead.name) {
      showWarning('Source, URL, and name are required');
      return;
    }

    try {
      await apiPost('/api/osint/leads', lead);
      $('#osintSaveMsg').innerHTML = '<span class="badge badge-success badge-sm">Lead saved</span>';
      showSuccess('OSINT lead saved');
      // Clear form
      ['osintSource', 'osintUrl', 'osintName', 'osintLocation'].forEach(id => $('#' + id).value = '');
    } catch (error) {
      showError('Failed to save lead');
    }
  }

  // ============================================================================
  // LOGOUT
  // ============================================================================

  window.logout = () => {
    State.token = null;
    sessionStorage.removeItem('gitshield-token');
    localStorage.setItem('gitshield-demo', 'true');
    $('#app').classList.add('hidden');
    $('#authScreen').classList.remove('hidden');
    $('#tokenInput').value = '';
    showInfo('Signed out');
  };

  // ============================================================================
  // LOADING STATE
  // ============================================================================

  function setLoading(key, isLoading) {
    const section = document.getElementById('section-' + key);
    if (!section) return;
    section.setAttribute('aria-busy', isLoading ? 'true' : 'false');
    const indicator = document.getElementById('loading-' + key);
    if (isLoading) {
      if (indicator) return;
      const node = document.createElement('div');
      node.id = 'loading-' + key;
      node.className = 'form-hint';
      node.setAttribute('role', 'status');
      node.textContent = 'Loading...';
      section.appendChild(node);
    } else if (indicator) {
      indicator.remove();
    }
  }

  // ============================================================================
  // INITIALIZATION
  // ============================================================================

  function init() {
    // Check for existing session
    // Token stored in sessionStorage (not localStorage) to reduce XSS persistence risk.
    State.token = sessionStorage.getItem('gitshield-token');
    State.theme = localStorage.getItem('gitshield-theme') || 'dark';
    document.body.dataset.theme = State.theme;

    // Initialize components
    initTheme();
    initSidebar();
    initCommandPalette();
    initNotifications();
    loadNotifications();

    // Auth check
    if (State.token) {
      $('#authScreen').classList.add('hidden');
      $('#app').classList.remove('hidden');
      loadDashboardData();
      loadNotifications();
    } else {
      // Demo mode check
      if (localStorage.getItem('gitshield-demo') === 'true') {
        $('#authScreen').classList.add('hidden');
        $('#app').classList.remove('hidden');
        loadDashboardData();
      }
    }

    setTimeout(applyInitialMonitorSection, 150);

    // Login form
    $('#loginForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      const token = $('#tokenInput').value.trim();
      if (!token) {
        showWarning('Enter a bearer token');
        return;
      }

      try {
        // Verify token by making a test request
        State.token = token;
        await apiGet('/api/health');
        sessionStorage.setItem('gitshield-token', token);
        localStorage.removeItem('gitshield-demo');
        $('#authScreen').classList.add('hidden');
        $('#app').classList.remove('hidden');
        showSuccess('Signed in successfully');
        loadDashboardData();
        loadNotifications();
      } catch (error) {
        showError('Invalid token');
        State.token = null;
      }
    });

    // Demo user login
    window.demoLogin = async () => {
      // Enable demo mode (read-only) without requiring a bearer token.
      localStorage.setItem('gitshield-demo', 'true');
      sessionStorage.removeItem('gitshield-token');
      $('#authScreen').classList.add('hidden');
      $('#app').classList.remove('hidden');
      showInfo('Signed in as demo viewer (read-only)');
      loadDashboardData();
      loadNotifications();
    };

    window.switchAuthTab = (tab) => {
      $$('.auth-tab').forEach(t => t.classList.remove('active'));
      $$('.auth-form').forEach(f => f.style.display = 'none');
      $(`#${tab}Tab`).classList.add('active');
      $(`#${tab}Panel`).style.display = 'flex';
    };

    // Keyboard shortcuts
    document.addEventListener('keydown', (e) => {
      if ((e.metaKey || e.ctrlKey) && e.key === 'k') {
        e.preventDefault();
        openCommandPalette();
      }
      if (e.key === 'Escape') {
        closeCommandPalette();
        closeModal();
        closeDetailModal();
        toggleNotifications(false);
        toggleUserMenu(false);
      }
    });

    // Global search
    $('#globalSearchInput').addEventListener('input', debounce((e) => {
      const query = e.target.value.toLowerCase();
      if (query.length >= 2) {
        // Could implement global search here
      }
    }, 300));

    // Load initial data if authenticated
    if (State.token) {
      loadDashboardData();
      loadNotifications();
    }

    console.log('GitShield Dashboard initialized');
  }

  // Expose functions globally for inline handlers
  window.State = State;
  window.showSection = showSection;
  window.showToast = showToast;
  window.showSuccess = showSuccess;
  window.showError = showError;
  window.showWarning = showWarning;
  window.showInfo = showInfo;
  window.openModal = openModal;
  window.closeModal = closeModal;
  window.openDetailModal = openDetailModal;
  window.closeDetailModal = closeDetailModal;
  window.executeCommand = (id) => {
    const cmd = State.commandPaletteCommands.find(c => c.id === id);
    if (cmd && cmd.action) cmd.action();
  };
  window.toggleNotifications = toggleNotifications;
  window.toggleUserMenu = toggleUserMenu;
  window.toggleTheme = toggleTheme;
  window.toggleSidebar = toggleSidebar;
  window.updateMetric = updateMetric;
  window.renderFindingsTable = renderFindingsTable;
  window.changeFindingPage = changeFindingPage;
  window.applyFindingFilters = applyFindingFilters;
  window.openFindingDetail = openFindingDetail;
  window.triageFinding = triageFinding;
  window.loadDashboardData = loadDashboardData;
  window.loadFindings = loadFindings;
  window.loadDarkWeb = loadDarkWeb;
  window.loadActivity = loadActivity;
  window.loadDarkWeb = loadDarkWeb;
  window.renderDarkWebTable = renderDarkWebTable;
  window.loadAudit = loadAudit;
  window.loadScans = loadScans;
  window.loadIncidents = loadIncidents;
  window.loadSLA = loadSLA;
  window.loadRemediation = loadRemediation;
  window.loadIntegrations = loadIntegrations;
  window.loadRules = loadRules;
  window.loadNHI = loadNHI;
  window.loadPostIncident = loadPostIncident;
  window.loadEvidence = loadEvidence;
  window.loadCoverage = loadCoverage;
  window.loadObservability = loadObservability;
  window.loadPushProtection = loadPushProtection;
  window.loadClients = loadClients;
  window.loadDevops = loadDevops;
  window.loadNHI = loadNHI;
  window.loadPostIncident = loadPostIncident;
  window.loadEvidence = loadEvidence;
  window.loadCoverage = loadCoverage;
  window.loadObservability = loadObservability;
  window.loadSuppression = loadSuppression;
  window.loadRotation = loadRotation;
  window.loadSettings = loadSettings;
  window.saveSettings = saveSettings;
  window.exportFindingsCsv = exportFindingsCsv;
  window.exportFindingsSarif = exportFindingsSarif;
  window.downloadBlob = downloadBlob;
  window.triggerScan = triggerScan;
  window.collectUserActivity = collectUserActivity;
  window.verifyGithubHandle = verifyGithubHandle;
  window.addMonitoredUser = addMonitoredUser;
  window.importMonitoredUsersCsv = importMonitoredUsersCsv;
  window.importDarkWebIndicators = importDarkWebIndicators;
  window.correlateDarkWeb = correlateDarkWeb;
  window.generateComplianceReport = generateComplianceReport;
  window.downloadJson = downloadJson;
  window.runPushProtectionScan = runPushProtectionScan;
  window.verifyCredentials = verifyCredentials;
  window.simulateGithubEvent = simulateGithubEvent;
  window.sendTestNotification = sendTestNotification;
  window.loadOsintProfile = loadOsintProfile;
  window.saveOsintLead = saveOsintLead;
  window.exportEvidencePackage = exportEvidencePackage;
  window.loadUsers = loadUsers;
  window.loadUsers = loadUsers;
  window.toggleTheme = toggleTheme;
  window.toggleSidebar = toggleSidebar;
  window.loadSettings = loadSettings;
  window.saveSettings = saveSettings;
  window.switchAuthTab = (tab) => {
    $$('.auth-tab').forEach(t => t.classList.remove('active'));
    $$('.auth-form').forEach(f => f.style.display = 'none');
    $(`#${tab}Tab`).classList.add('active');
    $(`#${tab}Panel`).style.display = 'flex';
  };
  window.fillDemoToken = (token) => {
    $('#tokenInput').value = token;
  };
  window.openCommandPalette = () => {
    $('#commandInput').value = '';
    $('#commandPaletteBackdrop').classList.add('open');
    $('#commandInput').focus();
  };
  window.closeCommandPalette = () => {
    $('#commandPaletteBackdrop').classList.remove('open');
  };
  window.executeCommand = (id) => {
    const cmd = State.commandPaletteCommands.find(c => c.id === id);
    if (cmd && cmd.action) cmd.action();
  };
  window.toggleNotifications = toggleNotifications;
  window.toggleUserMenu = toggleUserMenu;
  window.toggleTheme = toggleTheme;
  window.toggleSidebar = toggleSidebar;
  window.updateMetric = updateMetric;
  window.renderFindingsTable = renderFindingsTable;
  window.changeFindingPage = changeFindingPage;
  window.applyFindingFilters = applyFindingFilters;
  window.openFindingDetail = openFindingDetail;
  window.triageFinding = triageFinding;
  window.loadDashboardData = loadDashboardData;
  window.loadFindings = loadFindings;
  window.loadDarkWeb = loadDarkWeb;
  window.loadActivity = loadActivity;
  window.loadDarkWeb = loadDarkWeb;
  window.renderDarkWebTable = renderDarkWebTable;
  window.loadAudit = loadAudit;
  window.loadScans = loadScans;
  window.loadIncidents = loadIncidents;
  window.loadSLA = loadSLA;
  window.loadRemediation = loadRemediation;
  window.loadIntegrations = loadIntegrations;
  window.loadRules = loadRules;
  window.loadNHI = loadNHI;
  window.loadPostIncident = loadPostIncident;
  window.loadEvidence = loadEvidence;
  window.loadCoverage = loadCoverage;
  window.loadObservability = loadObservability;
  window.loadPushProtection = loadPushProtection;
  window.loadClients = loadClients;
  window.loadDevops = loadDevops;
  window.loadNHI = loadNHI;
  window.loadPostIncident = loadPostIncident;
  window.loadEvidence = loadEvidence;
  window.loadCoverage = loadCoverage;
  window.loadObservability = loadObservability;
  window.loadSuppression = loadSuppression;
  window.loadRotation = loadRotation;
  window.loadSettings = loadSettings;
  window.saveSettings = saveSettings;
  window.exportFindingsCsv = exportFindingsCsv;
  window.exportFindingsSarif = exportFindingsSarif;
  window.downloadBlob = downloadBlob;
  window.triggerScan = triggerScan;
  window.collectUserActivity = collectUserActivity;
  window.verifyGithubHandle = verifyGithubHandle;
  window.addMonitoredUser = addMonitoredUser;
  window.importMonitoredUsersCsv = importMonitoredUsersCsv;
  window.importDarkWebIndicators = importDarkWebIndicators;
  window.correlateDarkWeb = correlateDarkWeb;
  window.generateComplianceReport = generateComplianceReport;
  window.downloadJson = downloadJson;
  window.runPushProtectionScan = runPushProtectionScan;
  window.verifyCredentials = verifyCredentials;
  window.simulateGithubEvent = simulateGithubEvent;
  window.sendTestNotification = sendTestNotification;
  window.loadOsintProfile = loadOsintProfile;
  window.saveOsintLead = saveOsintLead;
  window.loadUsers = loadUsers;
  window.loadUsers = loadUsers;
  window.toggleTheme = toggleTheme;
  window.toggleSidebar = toggleSidebar;
  window.loadSettings = loadSettings;
  window.saveSettings = saveSettings;
  window.switchAuthTab = (tab) => {
    $$('.auth-tab').forEach(t => t.classList.remove('active'));
    $$('.auth-form').forEach(f => f.style.display = 'none');
    $(`#${tab}Tab`).classList.add('active');
    $(`#${tab}Panel`).style.display = 'flex';
  };
  window.fillDemoToken = (token) => {
    $('#tokenInput').value = token;
  };
  window.openCommandPalette = () => {
    $('#commandInput').value = '';
    $('#commandPaletteBackdrop').classList.add('open');
    $('#commandInput').focus();
  };
  window.closeCommandPalette = () => {
    $('#commandPaletteBackdrop').classList.remove('open');
  };
  window.executeCommand = (id) => {
    const cmd = State.commandPaletteCommands.find(c => c.id === id);
    if (cmd && cmd.action) cmd.action();
  };
  window.toggleNotifications = toggleNotifications;
  window.toggleUserMenu = toggleUserMenu;
  window.toggleTheme = toggleTheme;
  window.toggleSidebar = toggleSidebar;
  window.updateMetric = updateMetric;
  window.renderFindingsTable = renderFindingsTable;
  window.changeFindingPage = changeFindingPage;
  window.applyFindingFilters = applyFindingFilters;
  window.openFindingDetail = openFindingDetail;
  window.triageFinding = triageFinding;
  window.loadDashboardData = loadDashboardData;
  window.loadFindings = loadFindings;
  window.loadDarkWeb = loadDarkWeb;
  window.loadActivity = loadActivity;
  window.loadDarkWeb = loadDarkWeb;
  window.renderDarkWebTable = renderDarkWebTable;
  window.loadAudit = loadAudit;
  window.loadScans = loadScans;
  window.loadIncidents = loadIncidents;
  window.loadSLA = loadSLA;
  window.loadRemediation = loadRemediation;
  window.loadIntegrations = loadIntegrations;
  window.loadRules = loadRules;
  window.loadNHI = loadNHI;
  window.loadPostIncident = loadPostIncident;
  window.loadEvidence = loadEvidence;
  window.loadCoverage = loadCoverage;
  window.loadObservability = loadObservability;
  window.loadPushProtection = loadPushProtection;
  window.loadClients = loadClients;
  window.loadDevops = loadDevops;
  window.loadNHI = loadNHI;
  window.loadPostIncident = loadPostIncident;
  window.loadEvidence = loadEvidence;
  window.loadCoverage = loadCoverage;
  window.loadObservability = loadObservability;
  window.loadSuppression = loadSuppression;
  window.loadRotation = loadRotation;
  window.loadSettings = loadSettings;
  window.saveSettings = saveSettings;
  window.exportFindingsCsv = exportFindingsCsv;
  window.exportFindingsSarif = exportFindingsSarif;
  window.downloadBlob = downloadBlob;
  window.triggerScan = triggerScan;
  window.collectUserActivity = collectUserActivity;
  window.verifyGithubHandle = verifyGithubHandle;
  window.addMonitoredUser = addMonitoredUser;
  window.importMonitoredUsersCsv = importMonitoredUsersCsv;
  window.importDarkWebIndicators = importDarkWebIndicators;
  window.correlateDarkWeb = correlateDarkWeb;
  window.generateComplianceReport = generateComplianceReport;
  window.downloadJson = downloadJson;
  window.runPushProtectionScan = runPushProtectionScan;
  window.verifyCredentials = verifyCredentials;
  window.simulateGithubEvent = simulateGithubEvent;
  window.sendTestNotification = sendTestNotification;
  window.loadOsintProfile = loadOsintProfile;
  window.saveOsintLead = saveOsintLead;
  window.loadUsers = loadUsers;
  window.loadUsers = loadUsers;
  window.toggleTheme = toggleTheme;
  window.toggleSidebar = toggleSidebar;
  window.loadSettings = loadSettings;
  window.saveSettings = saveSettings;
  window.switchAuthTab = (tab) => {
    $$('.auth-tab').forEach(t => t.classList.remove('active'));
    $$('.auth-form').forEach(f => f.style.display = 'none');
    $(`#${tab}Tab`).classList.add('active');
    $(`#${tab}Panel`).style.display = 'flex';
  };
  window.fillDemoToken = (token) => {
    $('#tokenInput').value = token;
  };


  function applyInitialMonitorSection() {
    try {
      var hash = String(window.location.hash || '');
      var match = hash.match(/section-([a-z0-9_-]+)/i);
      if (match && typeof showSection === 'function') {
        showSection(match[1]);
      }
    } catch (e) { /* ignore */ }
  }

  window.addEventListener('message', function (event) {
    if (event.origin !== window.location.origin) return;
    var data = event.data || {};
    if (data.type === 'gitshield-monitor-section' && typeof showSection === 'function') {
      showSection(String(data.section || 'dashboard'));
    }
  });

  // Tell the parent Super Admin control plane when the embedded workspace is ready
  try {
    if (window.parent && window.parent !== window) {
      window.parent.postMessage({ type: 'gitshield-monitor-ready' }, window.location.origin);
    }
  } catch (e) { /* ignore */ }

  // Initialize on DOM ready
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();