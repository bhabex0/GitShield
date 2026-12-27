(function () {
  'use strict';

  const scanButton = document.getElementById('scanButton');
  const dashboardButton = document.getElementById('dashboardButton');
  const optionsButton = document.getElementById('optionsButton');
  const status = document.getElementById('status');

  function showStatus(message, tone) {
    status.textContent = message;
    status.className = `status${tone ? ` ${tone}` : ''}`;
  }

  function tabsQuery(query) {
    return new Promise((resolve, reject) => {
      chrome.tabs.query(query, (tabs) => {
        const lastError = chrome.runtime.lastError;
        if (lastError) reject(new Error(lastError.message));
        else resolve(tabs);
      });
    });
  }

  function tabsSendMessage(tabId, message) {
    return new Promise((resolve, reject) => {
      chrome.tabs.sendMessage(tabId, message, (response) => {
        const lastError = chrome.runtime.lastError;
        if (lastError) reject(new Error(lastError.message));
        else resolve(response);
      });
    });
  }

  function tabsCreate(url) {
    return new Promise((resolve, reject) => {
      chrome.tabs.create({ url }, (tab) => {
        const lastError = chrome.runtime.lastError;
        if (lastError) reject(new Error(lastError.message));
        else resolve(tab);
      });
    });
  }

  function severityClass(severity) {
    const allowed = ['critical', 'high', 'medium', 'low'];
    return allowed.includes(severity) ? `severity-${severity}` : '';
  }

  function renderScan(scan) {
    const findings = scan && Array.isArray(scan.findings) ? scan.findings : [];
    const critical = findings.filter((finding) => finding && finding.severity === 'critical').length;
    const high = findings.filter((finding) => finding && finding.severity === 'high').length;
    document.getElementById('lastScan').textContent = scan && scan.scannedAt
      ? new Date(scan.scannedAt).toLocaleString()
      : '—';
    document.getElementById('filePath').textContent = scan && scan.filePath ? String(scan.filePath) : '—';
    document.getElementById('findingsCount').textContent = scan ? String(findings.length) : '—';
    document.getElementById('severeCount').textContent = scan ? `${critical} / ${high}` : '—';
    document.getElementById('scanMessage').textContent = scan
      ? `${String(scan.message || 'Scan complete')}${scan.truncated ? ' Content was truncated at 200,000 characters.' : ''}`
      : '';
    document.getElementById('emptyState').style.display = scan ? 'none' : 'block';

    const list = document.getElementById('findingsList');
    list.replaceChildren();
    findings.slice(0, 10).forEach((finding) => {
      const item = document.createElement('li');
      const rule = document.createElement('span');
      rule.className = `finding-rule ${severityClass(finding && finding.severity)}`;
      rule.textContent = `${String((finding && (finding.rule_name || finding.rule_id)) || 'Potential leak')} [${String((finding && finding.severity) || 'unknown')}]`;
      const evidence = document.createElement('span');
      evidence.className = 'finding-evidence';
      evidence.textContent = String((finding && finding.evidence_redacted) || 'No redacted evidence supplied');
      item.append(rule, evidence);
      list.appendChild(item);
    });
  }

  async function initialize() {
    try {
      const [settings, lastScan] = await Promise.all([
        globalThis.GitShield.getSettings(),
        globalThis.GitShield.getLastScan(),
      ]);
      document.getElementById('apiBaseUrl').textContent = settings.apiBaseUrl;
      document.getElementById('apiBaseUrl').title = settings.apiBaseUrl;
      document.getElementById('tokenStatus').textContent = settings.token ? 'Token configured' : 'Token required';
      if (lastScan) renderScan(lastScan);
    } catch (error) {
      showStatus(globalThis.GitShield.errorMessage(error), 'error');
    }
  }

  async function scanCurrentPage() {
    scanButton.disabled = true;
    scanButton.textContent = 'Scanning…';
    showStatus('Reading the current file and contacting your dashboard…', '');
    try {
      const tabs = await tabsQuery({ active: true, currentWindow: true });
      const tab = tabs[0];
      if (!tab || !tab.id || !tab.url || !/^https:\/\/github\.com\/[^/]+\/[^/]+\/blob\//.test(tab.url)) {
        throw new Error('Open a GitHub file (a /blob/ page), then run the scan.');
      }
      const response = await tabsSendMessage(tab.id, { type: 'GITSHIELD_SCAN_PAGE' });
      if (!response || !response.ok) {
        throw new Error(response && response.error ? response.error : 'The page scanner did not respond. Reload the GitHub file and try again.');
      }
      renderScan(response.data);
      showStatus('Scan complete. Results are shown below and on the GitHub page.', 'success');
    } catch (error) {
      showStatus(globalThis.GitShield.errorMessage(error), 'error');
    } finally {
      scanButton.disabled = false;
      scanButton.textContent = 'Scan current GitHub file';
    }
  }

  async function openDashboard() {
    try {
      const settings = await globalThis.GitShield.getSettings();
      await tabsCreate(`${settings.apiBaseUrl}/`);
    } catch (error) {
      showStatus(globalThis.GitShield.errorMessage(error), 'error');
    }
  }

  scanButton.addEventListener('click', () => void scanCurrentPage());
  dashboardButton.addEventListener('click', () => void openDashboard());
  optionsButton.addEventListener('click', () => chrome.runtime.openOptionsPage());
  void initialize();
})();
