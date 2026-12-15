/* Scan GitHub blob pages without injecting API-derived HTML into the page. */
(function () {
  'use strict';

  const SCAN_BUTTON_ID = 'gitshield-scan-btn';
  const ALERT_BANNER_ID = 'gitshield-alert-banner';
  let activeScan = null;
  let retryTimer = null;

  function asText(value, fallback) {
    if (value === null || value === undefined || value === '') return fallback || '';
    return String(value);
  }

  function getRepoInfo() {
    const match = window.location.pathname.match(/^\/([^/]+)\/([^/]+)\/blob\/([^/]+)\/(.+)$/);
    if (!match) return null;
    let filePath = match[4];
    try {
      filePath = decodeURIComponent(filePath);
    } catch (_error) {
      // Keep the encoded path if GitHub supplied malformed escaping.
    }
    return {
      owner: match[1],
      repo: match[2],
      branch: match[3],
      filePath,
      fileUrl: window.location.href,
    };
  }

  function findContainer() {
    return document.querySelector('.repository-content') || document.querySelector('main') || document.body;
  }

  function removeBanner() {
    const existing = document.getElementById(ALERT_BANNER_ID);
    if (existing) existing.remove();
  }

  function removeUi() {
    removeBanner();
    const button = document.getElementById(SCAN_BUTTON_ID);
    if (button) button.remove();
  }

  function initialize(attempt) {
    if (retryTimer) clearTimeout(retryTimer);
    const repoInfo = getRepoInfo();
    if (!repoInfo) {
      removeUi();
      return;
    }

    const target = document.querySelector('.file-actions, .repo-actions, .Box-header') || findContainer();
    if (!target && (attempt || 0) < 12) {
      retryTimer = setTimeout(() => initialize((attempt || 0) + 1), 400);
      return;
    }
    if (!target || document.getElementById(SCAN_BUTTON_ID)) return;

    const button = document.createElement('button');
    button.id = SCAN_BUTTON_ID;
    button.className = 'gitshield-scan-btn';
    button.type = 'button';
    button.textContent = 'GitShield scan';
    button.title = 'Scan this file with your self-hosted GitShield dashboard';
    button.addEventListener('click', () => {
      scanCurrentFile().catch(() => undefined);
    });
    target.appendChild(button);
  }

  function rawFileUrl(repoInfo) {
    const anchor = document.querySelector('a#raw-url, a[data-testid="raw-button"], a[href*="/raw/"]');
    if (anchor) {
      try {
        return new URL(anchor.getAttribute('href'), window.location.href).href;
      } catch (_error) {
        // Fall through to the conventional public raw URL.
      }
    }
    const encodedPath = repoInfo.filePath.split('/').map(encodeURIComponent).join('/');
    return `https://raw.githubusercontent.com/${encodeURIComponent(repoInfo.owner)}/${encodeURIComponent(repoInfo.repo)}/${encodeURIComponent(repoInfo.branch)}/${encodedPath}`;
  }

  function contentFromDom() {
    const selectors = ['td.blob-code', '.react-code-line', '.js-file-line'];
    for (const selector of selectors) {
      const lines = Array.from(document.querySelectorAll(selector));
      if (lines.length) return lines.map((line) => line.textContent || '').join('\n');
    }
    const code = document.querySelector('table.highlight, pre');
    return code ? code.textContent || '' : '';
  }

  async function getFileContent(repoInfo) {
    try {
      const response = await globalThis.GitShield.sendRuntimeMessage({
        type: 'GITSHIELD_FETCH_RAW',
        url: rawFileUrl(repoInfo),
      });
      if (response && response.ok && typeof response.data === 'string' && response.data) {
        return response.data;
      }
    } catch (_error) {
      // Private files and offline raw requests can still be scanned from rendered lines.
    }
    return contentFromDom();
  }

  function createBanner(title, tone, detail, findings) {
    removeBanner();
    const banner = document.createElement('section');
    banner.id = ALERT_BANNER_ID;
    banner.className = `gitshield-alert-banner ${tone}`;
    banner.setAttribute('role', 'status');

    const content = document.createElement('div');
    content.className = 'gitshield-alert-content';
    const heading = document.createElement('div');
    heading.className = 'gitshield-alert-title';
    heading.textContent = title;
    const description = document.createElement('div');
    description.className = 'gitshield-alert-detail';
    description.textContent = detail;
    content.append(heading, description);

    if (findings && findings.length) {
      const list = document.createElement('ul');
      list.className = 'gitshield-findings-list';
      findings.slice(0, 5).forEach((finding) => {
        const item = document.createElement('li');
        const rule = asText(finding && (finding.rule_name || finding.rule_id), 'Potential leak');
        const severity = asText(finding && finding.severity, 'unknown');
        const evidence = asText(finding && finding.evidence_redacted, 'No redacted evidence supplied');
        item.textContent = `${rule} [${severity}]: ${evidence}`;
        list.appendChild(item);
      });
      if (findings.length > 5) {
        const item = document.createElement('li');
        item.textContent = `… and ${findings.length - 5} more`;
        list.appendChild(item);
      }
      content.appendChild(list);
    }

    const dismiss = document.createElement('button');
    dismiss.className = 'gitshield-dismiss-btn';
    dismiss.type = 'button';
    dismiss.setAttribute('aria-label', 'Dismiss GitShield result');
    dismiss.textContent = '×';
    dismiss.addEventListener('click', removeBanner);
    banner.append(content, dismiss);
    findContainer().prepend(banner);
  }

  function showResult(scan, repoInfo) {
    const findings = Array.isArray(scan.findings) ? scan.findings : [];
    const critical = findings.filter((finding) => finding && finding.severity === 'critical').length;
    const high = findings.filter((finding) => finding && finding.severity === 'high').length;
    const tone = findings.length ? (critical ? 'gitshield-critical' : '') : 'gitshield-success';
    const title = findings.length
      ? `GitShield found ${findings.length} potential leak${findings.length === 1 ? '' : 's'}`
      : 'GitShield: no leaks detected';
    const suffix = scan.truncated ? ' Content was truncated at 200,000 characters.' : '';
    const detail = `${asText(scan.message, 'Scan complete')} — ${critical} critical, ${high} high. File: ${repoInfo.filePath}.${suffix}`;
    createBanner(title, tone, detail, findings);
  }

  function setScanning(scanning) {
    const button = document.getElementById(SCAN_BUTTON_ID);
    if (!button) return;
    button.disabled = scanning;
    button.textContent = scanning ? 'GitShield scanning…' : 'GitShield scan';
  }

  function scanCurrentFile() {
    if (activeScan) return activeScan;
    const repoInfo = getRepoInfo();
    if (!repoInfo) return Promise.reject(new Error('Open a GitHub file before scanning.'));

    setScanning(true);
    removeBanner();
    activeScan = (async () => {
      const content = await getFileContent(repoInfo);
      const response = await globalThis.GitShield.sendRuntimeMessage({
        type: 'GITSHIELD_SCAN',
        content,
        filePath: repoInfo.filePath,
        fileUrl: repoInfo.fileUrl,
      });
      if (!response || !response.ok) {
        throw new Error(response && response.error ? response.error : 'The scan did not return a response.');
      }
      showResult(response.data, repoInfo);
      return response.data;
    })()
      .catch((error) => {
        createBanner('GitShield scan error', 'gitshield-error', globalThis.GitShield.errorMessage(error));
        throw error;
      })
      .finally(() => {
        setScanning(false);
        activeScan = null;
      });
    return activeScan;
  }

  chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
    if (!message || message.type !== 'GITSHIELD_SCAN_PAGE') return false;
    scanCurrentFile()
      .then((data) => sendResponse({ ok: true, data }))
      .catch((error) => sendResponse({ ok: false, error: globalThis.GitShield.errorMessage(error) }));
    return true;
  });

  function scheduleInitialize() {
    removeUi();
    setTimeout(() => initialize(0), 300);
  }

  const originalPushState = history.pushState;
  history.pushState = function (...args) {
    const result = originalPushState.apply(this, args);
    scheduleInitialize();
    return result;
  };
  const originalReplaceState = history.replaceState;
  history.replaceState = function (...args) {
    const result = originalReplaceState.apply(this, args);
    scheduleInitialize();
    return result;
  };
  window.addEventListener('popstate', scheduleInitialize);
  document.addEventListener('pjax:end', scheduleInitialize);
  document.addEventListener('turbo:load', scheduleInitialize);
  initialize(0);
})();
