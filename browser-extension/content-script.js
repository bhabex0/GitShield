/**
 * GitShield Browser Extension - Content Script
 * Scans GitHub repository pages for data leakage in real-time.
 */

(function() {
  'use strict';

  const API_BASE = 'https://api.gitshield.com';
  const SCAN_BUTTON_ID = 'gitshield-scan-btn';
  const ALERT_BANNER_ID = 'gitshield-alert-banner';

  // Only run on GitHub repository file/blob pages
  if (!window.location.pathname.includes('/blob/')) {
    return;
  }

  // Inject CSS
  injectCSS();

  // Wait for page to load
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }

  function injectCSS() {
    const css = `
      .gitshield-scan-btn {
        background-color: #3b82f6;
        color: white;
        border: none;
        padding: 8px 16px;
        border-radius: 6px;
        font-size: 13px;
        font-weight: 600;
        cursor: pointer;
        display: inline-flex;
        align-items: center;
        gap: 6px;
        margin-left: 12px;
        transition: background-color 0.2s;
      }
      .gitshield-scan-btn:hover {
        background-color: #2563eb;
      }
      .gitshield-scan-btn:disabled {
        background-color: #94a3b8;
        cursor: not-allowed;
      }
      .gitshield-scan-btn.scanning {
        background-color: #f59e0b;
      }
      .gitshield-alert-banner {
        background-color: #fef3c7;
        border: 1px solid #f59e0b;
        border-radius: 6px;
        padding: 12px 16px;
        margin: 16px 0;
        display: flex;
        align-items: flex-start;
        gap: 12px;
        font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
      }
      .gitshield-alert-banner.critical {
        background-color: #fee2e2;
        border-color: #ef4444;
      }
      .gitshield-alert-banner.high {
        background-color: #fff7ed;
        border-color: #f97316;
      }
      .gitshield-alert-icon {
        width: 32px;
        height: 32px;
        border-radius: 50%;
        display: flex;
        align-items: center;
        justify-content: center;
        font-size: 20px;
        flex-shrink: 0;
      }
      .gitshield-alert-content {
        flex: 1;
      }
      .gitshield-alert-title {
        font-weight: 600;
        font-size: 14px;
        margin-bottom: 4px;
      }
      .gitshield-alert-detail {
        font-size: 13px;
        color: #64748B;
        line-height: 1.4;
      }
      .gitshield-alert-link {
        color: #3b82f6;
        text-decoration: none;
        font-size: 13px;
      }
      .gitshield-alert-link:hover {
        text-decoration: underline;
      }
      .gitshield-dismiss-btn {
        background: none;
        border: none;
        color: #94a3b8;
        font-size: 18px;
        cursor: pointer;
        padding: 4px;
      }
      .gitshield-dismiss-btn:hover {
        color: #64748B;
      }
    `;
    const style = document.createElement('style');
    style.textContent = css;
    document.head.appendChild(style);
  }

  function init() {
    // Wait for repo info to be available
    const repoInfo = getRepoInfo();
    if (!repoInfo) {
      // Retry after short delay
      setTimeout(init, 500);
      return;
    }

    // Check if scan button already exists
    if (document.getElementById(SCAN_BUTTON_ID)) {
      return;
    }

    // Add scan button to the page
    addScanButton(repoInfo);
  }

  function getRepoInfo() {
    const path = window.location.pathname;
    const match = path.match(/^\/([^\/]+)\/([^\/]+)\/blob\/([^\/]+)\/(.+)$/);
    if (!match) return null;

    return {
      owner: match[1],
      repo: match[2],
      branch: match[3],
      filePath: decodeURIComponent(match[4]),
      fullName: `${match[1]}/${match[2]}`,
      fileUrl: window.location.href
    };
  }

  function addScanButton(repoInfo) {
    // Find a good location to insert the button - near file actions
    const fileHeader = document.querySelector('.repository-content');
    if (!fileHeader) return;

    // Find the actions area (commit info, etc.)
    const actionsContainer = document.querySelector('.repo-actions, .file-actions, .Box-header');
    const target = actionsContainer || document.querySelector('.repository-content > div:first-child');

    if (!target) return;

    // Create scan button
    const btn = document.createElement('button');
    btn.id = SCAN_BUTTON_ID;
    btn.className = 'gitshield-scan-btn';
    btn.innerHTML = '🛡️ GitShield Scan';
    btn.title = 'Scan this file for data leakage';
    btn.onclick = () => handleScan(repoInfo);

    target.appendChild(btn);
  }

  async function handleScan(repoInfo) {
    const btn = document.getElementById(SCAN_BUTTON_ID);
    if (!btn) return;

    // Show scanning state
    btn.classList.add('scanning');
    btn.disabled = true;
    btn.innerHTML = '🔄 Scanning...';

    // Remove any existing alert
    removeAlertBanner();

    try {
      const response = await fetch(`${API_BASE}/api/scan-file`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Authorization': `Bearer ${await getStoredToken()}`
        },
        body: JSON.stringify({
          repo: repoInfo.fullName,
          file_path: repoInfo.filePath,
          commit_sha: await getCommitSHA(repoInfo),
          repo_url: repoInfo.fileUrl
        }),
        timeout: 30000
      });

      const result = await response.json();

      if (result.findings && result.findings.length > 0) {
        showAlertBanner(result.findings, repoInfo);
      } else {
        showNoLeakBanner();
      }
    } catch (error) {
      console.error('GitShield scan error:', error);
      showErrorBanner(error.message);
    } finally {
      btn.classList.remove('scanning');
      btn.disabled = false;
      btn.innerHTML = '🛡️ GitShield Scan';
    }
  }

  async function getStoredToken() {
    // In production, read from chrome.storage.local
    return 'irm-analyst-token'; // Default demo token
  }

  async function getCommitSHA(repoInfo) {
    try {
      // Try to get commit SHA from page or API
      const commitElem = document.querySelector('.commit-title a[href*="/commit/"]');
      if (commitElem) {
        const match = commitElem.href.match(/commit\/([a-f0-9]+)/);
        if (match) return match[1];
      }
    } catch (e) {
      // Ignore
    }
    return 'HEAD';
  }

  function showAlertBanner(findings, repoInfo) {
    const banner = document.createElement('div');
    banner.id = ALERT_BANNER_ID;
    banner.className = `gitshield-alert-banner ${getSeverityClass(findings[0].severity)}`;

    const criticalCount = findings.filter(f => f.severity === 'critical').length;
    const highCount = findings.filter(f => f.severity === 'high').length;

    banner.innerHTML = `
      <div class="gitshield-alert-icon">🛡️</div>
      <div class="gitshield-alert-content">
        <div class="gitshield-alert-title">
          GitShield found ${findings.length} potential leak(s) in <strong>${repoInfo.filePath}</strong>
        </div>
        <div class="gitshield-alert-detail">
          ${criticalCount} critical, ${highCount} high severity findings detected.
          <ul style="margin: 8px 0 0 0; padding-left: 20px;">
            ${findings.slice(0, 5).map(f => `<li style="margin: 2px 0;"><strong>${f.rule_name}:</strong> ${f.evidence_redacted}</li>`).join('')}
            ${findings.length > 5 ? `<li style="margin: 2px 0;">... and ${findings.length - 5} more</li>` : ''}
          </ul>
        </div>
      </div>
      <button class="gitshield-dismiss-btn" onclick="document.getElementById('gitshield-alert-banner').remove()">✕</button>
    `;

    document.querySelector('.repository-content').prepend(banner);
  }

  function showNoLeakBanner() {
    const banner = document.createElement('div');
    banner.id = ALERT_BANNER_ID;
    banner.className = 'gitshield-alert-banner';
    banner.style.backgroundColor = '#dcfce7';
    banner.style.borderColor = '#22c55e';
    banner.innerHTML = `
      <div class="gitshield-alert-icon">✅</div>
      <div class="gitshield-alert-content">
        <div class="gitshield-alert-title">GitShield: No leaks detected</div>
        <div class="gitshield-alert-detail">This file appears to be safe.</div>
      </div>
      <button class="gitshield-dismiss-btn" onclick="document.getElementById('gitshield-alert-banner').remove()">✕</button>
    `;
    document.querySelector('.repository-content').prepend(banner);
  }

  function showErrorBanner(message) {
    const banner = document.createElement('div');
    banner.id = ALERT_BANNER_ID;
    banner.className = 'gitshield-alert-banner';
    banner.style.backgroundColor = '#fef2f2';
    banner.style.borderColor = '#ef4444';
    banner.innerHTML = `
      <div class="gitshield-alert-icon">❌</div>
      <div class="gitshield-alert-content">
        <div class="gitshield-alert-title">GitShield Scan Error</div>
        <div class="gitshield-alert-detail">${message}</div>
      </div>
      <button class="gitshield-dismiss-btn" onclick="document.getElementById('gitshield-alert-banner').remove()">✕</button>
    `;
    document.querySelector('.repository-content').prepend(banner);
  }

  function removeAlertBanner() {
    const existing = document.getElementById(ALERT_BANNER_ID);
    if (existing) existing.remove();
  }

  function getSeverityClass(severity) {
    switch (severity) {
      case 'critical': return 'critical';
      case 'high': return 'high';
      case 'medium': return 'medium';
      case 'low': return 'low';
      default: return 'medium';
    }
  }

  // Also scan on navigation (GitHub uses pushState)
  const originalPushState = history.pushState;
  history.pushState = function(...args) {
    originalPushState.apply(history, args);
    setTimeout(init, 500);
  };
  window.addEventListener('popstate', () => {
    setTimeout(init, 500);
  });

})();