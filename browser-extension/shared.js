/* Shared extension APIs. This file runs in extension pages and the background worker. */
(function (root) {
  'use strict';

  const DEFAULT_API_BASE_URL = 'http://127.0.0.1:8080';
  const SETTINGS_KEY = 'gitshield_settings';
  const LAST_SCAN_KEY = 'gitshield_last_scan';
  const MAX_CONTENT_LENGTH = 200000;

  function errorMessage(error) {
    return error instanceof Error ? error.message : String(error || 'Unexpected error');
  }

  function normalizeBaseUrl(value) {
    const input = String(value || '').trim().replace(/\/+$/, '');
    if (!input) throw new Error('Enter the dashboard API URL.');
    let url;
    try {
      url = new URL(input);
    } catch (_error) {
      throw new Error('Enter a valid URL, for example http://127.0.0.1:8080.');
    }
    if (url.protocol !== 'http:' && url.protocol !== 'https:') {
      throw new Error('The dashboard URL must use HTTP or HTTPS.');
    }
    if (url.username || url.password || url.search || url.hash) {
      throw new Error('The dashboard URL cannot contain credentials, a query, or a fragment.');
    }
    return url.origin + url.pathname.replace(/\/+$/, '');
  }

  function storageGet(keys) {
    return new Promise((resolve, reject) => {
      chrome.storage.local.get(keys, (result) => {
        const lastError = chrome.runtime.lastError;
        if (lastError) reject(new Error(lastError.message));
        else resolve(result);
      });
    });
  }

  function storageSet(values) {
    return new Promise((resolve, reject) => {
      chrome.storage.local.set(values, () => {
        const lastError = chrome.runtime.lastError;
        if (lastError) reject(new Error(lastError.message));
        else resolve();
      });
    });
  }

  async function getSettings() {
    const result = await storageGet([SETTINGS_KEY]);
    const stored = result[SETTINGS_KEY] || {};
    return {
      apiBaseUrl: normalizeBaseUrl(stored.apiBaseUrl || DEFAULT_API_BASE_URL),
      token: typeof stored.token === 'string' ? stored.token.trim() : '',
    };
  }

  async function saveSettings(settings) {
    const normalized = {
      apiBaseUrl: normalizeBaseUrl(settings.apiBaseUrl),
      token: String(settings.token || '').trim(),
    };
    await storageSet({ [SETTINGS_KEY]: normalized });
    return normalized;
  }

  async function getLastScan() {
    const result = await storageGet([LAST_SCAN_KEY]);
    return result[LAST_SCAN_KEY] || null;
  }

  function sendRuntimeMessage(message) {
    return new Promise((resolve, reject) => {
      chrome.runtime.sendMessage(message, (response) => {
        const lastError = chrome.runtime.lastError;
        if (lastError) reject(new Error(lastError.message));
        else resolve(response);
      });
    });
  }

  async function readResponse(response) {
    const text = await response.text();
    let body = null;
    if (text) {
      try {
        body = JSON.parse(text);
      } catch (_error) {
        if (response.ok) throw new Error('The dashboard returned invalid JSON.');
      }
    }
    if (!response.ok) {
      const detail = body && typeof body.detail === 'string' ? `: ${body.detail}` : '';
      throw new Error(`Dashboard request failed (HTTP ${response.status})${detail}`);
    }
    return body;
  }

  async function fetchJson(url, options, timeoutMs) {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const response = await fetch(url, { ...options, signal: controller.signal });
      return await readResponse(response);
    } catch (error) {
      if (error && error.name === 'AbortError') {
        throw new Error(`The dashboard request timed out after ${Math.round(timeoutMs / 1000)} seconds.`);
      }
      throw error;
    } finally {
      clearTimeout(timeout);
    }
  }

  async function scanFile(payload) {
    const settings = await getSettings();
    if (!settings.token) {
      throw new Error('Add an analyst token in GitShield extension settings before scanning.');
    }
    const content = typeof payload.content === 'string' ? payload.content : '';
    const filePath = String(payload.filePath || '').trim();
    if (!filePath) throw new Error('The GitHub file path could not be determined.');
    if (!content.trim()) throw new Error('The file is empty or its content could not be read.');

    const body = await fetchJson(
      `${settings.apiBaseUrl}/api/push-protection/scan`,
      {
        method: 'POST',
        headers: {
          Accept: 'application/json',
          'Content-Type': 'application/json',
          Authorization: `Bearer ${settings.token}`,
        },
        body: JSON.stringify({ content: content.slice(0, MAX_CONTENT_LENGTH), file_path: filePath }),
      },
      30000,
    );

    if (!body || !Array.isArray(body.findings)) {
      throw new Error('The dashboard response did not contain a findings array.');
    }
    const blocked = body.blocked === true;
    const scan = {
      scannedAt: new Date().toISOString(),
      filePath,
      fileUrl: typeof payload.fileUrl === 'string' ? payload.fileUrl : '',
      findings: body.findings.slice(0, 100),
      allowed: body.allowed === undefined ? !blocked : body.allowed === true,
      blocked,
      message: typeof body.message === 'string' ? body.message : blocked ? 'Push blocked' : 'Push allowed',
      truncated: content.length > MAX_CONTENT_LENGTH,
    };
    const stored = { [LAST_SCAN_KEY]: scan };
    await storageSet(stored).catch(() => undefined);
    return scan;
  }

  async function fetchRawFile(urlValue) {
    let url;
    try {
      url = new URL(urlValue);
    } catch (_error) {
      throw new Error('Invalid raw file URL.');
    }
    if (
      url.protocol !== 'https:' ||
      (url.hostname !== 'raw.githubusercontent.com' && url.hostname !== 'github.com')
    ) {
      throw new Error('Only GitHub raw file URLs can be retrieved.');
    }

    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 15000);
    try {
      const response = await fetch(url.href, { credentials: 'omit', signal: controller.signal });
      if (!response.ok) throw new Error(`Raw file request failed (HTTP ${response.status}).`);
      return await response.text();
    } catch (error) {
      if (error && error.name === 'AbortError') throw new Error('The raw file request timed out.');
      throw error;
    } finally {
      clearTimeout(timeout);
    }
  }

  root.GitShield = Object.freeze({
    DEFAULT_API_BASE_URL,
    MAX_CONTENT_LENGTH,
    errorMessage,
    fetchRawFile,
    getLastScan,
    getSettings,
    normalizeBaseUrl,
    saveSettings,
    scanFile,
    sendRuntimeMessage,
  });
})(globalThis);
