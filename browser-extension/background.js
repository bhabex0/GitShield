/* Chrome/Edge use a service worker; the Firefox build loads shared.js first. */
if (typeof importScripts === 'function') {
  importScripts('shared.js');
}

/**
 * Validate that a message sender is trusted.
 * Accept messages from:
 *  - The extension's own pages (popup, options, background)
 *  - Content scripts injected into github.com tabs
 */
function isTrustedSender(sender) {
  if (!sender) return false;
  // Messages from within the extension (no URL or extension URL)
  if (!sender.url) return true;
  try {
    const url = new URL(sender.url);
    // Allow our own extension pages
    if (url.protocol === 'chrome-extension:') return true;
    // Allow content scripts running on GitHub blob pages
    if (url.hostname === 'github.com' && url.pathname.includes('/blob/')) return true;
  } catch {
    return false;
  }
  return false;
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (!isTrustedSender(sender)) {
    sendResponse({ ok: false, error: 'Untrusted sender' });
    return false;
  }
  if (!message || (message.type !== 'GITSHIELD_SCAN' && message.type !== 'GITSHIELD_FETCH_RAW')) {
    return false;
  }

  const operation = message.type === 'GITSHIELD_SCAN'
    ? globalThis.GitShield.scanFile(message)
    : globalThis.GitShield.fetchRawFile(message.url);

  operation
    .then((data) => sendResponse({ ok: true, data }))
    .catch((error) => sendResponse({ ok: false, error: globalThis.GitShield.errorMessage(error) }));
  return true;
});
