/* Chrome/Edge use a service worker; the Firefox build loads shared.js first. */
if (typeof importScripts === 'function') {
  importScripts('shared.js');
}

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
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
