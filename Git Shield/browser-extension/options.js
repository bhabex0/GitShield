(function () {
  'use strict';

  const form = document.getElementById('settingsForm');
  const apiBaseUrlInput = document.getElementById('apiBaseUrl');
  const tokenInput = document.getElementById('apiToken');
  const saveButton = document.getElementById('saveButton');
  const clearTokenButton = document.getElementById('clearTokenButton');
  const status = document.getElementById('status');

  function showStatus(message, isError) {
    status.textContent = message;
    status.className = isError ? 'error' : 'success';
  }

  async function initialize() {
    try {
      const settings = await globalThis.GitShield.getSettings();
      apiBaseUrlInput.value = settings.apiBaseUrl;
      tokenInput.placeholder = settings.token ? 'Saved token; enter a replacement' : 'Enter an analyst token';
      showStatus('', false);
    } catch (error) {
      showStatus(globalThis.GitShield.errorMessage(error), true);
    }
  }

  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    saveButton.disabled = true;
    try {
      const current = await globalThis.GitShield.getSettings();
      await globalThis.GitShield.saveSettings({
        apiBaseUrl: apiBaseUrlInput.value,
        token: tokenInput.value.trim() ? tokenInput.value : current.token,
      });
      tokenInput.value = '';
      tokenInput.placeholder = 'Saved token; enter a replacement';
      showStatus('Settings saved. The token field has been cleared.', false);
    } catch (error) {
      showStatus(globalThis.GitShield.errorMessage(error), true);
    } finally {
      saveButton.disabled = false;
    }
  });

  clearTokenButton.addEventListener('click', async () => {
    clearTokenButton.disabled = true;
    try {
      const current = await globalThis.GitShield.getSettings();
      await globalThis.GitShield.saveSettings({ apiBaseUrl: current.apiBaseUrl, token: '' });
      tokenInput.value = '';
      tokenInput.placeholder = 'Enter an analyst token';
      showStatus('Saved token removed.', false);
    } catch (error) {
      showStatus(globalThis.GitShield.errorMessage(error), true);
    } finally {
      clearTokenButton.disabled = false;
    }
  });

  void initialize();
})();
