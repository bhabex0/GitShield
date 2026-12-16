(() => {
  "use strict";

  const state = {
    csrf: null,
    user: null,
    apps: [],
    category: "All",
    query: "",
    editingId: null,
    status: null,
  };

  const $ = (selector, root = document) => root.querySelector(selector);
  const $$ = (selector, root = document) => Array.from(root.querySelectorAll(selector));

  class ApiError extends Error {
    constructor(message, status = 0) {
      super(message);
      this.name = "ApiError";
      this.status = status;
    }
  }

  async function request(path, options = {}) {
    const method = (options.method || "GET").toUpperCase();
    const headers = new Headers(options.headers || {});
    if (options.body && !headers.has("Content-Type")) {
      headers.set("Content-Type", "application/json");
    }
    if (state.csrf && ["POST", "PUT", "PATCH", "DELETE"].includes(method)) {
      headers.set("X-Company-DMZ-CSRF", state.csrf);
    }

    let response;
    try {
      response = await fetch(path, {
        ...options,
        method,
        headers,
        credentials: "same-origin",
        cache: "no-store",
      });
    } catch (error) {
      throw new ApiError(`Cannot reach the appliance: ${error.message || error}`);
    }

    let payload = null;
    const contentType = response.headers.get("content-type") || "";
    if (contentType.includes("application/json")) {
      try {
        payload = await response.json();
      } catch {
        payload = null;
      }
    } else {
      try {
        payload = await response.text();
      } catch {
        payload = null;
      }
    }

    if (!response.ok) {
      const detail = payload && typeof payload === "object" && payload.error
        ? payload.error
        : (typeof payload === "string" && payload ? payload : response.statusText || "Request failed");
      throw new ApiError(`${response.status}: ${detail}`, response.status);
    }
    return payload;
  }

  function toast(message, level = "info") {
    const region = $("#toast-region");
    const item = document.createElement("div");
    item.className = `toast ${level}`;
    item.textContent = message;
    region.appendChild(item);
    window.setTimeout(() => item.remove(), 4200);
  }

  function setBusy(button, busy, busyText = "Working…") {
    if (!button) return;
    if (busy) {
      button.dataset.originalHtml = button.innerHTML;
      button.textContent = busyText;
      button.disabled = true;
    } else {
      if (button.dataset.originalHtml) button.innerHTML = button.dataset.originalHtml;
      delete button.dataset.originalHtml;
      button.disabled = false;
    }
  }

  function showLogin() {
    $("#workspace-view").hidden = true;
    $("#login-view").hidden = false;
  }

  function showWorkspace() {
    $("#login-view").hidden = true;
    $("#workspace-view").hidden = false;
  }

  function setLoginState(message, level = "") {
    $("#login-state").textContent = message;
    $("#login-dot").className = `status-dot${level ? ` ${level}` : ""}`;
  }

  function renderSecurityPosture(status) {
    const security = status.security || {};
    $("#guest-chip").textContent = security.guest_hostname
      ? `Guest: ${security.guest_hostname}`
      : "Guest online";
    $("#link-policy-detail").textContent = security.private_hosts_allowed
      ? "Private hosts are explicitly enabled by the server operator."
      : "Private and local-network hosts are blocked by default.";
    if (security.host_allowlist_enabled) {
      $("#link-policy-detail").textContent += " A hostname allowlist is active.";
    }
    if (status.expires_at) {
      const expires = new Date(status.expires_at * 1000);
      $("#access-detail").textContent =
        `Signed session for ${status.user}; expires ${expires.toLocaleString()}.`;
    }
  }

  async function initialize() {
    bindEvents();
    try {
      const status = await request("/api/status");
      state.status = status;
      renderSecurityPosture(status);
      if (!status.security.configured) {
        const warning = $("#login-warning");
        warning.textContent = "The appliance administrator must configure secure access before it can be used.";
        warning.hidden = false;
        setLoginState("Appliance configuration required", "error");
        $("#login-button").disabled = true;
        return;
      }
      setLoginState("Secure appliance is ready", "ready");
      if (status.authenticated) {
        state.csrf = status.csrf_token;
        state.user = status.user;
        await enterWorkspace();
      } else {
        showLogin();
      }
    } catch (error) {
      const warning = $("#login-warning");
      warning.textContent = error.message;
      warning.hidden = false;
      setLoginState("Appliance server is unavailable", "error");
      showLogin();
    }
  }

  async function enterWorkspace() {
    showWorkspace();
    renderSecurityPosture(state.status || await request("/api/status"));
    await Promise.all([loadApps(), loadAudit()]);
  }

  async function handleLogin(event) {
    event.preventDefault();
    const button = $("#login-button");
    const warning = $("#login-warning");
    warning.hidden = true;
    setBusy(button, true, "Authenticating…");
    try {
      const result = await request("/api/login", {
        method: "POST",
        body: JSON.stringify({
          username: $("#username").value,
          password: $("#password").value,
        }),
      });
      state.csrf = result.csrf_token;
      state.user = result.user;
      $("#password").value = "";
      state.status = await request("/api/status");
      renderSecurityPosture(state.status);
      await enterWorkspace();
      toast("Appliance authenticated", "success");
    } catch (error) {
      warning.textContent = error.message;
      warning.hidden = false;
      setLoginState("Authentication failed", "error");
    } finally {
      setBusy(button, false);
    }
  }

  async function handleLogout() {
    const button = $("#logout-button");
    let logoutError = null;
    setBusy(button, true, "Signing out…");
    try {
      await request("/api/logout", { method: "POST" });
    } catch (error) {
      if (error.status !== 401) logoutError = error;
    } finally {
      state.csrf = null;
      state.user = null;
      state.apps = [];
      setBusy(button, false);
      showLogin();
    }
    if (logoutError) {
      setLoginState("Sign-out completed with a security warning", "error");
      toast(logoutError.message, "error");
    } else {
      setLoginState("Signed out", "ready");
    }
  }

  async function loadApps() {
    try {
      const result = await request("/api/apps");
      state.apps = Array.isArray(result.apps) ? result.apps : [];
      renderApps();
    } catch (error) {
      if (error.status === 401) {
        state.csrf = null;
        showLogin();
        setLoginState("Session expired — sign in again", "error");
      }
      toast(error.message, "error");
    }
  }

  function appInitial(app) {
    if (app.category === "Teams") return "T";
    if (app.category === "Mail") return "M";
    const name = String(app.name || "A").trim();
    return (name.slice(0, 2) || "A").toUpperCase();
  }

  function appHost(app) {
    try {
      return new URL(app.url).host;
    } catch {
      return app.url;
    }
  }

  function filteredApps() {
    const query = state.query.trim().toLowerCase();
    return state.apps.filter((app) => {
      const categoryMatch = state.category === "All" || app.category === state.category;
      const haystack = `${app.name} ${app.category} ${app.description} ${app.url}`.toLowerCase();
      return categoryMatch && (!query || haystack.includes(query));
    });
  }

  function renderCategoryFilters() {
    const filters = $("#category-filters");
    filters.replaceChildren();
    const categories = ["All", ...new Set(state.apps.map((app) => app.category).filter(Boolean))];
    if (!categories.includes(state.category)) state.category = "All";
    categories.forEach((category) => {
      const button = document.createElement("button");
      button.type = "button";
      button.className = `category-filter${state.category === category ? " active" : ""}`;
      button.textContent = category;
      button.addEventListener("click", () => {
        state.category = category;
        renderCategoryFilters();
        renderApps();
      });
      filters.appendChild(button);
    });
  }

  function buildAppCard(app) {
    const card = document.createElement("article");
    card.className = `app-card${app.enabled ? "" : " disabled"}`;

    const head = document.createElement("div");
    head.className = "app-card-head";
    const icon = document.createElement("div");
    icon.className = "app-icon";
    icon.textContent = appInitial(app);
    icon.setAttribute("aria-hidden", "true");
    const copy = document.createElement("div");
    copy.className = "app-card-copy";
    const title = document.createElement("h3");
    title.textContent = app.name;
    const meta = document.createElement("div");
    meta.className = "app-card-meta";
    const category = document.createElement("span");
    category.className = "category-pill";
    category.textContent = app.category;
    const statePill = document.createElement("span");
    statePill.className = `category-pill${app.enabled ? " enabled-pill" : ""}`;
    statePill.textContent = app.enabled ? "enabled" : "disabled";
    meta.append(category, statePill);
    copy.append(title, meta);
    head.append(icon, copy);

    const description = document.createElement("p");
    description.className = "app-description";
    description.textContent = app.description || "Approved company application.";
    const host = document.createElement("p");
    host.className = "app-host";
    host.textContent = appHost(app);
    host.title = app.url;

    const actions = document.createElement("div");
    actions.className = "app-card-actions";
    const open = document.createElement("button");
    open.type = "button";
    open.className = "button primary app-open";
    open.textContent = app.enabled ? "Open in guest ↗" : "Disabled";
    open.disabled = !app.enabled;
    open.addEventListener("click", () => launchApp(app, open));
    const edit = document.createElement("button");
    edit.type = "button";
    edit.className = "card-action";
    edit.title = `Edit ${app.name}`;
    edit.setAttribute("aria-label", `Edit ${app.name}`);
    edit.textContent = "✎";
    edit.addEventListener("click", () => openAppDialog(app));
    const remove = document.createElement("button");
    remove.type = "button";
    remove.className = "card-action delete";
    remove.title = `Remove ${app.name}`;
    remove.setAttribute("aria-label", `Remove ${app.name}`);
    remove.textContent = "×";
    remove.addEventListener("click", () => deleteApp(app));
    actions.append(open, edit, remove);
    card.append(head, description, host, actions);
    return card;
  }

  function renderApps() {
    renderCategoryFilters();
    const apps = filteredApps();
    const grid = $("#apps-grid");
    grid.replaceChildren();
    apps.forEach((app) => grid.appendChild(buildAppCard(app)));
    $("#empty-apps").hidden = apps.length > 0;
    $("#app-count").textContent = String(state.apps.length);
    $("#enabled-count").textContent = String(state.apps.filter((app) => app.enabled).length);
  }

  async function launchApp(app, button) {
    setBusy(button, true, "Opening…");
    try {
      await request(`/api/apps/${encodeURIComponent(app.id)}/launch`, { method: "POST" });
      toast(`${app.name} was queued for the isolated guest browser`, "success");
      loadAudit();
    } catch (error) {
      toast(error.message, "error");
    } finally {
      setBusy(button, false);
    }
  }

  function openAppDialog(app = null) {
    state.editingId = app ? app.id : null;
    $("#dialog-title").textContent = app ? "Edit company app" : "Add company app";
    $("#app-name").value = app ? app.name : "";
    $("#app-category").value = app ? app.category : "Apps";
    $("#app-url").value = app ? app.url : "";
    $("#app-description").value = app ? app.description : "";
    $("#app-enabled").checked = app ? Boolean(app.enabled) : true;
    $("#dialog-error").hidden = true;
    const dialog = $("#app-dialog");
    if (typeof dialog.showModal === "function") dialog.showModal();
    else dialog.setAttribute("open", "");
    window.setTimeout(() => $("#app-name").focus(), 50);
  }

  function closeAppDialog() {
    const dialog = $("#app-dialog");
    if (typeof dialog.close === "function") dialog.close();
    else dialog.removeAttribute("open");
    state.editingId = null;
  }

  async function saveApp(event) {
    event.preventDefault();
    const errorBox = $("#dialog-error");
    const button = $("#dialog-save");
    errorBox.hidden = true;
    const payload = {
      name: $("#app-name").value.trim(),
      category: $("#app-category").value.trim() || "Apps",
      url: $("#app-url").value.trim(),
      description: $("#app-description").value.trim(),
      enabled: $("#app-enabled").checked,
    };
    if (!payload.name || !payload.url) {
      errorBox.textContent = "Application name and HTTPS URL are required.";
      errorBox.hidden = false;
      return;
    }
    setBusy(button, true, "Saving…");
    try {
      if (state.editingId) {
        await request(`/api/apps/${encodeURIComponent(state.editingId)}`, {
          method: "PUT",
          body: JSON.stringify(payload),
        });
        toast("Application updated", "success");
      } else {
        await request("/api/apps", {
          method: "POST",
          body: JSON.stringify(payload),
        });
        toast("Application added", "success");
      }
      closeAppDialog();
      await loadApps();
      await loadAudit();
    } catch (error) {
      errorBox.textContent = error.message;
      errorBox.hidden = false;
    } finally {
      setBusy(button, false);
    }
  }

  async function deleteApp(app) {
    const accepted = window.confirm(
      `Remove “${app.name}” from this workspace?\n\nCompany data is not deleted; only this shortcut is removed.`);
    if (!accepted) return;
    try {
      await request(`/api/apps/${encodeURIComponent(app.id)}`, { method: "DELETE" });
      toast(`${app.name} removed`, "success");
      await loadApps();
      await loadAudit();
    } catch (error) {
      toast(error.message, "error");
    }
  }

  function auditLabel(action) {
    const labels = {
      "dmz.login.success": "Appliance sign-in",
      "dmz.login.failure": "Rejected sign-in",
      "dmz.login.blocked": "Rate-limited sign-in",
      "dmz.logout": "Appliance sign-out",
      "dmz.app.create": "Application added",
      "dmz.app.update": "Application updated",
      "dmz.app.delete": "Application removed",
      "dmz.app.launch": "Application launched",
    };
    return labels[action] || action.replace(/^dmz\./, "");
  }

  function formatAuditTime(value) {
    const date = new Date(value);
    if (Number.isNaN(date.getTime())) return "unknown";
    return date.toLocaleString([], {
      month: "short",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
    });
  }

  async function loadAudit() {
    try {
      const result = await request("/api/audit?limit=30");
      const events = Array.isArray(result.events) ? result.events : [];
      const list = $("#audit-list");
      list.replaceChildren();
      if (!events.length) {
        const empty = document.createElement("div");
        empty.className = "audit-empty";
        empty.textContent = "No appliance events recorded yet.";
        list.appendChild(empty);
        return;
      }
      events.forEach((event) => {
        const item = document.createElement("div");
        item.className = "audit-event";
        const time = document.createElement("div");
        time.className = "audit-time";
        time.textContent = formatAuditTime(event.timestamp);
        const copy = document.createElement("div");
        const action = document.createElement("div");
        action.className = "audit-action";
        action.textContent = auditLabel(event.action);
        const actor = document.createElement("div");
        actor.className = "audit-actor";
        actor.textContent = event.actor || "system";
        copy.append(action, actor);
        item.append(time, copy);
        list.appendChild(item);
      });
    } catch (error) {
      if (error.status !== 401) toast(error.message, "error");
    }
  }

  function bindEvents() {
    $("#login-form").addEventListener("submit", handleLogin);
    $("#logout-button").addEventListener("click", handleLogout);
    $("#add-app-button").addEventListener("click", () => openAppDialog());
    $("#app-form").addEventListener("submit", saveApp);
    $("#dialog-close").addEventListener("click", closeAppDialog);
    $("#dialog-cancel").addEventListener("click", closeAppDialog);
    $("#refresh-audit").addEventListener("click", loadAudit);
    $("#app-search").addEventListener("input", (event) => {
      state.query = event.target.value;
      renderApps();
    });
    $("#app-dialog").addEventListener("click", (event) => {
      if (event.target === $("#app-dialog")) closeAppDialog();
    });
  }

  document.addEventListener("DOMContentLoaded", initialize);
})();
