/* GitShield Super Admin - service control plane, RBAC and feature management */
(function () {
  'use strict';

  var TOKEN_KEYS = ['gitshield-token', 'glm_token', 'auth_token'];
  var state = {
    services: [],
    role: 'viewer',
    proxy: false,
    ws: false,
    features: [],
    disabled: [],
    roles: [],
    users: [],
    editing: null,
    product: null,
    settings: null
  };

  function token() {
    for (var i = 0; i < TOKEN_KEYS.length; i += 1) {
      try {
        var value = localStorage.getItem(TOKEN_KEYS[i]);
        if (value) return value;
      } catch (e) { /* ignore */ }
    }
    return '';
  }

  function headers(json) {
    var out = {};
    var t = token();
    if (t) out.Authorization = 'Bearer ' + t;
    if (json) out['Content-Type'] = 'application/json';
    return out;
  }

  function el(id) { return document.getElementById(id); }

  function canAdmin() {
    return state.role === 'admin' || state.role === 'super_admin' || state.role === 'superadmin';
  }

  function toast(message, kind) {
    var node = el('toast');
    if (!node) return;
    node.textContent = message;
    node.className = 'toast show ' + (kind || '');
    window.clearTimeout(node._timer);
    node._timer = window.setTimeout(function () { node.className = 'toast ' + (kind || ''); }, 3200);
  }

  function escapeHtml(value) {
    var amp = String.fromCharCode(38);
    return String(value === undefined || value === null ? '' : value)
      .replace(/&/g, amp + 'amp;')
      .replace(/</g, amp + 'lt;')
      .replace(/>/g, amp + 'gt;')
      .replace(/"/g, amp + 'quot;')
      .replace(/'/g, amp + '#39;');
  }

  function api(path, options) {
    var opts = options || {};
    var init = { method: opts.method || 'GET', headers: headers(!!opts.body) };
    if (opts.body) init.body = JSON.stringify(opts.body);
    return fetch(path, init).then(function (response) {
      return response.json().catch(function () { return {}; }).then(function (payload) {
        if (!response.ok) {
          var error = new Error(payload.detail || ('HTTP ' + response.status));
          error.status = response.status;
          error.payload = payload;
          throw error;
        }
        return payload;
      });
    });
  }

  // Service-card icons now reference the inline SVG sprite (the old text
  // glyphs rendered inconsistently across platforms).
  function spriteIcon(id, size) {
    return '<svg class="icon" width="' + (size || 16) + '" height="' + (size || 16) +
      '" aria-hidden="true"><use href="#' + id + '"/></svg>';
  }
  var ICONS = {
    shield: spriteIcon('i-shield'), layout: spriteIcon('i-clipboard-check'),
    radar: spriteIcon('i-radar'), globe: spriteIcon('i-globe'),
    server: spriteIcon('i-server')
  };

  function statusPill(status) {
    var cls = ['online', 'offline', 'degraded', 'disabled', 'not_configured'].indexOf(status) >= 0 ? status : '';
    var label = status === 'not_configured' ? 'not configured' : String(status || 'unknown');
    return '<span class="pill ' + cls + '">' + escapeHtml(label) + '</span>';
  }

  /* ----------------------------------------------------------- services */
  function renderCards() {
    var target = el('serviceCards');
    if (!target) return;
    if (!state.services.length) {
      target.innerHTML = '<div class="empty">No services registered.</div>';
      return;
    }
    target.innerHTML = state.services.map(function (service) {
      var icon = ICONS[service.icon] || ICONS.server;
      var port = service.self_hosted ? 'this process' : (service.port || 'not set');
      var latency = service.latency_ms !== null && service.latency_ms !== undefined ? service.latency_ms + ' ms' : 'n/a';
      var canEdit = canAdmin();
      var editBlock = canEdit
        ? '<div class="editor" id="editor-' + escapeHtml(service.key) + '">' +
            '<label>Port<input type="number" min="1" max="65535" value="' + (service.port || '') + '" data-field="port" data-key="' + escapeHtml(service.key) + '"></label>' +
            '<label>Subdomain<input type="text" value="' + escapeHtml(service.subdomain || '') + '" data-field="subdomain" data-key="' + escapeHtml(service.key) + '"></label>' +
            '<label>Landing path<input type="text" value="' + escapeHtml(service.landing_path || '/') + '" data-field="landing_path" data-key="' + escapeHtml(service.key) + '"></label>' +
            '<button class="btn tiny primary" data-save="' + escapeHtml(service.key) + '">Save</button>' +
          '</div>'
        : '';
      var access = service.accessible === false
        ? '<span class="pill disabled">not granted</span>'
        : '';
      // Core platform services (the "3 services") get a highlight pill
      var isCore = ['gitshield', 'react', 'audit'].indexOf(service.key) >= 0;
      return '<article class="card' + (isCore ? ' sa-core' : '') + '">' +
        '<div class="card-head">' +
          '<div class="card-icon">' + icon + '</div>' +
          '<div><div class="card-title">' + escapeHtml(service.label) +
          (isCore ? ' <span class="pill online core-pill">core</span>' : '') + '</div>' +
          '<div class="card-desc">' + escapeHtml(service.description || '') + '</div></div>' +
          statusPill(service.status) +
        '</div>' +
        '<div class="meta">' +
          '<span>port ' + escapeHtml(port) + '</span>' +
          '<span>' + escapeHtml(service.subdomain ? service.subdomain + '.localhost' : 'no subdomain') + '</span>' +
          '<span>' + escapeHtml(latency) + '</span>' +
          '<span>' + escapeHtml(service.detail || '') + '</span>' +
          '<span>' + escapeHtml(service.access_feature || '') + '</span>' +
        '</div>' +
        '<div class="card-actions">' +
          '<a class="link" href="' + escapeHtml(service.subdomain_url) + '" target="_blank" rel="noopener">Open subdomain</a>' +
          '<a class="link muted" href="' + escapeHtml(service.direct_url) + '" target="_blank" rel="noopener">Direct port</a>' +
          (canEdit ? '<button class="btn tiny" data-edit="' + escapeHtml(service.key) + '">Configure</button>' : '') +
          access +
        '</div>' +
        editBlock +
      '</article>';
    }).join('');
  }

  function renderRegistry() {
    var body = el('registryBody');
    if (!body) return;
    if (!state.services.length) {
      body.innerHTML = '<tr><td colspan="7" class="empty">No services registered.</td></tr>';
      return;
    }
    body.innerHTML = state.services.map(function (service) {
      return '<tr>' +
        '<td>' + escapeHtml(service.label) + '</td>' +
        '<td class="mono">' + escapeHtml(service.subdomain || '-') + '.localhost</td>' +
        '<td class="mono">' + escapeHtml(service.host) + '</td>' +
        '<td class="mono">' + (service.self_hosted ? 'self' : escapeHtml(service.port || '-')) + '</td>' +
        '<td>' + statusPill(service.status) + '</td>' +
        '<td>' + (service.enabled ? 'yes' : 'no') + '</td>' +
        '<td>' + (service.accessible === false ? '<span class="pill disabled">no access</span>' : '') + '</td>' +
      '</tr>';
    }).join('');
  }

  function renderStats(payload) {
    if (el('statTotal')) el('statTotal').textContent = payload.total !== undefined ? payload.total : state.services.length;
    if (el('statOnline')) el('statOnline').textContent = payload.online !== undefined ? payload.online : '-';
    if (el('statOffline')) el('statOffline').textContent = payload.offline !== undefined ? payload.offline : '-';
    if (el('statProxy')) el('statProxy').textContent = payload.proxy_enabled ? 'enabled' : 'unavailable';
    if (el('statWs')) el('statWs').textContent = payload.websocket_enabled ? 'enabled' : 'unavailable';
    var statusText = el('railStatusText');
    var dot = el('railStatus');
    if (statusText && dot) {
      var offline = payload.offline || 0;
      statusText.textContent = offline ? offline + ' service(s) offline' : 'all services reachable';
      var dotNode = dot.querySelector('.dot');
      if (dotNode) dotNode.className = 'dot ' + (offline ? 'warn' : 'ok');
    }
  }

  function load() {
    return api('/api/gateway/services')
      .then(function (payload) {
        state.services = payload.services || [];
        state.role = payload.role || 'viewer';
        state.proxy = !!payload.proxy_enabled;
        state.ws = !!payload.websocket_enabled;
        renderStats(payload);
        renderCards();
        renderRegistry();
        // admin-only controls depend on the role, so re-render them too
        renderFeatures();
        renderSettings();
      })
      .catch(function (err) {
        toast('Could not load services: ' + err.message, 'error');
        var cards = el('serviceCards');
        if (cards) cards.innerHTML = '<div class="empty">Service registry unavailable (' + escapeHtml(err.message) + ')</div>';
      });
  }

  function loadConfig() {
    return api('/api/gateway/config')
      .then(function (config) {
        if (!config) return;
        var chip = el('gatewayPortChip');
        if (chip) {
          var port = (config.subdomain_super_admin_url || '').split(':').pop();
          chip.textContent = 'port ' + port;
        }
        var back = el('backToDashboard');
        if (back) back.href = config.base_url || '/';
      })
      .catch(function () { /* non fatal */ });
  }

  /* ----------------------------------------------------------- features */
  function loadFeatures() {
    return api('/api/rbac/features')
      .then(function (payload) {
        state.features = payload.features || [];
        state.disabled = payload.disabled || [];
        // /api/rbac/features can report an effective 'viewer' role; /api/auth/me is authoritative.
        if (payload.role && !canAdmin()) state.role = payload.role;
        renderFeatures();
        renderGrantGrid();
      })
      .catch(function (err) {
        var body = el('featureBody');
        if (body) body.innerHTML = '<tr><td colspan="5" class="empty">Features unavailable (' + escapeHtml(err.message) + ')</td></tr>';
      });
  }

  function renderFeatures() {
    var body = el('featureBody');
    if (!body) return;
    if (!state.features.length) {
      body.innerHTML = '<tr><td colspan="5" class="empty">No features registered.</td></tr>';
      return;
    }
    var canManage = canAdmin();
    body.innerHTML = state.features.map(function (feature) {
      var defaults = (feature.default_roles || []).join(', ') || '-';
      var enabled = feature.enabled !== false;
      var toggle = canManage
        ? '<button class="btn tiny ' + (enabled ? '' : 'primary') + '" data-feature-toggle="' + escapeHtml(feature.key) + '" data-feature-enabled="' + (enabled ? '0' : '1') + '">' +
            (enabled ? 'On' : 'Off') + '</button>'
        : '<span class="pill ' + (enabled ? 'online' : 'disabled') + '">' + (enabled ? 'on' : 'off') + '</span>';
      return '<tr>' +
        '<td><div>' + escapeHtml(feature.label) + '</div><div class="mono muted">' + escapeHtml(feature.key) + '</div></td>' +
        '<td>' + escapeHtml(feature.category || '-') + '</td>' +
        '<td class="muted">' + escapeHtml(feature.description || '') + '</td>' +
        '<td class="mono">' + escapeHtml(defaults) + '</td>' +
        '<td>' + toggle + '</td>' +
      '</tr>';
    }).join('');
  }

  function loadProduct() {
    return api('/api/features')
      .then(function (payload) {
        state.product = payload;
        renderProduct();
      })
      .catch(function (err) {
        var body = el('productBody');
        if (body) body.innerHTML = '<tr><td colspan="4" class="empty">Product catalogue unavailable (' + escapeHtml(err.message) + ')</td></tr>';
      });
  }

  function renderProduct() {
    var body = el('productBody');
    if (!body || !state.product) return;
    var features = state.product.features || [];
    if (el('coverageValue')) {
      el('coverageValue').textContent = (state.product.coverage_pct !== undefined ? state.product.coverage_pct : 0) + '%';
    }
    if (el('coverageNote')) {
      el('coverageNote').textContent = (state.product.implemented || 0) + ' of ' + (state.product.total || features.length) + ' features implemented';
    }
    body.innerHTML = features.map(function (feature) {
      var status = feature.status || 'unknown';
      var cls = status === 'implemented' ? 'online' : (status === 'partial' ? 'degraded' : '');
      var evidence = Array.isArray(feature.evidence) ? feature.evidence.join(', ') : (feature.notes || '');
      return '<tr>' +
        '<td>' + escapeHtml(feature.name || feature.feature || '-') + '</td>' +
        '<td><span class="pill ' + cls + '">' + escapeHtml(status) + '</span></td>' +
        '<td>' + (feature.dashboard ? 'yes' : 'no') + '</td>' +
        '<td class="mono muted">' + escapeHtml(evidence) + '</td>' +
      '</tr>';
    }).join('');
  }

  function loadRoles() {
    return api('/api/rbac/roles')
      .then(function (payload) {
        state.roles = payload.roles || [];
        renderRoles();
        renderRoleSelect();
      })
      .catch(function (err) {
        var cards = el('roleCards');
        if (cards) cards.innerHTML = '<div class="empty">Roles unavailable (' + escapeHtml(err.message) + ')</div>';
      });
  }

  function renderRoles() {
    var cards = el('roleCards');
    if (!cards) return;
    if (!state.roles.length) {
      cards.innerHTML = '<div class="empty">No roles defined.</div>';
      return;
    }
    cards.innerHTML = state.roles.map(function (role) {
      var features = role.default_features || [];
      return '<article class="card">' +
        '<div class="card-head">' +
          '<div class="card-icon">' + escapeHtml(String(role.label || role.key).slice(0, 2).toUpperCase()) + '</div>' +
          '<div><div class="card-title">' + escapeHtml(role.label || role.key) + '</div>' +
          '<div class="card-desc">' + escapeHtml(role.description || '') + '</div></div>' +
          '<span class="pill">' + escapeHtml(role.key) + '</span>' +
        '</div>' +
        '<div class="meta"><span>level ' + escapeHtml(role.level) + '</span><span>' + escapeHtml(role.user_count || 0) + ' users</span></div>' +
        '<div class="chip-list">' + features.slice(0, 14).map(function (key) {
          return '<span>' + escapeHtml(key) + '</span>';
        }).join('') + (features.length > 14 ? '<span>+' + (features.length - 14) + '</span>' : '') + '</div>' +
      '</article>';
    }).join('');
  }

  function renderRoleSelect() {
    var select = el('uRole');
    if (!select) return;
    var options = [
      { value: 'viewer', label: 'Viewer - read only' },
      { value: 'analyst', label: 'Analyst - triage, scans, policy' },
      { value: 'editor', label: 'Editor - alias of analyst' },
      { value: 'admin', label: 'Admin - full control' },
      { value: 'api', label: 'API service - read only' }
    ];
    state.roles.forEach(function (role) {
      if (role.key === 'viewer') return;
      options.forEach(function (option) { if (option.value === role.key) return; });
    });
    select.innerHTML = options.map(function (option) {
      return '<option value="' + escapeHtml(option.value) + '">' + escapeHtml(option.label) + '</option>';
    }).join('');
  }

  /* -------------------------------------------------------------- users */
  function loadUsers() {
    return api('/api/rbac/users')
      .then(function (payload) {
        state.users = payload.users || [];
        state.roles = payload.roles || state.roles;
        renderUsers();
        renderRoleSelect();
      })
      .catch(function (err) {
        var body = el('usersBody');
        if (body) {
          body.innerHTML = '<tr><td colspan="6" class="empty">User management needs the admin role (' + escapeHtml(err.message) + ')</td></tr>';
        }
        var form = el('userFormPanel');
        if (form) form.hidden = true;
      });
  }

  function renderUsers() {
    var body = el('usersBody');
    if (!body) return;
    if (!state.users.length) {
      body.innerHTML = '<tr><td colspan="6" class="empty">No users yet - create the first one above.</td></tr>';
      return;
    }
    body.innerHTML = state.users.map(function (user) {
      var chips = [];
      (user.features || []).forEach(function (key) { chips.push('<span class="allow">' + escapeHtml(key) + '</span>'); });
      (user.restrictions || []).forEach(function (key) { chips.push('<span class="deny">-' + escapeHtml(key) + '</span>'); });
      var effective = user.effective_features || {};
      var grantedCount = Object.keys(effective).filter(function (key) { return effective[key]; }).length;
      var statusClass = user.status === 'active' ? 'online' : 'disabled';
      return '<tr>' +
        '<td><div class="user-name">' + escapeHtml(user.name || user.username) + '</div>' +
          '<div class="user-sub">' + escapeHtml(user.username) + (user.email ? ' · ' + escapeHtml(user.email) : '') + '</div></td>' +
        '<td>' + escapeHtml(user.role_label || user.role) + '</td>' +
        '<td><span class="pill ' + statusClass + '">' + escapeHtml(user.status || 'active') + '</span></td>' +
        '<td><div class="chip-list">' + chips.slice(0, 6).join('') +
          (chips.length > 6 ? '<span>+' + (chips.length - 6) + '</span>' : '') + '</div>' +
          '<div class="user-sub">' + grantedCount + ' feature(s) effective</div></td>' +
        '<td class="mono">' + escapeHtml(user.last_login || 'never') + '</td>' +
        '<td><div class="row-actions">' +
          '<button class="btn tiny" data-user-edit="' + escapeHtml(user.id) + '">Edit</button>' +
          '<button class="btn tiny" data-user-token="' + escapeHtml(user.id) + '">Rotate token</button>' +
          '<button class="btn tiny" data-user-toggle="' + escapeHtml(user.id) + '" data-user-status="' + escapeHtml(user.status) + '">' +
            (user.status === 'active' ? 'Disable' : 'Enable') + '</button>' +
          '<button class="btn tiny" data-user-delete="' + escapeHtml(user.id) + '">Delete</button>' +
        '</div></td>' +
      '</tr>';
    }).join('');
  }

  function renderGrantGrid() {
    var target = el('uFeatures');
    if (!target) return;
    if (!state.features.length) {
      target.innerHTML = '<div class="empty">Loading features…</div>';
      return;
    }
    var user = currentUser();
    target.innerHTML = state.features.map(function (feature) {
      var mode = 'inherit';
      if (user && (user.restrictions || []).indexOf(feature.key) >= 0) mode = 'deny';
      else if (user && (user.features || []).indexOf(feature.key) >= 0) mode = 'allow';
      var defaults = (feature.default_roles || []).join(', ') || 'none';
      return '<div class="grant">' +
        '<div class="grant-meta">' +
          '<div class="grant-name">' + escapeHtml(feature.label) + '</div>' +
          '<div class="grant-key">' + escapeHtml(feature.key) + ' · default: ' + escapeHtml(defaults) + '</div>' +
        '</div>' +
        '<select aria-label="Access mode for ' + escapeHtml(feature.label || feature.key) + '" class="' + (mode === 'allow' ? 'allow' : (mode === 'deny' ? 'deny' : '')) + '" data-grant="' + escapeHtml(feature.key) + '">' +
          '<option value="inherit"' + (mode === 'inherit' ? ' selected' : '') + '>inherit</option>' +
          '<option value="allow"' + (mode === 'allow' ? ' selected' : '') + '>allow</option>' +
          '<option value="deny"' + (mode === 'deny' ? ' selected' : '') + '>deny</option>' +
        '</select>' +
      '</div>';
    }).join('');
  }

  function currentUser() {
    if (!state.editing) return null;
    for (var i = 0; i < state.users.length; i += 1) {
      if (state.users[i].id === state.editing) return state.users[i];
    }
    return null;
  }

  function collectGrants() {
    var features = [];
    var restrictions = [];
    var selects = document.querySelectorAll('#uFeatures select[data-grant]');
    for (var i = 0; i < selects.length; i += 1) {
      var key = selects[i].getAttribute('data-grant');
      var value = selects[i].value;
      if (value === 'allow') features.push(key);
      else if (value === 'deny') restrictions.push(key);
    }
    return { features: features, restrictions: restrictions };
  }

  function resetUserForm() {
    state.editing = null;
    if (el('uUsername')) el('uUsername').value = '';
    if (el('uName')) el('uName').value = '';
    if (el('uEmail')) el('uEmail').value = '';
    if (el('uRole')) el('uRole').value = 'viewer';
    if (el('userFormTitle')) el('userFormTitle').textContent = 'Create user';
    if (el('userFormHint')) el('userFormHint').textContent = 'A token is generated when the user is created.';
    if (el('uSave')) el('uSave').textContent = 'Create user';
    if (el('uCancel')) el('uCancel').hidden = true;
    renderGrantGrid();
  }

  function showToken(value, message) {
    if (!value) return;
    if (el('tokenValue')) el('tokenValue').textContent = value;
    var box = el('tokenBox');
    if (box) box.hidden = false;
    toast(message || 'Token generated - copy it now', 'ok');
  }

  function saveUser() {
    var username = (el('uUsername') || {}).value || '';
    var payload = {
      username: username.trim(),
      name: ((el('uName') || {}).value || '').trim(),
      email: ((el('uEmail') || {}).value || '').trim(),
      role: (el('uRole') || {}).value || 'viewer'
    };
    var grants = collectGrants();
    payload.features = grants.features;
    payload.restrictions = grants.restrictions;
    if (!payload.username) {
      toast('Username is required', 'error');
      return;
    }
    var button = el('uSave');
    if (button) button.disabled = true;
    var request = state.editing
      ? api('/api/rbac/users/' + encodeURIComponent(state.editing), { method: 'PATCH', body: payload })
      : api('/api/rbac/users', { method: 'POST', body: payload });
    request.then(function (response) {
      if (response && response.token) {
        showToken(response.token, state.editing ? 'Token rotated - copy it now' : 'User created - copy the token now');
      } else {
        toast('User saved', 'ok');
      }
      resetUserForm();
      return loadUsers();
    }).catch(function (err) {
      toast('Save failed: ' + err.message, 'error');
    }).finally(function () {
      if (button) button.disabled = false;
    });
  }

  /* ----------------------------------------------------------- settings */
  function loadSettings() {
    return api('/api/settings')
      .then(function (payload) {
        state.settings = payload;
        renderSettings();
      })
      .catch(function (err) {
        var cards = el('settingsCards');
        if (cards) cards.innerHTML = '<div class="empty">Settings unavailable (' + escapeHtml(err.message) + ')</div>';
      });
  }

  function renderSettings() {
    var cards = el('settingsCards');
    if (!cards || !state.settings) return;
    var settings = state.settings;
    var alerting = settings.alerting || {};
    var detection = settings.detection || {};
    var compliance = settings.compliance || {};
    var scanners = (settings.external_scanners || {}).available || {};
    var available = Object.keys(scanners).filter(function (key) { return scanners[key]; });
    var canEdit = canAdmin() || state.role === 'analyst';
    var controls = canEdit ? '' : '<div class="muted">Read-only - admin or analyst role required to change settings.</div>';
    cards.innerHTML =
      '<article class="card">' +
        '<div class="card-head"><div class="card-icon">' + spriteIcon('i-bell', 15) + '</div><div>' +
          '<div class="card-title">Alerting</div>' +
          '<div class="card-desc">Severity threshold and notification channels</div></div></div>' +
        '<div class="form-grid">' +
          '<label>Enabled<select id="sAlertEnabled"><option value="true"' + (alerting.enabled !== false ? ' selected' : '') + '>yes</option><option value="false"' + (alerting.enabled === false ? ' selected' : '') + '>no</option></select></label>' +
          '<label>Min severity<select id="sMinSeverity">' +
            ['low', 'medium', 'high', 'critical'].map(function (level) {
              return '<option value="' + level + '"' + (alerting.min_severity === level ? ' selected' : '') + '>' + level + '</option>';
            }).join('') + '</select></label>' +
          '<label>Email<select id="sEmailEnabled"><option value="true"' + (alerting.email_enabled !== false ? ' selected' : '') + '>yes</option><option value="false"' + (alerting.email_enabled === false ? ' selected' : '') + '>no</option></select></label>' +
        '</div>' +
        '<div class="form-actions"><button class="btn primary tiny" data-save-settings="alerting">Save alerting</button></div>' +
        controls +
      '</article>' +
      '<article class="card">' +
        '<div class="card-head"><div class="card-icon">' + spriteIcon('i-sliders', 15) + '</div><div>' +
          '<div class="card-title">Detection</div>' +
          '<div class="card-desc">Entropy, ML detection and credential verification</div></div></div>' +
        '<div class="form-grid">' +
          '<label>Entropy<select id="sEntropy"><option value="true"' + (detection.enable_entropy !== false ? ' selected' : '') + '>on</option><option value="false"' + (detection.enable_entropy === false ? ' selected' : '') + '>off</option></select></label>' +
          '<label>ML detection<select id="sMl"><option value="true"' + (detection.enable_ml_detection !== false ? ' selected' : '') + '>on</option><option value="false"' + (detection.enable_ml_detection === false ? ' selected' : '') + '>off</option></select></label>' +
          '<label>Verify credentials<select id="sVerify"><option value="true"' + (detection.verify_credentials === true ? ' selected' : '') + '>on</option><option value="false"' + (detection.verify_credentials !== true ? ' selected' : '') + '>off</option></select></label>' +
          '<label>Entropy threshold<input type="number" step="0.1" min="0" id="sThreshold" value="' + escapeHtml(detection.entropy_threshold !== undefined ? detection.entropy_threshold : 3.5) + '"></label>' +
        '</div>' +
        '<div class="form-actions"><button class="btn primary tiny" data-save-settings="detection">Save detection</button></div>' +
      '</article>' +
      '<article class="card">' +
        '<div class="card-head"><div class="card-icon">' + spriteIcon('i-badge-check', 15) + '</div><div>' +
          '<div class="card-title">Compliance</div>' +
          '<div class="card-desc">Frameworks that are evaluated for this deployment</div></div></div>' +
        '<div class="form-grid">' +
          ['gdpr', 'soc2', 'hipaa', 'pci_dss'].map(function (framework) {
            var key = framework + '_enabled';
            var value = compliance[key] !== false;
            return '<label>' + framework + '<select data-compliance="' + key + '"><option value="true"' + (value ? ' selected' : '') + '>on</option><option value="false"' + (!value ? ' selected' : '') + '>off</option></select></label>';
          }).join('') +
        '</div>' +
        '<div class="form-actions"><button class="btn primary tiny" data-save-settings="compliance">Save compliance</button></div>' +
      '</article>' +
      '<article class="card">' +
        '<div class="card-head"><div class="card-icon">' + spriteIcon('i-cpu', 15) + '</div><div>' +
          '<div class="card-title">Environment</div>' +
          '<div class="card-desc">Real state of this machine - nothing is assumed</div></div></div>' +
        '<div class="meta">' +
          '<span>scanners installed: ' + available.length + '</span>' +
          '<span>github token: ' + ((settings.github || {}).token_configured ? 'configured' : 'missing') + '</span>' +
          '<span>webhook secret: ' + ((settings.github || {}).webhook_secret_configured ? 'configured' : 'missing') + '</span>' +
          '<span>slack: ' + ((settings.notifications || {}).slack_enabled ? 'on' : 'off') + '</span>' +
          '<span>teams: ' + ((settings.notifications || {}).teams_enabled ? 'on' : 'off') + '</span>' +
        '</div>' +
        (available.length ? '<div class="chip-list">' + available.map(function (key) { return '<span>' + escapeHtml(key) + '</span>'; }).join('') + '</div>'
          : '<div class="muted">No external scanner binary is installed - those pages report the real gap instead of faking success.</div>') +
      '</article>';
  }

  function saveSettings(section) {
    var body = {};
    if (section === 'alerting') {
      body.alerting = {
        enabled: (el('sAlertEnabled') || {}).value === 'true',
        min_severity: (el('sMinSeverity') || {}).value || 'medium',
        email_enabled: (el('sEmailEnabled') || {}).value === 'true'
      };
    } else if (section === 'detection') {
      body.detection = {
        enable_entropy: (el('sEntropy') || {}).value === 'true',
        enable_ml_detection: (el('sMl') || {}).value === 'true',
        verify_credentials: (el('sVerify') || {}).value === 'true',
        entropy_threshold: parseFloat((el('sThreshold') || {}).value || '3.5')
      };
    } else if (section === 'compliance') {
      body.compliance = {};
      var selects = document.querySelectorAll('[data-compliance]');
      for (var i = 0; i < selects.length; i += 1) {
        body.compliance[selects[i].getAttribute('data-compliance')] = selects[i].value === 'true';
      }
    }
    api('/api/settings/alert', { method: 'POST', body: body })
      .then(function () {
        toast('Settings saved', 'ok');
        return loadSettings();
      })
      .catch(function (err) { toast('Save failed: ' + err.message, 'error'); });
  }

  /* ------------------------------------------------------------- events */
  document.addEventListener('click', function (event) {
    var target = event.target;
    if (!target || !target.getAttribute) return;

    // Gate all user CRUD operations behind Super Admin role.
    // Admin can view the control plane but cannot create/edit/delete accounts.
    if (target.getAttribute('data-user-edit') ||
        target.getAttribute('data-user-token') ||
        target.getAttribute('data-user-toggle') ||
        target.getAttribute('data-user-delete')) {
      if (!isSuperAdminAccount(state)) {
        toast('Super Admin required for user management.', 'error');
        return;
      }
    }

    var tab = target.getAttribute('data-feature-tab');
    if (tab) { switchFeatureTab(tab); return; }
    var utab = target.getAttribute('data-user-tab');
    if (utab) { switchUserTab(utab); return; }
    var stab = target.getAttribute('data-settings-tab');
    if (stab) { switchSettingsTab(stab); return; }

    var editKey = target.getAttribute('data-edit');
    if (editKey) {
      var editor = el('editor-' + editKey);
      if (editor) editor.classList.toggle('open');
      return;
    }

    var saveKey = target.getAttribute('data-save');
    if (saveKey) {
      var editorNode = el('editor-' + saveKey);
      if (!editorNode) return;
      var payload = {};
      var inputs = editorNode.querySelectorAll('input');
      for (var j = 0; j < inputs.length; j += 1) {
        var field = inputs[j].getAttribute('data-field');
        var value = inputs[j].value;
        if (field === 'port') payload.port = parseInt(value, 10) || 0;
        else if (field) payload[field] = value;
      }
      target.disabled = true;
      api('/api/gateway/services/' + encodeURIComponent(saveKey), { method: 'POST', body: payload })
        .then(function () {
          toast('Service updated', 'ok');
          return load();
        })
        .catch(function (err) { toast('Update failed: ' + err.message, 'error'); })
        .finally(function () { target.disabled = false; });
      return;
    }

    var featureKey = target.getAttribute('data-feature-toggle');
    if (featureKey) {
      var enabled = target.getAttribute('data-feature-enabled') === '1';
      target.disabled = true;
      api('/api/rbac/features', { method: 'POST', body: { key: featureKey, enabled: enabled } })
        .then(function () {
          toast('Feature ' + (enabled ? 'enabled' : 'disabled'), 'ok');
          return loadFeatures();
        })
        .catch(function (err) { toast('Update failed: ' + err.message, 'error'); })
        .finally(function () { target.disabled = false; });
      return;
    }

    var gwKey = target.getAttribute('data-gw-toggle');
    if (gwKey) {
      // Map display key to actual route path
      var gwPathMap = { gitshield: '/', audit: '/audit', 'audit-ui': '/audit-ui', app: '/app', monitor: '/monitor' };
      var gwPath = gwPathMap[gwKey] || '/' + gwKey;
      var gwEnabled = target.getAttribute('data-gw-enabled') === '1';
      var newEnabled = !gwEnabled;
      target.disabled = true;
      api('/api/gateway/routes/toggle', { method: 'POST', body: { path: gwPath, enabled: newEnabled } })
        .then(function (resp) {
          target.setAttribute('data-gw-enabled', newEnabled ? '1' : '0');
          target.textContent = newEnabled ? 'On' : 'Off';
          target.className = 'btn tiny ' + (newEnabled ? 'primary' : '');
          target.disabled = false;
          try { localStorage.setItem('gw_' + gwKey, newEnabled ? '1' : '0'); } catch (e) {}
          toast('Gateway route ' + gwPath + ' ' + (newEnabled ? 'enabled' : 'disabled'), 'ok');
        })
        .catch(function (err) {
          target.disabled = false;
          toast('Route toggle failed: ' + (err && err.message ? err.message : String(err)), 'error');
        });
      return;
    }

    var userEdit = target.getAttribute('data-user-edit');
    if (userEdit) {
      state.editing = userEdit;
      var user = null;
      for (var u = 0; u < state.users.length; u += 1) {
        if (state.users[u].id === userEdit) { user = state.users[u]; break; }
      }
      if (!user) return;
      if (el('uUsername')) el('uUsername').value = user.username;
      if (el('uName')) el('uName').value = user.name || '';
      if (el('uEmail')) el('uEmail').value = user.email || '';
      if (el('uRole')) el('uRole').value = user.role;
      if (el('userFormTitle')) el('userFormTitle').textContent = 'Edit ' + user.username;
      if (el('userFormHint')) el('userFormHint').textContent = 'Change the role or the per-feature grants, then save.';
      if (el('uSave')) el('uSave').textContent = 'Save changes';
      if (el('uCancel')) el('uCancel').hidden = false;
      renderGrantGrid();
      var panel = el('userFormPanel');
      if (panel) panel.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
      return;
    }

    var userToken = target.getAttribute('data-user-token');
    if (userToken) {
      if (!window.confirm('Issue a new token for this user? The previous token stops working.')) return;
      target.disabled = true;
      api('/api/rbac/users/' + encodeURIComponent(userToken) + '/token', { method: 'POST' })
        .then(function (response) {
          showToken(response.token, 'New token issued - copy it now');
          return loadUsers();
        })
        .catch(function (err) { toast('Token rotation failed: ' + err.message, 'error'); })
        .finally(function () { target.disabled = false; });
      return;
    }

    var userToggle = target.getAttribute('data-user-toggle');
    if (userToggle) {
      var currentStatus = target.getAttribute('data-user-status');
      var nextStatus = currentStatus === 'active' ? 'disabled' : 'active';
      target.disabled = true;
      api('/api/rbac/users/' + encodeURIComponent(userToggle), { method: 'PATCH', body: { status: nextStatus } })
        .then(function () {
          toast('User ' + nextStatus, 'ok');
          return loadUsers();
        })
        .catch(function (err) { toast('Update failed: ' + err.message, 'error'); })
        .finally(function () { target.disabled = false; });
      return;
    }

    var userDelete = target.getAttribute('data-user-delete');
    if (userDelete) {
      if (!window.confirm('Delete this user permanently? The account and its token stop working immediately.')) return;
      target.disabled = true;
      api('/api/rbac/users/' + encodeURIComponent(userDelete), { method: 'DELETE', body: { purge: true } })
        .then(function () {
          toast('User deleted', 'ok');
          resetUserForm();
          return loadUsers();
        })
        .catch(function (err) { toast('Delete failed: ' + err.message, 'error'); })
        .finally(function () { target.disabled = false; });
      return;
    }

    var settingsSection = target.getAttribute('data-save-settings');
    if (settingsSection) {
      saveSettings(settingsSection);
      return;
    }
  });

  function isAdminAccount(payload) {
    if (!payload) return false;
    var role = payload.role || (payload.user && payload.user.role) || '';
    role = String(role).toLowerCase();
    return role === 'admin' || role === 'super_admin' || role === 'superadmin';
  }

  function isSuperAdminAccount(payload) {
    if (!payload) return false;
    var role = payload.role || (payload.user && payload.user.role) || '';
    role = String(role).toLowerCase();
    return role === 'super_admin' || role === 'superadmin';
  }

  // The control plane (settings, features, user accounts) is Super Admin only.
  // Non-admins get an access notice and no control-plane data is requested.
  function guardSuperAdmin() {
    if (!token()) {
      window.location.replace('/login?next=/super-admin-dashboard');
      return Promise.resolve(false);
    }
    return api('/api/auth/me')
      .then(function (me) {
        state.role = String(me && me.role || 'viewer').toLowerCase();
        if (isAdminAccount(me)) return true;
        showAccessDenied(state.role);
        return false;
      })
      .catch(function (err) {
        showAccessDenied('not signed in', err && err.message);
        return false;
      });
  }

  function showAccessDenied(role, detail) {
    document.body.classList.add('restricted');
    var denied = el('accessDenied');
    if (denied) denied.classList.remove('hidden');
    var note = el('accessDeniedRole');
    if (note) {
      note.textContent = 'Signed in role: ' + role + (detail ? ' (' + detail + ')' : '');
    }
    var rail = el('railStatusText');
    if (rail) rail.textContent = 'super admin only';
    var dot = el('railStatus');
    if (dot) {
      var dotNode = dot.querySelector('.dot');
      if (dotNode) dotNode.className = 'dot warn';
    }
  }

  document.addEventListener('DOMContentLoaded', function () {
    var refresh = el('refreshBtn');
    if (refresh) refresh.addEventListener('click', function () { loadAll(); toast('Refreshed'); });
    var refreshMonitor = el('refreshMonitorBtn');
    if (refreshMonitor) refreshMonitor.addEventListener('click', function () { loadMonitorSnapshot(); toast('Monitor snapshot refreshed'); });
    initEnterpriseNav();
    initCommandPalette();
    initWorkspaceHub();
    var signOut = el('signOutBtn');
    if (signOut) signOut.addEventListener('click', function () {
      TOKEN_KEYS.forEach(function (key) { try { localStorage.removeItem(key); } catch (e) {} });
      window.location.replace('/login');
    });
    var save = el('uSave');
    if (save) save.addEventListener('click', function () {
      if (!isSuperAdminAccount(state)) {
        toast('Super Admin required for user management.', 'error');
        return;
      }
      saveUser();
    });
    var cancel = el('uCancel');
    if (cancel) cancel.addEventListener('click', resetUserForm);
    var copy = el('tokenCopy');
    if (copy) {
      copy.addEventListener('click', function () {
        var value = el('tokenValue') ? el('tokenValue').textContent : '';
        if (!value) return;
        if (navigator.clipboard && navigator.clipboard.writeText) {
          navigator.clipboard.writeText(value).then(function () { toast('Token copied', 'ok'); });
        } else {
          toast('Copy the token manually', 'error');
        }
      });
    }
    var close = el('tokenClose');
    if (close) close.addEventListener('click', function () { if (el('tokenBox')) el('tokenBox').hidden = true; });

    guardSuperAdmin().then(function (allowed) {
      if (!allowed) return;
      loadAll();
      window.setInterval(load, 30000);
    });
  });

  function fmtNum(v) {
    var n = Number(v);
    return Number.isFinite(n) ? String(n) : '-';
  }

  function sevPill(sev) {
    var s = String(sev || 'unknown').toLowerCase();
    var cls = s === 'critical' ? 'pill bad' : (s === 'high' ? 'pill warn' : (s === 'medium' ? 'pill warn' : 'pill'));
    return '<span class="' + cls + '">' + escapeHtml(s) + '</span>';
  }

  async function loadMonitorSnapshot() {
    var meta = el('monitorSnapshotMeta');
    var cards = el('monitorStatCards');
    var body = el('monitorFindingsBody');
    if (!meta && !cards && !body) return;
    try {
      var results = await Promise.allSettled([
        api('/api/stats'),
        api('/api/findings?limit=8'),
        api('/api/dark-web/alerts?limit=1')
      ]);
      var stats = results[0].status === 'fulfilled' ? (results[0].value || {}) : null;
      var findingsPayload = results[1].status === 'fulfilled' ? (results[1].value || {}) : null;
      var darkPayload = results[2].status === 'fulfilled' ? (results[2].value || {}) : null;
      var findings = [];
      if (Array.isArray(findingsPayload)) findings = findingsPayload;
      else if (findingsPayload && Array.isArray(findingsPayload.findings)) findings = findingsPayload.findings;
      else if (findingsPayload && Array.isArray(findingsPayload.items)) findings = findingsPayload.items;

      var darkCount = 0;
      if (Array.isArray(darkPayload)) darkCount = darkPayload.length;
      else if (darkPayload && Array.isArray(darkPayload.alerts)) darkCount = darkPayload.alerts.length;
      else if (darkPayload && typeof darkPayload.total === 'number') darkCount = darkPayload.total;

      if (cards) {
        var total = stats ? (stats.total_findings ?? stats.findings_total ?? stats.total ?? '-') : '-';
        var openCount = stats ? (stats.open_findings ?? stats.open ?? stats.active_findings ?? '-') : '-';
        var critical = stats ? (stats.critical_findings ?? stats.critical ?? (stats.by_severity && stats.by_severity.critical) ?? '-') : '-';
        var scans = stats ? (stats.total_scans ?? stats.scans ?? '-') : '-';
        function kpiCard(icon, color, label, value, isBad) {
          return '<div class="kpi">'
            + '<span class="kpi-icon ' + color + '"><svg class="icon" width="17" height="17"><use href="#' + icon + '"/></svg></span>'
            + '<span class="kpi-body">'
            + '<span class="kpi-value' + (isBad ? ' bad' : '') + '">' + escapeHtml(fmtNum(value)) + '</span>'
            + '<span class="kpi-label">' + escapeHtml(label) + '</span>'
            + '</span></div>';
        }
        var criticalNum = Number(critical);
        var highCount = stats ? (stats.high_count != null ? stats.high_count : (stats.by_severity && stats.by_severity.high != null ? stats.by_severity.high : '-')) : '-';
        var repos = stats ? (stats.total_repos != null ? stats.total_repos : '-') : '-';
        cards.innerHTML = ''
          + kpiCard('i-database', '', 'Total findings', total, false)
          + kpiCard('i-shield-alert', 'red', 'Critical', critical, Number.isFinite(criticalNum) && criticalNum > 0)
          + kpiCard('i-alert-triangle', 'amber', 'High', highCount, false)
          + kpiCard('i-search', 'blue', 'Repositories', repos, false)
          + kpiCard('i-eye-off', '', 'Dark web alerts', darkCount, false);
      }

      if (body) {
        if (!findings.length) {
          body.innerHTML = '<tr><td colspan="5" class="empty">No findings returned by monitor API.</td></tr>';
        } else {
          body.innerHTML = findings.slice(0, 8).map(function (f) {
            var sev = f.severity || f.level || 'unknown';
            var rule = f.rule_id || f.rule || f.detector || f.category || '-';
            var repo = f.repo_name || f.repository || f.repo || '-';
            var file = f.file_path || f.path || f.filename || '-';
            var status = f.status || f.state || 'open';
            return '<tr>'
              + '<td>' + sevPill(sev) + '</td>'
              + '<td><code>' + escapeHtml(String(rule)) + '</code></td>'
              + '<td>' + escapeHtml(String(repo)) + '</td>'
              + '<td class="muted">' + escapeHtml(String(file)) + '</td>'
              + '<td>' + escapeHtml(String(status)) + '</td>'
              + '</tr>';
          }).join('');
        }
      }

      // Animated dashboard layer: count-up KPIs, severity donut + bars, trend
      if (cards) {
        cards.querySelectorAll('.kpi-value').forEach(function (node) {
          var n = parseFloat(String(node.textContent).replace(/[^0-9.\-]/g, ''));
          if (isFinite(n) && n > 0) animateCount(node, Math.round(n), 900);
        });
      }
      var sevCounts = getSeverityCounts(stats);
      if (sevCounts) {
        renderDonut(sevCounts);
        renderBars(sevCounts);
      } else {
        // Fallback: aggregate severities from a wider findings fetch
        api('/api/findings?limit=100').then(function (fp) {
          var rows2 = saRows(fp);
          var agg = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
          rows2.forEach(function (f) {
            var s = String(f.severity || '').toLowerCase();
            if (agg[s] !== undefined) agg[s] += 1;
          });
          renderDonut(agg);
          renderBars(agg);
        }).catch(function () { /* charts stay empty; KPIs still shown */ });
      }
      renderDashTrend();

      if (meta) {
        var ts = new Date();
        var parts = [];
        parts.push('Updated ' + ts.toLocaleTimeString());
        if (!stats) parts.push('stats unavailable');
        if (!findingsPayload) parts.push('findings unavailable');
        meta.textContent = parts.join(' • ');
      }
    } catch (err) {
      if (meta) meta.textContent = 'Monitor snapshot unavailable: ' + err.message;
      if (cards) cards.innerHTML = '<div class="empty">Monitor stats unavailable.</div>';
      if (body) body.innerHTML = '<tr><td colspan="5" class="empty">Monitor findings unavailable.</td></tr>';
    }
  }


  /* ------------------------------------------------- enterprise nav */
  var NAV = {
    modules: [],          // flattened SA_MODULES (command palette)
    currentView: 'services',
    currentModule: 'dashboard'
  };

  function initEnterpriseNav() {
    // Accordion categories (Monitor / Response / Governance): click toggles
    // the sub-category panel and shows the category view.
    document.querySelectorAll('.rail-link[data-accordion-parent]').forEach(function (cat) {
      cat.addEventListener('click', function (e) {
        e.preventDefault();
        var group = cat.parentElement;
        var panel = group.querySelector('.rail-sub');
        var isOpen = !!panel && !group.classList.contains('collapsed');

        // Close all other accordion panels
        document.querySelectorAll('.rail-group').forEach(function (g) {
          if (g !== group) {
            var p = g.querySelector('.rail-sub');
            if (p) g.classList.add('collapsed');
          }
        });

        if (panel) {
          group.classList.toggle('collapsed', isOpen);
          cat.setAttribute('aria-expanded', String(!isOpen));
        }
        if (!isOpen) {
          var view = cat.getAttribute('data-view');
          if (view && el(view)) showView(view, true);
          closeRailDrawer();
        }
      });
    });

    // Sub-category links (rail): open the module INLINE - no iframe, no
    // separate page. Launcher cards get their own bindings in renderSaGrids.
    document.querySelectorAll('.rail-sub-link[data-sa-module]').forEach(function (link) {
      link.addEventListener('click', function (e) {
        e.preventDefault();
        var cat = link.getAttribute('data-sa-cat');
        var mod = link.getAttribute('data-sa-module');
        if (cat && mod) openSaModule(cat, mod, true);
        closeRailDrawer();
      });
    });

    // Mobile drawer
    var openBtn = el('railOpenBtn');
    var closeBtn = el('railCloseBtn');
    var backdrop = el('railBackdrop');
    if (openBtn) openBtn.addEventListener('click', openRailDrawer);
    if (closeBtn) closeBtn.addEventListener('click', closeRailDrawer);
    if (backdrop) backdrop.addEventListener('click', closeRailDrawer);

    // Initial route from hash
    syncFromHash();
    window.addEventListener('hashchange', syncFromHash);
  }

  function openRailDrawer() {
    var rail = el('rail');
    var backdrop = el('railBackdrop');
    if (rail) rail.classList.add('open');
    if (backdrop) backdrop.hidden = false;
  }

  function closeRailDrawer() {
    var rail = el('rail');
    var backdrop = el('railBackdrop');
    if (rail) rail.classList.remove('open');
    if (backdrop) backdrop.hidden = true;
  }

  function showView(view, updateHash) {
    if (!view) view = 'services';
    var target = el(view);
    if (!target) return;
    NAV.currentView = view;
    document.querySelectorAll('.section').forEach(function (sec) {
      sec.classList.toggle('active', sec.id === view);
    });
    document.querySelectorAll('.rail-link[data-view]').forEach(function (link) {
      link.classList.toggle('active', link.getAttribute('data-view') === view);
    });
    // Open the accordion group containing the active view, close others.
    document.querySelectorAll('.rail-group').forEach(function (g) {
      var panel = g.querySelector('.rail-sub');
      var cat = g.querySelector('.rail-link[data-accordion-parent]');
      if (!panel || !cat) return;
      var anyActive = cat.getAttribute('data-view') === view;
      if (!anyActive) {
        panel.querySelectorAll('.rail-sub-link[data-sa-cat]').forEach(function (sl) {
          if (sl.classList.contains('active')) anyActive = true;
        });
      }
      g.classList.toggle('collapsed', !anyActive);
      cat.setAttribute('aria-expanded', String(anyActive));
    });
    if (view === 'workspaces') {
      loadWorkspaceStatus();
    }
    if (view === 'services') {
      loadClientStatus();
    }
    var title = target.getAttribute('data-view-title') || 'Control Plane';
    var subtitle = target.getAttribute('data-view-sub') || '';
    var pageTitle = el('pageTitle');
    var pageSubtitle = el('pageSubtitle');
    var crumb = el('breadcrumbCurrent');
    if (pageTitle) pageTitle.textContent = title;
    if (pageSubtitle) pageSubtitle.textContent = subtitle;
    if (crumb) crumb.textContent = title;
    if (updateHash) {
      var hash = '#' + view;
      if (SA_CATS.indexOf(view) >= 0 && SA_CURRENT[view]) hash += '/' + SA_CURRENT[view];
      if (window.location.hash !== hash) {
        history.replaceState(null, '', hash);
      }
    }
    window.scrollTo({ top: 0, behavior: 'auto' });
  }

  // ===========================================================================
  // SA MODULE CONSOLIDATION (2026-12-27)
  // The 26 Monitor modules merged into the main categories - user-directed:
  //   Monitor    -> Dashboard (animated) + Findings, Dark Web, User Activity,
  //                 Scan History, Detection Rules, Observability, Coverage &
  //                 Gaps, Push Protection (inline sub-views)
  //   Response   -> Incident Campaigns, SLA & On-call, Remediation, Alert
  //                 Suppression, Credential Rotation, Post-Incident Review
  //   Governance -> Audit Log, Evidence & SBOM, Compliance, NHI Governance
  //   Users & Roles -> + Offboarded tab    |  Features -> + Cross-Check tab
  //   Settings -> + Integrations tab       |  Services -> + Client & Pipeline
  // No iframes, no separate pages: every sub-category opens INLINE and loads
  // real API data. Old /monitor bookmarks are redirected via SA_LEGACY.
  // ===========================================================================
  var SA_CATS = ['monitor', 'response', 'governance'];
  var SA_MODULES = {
    monitor: [
      { key: 'findings', label: 'Findings', icon: 'i-alert-triangle', seq: '02', endpoint: '/api/findings?limit=25', kind: 'findings', desc: 'Triage, investigate and resolve leaked-secret findings.' },
      { key: 'darkweb', label: 'Dark Web', icon: 'i-eye-off', seq: '03', endpoint: '/api/dark-web-alerts', kind: 'rows', desc: 'Dark-web exposure alerts and correlation with findings.' },
      { key: 'activity', label: 'User Activity', icon: 'i-zap', seq: '04', endpoint: '/api/activity/events?limit=50', kind: 'rows', desc: 'Live user activity stream across monitored repositories.' },
      { key: 'scans', label: 'Scan History', icon: 'i-search', seq: '05', endpoint: '/api/scans', kind: 'rows', desc: 'Scan runs, execution status and repository coverage.' },
      { key: 'rules', label: 'Detection Rules', icon: 'i-sliders', seq: '06', endpoint: '/api/detection/rules', kind: 'rows', desc: 'Detection rules, custom patterns and sensitivity tuning.' },
      { key: 'observability', label: 'Observability', icon: 'i-activity', seq: '07', endpoint: '/api/health/detailed', kind: 'obj', desc: 'Service health, throughput and pipeline metrics.' },
      { key: 'coverage', label: 'Coverage & Gaps', icon: 'i-target', seq: '08', endpoint: '/api/coverage/report', kind: 'obj', desc: 'Monitored repository coverage and detection blind spots.' },
      { key: 'pushprotection', label: 'Push Protection', icon: 'i-git-commit', seq: '09', endpoint: null, kind: 'action', desc: 'Pre-commit/pre-push gate - test the scan pipeline on sample content.' }
    ],
    response: [
      { key: 'incidents', label: 'Incident Campaigns', icon: 'i-flag', seq: '01', endpoint: '/api/incidents', kind: 'rows', desc: 'Group related leaks into incident campaigns and assign owners.' },
      { key: 'sla', label: 'SLA & On-call', icon: 'i-clock', seq: '02', endpoint: '/api/sla/report', kind: 'obj', desc: 'MTTD / MTTR targets, on-call rotations and breach tracking.' },
      { key: 'remediation', label: 'Remediation', icon: 'i-wrench', seq: '03', endpoint: '/api/remediation/actions', kind: 'rows', desc: 'Guided remediation actions and verification for exposed secrets.' },
      { key: 'suppression', label: 'Alert Suppression', icon: 'i-bell-off', seq: '04', endpoint: '/api/alert-suppression/stats', kind: 'obj', desc: 'Suppress false positives with expiring, auditable rules.' },
      { key: 'rotation', label: 'Credential Rotation', icon: 'i-refresh-cw', seq: '05', endpoint: '/api/rotation/stats', kind: 'obj', desc: 'Track credential rotation and closure of exposed secrets.' },
      { key: 'postincident', label: 'Post-Incident Review', icon: 'i-clipboard-check', seq: '06', endpoint: '/api/post-incident-reviews', kind: 'rows', desc: 'Post-incident reviews, root cause and follow-up actions.' }
    ],
    governance: [
      { key: 'audit', label: 'Audit Log', icon: 'i-scroll-text', seq: '01', endpoint: '/api/audit?limit=100', kind: 'rows', desc: 'Immutable audit trail of analyst and automation actions.' },
      { key: 'evidence', label: 'Evidence & SBOM', icon: 'i-archive', seq: '02', endpoint: '/api/evidence/summary', kind: 'obj', desc: 'Compliance evidence packages and SBOM correlation.' },
      { key: 'compliance', label: 'Compliance', icon: 'i-badge-check', seq: '03', endpoint: null, kind: 'compliance', desc: 'Compliance report generation (GDPR / SOC2 / HIPAA).' },
      { key: 'nhi', label: 'NHI Governance', icon: 'i-key', seq: '04', endpoint: '/api/nhi/summary', kind: 'obj', desc: 'Non-human identity governance for tokens, keys and service accounts.' },
      { key: 'ipaccess', label: 'IP Access Control', icon: 'i-shield-alert', seq: '05', endpoint: '/api/security/ip-rules', kind: 'ipaccess', desc: 'Allow/blocklist enforcement for dashboard access - rules, mode and blocked-attempt history.' }
    ]
  };
  var SA_CURRENT = { monitor: 'dashboard', response: null, governance: null };
  var SA_ROW_PRIORITY = ['id', 'severity', 'status', 'rule_id', 'rule_name', 'rule', 'detector', 'category', 'file_path', 'path', 'repo', 'repo_full_name', 'repository', 'github_username', 'user', 'actor', 'event_type', 'type', 'title', 'name', 'label', 'indicator', 'source', 'first_seen', 'first_seen_at', 'last_seen', 'last_seen_at', 'created_at', 'updated_at', 'timestamp', 'time', 'count', 'total', 'risk_score', 'score'];

  function saModule(cat, key) {
    var list = SA_MODULES[cat] || [];
    for (var i = 0; i < list.length; i += 1) {
      if (list[i].key === key) return list[i];
    }
    return null;
  }

  // -- launcher grids + inline sub-view shells --------------------------------
  function renderSaGrids() {
    Object.keys(SA_MODULES).forEach(function (cat) {
      var grid = el('saGrid-' + cat);
      if (!grid || grid.childNodes.length) return;
      var names = {
        monitor: 'Monitor sub-categories',
        response: 'Response sub-categories',
        governance: 'Governance sub-categories'
      };
      var html = '<div class="module-group-head"><h4>' + names[cat] + '</h4>'
        + '<span class="module-group-count">' + SA_MODULES[cat].length + ' modules · opens inline below</span></div><div class="module-grid">';
      SA_MODULES[cat].forEach(function (m) {
        html += '<a class="module-link" href="#' + cat + '/' + m.key + '" data-sa-cat="' + cat + '" data-sa-module="' + m.key + '">'
          + '<span class="module-num">' + m.seq + '</span>'
          + '<span class="module-icon">' + spriteIcon(m.icon, 15) + '</span>'
          + '<span class="module-text"><strong>' + escapeHtml(m.label) + '</strong><small>' + escapeHtml(m.desc) + '</small></span></a>';
      });
      html += '</div>';
      grid.innerHTML = html;
      grid.querySelectorAll('[data-sa-module]').forEach(function (link) {
        link.addEventListener('click', function (e) {
          e.preventDefault();
          openSaModule(cat, link.getAttribute('data-sa-module'), true);
        });
      });
    });
  }

  function renderSaSubviews() {
    Object.keys(SA_MODULES).forEach(function (cat) {
      var host = el('saModules-' + cat);
      if (!host || host.childNodes.length) return;
      var html = '';
      SA_MODULES[cat].forEach(function (m) {
        var uid = cat + '-' + m.key;
        html += '<div class="sa-subview" id="saView-' + uid + '" hidden>'
          + '<div class="panel">'
          + '<div class="panel-head">'
          + '<h3>' + spriteIcon(m.icon, 15) + ' ' + escapeHtml(m.label) + '</h3>'
          + '<span class="muted" id="saMeta-' + uid + '">Loading…</span>'
          + '<div class="row-actions"><button class="btn small" data-sa-refresh="' + uid + '" type="button">'
          + spriteIcon('i-refresh-cw', 13) + ' Refresh</button></div>'
          + '</div>'
          + '<div class="sa-mod-body" id="saBody-' + uid + '"></div>'
          + '</div></div>';
      });
      host.innerHTML = html;
      host.querySelectorAll('[data-sa-refresh]').forEach(function (btn) {
        btn.addEventListener('click', function () {
          var uid = btn.getAttribute('data-sa-refresh');
          var parts = uid.split('-');
          var cat = parts[0];
          var key = parts.slice(1).join('-');
          loadSaModule(cat, key);
        });
      });
    });
  }

  function openSaModule(cat, key, updateHash) {
    if (cat === 'monitor' && (!key || key === 'dashboard')) {
      showView('monitor', false);
      showSaSubview('monitor', 'dashboard');
      SA_CURRENT.monitor = 'dashboard';
      loadMonitorSnapshot();
      if (updateHash && window.location.hash !== '#monitor/dashboard') {
        history.replaceState(null, '', '#monitor/dashboard');
      }
      return;
    }
    var m = saModule(cat, key);
    if (!m) return;
    showView(cat, false);
    showSaSubview(cat, key);
    SA_CURRENT[cat] = key;
    if (updateHash && window.location.hash !== '#' + cat + '/' + key) {
      history.replaceState(null, '', '#' + cat + '/' + key);
    }
    loadSaModule(cat, key);
  }

  function showSaSubview(cat, key) {
    var section = el(cat);
    if (!section) return;
    section.querySelectorAll('.sa-subview').forEach(function (v) { v.hidden = true; });
    var target = el('saView-' + cat + '-' + key);
    if (target) target.hidden = false;
    document.querySelectorAll('.rail-sub-link[data-sa-cat]').forEach(function (l) {
      l.classList.toggle('active', l.getAttribute('data-sa-cat') === cat && l.getAttribute('data-sa-module') === key);
    });
    document.querySelectorAll('.module-link[data-sa-cat]').forEach(function (l) {
      l.classList.toggle('active', l.getAttribute('data-sa-cat') === cat && l.getAttribute('data-sa-module') === key);
    });
  }

  // -- data loading + renderers ------------------------------------------------
  function loadSaModule(cat, key) {
    var m = saModule(cat, key);
    if (!m) return;
    var uid = cat + '-' + key;
    var body = el('saBody-' + uid);
    var meta = el('saMeta-' + uid);
    if (!body) return;
    if (m.kind === 'compliance') { renderComplianceModule(uid); if (meta) meta.textContent = 'Generate a report on demand.'; return; }
    if (m.kind === 'action') { renderActionModule(uid, m); if (meta) meta.textContent = 'On-demand action.'; return; }
    if (m.kind === 'ipaccess') { renderIpAccessModule(uid); if (meta) meta.textContent = 'IP allow/blocklist policy.'; return; }
    body.innerHTML = '<div class="empty">Loading…</div>';
    if (meta) meta.textContent = 'Loading…';
    api(m.endpoint).then(function (payload) {
      if (meta) meta.textContent = 'Updated ' + new Date().toLocaleTimeString();
      if (m.kind === 'findings') { renderFindingsRows(body, payload); return; }
      if (m.kind === 'obj') { renderObjCards(body, payload); return; }
      renderRowsTable(body, payload, m);
    }).catch(function (err) {
      body.innerHTML = '<div class="empty">Could not load: ' + escapeHtml(err.message) + '</div>';
      if (meta) meta.textContent = 'Load failed.';
    });
  }

  function saRows(payload) {
    if (Array.isArray(payload)) return payload;
    if (!payload || typeof payload !== 'object') return [];
    var lists = ['findings', 'items', 'alerts', 'events', 'actions', 'reviews', 'incidents', 'rules', 'scans', 'entries', 'rows', 'data', 'results', 'reviews'];
    for (var i = 0; i < lists.length; i += 1) {
      if (Array.isArray(payload[lists[i]])) return payload[lists[i]];
    }
    return [];
  }

  function statusPill(s) {
    var low = String(s == null ? '' : s).toLowerCase();
    var cls = 'pill';
    if (['open', 'active', 'failed', 'error', 'critical', 'breached', 'off', 'not configured'].indexOf(low) >= 0) cls += ' disabled';
    else if (['closed', 'resolved', 'completed', 'success', 'remediated', 'ok', 'passed', 'on', 'configured', 'active-ok'].indexOf(low) >= 0) cls += ' online';
    return '<span class="' + cls + '">' + escapeHtml(String(s == null ? '-' : s)) + '</span>';
  }

  function renderRowsTable(body, payload, m) {
    var rows = saRows(payload);
    if (!rows.length) {
      if (payload && typeof payload === 'object' && !Array.isArray(payload)) { renderObjCards(body, payload); return; }
      body.innerHTML = '<div class="empty">No data returned by ' + escapeHtml(m ? m.endpoint : 'the API') + '.</div>';
      return;
    }
    var keys = Object.keys(rows[0] || {});
    var cols = SA_ROW_PRIORITY.filter(function (k) { return keys.indexOf(k) >= 0; }).slice(0, 7);
    keys.forEach(function (k) {
      if (cols.length < 7 && cols.indexOf(k) < 0) cols.push(k);
    });
    if (!cols.length) cols = keys.slice(0, 7);
    var html = '<div class="table-wrap"><table><thead><tr>';
    cols.forEach(function (c) { html += '<th>' + escapeHtml(c.replace(/_/g, ' ')) + '</th>'; });
    html += '</tr></thead><tbody>';
    rows.slice(0, 50).forEach(function (r) {
      html += '<tr>';
      cols.forEach(function (c) {
        var v = r[c];
        if (v === null || v === undefined || v === '') v = '-';
        if (typeof v === 'object') v = JSON.stringify(v);
        v = String(v);
        if (c === 'severity') html += '<td>' + sevPill(r[c]) + '</td>';
        else if (c === 'status' || c === 'state') html += '<td>' + statusPill(v) + '</td>';
        else if (v.length > 60) html += '<td class="muted" title="' + escapeHtml(v) + '">' + escapeHtml(v.slice(0, 57)) + '…</td>';
        else html += '<td>' + escapeHtml(v) + '</td>';
      });
      html += '</tr>';
    });
    html += '</tbody></table></div>';
    if (rows.length > 50) html += '<div class="muted" style="padding:8px">Showing first 50 of ' + rows.length + ' rows.</div>';
    body.innerHTML = html;
  }

  // -- IP Access Control module (2026-12-28): Super Admin managed
  // allow/blocklist rules + enforcement mode + blocked-attempt history.
  // Loopback is always allowed by the backend (lockout safety).
  function renderIpAccessModule(uid) {
    var body = el('saBody-' + uid);
    if (!body) return;
    body.innerHTML = '<div class="empty">Loading…</div>';
    Promise.all([
      api('/api/security/ip-rules'),
      api('/api/security/ip-blocks').catch(function () { return { blocks: [] }; })
    ]).then(function (res) {
      renderIpAccess(body, uid, res[0], (res[1] && res[1].blocks) || []);
    }).catch(function (err) {
      body.innerHTML = '<div class="empty">Could not load: ' + escapeHtml(err.message) + '</div>';
    });
  }

  function renderIpAccess(body, uid, data, blocks) {
    var mode = data.mode || 'blocklist';
    var rules = data.rules || [];
    var html = '';
    // -- enforcement mode
    html += '<div class="row-actions" style="margin-bottom:12px;flex-wrap:wrap;gap:8px;align-items:center;">'
      + '<span class="muted" style="font-size:12px;">Enforcement mode:</span>'
      + '<select id="ipMode-' + uid + '" class="form-grid-input">'
      + '<option value="blocklist"' + (mode === 'blocklist' ? ' selected' : '') + '>Blocklist — deny only (safe default)</option>'
      + '<option value="allowlist"' + (mode === 'allowlist' ? ' selected' : '') + '>Allowlist — only listed IPs pass</option>'
      + '</select>'
      + '<button class="btn small" id="ipModeApply-' + uid + '" type="button">Apply mode</button>'
      + '<span class="pill online" title="Emergency lockout safety: 127.0.0.1/::1 are never blocked">loopback always allowed</span></div>';
    // -- add rule
    html += '<div class="row-actions" style="margin-bottom:12px;flex-wrap:wrap;gap:8px;align-items:center;">'
      + '<input id="ipCidr-' + uid + '" class="form-grid-input" placeholder="IP or CIDR (e.g. 203.0.113.7 or 198.51.100.0/24)" style="min-width:250px;">'
      + '<select id="ipRuleMode-' + uid + '" class="form-grid-input"><option value="deny">deny (block)</option><option value="allow">allow (whitelist)</option></select>'
      + '<input id="ipReason-' + uid + '" class="form-grid-input" placeholder="Reason (optional)" style="min-width:170px;">'
      + '<button class="btn small" id="ipAdd-' + uid + '" type="button">Add rule</button></div>';
    // -- rules table
    html += '<div class="table-wrap"><table><thead><tr><th>id</th><th>ip / cidr</th><th>mode</th><th>reason</th><th>created by</th><th>created</th><th></th></tr></thead><tbody>';
    if (!rules.length) {
      html += '<tr><td colspan="7" class="muted">No rules yet — blocklist mode with an empty list allows everyone (rate limiting still applies).</td></tr>';
    }
    rules.forEach(function (r) {
      html += '<tr><td>' + escapeHtml(String(r.id)) + '</td>'
        + '<td><code>' + escapeHtml(r.cidr) + '</code></td>'
        + '<td>' + statusPill(r.mode === 'deny' ? 'disabled' : 'configured') + ' <span class="muted">' + escapeHtml(r.mode) + '</span></td>'
        + '<td>' + escapeHtml(r.reason || '-') + '</td>'
        + '<td>' + escapeHtml(r.created_by || '-') + '</td>'
        + '<td class="muted">' + escapeHtml(String(r.created_at || '').slice(0, 19)) + '</td>'
        + '<td><button class="btn small" data-ipdel="' + escapeHtml(String(r.id)) + '" data-uid="' + escapeHtml(uid) + '" type="button">Remove</button></td></tr>';
    });
    html += '</tbody></table></div>';
    // -- recent blocked attempts (audit ledger)
    html += '<h4 style="margin:16px 0 6px;font-size:12px;">Recent blocked attempts <span class="muted">(tamper-evident audit ledger)</span></h4>';
    if (!blocks.length) {
      html += '<div class="muted" style="font-size:12px;">No blocked attempts recorded.</div>';
    } else {
      html += '<div class="table-wrap"><table><thead><tr><th>time</th><th>ip</th><th>method</th><th>path</th><th>rule</th><th>reason</th></tr></thead><tbody>';
      blocks.slice(0, 20).forEach(function (b) {
        html += '<tr><td class="muted">' + escapeHtml(String(b.time || '').slice(0, 19)) + '</td>'
          + '<td><code>' + escapeHtml(b.ip || '-') + '</code></td>'
          + '<td>' + escapeHtml(b.method || '') + '</td>'
          + '<td class="muted">' + escapeHtml(String(b.path || '').slice(0, 60)) + '</td>'
          + '<td>' + escapeHtml(b.rule || 'policy') + '</td>'
          + '<td class="muted">' + escapeHtml(b.reason || '') + '</td></tr>';
      });
      html += '</tbody></table></div>';
    }
    if (data.trusted_proxies) {
      html += '<div class="muted" style="margin-top:10px;font-size:11px;">Trusted proxies (X-Forwarded-For honoured only from these): <code>' + escapeHtml(data.trusted_proxies) + '</code></div>';
    }
    body.innerHTML = html;
    // -- wire events
    var applyBtn = el('ipModeApply-' + uid);
    if (applyBtn) applyBtn.addEventListener('click', function () {
      var m = (el('ipMode-' + uid) || {}).value || 'blocklist';
      if (m === 'allowlist' && !confirm('Switch to ALLOWLIST mode? Every IP except listed ones and loopback will be blocked.')) return;
      api('/api/security/ip-mode', { method: 'POST', body: { mode: m } })
        .then(function () { renderIpAccessModule(uid); })
        .catch(function (e) { alert('Mode change failed: ' + e.message); });
    });
    var addBtn = el('ipAdd-' + uid);
    if (addBtn) addBtn.addEventListener('click', function () {
      var cidrEl = el('ipCidr-' + uid);
      var cidr = cidrEl ? cidrEl.value : '';
      if (!String(cidr).trim()) { alert('Enter an IP or CIDR first.'); return; }
      api('/api/security/ip-rules', {
        method: 'POST',
        body: {
          cidr: String(cidr).trim(),
          mode: (el('ipRuleMode-' + uid) || {}).value || 'deny',
          reason: (el('ipReason-' + uid) || {}).value || ''
        }
      }).then(function () { renderIpAccessModule(uid); })
        .catch(function (e) { alert('Add rule failed: ' + e.message); });
    });
    body.querySelectorAll('[data-ipdel]').forEach(function (btn) {
      btn.addEventListener('click', function () {
        var id = btn.getAttribute('data-ipdel');
        var u = btn.getAttribute('data-uid');
        if (!confirm('Remove IP rule #' + id + '?')) return;
        api('/api/security/ip-rules/' + id, { method: 'DELETE' })
          .then(function () { renderIpAccessModule(u); })
          .catch(function (e) { alert('Remove failed: ' + e.message); });
      });
    });
  }

  function renderObjCards(body, payload) {
    if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
      body.innerHTML = '<div class="empty">No data.</div>';
      return;
    }
    var keys = Object.keys(payload);
    if (!keys.length) { body.innerHTML = '<div class="empty">No data.</div>'; return; }
    var html = '<div class="cards sa-obj-cards">';
    keys.forEach(function (k) {
      var v = payload[k];
      var inner = '';
      if (v && typeof v === 'object' && !Array.isArray(v)) {
        inner = Object.keys(v).slice(0, 8).map(function (sk) {
          var sv = v[sk];
          if (sv && typeof sv === 'object') sv = JSON.stringify(sv);
          return '<div class="kv-line"><span>' + escapeHtml(String(sk).replace(/_/g, ' ')) + '</span><b>' + escapeHtml(String(sv).slice(0, 60)) + '</b></div>';
        }).join('');
        if (Object.keys(v).length > 8) inner += '<div class="muted">+' + (Object.keys(v).length - 8) + ' more…</div>';
      } else if (Array.isArray(v)) {
        inner = '<div class="kv-line"><span>items</span><b>' + v.length + '</b></div>';
        if (v.length && typeof v[0] === 'object') {
          inner += '<div class="muted" style="margin-top:4px">first: ' + escapeHtml(JSON.stringify(v[0]).slice(0, 110)) + '</div>';
        }
      } else {
        inner = '<div class="kv-line kv-big"><b>' + escapeHtml(String(v)) + '</b></div>';
      }
      html += '<div class="card"><div class="card-title">' + escapeHtml(String(k).replace(/_/g, ' ')) + '</div>' + inner + '</div>';
    });
    html += '</div>';
    body.innerHTML = html;
  }

  function renderFindingsRows(body, payload) {
    var rows = saRows(payload);
    if (!rows.length) { body.innerHTML = '<div class="empty">No findings returned.</div>'; return; }
    var html = '<div class="table-wrap"><table><thead><tr><th>Severity</th><th>Rule</th><th>Repository</th><th>File</th><th>Status</th><th>Risk</th></tr></thead><tbody>';
    rows.slice(0, 25).forEach(function (f) {
      var sev = f.severity || f.level || 'unknown';
      var rule = f.rule_id || f.rule || f.detector || f.category || '-';
      var repo = f.repo_name || f.repository || f.repo || f.repo_full_name || '-';
      var file = f.file_path || f.path || f.filename || '-';
      var status = f.status || f.state || 'open';
      var risk = f.risk_score != null ? f.risk_score : '-';
      html += '<tr><td>' + sevPill(sev) + '</td><td><code>' + escapeHtml(String(rule)) + '</code></td><td>' + escapeHtml(String(repo)) + '</td><td class="muted">' + escapeHtml(String(file)) + '</td><td>' + statusPill(status) + '</td><td>' + escapeHtml(String(risk)) + '</td></tr>';
    });
    html += '</tbody></table></div>';
    body.innerHTML = html;
  }

  // -- Compliance module (form + real report generation) ------------------------
  function renderComplianceModule(uid) {
    var body = el('saBody-' + uid);
    if (!body) return;
    body.innerHTML = '<p class="hint">Reports reflect REAL findings data (no stub passes). Pick a framework and generate.</p>'
      + '<div class="form-grid" style="max-width:560px">'
      + '<label>Framework<select id="saCompFramework-' + uid + '">'
      + '<option value="gdpr">GDPR</option><option value="soc2">SOC2 Type II</option><option value="hipaa">HIPAA</option>'
      + '</select></label>'
      + '<label>Period start (optional)<input type="date" id="saCompStart-' + uid + '"></label>'
      + '<label>Period end (optional)<input type="date" id="saCompEnd-' + uid + '"></label>'
      + '</div>'
      + '<div class="form-actions"><button class="btn primary" id="saCompGo-' + uid + '">Generate report</button></div>'
      + '<div id="saCompOut-' + uid + '" class="muted" style="margin-top:10px"></div>';
    el('saCompGo-' + uid).addEventListener('click', function () {
      var btn = el('saCompGo-' + uid);
      var out = el('saCompOut-' + uid);
      btn.disabled = true;
      out.textContent = 'Generating…';
      var bodyObj = { framework: el('saCompFramework-' + uid).value };
      var s = el('saCompStart-' + uid).value;
      var e = el('saCompEnd-' + uid).value;
      if (s) bodyObj.period_start = s;
      if (e) bodyObj.period_end = e;
      api('/api/compliance/report', { method: 'POST', body: bodyObj })
        .then(function (res) {
          out.innerHTML = renderObjCardsToString(res);
        })
        .catch(function (err) {
          out.textContent = 'Generation failed: ' + err.message;
        })
        .finally(function () { btn.disabled = false; });
    });
  }

  function renderObjCardsToString(payload) {
    // reuse the card renderer but return HTML (for inline injection)
    var div = document.createElement('div');
    renderObjCards(div, payload);
    return div.innerHTML;
  }

  // -- Push Protection action module (real test scan) ---------------------------
  function renderActionModule(uid, m) {
    var body = el('saBody-' + uid);
    if (!body) return;
    body.innerHTML = '<p class="hint">' + escapeHtml(m.desc) + ' Runs the same detection engines as production (regex + entropy + ML when available).</p>'
      + '<div class="form-grid" style="max-width:640px">'
      + '<label>File path<input type="text" id="saActPath-' + uid + '" value="config/prod.env"></label>'
      + '<label>Content<input type="text" id="saActContent-' + uid + '" value="AWS_KEY=AKIAIOSFODNN7EXAMPLE"></label>'
      + '</div>'
      + '<div class="form-actions"><button class="btn primary" id="saActGo-' + uid + '">Run test scan</button></div>'
      + '<div id="saActOut-' + uid + '" class="muted" style="margin-top:10px"></div>';
    el('saActGo-' + uid).addEventListener('click', function () {
      var btn = el('saActGo-' + uid);
      var out = el('saActOut-' + uid);
      btn.disabled = true;
      out.textContent = 'Scanning…';
      api('/api/push-protection/scan', {
        method: 'POST',
        body: { file_path: el('saActPath-' + uid).value, content: el('saActContent-' + uid).value }
      }).then(function (res) {
        out.innerHTML = renderObjCardsToString(res);
      }).catch(function (err) {
        out.textContent = 'Scan failed: ' + err.message;
      }).finally(function () { btn.disabled = false; });
    });
  }

  // -- Animated dashboard helpers ----------------------------------------------
  function animateCount(node, target, dur) {
    if (!node) return;
    var t0 = performance.now();
    function tick(t) {
      var p = Math.min(1, (t - t0) / (dur || 900));
      var eased = 1 - Math.pow(1 - p, 3);
      node.textContent = fmtNum(Math.round(target * eased));
      if (p < 1) requestAnimationFrame(tick);
    }
    requestAnimationFrame(tick);
  }

  var SA_SEVERITIES = [
    { key: 'critical', color: '#ef4444' },
    { key: 'high', color: '#f97316' },
    { key: 'medium', color: '#eab308' },
    { key: 'low', color: '#22c55e' },
    { key: 'info', color: '#38bdf8' }
  ];

  function getSeverityCounts(stats) {
    if (!stats || typeof stats !== 'object') return null;
    var counts = {};
    var found = false;
    SA_SEVERITIES.forEach(function (s) {
      var v = stats[s.key + '_count'];
      if (v === undefined) v = stats[s.key + '_findings'];
      if (v === undefined && stats.by_severity && stats.by_severity[s.key] != null) v = stats.by_severity[s.key];
      if (v === undefined) v = stats[s.key];
      if (typeof v === 'number') { counts[s.key] = v; found = true; }
      else counts[s.key] = 0;
    });
    return found ? counts : null;
  }

  function renderDonut(counts) {
    var svg = el('dashDonut');
    var totalEl = el('dashDonutTotal');
    var legend = el('dashLegend');
    if (!svg) return;
    var NS = 'http://www.w3.org/2000/svg';
    var total = SA_SEVERITIES.reduce(function (s, x) { return s + (counts[x.key] || 0); }, 0);
    while (svg.firstChild) svg.removeChild(svg.firstChild);
    if (totalEl) { if (total) animateCount(totalEl, total); else totalEl.textContent = '0'; }
    var track = document.createElementNS(NS, 'circle');
    track.setAttribute('cx', '60'); track.setAttribute('cy', '60'); track.setAttribute('r', '45');
    track.setAttribute('fill', 'none');
    track.setAttribute('stroke', 'rgba(148,163,184,0.12)');
    track.setAttribute('stroke-width', '13');
    svg.appendChild(track);
    if (!total) {
      if (legend) legend.innerHTML = '<div class="muted">No findings to chart.</div>';
      return;
    }
    var C = 2 * Math.PI * 45;
    var offset = 0;
    var segs = [];
    SA_SEVERITIES.forEach(function (s) {
      var v = counts[s.key] || 0;
      if (!v) return;
      var seg = C * (v / total);
      var c = document.createElementNS(NS, 'circle');
      c.setAttribute('cx', '60'); c.setAttribute('cy', '60'); c.setAttribute('r', '45');
      c.setAttribute('fill', 'none');
      c.setAttribute('stroke', s.color);
      c.setAttribute('stroke-width', '13');
      c.setAttribute('class', 'seg');
      c.setAttribute('stroke-dasharray', '0 ' + C);
      c.setAttribute('stroke-dashoffset', String(-offset));
      c.setAttribute('transform', 'rotate(-90 60 60)');
      c.style.transitionDelay = (segs.length * 120) + 'ms';
      svg.appendChild(c);
      segs.push({ el: c, len: seg });
      offset += seg;
    });
    requestAnimationFrame(function () {
      requestAnimationFrame(function () {
        segs.forEach(function (s) {
          s.el.setAttribute('stroke-dasharray', s.len + ' ' + (C - s.len));
        });
      });
    });
    if (legend) {
      legend.innerHTML = SA_SEVERITIES.map(function (s) {
        var v = counts[s.key] || 0;
        return '<span class="legend-item"><i style="background:' + s.color + '"></i>' + s.key
          + ' <b class="count-up" data-count="' + v + '">' + v + '</b></span>';
      }).join('');
      legend.querySelectorAll('.count-up').forEach(function (n) {
        animateCount(n, parseInt(n.getAttribute('data-count'), 10), 900);
      });
    }
  }

  function renderBars(counts) {
    var host = el('dashBars');
    if (!host) return;
    var total = SA_SEVERITIES.reduce(function (s, x) { return s + (counts[x.key] || 0); }, 0);
    if (!total) { host.innerHTML = '<div class="empty">No findings to chart.</div>'; return; }
    host.innerHTML = SA_SEVERITIES.map(function (s) {
      var v = counts[s.key] || 0;
      var pct = total ? Math.round((v / total) * 100) : 0;
      return '<div class="dash-bar-row"><span class="dash-bar-label">' + s.key + '</span>'
        + '<span class="dash-bar-track"><span class="dash-bar-fill" data-w="' + pct + '" style="background:' + s.color + ';width:0"></span></span>'
        + '<span class="dash-bar-count count-up" data-count="' + v + '">0</span></div>';
    }).join('');
    requestAnimationFrame(function () {
      requestAnimationFrame(function () {
        host.querySelectorAll('.dash-bar-fill').forEach(function (f) {
          f.style.width = f.getAttribute('data-w') + '%';
        });
      });
    });
    host.querySelectorAll('.count-up').forEach(function (n) {
      animateCount(n, parseInt(n.getAttribute('data-count'), 10), 900);
    });
  }

  function extractTrend(payload) {
    // Defensive: /api/activity/analytics shape may vary - find a numeric series.
    if (!payload) return null;
    if (Array.isArray(payload)) {
      var nums = payload.map(function (d) {
        if (typeof d === 'number') return d;
        if (d && typeof d === 'object') {
          var v = d.count != null ? d.count : (d.events != null ? d.events : (d.total != null ? d.total : d.value));
          return typeof v === 'number' ? v : null;
        }
        return null;
      }).filter(function (x) { return x !== null; });
      return nums.length > 1 ? nums : null;
    }
    if (typeof payload === 'object') {
      var lists = ['days', 'trend', 'series', 'points', 'daily', 'analytics', 'data'];
      for (var i = 0; i < lists.length; i += 1) {
        if (Array.isArray(payload[lists[i]])) {
          var t = extractTrend(payload[lists[i]]);
          if (t) return t;
        }
      }
    }
    return null;
  }

  function renderDashTrend() {
    var host = el('dashTrend');
    var note = el('dashTrendNote');
    if (!host) return;
    // The analytics endpoint reports totals/aggregates, not a daily series,
    // so bucket REAL activity events per UTC day over the trailing 30 days.
    api('/api/activity/events?limit=200').then(function (payload) {
      var events = saRows(payload);
      var days = [];
      var now = new Date();
      for (var i = 29; i >= 0; i -= 1) {
        days.push(new Date(now.getTime() - i * 86400000).toISOString().slice(0, 10));
      }
      var index = {};
      days.forEach(function (k, i) { index[k] = i; });
      var series = days.map(function () { return 0; });
      events.forEach(function (ev) {
        var ts = ev.event_time || ev.timestamp || ev.created_at || ev.occurred_at || ev.time;
        if (!ts) return;
        var key = String(ts).slice(0, 10);
        if (index[key] !== undefined) series[index[key]] += 1;
      });
      var total = series.reduce(function (a, b) { return a + b; }, 0);
      if (!total) {
        host.innerHTML = '';
        if (note) note.textContent = 'No activity events in the trailing 30 days.';
        return;
      }
      var W = 260, H = 70, PAD = 4;
      var max = Math.max.apply(null, series) || 1;
      var pts = series.map(function (v, i) {
        var x = PAD + (i / (series.length - 1)) * (W - PAD * 2);
        var y = H - PAD - (v / max) * (H - PAD * 2);
        return x.toFixed(1) + ',' + y.toFixed(1);
      });
      var areaPts = pts.join(' ') + ' ' + (W - PAD) + ',' + (H - PAD) + ' ' + PAD + ',' + (H - PAD);
      host.innerHTML = '<svg viewBox="0 0 ' + W + ' ' + H + '" width="100%" height="' + H + '" preserveAspectRatio="none" aria-hidden="true">'
        + '<polygon points="' + areaPts + '" fill="rgba(34,211,238,0.12)"></polygon>'
        + '<polyline class="trend-line" points="' + pts.join(' ') + '" fill="none" stroke="#22d3ee" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"></polyline>'
        + '</svg>';
      if (note) note.textContent = total + ' events · 30-day window · peak ' + max + '/day';
      var line = host.querySelector('.trend-line');
      if (line && line.getTotalLength) {
        try {
          var len = line.getTotalLength();
          line.style.strokeDasharray = String(len);
          line.style.strokeDashoffset = String(len);
          requestAnimationFrame(function () {
            requestAnimationFrame(function () {
              line.style.transition = 'stroke-dashoffset 1.4s ease';
              line.style.strokeDashoffset = '0';
            });
          });
        } catch (e) { /* skip draw animation where unsupported */ }
      }
    }).catch(function () {
      host.innerHTML = '';
      if (note) note.textContent = 'Activity events unavailable.';
    });
  }

  // -- Merged tabs: Offboarded / Integrations / Cross-Check / Clients -----------
  function switchUserTab(tab) {
    document.querySelectorAll('#userTabs .tab').forEach(function (b) {
      b.className = 'tab' + (b.getAttribute('data-user-tab') === tab ? ' active' : '');
    });
    if (el('userAccountsTab')) el('userAccountsTab').hidden = tab !== 'accounts';
    if (el('userOffboardedTab')) el('userOffboardedTab').hidden = tab !== 'offboarded';
    if (tab === 'offboarded') loadOffboarded();
  }

  function switchSettingsTab(tab) {
    document.querySelectorAll('#settingsTabs .tab').forEach(function (b) {
      b.className = 'tab' + (b.getAttribute('data-settings-tab') === tab ? ' active' : '');
    });
    if (el('settingsPlatformTab')) el('settingsPlatformTab').hidden = tab !== 'platform';
    if (el('settingsIntegrationsTab')) el('settingsIntegrationsTab').hidden = tab !== 'integrations';
    if (el('settingsUpdatesTab')) el('settingsUpdatesTab').hidden = tab !== 'updates';
    if (tab === 'integrations') loadIntegrations();
    if (tab === 'updates') loadUpdateStatus();
  }

  /* ----------------------------------------------------------- updates
     Zip-upload self-update (super admin only). Staged diff -> apply with
     automatic backups -> rollback. Protected paths (.env, config.yaml,
     data/) are never touched; deletions are report-only. */
  var updateStaging = null;
  var updateLastDiff = null;

  function updateMsg(text, isError) {
    var box = el('updateMsgBlock');
    if (box) {
      box.innerHTML = text
        ? '<div class="empty" style="color:' + (isError ? '#f87171' : 'inherit') + '">' + escapeHtml(text) + '</div>'
        : '';
    }
  }

  function loadUpdateStatus() {
    return api('/api/system/update/status')
      .then(function (s) {
        var block = el('updateStatusBlock');
        if (!block) return;
        var last = s.last_update;
        var html =
          '<span>running code: <b>' + escapeHtml(s.commit || 'unknown') + '</b>' +
          (s.branch ? ' (' + escapeHtml(s.branch) + ')' : '') +
          (s.dirty_files >= 0 ? ' · ' + s.dirty_files + ' local change(s)' : '') + '</span>' +
          '<span>last update: ' + (last ? escapeHtml(String(last.applied_at || '?')) +
            ' · ' + escapeHtml(String(last.applied_files != null ? last.applied_files : '?')) + ' file(s)' : 'none yet') + '</span>' +
          '<span>rollback points: ' + ((s.code_backups || []).length) + '</span>' +
          '<span>db backups kept: ' + ((s.db_backups || []).length) + '</span>' +
          (s.restart_disabled ? '<span style="color:#eab308">restart disabled on this deployment</span>' : '');
        block.innerHTML = html;
        var applyBtn = el('updateApplyBtn');
        if (applyBtn) applyBtn.disabled = !updateStaging;
        var depsBtn = el('updateDepsBtn');
        if (depsBtn) depsBtn.hidden = !(updateLastDiff && updateLastDiff.requirements_changed);
      })
      .catch(function (err) {
        var block = el('updateStatusBlock');
        if (block) block.innerHTML = '<div class="empty">Update status unavailable (' + escapeHtml(err.message) + ') — Super Admin role required.</div>';
      });
  }

  function renderUpdateDiff(diff) {
    var box = el('updateDiffBlock');
    if (!box) return;
    var c = diff.counts || {};
    function list(files, cap) {
      var shown = (files || []).slice(0, cap || 60);
      if (!shown.length) return '<span class="muted">none</span>';
      var more = (files || []).length > shown.length
        ? '<div class="muted">…and ' + ((files || []).length - shown.length) + ' more</div>' : '';
      return shown.map(function (f) { return '<code>' + escapeHtml(f) + '</code>'; }).join('<br>') + more;
    }
    box.innerHTML =
      '<div class="meta" style="margin-top:12px">' +
        '<span><b style="color:#eab308">' + (c.changed || 0) + '</b> changed</span>' +
        '<span><b style="color:#4ade80">' + (c.added || 0) + '</b> new</span>' +
        '<span><b>' + (c.unchanged || 0) + '</b> unchanged</span>' +
        '<span><b style="color:#f87171">' + (c.deleted_reported || 0) + '</b> deleted upstream (REPORT-ONLY, never removed)</span>' +
        '<span><b style="color:#22d3ee">' + (c.skipped_protected || 0) + '</b> protected &amp; skipped</span>' +
        (c.skipped_unsafe ? '<span style="color:#f87171">' + c.skipped_unsafe + ' unsafe/rejected</span>' : '') +
      '</div>' +
      '<div style="display:grid;grid-template-columns:1fr 1fr;gap:10px;margin-top:8px;max-height:280px;overflow:auto">' +
        '<div><h4 style="font-size:12px">Changed files</h4>' + list(diff.changed) + '</div>' +
        '<div><h4 style="font-size:12px">New files</h4>' + list(diff.added) + '</div>' +
        '<div><h4 style="font-size:12px">Deleted upstream (kept on disk)</h4>' + list(diff.deleted_reported) + '</div>' +
        '<div><h4 style="font-size:12px">Protected / skipped</h4>' + list(diff.skipped_protected_list, 20) + '</div>' +
      '</div>' +
      (diff.requirements_changed
        ? '<div class="empty" style="color:#eab308;margin-top:8px">requirements.txt CHANGED — after applying, run "Install dependencies" as a separate explicit step.</div>'
        : '') +
      '<div class="tf-note" style="margin-top:6px">' + escapeHtml((diff.policy || {}).deleted_files || '') + '</div>';
    var applyBtn = el('updateApplyBtn');
    if (applyBtn) applyBtn.disabled = !((c.changed || 0) + (c.added || 0) > 0);
  }

  function uploadUpdate() {
    var input = el('updateZipInput');
    var btn = el('updateUploadBtn');
    if (!input || !input.files || !input.files.length) {
      updateMsg('Choose the repo zip first (GitHub → Code → Download ZIP).', true);
      return;
    }
    var form = new FormData();
    form.append('file', input.files[0]);
    if (btn) { btn.disabled = true; btn.textContent = 'Uploading & diffing…'; }
    updateMsg('Uploading and building the file-by-file diff…');
    fetch('/api/system/update/upload', { method: 'POST', body: form })
      .then(function (r) {
        return r.json().catch(function () { return {}; }).then(function (p) {
          if (!r.ok) {
            var err = new Error(p.detail || ('HTTP ' + r.status));
            err.status = r.status;
            throw err;
          }
          return p;
        });
      })
      .then(function (diff) {
        updateStaging = diff.staging_id;
        updateLastDiff = diff;
        renderUpdateDiff(diff);
        updateMsg('Diff ready: ' + diff.counts.changed + ' changed, ' + diff.counts.added +
          ' new, ' + diff.counts.deleted_reported + ' deleted upstream (report-only). ' +
          'Review, then press "Apply update" (backups are automatic).');
        loadUpdateStatus();
      })
      .catch(function (err) {
        updateStaging = null;
        updateLastDiff = null;
        updateMsg('Upload failed: ' + err.message, true);
      })
      .finally(function () {
        if (btn) { btn.disabled = false; btn.textContent = 'Upload & preview diff'; }
      });
  }

  function applyUpdate() {
    if (!updateStaging) { updateMsg('Upload and preview a zip first.', true); return; }
    var ok = window.confirm('Apply this update?\n\n' + updateLastDiff.counts.changed +
      ' changed + ' + updateLastDiff.counts.added + ' new files will be written.\n' +
      'Automatic backups (database + every overwritten file) are taken first.\n' +
      'Nothing is deleted. A restart is required afterwards.');
    if (!ok) return;
    updateMsg('Applying…');
    api('/api/system/update/apply', {
      method: 'POST',
      body: { staging_id: updateStaging, confirm: 'APPLY' }
    }).then(function (res) {
      updateMsg('Applied ' + res.applied_files + ' file(s). Backup: ' +
        (res.backup_dir || '?') + (res.db_backup ? ' + db backup ' + res.db_backup : '') +
        '. RESTART REQUIRED to run the new code.' +
        (res.deps_install_required ? ' requirements.txt changed — press "Install dependencies".' : '') +
        (res.errors && res.errors.length ? ' Errors: ' + res.errors.join('; ') : ''));
      updateStaging = null;
      updateLastDiff = null;
      el('updateDiffBlock') && (el('updateDiffBlock').innerHTML = '');
      loadUpdateStatus();
    }).catch(function (err) {
      updateMsg('Apply failed: ' + err.message, true);
    });
  }

  function installDeps() {
    updateMsg('Installing dependencies (pip)… this can take a minute.');
    api('/api/system/update/install-deps', { method: 'POST', body: {} })
      .then(function (res) {
        updateMsg('pip ' + (res.status === 'ok' ? 'succeeded' : 'FAILED (code ' +
          res.returncode + ')') + (res.output_tail ? ' — tail: ' + res.output_tail.slice(-600) : ''),
          res.status !== 'ok');
      })
      .catch(function (err) { updateMsg('Install failed: ' + err.message, true); });
  }

  function rollbackUpdate() {
    var ok = window.confirm('Roll back the last code update?\n\n' +
      'Overwritten files are restored from the backup; files the update ADDED are removed. ' +
      'Your database is never touched. A restart is required afterwards.');
    if (!ok) return;
    api('/api/system/update/rollback', { method: 'POST', body: {} })
      .then(function (res) {
        updateMsg('Rolled back: ' + res.restored_files + ' file(s) restored, ' +
          res.removed_added_files.length + ' added file(s) removed. ' +
          'Database untouched. RESTART REQUIRED.');
        loadUpdateStatus();
      })
      .catch(function (err) { updateMsg('Rollback failed: ' + err.message, true); });
  }

  function restartServer() {
    var ok = window.confirm('Restart the server now?\n\n' +
      'The process restarts in ~3 seconds (new code takes effect). ' +
      'Reload this page once it answers again.');
    if (!ok) return;
    api('/api/system/update/restart', { method: 'POST', body: {} })
      .then(function (res) {
        updateMsg((res.note || 'Restarting…') + ' The page will stop answering briefly.');
        var attempts = 0;
        var poll = setInterval(function () {
          attempts += 1;
          fetch('/api/health').then(function (r) {
            if (r.ok) {
              clearInterval(poll);
              updateMsg('Server is back up. Reloading…');
              setTimeout(function () { window.location.reload(); }, 800);
            }
          }).catch(function () { /* still down */ });
          if (attempts > 30) { clearInterval(poll); updateMsg('Server did not answer within 60s — check the machine / start it manually.', true); }
        }, 2000);
      })
      .catch(function (err) { updateMsg('Restart failed: ' + err.message, true); });
  }

  function switchFeatureTab(tab) {
    document.querySelectorAll('#featureTabs .tab').forEach(function (b) {
      b.className = 'tab' + (b.getAttribute('data-feature-tab') === tab ? ' active' : '');
    });
    if (el('featureAccessPanel')) el('featureAccessPanel').hidden = tab !== 'access';
    if (el('featureProductPanel')) el('featureProductPanel').hidden = tab !== 'product';
    if (el('featureRolesPanel')) el('featureRolesPanel').hidden = tab !== 'roles';
    if (el('featureCrosscheckPanel')) el('featureCrosscheckPanel').hidden = tab !== 'crosscheck';
    if (tab === 'product') loadProduct();
    if (tab === 'roles') loadRoles();
    if (tab === 'crosscheck') loadCrosscheck();
  }

  function loadOffboarded() {
    var body = el('offboardedBody');
    if (!body) return;
    body.innerHTML = '<tr><td colspan="6" class="empty">Loading…</td></tr>';
    api('/api/users/offboarded').then(function (payload) {
      var rows = saRows(payload);
      if (!rows.length) { body.innerHTML = '<tr><td colspan="6" class="empty">No offboarded identities.</td></tr>'; return; }
      body.innerHTML = rows.slice(0, 50).map(function (u) {
        return '<tr><td>' + escapeHtml(String(u.name || u.username || u.company_user_id || '-')) + '</td>'
          + '<td>' + escapeHtml(String(u.github_username || u.github || '-')) + '</td>'
          + '<td class="muted">' + escapeHtml(String(u.department || '-')) + '</td>'
          + '<td>' + statusPill(u.status || 'offboarded') + '</td>'
          + '<td class="muted">' + escapeHtml(String(u.residual_access != null ? u.residual_access : (u.residual != null ? u.residual : '-'))) + '</td>'
          + '<td class="muted">' + escapeHtml(String(u.last_seen_at || u.last_seen || u.updated_at || '-')) + '</td></tr>';
      }).join('');
    }).catch(function (err) {
      body.innerHTML = '<tr><td colspan="6" class="empty">Load failed: ' + escapeHtml(err.message) + '</td></tr>';
    });
  }

  function loadIntegrations() {
    var cards = el('integrationsCards');
    if (!cards) return;
    cards.innerHTML = '<div class="empty">Loading…</div>';
    api('/api/integrations/status').then(function (payload) {
      var items = null;
      if (payload && typeof payload === 'object') {
        items = payload.integrations || payload.channels || payload.items || null;
      }
      if (Array.isArray(items)) {
        cards.innerHTML = items.map(function (it) {
          var name = it.name || it.channel || it.key || 'integration';
          var status = it.status || (it.configured ? 'configured' : 'not configured');
          return '<div class="card"><div class="card-head"><div><div class="card-title">' + escapeHtml(String(name)) + '</div>'
            + '<div class="card-desc">' + escapeHtml(String(it.description || it.detail || it.endpoint || '')) + '</div></div>'
            + statusPill(status) + '</div></div>';
        }).join('') || '<div class="empty">No integrations reported.</div>';
      } else {
        renderObjCards(cards, payload);
      }
    }).catch(function (err) {
      cards.innerHTML = '<div class="empty">Load failed: ' + escapeHtml(err.message) + '</div>';
    });
  }

  function loadCrosscheck() {
    var body = el('crosscheckBody');
    if (!body) return;
    // state.features comes from /api/rbac/features (loaded by loadFeatures)
    var feats = state.features || [];
    if (!feats.length) {
      body.innerHTML = '<tr><td colspan="5" class="empty">Loading features…</td></tr>';
      loadFeatures().then(function () { loadCrosscheck(); });
      return;
    }
    var disabled = state.disabled || [];
    body.innerHTML = feats.map(function (f) {
      var enabled = f.enabled !== false && disabled.indexOf(f.key) < 0;
      var defaults = (f.default_roles || []).join(', ') || 'none';
      var verdict = !enabled ? statusPill('master off')
        : (f.implemented === false ? statusPill('not implemented') : statusPill('ok'));
      return '<tr><td><div>' + escapeHtml(String(f.label || f.key)) + '</div><div class="mono muted">' + escapeHtml(String(f.key)) + '</div></td>'
        + '<td class="muted">' + escapeHtml(String(f.category || '-')) + '</td>'
        + '<td>' + statusPill(enabled ? 'on' : 'off') + '</td>'
        + '<td class="mono">' + escapeHtml(defaults) + '</td>'
        + '<td>' + verdict + '</td></tr>';
    }).join('');
  }

  function loadClientStatus() {
    var cards = el('clientPipelineCards');
    if (!cards || cards.getAttribute('data-loaded') === '1') return;
    cards.setAttribute('data-loaded', '1');
    Promise.allSettled([
      api('/api/mobile/status'),
      api('/api/devops/status')
    ]).then(function (res) {
      var mobile = res[0].status === 'fulfilled' ? res[0].value : null;
      var devops = res[1].status === 'fulfilled' ? res[1].value : null;
      function kvBlock(obj) {
        if (!obj || typeof obj !== 'object') return '<div class="empty">status unavailable</div>';
        var out = '<div class="sa-obj-cards">';
        Object.keys(obj).slice(0, 10).forEach(function (k) {
          var v = obj[k];
          if (v && typeof v === 'object') v = JSON.stringify(v);
          out += '<div class="kv-line"><span>' + escapeHtml(String(k).replace(/_/g, ' ')) + '</span><b>' + escapeHtml(String(v).slice(0, 60)) + '</b></div>';
        });
        return out + '</div>';
      }
      var html = '';
      html += '<div class="card"><div class="card-head"><div><div class="card-title">Mobile &amp; Extension</div>'
        + '<div class="card-desc">Merged from Monitor module 20 - client registrations</div></div></div>'
        + kvBlock(mobile) + '</div>';
      html += '<div class="card"><div class="card-head"><div><div class="card-title">CI/CD · API · SOC</div>'
        + '<div class="card-desc">Merged from Monitor module 21 - pipeline &amp; ops tooling</div></div></div>'
        + kvBlock(devops) + '</div>';
      cards.innerHTML = html;
    });
    var btn = el('refreshClientsBtn');
    if (btn) btn.addEventListener('click', function () {
      cards.removeAttribute('data-loaded');
      cards.innerHTML = '<div class="empty">Loading client &amp; pipeline status…</div>';
      loadClientStatus();
    });
  }

  // -- Legacy /monitor bookmarks -> new routes ----------------------------------
  var SA_LEGACY = {
    dashboard: ['monitor', 'dashboard'], findings: ['monitor', 'findings'],
    darkweb: ['monitor', 'darkweb'], activity: ['monitor', 'activity'],
    scans: ['monitor', 'scans'], rules: ['monitor', 'rules'],
    observability: ['monitor', 'observability'], coverage: ['monitor', 'coverage'],
    pushprotection: ['monitor', 'pushprotection'],
    suppression: ['response', 'suppression'], rotation: ['response', 'rotation'],
    incidents: ['response', 'incidents'], sla: ['response', 'sla'],
    remediation: ['response', 'remediation'], postincident: ['response', 'postincident'],
    audit: ['governance', 'audit'], evidence: ['governance', 'evidence'],
    compliance: ['governance', 'compliance'], nhi: ['governance', 'nhi'],
    integrations: ['settings', '__integrations__'],
    users: ['users', '__accounts__'], offboarded: ['users', '__offboarded__'],
    settings: ['settings', '__platform__'],
    pdfcoverage: ['features', '__crosscheck__'],
    clients: ['services', '__clients__'], devops: ['services', '__clients__']
  };

  function routeTab(view, tab) {
    showView(view, false);
    if (view === 'users') switchUserTab(tab === '__offboarded__' ? 'offboarded' : 'accounts');
    if (view === 'settings') switchSettingsTab(tab === '__integrations__' ? 'integrations' : 'platform');
    if (view === 'features') switchFeatureTab(tab === '__crosscheck__' ? 'crosscheck' : 'access');
    if (view === 'services') loadClientStatus();
  }

  function syncFromHash() {
    var hash = String(window.location.hash || '').replace(/^#/, '');
    if (!hash) {
      openSaModule('monitor', 'dashboard', false);
      return;
    }
    var parts = hash.split('/');
    var view = parts[0];
    var sub = parts[1] || '';
    // Legacy /monitor/<module> bookmarks: remap into the merged categories
    if (view === 'monitor' && sub && !saModule('monitor', sub) && SA_LEGACY[sub]) {
      var mapped = SA_LEGACY[sub];
      if (mapped[1].indexOf('__') === 0) routeTab(mapped[0], mapped[1]);
      else openSaModule(mapped[0], mapped[1], false);
      return;
    }
    if (el(view)) {
      if (SA_CATS.indexOf(view) >= 0 && sub) {
        openSaModule(view, sub, false);
      } else {
        showView(view, false);
        if (view === 'monitor') showSaSubview('monitor', 'dashboard');
        if (view === 'services' && sub === '__clients__') loadClientStatus();
      }
    } else {
      openSaModule('monitor', 'dashboard', false);
    }
  }

  function loadAll() {
    loadConfig();
    load();
    loadFeatures();
    loadRoles();
    loadUsers();
    loadSettings();
    restoreGatewayToggles();
    loadMonitorSnapshot();
    loadWorkspaceStatus();
    // SA consolidation: grids + inline sub-view shells + merged-tab refresh
    renderSaGrids();
    renderSaSubviews();
    var ob = el('refreshOffboardedBtn');
    if (ob) ob.onclick = loadOffboarded;
    var ig = el('refreshIntegrationsBtn');
    if (ig) ig.onclick = loadIntegrations;
    var cc = el('refreshCrosscheckBtn');
    if (cc) cc.onclick = loadCrosscheck;
    // Updates tab (zip-upload self-update, super admin only)
    var ur = el('updateRefreshBtn');
    if (ur) ur.onclick = loadUpdateStatus;
    var uu = el('updateUploadBtn');
    if (uu) uu.onclick = uploadUpdate;
    var ua = el('updateApplyBtn');
    if (ua) ua.onclick = applyUpdate;
    var ud = el('updateDepsBtn');
    if (ud) ud.onclick = installDeps;
    var ubs = el('updateRollbackBtn');
    if (ubs) ubs.onclick = rollbackUpdate;
    var urn = el('updateRestartBtn');
    if (urn) urn.onclick = restartServer;
  }

  // Render gateway URL cells from the live origin (never hardcode host/port).
  function renderGatewayUrls() {
    var origin = window.location.origin;
    document.querySelectorAll('[data-gw-url]').forEach(function (cell) {
      var path = cell.getAttribute('data-gw-url') || '/';
      cell.textContent = origin + (path === '/' ? '/' : path);
    });
  }

  function renderGatewayStatuses(routes) {
    var gwPathMap = { gitshield: '/', audit: '/audit', 'audit-ui': '/audit-ui', app: '/app', monitor: '/monitor' };
    document.querySelectorAll('[data-gw-status]').forEach(function (pill) {
      var key = pill.getAttribute('data-gw-status');
      var path = gwPathMap[key] || '/' + key;
      var route = null;
      routes.forEach(function (r) { if (r.path === path) route = r; });
      if (!route) return; // unknown route: leave the default pill
      var enabled = route.enabled !== false;
      pill.className = 'pill ' + (enabled ? 'online' : 'disabled');
      pill.textContent = enabled ? 'active' : 'off';
    });
  }

  function restoreGatewayToggles() {
    renderGatewayUrls();
    // Fetch live route state from the API first
    api('/api/gateway/routes')
      .then(function (resp) {
        var routes = resp && resp.routes ? resp.routes : [];
        renderGatewayStatuses(routes);
        var toggles = document.querySelectorAll('[data-gw-toggle]');
        toggles.forEach(function (btn) {
          var key = btn.getAttribute('data-gw-toggle');
          var gwPathMap = { gitshield: '/', audit: '/audit', 'audit-ui': '/audit-ui', app: '/app', monitor: '/monitor' };
          var gwPath = gwPathMap[key] || '/' + key;
          var route = routes.find(function (r) { return r.path === gwPath; });
          if (route !== undefined) {
            var enabled = !!route.enabled;
            btn.setAttribute('data-gw-enabled', enabled ? '1' : '0');
            btn.textContent = enabled ? 'On' : 'Off';
            btn.className = 'btn tiny ' + (enabled ? 'primary' : '');
            try { localStorage.setItem('gw_' + key, enabled ? '1' : '0'); } catch (e) {}
          } else {
            // Fall back to localStorage
            try {
              var saved = localStorage.getItem('gw_' + key);
              if (saved !== null) {
                var enabled = saved === '1';
                btn.setAttribute('data-gw-enabled', enabled ? '1' : '0');
                btn.textContent = enabled ? 'On' : 'Off';
                btn.className = 'btn tiny ' + (enabled ? 'primary' : '');
              }
            } catch (e) {}
          }
        });
      })
      .catch(function () {
        // API unavailable, fall back to localStorage
        var toggles = document.querySelectorAll('[data-gw-toggle]');
        toggles.forEach(function (btn) {
          try {
            var key = btn.getAttribute('data-gw-toggle');
            var saved = localStorage.getItem('gw_' + key);
            if (saved !== null) {
              var enabled = saved === '1';
              btn.setAttribute('data-gw-enabled', enabled ? '1' : '0');
              btn.textContent = enabled ? 'On' : 'Off';
              btn.className = 'btn tiny ' + (enabled ? 'primary' : '');
            }
          } catch (e) {}
        });
      });
  }

  // ---------------------------------------------------------------------------
  // Enterprise Workspaces (upgraded hub: hero stats, latency probes, focus
  // mode, Monitor deep-link chips - all workspaces stay inline, one origin)
  // ---------------------------------------------------------------------------
  var WS_ROUTES = { gitshield: '/gitshield', audit: '/audit', 'audit-ui': '/audit-ui', app: '/app', monitor: '/monitor' };

  function wsStatusPill(key, state) {
    // state: null = probing, true = online, false = offline
    var pill = el('wsStatus-' + key);
    if (!pill) return;
    if (state === null) {
      pill.className = 'ws-pill';
      pill.textContent = 'probing…';
      return;
    }
    pill.className = 'ws-pill ' + (state ? 'ok' : 'err');
    pill.textContent = state ? 'online' : 'offline';
  }

  function wsLatency(key, ms) {
    var node = el('wsLatency-' + key);
    if (node) node.textContent = ms == null ? '—' : (ms + ' ms');
  }

  function wsProbe(key) {
    var route = WS_ROUTES[key];
    if (!route) return;
    wsStatusPill(key, null);
    var t0 = performance.now();
    fetch(route, { method: 'GET', credentials: 'same-origin', cache: 'no-store' })
      .then(function (r) {
        wsLatency(key, Math.round(performance.now() - t0));
        wsStatusPill(key, r.status === 200 || r.status === 204 || r.status === 302 || r.status === 304);
        return r.status === 200 || r.status === 204 || r.status === 302 || r.status === 304;
      })
      .catch(function () {
        wsLatency(key, null);
        wsStatusPill(key, false);
        return false;
      });
  }

  // Probe/hero results are cached briefly: switching tabs must not re-storm
  // five workspace fetches every time (rate-limit friendliness). "Refresh
  // all" forces a live re-probe.
  var WS_CACHE = { probeAt: 0, probeResults: null, heroAt: 0, heroData: null };
  var WS_PROBE_TTL = 30000;
  var WS_HERO_TTL = 60000;

  function wsApplyProbeResults() {
    var res = WS_CACHE.probeResults || {};
    var online = 0;
    Object.keys(WS_ROUTES).forEach(function (key) {
      var r = res[key];
      if (!r) return;
      wsStatusPill(key, r.ok);
      wsLatency(key, r.ok ? r.ms : null);
      if (r.ok) online += 1;
    });
    var pill = el('wsOnlinePill');
    var total = Object.keys(WS_ROUTES).length;
    if (pill) {
      pill.className = 'pill ' + (online === total ? 'online' : (online ? '' : 'disabled'));
      pill.textContent = online + '/' + total + ' online';
    }
  }

  function loadWorkspaceHero(force) {
    var now = Date.now();
    if (!force && WS_CACHE.heroData && (now - WS_CACHE.heroAt) < WS_HERO_TTL) {
      var s = WS_CACHE.heroData;
      var set = function (id, v) { var n = el(id); if (n && v !== undefined && v !== null) n.textContent = v; };
      set('wsHeroFindings', fmtNum(s.total_findings != null ? s.total_findings : '-'));
      set('wsHeroCritical', fmtNum(s.critical_count != null ? s.critical_count : '-'));
      set('wsHeroHigh', fmtNum(s.high_count != null ? s.high_count : '-'));
      set('wsHeroRepos', fmtNum(s.total_repos != null ? s.total_repos : '-'));
      set('wsHeroScan', s.scan_status || '-');
      return;
    }
    api('/api/stats').then(function (stats) {
      if (!stats) return;
      WS_CACHE.heroData = stats;
      WS_CACHE.heroAt = Date.now();
      var set = function (id, v) { var n = el(id); if (n && v !== undefined && v !== null) n.textContent = v; };
      set('wsHeroFindings', fmtNum(stats.total_findings != null ? stats.total_findings : '-'));
      set('wsHeroCritical', fmtNum(stats.critical_count != null ? stats.critical_count : '-'));
      set('wsHeroHigh', fmtNum(stats.high_count != null ? stats.high_count : '-'));
      set('wsHeroRepos', fmtNum(stats.total_repos != null ? stats.total_repos : '-'));
      set('wsHeroScan', stats.scan_status || '-');
    }).catch(function () { /* hero stats stay '-' - honest empty */ });
  }

  function loadWorkspaceStatus(force) {
    var now = Date.now();
    if (!force && WS_CACHE.probeResults && (now - WS_CACHE.probeAt) < WS_PROBE_TTL) {
      wsApplyProbeResults();
      loadWorkspaceHero(false);
      return;
    }
    var keys = Object.keys(WS_ROUTES);
    var online = 0;
    var done = 0;
    WS_CACHE.probeResults = WS_CACHE.probeResults || {};
    var pill = el('wsOnlinePill');
    if (pill) pill.className = 'pill';
    keys.forEach(function (key) {
      var route = WS_ROUTES[key];
      wsStatusPill(key, null);
      var t0 = performance.now();
      fetch(route, { method: 'GET', credentials: 'same-origin', cache: 'no-store' })
        .then(function (r) {
          var ok = r.status === 200 || r.status === 204 || r.status === 302 || r.status === 304;
          var ms = Math.round(performance.now() - t0);
          WS_CACHE.probeResults[key] = { ok: ok, ms: ms };
          wsLatency(key, ok ? ms : null);
          wsStatusPill(key, ok);
          if (ok) online += 1;
        })
        .catch(function () {
          WS_CACHE.probeResults[key] = { ok: false, ms: null };
          wsLatency(key, null);
          wsStatusPill(key, false);
        })
        .finally(function () {
          done += 1;
          if (pill && done === keys.length) {
            WS_CACHE.probeAt = Date.now();
            pill.className = 'pill ' + (online === keys.length ? 'online' : (online ? '' : 'disabled'));
            pill.textContent = online + '/' + keys.length + ' online';
          }
        });
    });
    loadWorkspaceHero(force);
  }

  // Focus mode: expand one workspace card to full section width (one at a
  // time) so inline work is actually usable; everything else hides.
  function toggleWsFocus(key) {
    var section = el('workspaces');
    if (!section) return;
    var cards = section.querySelectorAll('.workspace-card');
    var target = section.querySelector('.workspace-card[data-ws="' + key + '"]');
    if (!target) return;
    var wasFocused = section.classList.contains('ws-focused') && target.classList.contains('ws-focus');
    cards.forEach(function (c) { c.classList.remove('ws-focus'); });
    section.classList.remove('ws-focused');
    if (!wasFocused) {
      target.classList.add('ws-focus');
      section.classList.add('ws-focused');
      var frame = el('wsFrame-' + key);
      if (frame && !frame.getAttribute('src')) frame.setAttribute('src', WS_ROUTES[key]);
      target.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }
    section.querySelectorAll('[data-ws-focus]').forEach(function (b) {
      var isTarget = b.getAttribute('data-ws-focus') === key;
      b.textContent = (isTarget && !wasFocused) ? 'Collapse' : 'Focus';
    });
  }

  window.reloadWorkspace = function reloadWorkspace(key) {
    var frame = el('wsFrame-' + key);
    if (frame) {
      wsStatusPill(key, null);
      wsLatency(key, null);
      frame.setAttribute('src', WS_ROUTES[key]);
      wsProbe(key);
      toast('Workspace reloaded: ' + key);
    }
  };

  // Delegated bindings for the workspace hub (focus / reload / chips / refresh)
  function initWorkspaceHub() {
    var section = el('workspaces');
    if (!section || section.getAttribute('data-hub-bound') === '1') return;
    section.setAttribute('data-hub-bound', '1');
    section.addEventListener('click', function (e) {
      var t = e.target.closest ? e.target.closest('[data-ws-focus],[data-ws-reload],[data-ws-chip]') : null;
      if (!t) return;
      if (t.hasAttribute('data-ws-focus')) { toggleWsFocus(t.getAttribute('data-ws-focus')); return; }
      if (t.hasAttribute('data-ws-reload')) { window.reloadWorkspace(t.getAttribute('data-ws-reload')); return; }
      if (t.hasAttribute('data-ws-chip')) {
        var dest = t.getAttribute('data-ws-chip'); // e.g. /monitor#section-findings
        var key = dest.indexOf('/monitor') === 0 ? 'monitor' : null;
        if (!key) return;
        if (!section.classList.contains('ws-focused')) toggleWsFocus(key);
        var frame = el('wsFrame-' + key);
        if (frame) { frame.setAttribute('src', dest); }
        return;
      }
    });
    var refreshAll = el('wsRefreshAll');
    if (refreshAll) refreshAll.addEventListener('click', function () {
      WS_CACHE.probeAt = 0; // force live re-probe past the cache
      WS_CACHE.heroAt = 0;
      loadWorkspaceStatus(true);
      toast('Workspace statuses re-probed');
    });
  }

  // Extend gateway path map so new workspaces are toggleable
  try {
    var gwEls = document.querySelectorAll('[data-gw-toggle]');
    gwEls.forEach(function (btn) {
      var key = btn.getAttribute('data-gw-toggle');
      if (key === 'audit-ui' || key === 'app') {
        // ensure attribute present for toggle handler
      }
    });
  } catch (e) {}

  /* ------------------------------------------------- command palette */
  var CMDK_VIEWS = [
    { key: 'monitor', label: 'Monitor', icon: 'i-radar' },
    { key: 'response', label: 'Response', icon: 'i-flag' },
    { key: 'governance', label: 'Governance', icon: 'i-badge-check' },
    { key: 'features', label: 'Features & Grants', icon: 'i-blocks' },
    { key: 'users', label: 'Users & Roles', icon: 'i-users' },
    { key: 'registry', label: 'Service Registry', icon: 'i-network' },
    { key: 'settings', label: 'Settings', icon: 'i-settings' },
    { key: 'workspaces', label: 'Enterprise Workspaces', icon: 'i-layers' },
    { key: 'gateway-urls', label: 'Gateway URLs', icon: 'i-globe' },
    { key: 'services', label: 'Connected Services', icon: 'i-server' }
  ];
  var cmdkState = { open: false, index: 0, items: [] };

  function cmdkItems(filter) {
    var q = String(filter || '').trim().toLowerCase();
    var items = [];
    CMDK_VIEWS.forEach(function (v) {
      if (!q || v.label.toLowerCase().indexOf(q) >= 0 || v.key.indexOf(q) >= 0) {
        items.push({ type: 'view', key: v.key, label: v.label, icon: v.icon, hint: 'view' });
      }
    });
    Object.keys(SA_MODULES).forEach(function (cat) {
      SA_MODULES[cat].forEach(function (m) {
        if (!q || m.label.toLowerCase().indexOf(q) >= 0 || String(m.key).indexOf(q) >= 0) {
          items.push({ type: 'module', cat: cat, key: m.key, label: m.label, icon: m.icon, hint: cat + ' · ' + m.seq });
        }
      });
    });
    return items.slice(0, 40);
  }

  function cmdkRender() {
    var results = el('cmdkResults');
    if (!results) return;
    var input = el('cmdkInput');
    var items = cmdkItems(input ? input.value : '');
    cmdkState.items = items;
    if (cmdkState.index >= items.length) cmdkState.index = Math.max(0, items.length - 1);
    if (!items.length) {
      results.innerHTML = '<div class="cmdk-empty">No matches</div>';
      return;
    }
    var html = [];
    var lastType = '';
    items.forEach(function (item, i) {
      if (item.type !== lastType) {
        html.push('<div class="cmdk-group-label">' + (item.type === 'view' ? 'Views' : 'Modules') + '</div>');
        lastType = item.type;
      }
      html.push('<button type="button" class="cmdk-item' + (i === cmdkState.index ? ' selected' : '') + '" data-cmdk-index="' + i + '" role="option" aria-selected="' + (i === cmdkState.index ? 'true' : 'false') + '">'
        + '<svg class="icon" width="15" height="15"><use href="#' + item.icon + '"/></svg>'
        + '<span class="cmdk-item-label">' + escapeHtml(item.label) + '</span>'
        + '<span class="cmdk-item-hint">' + escapeHtml(item.hint) + '</span>'
        + '</button>');
    });
    results.innerHTML = html.join('');
  }

  function cmdkOpen() {
    var overlay = el('cmdkOverlay');
    if (!overlay) return;
    overlay.hidden = false;
    cmdkState.open = true;
    cmdkState.index = 0;
    var input = el('cmdkInput');
    if (input) {
      input.value = '';
      cmdkRender();
      input.focus();
    }
  }

  function cmdkClose() {
    var overlay = el('cmdkOverlay');
    if (overlay) overlay.hidden = true;
    cmdkState.open = false;
  }

  function cmdkSelect(index) {
    var item = cmdkState.items[index];
    if (!item) return;
    cmdkClose();
    if (item.type === 'view') {
      showView(item.key, true);
    } else if (item.cat) {
      openSaModule(item.cat, item.key, true);
    }
  }

  function initCommandPalette() {
    var hint = el('cmdkHint');
    if (hint && /Mac|iPhone|iPad|iPod/.test(String(navigator.platform || ''))) hint.textContent = '\u2318 K';

    var trigger = el('cmdkBtn');
    if (trigger) trigger.addEventListener('click', cmdkOpen);

    var overlay = el('cmdkOverlay');
    if (overlay) {
      overlay.addEventListener('click', function (e) {
        if (e.target === overlay) cmdkClose();
      });
    }

    var results = el('cmdkResults');
    if (results) {
      results.addEventListener('click', function (e) {
        var node = e.target;
        var btn = node && node.closest ? node.closest('[data-cmdk-index]') : null;
        if (btn) cmdkSelect(parseInt(btn.getAttribute('data-cmdk-index'), 10));
      });
    }

    var input = el('cmdkInput');
    if (input) {
      input.addEventListener('input', function () {
        cmdkState.index = 0;
        cmdkRender();
      });
    }

    document.addEventListener('keydown', function (e) {
      var key = String(e.key || '');
      if ((e.ctrlKey || e.metaKey) && key.toLowerCase() === 'k') {
        e.preventDefault();
        if (cmdkState.open) cmdkClose();
        else cmdkOpen();
        return;
      }
      if (!cmdkState.open) return;
      if (key === 'Escape') {
        e.preventDefault();
        cmdkClose();
      } else if (key === 'ArrowDown') {
        e.preventDefault();
        cmdkState.index = Math.min(cmdkState.items.length - 1, cmdkState.index + 1);
        cmdkRender();
      } else if (key === 'ArrowUp') {
        e.preventDefault();
        cmdkState.index = Math.max(0, cmdkState.index - 1);
        cmdkRender();
      } else if (key === 'Enter') {
        e.preventDefault();
        cmdkSelect(cmdkState.index);
      }
    });
  }
})();
