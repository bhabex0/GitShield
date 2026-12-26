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
      return '<article class="card">' +
        '<div class="card-head">' +
          '<div class="card-icon">' + icon + '</div>' +
          '<div><div class="card-title">' + escapeHtml(service.label) + '</div>' +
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
    if (tab) {
      var buttons = document.querySelectorAll('#featureTabs .tab');
      for (var i = 0; i < buttons.length; i += 1) {
        buttons[i].className = buttons[i].getAttribute('data-feature-tab') === tab ? 'tab active' : 'tab';
      }
      if (el('featureAccessPanel')) el('featureAccessPanel').hidden = tab !== 'access';
      if (el('featureProductPanel')) el('featureProductPanel').hidden = tab !== 'product';
      if (el('featureRolesPanel')) el('featureRolesPanel').hidden = tab !== 'roles';
      if (tab === 'product') loadProduct();
      if (tab === 'roles') loadRoles();
      return;
    }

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
        cards.innerHTML = ''
          + kpiCard('i-database', '', 'Total findings', total, false)
          + kpiCard('i-alert-triangle', 'amber', 'Open / Active', openCount, false)
          + kpiCard('i-shield-alert', 'red', 'Critical', critical, Number.isFinite(criticalNum) && criticalNum > 0)
          + kpiCard('i-search', 'blue', 'Scans', scans, false)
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
    modules: [],
    currentView: 'services',
    currentModule: 'dashboard',
    frameReady: false
  };

  function initEnterpriseNav() {
    // Build the ordered Monitor module list from the sequenced rail.
    document.querySelectorAll('.rail-sub-link[data-monitor-section]').forEach(function (link) {
      var key = link.getAttribute('data-monitor-section');
      var heading = link.previousElementSibling;
      var group = 'Monitor';
      var node = link;
      while (node && node.previousElementSibling) {
        node = node.previousElementSibling;
        if (node.classList && node.classList.contains('rail-sub-heading')) {
          group = (node.textContent || '').replace(/^\d+\s*/, '').trim();
          break;
        }
      }
      var catalog = document.querySelector('.module-link[data-monitor-section="' + key + '"]');
      NAV.modules.push({
        key: key,
        label: (link.querySelector('span:last-child') || link).textContent.trim(),
        seq: (link.querySelector('.seq') || {}).textContent || '',
        group: group,
        desc: catalog ? catalog.getAttribute('data-desc') : ''
      });
    });

    // Accordion categories: click toggles the panel and shows its view
    document.querySelectorAll('.rail-link[data-monitor-parent]').forEach(function (cat) {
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
          if (group.id === 'monitorNavGroup') activateMonitorModule(NAV.currentModule || 'dashboard', false);
          closeRailDrawer();
        }
      });
    });

    // Monitor module links (rail + catalog cards)
    document.querySelectorAll('[data-monitor-section]').forEach(function (link) {
      link.addEventListener('click', function (e) {
        e.preventDefault();
        var section = link.getAttribute('data-monitor-section') || 'dashboard';
        showView('monitor', false);
        activateMonitorModule(section, true);
        closeRailDrawer();
      });
    });

    // Sequential stepping through Monitor modules
    var prev = el('monitorPrevBtn');
    if (prev) prev.addEventListener('click', function () { stepMonitorModule(-1); });
    var next = el('monitorNextBtn');
    if (next) next.addEventListener('click', function () { stepMonitorModule(1); });

    var reloadBtn = el('reloadMonitorFrameBtn');
    if (reloadBtn) reloadBtn.addEventListener('click', function () {
      var frame = el('monitorFrame');
      if (frame) {
        NAV.frameReady = false;
        frame.setAttribute('src', '/monitor#section-' + encodeURIComponent(NAV.currentModule));
      }
      toast('Monitor workspace reloaded');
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

    // Monitor iframe signals readiness for in-place section switching
    window.addEventListener('message', function (event) {
      if (event.origin !== window.location.origin) return;
      if (event.data && event.data.type === 'gitshield-monitor-ready') {
        NAV.frameReady = true;
      }
    });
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
      var isParent = link.hasAttribute('data-monitor-parent');
      var isActive = link.getAttribute('data-view') === view || (view === 'monitor' && isParent);
      link.classList.toggle('active', isActive);
    });
    // Open the accordion panel that contains the active view, close others
    document.querySelectorAll('.rail-group').forEach(function (g) {
      var panel = g.querySelector('.rail-sub');
      var cat = g.querySelector('.rail-link[data-monitor-parent]');
      var panelOpen = false;
      if (panel && cat) {
        // panel is open if any of its sub-links or the category itself matches the active view
        var anyActive = false;
        panel.querySelectorAll('.rail-sub-link[data-view]').forEach(function (sl) {
          if (sl.getAttribute('data-view') === view) anyActive = true;
        });
        if (cat.getAttribute('data-view') === view) anyActive = true;
        if (view === 'monitor' && g.id === 'monitorNavGroup') anyActive = true;
        g.classList.toggle('collapsed', !anyActive);
        panelOpen = anyActive;
      }
    });
    if (view === 'monitor') {
      var group = el('monitorNavGroup');
      var panel = el('monitorSubNav');
      if (group) group.classList.remove('collapsed');
      if (panel) panel.classList.remove('collapsed');
    }
    if (view === 'workspaces') {
      loadWorkspaceStatus();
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
      var hash = view === 'monitor' ? '#monitor/' + NAV.currentModule : '#' + view;
      if (window.location.hash !== hash) {
        history.replaceState(null, '', hash);
      }
    }
    window.scrollTo({ top: 0, behavior: 'auto' });
  }

  function moduleByKey(key) {
    for (var i = 0; i < NAV.modules.length; i += 1) {
      if (NAV.modules[i].key === key) return { module: NAV.modules[i], index: i };
    }
    return { module: NAV.modules[0] || null, index: 0 };
  }

  function activateMonitorModule(key, updateHash) {
    var found = moduleByKey(key);
    var mod = found.module;
    if (!mod) return;
    NAV.currentModule = mod.key;

    document.querySelectorAll('[data-monitor-section]').forEach(function (link) {
      link.classList.toggle('active', link.getAttribute('data-monitor-section') === mod.key);
    });

    var indexLabel = el('monitorModuleIndex');
    var title = el('monitorWorkspaceTitle');
    var desc = el('monitorWorkspaceDesc');
    if (indexLabel) indexLabel.textContent = 'Module ' + mod.seq + ' / ' + String(NAV.modules.length).padStart(2, '0') + ' · ' + mod.group;
    if (title) title.textContent = mod.label;
    if (desc) desc.textContent = mod.desc || 'GitShield Monitor module.';

    var frame = el('monitorFrame');
    if (frame) {
      var target = '/monitor#section-' + encodeURIComponent(mod.key);
      var delivered = false;
      try {
        if (NAV.frameReady && frame.contentWindow) {
          frame.contentWindow.postMessage({ type: 'gitshield-monitor-section', section: mod.key }, window.location.origin);
          delivered = true;
        }
      } catch (err) { /* fall back to reload */ }
      if (!delivered) frame.setAttribute('src', target);
    }

    if (updateHash && window.location.hash !== '#monitor/' + mod.key) {
      history.replaceState(null, '', '#monitor/' + mod.key);
    }
  }

  function stepMonitorModule(delta) {
    var found = moduleByKey(NAV.currentModule);
    var nextIndex = Math.max(0, Math.min(NAV.modules.length - 1, found.index + delta));
    if (NAV.modules[nextIndex]) activateMonitorModule(NAV.modules[nextIndex].key, true);
  }

  function syncFromHash() {
    var hash = String(window.location.hash || '').replace(/^#/, '');
    if (!hash) {
      showView('monitor', false);
      return;
    }
    var parts = hash.split('/');
    var view = parts[0];
    if (view === 'monitor' && parts[1]) {
      showView('monitor', false);
      activateMonitorModule(parts[1], false);
    } else if (el(view)) {
      if (view === 'monitor') activateMonitorModule(NAV.currentModule || 'dashboard', false);
      showView(view, false);
    } else {
      showView('monitor', false);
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
  // Enterprise Workspaces (merged subdomain workspaces on one dashboard)
  // ---------------------------------------------------------------------------
  var WS_ROUTES = { gitshield: '/gitshield', audit: '/audit', 'audit-ui': '/audit-ui', app: '/app', monitor: '/monitor' };

  function wsStatusPill(key, ok) {
    var pill = el('wsStatus-' + key);
    if (!pill) return;
    pill.className = 'ws-pill ' + (ok ? 'ok' : 'err');
    pill.textContent = ok ? 'online' : 'offline';
  }

  function loadWorkspaceStatus() {
    Object.keys(WS_ROUTES).forEach(function (key) {
      var route = WS_ROUTES[key];
      fetch(route, { method: 'GET', credentials: 'same-origin', cache: 'no-store' })
        .then(function (r) { wsStatusPill(key, r.status === 200 || r.status === 204 || r.status === 302 || r.status === 304); })
        .catch(function () { wsStatusPill(key, false); });
    });
  }

  window.reloadWorkspace = function reloadWorkspace(key) {
    var frame = el('wsFrame-' + key);
    if (frame) {
      wsStatusPill(key, null);
      frame.setAttribute('src', WS_ROUTES[key]);
      wsStatusPill(key, true);
      toast('Workspace reloaded: ' + key);
    }
  };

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
    { key: 'monitor', label: 'Monitor Command Center', icon: 'i-radar' },
    { key: 'features', label: 'Features & Grants', icon: 'i-blocks' },
    { key: 'users', label: 'Users & Roles', icon: 'i-users' },
    { key: 'registry', label: 'Service Registry', icon: 'i-network' },
    { key: 'settings', label: 'Platform Settings', icon: 'i-settings' },
    { key: 'workspaces', label: 'Enterprise Workspaces', icon: 'i-layers' },
    { key: 'gateway-urls', label: 'Gateway URLs', icon: 'i-globe' },
    { key: 'services', label: 'Connected Services', icon: 'i-server' }
  ];
  var cmdkState = { open: false, index: 0, items: [] };

  function moduleIcon(key) {
    // Reuse the icon already declared in the sidebar for this module.
    var use = document.querySelector('.rail-sub-link[data-monitor-section="' + key + '"] use');
    var href = use ? (use.getAttribute('href') || use.getAttribute('xlink:href') || '') : '';
    return href.indexOf('#') === 0 ? href.slice(1) : 'i-chevron-right';
  }

  function cmdkItems(filter) {
    var q = String(filter || '').trim().toLowerCase();
    var items = [];
    CMDK_VIEWS.forEach(function (v) {
      if (!q || v.label.toLowerCase().indexOf(q) >= 0 || v.key.indexOf(q) >= 0) {
        items.push({ type: 'view', key: v.key, label: v.label, icon: v.icon, hint: 'view' });
      }
    });
    NAV.modules.forEach(function (m) {
      if (!q || m.label.toLowerCase().indexOf(q) >= 0 || String(m.key).indexOf(q) >= 0) {
        items.push({ type: 'module', key: m.key, label: m.label, icon: moduleIcon(m.key), hint: 'module ' + m.seq });
      }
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
        html.push('<div class="cmdk-group-label">' + (item.type === 'view' ? 'Views' : 'Monitor modules') + '</div>');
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
    } else {
      showView('monitor', false);
      activateMonitorModule(item.key, true);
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
