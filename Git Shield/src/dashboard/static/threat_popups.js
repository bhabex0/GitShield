/* ============================================================================
   GitShield Threat Popups - live finding/attack notifications for every
   dashboard (IRM/Analyst/Viewer v2, Super Admin, Monitor, React /app).

   Look: transparent green "hacking terminal" toasts - translucent dark glass,
   matrix green (#00ff41) monospace text, scanlines, glow, blinking cursor,
   5-second auto-dismiss with a decaying progress bar.

   Data: polls /api/findings (viewer-readable, same API the tables use) and
   diffs finding ids - the first successful poll is a SILENT baseline (no
   popup storm on page load), subsequent polls popup genuinely new findings.
   For analyst+ roles it also polls /api/notifications/recent for
   attack/alert/correlation-type events (403 for viewers is silently skipped).

   Public API (window.ThreatPopups):
     start(opts?)  - begin polling (auto-starts ~2.5s after load anyway)
     stop()        - stop polling and remove the stack
     push(item)    - show one popup immediately (same shape as /api/findings
                     rows; used for tests and future alert wiring)
     config        - live-tweakable settings

   Drop-in: include this file once per page; it injects its own CSS and
   works with any of the three localStorage token keys. No dependencies.
   ==========================================================================*/
(function () {
  'use strict';

  var TOKEN_KEYS = ['gitshield-token', 'glm_token', 'auth_token'];

  var config = {
    pollMs: 12000,          // findings/notification poll interval
    dismissMs: 5000,        // auto-dismiss after 5 seconds (product spec)
    maxVisible: 4,          // stacked popups before the oldest is pruned
    maxPerCycle: 3,         // popup cap per poll (flood protection)
    findingsUrl: '/api/findings?limit=15',
    notificationsUrl: '/api/notifications/recent?limit=10',
    pollNotifications: true // analyst+ intel/alert events (silently 403s for viewers)
  };

  var state = {
    timer: null,
    notifTimer: null,
    knownFindings: null,    // null = baseline not taken yet
    knownNotifs: null,
    stack: null,
    cssReady: false,
    started: false,
    hidden: !!document.hidden // page may load in a background tab
  };

  // Pause polling in background tabs: N open dashboards = N pollers, which
  // tripped the per-IP rate limit (429s) whenever several tabs sat in the
  // background. Only the visible surface polls; a returning tab resyncs at
  // once (and pops nothing for findings that arrived while it was away -
  // the baseline diff still fires exactly once per new finding).
  document.addEventListener('visibilitychange', function () {
    state.hidden = !!document.hidden;
    if (!state.hidden && state.timer) { pollFindings(); pollNotifications(); }
  });

  /* --------------------------------------------------------------- helpers */

  function token() {
    for (var i = 0; i < TOKEN_KEYS.length; i += 1) {
      try {
        var v = localStorage.getItem(TOKEN_KEYS[i]);
        if (v) return v;
      } catch (e) { /* ignore */ }
    }
    return '';
  }

  function apiGet(path) {
    return fetch(path, {
      headers: { 'Authorization': 'Bearer ' + token() },
      credentials: 'same-origin'
    }).then(function (res) {
      if (!res.ok) throw Object.assign(new Error('HTTP ' + res.status), { status: res.status });
      return res.json();
    });
  }

  function esc(s) {
    return String(s == null ? '' : s);
  }

  function shortTime(iso) {
    try {
      var d = new Date(iso);
      if (isNaN(d.getTime())) return esc(iso).slice(0, 19).replace('T', ' ');
      return d.toISOString().slice(11, 19) + 'Z';
    } catch (e) { return ''; }
  }

  function severityFrame(sev) {
    switch (String(sev || '').toLowerCase()) {
      case 'critical': return { tag: '[!!] ATTACK DETECTED', cls: ' gs-tp-critical' };
      case 'high':     return { tag: '[!] THREAT DETECTED',  cls: '' };
      case 'medium':   return { tag: '[*] FINDING LOGGED',   cls: '' };
      default:         return { tag: '[i] FINDING LOGGED',   cls: '' };
    }
  }

  /* ------------------------------------------------------------------ CSS */

  var CSS = [
    '.gs-tp-stack{position:fixed;top:74px;right:16px;z-index:96;display:flex;',
    'flex-direction:column;gap:10px;pointer-events:none;max-width:min(340px,calc(100vw - 32px));}',

    '.gs-tp{pointer-events:auto;position:relative;overflow:hidden;',
    'background:rgba(1,12,6,0.78);',
    '-webkit-backdrop-filter:blur(7px) saturate(1.3);backdrop-filter:blur(7px) saturate(1.3);',
    'border:1px solid rgba(0,255,65,0.35);border-left:3px solid #00ff41;border-radius:6px;',
    'padding:9px 12px 13px;',
    "font-family:'JetBrains Mono','Cascadia Code',Consolas,'Courier New',monospace;",
    'color:#00ff41;font-size:11px;line-height:1.55;',
    'box-shadow:0 0 22px rgba(0,255,65,0.18),0 10px 26px rgba(0,0,0,0.5);',
    'text-shadow:0 0 6px rgba(0,255,65,0.35);',
    'animation:gsTpIn .28s cubic-bezier(.21,1.02,.73,1);}',

    /* CRT scanlines */
    '.gs-tp::after{content:"";position:absolute;inset:0;pointer-events:none;',
    'background:repeating-linear-gradient(0deg,rgba(0,255,65,0.045) 0 1px,transparent 1px 3px);}',

    '.gs-tp.gs-tp-critical{border-color:rgba(0,255,65,0.65);',
    'box-shadow:0 0 30px rgba(0,255,65,0.32),0 10px 26px rgba(0,0,0,0.55);}',

    '.gs-tp-head{display:flex;align-items:center;justify-content:space-between;gap:8px;',
    'font-weight:700;letter-spacing:.07em;font-size:10.5px;margin-bottom:4px;}',
    '.gs-tp-tag{white-space:nowrap;overflow:hidden;text-overflow:ellipsis;}',
    '.gs-tp-cursor{display:inline-block;margin-left:2px;animation:gsTpBlink 1s steps(1) infinite;}',
    '.gs-tp-x{background:none;border:0;color:rgba(0,255,65,0.7);cursor:pointer;',
    'font:inherit;font-size:13px;line-height:1;padding:0 2px;border-radius:4px;flex-shrink:0;}',
    '.gs-tp-x:hover{color:#00ff41;background:rgba(0,255,65,0.12);}',

    '.gs-tp-line{color:rgba(0,255,65,0.82);white-space:nowrap;overflow:hidden;',
    'text-overflow:ellipsis;}',
    '.gs-tp-line b{color:#00ff41;font-weight:700;}',
    '.gs-tp-dim{color:rgba(0,255,65,0.55);}',

    '.gs-tp-bar{position:absolute;left:0;bottom:0;height:2px;width:100%;',
    'background:#00ff41;box-shadow:0 0 8px rgba(0,255,65,0.8);',
    'animation:gsTpBar linear forwards;}',

    '.gs-tp.gs-tp-out{animation:gsTpOut .3s ease forwards;}',

    '@keyframes gsTpIn{from{opacity:0;transform:translateX(26px);}to{opacity:1;transform:none;}}',
    '@keyframes gsTpOut{to{opacity:0;transform:translateX(26px);}}',
    '@keyframes gsTpBar{from{width:100%;}to{width:0;}}',
    '@keyframes gsTpBlink{50%{opacity:0;}}',

    '@media (prefers-reduced-motion:reduce){',
    '.gs-tp,.gs-tp.gs-tp-out{animation:none;}.gs-tp-cursor{animation:none;}',
    '}'
  ].join('');

  function ensureCss() {
    if (state.cssReady) return;
    if (document.getElementById('gs-threat-popups-css')) { state.cssReady = true; return; }
    var style = document.createElement('style');
    style.id = 'gs-threat-popups-css';
    style.textContent = CSS;
    document.head.appendChild(style);
    state.cssReady = true;
  }

  function ensureStack() {
    if (state.stack && document.body.contains(state.stack)) return state.stack;
    var stack = document.createElement('div');
    stack.className = 'gs-tp-stack';
    stack.setAttribute('role', 'status');
    stack.setAttribute('aria-live', 'polite');
    document.body.appendChild(stack);
    state.stack = stack;
    return stack;
  }

  /* ---------------------------------------------------------------- popup */

  function dismiss(el) {
    if (!el || el.classList.contains('gs-tp-out')) return;
    el.classList.add('gs-tp-out');
    setTimeout(function () { if (el.parentNode) el.parentNode.removeChild(el); }, 320);
  }

  function line(label, value, dim) {
    var div = document.createElement('div');
    div.className = 'gs-tp-line' + (dim ? ' gs-tp-dim' : '');
    var b = document.createElement('b');
    b.textContent = label + ' ';
    div.appendChild(b);
    div.appendChild(document.createTextNode(esc(value)));
    return div;
  }

  /**
   * Show one popup. item: {id, severity, rule_id, rule_name, file_path,
   * github_username, repo_full_name, risk_score, first_seen_at} OR a free
   * {tag, lines:[{label,value,dim}], cls} for intel alerts.
   */
  function push(item) {
    ensureCss();
    var stack = ensureStack();

    var el = document.createElement('div');
    var frame;
    var lines = [];

    if (item && item.tag) {
      // intel/alert style popup
      frame = { tag: item.tag, cls: item.cls || '' };
      lines = item.lines || [];
    } else {
      var sev = (item && item.severity) || 'info';
      frame = severityFrame(sev);
      var rule = (item && (item.rule_name || item.rule_id)) || 'unknown-rule';
      var file = (item && item.file_path) || '';
      var who = [item && item.github_username ? '@' + item.github_username : '',
                 item && (item.repo_full_name || item.repo) || '']
                .filter(Boolean).join(' :: ');
      var when = shortTime(item && (item.first_seen_at || item.last_seen_at));
      var risk = item && item.risk_score != null ? '  RISK ' + item.risk_score : '';
      lines = [
        { label: 'RULE', value: rule },
        { label: 'FILE', value: file || '-' },
        { label: 'WHO ', value: who || '-', dim: true },
        { label: 'TIME', value: (when || '-') + risk, dim: true }
      ];
    }

    el.className = 'gs-tp' + frame.cls;

    var head = document.createElement('div');
    head.className = 'gs-tp-head';
    var tag = document.createElement('span');
    tag.className = 'gs-tp-tag';
    tag.textContent = frame.tag + (item && item.id != null ? ' #' + item.id : '');
    var cursor = document.createElement('span');
    cursor.className = 'gs-tp-cursor';
    cursor.textContent = '\u2588';
    tag.appendChild(cursor);
    var x = document.createElement('button');
    x.className = 'gs-tp-x';
    x.setAttribute('aria-label', 'Dismiss notification');
    x.textContent = '\u00d7';
    x.addEventListener('click', function () { clearTimeout(timer); dismiss(el); });
    head.appendChild(tag);
    head.appendChild(x);
    el.appendChild(head);

    lines.forEach(function (l) { el.appendChild(line(l.label, l.value, l.dim)); });

    var bar = document.createElement('div');
    bar.className = 'gs-tp-bar';
    bar.style.animationDuration = config.dismissMs + 'ms';
    el.appendChild(bar);

    stack.appendChild(el);

    // prune oldest when over the cap
    while (stack.children.length > config.maxVisible) {
      dismiss(stack.firstElementChild);
      if (stack.firstElementChild === stack.lastElementChild) break;
    }

    var timer = setTimeout(function () { dismiss(el); }, config.dismissMs);
    return el;
  }

  /* --------------------------------------------------------------- polling */

  function pollFindings() {
    if (state.hidden) return;
    if (!token()) return; // not signed in yet - silent
    apiGet(config.findingsUrl).then(function (payload) {
      var rows = payload.findings || payload.items || [];
      var ids = {};
      rows.forEach(function (f) {
        var id = f.id != null ? f.id : f.finding_id;
        if (id != null) ids[id] = true;
      });

      if (state.knownFindings === null) {
        // baseline: never popup the pre-existing backlog
        state.knownFindings = ids;
        return;
      }

      var fresh = rows.filter(function (f) {
        var id = f.id != null ? f.id : f.finding_id;
        return id != null && !state.knownFindings[id];
      });
      Object.keys(ids).forEach(function (k) { state.knownFindings[k] = true; });

      // keep the known-set bounded (most recent first in the payload)
      var knownKeys = Object.keys(state.knownFindings);
      if (knownKeys.length > 300) {
        knownKeys.slice(0, knownKeys.length - 300).forEach(function (k) {
          delete state.knownFindings[k];
        });
      }

      fresh.slice(0, config.maxPerCycle).forEach(function (f) { push(f); });
    }).catch(function () { /* 401/403/network: dashboard owns auth UX - stay silent */ });
  }

  var INTEL_RE = /attack|dark|breach|correlat|alert|intrusion|threat/i;

  function pollNotifications() {
    if (state.hidden) return;
    if (!config.pollNotifications || !token()) return;
    apiGet(config.notificationsUrl).then(function (payload) {
      var items = payload.items || [];
      var keys = items.map(function (n) {
        return (n.event_time || '') + '|' + (n.event_type || '') + '|' + (n.entity_id || '');
      });

      if (state.knownNotifs === null) { state.knownNotifs = {}; keys.forEach(function (k) { state.knownNotifs[k] = true; }); return; }

      var fresh = [];
      keys.forEach(function (k, i) {
        if (!state.knownNotifs[k] && INTEL_RE.test(items[i].event_type || '')) fresh.push(items[i]);
        state.knownNotifs[k] = true;
      });

      fresh.slice(0, config.maxPerCycle).forEach(function (n) {
        push({
          tag: '[>>] INTEL ALERT',
          lines: [
            { label: 'EVENT', value: n.event_type || 'alert' },
            { label: 'ACTOR', value: n.actor || '-', dim: true },
            { label: 'ENTITY', value: (n.entity_type || '') + ' ' + (n.entity_id || ''), dim: true },
            { label: 'TIME', value: shortTime(n.event_time), dim: true }
          ]
        });
      });
    }).catch(function (err) {
      // Viewers get 403 here by design (audit trail is analyst+ - review H2).
      // On 403, STOP polling this endpoint for the session: re-polling an
      // endpoint the role can never read is wasted requests + console noise
      // (and burns rate-limit budget). 401/network keep retrying - the
      // session may simply need a refresh.
      if (err && err.status === 403) {
        config.pollNotifications = false;
        if (state.notifTimer) { clearInterval(state.notifTimer); state.notifTimer = null; }
      }
    });
  }

  /* ------------------------------------------------------------ lifecycle */

  function start(opts) {
    if (opts) Object.keys(opts).forEach(function (k) { config[k] = opts[k]; });
    ensureCss();
    ensureStack();
    if (state.timer) return; // idempotent
    state.started = true;
    pollFindings();
    pollNotifications();
    state.timer = setInterval(pollFindings, config.pollMs);
    state.notifTimer = setInterval(pollNotifications, config.pollMs);
  }

  function stop() {
    if (state.timer) clearInterval(state.timer);
    if (state.notifTimer) clearInterval(state.notifTimer);
    state.timer = state.notifTimer = null;
    if (state.stack && state.stack.parentNode) state.stack.parentNode.removeChild(state.stack);
    state.stack = null;
    state.started = false;
  }

  // Auto-start shortly after load. Unauthenticated pages just poll into a
  // silent 401 until a token exists (the login redirect handles UX).
  function autoStart() {
    if (state.started) return;
    if (document.readyState === 'loading') {
      document.addEventListener('DOMContentLoaded', function () { setTimeout(start, 2500); });
    } else {
      setTimeout(start, 2500);
    }
  }
  autoStart();

  window.ThreatPopups = { start: start, stop: stop, push: push, config: config };
})();