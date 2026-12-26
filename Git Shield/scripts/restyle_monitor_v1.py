# -*- coding: utf-8 -*-
"""Restyle the Monitor workspace dashboard (nested git-shield tree, served at
/monitor via MONITOR_STATIC_DIR) to the unified GitShield enterprise design
language: SVG sprite icons, GLM branding removal, palette unification,
severity ramp fix, sticky header. Idempotent."""
import re
import sys
from pathlib import Path

ROOT = Path(r"C:\Users\bhabe\Documents\PROJECTS\Git Shield")
MON = ROOT / "git-shield" / "src" / "dashboard" / "static"
SA = ROOT / "src" / "dashboard" / "static" / "super_admin.html"

SECTION_ICONS = {
    "dashboard": "i-dashboard", "findings": "i-alert-triangle",
    "findingsOverview": "i-alert-triangle", "darkweb": "i-eye-off",
    "activity": "i-zap", "audit": "i-scroll-text", "scans": "i-search",
    "incidents": "i-flag", "sla": "i-clock", "remediation": "i-wrench",
    "integrations": "i-arrow-left-right", "rules": "i-sliders",
    "nhi": "i-key", "postincident": "i-clipboard-check", "evidence": "i-archive",
    "coverage": "i-target", "observability": "i-activity",
    "pushprotection": "i-shield-check", "clients": "i-smartphone",
    "devops": "i-cpu", "users": "i-users", "offboarded": "i-user-minus",
    "settings": "i-settings", "compliance": "i-badge-check",
    "pdfcoverage": "i-file-check",
}
SETTING_ICONS = {
    "general": "i-settings", "alerts": "i-bell", "detection": "i-search",
    "compliance": "i-badge-check", "gateway": "i-globe",
}

NEW_SYMBOLS = (
    '<symbol id="i-plus" viewBox="0 0 24 24"><path d="M5 12h14"/><path d="M12 5v14"/></symbol>\n'
    '  <symbol id="i-bell" viewBox="0 0 24 24"><path d="M6 8a6 6 0 0 1 12 0c0 7 3 9 3 9H3s3-2 3-9"/><path d="M10.3 21a1.94 1.94 0 0 0 3.4 0"/></symbol>\n'
)


def svg(icon: str, size: int, cls: str = "") -> str:
    c = f' {cls}' if cls else ''
    return (f'<svg class="icon{c}" width="{size}" height="{size}" aria-hidden="true">'
            f'<use href="#{icon}"/></svg>')


def get_sprite() -> str:
    sa = SA.read_text(encoding="utf-8")
    m = re.search(
        r'<svg xmlns="http://www\.w3\.org/2000/svg" style="display:none" aria-hidden="true">.*?</svg>',
        sa, re.DOTALL)
    sprite = m.group(0)
    # extend with monitor-only symbols before the closing tag
    sprite = sprite.replace("</svg>", NEW_SYMBOLS + "</svg>")
    return sprite


def restyle_html(html: str, report: dict) -> str:
    # 1) sprite injection
    if 'id="i-dashboard"' not in html:
        sprite = get_sprite()
        html = html.replace(
            '<a href="#main-content" class="skip-link">Skip to main content</a>',
            '<a href="#main-content" class="skip-link">Skip to main content</a>\n\n' + sprite,
            1)
        report["sprite"] = "injected"
    else:
        report["sprite"] = "already present"

    # 2) nav item icons (by data-setting / data-section)
    replaced = [0]
    unmapped = []

    def nav_repl(m):
        attrs, inner, close = m.group(1), m.group(2), m.group(3)
        gm = re.search(r'<span class="nav-icon">.*?</span>', inner, re.DOTALL)
        if not gm:
            return m.group(0)
        setting = re.search(r'data-setting="([^"]+)"', attrs)
        section = re.search(r'data-section="([^"]+)"', attrs)
        icon = None
        if setting:
            icon = SETTING_ICONS.get(setting.group(1))
        if not icon and section:
            icon = SECTION_ICONS.get(section.group(1))
        if not icon:
            unmapped.append(section.group(1) if section else "?")
            return m.group(0)
        inner = inner[: gm.start()] + svg(icon, 14, "nav-icon") + inner[gm.end():]
        replaced[0] += 1
        return attrs + inner + close

    html = re.sub(r'(<a [^>]*class="nav-item[^"]*"[^>]*>)(.*?)(</a>)',
                  nav_repl, html, flags=re.DOTALL)
    report["nav_items"] = f"{replaced[0]} replaced, unmapped={unmapped}"

    # 3) nav category icons
    cat = [0]

    def cat_repl(m):
        open_tag, inner, close = m.group(1), m.group(2), m.group(3)
        gm = re.search(r'<span class="nav-category-icon">.*?</span>', inner, re.DOTALL)
        if not gm:
            return m.group(0)
        ac = re.search(r'aria-controls="([^"]+)"', open_tag)
        controls = ac.group(1) if ac else ""
        if "super-admin-dashboard" in open_tag:
            icon = "i-shield"
        elif controls == "settingsCategoryPanel":
            icon = "i-settings"
        else:
            icon = "i-blocks"
        inner = inner[: gm.start()] + svg(icon, 16, "nav-category-icon") + inner[gm.end():]
        cat[0] += 1
        return open_tag + inner + close

    html = re.sub(r'(<(?:button|a) [^>]*class="nav-category"[^>]*>)(.*?)(</(?:button|a)>)',
                  cat_repl, html, flags=re.DOTALL)
    report["nav_categories"] = cat[0]

    # 4) contextual emoji/glyph icon replacements (label lookahead where needed)
    icon_map = [
        # (class, glyph, icon, optional label lookahead)
        ("section-icon", "\U0001F4CA", "i-dashboard", None),
        ("section-icon", "\U0001F6A8", "i-alert-triangle", None),
        ("card-icon", "\U0001F525", "i-alert-triangle", None),
        ("empty-icon", "\U0001F50D", "i-search", None),
        ("widget-icon", "\U0001F4C8", "i-activity", None),
        ("section-icon", "\U0001F310", "i-eye-off", None),
        ("empty-icon", "\U0001F310", "i-eye-off", None),
        ("card-icon", "\U0001F4E5", "i-archive", None),
        ("card-icon", "\U0001F517", "i-network", None),
        ("section-icon", "\U0001F50D", "i-search", None),
        ("section-icon", "\U0001F465", "i-users", None),
        ("empty-icon", "\U0001F465", "i-users", None),
        ("card-icon", "\U0001F465", "i-users", None),
        ("card-icon", "\u2795", "i-plus", None),
        ("section-icon", "\u2699\uFE0F", "i-settings", None),
        ("section-icon", "\U0001F916", "i-key", None),
        ("section-icon", "\U0001F3AF", "i-flag", None),
        ("section-icon", "\u23F1\uFE0F", "i-clock", None),
        ("section-icon", "\U0001F6E0\uFE0F", "i-wrench", None),
        ("section-icon", "\U0001F50C", "i-arrow-left-right", None),
        ("section-icon", "\U0001F9EC", "i-sliders", None),
        ("section-icon", "\U0001F6AA", "i-user-minus", None),
        ("card-icon", "\U0001F514", "i-bell", None),
        ("card-icon", "\U0001F4C4", "i-file-check", None),
        ("card-icon", "\U0001F4E6", "i-archive", None),
        # ambiguous ones resolved by following label
        ("section-icon", "\U0001F4CB", "i-scroll-text", "Audit Log"),
        ("section-icon", "\U0001F4CB", "i-badge-check", "Compliance Reports"),
        ("empty-icon", "\U0001F4CB", "i-scroll-text", None),
        ("card-icon", "\U0001F50D", "i-sliders", "Detection Settings"),
        ("card-icon", "\U0001F50D", "i-search", "Scan Staged Content"),
    ]
    counts = {}
    for cls, glyph, icon, label in icon_map:
        g = re.escape(glyph)
        if label:
            pat = re.compile(
                r'(<span class="' + cls + r'"[^>]*>)' + g + r'(</span>)(\s*'
                + re.escape(label) + r')')
        else:
            pat = re.compile(r'(<span class="' + cls + r'"[^>]*>)' + g + r'(</span>)')

        def _repl(m, icon=icon):
            return m.group(1) + svg(icon, 28 if "empty-icon" in cls else (15 if "widget-icon" in cls else 15)) + m.group(2) + (m.group(3) if label else "")

        new_html, n = pat.subn(_repl, html)
        if n:
            html = new_html
            counts[f"{cls}:{glyph}{'/'+label if label else ''}"] = n
    report["context_icons"] = counts

    # 5) GLM branding
    n1 = html.count('<div class="sidebar-brand-icon" aria-hidden="true">GLM</div>')
    html = html.replace(
        '<div class="sidebar-brand-icon" aria-hidden="true">GLM</div>',
        '<div class="sidebar-brand-icon" aria-hidden="true">' + svg("i-shield-check", 18) + '</div>')
    n2 = html.count('<div class="user-avatar" id="userAvatar">GLM</div>')
    html = html.replace(
        '<div class="user-avatar" id="userAvatar">GLM</div>',
        '<div class="user-avatar" id="userAvatar">GS</div>')
    report["GLM"] = f"brand-icon:{n1}, avatar:{n2}"

    # 6) legacy color sweep in inline styles
    html = sweep_colors(html)
    return html


def sweep_colors(text: str) -> str:
    pairs = [
        ("#00d4ff", "#22d3ee"),
        ("rgba(0, 212, 255", "rgba(34, 211, 238"),
        ("rgba(0,212,255", "rgba(34,211,238"),
        ("#0099cc", "#0891b2"),
        ("#ff4444", "#fb7185"),
        ("rgba(255, 68, 68", "rgba(251, 113, 133"),
        ("rgba(255,68,68", "rgba(251,113,133"),
        ("#00ff88", "#34d399"),
        ("rgba(0, 255, 136", "rgba(52, 211, 153"),
        ("rgba(0,255,136", "rgba(52,211,153"),
        ("#ffaa00", "#fbbf24"),
        ("rgba(255, 170, 0", "rgba(251, 191, 36"),
        ("rgba(255,170,0", "rgba(251,191,36"),
        ("#0099ff", "#60a5fa"),
        ("#0f172a", "#0a0e16"),
        ("#1e293b", "#101624"),
        ("#334155", "#1a2436"),
        ("#a855f7", "#c084fc"),
    ]
    for old, new in pairs:
        text = text.replace(old, new)
    return text


NEW_ROOT = """:root {
  --accent: #22d3ee;
  --accent-line: rgba(34, 211, 238, 0.32);
  --danger: #fb7185;
  --danger-subtle: rgba(251, 113, 133, 0.12);
  --danger-glow: rgba(251, 113, 133, 0.3);
  --critical: #fb7185;
  --high: #fb923c;
  --medium: #fbbf24;
  --low: #34d399;
  --info: #60a5fa;
  --success: #34d399;
  --success-subtle: rgba(52, 211, 153, 0.12);
  --success-glow: rgba(52, 211, 153, 0.3);
  --warning: #fbbf24;
  --warning-subtle: rgba(251, 191, 36, 0.12);
  --warning-glow: rgba(251, 191, 36, 0.3);
  --purple: #c084fc;
  --text-main: #e8eef8;
  --text-secondary: #a9b6cb;
  --text-muted: #6f7f99;
  --bg-body: #0a0e16;
  --bg-sidebar: #0c111c;
  --bg-card: #101624;
  --bg-hover: #1a2436;
  --bg-input: #0c1220;
  --border: rgba(148, 163, 184, 0.12);
  --glass: rgba(16, 22, 36, 0.75);
  --shadow: 0 1px 2px rgba(0, 0, 0, 0.25);
  --radius: 10px;
  --radius-sm: 8px;
  --radius-lg: 14px;
  --transition: all 0.2s ease;
  --font-sans: 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
  --font-mono: 'JetBrains Mono', ui-monospace, 'Cascadia Code', Consolas, monospace;
}"""

APPEND_CSS = """

/* ==========================================================================
   GitShield unified design additions (restyle pass)
   ========================================================================== */
.icon {
  fill: none;
  stroke: currentColor;
  stroke-width: 1.8;
  stroke-linecap: round;
  stroke-linejoin: round;
  flex-shrink: 0;
  vertical-align: -0.18em;
}
.empty-icon .icon { stroke-width: 1.5; }

/* Sidebar uses the product-family surface */
.sidebar { background: var(--bg-sidebar); }

/* Sticky page header (main-content is the scroll container) */
.main-header { position: sticky; top: 0; z-index: 30; }

/* Thin scrollbars */
* { scrollbar-width: thin; scrollbar-color: rgba(148, 163, 184, 0.25) transparent; }
*::-webkit-scrollbar { width: 8px; height: 8px; }
*::-webkit-scrollbar-thumb { background: rgba(148, 163, 184, 0.25); border-radius: 4px; }
*::-webkit-scrollbar-track { background: transparent; }

/* Focus visibility */
:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; border-radius: 4px; }

/* Reduced motion */
@media (prefers-reduced-motion: reduce) {
  *, *::before, *::after {
    animation-duration: 0.01ms !important;
    animation-iteration-count: 1 !important;
    transition-duration: 0.01ms !important;
    scroll-behavior: auto !important;
  }
}
"""


def main() -> int:
    report = {}

    # ---- HTML ----
    html_path = MON / "dashboard_enhanced.html"
    html = html_path.read_text(encoding="utf-8")
    before = html
    html = restyle_html(html, report)
    if html != before:
        html_path.write_text(html, encoding="utf-8")
    report["html_changed"] = html != before

    # ---- JS (emoji in generated markup) ----
    js_path = MON / "dashboard_enhanced.js"
    js = js_path.read_text(encoding="utf-8")
    js_before = js
    js_map = [
        ('<span class="empty-icon">\U0001F514</span>', svg("i-bell", 28)),
        ('<span class="card-icon" aria-hidden="true">\U0001F4E5</span>', svg("i-globe", 15)),
        ('<span class="empty-icon">\U0001F4CB</span>', svg("i-scroll-text", 28)),
        ('<span class="empty-icon">\U0001F50D</span>', svg("i-search", 28)),
        ('<span class="empty-icon">\U0001F4CA</span>', svg("i-activity", 28)),
    ]
    js_counts = {}
    for old, new in js_map:
        n = js.count(old)
        if n:
            js = js.replace(old, new)
        js_counts[old[-8:-6]] = n
    if js != js_before:
        js_path.write_text(js, encoding="utf-8")
    report["js_icons"] = js_counts
    report["js_changed"] = js != js_before

    # ---- CSS ----
    css_path = MON / "dashboard_enhanced.css"
    css = css_path.read_text(encoding="utf-8")
    css_before = css
    m = re.search(r':root\s*\{.*?\}', css, re.DOTALL)
    if m:
        css = css[: m.start()] + NEW_ROOT + css[m.end():]
        report["root"] = "replaced"
    else:
        report["root"] = "NOT FOUND"
    css = sweep_colors(css)
    if "GitShield unified design additions" not in css:
        css += APPEND_CSS
        report["append"] = True
    if css != css_before:
        css_path.write_text(css, encoding="utf-8")
    report["css_changed"] = css != css_before
    report["css_braces"] = (css.count("{"), css.count("}"))

    print(report)
    return 0


if __name__ == "__main__":
    sys.exit(main())