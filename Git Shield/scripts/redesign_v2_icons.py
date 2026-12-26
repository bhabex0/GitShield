# -*- coding: utf-8 -*-
"""One-shot redesign helper: inject SVG sprite into dashboard_enhanced_v2.html,
replace unicode nav glyphs with sprite icons, fix GLM branding leftovers."""
import re
import sys
from pathlib import Path

STATIC = Path(r"C:\Users\bhabe\Documents\PROJECTS\Git Shield\src\dashboard\static")
V2 = STATIC / "dashboard_enhanced_v2.html"
SA = STATIC / "super_admin.html"

# Icon per monitor/dashboard section
SECTION_ICONS = {
    "dashboard": "i-dashboard",
    "findings": "i-alert-triangle",
    "findingsOverview": "i-alert-triangle",
    "darkweb": "i-eye-off",
    "activity": "i-zap",
    "audit": "i-scroll-text",
    "scans": "i-search",
    "incidents": "i-flag",
    "sla": "i-clock",
    "remediation": "i-wrench",
    "integrations": "i-arrow-left-right",
    "rules": "i-sliders",
    "nhi": "i-key",
    "postincident": "i-clipboard-check",
    "evidence": "i-archive",
    "coverage": "i-target",
    "observability": "i-activity",
    "pushprotection": "i-shield-check",
    "clients": "i-smartphone",
    "devops": "i-cpu",
    "users": "i-users",
    "offboarded": "i-user-minus",
    "settings": "i-settings",
    "compliance": "i-badge-check",
    "pdfcoverage": "i-file-check",
}
SETTING_ICONS = {
    "general": "i-settings",
    "alerts": "i-bell-off",
    "detection": "i-search",
    "compliance": "i-badge-check",
    "gateway": "i-globe",
}


def svg(icon: str, size: int, cls: str) -> str:
    return (
        f'<svg class="icon {cls}" width="{size}" height="{size}" aria-hidden="true">'
        f'<use href="#{icon}"/></svg>'
    )


def main() -> int:
    html = V2.read_text(encoding="utf-8")
    original = html

    # 1) Extract the sprite block from super_admin.html and inject after <body>
    sa = SA.read_text(encoding="utf-8")
    m = re.search(
        r'<svg xmlns="http://www\.w3\.org/2000/svg" style="display:none" aria-hidden="true">.*?</svg>',
        sa, re.DOTALL,
    )
    if not m:
        print("ERROR: sprite not found in super_admin.html")
        return 1
    sprite = m.group(0)
    if 'id="i-dashboard"' in html:
        print("sprite already present, skipping injection")
    else:
        html = html.replace(
            '<a href="#main-content" class="skip-link">Skip to main content</a>',
            '<a href="#main-content" class="skip-link">Skip to main content</a>\n\n'
            + sprite,
            1,
        )

    # 2) Replace nav-item icon glyphs (decide by data-setting / data-section)
    nav_counts = {"replaced": 0, "unmapped": []}

    def nav_repl(m: re.Match) -> str:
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
            nav_counts["unmapped"].append((setting or section).group(1) if (setting or section) else "?")
            return m.group(0)
        inner = inner[: gm.start()] + svg(icon, 14, "nav-icon") + inner[gm.end():]
        nav_counts["replaced"] += 1
        return attrs + inner + close

    html = re.sub(
        r'(<a [^>]*class="nav-item[^"]*"[^>]*>)(.*?)(</a>)',
        nav_repl, html, flags=re.DOTALL,
    )

    # 3) Replace nav-category icon glyphs
    cat_counts = {"replaced": 0}

    def cat_repl(m: re.Match) -> str:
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
        elif controls == "platformFeaturesPanel":
            icon = "i-blocks"
        else:
            icon = "i-settings"
        inner = inner[: gm.start()] + svg(icon, 16, "nav-category-icon") + inner[gm.end():]
        cat_counts["replaced"] += 1
        return open_tag + inner + close

    html = re.sub(
        r'(<(?:button|a) [^>]*class="nav-category"[^>]*>)(.*?)(</(?:button|a)>)',
        cat_repl, html, flags=re.DOTALL,
    )

    # 4) GLM branding fixes
    html = html.replace(
        '<div class="auth-brand-icon" aria-hidden="true">GLM</div>',
        '<div class="auth-brand-icon" aria-hidden="true">' + svg("i-shield-check", 18, "") + '</div>',
    )
    html = html.replace(
        '<div class="sidebar-brand-icon" aria-hidden="true">GLM</div>',
        '<div class="sidebar-brand-icon" aria-hidden="true">' + svg("i-shield-check", 18, "") + '</div>',
    )
    html = html.replace(
        '<div class="user-avatar" id="userAvatar">GLM</div>',
        '<div class="user-avatar" id="userAvatar">GS</div>',
    )

    # 5) Workspace badge inline style -> token
    html = html.replace(
        "border:1px solid rgba(0,212,255,0.18)",
        "border:1px solid var(--accent-line)",
    )

    V2.write_text(html, encoding="utf-8")
    print(f"nav items replaced: {nav_counts['replaced']}, unmapped: {nav_counts['unmapped']}")
    print(f"nav categories replaced: {cat_counts['replaced']}")
    print(f"GLM remaining: {html.count('GLM')}")
    print(f"file changed: {html != original}, new size: {len(html.encode('utf-8'))}")
    return 0


if __name__ == "__main__":
    sys.exit(main())