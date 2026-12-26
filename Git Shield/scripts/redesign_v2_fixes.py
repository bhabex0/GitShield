# -*- coding: utf-8 -*-
"""v2 dashboard fixes: emoji icons -> sprite SVGs, footer inside main,
remove dead theme-toggle menu item (no light theme exists in any CSS)."""
import re
import sys
from pathlib import Path

V2 = Path(r"C:\Users\bhabe\Documents\PROJECTS\Git Shield\src\dashboard\static\dashboard_enhanced_v2.html")


def svg(icon: str, size: int) -> str:
    return (
        f'<svg class="icon" width="{size}" height="{size}" aria-hidden="true">'
        f'<use href="#{icon}"/></svg>'
    )


def main() -> int:
    html = V2.read_text(encoding="utf-8")
    report = {}

    # 1) Emoji icon replacements (consistent geometric glyphs kept on purpose)
    pairs = [
        ('<span class="card-icon" aria-hidden="true">\U0001F525</span>',
         '<span class="card-icon" aria-hidden="true">' + svg("i-alert-triangle", 15) + '</span>'),
        ('<span class="empty-icon">\U0001F50D</span>',
         '<span class="empty-icon">' + svg("i-search", 28) + '</span>'),
        ('<span class="widget-icon" aria-hidden="true">\U0001F4C8</span>',
         '<span class="widget-icon" aria-hidden="true">' + svg("i-activity", 15) + '</span>'),
        ('<span class="widget-icon" aria-hidden="true">\U0001F4CA</span>',
         '<span class="widget-icon" aria-hidden="true">' + svg("i-layers", 15) + '</span>'),
    ]
    for old, new in pairs:
        n = html.count(old)
        html = html.replace(old, new)
        report[old[30:44]] = n

    # 2) Move <footer class="sa-footer">...</footer> inside <main> (before ShellAI widget)
    fm = re.search(r'[ \t]*<footer class="sa-footer">.*?</footer>\n?', html, re.DOTALL)
    if fm:
        footer = fm.group(0).strip()
        html = html[: fm.start()] + html[fm.end():]
        anchor = "<!-- ShellAI Assistant Widget -->"
        if anchor in html:
            html = html.replace(anchor, footer + "\n\n        " + anchor, 1)
            report["footer_moved"] = True
        else:
            report["footer_moved"] = "anchor missing"
    else:
        report["footer_moved"] = "footer not found"

    # 3) Remove dead "Toggle Theme" dropdown item
    tm = re.search(r'\n?[ \t]*<button class="dropdown-item" onclick="toggleTheme\(\)".*?</button>', html, re.DOTALL)
    if tm:
        html = html[: tm.start()] + html[tm.end():]
        report["theme_toggle_removed"] = True
    else:
        report["theme_toggle_removed"] = "not found"

    V2.write_text(html, encoding="utf-8")
    print(report)
    print("new size:", len(html.encode("utf-8")))
    return 0


if __name__ == "__main__":
    sys.exit(main())