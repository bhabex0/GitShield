#!/usr/bin/env python3
from pathlib import Path

BASE = Path(r"C:\Users\bhabe\Documents\PROJECTS\Git Shield")

# Remove footer from all dashboard HTML files
html_files = [
    r"C:\Users\bhabe\Documents\PROJECTS\Git Shield\src\dashboard\static\dashboard_enhanced_v2.html",
    r"C:\Users\bhabe\Documents\PROJECTS\Git Shield\src\dashboard\static\dashboard_enhanced.html",
    r"C:\Users\bhabe\Documents\PROJECTS\Git Shield\github-leak-monitor\src\dashboard\static\dashboard_enhanced.html",
]

for f in html_files:
    p = Path(f)
    if not p.exists():
        print(f"SKIP (not found): {f}")
        continue
    content = p.read_text(encoding="utf-8", errors="ignore")
    # Remove footer section
    import re
    # Remove <footer>...</footer> blocks
    new_content = re.sub(r'<footer[^>]*>.*?</footer>', '', content, flags=re.DOTALL | re.IGNORECASE)
    # Remove <div class="sa-footer">...</div> blocks
    new_content = re.sub(r'<div class="sa-footer[^"]*".*?</div>\s*</div>\s*</div>', '', new_content, flags=re.DOTALL | re.IGNORECASE)
    # Remove standalone footer divs
    new_content = re.sub(r'<div class="sa-footer[^"]*".*?</div>\s*', '', new_content, flags=re.DOTALL | re.IGNORECASE)
    p.write_text(new_content, encoding="utf-8")
    print(f"Removed footer from: {f}")

print("Done.")
