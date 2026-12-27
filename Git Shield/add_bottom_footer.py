#!/usr/bin/env python3
from pathlib import Path

BASE = Path(r"C:\Users\bhabe\Documents\PROJECTS\Git Shield")

# Bottom-stuck footer HTML
FOOTER_HTML = """
  <footer class="sa-footer">
    <div class="sa-footer-top">
      <div>
        <div class="sa-footer-copy">&#169; 2026 GitShield. Local secure workspace.</div>
        <div class="sa-footer-dev">Developed by BKD</div>
      </div>
      <div class="sa-footer-links">
        <a href="/" class="sa-btn sa-btn-sm">Home</a>
        <a href="/IRM-dashboard" class="sa-btn sa-btn-sm">IRM</a>
        <a href="/Analyst-dashboard" class="sa-btn sa-btn-sm">Analyst</a>
        <a href="/viewer-dashboard" class="sa-btn sa-btn-sm">Viewer</a>
      </div>
      <div class="sa-footer-links">
        <a href="/monitor" class="sa-btn sa-btn-sm">Monitor</a>
        <a href="/guide" class="sa-btn sa-btn-primary sa-btn-sm">User Guide</a>
        <a href="/guide.html" class="sa-btn sa-btn-secondary sa-btn-sm">Guide (HTML)</a>
        <a href="/installation-guide" class="sa-btn sa-btn-secondary sa-btn-sm">Installation Guide</a>
        <a href="/installation-guide.html" class="sa-btn sa-btn-secondary sa-btn-sm">Installation (HTML)</a>
      </div>
    </div>
  </footer>
"""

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
    # Remove any existing footer
    import re
    content = re.sub(r'<footer[^>]*>.*?</footer>', '', content, flags=re.DOTALL | re.IGNORECASE)
    content = re.sub(r'<div class="sa-footer[^"]*".*?</div>\s*', '', content, flags=re.DOTALL | re.IGNORECASE)
    # Insert footer before </div> of shell (before </body>)
    # Find the </body> tag
    body_idx = content.find('</body>')
    if body_idx == -1:
        print(f"SKIP (no </body>): {f}")
        continue
    new_content = content[:body_idx] + FOOTER_HTML + content[body_idx:]
    p.write_text(new_content, encoding="utf-8")
    print(f"Added bottom footer to: {f}")

print("Done.")
