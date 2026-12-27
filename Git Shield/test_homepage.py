import urllib.request

# Check homepage for issues
resp = urllib.request.urlopen('http://localhost:8080/')
html = resp.read().decode('utf-8')

# Check for hp-btn classes
print('Has hp-btn:', 'hp-btn' in html)
print('Has hp-btn-primary:', 'hp-btn-primary' in html)
print('Has hp-btn-secondary:', 'hp-btn-secondary' in html)
print('Has hp-hero:', 'hp-hero' in html)
print('Has hp-stats:', 'hp-stats' in html)

# Check for duplicate sections
import re
platform_sections = len(re.findall(r'Platform', html))
print('Platform mentions:', platform_sections)

# Check for h1 inside span
idx = html.find('<span class="hp-eyebrow">')
if idx >= 0:
    snippet = html[idx:idx+500]
    print('Has h1 in hp-eyebrow:', '<h1>' in snippet)