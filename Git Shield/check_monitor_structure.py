import urllib.request
import re

resp = urllib.request.urlopen('http://localhost:8080/monitor')
html = resp.read().decode('utf-8')

checks = [
    ('data-theme', 'data-theme' in html),
    ('dashboard-layout', 'dashboard-layout' in html),
    ('sidebar', 'sidebar' in html and 'sidebar-overlay' in html),
    ('main-content', 'main-content' in html),
    ('authScreen', 'id="authScreen"' in html),
    ('app', 'id="app"' in html),
    ('section-dashboard', 'id="section-dashboard"' in html),
    ('section-darkweb', 'id="section-darkweb"' in html),
    ('section-activity', 'id="section-activity"' in html),
    ('section-history', 'id="section-history"' in html),
    ('section-audit', 'id="section-audit"' in html),
    ('section-scans', 'id="section-scans"' in html),
    ('section-incidents', 'id="section-incidents"' in html),
]

print('Monitor Dashboard Structure:')
for name, result in checks:
    status = 'OK' if result else 'MISSING'
    print('  ' + status + ' ' + name)

css_links = re.findall(r'<link rel="stylesheet" href="([^"]*\.css)"', html)
js_links = re.findall(r'<script src="([^"]*\.js)"', html)
print()
print('CSS Links:', css_links)
print('JS Links:', js_links)