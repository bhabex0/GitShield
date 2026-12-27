import urllib.request
import re

resp = urllib.request.urlopen('http://localhost:8080/IRM-dashboard')
html = resp.read().decode('utf-8')

# Check critical structure elements
checks = [
    ('data-theme', 'data-theme' in html),
    ('dashboard-layout', 'dashboard-layout' in html),
    ('sidebar', 'sidebar' in html and 'sidebar-overlay' in html),
    ('main-content', 'main-content' in html),
    ('content-wrapper', 'content-wrapper' in html),
    ('authScreen', 'id="authScreen"' in html),
    ('app', 'id="app"' in html),
    ('toastContainer', 'id="toastContainer"' in html),
    ('section-dashboard', 'id="section-dashboard"' in html),
    ('section-findings', 'id="section-findings"' in html),
    ('section-darkweb', 'id="section-darkweb"' in html),
    ('section-secret-scanning', 'id="section-secret-scanning"' in html),
    ('section-custom-rules', 'id="section-custom-rules"' in html),
    ('section-git-history', 'id="section-git-history"' in html),
    ('section-staged', 'id="section-staged"' in html),
    ('section-compliance-reporting', 'id="section-compliance-reporting"' in html),
    ('section-download-tracking', 'id="section-download-tracking"' in html),
    ('section-leak-attribution', 'id="section-leak-attribution"' in html),
    ('section-enterprise-secrets', 'id="section-enterprise-secrets"' in html),
]

print('HTML Structure Checks:')
for name, result in checks:
    status = 'OK' if result else 'MISSING'
    print(status + ' ' + name + ('' if result else ' NOT FOUND'))

# Check CSS/JS links
css_links = re.findall(r'<link rel="stylesheet" href="([^"]*\.css)"', html)
js_links = re.findall(r'<script src="([^"]*\.js)"', html)
print()
print('CSS Links:', css_links)
print('JS Links:', js_links)