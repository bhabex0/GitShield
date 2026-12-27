import urllib.request

# Final comprehensive test
print('=== FINAL COMPREHENSIVE TEST ===')
print()

# 1. Test all pages
pages = [
    ('/', 'Homepage'),
    ('/login', 'Login'),
    ('/IRM-dashboard', 'IRM Dashboard v2'),
    ('/monitor', 'Monitor Dashboard'),
]

for path, name in pages:
    try:
        resp = urllib.request.urlopen('http://localhost:8080' + path, timeout=5)
        html = resp.read().decode('utf-8')
        print(f'OK {name} ({path}): {len(html):,} bytes')
    except Exception as e:
        print(f'FAIL {name} ({path}): ERROR - {e}')

print()

# 2. Test API endpoints
apis = [
    '/api/auth/me',
    '/api/stats/summary',
    '/api/findings/stats',
    '/api/dark-web/alerts',
    '/api/features',
    '/api/enterprise/status',
    '/api/enterprise/scans',
    '/api/findings?limit=10&severity=critical,high',
]

for api in apis:
    try:
        req = urllib.request.Request('http://localhost:8080' + api)
        req.add_header('Authorization', 'Bearer irm-super-admin-token')
        resp = urllib.request.urlopen(req, timeout=5)
        print(f'OK {api}: {resp.status}')
    except Exception as e:
        print(f'FAIL {api}: {e}')

print()

# 3. Verify v2 dashboard content
resp = urllib.request.urlopen('http://localhost:8080/IRM-dashboard')
html = resp.read().decode('utf-8')
checks = [
    ('v2 CSS', 'dashboard_enhanced_v2.css' in html),
    ('v2 JS', 'dashboard_enhanced_v2.js' in html),
    ('Dashboard section', 'section-dashboard' in html),
    ('Findings Overview', 'section-findings-overview' in html),
    ('Secret Scanning', 'section-secret-scanning' in html),
    ('Secret Rules', 'section-secret-rules' in html),
    ('Custom Rules', 'section-custom-rules' in html),
    ('Git History', 'section-git-history' in html),
    ('Staged Files', 'section-staged' in html),
    ('Compliance Reporting', 'section-compliance-reporting' in html),
    ('Download Tracking', 'section-download-tracking' in html),
    ('Leak Attribution', 'section-leak-attribution' in html),
    ('Enterprise Secrets', 'section-enterprise-secrets' in html),
    ('Dark Web', 'section-darkweb' in html),
    ('Advanced Dark Web', 'section-advanced-darkweb' in html),
    ('Nav secret-scanning', 'data-section="secret-scanning"' in html),
    ('Nav custom-rules', 'data-section="custom-rules"' in html),
    ('Nav compliance-reporting', 'data-section="compliance-reporting"' in html),
]

for name, check in checks:
    status = 'OK' if check else 'FAIL'
    print(f'{status} {name}')