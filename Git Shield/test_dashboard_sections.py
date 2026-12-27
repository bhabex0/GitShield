import urllib.request

# Check v2 dashboard for all sections
resp = urllib.request.urlopen('http://localhost:8080/IRM-dashboard')
html = resp.read().decode('utf-8')

# List of expected sections
sections = [
    'section-dashboard',
    'section-findings',
    'section-findings-overview',
    'section-secret-scanning',
    'section-secret-rules',
    'section-custom-rules',
    'section-git-history',
    'section-staged',
    'section-compliance-reporting',
    'section-download-tracking',
    'section-leak-attribution',
    'section-enterprise-secrets',
    'section-darkweb',
    'section-advanced-darkweb',
    'section-threat-intel',
    'section-actor-tracking',
    'section-campaigns',
    'section-victimology',
    'section-infrastructure',
    'section-correlation',
    'section-darkweb-import',
    'section-settings',
    'section-user-management',
    'section-rbac',
    'section-audit-logs',
    'section-alert-rules',
    'section-notifications',
    'section-integrations',
    'section-api-tokens',
    'section-webhooks',
    'section-siem',
    'section-features',
    'section-gateway',
    'section-license',
    'section-system-health',
]

print('Dashboard sections check:')
for section in sections:
    found = f'id="{section}"' in html or f'id=\'{section}\'' in html
    status = 'OK' if found else 'MISSING'
    print(f'  {status}: {section}')

# Also check navigation links
print('\nNavigation links check:')
nav_links = [
    'href="#section-dashboard"',
    'href="#section-findings"',
    'href="#section-secret-scanning"',
    'href="#section-custom-rules"',
    'href="#section-git-history"',
    'href="#section-compliance-reporting"',
    'href="#section-darkweb"',
    'href="#section-threat-intel"',
    'href="#section-settings"',
]
for link in nav_links:
    found = link in html
    status = 'OK' if found else 'MISSING'
    print(f'  {status}: {link}')