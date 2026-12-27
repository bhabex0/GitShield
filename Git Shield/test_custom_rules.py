import urllib.request
import json

# Test custom rules and other API endpoints
endpoints = [
    '/api/custom-rules',
    '/api/custom-rules/templates',
    '/api/gateway/routes',
    '/api/secret-scanning/rules',
    '/api/git-history/analyze',
    '/api/staged-files/scan',
    '/api/compliance/reports',
    '/api/download-tracking',
    '/api/leak-attribution',
    '/api/enterprise-secrets',
]

print('Testing Custom Rules & Enterprise API endpoints:')
for endpoint in endpoints:
    try:
        req = urllib.request.Request(f'http://localhost:8080{endpoint}')
        req.add_header('Authorization', 'Bearer irm-super-admin-token')
        resp = urllib.request.urlopen(req, timeout=5)
        print(f'  {endpoint}: {resp.status} - OK')
    except urllib.error.HTTPError as e:
        print(f'  {endpoint}: {e.code} - {e.reason}')
    except Exception as e:
        print(f'  {endpoint}: ERROR - {e}')