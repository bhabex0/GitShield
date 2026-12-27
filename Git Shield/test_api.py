import urllib.request
import json

# Test key API endpoints
endpoints = [
    '/api/auth/me',
    '/api/stats/summary',
    '/api/findings/stats',
    '/api/dark-web/alerts',
    '/api/features',
    '/api/enterprise/status',
    '/api/enterprise/scans',
    '/api/findings?limit=10&severity=critical,high',
]

print('Testing API endpoints (expecting 401 without auth):')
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