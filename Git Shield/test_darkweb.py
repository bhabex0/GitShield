import urllib.request
import json

# Test dark web API endpoints
endpoints = [
    '/api/dark-web/alerts',
    '/api/dark-web/import',
    '/api/dark-web/correlate',
    '/api/dark-web/export/csv',
    '/api/dark-web/export/stix',
    '/api/dark-web/export/misp',
    '/api/dark-web/export/yara',
    '/api/dark-web/actors',
]

print('Testing Dark Web API endpoints:')
for endpoint in endpoints:
    try:
        req = urllib.request.Request(f'http://localhost:8080{endpoint}')
        req.add_header('Authorization', 'Bearer irm-super-admin-token')
        if 'import' in endpoint or 'correlate' in endpoint:
            req.add_header('Content-Type', 'application/json')
            resp = urllib.request.urlopen(req, data=json.dumps({}).encode(), timeout=5)
        else:
            resp = urllib.request.urlopen(req, timeout=5)
        print(f'  {endpoint}: {resp.status} - OK')
    except urllib.error.HTTPError as e:
        print(f'  {endpoint}: {e.code} - {e.reason}')
    except Exception as e:
        print(f'  {endpoint}: ERROR - {e}')