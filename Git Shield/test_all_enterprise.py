import urllib.request
import json

print('=== COMPREHENSIVE ENTERPRISE API TEST ===')
print()

# GET endpoints
get_endpoints = [
    '/api/custom-rules',
    '/api/custom-rules/templates',
    '/api/custom-rules/stats',
    '/api/secret-scanning/rules',
    '/api/secret-scanning/categories',
    '/api/builtin-patterns',
    '/api/builtin-patterns/categories',
    '/api/builtin-patterns/stats',
    '/api/compliance/reports',
    '/api/download-tracking',
    '/api/leak-attribution/history',
    '/api/enterprise-secrets/status',
    '/api/git-history/contributors?repo_path=.',
]

print('Testing GET endpoints:')
for endpoint in get_endpoints:
    try:
        req = urllib.request.Request('http://localhost:8080' + endpoint)
        req.add_header('Authorization', 'Bearer irm-super-admin-token')
        resp = urllib.request.urlopen(req, timeout=5)
        data = json.loads(resp.read().decode())
        print('  OK {}: {} - {} chars'.format(endpoint, resp.status, len(str(data))))
    except urllib.error.HTTPError as e:
        print('  FAIL {}: {} - {}'.format(endpoint, e.code, e.reason))
    except Exception as e:
        print('  ERROR {}: {}'.format(endpoint, e))

print()

# POST endpoints (that don't require file upload)
post_endpoints = [
    ('/api/custom-rules/test', {'pattern': r'(?i)(api[_-]?key|secret|token)\s*[:=]\s*["\']?([A-Za-z0-9_\-]{20,})["\']?', 'content': 'api_key = "AKIAIOSFODNN7EXAMPLE"'}),
    ('/api/secret-scanning/scan', {'content': 'aws_access_key_id = AKIAIOSFODNN7EXAMPLE', 'file_extension': '.env', 'min_severity': 'low'}),
    ('/api/git-history/analyze', {'repo_path': '.', 'max_commits': 10}),
    ('/api/staged-files/scan', {'repo_path': '.', 'staged_only': True}),
    ('/api/staged-files/status', {'repo_path': '.'}),
    ('/api/leak-attribution/investigate', {'file_path': 'test.py', 'repo_url': '.'}),
    ('/api/enterprise-secrets/scan', {'repo_path': '.', 'scan_type': 'quick'}),
    ('/api/compliance/report', {'framework': 'gdpr', 'period_start': '2024-01-01', 'period_end': '2024-12-31'}),
    ('/api/download-tracking', {'repo_url': 'https://github.com/test/repo', 'honeytoken': 'test-token-123'}),
]

print('Testing POST endpoints:')
for endpoint, body in post_endpoints:
    try:
        req = urllib.request.Request('http://localhost:8080' + endpoint)
        req.add_header('Authorization', 'Bearer irm-super-admin-token')
        req.add_header('Content-Type', 'application/json')
        data = json.dumps(body).encode()
        resp = urllib.request.urlopen(req, data=data, timeout=10)
        result = json.loads(resp.read().decode())
        print('  OK {}: {} - keys: {}'.format(endpoint, resp.status, list(result.keys())))
    except urllib.error.HTTPError as e:
        print('  FAIL {}: {} - {}'.format(endpoint, e.code, e.reason))
        try:
            err = json.loads(e.read().decode())
            print('    Error: {}'.format(err))
        except:
            pass
    except Exception as e:
        print('  ERROR {}: {}'.format(endpoint, e))

print()
print('=== TEST COMPLETE ===')