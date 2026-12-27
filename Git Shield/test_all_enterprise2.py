import time
import urllib.request
import json

time.sleep(3)

# Test the key enterprise API endpoints
endpoints = [
    ('/api/custom-rules', 'GET'),
    ('/api/custom-rules/templates', 'GET'),
    ('/api/custom-rules/stats', 'GET'),
    ('/api/secret-scanning/rules', 'GET'),
    ('/api/secret-scanning/categories', 'GET'),
    ('/api/builtin-patterns', 'GET'),
    ('/api/builtin-patterns/categories', 'GET'),
    ('/api/builtin-patterns/stats', 'GET'),
    ('/api/compliance/reports', 'GET'),
    ('/api/download-tracking', 'GET'),
    ('/api/leak-attribution/history?repo_path=.', 'GET'),
    ('/api/enterprise-secrets/status?repo_path=.', 'GET'),
    ('/api/git-history/contributors?repo_path=.', 'GET'),
    ('/api/staged-files/status?repo_path=.', 'GET'),
]

print('Testing GET endpoints:')
for endpoint, method in endpoints:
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

# Test POST endpoints
post_endpoints = [
    ('/api/custom-rules/test', {'pattern': r'(?i)(api[_-]?key|secret|token)\s*[:=]\s*["\']?([A-Za-z0-9_\-]{20,})["\']?', 'content': 'api_key = "AKIAIOSFODNN7EXAMPLE"'}),
    ('/api/secret-scanning/scan', {'content': 'aws_access_key_id = AKIAIOSFODNN7EXAMPLE', 'file_extension': '.env', 'min_severity': 'low'}),
    ('/api/git-history/analyze', {'repo_path': '.', 'max_commits': 10}),
    ('/api/staged-files/scan', {'repo_path': '.', 'staged_only': True}),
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
        resp = urllib.request.urlopen(req, data=data, timeout=15)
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