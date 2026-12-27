import time
import urllib.request
import json

time.sleep(2)

# Test POST endpoints
endpoints = [
    ('/api/custom-rules/test', 'POST', {'pattern': r'(?i)(api[_-]?key|secret|token)\s*[:=]\s*["\']?([A-Za-z0-9_\-]{20,})["\']?', 'content': 'api_key = "AKIAIOSFODNN7EXAMPLE"'}),
    ('/api/secret-scanning/scan', 'POST', {'content': 'aws_access_key_id = AKIAIOSFODNN7EXAMPLE', 'file_extension': '.env', 'min_severity': 'low'}),
]

print('Testing POST endpoints:')
for endpoint, method, body in endpoints:
    try:
        req = urllib.request.Request('http://localhost:8080' + endpoint)
        req.add_header('Authorization', 'Bearer irm-super-admin-token')
        req.add_header('Content-Type', 'application/json')
        data = json.dumps(body).encode()
        resp = urllib.request.urlopen(req, data=data, timeout=10)
        result = json.loads(resp.read().decode())
        print('OK {} {}: {}'.format(method, endpoint, resp.status))
        print('    Result keys: {}'.format(list(result.keys())))
    except urllib.error.HTTPError as e:
        print('FAIL {} {}: {} - {}'.format(method, endpoint, e.code, e.reason))
        try:
            err = json.loads(e.read().decode())
            print('    Error: {}'.format(err))
        except:
            pass
    except Exception as e:
        print('ERROR {} {}: {}'.format(method, endpoint, e))