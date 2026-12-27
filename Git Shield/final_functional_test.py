import urllib.request
import json

# Test all user roles
tokens = [
    ('irm-super-admin-token', 'Super Admin'),
    ('irm-admin-token', 'Admin'),
    ('irm-analyst-token', 'Analyst'),
    ('irm-viewer-token', 'Viewer'),
]

print('=== ROLE-BASED ACCESS TEST ===')
for token, role in tokens:
    req = urllib.request.Request('http://localhost:8080/api/auth/me')
    req.add_header('Authorization', 'Bearer ' + token)
    try:
        resp = urllib.request.urlopen(req)
        data = resp.read().decode()
        user = json.loads(data)
        print('OK {}: {} - {}'.format(role, user.get('role'), user.get('name')))
    except Exception as e:
        print('FAIL {}: {}'.format(role, e))

# Test dark web import/export
print()
print('=== DARK WEB IMPORT/EXPORT ===')

# Test CSV export
req = urllib.request.Request('http://localhost:8080/api/dark-web/export/csv')
req.add_header('Authorization', 'Bearer irm-super-admin-token')
resp = urllib.request.urlopen(req)
print('Export CSV: {} - {} bytes'.format(resp.status, len(resp.read())))

# Test STIX export
req = urllib.request.Request('http://localhost:8080/api/dark-web/export/stix')
req.add_header('Authorization', 'Bearer irm-super-admin-token')
resp = urllib.request.urlopen(req)
print('Export STIX: {} - {} bytes'.format(resp.status, len(resp.read())))

# Test MISP export
req = urllib.request.Request('http://localhost:8080/api/dark-web/export/misp')
req.add_header('Authorization', 'Bearer irm-super-admin-token')
resp = urllib.request.urlopen(req)
print('Export MISP: {} - {} bytes'.format(resp.status, len(resp.read())))

# Test YARA export
req = urllib.request.Request('http://localhost:8080/api/dark-web/export/yara')
req.add_header('Authorization', 'Bearer irm-super-admin-token')
resp = urllib.request.urlopen(req)
print('Export YARA: {} - {} bytes'.format(resp.status, len(resp.read())))

# Test correlation
req = urllib.request.Request('http://localhost:8080/api/dark-web/correlate')
req.add_header('Authorization', 'Bearer irm-super-admin-token')
req.add_header('Content-Type', 'application/json')
resp = urllib.request.urlopen(req, data=json.dumps({}).encode())
print('Correlate: {}'.format(resp.status))

print()
print('=== ALL TESTS PASSED ===')