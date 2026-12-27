import urllib.request
import json

# First login with demo token
data = json.dumps({'token': 'irm-super-admin-token'}).encode()
req = urllib.request.Request('http://localhost:8080/api/auth/login', data=data)
req.add_header('Content-Type', 'application/json')
resp = urllib.request.urlopen(req)
print('Login response:', resp.read().decode())

# Get cookie
cookie = resp.headers.get('Set-Cookie')
print('Cookie:', cookie)

# Now access dashboard with cookie
req = urllib.request.Request('http://localhost:8080/IRM-dashboard')
if cookie:
    req.add_header('Cookie', cookie)
resp = urllib.request.urlopen(req)
html = resp.read().decode('utf-8')

# Check if dashboard is visible
print('Has authScreen:', 'id="authScreen"' in html)
print('App hidden:', 'id="app" class="hidden"' in html)
print('App visible:', 'id="app" class="dashboard-layout"' in html and 'hidden' not in html.split('id="app"')[1].split('>')[0])