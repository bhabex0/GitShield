import urllib.request

# Check login page
resp = urllib.request.urlopen('http://localhost:8080/login')
html = resp.read().decode('utf-8')

print('Login page length:', len(html))

# Check for super_admin role check in JS
print('Has super_admin check:', 'super_admin' in html.lower())
print('Has super admin redirect:', 'super-admin-dashboard' in html or 'Super Admin' in html)
print('Has dashboard redirect logic:', 'window.location' in html and 'dashboard' in html.lower())