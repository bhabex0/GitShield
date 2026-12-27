import urllib.request
import re

resp = urllib.request.urlopen('http://localhost:8080/IRM-dashboard')
html = resp.read().decode('utf-8')

# Check if auth screen or dashboard is showing
print('Has authScreen:', 'id="authScreen"' in html)
print('Has app (dashboard):', 'id="app"' in html)

# Check auth screen content
if 'id="authScreen"' in html:
    idx = html.find('id="authScreen"')
    print('Auth screen preview:', html[idx:idx+500])

# Check dashboard app content
if 'id="app"' in html:
    idx = html.find('id="app"')
    print('App preview:', html[idx:idx+500])

# Check for common "dirty" issues
issues = []
if 'style="display:none;"' in html:
    issues.append('Hidden elements with inline display:none')
if 'class="hidden"' in html and 'id="app"' in html:
    issues.append('App has hidden class')
if html.count('style="') > 50:
    issues.append(f'Too many inline styles ({html.count("style=")})')

print('Issues found:', issues if issues else 'None obvious')

# Check first 2000 chars
print('First 2000 chars:')
print(html[:2000])