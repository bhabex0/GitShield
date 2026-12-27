import urllib.request
import re

resp = urllib.request.urlopen('http://localhost:8080/IRM-dashboard')
html = resp.read().decode('utf-8')

# Check JS script tag
js_links = re.findall(r'<script src="([^"]*\.js)"', html)
print('JS Links:', js_links)

# Check if dashboard_enhanced_v2.js is loaded
for link in js_links:
    if 'dashboard_enhanced_v2.js' in link:
        print('Found dashboard_enhanced_v2.js')
        break

# Check for inline scripts
inline_scripts = re.findall(r'<script>(.*?)</script>', html, re.DOTALL)
print('Inline scripts count:', len(inline_scripts))
for i, script in enumerate(inline_scripts):
    if 'init()' in script or 'loadTheme' in script:
        print('Inline script {} has init/loadTheme'.format(i))