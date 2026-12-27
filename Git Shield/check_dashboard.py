import urllib.request
import re

resp = urllib.request.urlopen('http://localhost:8080/IRM-dashboard')
html = resp.read().decode('utf-8')

print('Page length:', len(html))

# Check CSS/JS links
css = re.search(r'<link rel="stylesheet" href="([^"]*dashboard[^"]*\.css)"', html)
js = re.search(r'<script src="([^"]*dashboard[^"]*\.js)"', html)
print('CSS:', css.group(1) if css else 'NOT FOUND')
print('JS:', js.group(1) if js else 'NOT FOUND')

# Check for common issues
print('Has data-theme:', 'data-theme' in html)
print('Has dashboard-layout:', 'dashboard-layout' in html)
print('Has sidebar:', 'sidebar' in html)
print('Has section-dashboard:', 'section-dashboard' in html)

# Check for inline styles
inline_styles = re.findall(r'style="[^"]*"', html)
print('Inline style count:', len(inline_styles))
for s in inline_styles[:10]:
    print('  ', s)