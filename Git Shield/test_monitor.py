import urllib.request

# Check monitor dashboard
resp = urllib.request.urlopen('http://localhost:8080/monitor')
html = resp.read().decode('utf-8')

print('Monitor page length:', len(html))

# Check for sidebar width and header height
print('Has sidebar:', 'sidebar' in html.lower())
print('Has header:', 'header' in html.lower())
print('Has data-theme:', 'data-theme' in html)

# Check CSS link
import re
css = re.search(r'<link rel="stylesheet" href="([^"]*monitor[^"]*\.css)"', html)
print('Monitor CSS:', css.group(1) if css else 'Not found')
js = re.search(r'<script src="([^"]*monitor[^"]*\.js)"', html)
print('Monitor JS:', js.group(1) if js else 'Not found')