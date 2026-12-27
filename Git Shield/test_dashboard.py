import urllib.request
import re

resp = urllib.request.urlopen('http://localhost:8080/IRM-dashboard')
html = resp.read().decode('utf-8')

# Look at the first 500 chars
print('First 500 chars:')
print(html[:500])
print('---')

# Check for the title
title = re.search(r'<title>(.*?)</title>', html)
print('Title:', title.group(1) if title else 'Not found')

# Check which CSS file is linked
css = re.search(r'<link rel="stylesheet" href="([^"]*dashboard[^"]*\.css)"', html)
print('CSS:', css.group(1) if css else 'Not found')

# Check which JS file is linked
js = re.search(r'<script src="([^"]*dashboard[^"]*\.js)"', html)
print('JS:', js.group(1) if js else 'Not found')