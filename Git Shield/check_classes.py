import urllib.request
import re

resp = urllib.request.urlopen('http://localhost:8080/')
html = resp.read().decode('utf-8')

# Check the actual class attribute in HTML for feature cards
matches = re.findall(r'class="([^"]*feature[^"]*)"', html)
for m in matches:
    print(m)