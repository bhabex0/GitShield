import urllib.request
import re

resp = urllib.request.urlopen('http://localhost:8080/monitor')
html = resp.read().decode('utf-8')

# Search for history
history_ids = re.findall(r'id="[^"]*history[^"]*"', html)
print('History IDs:', history_ids)

# Check for section-history variations
for term in ['section-history', 'history', 'scan-history']:
    print(term + ':', term in html)