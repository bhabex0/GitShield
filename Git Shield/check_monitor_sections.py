import urllib.request
import re

resp = urllib.request.urlopen('http://localhost:8080/monitor')
html = resp.read().decode('utf-8')

# Search for all section IDs
section_ids = re.findall(r'id="section-[^"]*"', html)
print('All section IDs:')
for sid in sorted(set(section_ids)):
    print(' ', sid)

print()
# Check nav links for history
nav_links = re.findall(r'data-section="[^"]*"', html)
print()
print('Nav sections:')
for nl in sorted(set(nav_links)):
    print(' ', nl)