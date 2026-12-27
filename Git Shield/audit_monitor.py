import urllib.request
import re

resp = urllib.request.urlopen('http://localhost:8080/monitor')
html = resp.read().decode('utf-8')

# Find unclosed tags
tags = ['div', 'section', 'article', 'header', 'footer', 'nav', 'main', 'aside']
for tag in tags:
    opens = len(re.findall(rf'<{tag}[^>]*>', html))
    closes = len(re.findall(rf'</{tag}>', html))
    if opens != closes:
        print(f'{tag}: {opens} open vs {closes} close (diff: {opens-closes})')

# Check for data-theme
print(f'Has data-theme: {"data-theme" in html}')

# Find specific inline styles
print('\n--- Inline styles count ---')
inline_count = html.count('style="')
print(f'Inline styles: {inline_count}')

# Find display:none
display_none = html.count('display:none')
print(f'display:none count: {display_none}')

# Check for duplicate IDs
ids = re.findall(r'id="([^"]*)"', html)
id_counts = {}
for id_ in ids:
    id_counts[id_] = id_counts.get(id_, 0) + 1
duplicates = {k: v for k, v in id_counts.items() if v > 1}
if duplicates:
    print('\nDuplicate IDs:')
    for k, v in duplicates.items():
        print(f'  {k}: {v} times')

# Check for data-theme
if 'data-theme' not in html:
    print('\nMISSING: data-theme attribute on html element')