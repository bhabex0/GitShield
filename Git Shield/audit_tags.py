import urllib.request
import re

resp = urllib.request.urlopen('http://localhost:8080/IRM-dashboard')
html = resp.read().decode('utf-8')

# Find unclosed tags
tags = ['div', 'section', 'article', 'header', 'footer', 'nav', 'main', 'aside']
for tag in tags:
    opens = len(re.findall(rf'<{tag}[^>]*>', html))
    closes = len(re.findall(rf'</{tag}>', html))
    if opens != closes:
        print(f'{tag}: {opens} open vs {closes} close (diff: {opens-closes})')

# Find specific inline styles
print('\n--- Inline styles ---')
for match in re.finditer(r'style="([^"]*)"', html):
    if len(match.group(1)) > 50:
        print(f'Long inline: {match.group(1)[:100]}...')

# Find display:none
display_none = html.count('display:none')
print(f'\ndisplay:none count: {display_none}')

# Find hidden class
hidden_class = html.count('class="hidden"')
print(f'hidden class count: {hidden_class}')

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