import urllib.request
import re

resp = urllib.request.urlopen('http://localhost:8080/')
html = resp.read().decode('utf-8')

print('Length:', len(html))
print('Has html tag:', '<html' in html.lower())
print('Has head tag:', '<head' in html.lower())
print('Has body tag:', '<body' in html.lower())
print('Has viewport:', 'viewport' in html)
print('Has data-theme:', 'data-theme' in html)

# Check CSS link
css = re.findall(r'<link rel="stylesheet" href="([^"]*\.css)"', html)
print('CSS:', css)

# Check for main sections
for section in ['hp-hero', 'hp-section', 'hp-grid', 'hp-feature-card', 'hp-stats', 'hp-actions', 'hp-btn']:
    print(section + ':', section in html)

# Check first 3000 chars
print()
print('First 2000 chars:')
print(html[:2000])