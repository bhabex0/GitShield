import urllib.request
import re

def check_page(name, path):
    try:
        resp = urllib.request.urlopen(f'http://localhost:8080{path}', timeout=10)
        html = resp.read().decode('utf-8')
        
        issues = []
        
        # Check CSS/JS loading
        css_links = re.findall(r'<link rel="stylesheet" href="([^"]*\.css)"', html)
        js_links = re.findall(r'<script src="([^"]*\.js)"', html)
        
        # Check for data-theme
        if 'data-theme' not in html:
            issues.append('Missing data-theme attribute')
        
        # Check for viewport
        if 'viewport' not in html:
            issues.append('Missing viewport meta')
        
        # Check for inline styles count
        inline_count = html.count('style="')
        if inline_count > 30:
            issues.append(f'High inline styles ({inline_count})')
        
        # Check for display:none abuse
        if html.count('display:none') > 20:
            issues.append(f'High display:none count ({html.count("display:none")})')
        
        # Check for hidden class abuse
        if html.count('class="hidden"') > 10:
            issues.append(f'High hidden class count ({html.count("class=\"hidden\"")})')
        
        # Check for unclosed tags (rough check)
        open_tags = len(re.findall(r'<(div|section|article|header|footer|nav|main|aside)[^>]*>', html))
        close_tags = len(re.findall(r'</(div|section|article|header|footer|nav|main|aside)>', html))
        if abs(open_tags - close_tags) > 5:
            issues.append(f'Tag mismatch: {open_tags} open vs {close_tags} close')
        
        # Check for script errors (common patterns)
        if 'console.error' in html:
            issues.append('Has console.error in HTML')
        
        # Check for CSP issues
        if 'unsafe-inline' in html:
            issues.append('Has unsafe-inline CSP')
        
        # Check for deprecated patterns
        if 'document.write' in html:
            issues.append('Uses document.write')
        
        status = 'OK' if not issues else 'ISSUES'
        print(f'{status} {name} ({path}): {len(html):,} bytes')
        for issue in issues:
            print(f'  - {issue}')
        if css_links:
            print(f'  CSS: {css_links}')
        if js_links:
            print(f'  JS: {js_links}')
        print()
        
    except Exception as e:
        print(f'FAIL {name} ({path}): {e}')
        print()

pages = [
    ('Homepage', '/'),
    ('Login', '/login'),
    ('IRM Dashboard', '/IRM-dashboard'),
    ('Monitor Dashboard', '/monitor'),
    ('User Guide', '/guide'),
]

for name, path in pages:
    check_page(name, path)