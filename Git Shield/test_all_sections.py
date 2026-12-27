import time
import urllib.request

time.sleep(2)

try:
    resp = urllib.request.urlopen('http://localhost:8080/IRM-dashboard', timeout=5)
    html = resp.read().decode('utf-8')
    
    # Check all new sections have nav links
    sections = [
        'secret-scanning',
        'secret-rules',
        'custom-rules',
        'git-history',
        'staged',
        'compliance-reporting',
        'download-tracking',
        'leak-attribution',
        'enterprise-secrets',
        'findings-overview',
    ]
    
    print('Dashboard sections check:')
    for section in sections:
        has_section = 'id="section-' + section + '"' in html or "id='section-" + section + "'" in html
        has_nav = 'data-section="' + section + '"' in html
        print(f'  {section}: section={has_section}, nav={has_nav}')
        
except Exception as e:
    print('Error:', e)