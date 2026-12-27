import time
import urllib.request

time.sleep(3)

try:
    resp = urllib.request.urlopen('http://localhost:8080/IRM-dashboard', timeout=5)
    html = resp.read().decode('utf-8')
    print('IRM Dashboard length:', len(html))
    print('Has dashboard_enhanced_v2:', 'dashboard_enhanced_v2' in html)
    print('Has section-secret-scanning:', 'section-secret-scanning' in html)
    print('Has section-custom-rules:', 'section-custom-rules' in html)
    print('Has nav link secret-scanning:', 'data-section="secret-scanning"' in html)
    print('Has nav link custom-rules:', 'data-section="custom-rules"' in html)
except Exception as e:
    print('Error:', e)