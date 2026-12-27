import urllib.request
import re

resp = urllib.request.urlopen('http://localhost:8080/static/dashboard_enhanced_v2.js')
js = resp.read().decode('utf-8')

# Find loadSection function
idx = js.find('function loadSection')
if idx >= 0:
    section = js[idx:idx+3000]
    cases = re.findall(r"case\s+['\"]([^'\"]+)['\"]\s*:", section)
    print('loadSection cases:', cases)
    print('Total cases:', len(cases))