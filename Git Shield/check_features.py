import urllib.request
import re

resp = urllib.request.urlopen('http://localhost:8080/static/dashboard_enhanced_v2.js')
js = resp.read().decode('utf-8')

# Find SECTION_FEATURES
idx = js.find('var SECTION_FEATURES = {')
if idx >= 0:
    end_idx = js.find('};', idx) + 2
    section = js[idx:end_idx]
    # Count unique keys
    keys = re.findall(r'\s+([a-zA-Z]+):\s*', section)
    print('Total keys:', len(keys))
    # Check for enterprise sections
    enterprise_keys = ['secretScanning', 'secretRules', 'customRules', 'gitHistory', 'staged', 'complianceReporting', 'downloadTracking', 'leakAttribution', 'enterpriseSecrets']
    for k in enterprise_keys:
        found = k in keys
        status = 'FOUND' if found else 'MISSING'
        print(k + ': ' + status)