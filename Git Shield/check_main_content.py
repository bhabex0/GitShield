import urllib.request

resp = urllib.request.urlopen('http://localhost:8080/IRM-dashboard')
html = resp.read().decode('utf-8')

# Find main-content structure
idx = html.find('class="main-content"')
if idx >= 0:
    print('main-content context:')
    print(html[max(0,idx-200):idx+500])
else:
    print('main-content not found')