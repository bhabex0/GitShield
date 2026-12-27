import urllib.request

dashboards = [
    ('/IRM-dashboard', 'IRM Dashboard'),
    ('/Analyst-dashboard', 'Analyst Dashboard'),
    ('/viewer-dashboard', 'Viewer Dashboard'),
    ('/super-admin-dashboard', 'Super Admin Dashboard'),
]

for path, name in dashboards:
    try:
        resp = urllib.request.urlopen('http://localhost:8080' + path, timeout=5)
        html = resp.read().decode('utf-8')
        print(name + ' (' + path + '): ' + str(len(html)) + ' bytes')
        print('  data-theme: ' + str('data-theme' in html))
        print('  dashboard-layout: ' + str('dashboard-layout' in html))
        print('  sidebar: ' + str('sidebar' in html))
        print('  main-content: ' + str('main-content' in html))
        print('  app hidden: ' + str('id="app" class="hidden"' in html))
        print('  authScreen: ' + str('id="authScreen"' in html))
    except Exception as e:
        print(name + ' (' + path + '): ERROR - ' + str(e))
    print()