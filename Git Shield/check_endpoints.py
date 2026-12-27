import re
with open('src/dashboard/app.py', 'r') as f:
    content = f.read()

endpoints = re.findall(r'@app\.(get|post|put|delete|patch)\(["\']([^"\']+)', content)
print(f'Total API endpoints: {len(endpoints)}')
for method, path in sorted(endpoints, key=lambda x: x[1]):
    print(f'  {method.upper():6} {path}')
