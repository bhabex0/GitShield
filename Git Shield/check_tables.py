with open('src/gitshield/db/models.py', 'r') as f:
    content = f.read()

import re
tables = re.findall(r'__tablename__\s*=\s*["\'](.*?)["\']', content)
for t in tables:
    print(t)
