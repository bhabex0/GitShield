import sqlite3

conn = sqlite3.connect('data/gitshield.db')
cursor = conn.cursor()

# Check current indexes
cursor.execute('SELECT name FROM sqlite_master WHERE type="index"')
indexes = cursor.fetchall()
print('Current indexes:')
for idx in indexes:
    print(f'  {idx[0]}')

# Check if specific indexes exist
expected_indexes = [
    ('idx_findings_user_severity', 'findings', 'monitored_user_id, severity'),
    ('idx_findings_repo_severity_status', 'findings', 'repo_id, severity, status'),
    ('idx_dwc_finding_user', 'dark_web_correlations', 'finding_id, monitored_user_id'),
]

for idx_name, table, cols in expected_indexes:
    cursor.execute(f'SELECT 1 FROM sqlite_master WHERE type="index" AND name="{idx_name}"')
    exists = cursor.fetchone()
    status = 'EXISTS' if exists else 'MISSING'
    print(f'Index {idx_name} on {table}({cols}): {status}')

conn.close()