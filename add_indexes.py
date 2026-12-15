import sqlite3

conn = sqlite3.connect('data/gitshield.db')
cursor = conn.cursor()

# Add missing indexes
indexes = [
    ('idx_findings_user_severity', 'findings', 'monitored_user_id, severity'),
    ('idx_findings_repo_severity_status', 'findings', 'repository_id, severity, status'),
    ('idx_dwc_finding_user', 'dark_web_correlations', 'finding_id, monitored_user_id'),
]

for idx_name, table, cols in [
    ('idx_findings_user_severity', 'findings', 'monitored_user_id, severity'),
    ('idx_findings_repo_severity_status', 'findings', 'repository_id, severity, status'),
    ('idx_dwc_finding_user', 'dark_web_correlations', 'finding_id, monitored_user_id'),
]:
    try:
        cursor.execute(f'CREATE INDEX IF NOT EXISTS {idx_name} ON {table}({cols})')
        print(f'Created index: {idx_name}')
    except Exception as e:
        print(f'Error creating {idx_name}: {e}')

conn.commit()
conn.close()
print('Done')