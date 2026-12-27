import sqlite3

conn = sqlite3.connect('data/gitshield.db')
cursor = conn.cursor()

# 1. Table count
cursor.execute("SELECT name FROM sqlite_master WHERE type='table'")
tables = [row[0] for row in cursor.fetchall()]
print(f'Database tables: {len(tables)}')
for t in sorted(tables):
    print(f'  {t}')

# 2. Key columns in findings
cursor.execute('PRAGMA table_info(findings)')
cols = [row[1] for row in cursor.fetchall()]
critical_cols = ['exposure_at', 'detected_at', 'first_triaged_at', 'remediated_at', 'risk_score', 'file_hash_sha256', 'finding_fingerprint']
print('\nFindings critical columns:')
for c in critical_cols:
    status = 'OK' if c in cols else 'MISSING'
    print(f'  findings.{c}: {status}')

# 3. Monitored users table
cursor.execute('PRAGMA table_info(monitored_users)')
cols = [row[1] for row in cursor.fetchall()]
critical_user_cols = ['org_id', 'team_id', 'approved_by', 'approved_at']
print('\nMonitored_users critical columns:')
for c in critical_user_cols:
    status = 'OK' if c in cols else 'MISSING'
    print(f'  monitored_users.{c}: {status}')

# 4. Foreign key integrity
cursor.execute('PRAGMA foreign_key_list(findings)')
fks = cursor.fetchall()
print(f'\nFindings foreign keys: {len(fks)}')
for fk in fks:
    print(f'  {fk[3]} -> {fk[2]}.{fk[4]}')

# 5. Foreign key list for dark_web_correlations
cursor.execute('PRAGMA foreign_key_list(dark_web_correlations)')
fks = cursor.fetchall()
print(f'\nDark web correlations foreign keys: {len(fks)}')
for fk in fks:
    print(f'  {fk[3]} -> {fk[2]}.{fk[4]}')

conn.close()
