import sqlite3

conn = sqlite3.connect('data/gitshield.db')
cursor = conn.cursor()
cursor.execute("SELECT name FROM sqlite_master WHERE type='table'")
tables = [row[0] for row in cursor.fetchall()]
print('Tables in DB:')
for t in sorted(tables):
    print(f'  {t}')

# Check for required columns in findings table
cursor.execute('PRAGMA table_info(findings)')
cols = [row[1] for row in cursor.fetchall()]
print('\nFindings columns:')
for c in sorted(cols):
    print(f'  {c}')

# Check monitored_users table
cursor.execute('PRAGMA table_info(monitored_users)')
cols = [row[1] for row in cursor.fetchall()]
print('\nMonitored_users columns:')
for c in sorted(cols):
    print(f'  {c}')

conn.close()
