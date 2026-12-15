with open('src/scanner/db.py', 'r') as f:
    lines = f.readlines()

new_func = '''def upsert_user(conn: sqlite3.Connection, user: dict[str, Any]) -> int:
    now = utc_now()
    conn.execute(
        """INSERT INTO monitored_users (org_id, team_id, company_user_id, github_username, email, department, status, approved_by, approved_at, created_at, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT(github_username) DO UPDATE SET
                org_id=excluded.org_id,
                team_id=excluded.team_id,
                company_user_id=excluded.company_user_id,
                email=excluded.email,
                department=excluded.department,
                status=monitored_users.status,
                approved_by=COALESCE(monitored_users.approved_by, excluded.approved_by),
                approved_at=COALESCE(monitored_users.approved_at, excluded.approved_at),
                updated_at=excluded.updated_at""",
        (user.get("org_id"),
         user.get("team_id"),
         user.get("company_user_id"),
         user.get("github_username"),
         user.get("email"),
         user.get("department"),
         user.get("status", "active"),
         user.get("approved_by"),
         user.get("approved_at"),
         now,
         now,
        ),
    )
    conn.commit()
    row = conn.execute("SELECT id FROM monitored_users WHERE github_username = ?",
                       (user.get("github_username"),)).fetchone()
    return int(row["id"])

'''

start = None
end = None
for i, line in enumerate(lines):
    if line.strip().startswith('def upsert_user'):
        start = i
    if start is not None and i > start and line.strip().startswith('def '):
        end = i
        break

if start is not None:
    if end is None:
        end = len(lines)
    lines[start:end] = [new_func]
    with open('src/scanner/db.py', 'w') as f:
        f.writelines(lines)
    print('Updated successfully')
else:
    print('Function not found')