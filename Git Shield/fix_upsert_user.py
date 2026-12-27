with open('src/scanner/db.py', 'r') as f:
    content = f.read()

old = '''def upsert_user(conn: sqlite3.Connection, user: dict[str, Any]) -> int:
    now = utc_now()
    conn.execute(
        """INSERT INTO monitored_users (company_user_id, github_username, email, department, status, approved_by, approved_at, created_at, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT(github_username) DO UPDATE SET
                company_user_id=excluded.company_user_id,
                email=excluded.email,
                department=excluded.department,
                status=monitored_users.status,
                approved_by=COALESCE(monitored_users.approved_by, excluded.approved_by),
                approved_at=COALESCE(monitored_users.approved_at, excluded.approved_at),
                updated_at=excluded.updated_at""",
        (user.get("company_user_id"),
         user.get("github_username"),
         user.get("email"),
         user.get("department"),
         user.get(
            "status",
            "active"),
         user.get("approved_by"),
         user.get("approved_at"),
         now,
         now,
        ),
    )
    conn.commit()
    row = conn.execute("SELECT id FROM monitored_users WHERE github_username = ?",
                       (user.get("github_username"),)).fetchone()
    return int(row["id"])'''

new = '''def upsert_user(conn: sqlite3.Connection, user: dict[str, Any]) -> int:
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
    return int(row["id"])'''

if old in content:
    content = content.replace(old, new)
    with open('src/scanner/db.py', 'w') as f:
        f.write(content)
    print('Updated successfully')
else:
    print('Not found - checking...')
    idx = content.find('def upsert_user')
    if idx >= 0:
        print(content[idx:idx+1500])