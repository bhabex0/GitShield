with open('src/dashboard/operations.py', 'r') as f:
    content = f.read()

# Fix the payload dict type issues
content = content.replace(
    '''payload = {"short_description": title[:160], "description": description,
                           "category": "Security", "subcategory": "Data Exposure"}''',
    '''payload: dict[str, Any] = {"short_description": title[:160], "description": description,
                           "category": "Security", "subcategory": "Data Exposure"}''')

# Fix the JIRA payload dict
content = content.replace(
    '''payload = {"fields": {"project": {"key": project},
                                      "summary": title[:255],
                                      "description": description,
                                      "issuetype": {"name": os.getenv("JIRA_ISSUE_TYPE",
                                                                       "Task")}}}''',
    '''payload: dict[str, Any] = {"fields": {"project": {"key": project},
                                      "summary": title[:255],
                                      "description": description,
                                      "issuetype": {"name": os.getenv("JIRA_ISSUE_TYPE",
                                                                       "Task")}}}''')

with open('src/dashboard/operations.py', 'w') as f:
    f.write(content)

print('Done')