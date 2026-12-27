"""Quick pipeline test."""
import sys
sys.path.insert(0, r'C:\Users\bhabe\Documents\PROJECTS\Git Shield\github-leak-monitor\src')

from gitshield.core.detector import DetectionEngine
from gitshield.core.scanner import ScanEngine
from gitshield.db.connection import init_db, session_scope
from gitshield.db.models import Finding

init_db()
engine = DetectionEngine()
scanner = ScanEngine(engine)

with session_scope() as session:
    repos = [
        {
            "full_name": "demo/repo1",
            "html_url": "https://github.com/demo/repo1",
            "default_branch": "main",
            "files": [
                {"path": "config/prod.env", "content": "AWS_KEY=AKIA_EXAMPLE_REDACTED\nDB_PASSWORD=EXAMPLE_REDACTED\n"},
                {"path": "scripts/export.py", "content": "customer_id='CUST-123456'\nemail='client@example.com'\n"},
            ],
        }
    ]
    scan_id, totals = scanner.scan_user_repos("demo-user", repos, session)
    print("Scan ID:", scan_id)
    print("Totals:", totals)

    findings = session.query(Finding).all()
    print("Total findings in DB:", len(findings))
    for f in findings:
        print(" -", f.rule_name, "-", f.severity, "-", f.file_path)

print("Pipeline test PASSED!")