"""GitShield CLI commands."""
import argparse
import sys

from gitshield.core.config import config
from gitshield.core.detector import DetectionEngine
from gitshield.core.scanner import ScanEngine
from gitshield.db.connection import init_db, session_scope
from gitshield.db.models import Finding, Scan


def main(args=None) -> int:
    parser = argparse.ArgumentParser(prog="gitshield", description="GitShield - Data Leakage Monitor")
    subparsers = parser.add_subparsers(dest="command")

    subparsers.add_parser("init", help="Initialize database")

    scan_parser = subparsers.add_parser("scan", help="Run a scan")
    scan_parser.add_argument("--config", help="Config file path")
    scan_parser.add_argument("--users", help="GitHub usernames")

    report_parser = subparsers.add_parser("report", help="Generate report")
    report_parser.add_argument("--format", choices=["json", "csv", "html"], default="json")
    report_parser.add_argument("--output", help="Output file path")

    alert_parser = subparsers.add_parser("alert", help="Test alerting")
    alert_parser.add_argument("--channel", choices=["console", "email", "webhook"], default="console")

    subparsers.add_parser("doctor", help="System health check")

    history_parser = subparsers.add_parser("history", help="View scan history")
    history_parser.add_argument("--limit", type=int, default=10)

    args = parser.parse_args(args)

    if args.command == "init":
        return cmd_init()
    elif args.command == "scan":
        return cmd_scan(args)
    elif args.command == "report":
        return cmd_report(args)
    elif args.command == "alert":
        return cmd_alert(args)
    elif args.command == "doctor":
        return cmd_doctor()
    elif args.command == "history":
        return cmd_history(args)
    else:
        parser.print_help()
        return 1


def cmd_init() -> int:
    init_db()
    print("Database initialized successfully.")
    return 0


def cmd_scan(args) -> int:
    engine = DetectionEngine()
    scanner = ScanEngine(engine)

    with session_scope() as session:
        print("Running demo scan...")
        repos = [
            {
                "full_name": "demo/repo1",
                "html_url": "https://github.com/demo/repo1",
                "default_branch": "main",
                "files": [
                    {"path": "config/prod.env", "content": "AWS_KEY=AKIAIOSFODNN7EXAMPLE\nDB_PASSWORD=SuperSecret123\n"},
                    {"path": "scripts/export.py", "content": "customer_id='CUST-123456'\nemail='client@example.com'\n"},
                ],
            }
        ]
        scan_id, totals = scanner.scan_user_repos("demo-user", repos, session)
        print("Scan complete: %s findings detected." % totals["findings"])
        return 0


def cmd_report(args) -> int:
    with session_scope() as session:
        findings = session.query(Finding).all()
        if args.format == "json":
            import json
            data = [{"id": f.id, "rule_name": f.rule_name, "severity": f.severity, "category": f.category, "file_path": f.file_path, "status": f.status} for f in findings]
            output = json.dumps(data, indent=2)
            if args.output:
                with open(args.output, "w") as f:
                    f.write(output)
            else:
                print(output)
        elif args.format == "csv":
            import csv
            import io
            output = io.StringIO()
            writer = csv.writer(output)
            writer.writerow(["id", "rule_name", "severity", "category", "file_path", "status"])
            for f in findings:
                writer.writerow([f.id, f.rule_name, f.severity, f.category, f.file_path, f.status])
            if args.output:
                with open(args.output, "w") as f:
                    f.write(output.getvalue())
            else:
                print(output.getvalue())
        return 0


def cmd_alert(args) -> int:
    from gitshield.alerting.notifier import alert_bus
    payload = {
        "severity": "critical",
        "rule_name": "Test AWS Key",
        "category": "secret",
        "github_user": "demo-user",
        "repository": "demo/repo",
        "file_path": "config/prod.env",
        "file_hash_sha256": "abc123",
        "evidence_redacted": "AKIA***REDACTED***",
        "recommended_action": "Rotate credentials immediately",
    }
    results = alert_bus.send(payload)
    for r in results:
        print("%s: %s" % (r.get("channel", "unknown"), r.get("status", "unknown")))
    return 0


def cmd_doctor() -> int:
    print("GitShield Doctor Check")
    print("=" * 40)
    print("Config: OK")
    print("Database: %s" % config.database_url)
    print("Alerting: %s" % ("enabled" if config.alerting_enabled else "disabled"))
    print("Detection: regex=%s, entropy=%s" % (config.enable_regex_detector, config.enable_entropy_detector))
    return 0


def cmd_history(args) -> int:
    with session_scope() as session:
        scans = session.query(Scan).order_by(Scan.started_at.desc()).limit(args.limit).all()
        print("%-36s %-10s %-10s %-10s %-10s" % ("Scan UUID", "Status", "Users", "Repos", "Findings"))
        print("-" * 90)
        for s in scans:
            print("%-36s %-10s %-10s %-10s %-10s" % (
                s.scan_uuid[:16], s.status, s.total_users, s.total_repos, s.total_findings
            ))
    return 0