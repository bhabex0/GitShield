"""Validate the CEO demo database and dashboard data integrity."""
import json
import sqlite3
from pathlib import Path


def validate(db_path: str = "demo/data/ceo_demo.db"):
    path = Path(db_path)
    if not path.exists():
        print(f"ERROR: Demo DB not found at {path}")
        print("Run: python demo/generate_demo_data.py")
        return False

    conn = sqlite3.connect(str(path))
    conn.row_factory = sqlite3.Row

    checks = []

    # Check users
    users = conn.execute("SELECT COUNT(*) c FROM monitored_users").fetchone()["c"]
    checks.append(("Monitored users", users == 3, f"{users} users"))

    # Check repos
    repos = conn.execute("SELECT COUNT(*) c FROM repositories").fetchone()["c"]
    checks.append(("Repositories", repos == 4, f"{ repos } repos"))

    # Check scans
    scans = conn.execute("SELECT COUNT(*) c FROM scans WHERE status='completed'").fetchone()["c"]
    checks.append(("Completed scans", scans >= 1, f"{scans} scans"))

    # Check findings
    findings = conn.execute("SELECT COUNT(*) c FROM findings").fetchone()["c"]
    checks.append(("Findings", findings == 6, f"{findings} findings"))

    # Check severities
    critical = conn.execute("SELECT COUNT(*) c FROM findings WHERE severity='critical'").fetchone()["c"]
    high = conn.execute("SELECT COUNT(*) c FROM findings WHERE severity='high'").fetchone()["c"]
    medium = conn.execute("SELECT COUNT(*) c FROM findings WHERE severity='medium'").fetchone()["c"]
    checks.append(("Critical findings", critical == 2, f"{critical} critical"))
    checks.append(("High findings", high == 2, f"{high} high"))
    checks.append(("Medium findings", medium == 2, f"{medium} medium"))

    # Check audit log
    audit = conn.execute("SELECT COUNT(*) c FROM audit_log").fetchone()["c"]
    checks.append(("Audit events", audit >= 9, f"{audit} audit events"))

    # Check dark web
    dw = conn.execute("SELECT COUNT(*) c FROM dark_web_alerts").fetchone()["c"]
    checks.append(("Dark web alerts", dw == 2, f"{dw} dark web alerts"))

    dw_corr = conn.execute("SELECT COUNT(*) c FROM dark_web_correlations").fetchone()["c"]
    checks.append(("Dark web correlations", dw_corr == 2, f"{dw_corr} correlations"))

    # Check alerts
    alerts = conn.execute("SELECT COUNT(*) c FROM alerts WHERE status='sent'").fetchone()["c"]
    checks.append(("Sent alerts", alerts >= 2, f"{alerts} alerts sent"))

    # Check SHA-256 hashes present
    no_hash = conn.execute("SELECT COUNT(*) c FROM findings WHERE file_hash_sha256 IS NULL OR file_hash_sha256=''").fetchone()["c"]
    checks.append(("All findings have hashes", no_hash == 0, f"{no_hash} findings missing hash"))

    # Check evidence redacted
    no_evidence = conn.execute("SELECT COUNT(*) c FROM findings WHERE evidence_redacted IS NULL").fetchone()["c"]
    checks.append(("Evidence redacted", no_evidence == 0, f"{no_evidence} findings without redaction"))

    passed = sum(1 for _, ok, _ in checks if ok)
    total = len(checks)

    print("=" * 60)
    print("CEO DEMO VALIDATION")
    print("=" * 60)
    for name, ok, detail in checks:
        status = "PASS" if ok else "FAIL"
        print(f"  [{status}] {name}: {detail}")
    print("=" * 60)
    print(f"Result: {passed}/{total} checks passed")

    conn.close()
    return passed == total


if __name__ == "__main__":
    import sys
    success = validate()
    sys.exit(0 if success else 1)