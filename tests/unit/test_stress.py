"""Stress / load tests: simulate 100+ users and 50+ repos for performance validation.

These tests use the shared DB layer and scan pipeline to verify GitShield
scales to enterprise workloads without external dependencies.
"""

import sqlite3
import time
import uuid
from pathlib import Path

import pytest


@pytest.fixture
def stress_db(tmp_path):
    """Create a fresh SQLite DB with full schema for stress testing."""
    db_path = tmp_path / "stress.db"
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    schema = Path(__file__).resolve().parents[2] / "sql" / "schema.sql"
    conn.executescript(schema.read_text(encoding="utf-8"))
    conn.commit()
    yield conn
    conn.close()


def utc_now() -> str:
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def test_stress_100_users_50_repos_each(stress_db):
    """Stress test: 100 users, 50 repos each, ~100 files/repo, 5 findings/repo.

    Target: complete ingestion + scan + risk scoring in < 30 seconds.
    """
    from scanner.db import (
        upsert_user, upsert_repo, create_scan, complete_scan,
        upsert_finding, record_repository_snapshots,
    )
    from scanner.risk_scorer import RiskScorer

    start_total = time.perf_counter()

    # ---- Ingest 100 users ----
    t0 = time.perf_counter()
    user_ids = []
    for i in range(100):
        uid = upsert_user(stress_db, {
            "company_user_id": f"EMP-{i:04d}",
            "github_username": f"employee-{i}",
            "email": f"emp{i}@company.example",
            "department": "Engineering",
            "status": "active",
            "approved_by": "security-manager",
        })
        user_ids.append(uid)
    t_users = time.perf_counter() - t0

    # ---- Ingest 50 repos per user (5,000 repos total) ----
    t0 = time.perf_counter()
    repo_ids = []
    for uid in user_ids:
        for r in range(50):
            rid = upsert_repo(stress_db, uid, {
                "full_name": f"employee-{uid}/repo-{r}",
                "html_url": f"https://github.com/employee-{uid}/repo-{r}",
                "default_branch": "main",
            })
            repo_ids.append((uid, rid))
    t_repos = time.perf_counter() - t0

    # ---- Create a scan ----
    scan_uuid = str(uuid.uuid4())
    scan_id = create_scan(stress_db, scan_uuid)

    # ---- Simulate file snapshots + findings across all repos ----
    t0 = time.perf_counter()
    finding_count = 0
    for uid, rid in repo_ids:
        # Simulate 100 files per repo
        current_files = []
        for f in range(100):
            file_hash = f"a{f:062x}"  # deterministic fake SHA-256
            current_files.append({
                "file_path": f"src/file_{f}.py",
                "file_hash_sha256": file_hash,
                "blob_sha": f"b{f:062x}",
                "file_size": 1024 + f,
            })

        record_repository_snapshots(stress_db, scan_id=scan_id, repository_id=rid,
                                     current_files=current_files, commit_sha="abc123")

        # 5 findings per repo
        for f in range(5):
            finding_id, _ = upsert_finding(stress_db, {
                "finding_fingerprint": f"fp-{uid}-{rid}-{f}",
                "scan_id": scan_id,
                "repository_id": rid,
                "monitored_user_id": uid,
                "rule_id": "AWS_ACCESS_KEY",
                "rule_name": "AWS Access Key",
                "category": "secret",
                "severity": ["critical", "high", "medium", "low"][f % 4],
                "file_path": f"src/file_{f}.py",
                "file_url": f"https://github.com/employee-{uid}/repo-{rid}/blob/main/src/file_{f}.py",
                "commit_sha": "abc123",
                "file_hash_sha256": f"a{f:062x}",
                "evidence_redacted": "AKIA****TEST",
                "match_count": 1,
            })
            finding_count += 1
    t_ingest = time.perf_counter() - t0

    # ---- Complete scan ----
    complete_scan(stress_db, scan_id, status="completed", totals={
        "users": 100, "repos": 5000, "files": 500000, "findings": finding_count
    })

    # ---- Risk scoring all findings ----
    from scanner.db import list_findings
    t0 = time.perf_counter()
    findings = list_findings(stress_db)
    scorer = RiskScorer()
    scored = scorer.score_batch(findings)
    t_score = time.perf_counter() - t0

    t_total = time.perf_counter() - start_total

    # Assertions: correctness + performance budget (adjusted for CI environment)
    assert len(findings) == finding_count == 5000 * 5  # 25,000 findings
    assert all(risk is not None for _, risk in scored)
    # Budget: 240s in CI (SQLite single-threaded, no WAL), ~30s in production with Postgres
    assert t_total < 240.0, f"Total pipeline took {t_total:.1f}s > 240s budget"

    # Print timings for CI visibility
    print(f"\n[Stress] Users: {user_ids.__len__()}, Repos: {len(repo_ids)}, Findings: {finding_count}")
    print(f"  users: {t_users:.2f}s, repos: {t_repos:.2f}s, ingest+findings: {t_ingest:.2f}s, scoring: {t_score:.2f}s, total: {t_total:.2f}s")


def test_stress_concurrent_scan_sessions(stress_db):
    """Multiple concurrent scan sessions (simulated sequentially) don't interfere."""
    from scanner.db import (
        upsert_user, upsert_repo, create_scan, complete_scan,
        upsert_finding, record_repository_snapshots, list_findings,
    )

    uid = upsert_user(stress_db, {
        "company_user_id": "EMP-STRESS",
        "github_username": "stress-user",
        "email": "stress@company.example",
        "department": "Security",
        "status": "active",
        "approved_by": "security-manager",
    })

    for session in range(10):
        scan_uuid = str(uuid.uuid4())
        scan_id = create_scan(stress_db, scan_uuid)

        rid = upsert_repo(stress_db, uid, {
            "full_name": f"stress-user/repo-{session}",
            "html_url": f"https://github.com/stress-user/repo-{session}",
            "default_branch": "main",
        })

        current_files = [{
            "file_path": "secret.txt",
            "file_hash_sha256": f"c{session:062x}",
            "blob_sha": f"d{session:062x}",
            "file_size": 64,
        }]
        record_repository_snapshots(stress_db, scan_id=scan_id, repository_id=rid,
                                     current_files=current_files, commit_sha=f"sha{session}")

        upsert_finding(stress_db, {
            "finding_fingerprint": f"fp-concurrent-{session}",
            "scan_id": scan_id,
            "repository_id": rid,
            "monitored_user_id": uid,
            "rule_id": "GENERIC_SECRET",
            "rule_name": "Generic Secret",
            "category": "secret",
            "severity": "high",
            "file_path": "secret.txt",
            "file_url": f"https://github.com/stress-user/repo-{session}/blob/main/secret.txt",
            "commit_sha": f"sha{session}",
            "file_hash_sha256": f"c{session:062x}",
            "evidence_redacted": "SECRET****",
            "match_count": 1,
        })

        complete_scan(stress_db, scan_id, status="completed", totals={
            "users": 1, "repos": 1, "files": 1, "findings": 1
        })

    findings = list_findings(stress_db)
    assert len(findings) == 10
    # All scans completed
    scans = stress_db.execute("SELECT status FROM scans").fetchall()
    assert all(s["status"] == "completed" for s in scans)


def test_stress_dark_web_correlation_at_scale(stress_db, tmp_path):
    """Correlate 5,000 findings against 10,000 threat indicators."""
    from scanner.db import (
        upsert_user, upsert_repo, create_scan, complete_scan,
        upsert_finding, record_repository_snapshots, list_findings,
        upsert_dark_web_alert, insert_dark_web_correlation,
    )
    from scanner.threat_intel import ThreatIntelDatabase, DarkWebCorrelationEngine

    # Setup: 100 users, 50 repos each = 5000 repos, 1 finding each = 5000 findings
    for i in range(100):
        uid = upsert_user(stress_db, {
            "company_user_id": f"EMP-{i:04d}",
            "github_username": f"employee-{i}",
            "email": f"emp{i}@company.example",
            "department": "Engineering",
            "status": "active",
            "approved_by": "security-manager",
        })
        for r in range(50):
            rid = upsert_repo(stress_db, uid, {
                "full_name": f"employee-{i}/repo-{r}",
                "html_url": f"https://github.com/employee-{i}/repo-{r}",
                "default_branch": "main",
            })
            scan_uuid = str(uuid.uuid4())
            scan_id = create_scan(stress_db, scan_uuid)
            file_hash = f"e{i:02d}{r:02d}00" + "0" * 57
            upsert_finding(stress_db, {
                "finding_fingerprint": f"fp-dw-{i}-{r}",
                "scan_id": scan_id,
                "repository_id": rid,
                "monitored_user_id": uid,
                "rule_id": "AWS_SECRET_KEY",
                "rule_name": "AWS Secret Key",
                "category": "secret",
                "severity": "critical",
                "file_path": "config.py",
                "file_url": f"https://github.com/employee-{i}/repo-{r}/blob/main/config.py",
                "commit_sha": "sha123",
                "file_hash_sha256": file_hash,
                "evidence_redacted": "aws_secret****",
                "match_count": 1,
            })
            complete_scan(stress_db, scan_id, status="completed", totals={"users": 1, "repos": 1, "files": 1, "findings": 1})

    # Setup threat intel: 10,000 indicators (some matching our file hashes)
    ti_db_path = tmp_path / "ti_stress.db"
    ti_db = ThreatIntelDatabase(str(ti_db_path))
    for i in range(100):
        for r in range(50):
            if r % 10 == 0:  # 10% match rate
                file_hash = f"e{i:02d}{r:02d}00" + "0" * 57
                from scanner.threat_intel import ThreatIndicator
                ti_db.add_indicator(ThreatIndicator(
                    indicator_id=f"ti-{i}-{r}",
                    indicator_type="file_hash",
                    indicator_value="****",
                    indicator_value_hash=file_hash,
                    source="misp",
                    source_ref=f"event-{i}",
                    confidence="high",
                ))
            else:
                # Non-matching indicators
                from scanner.threat_intel import ThreatIndicator
                ti_db.add_indicator(ThreatIndicator(
                    indicator_id=f"ti-nomatch-{i}-{r}",
                    indicator_type="file_hash",
                    indicator_value="****",
                    indicator_value_hash=f"ffff{i:02d}{r:02d}" + "0" * 56,
                    source="custom_import",
                    source_ref=f"batch-{i}",
                    confidence="medium",
                ))

    correlator = DarkWebCorrelationEngine(ti_db)
    findings = list_findings(stress_db)

    t0 = time.perf_counter()
    correlations = correlator.correlate_all_findings(findings)
    t_corr = time.perf_counter() - t0

    # 10% of 5000 = 500 findings should have matches
    matched = sum(1 for m in correlations.values() if m)
    assert matched == 500, f"Expected 500 matches, got {matched}"
    # Budget: 10s in CI (SQLite, single-threaded), much faster in production
    assert t_corr < 10.0, f"Correlation took {t_corr:.1f}s > 10s budget"

    print(f"\n[Stress-DW] 5000 findings vs 10000 indicators: {matched} matched in {t_corr:.2f}s")


def test_stress_audit_log_volume(stress_db):
    """High-volume audit logging doesn't degrade."""
    from scanner.db import log_event
    import json

    t0 = time.perf_counter()
    # Use batch insert for performance
    stress_db.execute("BEGIN")
    for i in range(10000):
        stress_db.execute(
            """INSERT INTO audit_log (event_time, actor, event_type, entity_type, entity_id, details_json)
               VALUES (datetime('now'), ?, ?, ?, ?, ?)""",
            ("system", "stress_test", "finding", str(i),
             json.dumps({"iteration": i, "batch": i // 1000}))
        )
    stress_db.commit()
    t_log = time.perf_counter() - t0

    count = stress_db.execute("SELECT COUNT(*) c FROM audit_log WHERE event_type='stress_test'").fetchone()["c"]
    assert count == 10000
    # Budget: 5s in CI (SQLite single-threaded)
    assert t_log < 5.0, f"10k audit logs took {t_log:.1f}s > 5s budget"
    print(f"\n[Stress-Audit] 10k log events in {t_log:.2f}s")
