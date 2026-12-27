"""Integration tests for full scan pipeline."""
import pytest

from gitshield.core.detector import DetectionEngine
from gitshield.core.scanner import ScanEngine
from gitshield.db.connection import init_db, session_scope
from gitshield.db.models import Finding


def test_full_scan_pipeline():
    """Test full scan pipeline from detection to DB storage."""
    engine = DetectionEngine()
    scanner = ScanEngine(engine)

    with session_scope() as session:
        repos = [
            {
                "full_name": "demo/repo1",
                "html_url": "https://github.com/demo/repo1",
                "default_branch": "main",
                "files": [
                    {"path": "config/prod.env", "content": "AWS_KEY=AKIAIOSFODNN7EXAMPLE\n"},
                    {"path": "README.md", "content": "No secrets here\n"},
                ],
            }
        ]
        scan_id, totals = scanner.scan_user_repos("demo-user", repos, session)

        assert scan_id is not None
        assert totals["findings"] > 0
        assert totals["repos"] == 1

        # Verify findings in DB
        findings = session.query(Finding).all()
        assert len(findings) > 0
        aws_findings = [f for f in findings if f.rule_id == "SEC-001"]
        assert len(aws_findings) > 0
        assert aws_findings[0].severity == "critical"


def test_deduplication():
    """Test that duplicate findings are deduplicated."""
    engine = DetectionEngine()
    scanner = ScanEngine(engine)

    with session_scope() as session:
        repos = [
            {
                "full_name": "demo/repo1",
                "html_url": "https://github.com/demo/repo1",
                "default_branch": "main",
                "files": [
                    {"path": "config/env", "content": "AWS_KEY=AKIAIOSFODNN7EXAMPLE\n"},
                ],
            }
        ]
        # Scan same repo twice
        scan1_id, totals1 = scanner.scan_user_repos("user1", repos, session)
        scan2_id, totals2 = scanner.scan_user_repos("user1", repos, session)

        findings = session.query(Finding).all()
        # Should only have 1 unique finding despite 2 scans
        aws_findings = [f for f in findings if f.rule_id == "SEC-001"]
        assert len(aws_findings) == 1
        assert aws_findings[0].match_count == 2  # Should be incremented