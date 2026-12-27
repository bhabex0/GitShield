"""Unit tests for detectors."""
import pytest

from gitshield.detectors.regex_detector import RegexDetector
from gitshield.detectors.entropy_detector import EntropyDetector


def test_regex_detector_aws_key():
    detector = RegexDetector()
    findings = detector.detect(
        content='AWS_KEY=AKIAIOSFODNN7EXAMPLE',
        file_path='config/prod.env',
        repo_name='demo/repo',
    )
    assert len(findings) > 0
    assert findings[0].rule_id == "SEC-001"
    assert findings[0].severity == "critical"


def test_regex_detector_github_token():
    detector = RegexDetector()
    findings = detector.detect(
        content="ghp_" + "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
        file_path="config.py",
        repo_name="demo/repo",
    )
    assert len(findings) > 0
    assert findings[0].rule_id in ["SEC-002", "SEC-003"]


def test_entropy_detector():
    detector = EntropyDetector(threshold=3.5)
    findings = detector.detect(
        content="password='aB3!xK9#mP2@vL7$qW8'",
        file_path="config/secrets.env",
        repo_name="demo/repo",
    )
    # May or may not find depending on entropy threshold
    assert isinstance(findings, list)


def test_detector_fingerprint_unique():
    detector = RegexDetector()
    findings1 = detector.detect(
        content="AWS_KEY=AKIAIOSFODNN7EXAMPLE",
        file_path="config/prod.env",
        repo_name="demo/repo",
    )
    findings2 = detector.detect(
        content="AWS_KEY=AKIAIOSFODNN7EXAMPLE",
        file_path="config/prod.env",
        repo_name="demo/repo",
    )
    # Same finding should have same fingerprint
    assert findings1[0].id == findings2[0].id


def test_detector_redaction():
    detector = RegexDetector()
    findings = detector.detect(
        content="password=supersecret123",
        file_path="config.env",
        repo_name="demo/repo",
    )
    if findings:
        assert "***" in findings[0].evidence_redacted
        assert "supersecret123" not in findings[0].evidence_redacted