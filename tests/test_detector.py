from src.scanner.detector import detect_text
from src.scanner.hasher import finding_fingerprint, sha256_text


def test_detects_aws_key():
    rules = [{"id": "SEC-001", "name": "AWS Access Key", "category": "secret", "severity": "critical", "pattern": "AKIA[0-9A-Z]{16}"}]
    detections = detect_text("key=AKIAIOSFODNN7EXAMPLE", "config.py", rules)
    assert len(detections) == 1
    assert detections[0].rule_id == "SEC-001"
    assert "AKIA" not in detections[0].evidence_redacted or "****" in detections[0].evidence_redacted


def test_allowlist_suppresses_match():
    rules = [{"id": "CUS-002", "name": "Email", "category": "pii", "severity": "medium", "pattern": "[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}"}]
    allowlist = [{"rule_id": "CUS-002", "file_path_contains": "test", "reason": "fixture", "expires_at": "2099-01-01"}]
    detections = detect_text("contact test@example.com", "tests/fixture.txt", rules, allowlist)
    assert detections == []


def test_hashes_are_stable():
    assert sha256_text("hello") == sha256_text("hello")
    fp = finding_fingerprint({"rule_id": "R1", "repo": "a/b", "file_path": "x.py", "category": "secret", "evidence": "***"})
    assert fp == finding_fingerprint({"rule_id": "R1", "repo": "a/b", "file_path": "x.py", "category": "secret", "evidence": "***"})