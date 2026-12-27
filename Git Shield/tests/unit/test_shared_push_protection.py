"""Focused regressions for shared allowlists, fingerprints, and push protection."""

from datetime import datetime, timezone
import json
from pathlib import Path
import subprocess
import sys

import yaml

from scanner.detector import detect_text, is_allowlisted
from scanner.entropy import detect_high_entropy_strings
from scanner.hasher import (
    finding_fingerprint_from_raw,
    raw_evidence_digest,
    redact_evidence,
)
from scanner.push_protection import PushProtection


# Construct credentials at runtime so this test file does not trip its own hook.
AWS_KEY_1 = "AKIA" + "IOSFODNN7EXAMPLE"
AWS_KEY_2 = "AKIA" + "B" * 9 + "EXAMPLE"
AWS_KEY_3 = "AKIA" + "C" * 9 + "EXAMPLE"
NOW = datetime(2026, 12, 14, 12, 0, tzinfo=timezone.utc)
AWS_RULE = {
    "id": "SEC-001",
    "name": "AWS Access Key",
    "category": "secret",
    "severity": "critical",
    "pattern": r"AKIA[0-9A-Z]{16}",
}


class RegexOnlyDetector:
    """Model the scan_with_ml contract while keeping tests deterministic."""

    def scan_with_ml(self, text, file_path, regex_findings):
        return regex_findings


class CombiningDetector:
    def __init__(self):
        self.received_regex = None

    def scan_with_ml(self, text, file_path, regex_findings):
        self.received_regex = regex_findings
        combined = []
        for finding in regex_findings:
            enriched = dict(finding)
            enriched["ml_is_secret"] = False
            enriched["ml_confidence"] = 0.1
            combined.append(enriched)
        if "ml-secret-value-123" in text:
            combined.append({
                "rule_id": "ML-001",
                "rule_name": "ML Detected Secret",
                "category": "ml_detected_secret",
                "severity": "high",
                "evidence_redacted": "ml-s****-123",
                "raw_match": "ml-secret-value-123",
                "match_count": 1,
                "source": "ml_detector",
                "ml_confidence": 0.95,
            })
        return combined


def test_actual_aws_regex_finding_is_a_redacted_dict():
    findings = detect_text(f"AWS_ACCESS_KEY_ID={AWS_KEY_1}", "config/prod.env", [AWS_RULE])

    assert len(findings) == 1
    assert findings[0]["rule_id"] == "SEC-001"
    assert findings[0]["severity"] == "critical"
    assert findings[0]["match_count"] == 1
    assert findings[0]["evidence_sha256"] == raw_evidence_digest(AWS_KEY_1)
    assert "raw_match" not in findings[0]
    assert AWS_KEY_1 not in findings[0]["evidence_redacted"]


def test_allowlist_wildcard_path_and_raw_evidence_matching():
    entry = {
        "rule_id": "*",
        "file_path_contains": "PROD",
        "evidence_contains": AWS_KEY_1.lower(),
        "expires_at": "2026-12-15T00:00:00Z",
    }

    assert is_allowlisted("ENT-001", "config/prod.env", AWS_KEY_1, [entry], now=NOW)
    assert not is_allowlisted("ENT-001", "config/dev.env", AWS_KEY_1, [entry], now=NOW)
    assert not is_allowlisted("ENT-001", "config/prod.env", AWS_KEY_2, [entry], now=NOW)


def test_allowlist_expiry_and_malformed_expiry_fail_closed():
    expired = {"rule_id": "*", "expires_at": "2026-12-13"}
    valid_today = {"rule_id": "*", "expires_at": "2026-12-14"}
    expired_instant = {"rule_id": "*", "expires_at": "2026-12-14T12:00:00Z"}
    malformed = {"rule_id": "*", "expires_at": "not-a-date"}

    assert not is_allowlisted("SEC-001", "a.txt", AWS_KEY_1, [expired], now=NOW)
    assert is_allowlisted("SEC-001", "a.txt", AWS_KEY_1, [valid_today], now=NOW)
    assert not is_allowlisted("SEC-001", "a.txt", AWS_KEY_1, [expired_instant], now=NOW)
    assert not is_allowlisted("SEC-001", "a.txt", AWS_KEY_1, [malformed], now=NOW)


def test_regex_allowlist_is_evaluated_for_every_match():
    allowlist = [{
        "rule_id": "*",
        "file_path_contains": "config",
        "evidence_contains": AWS_KEY_1,
    }]
    text = "\n".join((AWS_KEY_1, AWS_KEY_2, AWS_KEY_3))

    findings = detect_text(text, "config/prod.env", [AWS_RULE], allowlist, include_raw=True)

    assert len(findings) == 2
    assert {finding["raw_match"] for finding in findings} == {AWS_KEY_2, AWS_KEY_3}
    assert all(finding["match_count"] == 1 for finding in findings)


def test_identical_raw_matches_are_grouped_after_filtering():
    findings = detect_text(
        f"{AWS_KEY_1}\n{AWS_KEY_1}", "config/prod.env", [AWS_RULE]
    )

    assert len(findings) == 1
    assert findings[0]["match_count"] == 2


def test_entropy_uses_shared_wildcard_evidence_and_expiry_semantics():
    token = "aB3xK9mP2vL7qW8nR4tY6uI1oP0sD5fG7hJ9kL"
    findings = detect_high_entropy_strings(token, "config/token.txt")
    assert len(findings) == 1
    assert findings[0]["evidence_sha256"] == raw_evidence_digest(token)

    wildcard = [{"rule_id": "*", "evidence_contains": token}]
    assert detect_high_entropy_strings(token, "config/token.txt", allowlist=wildcard) == []

    malformed = [{"rule_id": "*", "expires_at": "tomorrow"}]
    assert len(detect_high_entropy_strings(token, "config/token.txt", allowlist=malformed)) == 1


def test_raw_fingerprints_avoid_identical_redaction_collisions():
    assert redact_evidence(AWS_KEY_1) == redact_evidence(AWS_KEY_2)
    payload = {
        "rule_id": "SEC-001",
        "repo": "demo/repo",
        "file_path": "config/prod.env",
        "category": "secret",
        "evidence": redact_evidence(AWS_KEY_1),
    }

    fingerprint_1 = finding_fingerprint_from_raw(payload, AWS_KEY_1)
    fingerprint_2 = finding_fingerprint_from_raw(payload, AWS_KEY_2)
    normalized = finding_fingerprint_from_raw(payload, f"\r\n{AWS_KEY_1}\r\n")

    assert fingerprint_1 != fingerprint_2
    assert fingerprint_1 == normalized
    assert AWS_KEY_1 not in fingerprint_1


def test_push_protection_combines_regex_and_ml_without_raw_output():
    detector = CombiningDetector()
    protector = PushProtection(detector, [AWS_RULE])
    content = f"AWS={AWS_KEY_1}\nml-secret-value-123"

    findings = protector.scan_content(content, "config/prod.env", "demo/repo")

    assert detector.received_regex is not None
    assert detector.received_regex[0]["rule_id"] == "SEC-001"
    assert {finding["source"] for finding in findings} == {"regex", "ml_detector"}
    regex = next(finding for finding in findings if finding["source"] == "regex")
    assert regex["ml_is_secret"] is False
    serialized = json.dumps(findings)
    assert AWS_KEY_1 not in serialized
    assert "ml-secret-value-123" not in serialized
    assert "raw_match" not in serialized
    assert "raw_evidence" not in serialized


def test_push_protection_applies_raw_evidence_allowlist_to_ml():
    protector = PushProtection(
        CombiningDetector(),
        [AWS_RULE],
        [{"rule_id": "ML-001", "evidence_contains": "ml-secret-value-123"}],
    )

    assert protector.scan_content("ml-secret-value-123", "config/app.py", "demo/repo") == []


def test_push_protection_clean_and_blocked_files_and_content_scan_ids():
    protector = PushProtection(RegexOnlyDetector(), [AWS_RULE])
    clean_files = [{"file_path": "app.py", "content": "print('clean')\n"}]
    blocked_files = [{"file_path": "config.env", "content": f"AWS_KEY={AWS_KEY_1}"}]

    clean = protector.evaluate_push(clean_files, "demo/repo", commit_sha="abc")
    blocked = protector.evaluate_push(blocked_files, "demo/repo", commit_sha="abc")
    changed = protector.evaluate_push(
        [{"file_path": "config.env", "content": f"AWS_KEY={AWS_KEY_2}"}],
        "demo/repo",
        commit_sha="abc",
    )

    assert clean.allowed is True
    assert clean.blocked_findings == []
    assert clean.message == "Push allowed: no secrets detected"
    assert blocked.allowed is False
    assert "1 critical secret" in blocked.message
    assert blocked.blocked_findings[0]["file_path"] == "config.env"
    assert blocked.scan_id != clean.scan_id
    assert blocked.scan_id != changed.scan_id
    assert blocked.scan_id == protector.evaluate_push(
        blocked_files, "demo/repo", commit_sha="abc"
    ).scan_id


def test_push_fingerprints_differ_when_redactions_collide():
    protector = PushProtection(RegexOnlyDetector(), [AWS_RULE])

    first = protector.scan_content(AWS_KEY_1, "config.env", "demo/repo")[0]
    second = protector.scan_content(AWS_KEY_2, "config.env", "demo/repo")[0]

    assert first["evidence_redacted"] == second["evidence_redacted"]
    assert first["finding_fingerprint"] != second["finding_fingerprint"]


def test_nonblocking_findings_have_an_accurate_allow_message():
    medium_rule = {
        "id": "MED-001",
        "name": "Medium test rule",
        "category": "secret",
        "severity": "medium",
        "pattern": r"secret-[a-z]+",
    }
    result = PushProtection(RegexOnlyDetector(), [medium_rule]).evaluate_push(
        [{"file_path": "app.txt", "content": "secret-value"}], "demo/repo"
    )

    assert result.allowed is True
    assert len(result.blocked_findings) == 1
    assert "below the configured blocking severity" in result.message
    assert "no secrets detected" not in result.message


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True)


def _run_hook(repo: Path) -> subprocess.CompletedProcess:
    script = Path(__file__).resolve().parents[2] / "scripts" / "gitshield_pre_commit.py"
    return subprocess.run(
        [sys.executable, str(script)],
        cwd=repo,
        capture_output=True,
        text=True,
        check=False,
    )


def test_local_hook_allows_clean_staged_files(tmp_path):
    _git(tmp_path, "init")
    (tmp_path / "clean.py").write_text("print('clean')\n", encoding="utf-8")
    _git(tmp_path, "add", "clean.py")

    result = _run_hook(tmp_path)

    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout)["blocked"] is False


def test_local_hook_blocks_staged_secret_even_after_worktree_edit(tmp_path):
    _git(tmp_path, "init")
    secret_file = tmp_path / "config.env"
    secret_file.write_text(f"AWS_KEY={AWS_KEY_1}\n", encoding="utf-8")
    _git(tmp_path, "add", "config.env")
    # The working tree is clean-looking, but the staged blob still has the secret.
    secret_file.write_text("AWS_KEY=\n", encoding="utf-8")

    result = _run_hook(tmp_path)

    assert result.returncode == 1, result.stderr
    payload = json.loads(result.stdout)
    assert payload["blocked"] is True
    assert payload["findings"][0]["rule_id"] == "SEC-001"
    assert AWS_KEY_1 not in result.stdout
    assert "raw_match" not in result.stdout


def test_local_hook_fails_closed_for_oversized_staged_file(tmp_path):
    _git(tmp_path, "init")
    (tmp_path / "large.txt").write_text("x" * (512 * 1024 + 1), encoding="utf-8")
    _git(tmp_path, "add", "large.txt")

    result = _run_hook(tmp_path)

    assert result.returncode == 2
    assert "per-file scan limit" in result.stderr
    assert result.stdout == ""


def _git_root(start: Path) -> Path:
    """Return the git repository root that owns ``start``.

    pre-commit always resolves the hook entry relative to the repository
    root (its working directory), so the entry has to be checked against
    that root rather than against the project's own directory.
    """
    result = subprocess.run(
        ["git", "rev-parse", "--show-toplevel"],
        cwd=str(start),
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode == 0 and result.stdout.strip():
        return Path(result.stdout.strip())
    return start


def test_pre_commit_config_is_offline_local_hook():
    project_dir = Path(__file__).resolve().parents[2]
    config_path = project_dir / ".pre-commit-config.yaml"
    config = yaml.safe_load(config_path.read_text(encoding="utf-8"))
    hook = config["repos"][0]["hooks"][0]

    assert config["repos"][0]["repo"] == "local"
    assert hook["language"] == "system"
    assert hook["pass_filenames"] is False

    # The entry is a shell command; extract the script it points at.
    entry = hook["entry"]
    assert entry.startswith("python ")
    script_arg = entry[len("python "):].strip().strip('"').strip("'")
    script = Path(script_arg)
    if not script.is_absolute():
        script = _git_root(project_dir) / script

    assert script.name == "gitshield_pre_commit.py", entry
    assert script.is_file(), "hook script does not resolve from the repo root: %s" % script
    assert script.samefile(project_dir / "scripts" / "gitshield_pre_commit.py"), entry
