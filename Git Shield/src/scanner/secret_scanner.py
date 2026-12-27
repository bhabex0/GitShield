"""Integration with external secret scanners: TruffleHog, Gitleaks, Betterleaks.

2026 state of the art (per research):
- TruffleHog: 800+ detectors, credential verification against live APIs, AGPL-3.0
- Gitleaks: feature-complete, 150+ secret types, composite rules, SARIF output, MIT
- Betterleaks: Gitleaks successor, BPE detection, CEL validation, MIT
- Kingfisher: Rust, validation + revocation, Apache-2.0, SARIF

This module wraps these tools as subprocesses and normalizes their JSON/SARIF output
into our internal finding format.
"""
import json
import os
import shutil
import subprocess
from dataclasses import dataclass, field
from typing import Any


@dataclass
class ExternalFinding:
    tool: str
    detector_id: str
    detector_name: str
    category: str
    severity: str
    file_path: str
    line: int | None
    commit_sha: str | None
    repo: str
    evidence_redacted: str
    raw: dict[str, Any] = field(default_factory=dict)
    verified: bool = False


def _redact(value: str, max_len: int = 120) -> str:
    clean = " ".join(str(value).strip().split())
    if len(clean) <= 8:
        return "***REDACTED***"
    if len(clean) > max_len:
        clean = clean[:max_len] + "..."
    return clean[:4] + "****" + clean[-4:]


def _which(tool: str) -> str | None:
    return shutil.which(tool)


def run_trufflehog(
    repo_path: str | None = None,
    github_repo: str | None = None,
    github_token: str | None = None,
    verified_only: bool = False,
    extra_args: list[str] | None = None,
) -> list[ExternalFinding]:
    """Run TruffleHog and return normalized findings.

    Requires trufflehog binary on PATH. Uses --json for parseable output.
    """
    trufflehog = _which("trufflehog")
    if not trufflehog:
        return []

    cmd = [trufflehog, "json"]
    if verified_only:
        cmd.append("--results=verified")
    if extra_args:
        cmd.extend(extra_args)

    if repo_path:
        # H21 (2026-12-26 audit): this branch appended the path to cmd but
        # never ran it - `proc` was unbound and every local scan died with
        # NameError further down (the module was orphaned, but it is a loaded
        # gun for the next caller).
        cmd.append(repo_path)
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    elif github_repo:
        env = os.environ.copy()
        if github_token:
            env["GITHUB_TOKEN"] = github_token
        cmd.extend(["--github", github_repo])
        proc = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=300)
    else:
        return []

    findings: list[ExternalFinding] = []
    if proc.returncode not in (0, 1):  # 1 = findings found
        return findings

    for line in proc.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            data = json.loads(line)
        except json.JSONDecodeError:
            continue
        source_metadata = data.get("SourceMetadata", {}).get("Data", {}).get("Git", {})
        findings.append(
            ExternalFinding(
                tool="trufflehog",
                detector_id=str(data.get("DetectorType", "unknown")),
                detector_name=str(data.get("DetectorName", "unknown")),
                category="secret",
                severity="high",
                file_path=str(source_metadata.get("file", "unknown")),
                line=int(source_metadata.get("line", 0)) or None,
                commit_sha=str(source_metadata.get("commit", "")) or None,
                repo=str(source_metadata.get("repository", github_repo or repo_path or "")),
                evidence_redacted=_redact(str(data.get("Raw", ""))),
                raw=data,
                verified=bool(data.get("Verified", False)),
            )
        )
    return findings


def run_gitleaks(
    source: str,
    config: str | None = None,
    sarif_output: str | None = None,
    extra_args: list[str] | None = None,
) -> list[ExternalFinding]:
    """Run Gitleaks and return normalized findings.

    Requires gitleaks binary on PATH. Output format: JSON.
    """
    gitleaks = _which("gitleaks")
    if not gitleaks:
        return []

    cmd = [gitleaks, "detect", "--source", source,
           "--report-format", "json", "--no-banner", "--no-color"]
    if config:
        cmd.extend(["--config", config])
    if extra_args:
        cmd.extend(extra_args)

    # Gitleaks exits 1 when findings are found, 0 when clean, other on error
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    if proc.returncode not in (0, 1):
        return []

    findings: list[ExternalFinding] = []
    try:
        data = json.loads(proc.stdout) if proc.stdout.strip() else []
    except json.JSONDecodeError:
        return findings

    if not isinstance(data, list):
        data = []

    for item in data:
        findings.append(
            ExternalFinding(
                tool="gitleaks",
                detector_id=str(item.get("RuleID", "unknown")),
                detector_name=str(item.get("RuleID", "unknown")),
                category="secret",
                severity="high",
                file_path=str(item.get("File", "unknown")),
                line=int(item.get("StartLine", 0)) or None,
                commit_sha=str(item.get("Commit", "")) or None,
                repo=source,
                evidence_redacted=_redact(str(item.get("Secret", ""))),
                raw=item,
                verified=False,
            )
        )
    return findings


def run_betterleaks(
    source: str,
    validate: bool = False,
    extra_args: list[str] | None = None,
) -> list[ExternalFinding]:
    """Run Betterleaks (Gitleaks successor) and return normalized findings."""
    betterleaks = _which("betterleaks")
    if not betterleaks:
        return []

    cmd = [betterleaks, "detect", "--source", source, "--report-format", "json", "--no-banner"]
    if validate:
        cmd.append("--validation")
    if extra_args:
        cmd.extend(extra_args)

    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    if proc.returncode not in (0, 1):
        return []

    findings: list[ExternalFinding] = []
    try:
        data = json.loads(proc.stdout) if proc.stdout.strip() else []
    except json.JSONDecodeError:
        return findings

    if not isinstance(data, list):
        data = []

    for item in data:
        findings.append(
            ExternalFinding(
                tool="betterleaks",
                detector_id=str(item.get("RuleID", "unknown")),
                detector_name=str(item.get("RuleID", "unknown")),
                category="secret",
                severity="high",
                file_path=str(item.get("File", "unknown")),
                line=int(item.get("StartLine", 0)) or None,
                commit_sha=str(item.get("Commit", "")) or None,
                repo=source,
                evidence_redacted=_redact(str(item.get("Secret", ""))),
                raw=item,
                verified=bool(item.get("Validated", False)),
            )
        )
    return findings


def run_all_available_scanners(
    source: str,
    github_token: str | None = None,
    verified_only: bool = False,
) -> list[ExternalFinding]:
    """Run whatever external scanners are installed on the system."""
    all_findings: list[ExternalFinding] = []

    # Try TruffleHog first (has credential verification)
    if _which("trufflehog"):
        all_findings.extend(run_trufflehog(
            repo_path=source,
            github_token=github_token,
            verified_only=verified_only,
        ))

    # Try Gitleaks / Betterleaks as secondary
    if _which("betterleaks"):
        all_findings.extend(run_betterleaks(source=source, validate=True))
    elif _which("gitleaks"):
        all_findings.extend(run_gitleaks(source=source))

    return all_findings
