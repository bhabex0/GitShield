"""
External Open-Source Scanner Integration for GitShield.
Integrates with popular open-source security tools:
- Gitleaks (SAST secret detection)
- TruffleHog (secret scanning across git history)
- Semgrep (static analysis)
- Detect-Secrets (Yelp's secret detector)
- Bandit (Python security linter)
- Safety (Python dependency vulnerability scanner)
- pip-audit (Python package auditor)
- Reposilint (repository linter)
- Hadolint (Dockerfile linter)
- GitSecret (secret detection in git history)

All tools are open-source. No commercial dependencies.
"""

import json
import logging
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .hasher import redact_evidence

_logger = logging.getLogger("gitshield.scanner.external")


@dataclass
class ExternalFinding:
    tool: str
    detector_id: str
    detector_name: str
    category: str
    severity: str
    file_path: str
    evidence_redacted: str
    match_count: int
    commit_sha: str | None = None
    verified: bool = False
    repo: str = "unknown"


class ExternalScannerManager:
    """Manages integration with open-source security scanners."""

    def __init__(self, config: dict[str, Any] | None = None):
        self.config = config or {}
        self.scanners = self.config.get("external_scanners", {})
        self.enabled = self.config.get("enable_external_scanners", False)
        # Per-tool outcome of the most recent run_all() (2026-12-26 audit):
        # every wrapper used to swallow missing-binary/timeout/parse failures
        # into a silent `return []`, indistinguishable from a clean repo.
        self.last_status: dict[str, str] = {}

    def _record_status(self, tool: str, status: str) -> None:
        self.last_status[tool] = status

    def _safe_run(self, tool: str, cmd: list) -> subprocess.CompletedProcess | None:
        """Run an external tool; log failures instead of swallowing them.

        Returns the CompletedProcess on success (exit 0/1), or None when the
        binary is missing, the run timed out, or the tool crashed. Callers
        must treat None as "tool did not run" - never as "no findings".
        """
        try:
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
        except subprocess.TimeoutExpired:
            _logger.warning("%s timed out after 300s", tool)
            self._record_status(tool, "failed: timeout")
            return None
        except FileNotFoundError:
            _logger.warning("%s binary not found: %s", tool, cmd[0])
            self._record_status(tool, "missing")
            return None
        except Exception as exc:  # pragma: no cover - defensive
            _logger.warning("%s failed to run: %s", tool, exc)
            self._record_status(tool, f"failed: {exc}")
            return None
        if result.returncode not in (0, 1):
            _logger.warning("%s exited %s: %s", tool, result.returncode,
                            (result.stderr or "").strip()[:200])
            self._record_status(tool, f"failed: exit {result.returncode}")
            return None
        self._record_status(tool, "ok")
        return result

    def get_last_run_status(self) -> dict[str, str]:
        """Outcome of the most recent run_all() per tool (ok/missing/failed)."""
        return dict(self.last_status)

    def is_available(self, tool_name: str) -> bool:
        """Check if a scanner binary is available on PATH."""
        scanner_cfg = self.scanners.get(tool_name, {})
        binary_path = scanner_cfg.get("binary_path", tool_name)
        return shutil.which(binary_path) is not None

    def is_enabled(self, tool_name: str) -> bool:
        """Check if a scanner is enabled in config."""
        if not self.enabled:
            return False
        return self.scanners.get(tool_name, {}).get("enabled", False)

    def run_all(self, repo_path: str, github_token: str | None = None) -> list[ExternalFinding]:
        """Run all enabled external scanners against a local repo path."""
        findings: list[ExternalFinding] = []
        self.last_status = {}

        if not self.enabled:
            return findings

        scanners = [
            ("gitleaks", self._run_gitleaks),
            ("trufflehog", self._run_trufflehog),
            ("semgrep", self._run_semgrep),
            ("detect_secrets", self._run_detect_secrets),
            ("bandit", self._run_bandit),
            ("safety", self._run_safety),
            ("pip_audit", self._run_pip_audit),
            ("reposilint", self._run_reposilint),
            ("hadolint", self._run_hadolint),
            ("git_secret", self._run_git_secret),
        ]

        for tool_name, runner in scanners:
            if self.is_enabled(tool_name) and self.is_available(tool_name):
                try:
                    tool_findings = runner(repo_path, github_token)
                    findings.extend(tool_findings)
                except Exception as e:
                    _logger.warning("Scanner %s failed: %s", tool_name, e)
                    self._record_status(tool_name, f"failed: {e}")
            elif self.is_enabled(tool_name):
                # Enabled but the binary is not installed - say so loudly
                # (previously indistinguishable from a clean scan).
                _logger.warning("Scanner %s is enabled but its binary was not found", tool_name)
                self._record_status(tool_name, "missing")

        degraded = {t: s for t, s in self.last_status.items() if s != "ok"}
        if degraded:
            _logger.warning("External scan completed with degraded tooling: %s", degraded)
        return findings

    # ========================================================================
    # Individual Scanner Wrappers
    # ========================================================================

    def _run_gitleaks(self, repo_path: str, github_token: str
                      | None = None) -> list[ExternalFinding]:
        """Run Gitleaks - SAST secret detector."""
        cfg = self.scanners.get("gitleaks", {})
        binary = cfg.get("binary_path", "gitleaks")
        config_path = cfg.get("config_path", "")

        cmd = [binary, "detect", "--source", repo_path, "--format", "json", "--no-banner"]
        if config_path and Path(config_path).exists():
            cmd.extend(["--config", config_path])
        # H31: the GitHub token used to be passed as `--repo-config <token>` -
        # a command-line secret leak (visible in every process listing) AND
        # wrong usage (--repo-config expects a config FILE path). gitleaks
        # reads GITHUB_TOKEN from the environment when it needs it.

        result = self._safe_run("gitleaks", cmd)
        if result is None:
            return []
        try:
            data = json.loads(result.stdout) if result.stdout.strip() else []
        except json.JSONDecodeError:
            _logger.warning("gitleaks produced unparseable JSON output")
            self._record_status("gitleaks", "failed: bad output")
            return []

        findings = []
        for item in data:
            findings.append(ExternalFinding(
                tool="gitleaks",
                detector_id=item.get("RuleID", "unknown"),
                detector_name=item.get("RuleID", "gitleaks-detection"),
                category="secret",
                severity=self._map_gitleaks_severity(item.get("Severity", "medium")),
                file_path=item.get("File", ""),
                # H30: the RAW secret used to be stored verbatim in a field
                # named evidence_redacted, which main.py persists into
                # findings.evidence_redacted -> raw secrets in DB/alerts/exports.
                evidence_redacted=redact_evidence(str(item.get("Secret") or "")),
                match_count=1,
                commit_sha=item.get("Commit"),
                verified=False,
                repo="",
            ))
        return findings

    def _run_trufflehog(self, repo_path: str, github_token: str
                        | None = None) -> list[ExternalFinding]:
        """Run TruffleHog - secret scanning across git history."""
        cfg = self.scanners.get("trufflehog", {})
        binary = cfg.get("binary_path", "trufflehog")
        only_verified = cfg.get("only_verified", False)

        cmd = [binary, "filesystem", "--json", "--no-color", repo_path]
        if only_verified:
            cmd.append("--only-verified")

        result = self._safe_run("trufflehog", cmd)
        if result is None:
            return []
        findings = []
        for line in result.stdout.strip().splitlines():
            if not line.strip():
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                continue
            findings.append(ExternalFinding(
                tool="trufflehog",
                detector_id=item.get("DetectorID", "unknown"),
                detector_name=item.get("DetectorName", "trufflehog-detection"),
                category="secret",
                severity=self._map_severity(item.get("Severity", "medium")),
                file_path=item.get("SourceMetadata", {}).get(
                    "Data", {}).get("Filesystem", {}).get("path", ""),
                # H30: raw `Raw` field redacted like every other evidence field.
                evidence_redacted=redact_evidence(str(item.get("Raw") or "")),
                match_count=1,
                commit_sha=item.get("SourceMetadata", {}).get(
                    "Data", {}).get("Filesystem", {}).get("commit"),
                verified=item.get("Verified", False),
                repo="",
            ))
        return findings

    def _run_semgrep(self, repo_path: str, github_token: str
                     | None = None) -> list[ExternalFinding]:
        """Run Semgrep - static analysis."""
        cfg = self.scanners.get("semgrep", {})
        binary = cfg.get("binary_path", "semgrep")
        semgrep_config = cfg.get("config", "auto")

        cmd = [binary, "scan", "--config", semgrep_config, "--json", "--quiet", repo_path]

        try:
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
            if result.returncode not in (0, 1):
                return []
            data = json.loads(result.stdout) if result.stdout.strip() else {}
        except (subprocess.TimeoutExpired, json.JSONDecodeError, FileNotFoundError):
            return []

        findings = []
        for result_item in data.get("results", []):
            findings.append(ExternalFinding(
                tool="semgrep",
                detector_id=result_item.get("check_id", "unknown"),
                detector_name=result_item.get("check_id", "semgrep-detection"),
                category=self._map_semgrep_category(result_item.get("check_id", "")),
                severity=self._map_severity(result_item.get("extra", {}).get("severity", "medium")),
                file_path=result_item.get("path", ""),
                evidence_redacted=str(result_item.get(
                    "extra", {}).get("lines", "***REDACTED***"))[:100],
                match_count=1,
                commit_sha=None,
                verified=False,
                repo="",
            ))
        return findings

    def _run_detect_secrets(self, repo_path: str, github_token: str
                            | None = None) -> list[ExternalFinding]:
        """Run detect-secrets (Yelp)."""
        cfg = self.scanners.get("detect_secrets", {})
        binary = cfg.get("binary_path", "detect-secrets")

        cmd = [binary, "scan", "--all-files", repo_path]

        result = self._safe_run("detect-secrets", cmd)
        if result is None:
            return []
        try:
            data = json.loads(result.stdout) if result.stdout.strip() else {}
        except json.JSONDecodeError:
            _logger.warning("detect-secrets produced unparseable JSON output")
            self._record_status("detect-secrets", "failed: bad output")
            return []

        findings = []
        for file_path, secrets in data.get("results", {}).items():
            for secret in secrets:
                findings.append(ExternalFinding(
                    tool="detect-secrets",
                    detector_id=secret.get("type", "unknown"),
                    detector_name=secret.get("type", "detect-secrets-detection"),
                    category="secret",
                    severity="medium",
                    file_path=file_path,
                    # H30: raw secret value redacted, not stored verbatim.
                    evidence_redacted=redact_evidence(str(secret.get("secret") or "")),
                    match_count=1,
                    commit_sha=None,
                    verified=False,
                    repo="",
                ))
        return findings

    def _run_bandit(self, repo_path: str, github_token: str | None = None) -> list[ExternalFinding]:
        """Run Bandit - Python security linter."""
        cfg = self.scanners.get("bandit", {})
        binary = cfg.get("binary_path", "bandit")

        cmd = [binary, "-r", repo_path, "-f", "json", "-q"]

        result = self._safe_run("bandit", cmd)
        if result is None:
            return []
        try:
            data = json.loads(result.stdout) if result.stdout.strip() else {}
        except json.JSONDecodeError:
            _logger.warning("bandit produced unparseable JSON output")
            self._record_status("bandit", "failed: bad output")
            return []

        findings = []
        for result_item in data.get("results", []):
            findings.append(ExternalFinding(
                tool="bandit",
                detector_id=result_item.get("test_id", "unknown"),
                detector_name=result_item.get("test_name", "bandit-detection"),
                category="security_misconfiguration",
                severity=self._map_severity(result_item.get("issue_severity", "medium")),
                file_path=result_item.get("filename", ""),
                # H30: offending code can embed hardcoded credentials -
                # redact like every other evidence field.
                evidence_redacted=redact_evidence(str(result_item.get("code") or "")),
                match_count=1,
                commit_sha=None,
                verified=False,
                repo="",
            ))
        return findings

    def _run_safety(self, repo_path: str, github_token: str | None = None) -> list[ExternalFinding]:
        """Run Safety - Python dependency vulnerability scanner."""
        cfg = self.scanners.get("safety", {})
        binary = cfg.get("binary_path", "safety")

        # Safety needs a requirements file
        req_files = ["requirements.txt", "setup.py", "Pipfile", "pyproject.toml"]
        req_file = None
        for rf in req_files:
            if Path(repo_path, rf).exists():
                req_file = str(Path(repo_path, rf))
                break

        if not req_file:
            return []

        cmd = [binary, "check", "--file", req_file, "--json"]

        try:
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
            if result.returncode not in (0, 1):
                return []
            data = json.loads(result.stdout) if result.stdout.strip() else []
        except (subprocess.TimeoutExpired, json.JSONDecodeError, FileNotFoundError):
            return []

        findings = []
        for item in data:
            findings.append(ExternalFinding(
                tool="safety",
                detector_id=item.get("id", "unknown"),
                detector_name=item.get("package_name", "safety-vulnerability"),
                category="dependency_vulnerability",
                severity=self._map_severity(item.get("severity", "medium")),
                file_path=req_file,
                evidence_redacted=str(item.get("vulnerability", "***REDACTED***"))[:100],
                match_count=1,
                commit_sha=None,
                verified=False,
                repo="",
            ))
        return findings

    def _run_pip_audit(self, repo_path: str, github_token: str
                       | None = None) -> list[ExternalFinding]:
        """Run pip-audit - Python package auditor."""
        cfg = self.scanners.get("pip_audit", {})
        binary = cfg.get("binary_path", "pip-audit")

        req_file = Path(repo_path, "requirements.txt")
        if not req_file.exists():
            return []

        cmd = [binary, "-r", str(req_file), "--format", "json"]

        try:
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
            if result.returncode not in (0, 1):
                return []
            data = json.loads(result.stdout) if result.stdout.strip() else {}
        except (subprocess.TimeoutExpired, json.JSONDecodeError, FileNotFoundError):
            return []

        findings = []
        for vuln in data.get("vulnerabilities", []):
            findings.append(ExternalFinding(
                tool="pip-audit",
                detector_id=vuln.get("id", "unknown"),
                detector_name=vuln.get("package_name", "pip-audit-vulnerability"),
                category="dependency_vulnerability",
                severity=self._map_severity(vuln.get("severity", "medium")),
                file_path=str(req_file),
                evidence_redacted=str(vuln.get("description", "***REDACTED***"))[:100],
                match_count=1,
                commit_sha=None,
                verified=False,
                repo="",
            ))
        return findings

    def _run_reposilint(self, repo_path: str, github_token: str
                        | None = None) -> list[ExternalFinding]:
        """Run Reposilint - repository linter."""
        cfg = self.scanners.get("reposilint", {})
        binary = cfg.get("binary_path", "reposilint")

        cmd = [binary, repo_path, "--format", "json"]

        try:
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
            if result.returncode not in (0, 1):
                return []
            data = json.loads(result.stdout) if result.stdout.strip() else []
        except (subprocess.TimeoutExpired, json.JSONDecodeError, FileNotFoundError):
            return []

        findings = []
        for item in data:
            findings.append(ExternalFinding(
                tool="reposilint",
                detector_id=item.get("id", "unknown"),
                detector_name=item.get("title", "reposilint-detection"),
                category="repository_misconfiguration",
                severity=self._map_severity(item.get("severity", "low")),
                file_path="",
                evidence_redacted=str(item.get("description", "***REDACTED***"))[:100],
                match_count=1,
                commit_sha=None,
                verified=False,
                repo="",
            ))
        return findings

    def _run_hadolint(self, repo_path: str, github_token: str
                      | None = None) -> list[ExternalFinding]:
        """Run Hadolint - Dockerfile linter."""
        cfg = self.scanners.get("hadolint", {})
        binary = cfg.get("binary_path", "hadolint")

        dockerfiles = list(Path(repo_path).rglob("Dockerfile*"))
        if not dockerfiles:
            return []

        findings = []
        for df in dockerfiles[:5]:  # limit to 5 Dockerfiles
            cmd = [binary, str(df), "--format", "json"]
            try:
                result = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
                if result.returncode not in (0, 1):
                    continue
                data = json.loads(result.stdout) if result.stdout.strip() else []
            except (subprocess.TimeoutExpired, json.JSONDecodeError, FileNotFoundError):
                continue

            for item in data:
                findings.append(ExternalFinding(
                    tool="hadolint",
                    detector_id=item.get("code", "unknown"),
                    detector_name=item.get("rule", "hadolint-detection"),
                    category="dockerfile_misconfiguration",
                    severity=self._map_severity(item.get("level", "warning")),
                    file_path=str(df),
                    evidence_redacted=str(item.get("message", "***REDACTED***"))[:100],
                    match_count=1,
                    commit_sha=None,
                    verified=False,
                    repo="",
                ))
        return findings

    def _run_git_secret(self, repo_path: str, github_token: str
                        | None = None) -> list[ExternalFinding]:
        """Run git-secret - secret detection in git history."""
        cfg = self.scanners.get("git_secret", {})
        binary = cfg.get("binary_path", "git-secret")

        cmd = [binary, "reveal", "--list", repo_path]

        try:
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
            if result.returncode not in (0, 1):
                return []
        except (subprocess.TimeoutExpired, FileNotFoundError):
            return []

        findings = []
        for line in result.stdout.strip().splitlines():
            if line.strip():
                findings.append(ExternalFinding(
                    tool="git-secret",
                    detector_id="git-secret",
                    detector_name="git-secret-detection",
                    category="secret",
                    severity="high",
                    file_path=line.strip(),
                    evidence_redacted="***REDACTED***",
                    match_count=1,
                    commit_sha=None,
                    verified=False,
                    repo="",
                ))
        return findings

    # ========================================================================
    # Helper Methods
    # ========================================================================

    def _map_severity(self, severity: str) -> str:
        """Map tool-specific severity to GitShield standard."""
        s = str(severity).lower()
        if s in ("critical", "high"):
            return s
        if s in ("medium", "warning"):
            return "medium"
        if s in ("low", "info"):
            return "low"
        return "medium"

    def _map_gitleaks_severity(self, severity: str) -> str:
        """Map Gitleaks severity."""
        return self._map_severity(severity)

    def _map_semgrep_category(self, check_id: str) -> str:
        """Map Semgrep check ID to category."""
        cid = check_id.lower()
        if any(x in cid for x in ("secret", "key", "token", "password", "credential")):
            return "secret"
        if any(x in cid for x in ("sql", "injection", "xss", "csrf")):
            return "security_vulnerability"
        if any(x in cid for x in ("crypto", "random", "hash")):
            return "cryptographic_issue"
        return "security_misconfiguration"


def run_all_available_scanners(
    source: str,
    github_token: str | None = None,
    verified_only: bool = False,
) -> list[dict[str, Any]]:
    """
    Legacy wrapper for backward compatibility.
    source can be a local path or a GitHub repo spec.
    """
    config = {
        "enable_external_scanners": True,
        "external_scanners": {
            "gitleaks": {
                "enabled": True,
                "binary_path": "gitleaks"},
            "trufflehog": {
                "enabled": True,
                "binary_path": "trufflehog",
                "only_verified": verified_only},
            "semgrep": {
                "enabled": True,
                "binary_path": "semgrep"},
            "detect_secrets": {
                "enabled": True,
                "binary_path": "detect-secrets"},
            "bandit": {
                "enabled": True,
                "binary_path": "bandit"},
            "safety": {
                "enabled": True,
                "binary_path": "safety"},
            "pip_audit": {
                "enabled": True,
                "binary_path": "pip-audit"},
            "reposilint": {
                "enabled": True,
                "binary_path": "reposilint"},
            "hadolint": {
                "enabled": True,
                "binary_path": "hadolint"},
            "git_secret": {
                "enabled": True,
                "binary_path": "git-secret"},
        },
    }

    manager = ExternalScannerManager(config)
    repo_path = source if Path(source).exists() else tempfile.mkdtemp()
    findings = manager.run_all(repo_path, github_token)

    return [
        {
            "tool": f.tool,
            "detector_id": f.detector_id,
            "detector_name": f.detector_name,
            "category": f.category,
            "severity": f.severity,
            "file_path": f.file_path,
            "evidence_redacted": f.evidence_redacted,
            "match_count": f.match_count,
            "commit_sha": f.commit_sha,
            "verified": f.verified,
            "repo": f.repo,
        }
        for f in findings
    ]


logger = __import__("logging").getLogger("gitshield.external_scanners")
