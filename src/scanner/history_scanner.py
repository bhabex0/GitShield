"""Git history scanning for public repositories.

The main GitShield pipeline only scans the **current default-branch tree**.
Real-world leaks usually persist in commit history long after the file was
"fixed", and enterprise platforms (GitGuardian, GitHub Secret Protection,
TruffleHog) scan historical commits.

This module walks public commit history through the GitHub REST API and
scans historical file versions using the existing detection stack
(regex + entropy + advanced detectors).

Safety / scope constraints:
* Only **public** repositories and public commit metadata are used.
* No private repository access, no credential use beyond the configured
  GitHub token used for public API reads.
* Bounded by ``max_commits``/``max_files_per_commit`` so it cannot run away.
"""
from __future__ import annotations

import re
import sqlite3
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable

from .detector import detect_text
from .entropy import detect_high_entropy_strings
from .github_client import GitHubClient
from .hasher import finding_fingerprint, redact_evidence, sha256_text


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


@dataclass
class HistoryFinding:
    rule_id: str
    rule_name: str
    category: str
    severity: str
    evidence_redacted: str
    match_count: int
    repository: str
    file_path: str
    commit_sha: str
    committed_at: str | None
    commit_url: str
    author_login: str | None
    file_hash_sha256: str = ""
    file_url: str = ""
    evidence_sha256: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "category": self.category,
            "severity": self.severity,
            "evidence_redacted": self.evidence_redacted,
            "match_count": self.match_count,
            "repository": self.repository,
            "file_path": self.file_path,
            "commit_sha": self.commit_sha,
            "committed_at": self.committed_at,
            "commit_url": self.commit_url,
            "author_login": self.author_login,
            "file_hash_sha256": self.file_hash_sha256,
            "file_url": self.file_url,
            "evidence_sha256": self.evidence_sha256,
        }


@dataclass
class HistoryScanResult:
    repository: str
    commits_scanned: int = 0
    files_scanned: int = 0
    findings: list[HistoryFinding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    started_at: str = field(default_factory=_now)
    finished_at: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "repository": self.repository,
            "commits_scanned": self.commits_scanned,
            "files_scanned": self.files_scanned,
            "findings_count": len(self.findings),
            "findings": [f.to_dict() for f in self.findings],
            "errors": self.errors[:50],
            "started_at": self.started_at,
            "finished_at": self.finished_at,
        }


class HistoryScanner:
    """Scan public git history for leaked secrets."""

    def __init__(
        self,
        gh: GitHubClient,
        *,
        rules: list[dict[str, Any]] | None = None,
        allowlist: list[dict[str, Any]] | None = None,
        entropy_threshold: float = 3.5,
        enable_entropy: bool = True,
        max_commits: int = 50,
        max_files_per_commit: int = 30,
        max_file_size_kb: int = 512,
        ignore_paths: list[str] | None = None,
        ignore_extensions: list[str] | None = None,
    ) -> None:
        self.gh = gh
        self.rules = rules or []
        self.allowlist = allowlist or []
        self.entropy_threshold = entropy_threshold
        self.enable_entropy = enable_entropy
        self.max_commits = max(1, min(int(max_commits), 1000))
        self.max_files_per_commit = max(1, min(int(max_files_per_commit), 300))
        self.max_bytes = max(1, int(max_file_size_kb)) * 1024
        self.ignore_paths = [p.lower() for p in (ignore_paths or [])]
        self.ignore_extensions = [e.lower() for e in (ignore_extensions or [])]

    def _skip(self, path: str) -> bool:
        lp = path.lower()
        if any(seg in lp for seg in self.ignore_paths):
            return True
        return any(lp.endswith(ext) for ext in self.ignore_extensions)

    def scan_repository(
        self,
        full_name: str,
        *,
        repository_visibility: str = "private",
        approved: bool = False,
        branch: str | None = None,
        until: str | None = None,
        since: str | None = None,
        on_finding: Callable[[HistoryFinding], None] | None = None,
    ) -> HistoryScanResult:
        """Walk commit history for one explicitly approved public repository.

        Callers must derive ``repository_visibility`` and ``approved`` from the
        monitored repository/user records.  Persistence independently validates
        those records so a caller cannot persist outside its approved scope.
        """
        if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", full_name):
            raise ValueError("repository must be an exact 'owner/name' value")
        if str(repository_visibility).lower() != "public" or approved is not True:
            raise PermissionError("History scanning requires an approved public repository")
        result = HistoryScanResult(repository=full_name)
        try:
            commits = self.gh.list_commits(
                full_name,
                branch=branch,
                limit=self.max_commits,
                until=until,
                since=since,
            )
        except Exception as e:
            result.errors.append(f"commit_listing_failed: {e}")
            result.finished_at = _now()
            return result

        for commit in commits:
            sha = commit.get("sha")
            if not sha:
                continue
            result.commits_scanned += 1
            try:
                files = self.gh.get_commit_files(full_name, sha)
            except Exception as e:
                result.errors.append(f"files_failed:{sha[:8]}: {e}")
                continue
            for file_meta in files[: self.max_files_per_commit]:
                path = file_meta.get("filename") or ""
                status = (file_meta.get("status") or "").lower()
                if status == "removed":
                    # Removed files are still historical leaks - scan the patch
                    # content that was deleted, if the API returned it.
                    patch = file_meta.get("patch") or ""
                    if patch and not self._skip(path):
                        for finding in self._scan_text(
                            patch, full_name, path, sha, commit,
                            url=f"https://github.com/{full_name}/commit/{sha}",
                        ):
                            result.findings.append(finding)
                            if on_finding:
                                on_finding(finding)
                    continue
                if not path or self._skip(path):
                    continue
                try:
                    text = self.gh.get_file_at_ref(full_name, path, sha)
                except Exception as e:
                    result.errors.append(f"file_failed:{sha[:8]}:{path}: {e}")
                    continue
                if not text:
                    continue
                if len(text.encode("utf-8", errors="ignore")) > self.max_bytes:
                    continue
                result.files_scanned += 1
                url = f"https://github.com/{full_name}/commit/{sha}"
                for finding in self._scan_text(text, full_name, path, sha, commit, url=url):
                    result.findings.append(finding)
                    if on_finding:
                        on_finding(finding)
        result.finished_at = _now()
        return result

    def _scan_text(
        self,
        text: str,
        full_name: str,
        path: str,
        sha: str,
        commit: dict[str, Any],
        *,
        url: str,
    ) -> list[HistoryFinding]:
        out: list[HistoryFinding] = []
        detections = detect_text(text, path, self.rules, self.allowlist)
        for det in detections:
            out.append(HistoryFinding(
                rule_id=det["rule_id"],
                rule_name=det["rule_name"],
                category=det["category"],
                severity=det["severity"],
                evidence_redacted=det["evidence_redacted"],
                match_count=det["match_count"],
                repository=full_name,
                file_path=path,
                commit_sha=sha,
                committed_at=commit.get("committed_at") or commit.get("authored_at"),
                commit_url=url,
                author_login=commit.get("author_login"),
                file_hash_sha256=sha256_text(text),
                file_url=url,
                evidence_sha256=det["evidence_sha256"],
            ))
        if self.enable_entropy:
            for ef in detect_high_entropy_strings(
                text, path, threshold=self.entropy_threshold, allowlist=self.allowlist
            ):
                out.append(HistoryFinding(
                    rule_id="ENT-001",
                    rule_name=ef["rule_name"],
                    category=ef["category"],
                    severity=ef["severity"],
                    evidence_redacted=ef["evidence_redacted"],
                    match_count=ef["match_count"],
                    repository=full_name,
                    file_path=path,
                    commit_sha=sha,
                    committed_at=commit.get("committed_at") or commit.get("authored_at"),
                    commit_url=url,
                    author_login=commit.get("author_login"),
                    file_hash_sha256=sha256_text(text),
                    file_url=url,
                    evidence_sha256=ef["evidence_sha256"],
                ))
        return out

    # ------------------------------------------------------------ persistence

    def persist(
        self,
        conn: sqlite3.Connection,
        result: HistoryScanResult,
        *,
        scan_id: int,
        monitored_user_id: int,
        repository_id: int,
    ) -> int:
        """Persist history findings within a validated scan and approval scope.

        ``scan_id`` must reference an existing row in ``scans``; callers can
        create one with :func:`src.scanner.db.create_scan`.  Invalid scope and
        individual upsert failures are raised rather than silently dropped.
        """
        from .db import upsert_finding

        for name, value in (
            ("scan_id", scan_id),
            ("monitored_user_id", monitored_user_id),
            ("repository_id", repository_id),
        ):
            if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
                raise ValueError(f"{name} must be a positive integer")

        if conn.execute("SELECT 1 FROM scans WHERE id=?", (scan_id,)).fetchone() is None:
            raise ValueError(f"scan_id {scan_id} does not reference an existing scan")

        scope = conn.execute(
            """SELECT r.repo_full_name, r.visibility, r.monitored_user_id,
                      u.status, u.approved_by, u.approved_at
               FROM repositories r
               JOIN monitored_users u ON u.id=r.monitored_user_id
               WHERE r.id=?""",
            (repository_id,),
        ).fetchone()
        if scope is None:
            raise ValueError(
                f"repository_id {repository_id} does not reference an approved repository")

        repo_name, visibility, repo_user_id, user_status, approved_by, approved_at = scope
        if int(repo_user_id) != monitored_user_id:
            raise ValueError("monitored_user_id does not own the requested repository")
        if str(visibility).lower() != "public":
            raise PermissionError("History findings can only be persisted for public repositories")
        if str(user_status).lower() != "active" or not str(
                approved_by or "").strip() or not str(
                approved_at or "").strip():
            raise PermissionError("History findings require an active, approved monitored user")
        if result.repository != str(repo_name):
            raise ValueError("History result repository does not match repository_id")
        if any(f.repository != result.repository for f in result.findings):
            raise ValueError("Every history finding must belong to the scanned repository")

        stored = 0
        for f in result.findings:
            fp = finding_fingerprint({
                "rule_id": f.rule_id,
                "repo": f.repository,
                "file_path": f.file_path,
                "category": f.category,
                "evidence_sha256": f.evidence_sha256,
            })
            finding = {
                "finding_fingerprint": fp,
                "scan_id": scan_id,
                "repository_id": repository_id,
                "monitored_user_id": monitored_user_id,
                "rule_id": f.rule_id,
                "rule_name": f.rule_name,
                "category": f.category,
                "severity": f.severity,
                "file_path": f.file_path,
                "file_url": f.file_url,
                "commit_sha": f.commit_sha,
                "file_hash_sha256": f.file_hash_sha256,
                "evidence_redacted": f.evidence_redacted,
                "match_count": f.match_count,
            }
            upsert_finding(conn, finding)
            stored += 1
        return stored


def redact(value: str) -> str:
    """Public helper re-export so callers need not import hasher directly."""
    return redact_evidence(value)
