"""Scan engine - orchestrates scanning with detection, hash tracking."""
from datetime import datetime, timezone

from gitshield.core.detector import DetectionEngine
from gitshield.db.connection import session_scope
from gitshield.db.models import AuditLog, FileSnapshot, Finding, Repository, Scan, User


class ScanEngine:
    """Orchestrates scanning with detection, hash tracking, change detection."""

    def __init__(self, detector=None):
        self.detector = detector or DetectionEngine()

    def scan_user_repos(self, github_username, repos, session):
        """Scan a list of repositories for a user."""
        scan = Scan(scan_uuid=self._generate_scan_uuid(), status="running")
        session.add(scan)
        session.flush()

        totals = {"users": 0, "repos": 0, "files": 0, "findings": 0}

        monitored_user = self._get_or_create_user(session, github_username)

        for repo_info in repos:
            repo_full_name = repo_info.get("full_name", repo_info.get("name", ""))
            repo_html_url = repo_info.get("html_url", "")

            repo = self._get_or_create_repository(
                session, monitored_user.id, repo_info, repo_full_name, repo_html_url
            )

            totals["repos"] += 1

            files = repo_info.get("files", [])
            for file_info in files:
                file_path = file_info.get("path", "")
                content = file_info.get("content", "")
                file_hash = self._hash_content(content)

                snapshot = self._check_file_snapshot(
                    session, repo.id, file_path, file_hash, scan.id
                )
                totals["files"] += 1

                findings = self.detector.detect_all(content, file_path, repo_full_name)
                totals["findings"] += len(findings)

                for finding in findings:
                    self._save_finding(
                        session, scan.id, repo.id, finding, monitored_user.id
                    )

                # Flush after each repo so findings are visible to subsequent scans
                session.flush()

        scan.status = "completed"
        scan.completed_at = datetime.now(timezone.utc)
        scan.total_findings = totals["findings"]

        self._log_event(session, "system", "scan_completed", "scan", str(scan.id),
                       {"scan_uuid": scan.scan_uuid, "totals": totals})

        session.commit()
        return scan.id, totals

    def _get_or_create_user(self, session, github_username):
        username = (github_username or "unknown").strip().lower()
        user = session.query(User).filter(User.github_username == username).first()
        if user is None:
            user = User(
                company_user_id=username,
                github_username=username,
                status="active",
            )
            session.add(user)
            session.flush()
        return user

    def _get_or_create_repository(self, session, user_id, repo_info, repo_full_name, repo_html_url):
        repo = session.query(Repository).filter(
            Repository.monitored_user_id == user_id,
            Repository.repo_full_name == repo_full_name,
        ).first()
        if repo is None:
            repo = Repository(
                monitored_user_id=user_id,
                repo_full_name=repo_full_name,
                html_url=repo_html_url,
                default_branch=repo_info.get("default_branch", "main"),
            )
            session.add(repo)
        else:
            repo.html_url = repo_html_url or repo.html_url
            repo.default_branch = repo_info.get("default_branch", repo.default_branch)
        session.flush()
        return repo

    def _hash_content(self, content):
        import hashlib
        return hashlib.sha256(content.encode()).hexdigest()

    def _generate_scan_uuid(self):
        import hashlib
        return hashlib.sha256(str(datetime.now(timezone.utc)).encode()).hexdigest()[:16]

    def _check_file_snapshot(self, session, repo_id, file_path, file_hash, scan_id):
        existing = session.query(FileSnapshot).filter(
            FileSnapshot.repository_id == repo_id,
            FileSnapshot.file_path == file_path,
        ).order_by(FileSnapshot.last_seen_at.desc()).first()

        status = "new"
        if existing:
            if existing.file_hash_sha256 == file_hash:
                status = "unchanged"
            else:
                status = "modified"

        snapshot = FileSnapshot(
            scan_id=scan_id,
            repository_id=repo_id,
            file_path=file_path,
            file_hash_sha256=file_hash,
            status=status,
        )
        session.add(snapshot)
        session.flush()
        return snapshot

    def _save_finding(self, session, scan_id, repo_id, finding, monitored_user_id=1):
        session.expire_all()
        existing = session.query(Finding).filter(
            Finding.finding_fingerprint == finding.id
        ).first()

        if existing:
            existing.last_seen_at = datetime.now(timezone.utc)
            existing.match_count += 1
            return

        new_finding = Finding(
            finding_fingerprint=finding.id,
            scan_id=scan_id,
            repository_id=repo_id,
            monitored_user_id=monitored_user_id,
            rule_id=finding.rule_id,
            rule_name=finding.rule_name,
            category=finding.category,
            severity=finding.severity,
            file_path=finding.file_path,
            file_url="",
            file_hash_sha256=finding.file_hash_sha256,
            evidence_redacted=finding.evidence_redacted,
            match_count=finding.match_count,
            risk_score=int(finding.confidence_score * 100),
            status="new",
        )
        session.add(new_finding)
        session.flush()

        self._log_event(session, "system", "finding_created", "finding",
                       str(new_finding.id), {"rule_id": finding.rule_id, "severity": finding.severity})

    def _log_event(self, session, actor, event_type, entity_type, entity_id, details):
        import json
        entry = AuditLog(
            actor=actor,
            event_type=event_type,
            entity_type=entity_type,
            entity_id=entity_id,
            details_json=json.dumps(details),
        )
        session.add(entry)