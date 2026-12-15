"""Canonical GitHub webhook processing for the operational FastAPI endpoint.

The handler deliberately requires a secret, an approved repository scope and a
GitHub delivery ID.  Push processing scans added/modified files at the push's
``after`` SHA with bounded regex and entropy detection.  Delivery claiming is
persistent and happens before fetching content or sending notifications.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import re
import sqlite3
import uuid
from datetime import datetime, timezone
from typing import Any
from urllib.parse import quote

from .detector import detect_text
from .entropy import detect_high_entropy_strings
from .hasher import finding_fingerprint, sha256_text

logger = logging.getLogger(__name__)

_ZERO_SHA = re.compile(r"^0{40,64}$")
_VALID_SHA = re.compile(r"^[0-9a-fA-F]{40,64}$")


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def verify_github_signature(
        payload_body: bytes,
        signature_header: str | None,
        secret: str | None) -> bool:
    """Verify GitHub's HMAC-SHA256 signature; an empty secret never passes."""
    if not secret or not signature_header:
        return False
    algorithm, separator, received = signature_header.partition("=")
    if algorithm != "sha256" or not separator or not re.fullmatch(r"[0-9a-fA-F]{64}", received):
        return False
    expected = hmac.new(secret.encode("utf-8"), payload_body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, received.lower())


class WebhookError(RuntimeError):
    """An expected webhook rejection with an HTTP-compatible status code."""

    def __init__(self, status_code: int, detail: str):
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail


class WebhookConfigurationError(WebhookError):
    pass


class GitHubWebhookHandler:
    """Validate, deduplicate, scan and persist a GitHub webhook delivery."""

    def __init__(
        self,
        webhook_secret: str | None = "",
        notifier: Any = None,
        *,
        github_client: Any = None,
        conn: sqlite3.Connection | None = None,
        rules: list[dict[str, Any]] | None = None,
        allowlist: list[dict[str, Any]] | None = None,
        enable_entropy: bool = True,
        entropy_threshold: float = 3.5,
        max_files: int = 25,
        max_file_bytes: int = 256 * 1024,
        max_total_bytes: int = 2 * 1024 * 1024,
    ) -> None:
        self.webhook_secret = webhook_secret or ""
        self.notifier = notifier
        self.github_client = github_client
        self.conn = conn
        self.rules = rules or []
        self.allowlist = allowlist or []
        self.enable_entropy = enable_entropy
        self.entropy_threshold = entropy_threshold
        # Hard upper bounds prevent accidental unbounded environment settings.
        self.max_files = max(1, min(int(max_files), 100))
        self.max_file_bytes = max(1, min(int(max_file_bytes), 2 * 1024 * 1024))
        self.max_total_bytes = max(1, min(int(max_total_bytes), 10 * 1024 * 1024))

    def verify_signature(self, payload_body: bytes, signature_header: str | None = None) -> bool:
        return verify_github_signature(payload_body, signature_header, self.webhook_secret)

    def process_delivery(
        self,
        *,
        event_type: str,
        payload_body: bytes,
        signature_header: str | None,
        delivery_id: str | None,
    ) -> dict[str, Any]:
        """Process one raw delivery or raise :class:`WebhookError`.

        Authentication is intentionally checked before JSON parsing or any DB
        lookups.  Missing endpoint configuration is a 503, not unsigned mode.
        """
        if not self.webhook_secret.strip():
            raise WebhookConfigurationError(
                503, "GitHub webhook is not configured: set GITHUB_WEBHOOK_SECRET"
            )
        if not self.verify_signature(payload_body, signature_header):
            raise WebhookError(401, "Invalid or missing X-Hub-Signature-256 signature")
        if not delivery_id or not delivery_id.strip():
            raise WebhookError(400, "X-GitHub-Delivery header is required")
        if not event_type or not event_type.strip():
            raise WebhookError(400, "X-GitHub-Event header is required")
        if self.conn is None:
            raise WebhookConfigurationError(503, "GitHub webhook persistence is not configured")

        payload = self._decode_payload(payload_body)
        event_type = event_type.strip().lower()
        delivery_id = delivery_id.strip()
        scope = self._verify_scope(payload)
        self._validate_event(event_type, payload)

        if not self._claim_delivery(delivery_id, event_type, scope["repo_full_name"]):
            return {
                "status": "duplicate",
                "delivery_id": delivery_id,
                "event": event_type,
                "repository": scope["repo_full_name"],
                "notified": False,
            }

        try:
            if event_type == "push":
                return self._process_push(payload, scope, delivery_id)
            return self._process_activity(event_type, payload, scope, delivery_id)
        except WebhookError as exc:
            self._mark_failed(delivery_id, exc.detail)
            raise
        except Exception as exc:
            logger.exception("GitHub webhook processing failed for delivery %s", delivery_id)
            self._mark_failed(delivery_id, str(exc))
            raise WebhookError(500, "GitHub webhook processing failed") from exc

    def process_webhook(
        self,
        event_type: str,
        payload: dict[str, Any] | None = None,
        payload_body: bytes | None = None,
        signature_header: str | None = None,
        delivery_id: str | None = None,
        **kwargs: Any,
    ) -> dict[str, Any]:
        """Compatibility entry point; the raw body and delivery ID are mandatory."""
        if payload_body is None and payload is not None:
            payload_body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        return self.process_delivery(
            event_type=event_type,
            payload_body=payload_body or b"",
            signature_header=signature_header,
            delivery_id=delivery_id or kwargs.get("delivery"),
        )

    @staticmethod
    def _decode_payload(raw: bytes) -> dict[str, Any]:
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise WebhookError(400, "Malformed JSON webhook payload") from exc
        if not isinstance(payload, dict):
            raise WebhookError(400, "GitHub webhook payload must be a JSON object")
        return payload

    def _verify_scope(self, payload: dict[str, Any]) -> dict[str, Any]:
        repository = payload.get("repository")
        if not isinstance(repository, dict):
            raise WebhookError(400, "repository object is required")
        full_name = str(repository.get("full_name") or "").strip()
        if not re.fullmatch(r"[^/\s]+/[^/\s]+", full_name):
            raise WebhookError(400, "repository.full_name must be 'owner/name'")
        if repository.get("private") is True:
            raise WebhookError(403, "Private repositories are outside webhook monitoring scope")

        assert self.conn is not None
        row = self.conn.execute(
            """SELECT r.id AS repository_id, r.repo_full_name,
                      u.id AS monitored_user_id, u.github_username
               FROM repositories r
               JOIN monitored_users u ON u.id = r.monitored_user_id
               WHERE lower(r.repo_full_name) = lower(?)
                 AND u.status = 'active'
                 AND trim(COALESCE(u.approved_by, '')) != ''
                 AND trim(COALESCE(u.approved_at, '')) != ''""",
            (full_name,),
        ).fetchone()
        if row is None:
            raise WebhookError(403, "Repository is not in an approved monitored scope")
        owner = full_name.split("/", 1)[0]
        if owner.casefold() != str(row["github_username"]).casefold():
            raise WebhookError(
                403, "Repository owner does not match the approved monitored account")
        return {
            "repository_id": int(row["repository_id"]),
            "monitored_user_id": int(row["monitored_user_id"]),
            "github_username": str(row["github_username"]),
            "repo_full_name": str(row["repo_full_name"]),
        }

    @staticmethod
    def _validate_event(event_type: str, payload: dict[str, Any]) -> None:
        if event_type != "push":
            return
        commits = payload.get("commits", [])
        if not isinstance(commits, list) or any(not isinstance(c, dict) for c in commits):
            raise WebhookError(400, "push.commits must be an array of objects")
        for commit in commits:
            for field in ("added", "modified", "removed"):
                value = commit.get(field, [])
                if not isinstance(value, list) or any(not isinstance(p, str) for p in value):
                    raise WebhookError(400, f"push commit {field} must be an array of paths")
        changed = any(commit.get("added") or commit.get("modified") for commit in commits)
        head_commit = payload.get("head_commit")
        if head_commit is not None and not isinstance(head_commit, dict):
            raise WebhookError(400, "push.head_commit must be an object")
        if isinstance(head_commit, dict):
            for field in ("added", "modified", "removed"):
                value = head_commit.get(field, [])
                if not isinstance(value, list) or any(not isinstance(p, str) for p in value):
                    raise WebhookError(400, f"push head_commit {field} must be an array of paths")
            changed = changed or bool(head_commit.get("added") or head_commit.get("modified"))
        after = str(payload.get("after") or "")
        if changed and (not _VALID_SHA.fullmatch(after) or _ZERO_SHA.fullmatch(after)):
            raise WebhookError(
                400, "A valid non-zero push after SHA is required for content scanning")

    def _claim_delivery(self, delivery_id: str, event_type: str, repository: str) -> bool:
        assert self.conn is not None
        self.conn.execute(
            """CREATE TABLE IF NOT EXISTS webhook_deliveries (
                   delivery_id TEXT PRIMARY KEY,
                   event_type TEXT NOT NULL,
                   repo_full_name TEXT NOT NULL,
                   received_at TEXT NOT NULL,
                   processed_at TEXT,
                   status TEXT NOT NULL,
                   error TEXT,
                   details_json TEXT
               )"""
        )
        try:
            self.conn.execute(
                """INSERT INTO webhook_deliveries
                   (delivery_id, event_type, repo_full_name, received_at, status)
                   VALUES (?, ?, ?, ?, 'received')""",
                (delivery_id, event_type, repository, utc_now_iso()),
            )
            self.conn.commit()
            return True
        except sqlite3.IntegrityError:
            self.conn.rollback()
            return False

    def _mark_failed(self, delivery_id: str, error: str) -> None:
        if self.conn is None:
            return
        try:
            self.conn.execute(
                "UPDATE webhook_deliveries SET status='failed', error=? WHERE delivery_id=?",
                (error[:1000], delivery_id),
            )
            self.conn.commit()
        except sqlite3.Error:
            self.conn.rollback()

    @staticmethod
    def _changed_files(payload: dict[str, Any]) -> list[tuple[str, str]]:
        files: dict[str, str] = {}
        commits = list(payload.get("commits") or [])
        head_commit = payload.get("head_commit")
        if isinstance(head_commit, dict) and head_commit not in commits:
            commits.append(head_commit)
        for commit in commits:
            for status in ("added", "modified"):
                for path in commit.get(status, []) or []:
                    # A path is fetched once at the final after SHA, never at an
                    # attacker-supplied per-commit SHA or branch ref.
                    files.setdefault(path, status)
        return list(files.items())

    @staticmethod
    def _exposure_timestamp(payload: dict[str, Any]) -> str | None:
        head = payload.get("head_commit")
        if isinstance(head, dict) and head.get("timestamp"):
            return str(head["timestamp"])
        for commit in reversed(payload.get("commits") or []):
            if commit.get("timestamp"):
                return str(commit["timestamp"])
        return None

    def _process_push(
        self, payload: dict[str, Any], scope: dict[str, Any], delivery_id: str
    ) -> dict[str, Any]:
        assert self.conn is not None
        detected_at = utc_now_iso()
        exposure_at = self._exposure_timestamp(payload)
        after = str(payload.get("after") or "")
        changed_files = self._changed_files(payload)
        scanned: list[dict[str, Any]] = []
        detections: list[dict[str, Any]] = []
        errors: list[str] = []
        skipped = max(0, len(changed_files) - self.max_files)
        total_bytes = 0

        for path, change_status in changed_files[: self.max_files]:
            if not path or path.startswith(("/", "\\")) or ".." in path.split("/"):
                skipped += 1
                continue
            if self.github_client is None:
                raise WebhookConfigurationError(503, "GitHub content client is not configured")
            try:
                text = self.github_client.get_file_at_ref(
                    scope["repo_full_name"], path, after, max_bytes=self.max_file_bytes
                )
            except TypeError:
                # Supports small test/client adapters implementing the original
                # three-argument API; byte bounds are still enforced below.
                text = self.github_client.get_file_at_ref(scope["repo_full_name"], path, after)
            except Exception as exc:
                errors.append(f"fetch failed for {path}: {str(exc)[:200]}")
                continue
            if text is None:
                skipped += 1
                continue
            encoded = text.encode("utf-8", errors="replace")
            size = len(encoded)
            if size > self.max_file_bytes:
                skipped += 1
                continue
            if total_bytes + size > self.max_total_bytes:
                skipped += 1
                break
            total_bytes += size
            file_hash = sha256_text(text)
            file_url = (
                f"https://github.com/{scope['repo_full_name']}/blob/{after}/{quote(path)}"
            )
            scanned.append({
                "file_path": path,
                "status": "new" if change_status == "added" else "modified",
                "file_hash_sha256": file_hash,
                "file_size": size,
            })
            file_detections = detect_text(text, path, self.rules, self.allowlist)
            if self.enable_entropy:
                file_detections.extend(detect_high_entropy_strings(
                    text,
                    path,
                    threshold=self.entropy_threshold,
                    allowlist=self.allowlist,
                ))
            for detection in file_detections:
                detections.append({
                    **detection,
                    "file_path": path,
                    "file_hash_sha256": file_hash,
                    "file_url": file_url,
                })

        summary = self._persist_push(
            payload=payload,
            scope=scope,
            delivery_id=delivery_id,
            after=after,
            detected_at=detected_at,
            exposure_at=exposure_at,
            scanned=scanned,
            detections=detections,
            skipped=skipped,
            total_bytes=total_bytes,
            errors=errors,
        )
        notification = self._notify_findings(summary.pop("alerts"), delivery_id)
        summary.update(notification)
        summary.update({
            "status": "processed",
            "event": "push",
            "delivery_id": delivery_id,
            "repository": scope["repo_full_name"],
            "after_sha": after,
            "files_requested": len(changed_files),
            "files_scanned": len(scanned),
            "files_skipped": skipped,
            "bytes_scanned": total_bytes,
            "findings_count": len(detections),
            "errors": errors,
            "exposure_at": exposure_at,
            "detected_at": detected_at,
        })
        self._finish_delivery(delivery_id, summary)
        return summary

    def _persist_push(self, **values: Any) -> dict[str, Any]:
        assert self.conn is not None
        conn = self.conn
        payload = values["payload"]
        scope = values["scope"]
        delivery_id = values["delivery_id"]
        detected_at = values["detected_at"]
        exposure_at = values["exposure_at"]
        scan_uuid = f"github-webhook-{uuid.uuid4().hex}"
        alerts: list[dict[str, Any]] = []
        finding_ids: list[int] = []
        try:
            conn.execute("BEGIN")
            cursor = conn.execute(
                """INSERT INTO scans (scan_uuid, started_at, completed_at, status,
                                      total_users, total_repos, total_files, total_findings)
                   VALUES (?, ?, ?, 'completed', 1, 1, ?, ?)""",
                (scan_uuid, detected_at, utc_now_iso(), len(
                    values["scanned"]), len(values["detections"])),
            )
            scan_id = int(cursor.lastrowid)
            for item in values["scanned"]:
                conn.execute(
                    """INSERT INTO file_snapshots
                       (scan_id, repository_id, file_path, commit_sha, blob_sha,
                        file_hash_sha256, file_size, last_seen_at, status)
                       VALUES (?, ?, ?, ?, NULL, ?, ?, ?, ?)""",
                    (
                        scan_id, scope["repository_id"], item["file_path"], values["after"],
                        item["file_hash_sha256"], item["file_size"], detected_at, item["status"],
                    ),
                )
            for detection in values["detections"]:
                fp = finding_fingerprint({
                    "rule_id": detection["rule_id"],
                    "repo": scope["repo_full_name"],
                    "file_path": detection["file_path"],
                    "category": detection["category"],
                    "evidence": detection["evidence_redacted"],
                })
                existing = conn.execute(
                    "SELECT id, status FROM findings WHERE finding_fingerprint=?", (fp,)
                ).fetchone()
                reopened = bool(existing and existing["status"] in ("remediated", "false_positive"))
                if existing:
                    finding_id = int(existing["id"])
                    status = "reopened" if reopened else existing["status"]
                    conn.execute(
                        """UPDATE findings SET scan_id=?, commit_sha=?, file_hash_sha256=?,
                               file_url=?, evidence_redacted=?, match_count=?, status=?,
                               exposure_at=COALESCE(exposure_at, ?),
                               detected_at=COALESCE(detected_at, ?),
                               last_seen_at=?, updated_at=?
                           WHERE id=?""",
                        (
                            scan_id, values["after"], detection["file_hash_sha256"],
                            detection["file_url"], detection["evidence_redacted"],
                            detection.get("match_count", 1), status, exposure_at, detected_at,
                            detected_at, detected_at, finding_id,
                        ),
                    )
                else:
                    cursor = conn.execute(
                        """INSERT INTO findings
                           (finding_fingerprint, scan_id, repository_id, monitored_user_id,
                            rule_id, rule_name, category, severity, file_path, file_url,
                            commit_sha, file_hash_sha256, evidence_redacted, match_count,
                            status, exposure_at, detected_at, first_seen_at, last_seen_at,
                            created_at, updated_at)
                           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'new', ?, ?, ?, ?, ?, ?)""",
                        (fp,
                         scan_id,
                         scope["repository_id"],
                            scope["monitored_user_id"],
                            detection["rule_id"],
                            detection["rule_name"],
                            detection["category"],
                            detection["severity"],
                            detection["file_path"],
                            detection["file_url"],
                            values["after"],
                            detection["file_hash_sha256"],
                            detection["evidence_redacted"],
                            detection.get(
                             "match_count",
                             1),
                            exposure_at,
                            detected_at,
                            detected_at,
                            detected_at,
                            detected_at,
                            detected_at,
                         ),
                    )
                    finding_id = int(cursor.lastrowid)
                finding_ids.append(finding_id)
                if existing is None or reopened:
                    alerts.append({
                        "finding_id": finding_id,
                        "finding_fingerprint": fp,
                        "rule_id": detection["rule_id"],
                        "rule_name": detection["rule_name"],
                        "category": detection["category"],
                        "severity": detection["severity"],
                        "company_user_id": scope["github_username"],
                        "github_user": str(
                            (payload.get("sender") if isinstance(
                                payload.get("sender"), dict) else {}).get("login")
                            or scope["github_username"]
                        ),
                        "repository": scope["repo_full_name"],
                        "file_path": detection["file_path"],
                        "file_url": detection["file_url"],
                        "commit_sha": values["after"],
                        "file_hash_sha256": detection["file_hash_sha256"],
                        "evidence_redacted": detection["evidence_redacted"],
                        "match_count": detection.get("match_count", 1),
                        "recommended_action": "Validate the exposure and rotate/remove the credential.",
                        "event_type": "secret_detection",
                        "source": "github_webhook",
                        "exposure_at": exposure_at,
                        "detected_at": detected_at,
                        "first_seen_at": detected_at,
                        "last_seen_at": detected_at,
                    })
                conn.execute(
                    """INSERT INTO audit_log
                       (event_time, actor, event_type, entity_type, entity_id,
                        scan_id, finding_id, details_json)
                       VALUES (?, 'github-webhook', ?, 'finding', ?, ?, ?, ?)""",
                    (
                        detected_at,
                        "finding_reopened" if reopened else (
                            "finding_updated" if existing else "finding_created"),
                        str(finding_id), scan_id, finding_id,
                        json.dumps({"delivery_id": delivery_id, "rule_id": detection["rule_id"]}),
                    ),
                )
            highest = self._highest_severity([d["severity"] for d in values["detections"]])
            self._insert_activity(
                event_type="push", payload=payload, scope=scope, delivery_id=delivery_id,
                event_time=exposure_at or detected_at, risk_level=highest or "low",
                reasons=(f"{len(values['detections'])} secret finding(s)" if values["detections"]
                         else "changed content scanned; no findings"),
                created_at=detected_at,
            )
            details = {
                "delivery_id": delivery_id,
                "files_scanned": len(values["scanned"]),
                "files_skipped": values["skipped"],
                "bytes_scanned": values["total_bytes"],
                "findings": len(values["detections"]),
                "errors": values["errors"],
            }
            conn.execute(
                """INSERT INTO audit_log
                   (event_time, actor, event_type, entity_type, entity_id, scan_id, details_json)
                   VALUES (?, 'github-webhook', 'github_webhook_scan_completed',
                           'repository', ?, ?, ?)""",
                (utc_now_iso(), scope["repo_full_name"], scan_id, json.dumps(details)),
            )
            conn.execute(
                """UPDATE webhook_deliveries
                   SET status='processed', processed_at=?, details_json=? WHERE delivery_id=?""",
                (utc_now_iso(), json.dumps(details), delivery_id),
            )
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        return {"scan_id": scan_id, "finding_ids": finding_ids, "alerts": alerts}

    def _notify_findings(self, alerts: list[dict[str, Any]], delivery_id: str) -> dict[str, Any]:
        if not alerts:
            return {"notified": False, "notifications_attempted": 0, "notification_results": []}
        if self.notifier is None:
            return {
                "notified": False,
                "notifications_attempted": 0,
                "notification_results": [],
                "notification_error": "Notifier is not configured",
            }
        results: list[dict[str, Any]] = []
        for alert in alerts:
            finding_id = alert["finding_id"]
            payload = {key: value for key, value in alert.items() if key != "finding_id"}
            try:
                sent = self.notifier.send(payload)
                channel_results = sent if isinstance(sent, list) else [sent]
                for result in channel_results:
                    if not isinstance(result, dict):
                        result = {"channel": "unknown", "status": "failed", "error": str(result)}
                    results.append({"finding_id": finding_id, **result})
                    self._insert_alert(finding_id, payload, result)
            except Exception as exc:
                logger.exception("Webhook finding notification failed for %s", delivery_id)
                results.append({"finding_id": finding_id, "channel": "unknown",
                               "status": "failed", "error": str(exc)})
        return {
            "notified": any(result.get("status") == "sent" for result in results),
            "notifications_attempted": len(alerts),
            "notification_results": results,
        }

    def _insert_alert(self, finding_id: int,
                      payload: dict[str, Any], result: dict[str, Any]) -> None:
        if self.conn is None:
            return
        try:
            self.conn.execute(
                """INSERT INTO alerts
                   (finding_id, channel, target, payload_json, status, error, sent_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (
                    finding_id, str(result.get("channel") or "unknown"),
                    str(result.get("target") or ""), json.dumps(payload),
                    str(result.get("status") or "failed"), result.get("error"),
                    utc_now_iso() if result.get("status") == "sent" else None,
                ),
            )
            self.conn.commit()
        except sqlite3.Error:
            self.conn.rollback()
            logger.exception("Could not persist webhook notification result")

    def _process_activity(
        self, event_type: str, payload: dict[str, Any], scope: dict[str, Any], delivery_id: str
    ) -> dict[str, Any]:
        assert self.conn is not None
        now = utc_now_iso()
        risk = "high" if event_type in ("fork", "public") else (
            "medium" if event_type in ("delete", "member") else "low")
        supported = {
            "ping", "delete", "create", "fork", "public", "repository", "member",
            "pull_request", "issues", "watch",
        }
        status = "ignored" if event_type not in supported else "processed"
        if event_type != "ping":
            self._insert_activity(
                event_type=event_type,
                payload=payload,
                scope=scope,
                delivery_id=delivery_id,
                event_time=now,
                risk_level=risk,
                reasons="activity recorded; content findings required for notification",
                created_at=now,
            )
        details = {"event": event_type, "notified": False, "reason": "no content finding"}
        self.conn.execute(
            """INSERT INTO audit_log
               (event_time, actor, event_type, entity_type, entity_id, details_json)
               VALUES (?, 'github-webhook', 'github_webhook_received', 'repository', ?, ?)""",
            (now, scope["repo_full_name"], json.dumps(details)),
        )
        self.conn.execute(
            """UPDATE webhook_deliveries SET status=?, processed_at=?, details_json=?
               WHERE delivery_id=?""",
            (status, now, json.dumps(details), delivery_id),
        )
        self.conn.commit()
        return {
            "status": status, "event": event_type, "delivery_id": delivery_id,
            "repository": scope["repo_full_name"], "risk_level": risk,
            "notified": False, "findings_count": 0,
        }

    def _insert_activity(self, **values: Any) -> None:
        assert self.conn is not None
        event_type = values["event_type"]
        payload = values["payload"]
        scope = values["scope"]
        event_names = {
            "push": "PushEvent", "delete": "DeleteEvent", "create": "CreateEvent",
            "fork": "ForkEvent", "public": "PublicEvent", "repository": "RepositoryEvent",
            "member": "MemberEvent", "pull_request": "PullRequestEvent", "issues": "IssuesEvent",
            "watch": "WatchEvent",
        }
        message = self._activity_message(event_type, payload)
        self.conn.execute(
            """INSERT OR IGNORE INTO monitored_user_activity
               (github_username, event_type, repo_full_name, ref_name, message, event_time,
                public_payload_json, raw_event_id, created_at, risk_level, risk_reasons)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                scope["github_username"], event_names.get(event_type, event_type),
                scope["repo_full_name"], payload.get("ref"), message[:500], values["event_time"],
                json.dumps(payload, ensure_ascii=False)[:20000], values["delivery_id"],
                values["created_at"], values["risk_level"], values["reasons"],
            ),
        )

    @staticmethod
    def _activity_message(event_type: str, payload: dict[str, Any]) -> str:
        if event_type == "push":
            commits = payload.get("commits") or []
            return str((commits[-1].get("message") if commits else "") or "Push content scanned")
        if event_type in ("delete", "create"):
            return f"{
                event_type.title()} {
                payload.get(
                    'ref_type',
                    'item')} {
                payload.get(
                    'ref',
                    '')}".strip()
        if event_type == "fork":
            return f"Forked to {(payload.get('forkee') or {}).get('full_name', 'unknown')}"
        if event_type == "public":
            return "Repository made public"
        if event_type == "repository":
            return f"Repository {payload.get('action', 'updated')}"
        if event_type == "member":
            return f"Member {payload.get('action',
                                         'updated')}: {(payload.get('member') or {}).get('login',
                                                                                         '')}"
        if event_type == "pull_request":
            return f"Pull request {payload.get('action', 'updated')}"
        return f"{event_type} event"

    def _finish_delivery(self, delivery_id: str, summary: dict[str, Any]) -> None:
        if self.conn is None:
            return
        details = {key: value for key, value in summary.items(
        ) if key not in ("notification_results", "finding_ids")}
        self.conn.execute(
            "UPDATE webhook_deliveries SET details_json=? WHERE delivery_id=?",
            (json.dumps(details), delivery_id),
        )
        self.conn.commit()

    @staticmethod
    def _highest_severity(severities: list[str]) -> str | None:
        order = {"low": 1, "medium": 2, "high": 3, "critical": 4}
        return max(severities, key=lambda value: order.get(value, 0), default=None)


def get_webhook_handler(
        webhook_secret: str | None = None,
        notifier: Any = None,
        **kwargs: Any) -> GitHubWebhookHandler:
    """Return a newly configured handler (no cross-request singleton state)."""
    return GitHubWebhookHandler(webhook_secret, notifier, **kwargs)
