"""Persistent, secret-safe governance for non-human identities (NHIs).

The store owns its SQLite tables and can use either a dedicated database path or
an existing :class:`sqlite3.Connection`.  It deliberately does not depend on the
scanner's main schema.  Raw secrets are accepted only as transient constructor
inputs for hashing; they are never written to SQLite or returned by this module.

A finding should supply ``evidence_sha256`` (preferred for persisted scanner
findings), ``secret_identifier_hash``/``secret_hash_sha256``, or an in-memory
``raw_secret``/``raw_match``.  ``evidence_redacted`` is *not* a secret identifier
and is never hashed as one.  Records without a safe digest remain in the
inventory with ``secret_identifier_hash=None`` so missing source data is visible
rather than disguised.
"""
from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping


_UNASSIGNED = "unassigned"
_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_VERIFICATION_STATUSES = {"unverified", "verified", "invalid", "verification_failed"}
_PII_TERMS = (
    "pii", "personal_data", "personal_information", "customer_data",
    "customer_only", "patient_data", "phi", "ssn", "social_security",
    "credit_card", "card_number", "passport", "iban", "phone_number",
    "email_address", "postal_address", "date_of_birth", "full_name",
)
_SECRET_CATEGORIES = {
    "secret", "secrets", "credential", "credentials", "nhi",
    "machine_credential", "machine_identity", "api_key", "token", "key",
}


def datetime_utc_now() -> str:
    """Return a timezone-explicit UTC timestamp suitable for SQLite and JSON."""
    return _to_iso(datetime.now(timezone.utc))


def hash_secret_identifier(value: str | bytes) -> str:
    """Hash a secret for correlation without retaining the secret itself.

    Empty values are rejected because a digest of an empty string is not a useful
    credential identifier.  No normalization is applied: credential bytes are
    significant and callers should hash the same candidate at each scan.
    """
    if isinstance(value, str):
        if not value:
            raise ValueError("A non-empty secret is required")
        raw = value.encode("utf-8")
    elif isinstance(value, bytes):
        if not value:
            raise ValueError("A non-empty secret is required")
        raw = value
    else:
        raise TypeError("Secret must be text or bytes")
    return hashlib.sha256(raw).hexdigest()


def _to_iso(value: str | datetime, *, field: str = "timestamp") -> str:
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, str) and value.strip():
        text = value.strip()
        if text.endswith(("Z", "z")):
            text = text[:-1] + "+00:00"
        try:
            parsed = datetime.fromisoformat(text)
        except ValueError as exc:
            raise ValueError(f"{field} must be an ISO 8601 timestamp") from exc
    else:
        raise ValueError(f"{field} must be an ISO 8601 timestamp")
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    else:
        parsed = parsed.astimezone(timezone.utc)
    return parsed.isoformat().replace("+00:00", "Z")


def _optional_iso(value: Any, *, field: str) -> str | None:
    if value in (None, ""):
        return None
    if not isinstance(value, (str, datetime)):
        raise ValueError(f"{field} must be an ISO 8601 timestamp")
    return _to_iso(value, field=field)


def _normalized_words(value: Any) -> str:
    return re.sub(r"[^a-z0-9]+", "_", str(value or "").lower()).strip("_")


def _valid_digest(value: Any, *, field: str) -> str | None:
    if value in (None, ""):
        return None
    text = str(value).strip()
    if text.lower().startswith("sha256:"):
        text = text[7:]
    if not _SHA256_RE.fullmatch(text):
        # Fail closed: an arbitrary value in a hash field may itself be a secret.
        raise ValueError(f"{field} must be a SHA-256 hexadecimal digest")
    return text.lower()


def finding_key_for(finding: Mapping[str, Any]) -> str:
    """Return the stable public linkage key used for idempotent synchronization.

    Scanner fingerprints are preferred over database IDs.  A deterministic
    source locator is a final fallback for detectors that have neither; callers
    should persist and supply a real fingerprint whenever possible.
    """
    fingerprint = finding.get("finding_fingerprint") or finding.get("fingerprint")
    if fingerprint not in (None, ""):
        return f"fingerprint:{fingerprint}"
    finding_id = finding.get("id", finding.get("finding_id"))
    if finding_id not in (None, ""):
        return f"finding_id:{finding_id}"

    locator = {
        "rule_id": str(finding.get("rule_id") or finding.get("rule_name") or "unknown"),
        "repository": str(
            finding.get("repo_full_name") or finding.get("repository")
            or finding.get("repo") or ""
        ),
        "file_path": str(finding.get("file_path") or ""),
        "commit_sha": str(finding.get("commit_sha") or ""),
    }
    if not locator["file_path"]:
        raise ValueError("Finding requires a fingerprint, ID, or repository file path")
    canonical = json.dumps(locator, sort_keys=True, separators=(",", ":"))
    return "locator:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def classify_credential_type(finding: Mapping[str, Any]) -> str | None:
    """Conservatively classify a finding as a machine credential, or return None.

    PII, PHI and customer-data-only findings are always excluded, even when a
    detector was placed in a broad ``secret`` category.  An explicit
    ``is_nhi=False``/``is_machine_credential=False`` also excludes the finding.
    """
    category = _normalized_words(finding.get("category"))
    rule = _normalized_words(
        f"{finding.get('rule_id', '')}_{finding.get('rule_name', '')}_"
        f"{finding.get('detector_name', '')}_{finding.get('data_type', '')}"
    )
    combined = f"{category}_{rule}"
    if finding.get("is_nhi") is False or finding.get("is_machine_credential") is False:
        return None
    if finding.get("customer_only") is True:
        return None
    if any(term in combined for term in _PII_TERMS):
        return None
    if category in {"pii", "phi", "personal", "customer", "data_exposure", "privacy"}:
        return None

    explicit_nhi = finding.get("is_nhi") is True or finding.get("is_machine_credential") is True
    strong_machine_signal = bool(re.search(
        r"(?:api_?key|access_?key|secret_?key|access_?token|auth_?token|oauth|"
        r"service_?account|private_?key|client_?secret|webhook_?secret|"
        r"signing_?secret|database_?(?:password|credential)|db_?password|"
        r"jwt|bearer_?token|session_?cookie|ssh_?key|github_?pat|aws_?secret)",
        combined,
    ))
    generic_secret = category in _SECRET_CATEGORIES and bool(re.search(
        r"(?:secret|token|password|passwd|credential|private|key|cookie)", combined
    ))
    if not (explicit_nhi or strong_machine_signal or generic_secret):
        return None

    if "session_cookie" in combined:
        return "session_cookie"
    if any(
        term in combined for term in (
            "database_password",
            "database_credential",
            "db_password")):
        return "database_password"
    if any(term in combined for term in ("private_key", "service_account", "ssh_key")):
        return "service_account"
    if any(
        term in combined for term in (
            "oauth",
            "access_token",
            "auth_token",
            "jwt",
            "bearer_token",
            "github_pat")):
        return "oauth_token"
    if "webhook_secret" in combined or "signing_secret" in combined:
        return "signing_secret"
    if "password" in combined or "passwd" in combined:
        return "database_password"
    return "api_key"


def is_machine_credential_finding(finding: Mapping[str, Any]) -> bool:
    """Public predicate used by scan/dashboard integrations before syncing."""
    return classify_credential_type(finding) is not None


class NHIStore:
    """SQLite-backed NHI inventory and lifecycle governance.

    Parameters:
        database: SQLite path, ``:memory:``, or an existing connection.  Paths
            are created as needed; externally owned connections are never closed.
        default_rotation_days: Fallback rotation interval, from 1 to 3650 days.
        rotation_policies: Optional initial per-credential-type intervals.  Use
            :meth:`set_rotation_policy` to persist later policy changes.
    """

    def __init__(
        self,
        database: str | Path | sqlite3.Connection,
        *,
        default_rotation_days: int = 90,
        rotation_policies: Mapping[str, int] | None = None,
    ):
        self.default_rotation_days = self._validate_days(default_rotation_days)
        self._owns_connection = not isinstance(database, sqlite3.Connection)
        self._lock = threading.RLock()
        if isinstance(database, sqlite3.Connection):
            self._conn = database
        else:
            path_text = str(database)
            if path_text.startswith("sqlite:///"):
                path_text = path_text[len("sqlite:///"):]
            if path_text != ":memory:":
                path = Path(path_text).expanduser()
                path.parent.mkdir(parents=True, exist_ok=True)
                path_text = str(path)
            self._conn = sqlite3.connect(path_text, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA foreign_keys = ON")
        self._initialize_schema()
        for credential_type, days in (rotation_policies or {}).items():
            self.set_rotation_policy(credential_type, days)

    def _initialize_schema(self) -> None:
        with self._lock, self._conn:
            self._conn.executescript("""
                CREATE TABLE IF NOT EXISTS nhi_credentials (
                    nhi_id TEXT PRIMARY KEY,
                    finding_key TEXT NOT NULL UNIQUE,
                    finding_id TEXT,
                    finding_fingerprint TEXT,
                    secret_identifier_hash TEXT,
                    credential_name TEXT NOT NULL,
                    credential_type TEXT NOT NULL,
                    category TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    criticality TEXT NOT NULL,
                    owner_service TEXT NOT NULL,
                    owner_team TEXT NOT NULL,
                    repository TEXT,
                    file_path TEXT,
                    rotation_interval_days INTEGER NOT NULL,
                    rotation_due_at TEXT,
                    last_rotated_at TEXT,
                    verified_status TEXT NOT NULL,
                    last_verified_at TEXT,
                    revoked_at TEXT,
                    revocation_reason TEXT,
                    first_seen_at TEXT NOT NULL,
                    last_seen_at TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    CHECK (rotation_interval_days > 0),
                    CHECK (verified_status IN ('unverified', 'verified', 'invalid', 'verification_failed'))
                );
                CREATE INDEX IF NOT EXISTS idx_nhi_owner_service
                    ON nhi_credentials(owner_service);
                CREATE INDEX IF NOT EXISTS idx_nhi_owner_team
                    ON nhi_credentials(owner_team);
                CREATE INDEX IF NOT EXISTS idx_nhi_rotation_due
                    ON nhi_credentials(rotation_due_at);
                CREATE INDEX IF NOT EXISTS idx_nhi_secret_identifier
                    ON nhi_credentials(secret_identifier_hash);
                CREATE TABLE IF NOT EXISTS nhi_rotation_policies (
                    credential_type TEXT PRIMARY KEY,
                    rotation_interval_days INTEGER NOT NULL,
                    updated_at TEXT NOT NULL,
                    CHECK (rotation_interval_days > 0)
                );
            """)

    def close(self) -> None:
        if self._owns_connection:
            self._conn.close()

    def __enter__(self) -> "NHIStore":
        return self

    def __exit__(self, exc_type: Any, exc: Any, traceback: Any) -> None:
        self.close()

    @staticmethod
    def _validate_days(days: Any) -> int:
        if isinstance(days, bool):
            raise ValueError("Rotation interval must be an integer from 1 to 3650 days")
        try:
            value = int(days)
        except (TypeError, ValueError) as exc:
            raise ValueError("Rotation interval must be an integer from 1 to 3650 days") from exc
        if not 1 <= value <= 3650:
            raise ValueError("Rotation interval must be from 1 to 3650 days")
        return value

    @staticmethod
    def _nhi_id(finding_key: str) -> str:
        digest = hashlib.sha256(("gitshield-nhi-v1:" + finding_key).encode("utf-8")).hexdigest()
        return f"nhi-{digest[:24]}"

    @staticmethod
    def _secret_hash(finding: Mapping[str, Any]) -> str | None:
        for key in ("secret_identifier_hash", "secret_hash_sha256", "evidence_sha256"):
            digest = _valid_digest(finding.get(key), field=key)
            if digest:
                return digest
        # Raw values never enter a metadata dictionary or SQL parameter tuple.
        for key in ("raw_secret", "secret_value", "raw_match"):
            value = finding.get(key)
            if value not in (None, ""):
                if not isinstance(value, (str, bytes)):
                    raise TypeError(f"{key} must be text or bytes")
                return hash_secret_identifier(value)
        return None

    @staticmethod
    def _provided_text(finding: Mapping[str, Any], *keys: str) -> str | None:
        for key in keys:
            if key in finding and finding[key] not in (None, ""):
                return str(finding[key]).strip()
        return None

    @staticmethod
    def _verification_from_finding(
        finding: Mapping[str, Any], now: str, existing: sqlite3.Row | None = None,
    ) -> tuple[str | None, str | None]:
        supplied_status = finding.get("verified_status", finding.get("verification_status"))
        status: str | None = None
        if supplied_status not in (None, ""):
            status = str(supplied_status).lower().replace("-", "_").replace(" ", "_")
            status = {"live": "verified", "active": "verified",
                      "not_verified": "unverified"}.get(status, status)
            if status not in _VERIFICATION_STATUSES:
                raise ValueError(f"verified_status must be one of {sorted(_VERIFICATION_STATUSES)}")
        elif "verified" in finding:
            status = "verified" if bool(finding["verified"]) else "unverified"
        elif "is_live" in finding:
            status = "verified" if bool(finding["is_live"]) else "unverified"
        if status is None:
            return None, None

        supplied_at = finding.get("last_verified_at", finding.get(
            "verified_at", finding.get("last_verified")))
        if supplied_at not in (None, ""):
            verified_at = _optional_iso(supplied_at, field="last_verified_at")
        elif status == "verified":
            if existing is not None and existing["verified_status"] == status:
                verified_at = existing["last_verified_at"] or now
            else:
                verified_at = now
        else:
            verified_at = None
        return status, verified_at

    def _policy_days(self, credential_type: str) -> int:
        row = self._conn.execute(
            "SELECT rotation_interval_days FROM nhi_rotation_policies WHERE credential_type=?",
            (credential_type,),
        ).fetchone()
        return int(row[0]) if row else self.default_rotation_days

    def sync_finding(
        self,
        finding: Mapping[str, Any],
        *,
        default_owner_service: str = _UNASSIGNED,
        default_owner_team: str = _UNASSIGNED,
        now: str | datetime | None = None,
    ) -> dict[str, Any] | None:
        """Synchronize one finding, returning its record or None for a non-NHI."""
        result = self.sync_findings(
            [finding], default_owner_service=default_owner_service,
            default_owner_team=default_owner_team, now=now,
        )
        return self.get_credential(result["nhi_ids"][0]) if result["nhi_ids"] else None

    def sync_findings(
        self,
        findings: Iterable[Mapping[str, Any]],
        *,
        default_owner_service: str = _UNASSIGNED,
        default_owner_team: str = _UNASSIGNED,
        now: str | datetime | None = None,
    ) -> dict[str, Any]:
        """Atomically upsert machine-credential findings without resetting governance.

        Re-syncing preserves manual ownership, verification (unless explicitly
        supplied), revocation, rotation timestamps and due dates.  The returned
        counts distinguish created, changed and unchanged records; non-NHI
        findings are counted and never inserted.
        """
        sync_time = _to_iso(now, field="now") if now is not None else datetime_utc_now()
        default_service = str(default_owner_service or _UNASSIGNED).strip() or _UNASSIGNED
        default_team = str(default_owner_team or _UNASSIGNED).strip() or _UNASSIGNED
        counts: dict[str, Any] = {
            "processed": 0, "created": 0, "updated": 0, "unchanged": 0,
            "skipped_non_nhi": 0, "nhi_ids": [],
        }
        with self._lock, self._conn:
            for finding in findings:
                if not isinstance(finding, Mapping):
                    raise TypeError("Each finding must be a mapping")
                counts["processed"] += 1
                credential_type = classify_credential_type(finding)
                if credential_type is None:
                    counts["skipped_non_nhi"] += 1
                    continue

                finding_key = finding_key_for(finding)
                nhi_id = self._nhi_id(finding_key)
                secret_hash = self._secret_hash(finding)
                existing = self._conn.execute(
                    "SELECT * FROM nhi_credentials WHERE finding_key=?", (finding_key,)
                ).fetchone()
                name = str(finding.get("rule_name") or finding.get(
                    "rule_id") or "Machine credential")
                category = str(finding.get("category") or "secret")
                severity = str(finding.get("severity") or "medium").lower()
                criticality = severity if severity in {
                    "low", "medium", "high", "critical"} else "medium"
                repository = self._provided_text(finding, "repo_full_name", "repository", "repo")
                file_path = self._provided_text(finding, "file_path")
                first_seen = _optional_iso(
                    finding.get("first_seen_at"), field="first_seen_at"
                ) or sync_time
                supplied_last_seen = _optional_iso(
                    finding.get("last_seen_at"), field="last_seen_at"
                )

                if existing is None:
                    interval = self._validate_days(
                        finding.get("rotation_policy_days", finding.get(
                            "rotation_interval_days", self._policy_days(credential_type)))
                    )
                    last_rotated = _optional_iso(
                        finding.get(
                            "last_rotated_at",
                            finding.get("last_rotated")),
                        field="last_rotated_at")
                    supplied_due = _optional_iso(
                        finding.get(
                            "rotation_due_at",
                            finding.get("rotation_due")),
                        field="rotation_due_at")
                    due = supplied_due or self._next_due(last_rotated or sync_time, interval)
                    owner_service = self._provided_text(
                        finding, "owner_service", "service_name") or repository or default_service
                    owner_team = self._provided_text(finding, "owner_team", "team") or default_team
                    verified_status, verified_at = self._verification_from_finding(
                        finding, sync_time)
                    self._conn.execute("""
                        INSERT INTO nhi_credentials (
                            nhi_id, finding_key, finding_id, finding_fingerprint,
                            secret_identifier_hash, credential_name, credential_type,
                            category, severity, criticality, owner_service, owner_team,
                            repository, file_path, rotation_interval_days, rotation_due_at,
                            last_rotated_at, verified_status, last_verified_at,
                            revoked_at, revocation_reason, first_seen_at, last_seen_at,
                            created_at, updated_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, ?, ?, ?, ?)
                    """, (
                        nhi_id, finding_key,
                        self._provided_text(finding, "id", "finding_id"),
                        self._provided_text(finding, "finding_fingerprint", "fingerprint"),
                        secret_hash, name, credential_type, category, severity, criticality,
                        owner_service, owner_team, repository, file_path, interval, due,
                        last_rotated, verified_status or "unverified", verified_at,
                        first_seen, supplied_last_seen or sync_time, sync_time, sync_time,
                    ))
                    counts["created"] += 1
                    counts["nhi_ids"].append(nhi_id)
                    continue

                updates: dict[str, Any] = {}
                for column, value in (
                    ("credential_name", name), ("credential_type", credential_type),
                    ("category", category), ("severity", severity),
                    ("criticality", criticality), ("repository", repository),
                    ("file_path", file_path),
                ):
                    if value is not None and existing[column] != value:
                        updates[column] = value
                if secret_hash and existing["secret_identifier_hash"] != secret_hash:
                    updates["secret_identifier_hash"] = secret_hash
                owner_service = self._provided_text(finding, "owner_service", "service_name")
                owner_team = self._provided_text(finding, "owner_team", "team")
                if owner_service is not None and existing["owner_service"] != owner_service:
                    updates["owner_service"] = owner_service
                if owner_team is not None and existing["owner_team"] != owner_team:
                    updates["owner_team"] = owner_team
                verified_status, verified_at = self._verification_from_finding(
                    finding, sync_time, existing)
                if verified_status is not None:
                    if existing["verified_status"] != verified_status:
                        updates["verified_status"] = verified_status
                    if existing["last_verified_at"] != verified_at:
                        updates["last_verified_at"] = verified_at
                if first_seen < existing["first_seen_at"]:
                    updates["first_seen_at"] = first_seen
                last_seen = supplied_last_seen or existing["last_seen_at"]
                if last_seen > existing["last_seen_at"]:
                    updates["last_seen_at"] = last_seen

                if updates:
                    updates["updated_at"] = sync_time
                    assignments = ", ".join(f"{column}=?" for column in updates)
                    self._conn.execute(
                        f"UPDATE nhi_credentials SET {assignments} WHERE nhi_id=?",
                        (*updates.values(), nhi_id),
                    )
                    counts["updated"] += 1
                else:
                    counts["unchanged"] += 1
                counts["nhi_ids"].append(nhi_id)
        return counts

    @staticmethod
    def _next_due(anchor_iso: str, interval_days: int) -> str:
        anchor = _to_iso(anchor_iso)
        parsed = datetime.fromisoformat(anchor.replace("Z", "+00:00"))
        return _to_iso(parsed + timedelta(days=interval_days))

    def get_credential(self, nhi_id: str) -> dict[str, Any] | None:
        row = self._conn.execute(
            "SELECT * FROM nhi_credentials WHERE nhi_id=?", (nhi_id,)
        ).fetchone()
        return self._row_to_dict(row) if row else None

    def get_by_finding(self, finding: Mapping[str, Any] | str) -> dict[str, Any] | None:
        """Resolve an NHI by finding mapping, fingerprint key, or finding key."""
        key = finding_key_for(finding) if isinstance(finding, Mapping) else str(finding)
        row = self._conn.execute(
            "SELECT * FROM nhi_credentials WHERE finding_key=?", (key,)
        ).fetchone()
        if row is None and not isinstance(finding, Mapping):
            row = self._conn.execute(
                "SELECT * FROM nhi_credentials WHERE finding_fingerprint=? OR finding_id=?",
                (key, key),
            ).fetchone()
        return self._row_to_dict(row) if row else None

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        record = dict(row)
        record["verified"] = record["verified_status"] == "verified"
        record["revoked"] = record["revoked_at"] is not None
        # Concise aliases ease migration from the earlier in-memory module.
        record["rotation_due"] = record["rotation_due_at"]
        record["last_rotated"] = record["last_rotated_at"]
        record["secret_hash"] = record["secret_identifier_hash"]
        return record

    def list_credentials(
        self,
        *,
        owner_service: str | None = None,
        owner_team: str | None = None,
        credential_type: str | None = None,
        verified_status: str | None = None,
        revoked: bool | None = None,
        rotation_due_before: str | datetime | None = None,
        limit: int = 1000,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        """List inventory with composable ownership/lifecycle filters."""
        if not 1 <= int(limit) <= 10000 or int(offset) < 0:
            raise ValueError("limit must be 1..10000 and offset must be non-negative")
        clauses: list[str] = []
        parameters: list[Any] = []
        for column, value in (
            ("owner_service", owner_service), ("owner_team", owner_team),
            ("credential_type", credential_type), ("verified_status", verified_status),
        ):
            if value is not None:
                clauses.append(f"{column}=?")
                parameters.append(value)
        if revoked is True:
            clauses.append("revoked_at IS NOT NULL")
        elif revoked is False:
            clauses.append("revoked_at IS NULL")
        if rotation_due_before is not None:
            clauses.append("rotation_due_at IS NOT NULL AND rotation_due_at<=?")
            parameters.append(_to_iso(rotation_due_before, field="rotation_due_before"))
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        rows = self._conn.execute(
            f"SELECT * FROM nhi_credentials{where} ORDER BY created_at, nhi_id LIMIT ? OFFSET ?",
            (*parameters, int(limit), int(offset)),
        ).fetchall()
        return [self._row_to_dict(row) for row in rows]

    def assign_ownership(
        self, nhi_id: str, *, owner_service: str | None = None,
        owner_team: str | None = None,
    ) -> dict[str, Any]:
        if owner_service is None and owner_team is None:
            raise ValueError("Supply owner_service and/or owner_team")
        updates: dict[str, Any] = {}
        if owner_service is not None:
            updates["owner_service"] = str(owner_service).strip() or _UNASSIGNED
        if owner_team is not None:
            updates["owner_team"] = str(owner_team).strip() or _UNASSIGNED
        updates["updated_at"] = datetime_utc_now()
        with self._lock, self._conn:
            self._require_credential(nhi_id)
            self._conn.execute(
                f"UPDATE nhi_credentials SET {', '.join(f'{key}=?' for key in updates)
                                              } WHERE nhi_id=?",
                (*updates.values(), nhi_id),
            )
        return self.get_credential(nhi_id)  # type: ignore[return-value]

    def set_rotation_policy(
        self, credential_type: str, rotation_days: int, *, apply_existing: bool = False,
    ) -> dict[str, Any]:
        """Persist a type-level policy; existing records change only on opt-in."""
        credential_type = str(credential_type).strip()
        if not credential_type:
            raise ValueError("credential_type is required")
        days = self._validate_days(rotation_days)
        now = datetime_utc_now()
        changed = 0
        with self._lock, self._conn:
            self._conn.execute("""
                INSERT INTO nhi_rotation_policies (credential_type, rotation_interval_days, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(credential_type) DO UPDATE SET
                    rotation_interval_days=excluded.rotation_interval_days,
                    updated_at=excluded.updated_at
            """, (credential_type, days, now))
            if apply_existing:
                rows = self._conn.execute(
                    "SELECT nhi_id, last_rotated_at FROM nhi_credentials WHERE credential_type=?",
                    (credential_type,),
                ).fetchall()
                for row in rows:
                    due = self._next_due(row["last_rotated_at"] or now, days)
                    self._conn.execute("""
                        UPDATE nhi_credentials SET rotation_interval_days=?, rotation_due_at=?, updated_at=?
                        WHERE nhi_id=?
                    """, (days, due, now, row["nhi_id"]))
                    changed += 1
        return {"credential_type": credential_type, "rotation_interval_days": days,
                "apply_existing": apply_existing, "credentials_updated": changed, "updated_at": now}

    def set_credential_rotation_policy(
        self, nhi_id: str, rotation_days: int, *, effective_from: str | datetime | None = None,
    ) -> dict[str, Any]:
        days = self._validate_days(rotation_days)
        with self._lock, self._conn:
            record = self._require_credential(nhi_id)
            anchor = _to_iso(
                effective_from,
                field="effective_from") if effective_from is not None else record["last_rotated_at"] or datetime_utc_now()
            due = self._next_due(anchor, days)
            self._conn.execute("""
                UPDATE nhi_credentials SET rotation_interval_days=?, rotation_due_at=?, updated_at=?
                WHERE nhi_id=?
            """, (days, due, datetime_utc_now(), nhi_id))
        return self.get_credential(nhi_id)  # type: ignore[return-value]

    def record_rotation(
        self,
        nhi_id: str,
        *,
        rotated_at: str | datetime | None = None,
        new_secret: str | bytes | None = None,
        secret_identifier_hash: str | None = None,
    ) -> dict[str, Any]:
        """Record a rotation and calculate its next due date from the stored policy.

        A newly supplied identifier must differ from the previous identifier.
        Revocation is intentionally not cleared by rotation; these are separate
        lifecycle assertions.
        """
        rotated = _to_iso(
            rotated_at, field="rotated_at") if rotated_at is not None else datetime_utc_now()
        new_hash = hash_secret_identifier(new_secret) if new_secret is not None else _valid_digest(
            secret_identifier_hash, field="secret_identifier_hash")
        with self._lock, self._conn:
            record = self._require_credential(nhi_id)
            if new_hash and new_hash == record["secret_identifier_hash"]:
                raise ValueError(
                    "Rotated secret identifier must differ from the previous identifier")
            due = self._next_due(rotated, int(record["rotation_interval_days"]))
            updates: dict[str, Any] = {
                "last_rotated_at": rotated, "rotation_due_at": due, "updated_at": rotated,
            }
            if new_hash:
                updates.update({
                    "secret_identifier_hash": new_hash,
                    "verified_status": "unverified", "last_verified_at": None,
                })
            self._conn.execute(
                f"UPDATE nhi_credentials SET {', '.join(f'{key}=?' for key in updates)
                                              } WHERE nhi_id=?",
                (*updates.values(), nhi_id),
            )
        return self.get_credential(nhi_id)  # type: ignore[return-value]

    # Migration-friendly alias for callers familiar with NHIGovernance.mark_rotated.
    mark_rotated = record_rotation

    def set_verification_status(
        self, nhi_id: str, status: str, *, verified_at: str | datetime | None = None,
    ) -> dict[str, Any]:
        normalized = str(status).lower().replace("-", "_").replace(" ", "_")
        normalized = {"live": "verified", "active": "verified",
                      "not_verified": "unverified"}.get(normalized, normalized)
        if normalized not in _VERIFICATION_STATUSES:
            raise ValueError(f"status must be one of {sorted(_VERIFICATION_STATUSES)}")
        timestamp = _to_iso(
            verified_at, field="verified_at") if verified_at is not None else datetime_utc_now()
        with self._lock, self._conn:
            self._require_credential(nhi_id)
            self._conn.execute("""
                UPDATE nhi_credentials SET verified_status=?, last_verified_at=?, updated_at=?
                WHERE nhi_id=?
            """, (normalized, timestamp if normalized == "verified" else None,
                  timestamp, nhi_id))
        return self.get_credential(nhi_id)  # type: ignore[return-value]

    def mark_verified(self, nhi_id: str, verified_at: str
                      | datetime | None = None) -> dict[str, Any]:
        return self.set_verification_status(nhi_id, "verified", verified_at=verified_at)

    def revoke_credential(
        self, nhi_id: str, reason: str, *, revoked_at: str | datetime | None = None,
    ) -> dict[str, Any]:
        """Record revocation once; repeated calls preserve the original attestation."""
        clean_reason = str(reason or "").strip()
        if not clean_reason:
            raise ValueError("A non-empty revocation reason is required")
        if len(clean_reason) > 2000:
            raise ValueError("Revocation reason must not exceed 2000 characters")
        timestamp = _to_iso(
            revoked_at, field="revoked_at") if revoked_at is not None else datetime_utc_now()
        with self._lock, self._conn:
            record = self._require_credential(nhi_id)
            if record["revoked_at"] is None:
                self._conn.execute("""
                    UPDATE nhi_credentials SET revoked_at=?, revocation_reason=?, updated_at=?
                    WHERE nhi_id=?
                """, (timestamp, clean_reason, timestamp, nhi_id))
        return self.get_credential(nhi_id)  # type: ignore[return-value]

    revoke = revoke_credential

    def _require_credential(self, nhi_id: str) -> sqlite3.Row:
        row = self._conn.execute(
            "SELECT * FROM nhi_credentials WHERE nhi_id=?", (nhi_id,)
        ).fetchone()
        if row is None:
            raise KeyError(f"Unknown NHI: {nhi_id}")
        return row

    def get_due_for_rotation(
        self, as_of: str | datetime | None = None, *, include_revoked: bool = False,
    ) -> list[dict[str, Any]]:
        current = _to_iso(as_of, field="as_of") if as_of is not None else datetime_utc_now()
        revoked_clause = "" if include_revoked else " AND revoked_at IS NULL"
        rows = self._conn.execute(
            "SELECT * FROM nhi_credentials WHERE rotation_due_at IS NOT NULL AND rotation_due_at<=?"
            + revoked_clause + " ORDER BY rotation_due_at, nhi_id",
            (current,),
        ).fetchall()
        return [self._row_to_dict(row) for row in rows]

    @staticmethod
    def _summarize(records: list[dict[str, Any]], as_of: str) -> dict[str, Any]:
        active = [record for record in records if not record["revoked"]]
        by_type: dict[str, int] = {}
        by_team: dict[str, int] = {}
        by_service: dict[str, int] = {}
        by_verification: dict[str, int] = {}
        for record in records:
            by_type[record["credential_type"]] = by_type.get(record["credential_type"], 0) + 1
        for record in active:
            team = record["owner_team"]
            service = record["owner_service"]
            status = record["verified_status"]
            by_team[team] = by_team.get(team, 0) + 1
            by_service[service] = by_service.get(service, 0) + 1
            by_verification[status] = by_verification.get(status, 0) + 1
        return {
            "total_credentials": len(records),
            "active_credentials": len(active),
            "revoked_credentials": len(records) - len(active),
            "verified_active": sum(record["verified"] for record in active),
            "due_for_rotation": sum(
                bool(record["rotation_due_at"] and record["rotation_due_at"] <= as_of)
                for record in active
            ),
            "missing_secret_identifier": sum(not record["secret_identifier_hash"] for record in records),
            "unowned_active": sum(
                record["owner_service"].lower() == _UNASSIGNED
                or record["owner_team"].lower() == _UNASSIGNED for record in active
            ),
            "by_type": dict(sorted(by_type.items())),
            "active_by_team": dict(sorted(by_team.items())),
            "active_by_service": dict(sorted(by_service.items())),
            "active_by_verification_status": dict(sorted(by_verification.items())),
        }

    def governance_summary(self, as_of: str | datetime | None = None) -> dict[str, Any]:
        current = _to_iso(as_of, field="as_of") if as_of is not None else datetime_utc_now()
        summary = self._summarize(self.list_credentials(limit=10000), current)
        summary["as_of"] = current
        return summary

    # Compatibility with the earlier in-memory engine's summary method name.
    get_nhi_summary = governance_summary

    def governance_report(
        self,
        *,
        as_of: str | datetime | None = None,
        owner_service: str | None = None,
        owner_team: str | None = None,
    ) -> dict[str, Any]:
        """Create a JSON-serializable operational report with explicit limitations."""
        current = _to_iso(as_of, field="as_of") if as_of is not None else datetime_utc_now()
        records = self.list_credentials(
            owner_service=owner_service, owner_team=owner_team, limit=10000,
        )
        due = [record for record in records if not record["revoked"]
               and record["rotation_due_at"] and record["rotation_due_at"] <= current]
        report_body = {
            "report_type": "nhi_governance",
            "generated_at": current,
            "scope": {"owner_service": owner_service, "owner_team": owner_team},
            "summary": self._summarize(records, current),
            "inventory": records,
            "rotation_due_nhi_ids": [record["nhi_id"] for record in due],
            "revocations": [
                {"nhi_id": record["nhi_id"], "revoked_at": record["revoked_at"],
                 "reason": record["revocation_reason"]}
                for record in records if record["revoked"]
            ],
            "statement": (
                "Operational NHI inventory evidence only. Presence, verification, rotation, "
                "or revocation records do not constitute a compliance certification or prove "
                "that a credential is no longer usable."
            ),
        }
        identity = hashlib.sha256(
            json.dumps(report_body, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()[:20]
        return {"report_id": f"nhi-{identity}", **report_body}

    generate_report = governance_report

    def export_governance_report(self, output_path: str | Path, **report_kwargs: Any) -> str:
        """Write a UTF-8 governance report and return its path."""
        destination = Path(output_path)
        destination.parent.mkdir(parents=True, exist_ok=True)
        report = self.governance_report(**report_kwargs)
        destination.write_text(
            json.dumps(report, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        return str(destination)


__all__ = [
    "NHIStore", "classify_credential_type", "datetime_utc_now",
    "finding_key_for", "hash_secret_identifier", "is_machine_credential_finding",
]
