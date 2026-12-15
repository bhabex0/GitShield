"""SBOM (CycloneDX) generation and evidence provenance.

Enterprise IRM platforms must answer "what was exposed, where, and what
changed" for auditors. GitShield already hashes every scanned file with
SHA-256; this module turns that into:

* **CycloneDX 1.5 SBOM** for each monitored repository (component inventory
  with file-level hashes), exportable for supply-chain evidence.
* **Evidence provenance manifest** - chain-of-custody record per finding:
  who scanned it, which scan/commit/file hash it came from, and the SHA-256
  of the evidence itself so tampering is detectable.
* **Attestation-style signing hook** - optional HMAC-SHA256 signature over
  the manifest using ``GITSHIELD_EVIDENCE_SIGNING_KEY`` so manifests can be
  verified downstream without a commercial signing service.

Everything is implemented with the Python standard library only.

Performance note: the platform SBOM deliberately avoids joining
``file_snapshots`` and ``findings`` in a single statement.  On large
installations that join produces a cartesian product per repository and
blocks the dashboard, so the two aggregates are computed separately and
merged in Python.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import sqlite3
from datetime import datetime, timezone
from typing import Any


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _sha256_hex(data: str | bytes) -> str:
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def _uuid_from(*parts: str) -> str:
    """Deterministic RFC-4122-shaped identifier derived from the given parts."""
    h = _sha256_hex("|".join(parts))
    return f"urn:uuid:{h[0:8]}-{h[8:12]}-4{h[13:16]}-a{h[17:20]}-{h[20:32]}"


class SBOMGenerator:
    """CycloneDX SBOM + signed evidence provenance manifests."""

    def __init__(self, conn: sqlite3.Connection | None = None, *, tool_name: str = "GitShield",
                 tool_version: str = "0.2.0") -> None:
        self.conn = conn
        self.tool_name = tool_name
        self.tool_version = tool_version
        self.signing_key = os.getenv("GITSHIELD_EVIDENCE_SIGNING_KEY", "")

    # ------------------------------------------------------------------ SBOM

    def repository_sbom(self, repo_full_name: str, limit: int = 5000) -> dict[str, Any]:
        """CycloneDX 1.5 SBOM describing the monitored repository's files."""
        if self.conn is None:
            return {"error": "no_database"}
        repo = self.conn.execute(
            "SELECT id, repo_full_name, html_url, default_branch FROM repositories WHERE repo_full_name=?",
            (repo_full_name,),
        ).fetchone()
        if repo is None:
            return {"error": "repository_not_found"}

        rows = self.conn.execute(
            """
            SELECT fs.file_path, fs.file_hash_sha256, fs.file_size, fs.status,
                   fs.commit_sha, fs.blob_sha, fs.created_at, fs.last_seen_at
            FROM file_snapshots fs
            WHERE fs.repository_id = ?
            ORDER BY fs.created_at DESC, fs.file_path ASC
            LIMIT ?
            """,
            (repo["id"], max(1, min(int(limit), 100000))),
        ).fetchall()

        latest: dict[str, dict[str, Any]] = {}
        for row in rows:
            path = row[0]
            if path in latest:
                continue
            latest[path] = {
                "file_hash_sha256": row[1],
                "file_size": row[2],
                "status": row[3],
                "commit_sha": row[4],
                "blob_sha": row[5],
                "scanned_at": row[6],
                "last_seen_at": row[7],
            }

        components = []
        for path, meta in sorted(latest.items()):
            components.append({
                "type": "file",
                "bom-ref": f"file:{repo_full_name}:{path}",
                "name": path,
                "version": (meta.get("commit_sha") or "")[:12],
                "hashes": [{"alg": "SHA-256", "content": meta.get("file_hash_sha256") or ""}],
                "properties": [
                    {"name": "gitshield:file:status", "value": str(meta.get("status") or "")},
                    {"name": "gitshield:file:size", "value": str(meta.get("file_size") or 0)},
                    {"name": "gitshield:file:blob_sha", "value": str(meta.get("blob_sha") or "")},
                    {"name": "gitshield:file:scanned_at",
                        "value": str(meta.get("scanned_at") or "")},
                ],
            })

        return {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "serialNumber": _uuid_from(repo_full_name, _now()),
            "version": 1,
            "metadata": {
                "timestamp": _now(),
                "tools": [{"vendor": "GitShield", "name": self.tool_name, "version": self.tool_version}],
                "component": {
                    "type": "application",
                    "bom-ref": f"repo:{repo_full_name}",
                    "name": repo_full_name,
                    "url": repo["html_url"] or f"https://github.com/{repo_full_name}",
                },
                "properties": [{"name": "gitshield:source", "value": "public-github-monitoring"}],
            },
            "components": components,
            "component_count": len(components),
        }

    def platform_sbom(self) -> dict[str, Any]:
        """CycloneDX SBOM describing the GitShield platform itself.

        The two aggregates (findings per repository, files per repository)
        are computed in separate statements so a large database never
        produces a multi-million-row cartesian product.
        """
        components: list[dict[str, Any]] = []
        if self.conn is not None:
            try:
                finding_rows = self.conn.execute(
                    """
                    SELECT r.repo_full_name, r.html_url, COUNT(f.id) AS findings
                    FROM findings f
                    JOIN repositories r ON r.id = f.repository_id
                    GROUP BY f.repository_id
                    ORDER BY findings DESC
                    LIMIT 500
                    """
                ).fetchall()
                findings_by_repo = {str(r[0]): int(r[2]) for r in finding_rows}
                urls = {str(r[0]): r[1] for r in finding_rows}

                try:
                    file_rows = self.conn.execute(
                        """
                        SELECT r.repo_full_name, COUNT(DISTINCT fs.file_path) AS files
                        FROM file_snapshots fs
                        JOIN repositories r ON r.id = fs.repository_id
                        GROUP BY fs.repository_id
                        LIMIT 500
                        """
                    ).fetchall()
                    files_by_repo = {str(r[0]): int(r[1]) for r in file_rows}
                except Exception:
                    files_by_repo = {}

                repos = self.conn.execute(
                    "SELECT repo_full_name, html_url FROM repositories ORDER BY id DESC LIMIT 500"
                ).fetchall()
                for repo in repos:
                    name = str(repo[0])
                    components.append({
                        "type": "application",
                        "bom-ref": f"repo:{name}",
                        "name": name,
                        "url": urls.get(name) or repo[1] or f"https://github.com/{name}",
                        "properties": [
                            {"name": "gitshield:scanned_files",
                                "value": str(files_by_repo.get(name, 0))},
                            {"name": "gitshield:findings", "value": str(
                                findings_by_repo.get(name, 0))},
                        ],
                    })
            except Exception:
                components = []

        return {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "serialNumber": _uuid_from("gitshield-platform", _now()),
            "version": 1,
            "metadata": {
                "timestamp": _now(),
                "tools": [{"vendor": "GitShield", "name": self.tool_name, "version": self.tool_version}],
                "component": {
                    "type": "application",
                    "bom-ref": "pkg:gitshield/platform",
                    "name": "GitShield",
                    "version": self.tool_version,
                },
            },
            "components": components,
            "component_count": len(components),
        }

    # ----------------------------------------------------------- provenance

    def evidence_provenance(self, finding_id: int) -> dict[str, Any]:
        """Chain-of-custody manifest for one finding."""
        if self.conn is None:
            return {"error": "no_database"}
        row = self.conn.execute(
            """
            SELECT f.id, f.rule_id, f.rule_name, f.category, f.severity, f.file_path,
                   f.file_url, f.commit_sha, f.file_hash_sha256, f.evidence_redacted,
                   f.finding_fingerprint, f.first_seen_at, f.last_seen_at, f.status,
                   f.verified_live, f.verification_status, f.credential_provider,
                   r.repo_full_name, r.html_url, u.github_username, u.company_user_id
            FROM findings f
            LEFT JOIN repositories r ON r.id = f.repository_id
            LEFT JOIN monitored_users u ON u.id = f.monitored_user_id
            WHERE f.id = ?
            """,
            (finding_id,),
        ).fetchone()
        if not row:
            return {"error": "finding_not_found"}
        evidence = row[9] or ""
        evidence_hash = _sha256_hex(evidence)
        manifest = {
            "manifest_version": "1.0",
            "generated_at": _now(),
            "generator": {"name": self.tool_name, "version": self.tool_version},
            "finding": {
                "id": row[0],
                "rule_id": row[1],
                "rule_name": row[2],
                "category": row[3],
                "severity": row[4],
                "file_path": row[5],
                "file_url": row[6],
                "commit_sha": row[7],
                "file_hash_sha256": row[8],
                "evidence_redacted": evidence,
                "evidence_sha256": evidence_hash,
                "finding_fingerprint": row[10],
                "first_seen_at": row[11],
                "last_seen_at": row[12],
                "status": row[13],
                "verified_live": bool(row[14]) if row[14] is not None else None,
                "verification_status": row[15],
                "credential_provider": row[16],
            },
            "source": {
                "repository": row[17],
                "repository_url": row[18],
                "github_username": row[19],
                "company_user_id": row[20],
                "collection_method": "github-public-api-tree-scan",
            },
            "chain_of_custody": self._custody(finding_id),
        }
        canonical = json.dumps(manifest, sort_keys=True, separators=(",", ":"), default=str)
        manifest["manifest_sha256"] = _sha256_hex(canonical)
        if self.signing_key:
            sig = hmac.new(self.signing_key.encode("utf-8"),
                           canonical.encode("utf-8"), hashlib.sha256).hexdigest()
            manifest["signature"] = {
                "algorithm": "HMAC-SHA256",
                "value": sig,
                "key_id": os.getenv("GITSHIELD_EVIDENCE_SIGNING_KEY_ID", "default"),
            }
        return manifest

    def _custody(self, finding_id: int) -> list[dict[str, Any]]:
        if self.conn is None:
            return []
        rows = self.conn.execute(
            """SELECT event_time, actor, event_type, entity_type, entity_id, details_json
               FROM audit_log WHERE finding_id=? ORDER BY event_time ASC LIMIT 200""",
            (finding_id,),
        ).fetchall()
        return [
            {
                "event_time": r[0],
                "actor": r[1],
                "event_type": r[2],
                "entity_type": r[3],
                "entity_id": r[4],
                "details": json.loads(r[5]) if r[5] else {},
            }
            for r in rows
        ]

    def verify_manifest(self, manifest: dict[str, Any]) -> dict[str, Any]:
        """Recompute the manifest hash and signature to detect tampering."""
        given_hash = manifest.get("manifest_sha256")
        copy = {k: v for k, v in manifest.items() if k not in ("manifest_sha256", "signature")}
        canonical = json.dumps(copy, sort_keys=True, separators=(",", ":"), default=str)
        computed = _sha256_hex(canonical)
        result = {
            "hash_valid": computed == given_hash,
            "computed_sha256": computed,
            "provided_sha256": given_hash,
        }
        sig = manifest.get("signature")
        if sig and self.signing_key:
            expected = hmac.new(self.signing_key.encode("utf-8"),
                                canonical.encode("utf-8"), hashlib.sha256).hexdigest()
            result["signature_valid"] = hmac.compare_digest(expected, sig.get("value", ""))
            result["signature_algorithm"] = sig.get("algorithm")
        return result

    def evidence_package_summary(self) -> dict[str, Any]:
        """Overview of evidence coverage for the platform."""
        if self.conn is None:
            return {}
        row = self.conn.execute(
            """SELECT
                 (SELECT COUNT(*) FROM findings) AS findings,
                 (SELECT COUNT(*) FROM findings WHERE file_hash_sha256 IS NOT NULL AND file_hash_sha256 != '') AS hashed,
                 (SELECT COUNT(*) FROM findings WHERE commit_sha IS NOT NULL AND commit_sha != '') AS with_commit,
                 (SELECT COUNT(*) FROM findings WHERE file_url IS NOT NULL AND file_url != '') AS with_url,
                 (SELECT COUNT(*) FROM audit_log) AS audit_events,
                 (SELECT COUNT(*) FROM file_snapshots) AS snapshots,
                 (SELECT COUNT(*) FROM repositories) AS repositories"""
        ).fetchone()
        total = row[0] or 0
        return {
            "total_findings": total,
            "with_sha256_hash": row[1] or 0,
            "with_commit_sha": row[2] or 0,
            "with_source_url": row[3] or 0,
            "audit_events": row[4] or 0,
            "file_snapshots": row[5] or 0,
            "repositories": row[6] or 0,
            "hash_coverage_pct": round((row[1] or 0) / total * 100, 1) if total else 0.0,
            "signing_enabled": bool(self.signing_key),
            "generated_at": _now(),
        }
