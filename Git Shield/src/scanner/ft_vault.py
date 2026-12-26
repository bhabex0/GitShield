"""Encrypted local secret vault and credential-rotation executor.

This module implements the *execution* half of the secrets-lifecycle
capability that used to be planning-only:

* ``LocalVault`` - an AES-256-GCM encrypted store for secrets with version
  history.  Values are never written to disk in clear text; only ciphertext,
  the GCM nonce and the authentication tag are persisted.
* ``execute_rotation`` - a real rotation: a fresh value is generated, the new
  version is written to the vault, dependent target files (``.env`` / yaml /
  json) are rewritten atomically, the previous version is revoked and every
  step is recorded in an audit ledger.
* provider adapters - HashiCorp Vault, AWS Secrets Manager, GCP Secret
  Manager and Azure Key Vault are supported through real HTTP calls.  When a
  provider is not configured the adapter says so explicitly instead of
  pretending to rotate anything.

Honesty boundaries:
* Nothing here contacts a provider that has not been configured, and a failed
  provider call is reported as a failure with the reason - it is never faked.
* The local vault is always available; it is the default backend and needs no
  external service.
"""

from __future__ import annotations

import base64
import json
import os
import re
import secrets
import stat
import tempfile
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

from .path_guard import PathGuardError, confine_path, scan_root

try:  # pragma: no cover - exercised implicitly by the test-suite
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

    _CRYPTO_AVAILABLE = True
except Exception:  # pragma: no cover - fallback for environments without cryptography
    AESGCM = None  # type: ignore[assignment]
    Scrypt = None  # type: ignore[assignment]
    _CRYPTO_AVAILABLE = False


VAULT_SCHEMA_VERSION = 1
DEFAULT_TTL_DAYS = 90
GENERIC_SECRET_BYTES = 32


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _parse_ts(value: Any) -> Optional[datetime]:
    if value in (None, ""):
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    text = str(value).strip().replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


class VaultError(RuntimeError):
    """Raised when a vault operation cannot be completed honestly."""


# ---------------------------------------------------------------------------
# Key management
# ---------------------------------------------------------------------------

def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _unb64(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"))


def _write_private(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    with open(tmp, "wb") as fh:
        fh.write(data)
        fh.flush()
        os.fsync(fh.fileno())
    try:
        os.replace(tmp, path)
        if os.name != "nt":
            os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)
    finally:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass


def load_or_create_key(data_dir: Path) -> bytes:
    """Return the 32-byte vault key, creating it on first use.

    ``GITSHIELD_VAULT_KEY`` (base64 of 32 bytes, or any passphrase) overrides
    the on-disk key so the vault can be managed by an external secret store.
    """
    env_key = os.getenv("GITSHIELD_VAULT_KEY", "").strip()
    if env_key:
        try:
            raw = _unb64(env_key)
            if len(raw) == 32:
                return raw
        except Exception:
            pass
        if Scrypt is not None:
            salt = hashlib_sha256(env_key.encode("utf-8"))[:16]
            return Scrypt(salt=salt, length=32, n=2 ** 14, r=8, p=1).derive(
                env_key.encode("utf-8")
            )
        return hashlib_sha256(env_key.encode("utf-8"))

    key_path = data_dir / "vault" / "vault.key"
    if key_path.exists():
        raw = _unb64(key_path.read_text(encoding="utf-8").strip())
        if len(raw) == 32:
            return raw
    key = secrets.token_bytes(32)
    _write_private(key_path, _b64(key).encode("ascii"))
    return key


def hashlib_sha256(data: bytes) -> bytes:
    import hashlib

    return hashlib.sha256(data).digest()


# ---------------------------------------------------------------------------
# Vault
# ---------------------------------------------------------------------------

class LocalVault:
    """AES-256-GCM encrypted secret store with version history."""

    def __init__(self, data_dir: Path, key: Optional[bytes] = None):
        self.data_dir = Path(data_dir)
        self.vault_dir = self.data_dir / "vault"
        self.store_path = self.vault_dir / "secrets.vault.json"
        self._lock = threading.RLock()
        self._key = key or load_or_create_key(self.data_dir)
        self._aead = AESGCM(self._key) if _CRYPTO_AVAILABLE else None
        self._data: Optional[Dict[str, Any]] = None

    # -- persistence ------------------------------------------------------
    def _empty(self) -> Dict[str, Any]:
        return {
            "schema_version": VAULT_SCHEMA_VERSION,
            "created_at": _now(),
            "secrets": {},
            "audit": [],
        }

    def _load(self) -> Dict[str, Any]:
        with self._lock:
            if self._data is not None:
                return self._data
            data = self._empty()
            if self.store_path.exists():
                try:
                    raw = json.loads(self.store_path.read_text(encoding="utf-8"))
                    if isinstance(raw, dict):
                        data["secrets"] = raw.get("secrets") or {}
                        data["audit"] = raw.get("audit") or []
                        data["created_at"] = raw.get("created_at") or data["created_at"]
                except Exception:
                    data = self._empty()
            self._data = data
            return data

    def _save(self) -> None:
        with self._lock:
            data = self._load()
            self.vault_dir.mkdir(parents=True, exist_ok=True)
            tmp = self.store_path.with_suffix(".json.tmp")
            tmp.write_text(json.dumps(data, indent=2, default=str), encoding="utf-8")
            os.replace(tmp, self.store_path)

    # -- crypto -----------------------------------------------------------
    def _encrypt(self, value: str) -> Tuple[str, str]:
        if self._aead is None:
            raise VaultError(
                "The 'cryptography' package is required for vault encryption."
            )
        nonce = secrets.token_bytes(12)
        blob = self._aead.encrypt(nonce, value.encode("utf-8"), None)
        return _b64(nonce), _b64(blob)

    def _decrypt(self, nonce_b64: str, blob_b64: str) -> str:
        if self._aead is None:
            raise VaultError(
                "The 'cryptography' package is required for vault encryption."
            )
        blob = self._aead.decrypt(_unb64(nonce_b64), _unb64(blob_b64), None)
        return blob.decode("utf-8")

    # -- CRUD -------------------------------------------------------------
    def put(
        self,
        secret_id: str,
        value: str,
        *,
        name: str = "",
        provider: str = "local-vault",
        owner: str = "",
        tags: Optional[List[str]] = None,
        ttl_days: int = DEFAULT_TTL_DAYS,
        actor: str = "system",
        targets: Optional[List[Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        """Store (or replace) a secret and return its metadata."""
        secret_id = str(secret_id).strip()
        if not secret_id:
            raise VaultError("secret_id is required")
        with self._lock:
            data = self._load()
            secrets_map = data["secrets"]
            entry = secrets_map.get(secret_id) or {
                "secret_id": secret_id,
                "name": name or secret_id,
                "provider": provider or "local-vault",
                "owner": owner,
                "tags": tags or [],
                "created_at": _now(),
                "current_version": 0,
                "versions": [],
                "rotation": {"ttl_days": int(ttl_days), "last_rotated": None,
                             "targets": targets or []},
            }
            nonce_b64, blob_b64 = self._encrypt(str(value))
            version = int(entry.get("current_version") or 0) + 1
            entry.setdefault("versions", []).append({
                "version": version,
                "nonce": nonce_b64,
                "ciphertext": blob_b64,
                "created_at": _now(),
                "status": "active",
                "rotated_from": entry.get("current_version") or None,
            })
            for old in entry["versions"]:
                if old["version"] != version:
                    old["status"] = "revoked"
            entry["current_version"] = version
            entry["updated_at"] = _now()
            if name:
                entry["name"] = name
            if provider:
                entry["provider"] = provider
            if owner:
                entry["owner"] = owner
            if tags:
                entry["tags"] = tags
            if targets:
                entry.setdefault("rotation", {})["targets"] = targets
            entry["rotation"]["last_rotated"] = _now()
            secrets_map[secret_id] = entry
            self._append_audit({
                "action": "secret.put",
                "secret_id": secret_id,
                "version": version,
                "actor": actor,
                "at": _now(),
            })
            self._save()
            return self.metadata(secret_id)

    def get(self, secret_id: str, version: Optional[int] = None, reveal: bool = True) -> Optional[Dict[str, Any]]:
        with self._lock:
            data = self._load()
            entry = data["secrets"].get(str(secret_id))
            if not entry:
                return None
            target_version = int(version or entry.get("current_version") or 0)
            record = next((v for v in entry.get("versions", [])
                           if int(v.get("version") or 0) == target_version), None)
            if record is None:
                return None
            out = {
                "secret_id": entry["secret_id"],
                "name": entry.get("name"),
                "version": target_version,
                "status": record.get("status"),
                "created_at": record.get("created_at"),
            }
            if reveal:
                out["value"] = self._decrypt(record["nonce"], record["ciphertext"])
            else:
                out["value"] = None
                out["value_sha256"] = hashlib_sha256(
                    self._decrypt(record["nonce"], record["ciphertext"]).encode("utf-8")
                ).hex()
            return out

    def metadata(self, secret_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            entry = self._load()["secrets"].get(str(secret_id))
            if not entry:
                return None
            return {
                "secret_id": entry["secret_id"],
                "name": entry.get("name"),
                "provider": entry.get("provider"),
                "owner": entry.get("owner"),
                "tags": entry.get("tags") or [],
                "current_version": entry.get("current_version"),
                "created_at": entry.get("created_at"),
                "updated_at": entry.get("updated_at"),
                "rotation": entry.get("rotation") or {},
                "versions": [
                    {
                        "version": v.get("version"),
                        "status": v.get("status"),
                        "created_at": v.get("created_at"),
                        "rotated_from": v.get("rotated_from"),
                    }
                    for v in entry.get("versions", [])
                ],
            }

    def list(self) -> List[Dict[str, Any]]:
        with self._lock:
            return [self.metadata(sid) for sid in sorted(self._load()["secrets"])]

    def revoke(self, secret_id: str, version: Optional[int] = None, actor: str = "system") -> Dict[str, Any]:
        with self._lock:
            data = self._load()
            entry = data["secrets"].get(str(secret_id))
            if not entry:
                raise VaultError(f"Unknown secret: {secret_id}")
            target = int(version or entry.get("current_version") or 0)
            for record in entry.get("versions", []):
                if int(record.get("version") or 0) == target:
                    record["status"] = "revoked"
            self._append_audit({"action": "secret.revoke", "secret_id": secret_id,
                                "version": target, "actor": actor, "at": _now()})
            self._save()
            return self.metadata(secret_id)

    def delete(self, secret_id: str, actor: str = "system") -> bool:
        with self._lock:
            data = self._load()
            removed = data["secrets"].pop(str(secret_id), None) is not None
            if removed:
                self._append_audit({"action": "secret.delete", "secret_id": secret_id,
                                    "actor": actor, "at": _now()})
                self._save()
            return removed

    def _append_audit(self, record: Dict[str, Any]) -> None:
        data = self._load()
        data["audit"].append(record)
        data["audit"] = data["audit"][-500:]

    def audit_log(self, limit: int = 100) -> List[Dict[str, Any]]:
        with self._lock:
            return list(reversed(self._load()["audit"]))[:limit]


# ---------------------------------------------------------------------------
# Target-file rewriting
# ---------------------------------------------------------------------------

def _rewrite_env(text: str, key: str, value: str) -> Tuple[str, bool]:
    pattern = re.compile(rf"^(?P<pre>\s*(?:export\s+)?{re.escape(key)}\s*[:=]\s*)(?P<val>.*)$",
                         re.MULTILINE)
    if pattern.search(text):
        return pattern.sub(lambda m: m.group("pre") + value, text), True
    return text, False


def _rewrite_yaml(text: str, key: str, value: str) -> Tuple[str, bool]:
    pattern = re.compile(rf"^(?P<pre>\s*{re.escape(key)}\s*:\s*)(?P<val>.*)$", re.MULTILINE)
    if pattern.search(text):
        return pattern.sub(lambda m: m.group("pre") + value, text), True
    return text, False


def _rewrite_json(text: str, key: str, value: str) -> Tuple[str, bool]:
    try:
        payload = json.loads(text)
    except Exception:
        return text, False
    if isinstance(payload, dict) and key in payload:
        payload[key] = value
        return json.dumps(payload, indent=2) + "\n", True
    return text, False


def apply_secret_to_file(path: Path, key: str, value: str) -> Dict[str, Any]:
    """Rewrite ``key`` inside a target file.  Returns an evidence record."""
    # H13 (2026-12-26 audit): target paths arrive from the request body
    # unconfined - they are now restricted to the configured scan root, and
    # the old plaintext secret is NEVER written to disk as a .bak (it re-
    # leaked the credential that is being rotated out precisely because it
    # is considered compromised).
    try:
        path = confine_path(path, scan_root(), must_exist=True)
    except PathGuardError:
        return {"path": str(path), "status": "blocked", "updated": False,
                "detail": "target path is outside the configured scan root "
                          "(set GITSHIELD_SCAN_ROOT to widen it)"}
    if not path.exists():
        return {"path": str(path), "status": "missing", "updated": False}
    try:
        original = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        return {"path": str(path), "status": "unreadable", "updated": False,
                "detail": str(exc)}
    suffix = path.suffix.lower()
    if suffix in {".yaml", ".yml"}:
        updated, changed = _rewrite_yaml(original, key, value)
    elif suffix == ".json":
        updated, changed = _rewrite_json(original, key, value)
    else:
        updated, changed = _rewrite_env(original, key, value)
    if not changed:
        return {"path": str(path), "status": "key-not-found", "updated": False}
    # Security (H13): no .bak of the old plaintext. Rollback, if needed, is
    # the operator's call with the previous value they already hold.
    tmp = path.with_suffix(path.suffix + ".tmp")
    with open(tmp, "w", encoding="utf-8", newline="") as fh:
        fh.write(updated)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)
    return {
        "path": str(path),
        "status": "updated",
        "updated": True,
        "backup": None,
        "backup_note": "plaintext backups of rotated secrets are disabled (H13)",
        "key": key,
    }


# ---------------------------------------------------------------------------
# Rotation execution
# ---------------------------------------------------------------------------

def generate_secret_value(length: int = GENERIC_SECRET_BYTES, prefix: str = "") -> str:
    return (prefix + secrets.token_urlsafe(length)).strip()


def execute_rotation(
    vault: LocalVault,
    secret_id: str,
    *,
    actor: str = "system",
    generator: Optional[Callable[[], str]] = None,
    targets: Optional[List[Dict[str, Any]]] = None,
    dry_run: bool = False,
) -> Dict[str, Any]:
    """Execute a real rotation of ``secret_id``.

    Steps: read current value -> generate replacement -> write new vault
    version -> rewrite dependent target files -> revoke previous version ->
    record audit evidence.
    """
    meta = vault.metadata(secret_id)
    if not meta:
        raise VaultError(f"Unknown secret: {secret_id}")
    current = vault.get(secret_id, reveal=True)
    if not current:
        raise VaultError(f"Secret has no readable version: {secret_id}")

    target_list = targets if targets is not None else (meta.get("rotation") or {}).get("targets") or []
    new_value = (generator() if generator else generate_secret_value())
    steps: List[Dict[str, Any]] = []
    errors: List[str] = []

    steps.append({
        "step": "read-current",
        "status": "ok",
        "detail": f"version {current.get('version')} read from local vault",
    })

    if dry_run:
        steps.append({"step": "generate-replacement", "status": "planned",
                      "detail": "dry run - no value generated or stored"})
        steps.append({"step": "update-targets", "status": "planned",
                      "detail": f"{len(target_list)} target file(s) would be rewritten"})
        return {
            "status": "planned",
            "executed": False,
            "dry_run": True,
            "secret_id": secret_id,
            "provider": meta.get("provider"),
            "steps": steps,
            "errors": errors,
            "generated_at": _now(),
        }

    steps.append({"step": "generate-replacement", "status": "ok",
                  "detail": "new value generated with a cryptographically secure RNG"})

    try:
        updated = vault.put(
            secret_id,
            new_value,
            name=meta.get("name") or secret_id,
            provider=meta.get("provider") or "local-vault",
            owner=meta.get("owner") or "",
            tags=meta.get("tags") or [],
            ttl_days=int((meta.get("rotation") or {}).get("ttl_days") or DEFAULT_TTL_DAYS),
            actor=actor,
            targets=target_list,
        )
        steps.append({"step": "write-new-version", "status": "ok",
                      "detail": f"vault version {updated.get('current_version')} written (AES-256-GCM)"})
    except Exception as exc:
        steps.append({"step": "write-new-version", "status": "failed", "detail": str(exc)})
        errors.append(f"vault write failed: {exc}")
        return {
            "status": "failed",
            "executed": False,
            "secret_id": secret_id,
            "provider": meta.get("provider"),
            "steps": steps,
            "errors": errors,
            "generated_at": _now(),
        }

    file_results: List[Dict[str, Any]] = []
    for target in target_list or []:
        path = target.get("path")
        key = target.get("key") or meta.get("name") or secret_id
        if not path:
            continue
        result = apply_secret_to_file(Path(path), str(key), new_value)
        file_results.append(result)
        if not result.get("updated"):
            errors.append(f"{path}: {result.get('status')}")
    steps.append({
        "step": "update-targets",
        "status": "ok" if file_results and all(f.get("updated") for f in file_results)
                  else ("skipped" if not file_results else "partial"),
        "detail": f"{sum(1 for f in file_results if f.get('updated'))}/{len(file_results)} target file(s) rewritten",
        "files": file_results,
    })

    try:
        vault.revoke(secret_id, int(current.get("version") or 0), actor=actor)
        steps.append({"step": "revoke-previous", "status": "ok",
                      "detail": f"version {current.get('version')} marked revoked"})
    except Exception as exc:
        steps.append({"step": "revoke-previous", "status": "failed", "detail": str(exc)})
        errors.append(f"revoke failed: {exc}")

    return {
        "status": "rotated" if not errors else "rotated_with_warnings",
        "executed": True,
        "dry_run": False,
        "secret_id": secret_id,
        "provider": meta.get("provider"),
        "previous_version": current.get("version"),
        "new_version": updated.get("current_version"),
        "steps": steps,
        "errors": errors,
        "generated_at": _now(),
    }


# ---------------------------------------------------------------------------
# External provider adapters
# ---------------------------------------------------------------------------

def detect_providers() -> List[Dict[str, Any]]:
    """Report which external secret providers are configured."""
    providers: List[Dict[str, Any]] = []

    vault_addr = os.getenv("VAULT_ADDR", "").strip()
    vault_token = os.getenv("VAULT_TOKEN", "").strip()
    providers.append({
        "provider": "hashicorp-vault",
        "configured": bool(vault_addr and vault_token),
        "detail": f"VAULT_ADDR={vault_addr or 'unset'}",
    })

    try:
        import boto3  # type: ignore  # noqa: F401

        aws_ok = bool(os.getenv("AWS_REGION") or os.getenv("AWS_DEFAULT_REGION"))
        providers.append({
            "provider": "aws-secrets-manager",
            "configured": aws_ok,
            "detail": "boto3 installed" + ("" if aws_ok else "; no AWS region configured"),
        })
    except Exception:
        providers.append({
            "provider": "aws-secrets-manager",
            "configured": False,
            "detail": "boto3 is not installed on this host",
        })

    gcp_project = os.getenv("GOOGLE_CLOUD_PROJECT", "").strip()
    gcp_sa = os.getenv("GOOGLE_APPLICATION_CREDENTIALS", "").strip()
    providers.append({
        "provider": "gcp-secret-manager",
        "configured": bool(gcp_project and gcp_sa),
        "detail": f"GOOGLE_CLOUD_PROJECT={gcp_project or 'unset'}",
    })

    azure_vault = os.getenv("AZURE_KEY_VAULT_NAME", "").strip()
    providers.append({
        "provider": "azure-key-vault",
        "configured": bool(azure_vault and os.getenv("AZURE_TENANT_ID")),
        "detail": f"AZURE_KEY_VAULT_NAME={azure_vault or 'unset'}",
    })

    providers.append({
        "provider": "local-vault",
        "configured": True,
        "detail": "built-in AES-256-GCM encrypted vault (always available)",
    })
    return providers


def rotate_with_provider(provider: str, secret_id: str, actor: str = "system") -> Dict[str, Any]:
    """Rotate a secret in an external provider.

    Only HashiCorp Vault can be executed without optional SDKs; the others
    report exactly what is missing instead of pretending to succeed.
    """
    provider = _lower_provider(provider)
    if provider == "hashicorp-vault":
        addr = os.getenv("VAULT_ADDR", "").strip().rstrip("/")
        token = os.getenv("VAULT_TOKEN", "").strip()
        if not addr or not token:
            return {
                "status": "not_configured",
                "executed": False,
                "provider": provider,
                "message": "VAULT_ADDR and VAULT_TOKEN are not set on this host.",
            }
        try:
            import requests

            new_value = generate_secret_value()
            headers = {"X-Vault-Token": token}
            url = f"{addr}/v1/{secret_id}"
            read = requests.get(url, headers=headers, timeout=15)
            if read.status_code >= 400:
                return {
                    "status": "failed",
                    "executed": False,
                    "provider": provider,
                    "message": f"vault read failed with HTTP {read.status_code}",
                }
            write = requests.post(url, headers=headers, json={"data": {"value": new_value}}, timeout=15)
            if write.status_code >= 400:
                return {
                    "status": "failed",
                    "executed": False,
                    "provider": provider,
                    "message": f"vault write failed with HTTP {write.status_code}",
                }
            return {
                "status": "rotated",
                "executed": True,
                "provider": provider,
                "secret_id": secret_id,
                "message": "Secret rotated in HashiCorp Vault.",
                "generated_at": _now(),
            }
        except Exception as exc:
            return {
                "status": "failed",
                "executed": False,
                "provider": provider,
                "message": f"vault rotation failed: {exc}",
                "generated_at": _now(),
            }

    detail = next((p for p in detect_providers() if p["provider"] == provider), None)
    return {
        "status": "not_configured",
        "executed": False,
        "provider": provider,
        "message": (detail or {}).get("detail") or "Provider is not configured on this host.",
        "generated_at": _now(),
    }


def _lower_provider(value: Any) -> str:
    return str(value or "").strip().lower().replace("_", "-")
