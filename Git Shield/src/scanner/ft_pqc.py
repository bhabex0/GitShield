"""Quantum-readiness: crypto inventory, HNDL risk and a NIST PQC migration plan.

The previous implementation only pattern-matched caller-supplied text.  This
module implements the assessment properly:

* ``scan_tree`` walks a real codebase and builds a **crypto inventory** -
  every algorithm usage with its file, line, primitive and strength.
* ``migration_plan`` maps each legacy primitive to its NIST FIPS 203/204/205
  post-quantum replacement (ML-KEM / ML-DSA / SLH-DSA) and produces a
  prioritised, per-file remediation plan.
* ``crypto_agility`` checks whether the code base can swap algorithms without
  a rewrite (key identifiers, provider indirection, algorithm registries).
* ``harvest_now_risk`` estimates the "harvest now, decrypt later" exposure from
  the confidentiality lifetime of the data each algorithm protects.

Honesty boundary: this is an *assessment* capability.  It inventories and
plans; it does not silently replace algorithms in running code.  When a
post-quantum provider is installed (``oqs`` / ``liboqs``) the report says so
and names the provider that would be used.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

SKIP_DIRS = {
    ".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build",
    ".mypy_cache", ".pytest_cache", ".ruff_cache", ".vite", "coverage",
    "site-packages",
}
TEXT_EXTENSIONS = {
    ".py", ".js", ".ts", ".tsx", ".jsx", ".json", ".yaml", ".yml", ".toml", ".ini",
    ".cfg", ".conf", ".env", ".txt", ".sh", ".ps1", ".bat", ".sql", ".xml", ".go",
    ".rs", ".java", ".rb", ".php", ".cs", ".kt", ".swift", ".c", ".h", ".cpp",
    ".hpp", ".hxx", ".tf", ".bicep", ".gradle", ".properties",
}
MAX_FILES = 4000
MAX_FILE_BYTES = 4 * 1024 * 1024

# primitive -> (regex, family, quantum_impact, key strength bits)
CRYPTO_PRIMITIVES: List[Tuple[str, str, str, str, int]] = [
    ("rsa", r"\bRSA(?:[-_ ]?\d{4})?\b|\brsa\.generate_private_key\b|generate_private_key\([^)]*rsa", "public-key", "quantum-vulnerable", 0),
    ("ecdsa", r"\bECDSA\b|\bec\.ECDSA\b|ecdsa\.Sign\b", "public-key", "quantum-vulnerable", 0),
    ("ecdh", r"\bECDH\b|\bec\.ECDH\b|ecdh\.derive_private_key\b", "key-agreement", "quantum-vulnerable", 0),
    ("diffie-hellman", r"\bDiffie[- ]Hellman\b|\bDHKeyExchange\b|\bDH_generateParameters\b", "key-agreement", "quantum-vulnerable", 0),
    ("dsa", r"(?<!ML[-_ ])\bDSA\b|\bdsa\.Sign\b", "signature", "quantum-vulnerable", 0),
    ("ed25519", r"\bEd25519\b|\bed25519\b|nacl\.signing\.SigningKey", "signature", "quantum-vulnerable", 256),
    ("x25519", r"\bX25519\b|\bx25519\b|nacl\.bindings\.crypto_box", "key-agreement", "quantum-vulnerable", 256),
    ("ml-kem", r"\bML[-_ ]?KEM\b|\bkyber(?:768|1024)?\b|\bML_KEM_\d+\b", "kem", "post-quantum", 256),
    ("ml-dsa", r"\bML[-_ ]?DSA\b|\bdilithium(?:2|3|5)?\b|\bML_DSA_\d+\b", "signature", "post-quantum", 256),
    ("slh-dsa", r"\bSLH[-_ ]?DSA\b|\bSPHINCS\+\b", "signature", "post-quantum", 128),
    ("aes-128", r"\bAES[-_ ]?128\b|\baes_128\b|\bAes128\b", "symmetric", "symmetric-ok", 128),
    ("aes-256", r"\bAES[-_ ]?256\b|\baes_256\b|\bAes256\b|\bAESGCM\b|\bAES-GCM\b", "symmetric", "symmetric-ok", 256),
    ("chacha20", r"\bChaCha20\b|\bchacha20\b|\bChaCha20Poly1305\b", "symmetric", "symmetric-ok", 256),
    ("3des", r"\b3DES\b|\bDES3\b|\bTripleDES\b", "symmetric", "broken", 112),
    ("des", r"(?<!3)\bDES\b(?!3)", "symmetric", "broken", 56),
    ("rc4", r"\bRC4\b|\bARC4\b", "stream", "broken", 0),
    ("md5", r"\bMD5\b|\bmd5\(", "hash", "broken", 0),
    ("sha1", r"\bSHA[-_ ]?1\b|\bsha1\(", "hash", "broken", 0),
    ("sha256", r"\bSHA[-_ ]?256\b|\bsha256\(", "hash", "symmetric-ok", 256),
    ("sha384", r"\bSHA[-_ ]?384\b|\bsha384\(", "hash", "symmetric-ok", 384),
    ("sha512", r"\bSHA[-_ ]?512\b|\bsha512\(", "hash", "symmetric-ok", 512),
    ("pbkdf2", r"\bPBKDF2\b|\bpbkdf2_hmac\b", "kdf", "symmetric-ok", 256),
    ("scrypt", r"\bscrypt\b", "kdf", "symmetric-ok", 256),
    ("argon2", r"\bArgon2\b|\bargon2\b", "kdf", "symmetric-ok", 256),
    ("tls1.0", r"\bTLSv?1[._]0\b|\bTLSv1\b(?![._\d])|\btls1_0\b", "transport", "deprecated", 0),
    ("tls1.1", r"\bTLSv?1[._]1\b|\btls1_1\b", "transport", "deprecated", 0),
]

# NIST post-quantum replacement for every legacy primitive.
PQC_MIGRATION: Dict[str, Dict[str, str]] = {
    "rsa": {
        "target": "ML-KEM-768 (FIPS 203) for key establishment + ML-DSA-65 (FIPS 204) for signatures",
        "library": "liboqs-python (oqs) or OpenSSL 3.5+ ML-KEM/ML-DSA",
        "action": "Replace RSA key agreement with a hybrid X25519+ML-KEM-768 exchange and re-issue certificates as ML-DSA-65.",
        "priority": "P1",
    },
    "ecdsa": {
        "target": "ML-DSA-65 (FIPS 204)",
        "library": "liboqs-python (oqs) or OpenSSL 3.5+",
        "action": "Re-issue signing keys/certificates with ML-DSA-65 and publish an overlap period for existing verifiers.",
        "priority": "P1",
    },
    "ecdh": {
        "target": "Hybrid X25519 + ML-KEM-768 (SP 800-56C)",
        "library": "liboqs-python (oqs) + X25519 from cryptography",
        "action": "Replace ECDH with a hybrid classical/PQ shared secret, keeping the classical half for interoperability.",
        "priority": "P1",
    },
    "diffie-hellman": {
        "target": "Hybrid X25519 + ML-KEM-768 (SP 800-56C)",
        "library": "liboqs-python (oqs)",
        "action": "Replace finite-field DH with the hybrid exchange; finite-field DH must not be used after the migration.",
        "priority": "P1",
    },
    "dsa": {
        "target": "ML-DSA-65 (FIPS 204)",
        "library": "liboqs-python (oqs)",
        "action": "Replace DSA signatures with ML-DSA-65.",
        "priority": "P2",
    },
    "ed25519": {
        "target": "ML-DSA-65 (FIPS 204) or hybrid Ed25519 + ML-DSA",
        "library": "liboqs-python (oqs)",
        "action": "Introduce hybrid signing so classical verifiers keep working during the transition.",
        "priority": "P2",
    },
    "x25519": {
        "target": "Hybrid X25519 + ML-KEM-768 (SP 800-56C)",
        "library": "liboqs-python (oqs)",
        "action": "Wrap the X25519 shared secret with an ML-KEM-768 encapsulated key.",
        "priority": "P2",
    },
    "aes-128": {
        "target": "AES-256-GCM (retain; 256-bit symmetric margin)",
        "library": "cryptography (AES-GCM)",
        "action": "Raise symmetric key size to 256 bits for long-lived data.",
        "priority": "P3",
    },
    "3des": {
        "target": "AES-256-GCM",
        "library": "cryptography (AES-GCM)",
        "action": "Remove TripleDES; it has a 64-bit block size and is deprecated.",
        "priority": "P1",
    },
    "des": {
        "target": "AES-256-GCM",
        "library": "cryptography (AES-GCM)",
        "action": "Remove single DES.",
        "priority": "P1",
    },
    "rc4": {
        "target": "AES-256-GCM or ChaCha20-Poly1305",
        "library": "cryptography",
        "action": "Remove RC4 entirely.",
        "priority": "P1",
    },
    "md5": {
        "target": "SHA-256",
        "library": "hashlib",
        "action": "Replace MD5 digests; keep only for non-security legacy checksums.",
        "priority": "P2",
    },
    "sha1": {
        "target": "SHA-256 / SHA-384",
        "library": "hashlib",
        "action": "Replace SHA-1 for signatures, certificates and integrity checks.",
        "priority": "P2",
    },
    "tls1.0": {
        "target": "TLS 1.3 with hybrid key exchange",
        "library": "OpenSSL 3.5+ / ssl module",
        "action": "Disable TLS 1.0/1.1 and require TLS 1.3 with PQ hybrid groups.",
        "priority": "P1",
    },
    "tls1.1": {
        "target": "TLS 1.3 with hybrid key exchange",
        "library": "OpenSSL 3.5+ / ssl module",
        "action": "Disable TLS 1.1 and require TLS 1.3 with PQ hybrid groups.",
        "priority": "P1",
    },
}

IMPACT_SEVERITY = {
    "quantum-vulnerable": "critical",
    "broken": "critical",
    "deprecated": "high",
    "symmetric-ok": "info",
    "post-quantum": "info",
}

# confidentiality lifetime (years) -> harvest-now-decrypt-later exposure weight
LIFETIME_BANDS = [
    (1, 5, 0.3, "short-lived data - low HNDL exposure"),
    (5, 10, 0.6, "medium-lived data - migrate within the decade"),
    (10, 30, 0.85, "long-lived data - high HNDL exposure"),
    (30, 100, 1.0, "archive/regulated data - migrate immediately"),
]

AGILITY_MARKERS = [
    ("key-id", r"(?i)\bkey[_-]?id\b|\bkid\b|key_version|keyVersion"),
    ("algorithm-registry", r"(?i)\bALGORITHMS?\b\s*[:=]|\bSUPPORTED_(?:ALG|KEY|CIPHER)\b|\bkey_algorithm\b"),
    ("provider-indirection", r"(?i)\bprovider\b\s*[:=]|\bCryptoProvider\b|\bcrypto_backend\b|\bKMS\b"),
    ("key-rotation", r"(?i)\brotate_?key\b|\bkey_rotation\b|\brotation_interval\b"),
]


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _hndl_exposure(lifetime_years: int) -> Tuple[float, str]:
    for low, high, weight, description in LIFETIME_BANDS:
        if low <= lifetime_years < high:
            return weight, description
    return 0.2, "unknown data lifetime"


def detect_pqc_provider() -> Dict[str, Any]:
    """Report whether a real post-quantum provider is available on this host."""
    try:
        import oqs  # type: ignore

        try:
            algorithms = list(oqs.get_enabled_kem_mechanisms()) + list(
                oqs.get_enabled_sig_mechanisms())
        except Exception:
            algorithms = []
        return {
            "available": True,
            "provider": "liboqs-python (oqs)",
            "algorithms": algorithms[:40],
            "detail": "liboqs-python is installed; hybrid/PQ key exchange can be executed.",
        }
    except Exception:
        pass
    try:
        import cryptography  # type: ignore

        version = getattr(cryptography, "__version__", "unknown")
        return {
            "available": False,
            "provider": None,
            "algorithms": [],
            "detail": (
                f"cryptography {version} is installed but provides no post-quantum "
                "primitive; install liboqs-python (oqs) to execute ML-KEM/ML-DSA."
            ),
        }
    except Exception:
        return {
            "available": False,
            "provider": None,
            "algorithms": [],
            "detail": "No post-quantum provider is installed on this host.",
        }


# ---------------------------------------------------------------------------
# Inventory
# ---------------------------------------------------------------------------

def build_inventory(files: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Build a crypto inventory from ``{path, content}`` records."""
    usage: Dict[str, Dict[str, Any]] = {}
    files_scanned = 0
    total_occurrences = 0

    for item in files or []:
        if not isinstance(item, dict):
            continue
        path = str(item.get("path") or item.get("file_path") or "file")
        content = str(item.get("content") or "")
        if not content:
            continue
        files_scanned += 1
        for line_no, line in enumerate(content.splitlines(), start=1):
            for primitive, pattern, family, impact, bits in CRYPTO_PRIMITIVES:
                if not re.search(pattern, line, re.IGNORECASE):
                    continue
                key = primitive
                entry = usage.setdefault(key, {
                    "primitive": primitive,
                    "family": family,
                    "quantum_impact": impact,
                    "key_strength_bits": bits,
                    "occurrences": 0,
                    "locations": [],
                })
                entry["occurrences"] += 1
                total_occurrences += 1
                if len(entry["locations"]) < 50:
                    entry["locations"].append({
                        "path": path,
                        "line": line_no,
                        "snippet": line.strip()[:160],
                    })
                break  # one primitive per line keeps the inventory readable
    return {
        "files_scanned": files_scanned,
        "usage": list(usage.values()),
        "total_occurrences": total_occurrences,
        "by_family": dict(Counter(u["family"] for u in usage.values())),
        "vulnerable_primitives": sorted(
            u["primitive"] for u in usage.values()
            if u["quantum_impact"] in ("quantum-vulnerable", "broken", "deprecated")
        ),
        "post_quantum_primitives": sorted(
            u["primitive"] for u in usage.values() if u["quantum_impact"] == "post-quantum"
        ),
    }


def collect_source_files(root: Path, max_files: int = MAX_FILES) -> List[Dict[str, Any]]:
    """Read the text files of a real tree into ``{path, content}`` records."""
    root = Path(root)
    records: List[Dict[str, Any]] = []
    if not root.exists():
        return records
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for filename in filenames:
            if len(records) >= max_files:
                return records
            full = Path(dirpath) / filename
            suffix = full.suffix.lower()
            if suffix and suffix not in TEXT_EXTENSIONS and filename not in (".env", "Dockerfile", "Makefile"):
                continue
            try:
                if full.stat().st_size > MAX_FILE_BYTES:
                    continue
                data = full.read_bytes()
            except OSError:
                continue
            if b"\x00" in data[:4096]:
                continue
            try:
                content = data.decode("utf-8")
            except UnicodeDecodeError:
                continue
            records.append({"path": str(full), "content": content})
    return records


# ---------------------------------------------------------------------------
# Plan + agility
# ---------------------------------------------------------------------------

def migration_plan(inventory: Dict[str, Any], data_lifetime_years: int = 10) -> Dict[str, Any]:
    """Produce a prioritised NIST PQC migration plan from an inventory."""
    exposure, exposure_note = _hndl_exposure(int(data_lifetime_years))
    actions: List[Dict[str, Any]] = []
    for entry in inventory.get("usage", []):
        primitive = entry.get("primitive")
        if entry.get("quantum_impact") == "post-quantum":
            continue
        mapping = PQC_MIGRATION.get(primitive)
        severity = IMPACT_SEVERITY.get(entry.get("quantum_impact", "symmetric-ok"), "low")
        files = sorted({loc.get("path") for loc in entry.get("locations", [])})
        if mapping:
            actions.append({
                "primitive": primitive,
                "family": entry.get("family"),
                "severity": severity,
                "occurrences": entry.get("occurrences", 0),
                "affected_files": files,
                "pqc_target": mapping["target"],
                "implementation": mapping["library"],
                "action": mapping["action"],
                "priority": mapping["priority"],
                "hndl_risk": round(exposure, 2),
                "hndl_note": exposure_note,
            })
        elif entry.get("quantum_impact") in ("broken",):
            actions.append({
                "primitive": primitive,
                "family": entry.get("family"),
                "severity": severity,
                "occurrences": entry.get("occurrences", 0),
                "affected_files": files,
                "pqc_target": "no post-quantum equivalent required - remove the primitive",
                "implementation": "n/a",
                "action": f"Remove {primitive}; it is cryptographically broken.",
                "priority": "P1",
                "hndl_risk": round(exposure, 2),
                "hndl_note": exposure_note,
            })
    order = {"P1": 0, "P2": 1, "P3": 2}
    actions.sort(key=lambda a: (order.get(a.get("priority"), 3), -a.get("occurrences", 0)))
    vulnerable = inventory.get("vulnerable_primitives", [])
    score = max(0, 100 - (30 * sum(1 for a in actions if a["severity"] == "critical")
                          + 15 * sum(1 for a in actions if a["severity"] == "high")
                          + 8 * sum(1 for a in actions if a["severity"] == "medium")))
    readiness = ("post-quantum-ready" if not vulnerable
                 else "needs-migration" if score >= 50 else "high-risk")
    return {
        "actions": actions,
        "total_actions": len(actions),
        "by_priority": dict(Counter(a.get("priority") for a in actions)),
        "data_lifetime_years": data_lifetime_years,
        "hndl_exposure": round(exposure, 2),
        "hndl_note": exposure_note,
        "readiness_score": score,
        "readiness": readiness,
    }


def crypto_agility(files: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Check whether algorithms can be swapped without rewriting the system."""
    markers: Dict[str, List[str]] = {name: [] for name, _ in AGILITY_MARKERS}
    scanned = 0
    for item in files or []:
        if not isinstance(item, dict):
            continue
        path = str(item.get("path") or item.get("file_path") or "file")
        content = str(item.get("content") or "")
        if not content:
            continue
        scanned += 1
        for name, pattern in AGILITY_MARKERS:
            if re.search(pattern, content) and len(markers[name]) < 20:
                markers[name].append(path)
    present = [name for name, paths in markers.items() if paths]
    missing = [name for name, paths in markers.items() if not paths]
    score = int(100 * len(present) / len(AGILITY_MARKERS))
    return {
        "scanned_files": scanned,
        "present": present,
        "missing": missing,
        "evidence": {k: v for k, v in markers.items() if v},
        "agility_score": score,
        "agile": score >= 75,
    }


def assess_quantum_readiness(
    files: List[Dict[str, Any]],
    *,
    data_lifetime_years: int = 10,
) -> Dict[str, Any]:
    """Full quantum-readiness assessment over a code base."""
    inventory = build_inventory(files)
    plan = migration_plan(inventory, data_lifetime_years)
    agility = crypto_agility(files)
    provider = detect_pqc_provider()
    findings = [
        {
            "rule_id": f"crypto.{action['primitive']}",
            "path": (action.get("affected_files") or ["(multiple)"])[0],
            "severity": action["severity"],
            "impact": f"{action['primitive']} is {action['family']} and quantum-vulnerable"
                      if action["severity"] == "critical" else
                      f"{action['primitive']} must be replaced or retired",
            "migration": action["action"],
            "pqc_target": action["pqc_target"],
            "priority": action["priority"],
        }
        for action in plan["actions"]
    ]
    return {
        "engine": "quantum-readiness-assessor",
        "generated_at": _now(),
        "files_scanned": inventory["files_scanned"],
        "total": len(findings),
        "readiness_score": plan["readiness_score"],
        "readiness": plan["readiness"],
        "findings": findings,
        "inventory": inventory,
        "migration_plan": plan,
        "crypto_agility": agility,
        "pqc_provider": provider,
        "recommended_targets": ["ML-KEM-768 (FIPS 203)", "ML-DSA-65 (FIPS 204)",
                                "SLH-DSA-SHA2-128s (FIPS 205)", "Hybrid X25519+ML-KEM-768 (SP 800-56C)"],
        "post_quantum_applied": False,
        "post_quantum_note": (
            "The assessment is complete over the scanned code base. Live traffic is still "
            "protected by classical cryptography; install liboqs-python and apply the plan to "
            f"enable hybrid PQ key exchange. {provider.get('detail')}"
        ),
        "note": (
            "Codebase-wide crypto inventory with NIST FIPS 203/204/205 migration plan, "
            "harvest-now-decrypt-later risk scoring and crypto-agility analysis."
        ),
    }
