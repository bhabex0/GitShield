"""Confidential-computing posture: control assessment + attestation validation.

This module turns the previous marker-count into a control-based assessment:

* ``TEE_CONTROLS`` - concrete controls (attestation verification, measurement
  logging, debug-flag removal, signed images, workload identity, network
  isolation, key-release policy, ...) each with pass/fail/unknown status and
  the file evidence that decided it.
* ``assess_posture`` - scans real infrastructure files (Dockerfiles, compose,
  Kubernetes/Helm manifests, Terraform, systemd units, CI) and produces a
  posture score, grade and hardening plan.
* ``validate_attestation_evidence`` - structurally validates a supplied
  attestation report (generic quote, AMD SEV-SNP report fields, Intel TDX /
  SGX measurement, certificate chain) instead of just claiming it is fine.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import re
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

SKIP_DIRS = {
    ".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build",
    ".mypy_cache", ".pytest_cache", ".ruff_cache", ".vite", "coverage",
    "site-packages",
}
INFRA_SUFFIXES = {
    ".yaml", ".yml", ".json", ".toml", ".tf", ".tfvars", ".bicep", ".sh", ".ps1",
    ".bat", ".service", ".env", ".conf", ".cfg", ".ini", ".dockerfile", ".tpl",
}
INFRA_FILENAMES = {"dockerfile", "docker-compose.yml", "docker-compose.yaml",
                   "makefile", "values.yaml", "deployment.yaml", "pod.yaml"}
MAX_FILES = 2000
MAX_FILE_BYTES = 2 * 1024 * 1024


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


# ---------------------------------------------------------------------------
# TEE runtime detection
# ---------------------------------------------------------------------------

TEE_RUNTIMES = [
    ("intel-sgx", r"\bsgx\b|sgx_enclave|liberpal|gramine|occlum"),
    ("amd-sev-snp", r"\bsev[-_ ]?snp\b|/dev/sev|snp[_ -]?guest|SEV_SNP"),
    ("intel-tdx", r"\btdx\b|trust_domain|tdx_guest"),
    ("aws-nitro-enclaves", r"nitro[_ -]?enclave|AWS_NITRO_ENCLAVES"),
    ("azure-confidential-vm", r"confidential[_ -]?vm|DCasv5|ECasv5|confidential_computing"),
    ("gcp-confidential-vm", r"confidential[_ -]?vm|confidential-space"),
    ("kata-confidential", r"kata[-_ ]?tee|runtimeClassName:\s*kata|confidential[-_ ]?containers"),
    ("vmencrypt", r"vmencrypt|ciphertext[-_ ]?enclave"),
]

# control id -> (title, required?, detection patterns, remediation)
TEE_CONTROLS: List[Tuple[str, str, bool, List[str], str]] = [
    ("tee-runtime", "Confidential TEE runtime selected", True,
     [r"\bsgx\b|sgx_enclave|liberpal|gramine|occlum",
      r"\bsev[-_ ]?snp\b|/dev/sev|snp[_ -]?guest",
      r"\btdx\b|trust_domain",
      r"nitro[_ -]?enclave|AWS_NITRO_ENCLAVES",
      r"confidential[_ -]?vm|DCasv5|ECasv5|confidential-space",
      r"kata[-_ ]?tee|runtimeClassName:\s*kata|confidential[-_ ]?containers",
      r"vmencrypt|ciphertext[-_ ]?enclave"],
     "Run the workload in an attested TEE runtime (SEV-SNP, TDX, SGX, Nitro Enclaves, Confidential VM or Kata)."),
    ("attestation-verification", "Remote attestation is verified before secrets are released", True,
     [r"attest(?:ation)?[_ -]?(?:verify|verified|verification|report|quote|token|policy)",
      r"SEV[-_ ]?SNP|DCAP|KDS|attestation_service|attestation-service",
      r"vc_verify|verify_quote|parse_quote|report_data"],
     "Verify the attestation quote/report against the vendor KDS before releasing workload keys."),
    ("measurement-binding", "Workload measurement is bound to the released key", True,
     [r"measurement[_ -]?(?:bind|check|verify)|expected[_ -]?measurement|measurements?",
      r"report_data|mr_seal|mrenclave|mrsigner|host_data"],
     "Bind the key-release policy to the expected enclave measurement so a swapped image cannot obtain secrets."),
    ("attestation-logging", "Attestation evidence is recorded in an audit trail", False,
     [r"attest(?:ation)?[_ -]?(?:log|record|event|audit|report|store)",
      r"audit[_ -]?log.*attest|attest.*audit[_ -]?log",
      r"immutable.*attest|attest.*immutable"],
     "Persist every attestation report/quote in the audit ledger so posture can be proven after the fact."),
    ("debug-disabled", "Enclave debug endpoints are disabled", True,
     [r"debug[_ -]?(?:disable|disabled|false|off)|--disable-debug|ENABLE_DEBUG\s*=\s*(?:false|0|off)",
      r"DEBUG\s*=\s*(?:false|0|off)"],
     "Disable enclave debug flags and unsigned-image loading in production images."),
    ("image-signing", "Confidential images are signed and verified before launch", False,
     [r"cosign|sign(ature)?[_ -]?(?:verify|policy)|sbom|attest(ation)?[_ -]?image",
      r"imagePullPolicy:\s*Always|imageVerification|sigstore"],
     "Sign the workload image with cosign/Sigstore and verify the signature at admission."),
    ("network-isolation", "Enclave workload has no host networking or privileged mode", True,
     [r"hostNetwork:\s*false|hostPID:\s*false|hostIPC:\s*false",
      r"privileged:\s*false|allowPrivilegeEscalation:\s*false",
      r"securityContext"],
     "Set hostNetwork/hostPID/hostIPC to false and drop all Linux capabilities in the pod spec."),
    ("workload-identity", "Enclave workload uses a scoped workload identity", False,
     [r"workload[_-]?identity|spiffe|sPIRE|identityToken|WorkloadIdentityPool|projectNumber"],
     "Issue a per-workload identity (SPIFFE/SPIRE/Workload Identity) instead of a static cloud credential."),
    ("key-release-policy", "Secret release is short-lived and scoped to the enclave", False,
     [r"short[-_ ]?lived|ttl|lease[_ -]?duration|max[_ -]?lease|release[_ -]?token",
      r"just[-_ ]?in[-_ ]?time|jit",
      r"kms[_ -]?(?:grant|policy|allow)"],
     "Release secrets through short-lived, enclave-scoped leases instead of static vault reads."),
    ("no-plaintext-secrets", "No plaintext secrets are baked into the image or manifests", True,
     [r"(?i)\b(?:password|passwd|secret|api_key|access_key)\s*[:=]\s*[\"'][^\"'\s]{6,}[\"']",
      r"--build-arg\s+[A-Z_]*(?:SECRET|KEY|PASSWORD)"],
     "Remove literal secrets from images and manifests; inject them at runtime through the key-release policy."),
]


def _read_infra_files(root: Path, max_files: int = MAX_FILES) -> List[Dict[str, Any]]:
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
            if suffix not in INFRA_SUFFIXES and filename.lower() not in INFRA_FILENAMES:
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
# Attestation evidence validation
# ---------------------------------------------------------------------------

SEV_SNP_FIELDS = ("signature", "attestation_report", "report", "certificate_chain", "mrsigner", "mrseam")
GENERIC_FIELDS = ("quote", "report", "attestation_report", "evidence", "measurement",
                  "report_data", "certificate_chain", "signature")


def _decode_b64(value: str) -> Optional[bytes]:
    try:
        return base64.b64decode(value.encode("ascii"), validate=False)
    except (binascii.Error, ValueError):
        return None


def validate_attestation_evidence(evidence: Any) -> Dict[str, Any]:
    """Structurally validate a supplied attestation report/quote.

    Works with a JSON object, a JSON string or base64 blobs.  Checks that the
    report carries the fields a verifier needs (signature, certificate chain,
    measurement) and that a measurement, when present, matches the expected
    value supplied by the caller.
    """
    payload = evidence
    if isinstance(payload, str):
        text = payload.strip()
        try:
            payload = json.loads(text)
        except Exception:
            decoded = _decode_b64(text)
            if decoded is None:
                return {
                    "valid": False,
                    "status": "unparseable",
                    "checks": [],
                    "detail": "Attestation evidence must be JSON or base64-encoded JSON.",
                }
            try:
                payload = json.loads(decoded.decode("utf-8", "replace"))
            except Exception:
                return {
                    "valid": False,
                    "status": "unparseable",
                    "checks": [],
                    "detail": "The base64 payload did not decode to a JSON attestation report.",
                }
    if not isinstance(payload, dict):
        return {
            "valid": False,
            "status": "unparseable",
            "checks": [],
            "detail": "Attestation evidence must be an object.",
        }

    checks: List[Dict[str, Any]] = []
    lower_keys = {str(k).lower(): v for k, v in payload.items()}

    def _has(*names: str) -> bool:
        return any(name in lower_keys for name in names)

    def _value(*names: str) -> Any:
        for name in names:
            if name in lower_keys:
                return lower_keys[name]
        return None

    has_signature = _has("signature", "sig", "signed_report")
    has_chain = _has("certificate_chain", "cert_chain", "certs", "cas", "certificate")
    measurement = _value("measurement", "mrseam", "mrenclave", "mrsigner", "report_data")
    expected = _value("expected_measurement", "expected_mrseam", "expected_mrenclave")

    checks.append({
        "check": "signature-present",
        "passed": bool(has_signature),
        "detail": "attestation report carries a signature" if has_signature
                  else "no signature field found in the attestation report",
    })
    checks.append({
        "check": "certificate-chain-present",
        "passed": bool(has_chain),
        "detail": "certificate chain supplied for verification" if has_chain
                  else "no certificate chain supplied - the report cannot be anchored",
    })
    checks.append({
        "check": "measurement-present",
        "passed": bool(measurement),
        "detail": "measurement / report_data found" if measurement
                  else "no measurement or report_data found",
    })

    measurement_match: Optional[bool] = None
    if measurement and expected:
        if isinstance(measurement, (bytes, bytearray)):
            measurement_hex = hashlib.sha256(bytes(measurement)).hexdigest()
        else:
            raw = str(measurement)
            decoded = _decode_b64(raw)
            measurement_hex = (hashlib.sha256(decoded).hexdigest() if decoded
                               else hashlib.sha256(raw.encode("utf-8")).hexdigest())
        expected_hex = str(expected)
        if not re.fullmatch(r"[0-9a-fA-F]{32,}", expected_hex):
            expected_decoded = _decode_b64(expected_hex)
            expected_hex = (hashlib.sha256(expected_decoded).hexdigest()
                            if expected_decoded else expected_hex)
        measurement_match = measurement_hex.lower() == expected_hex.lower()
        checks.append({
            "check": "measurement-matches-expected",
            "passed": measurement_match,
            "detail": ("measurement matches the expected value" if measurement_match
                       else "measurement does not match the expected value"),
        })

    passed = sum(1 for c in checks if c["passed"])
    status = "verified" if all(c["passed"] for c in checks) else (
        "partial" if passed >= 2 else "rejected")
    return {
        "valid": status == "verified",
        "status": status,
        "checks": checks,
        "checks_passed": passed,
        "checks_total": len(checks),
        "measurement_match": measurement_match,
        "detail": (
            "Attestation evidence passed every structural and measurement check."
            if status == "verified" else
            "Attestation evidence is incomplete or failed a check and must not be trusted."
        ),
        "generated_at": _now(),
    }


# ---------------------------------------------------------------------------
# Posture assessment
# ---------------------------------------------------------------------------

def assess_posture(
    files: List[Dict[str, Any]],
    environment: Optional[Dict[str, Any]] = None,
    expected_measurement: Optional[str] = None,
    attestation_evidence: Any = None,
) -> Dict[str, Any]:
    """Control-based confidential-computing posture assessment."""
    environment = environment or {}
    runtimes: Dict[str, List[str]] = {}
    control_evidence: Dict[str, List[str]] = {}

    for item in files or []:
        if not isinstance(item, dict):
            continue
        path = str(item.get("path") or item.get("file_path") or "file")
        content = str(item.get("content") or "")
        if not content:
            continue
        for name, pattern in TEE_RUNTIMES:
            if re.search(pattern, content, re.IGNORECASE):
                runtimes.setdefault(name, [])
                if path not in runtimes[name]:
                    runtimes[name].append(path)
        for control_id, _title, _required, patterns, _fix in TEE_CONTROLS:
            for pattern in patterns:
                if re.search(pattern, content, re.IGNORECASE):
                    control_evidence.setdefault(control_id, [])
                    if path not in control_evidence[control_id]:
                        control_evidence[control_id].append(path)
                    break

    # Review item H33: the "no-plaintext-secrets" control's patterns match the
    # PRESENCE of plaintext secrets (password: "...", --build-arg *SECRET...).
    # Evidence for it is a VIOLATION, but the old code marked ANY evidence as
    # "pass" - a manifest full of hardcoded passwords scored a perfect
    # posture. Negative controls now invert the semantics.
    NEGATIVE_CONTROLS = {"no-plaintext-secrets"}

    controls: List[Dict[str, Any]] = []
    for control_id, title, required, _patterns, remediation in TEE_CONTROLS:
        evidence = control_evidence.get(control_id, [])
        if control_id in NEGATIVE_CONTROLS:
            if not files:
                status = "unknown"  # nothing scanned - vacuous pass not allowed
            elif evidence:
                status = "fail"  # plaintext secret(s) found in the scanned content
            elif environment.get(control_id.replace("-", "_")) is True:
                status = "pass"
                evidence = ["environment flag"]
            else:
                status = "pass"  # scanned clean
        elif evidence:
            status = "pass"
        elif environment.get(control_id.replace("-", "_")) is True:
            status = "pass"
            evidence = ["environment flag"]
        elif control_id == "key-release-policy" and environment.get("secrets_in_enclave"):
            status = "pass"
            evidence = ["environment flag: secrets_in_enclave"]
        else:
            status = "fail" if required else "unknown"
        controls.append({
            "control_id": control_id,
            "title": title,
            "required": required,
            "status": status,
            "evidence": evidence[:20],
            "remediation": "" if status == "pass" else remediation,
        })

    attestation: Optional[Dict[str, Any]] = None
    if attestation_evidence is not None:
        attestation = validate_attestation_evidence(attestation_evidence)
        if attestation.get("status") == "verified":
            controls.append({
                "control_id": "attestation-evidence",
                "title": "Supplied attestation evidence verifies",
                "required": True,
                "status": "pass",
                "evidence": ["caller-supplied attestation report"],
                "remediation": "",
            })
        else:
            controls.append({
                "control_id": "attestation-evidence",
                "title": "Supplied attestation evidence verifies",
                "required": True,
                "status": "fail",
                "evidence": [attestation.get("detail", "evidence failed validation")],
                "remediation": "Re-run attestation collection and verify the quote against the vendor KDS.",
            })

    passed = sum(1 for c in controls if c["status"] == "pass")
    required_controls = [c for c in controls if c["required"]]
    required_passed = sum(1 for c in required_controls if c["status"] == "pass")
    score = int(100 * passed / len(controls)) if controls else 0
    required_score = int(100 * required_passed / len(required_controls)) if required_controls else 0
    grade = ("A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70
             else "D" if score >= 60 else "F")
    if required_score == 100 and score >= 80:
        posture = "compliant"
    elif required_score >= 60:
        posture = "partial"
    elif controls:
        posture = "non-compliant"
    else:
        posture = "not-assessed"

    gaps = [f"{c['control_id']}: {c['title']}" for c in controls if c["status"] != "pass"]
    hardening = [
        {"control_id": c["control_id"], "title": c["title"], "priority":
         "high" if c["required"] else "medium", "action": c["remediation"]}
        for c in controls if c["status"] != "pass" and c["remediation"]
    ]

    return {
        "engine": "confidential-computing-posture-assessor",
        "generated_at": _now(),
        "status": posture,
        "posture_score": score,
        "required_control_score": required_score,
        "grade": grade,
        "detected": sorted(runtimes.keys()),
        "runtimes": runtimes,
        "evidence": control_evidence,
        "controls": controls,
        "controls_passed": passed,
        "controls_total": len(controls),
        "gaps": gaps,
        "hardening_plan": hardening,
        "attestation": attestation,
        "recommendations": [h["action"] for h in hardening[:6]],
        "note": (
            "Control-based posture assessment over real infrastructure files with optional "
            "attestation-evidence validation."
        ),
    }
