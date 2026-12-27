"""Data-egress DLP: classification, policy enforcement, quarantine, lifecycle.

The previous implementation only classified a payload that the caller pasted
in.  This module adds the enforcement plane:

* ``DlpPolicy`` - admin-managed policy objects (per-category action, per-channel
  and per-destination overrides, minimum severity thresholds).
* ``classify_content`` - extends regex matching with entropy analysis,
  structured-identifier checks and high-entropy credential detection.
* ``enforce`` - the decision engine that returns block / quarantine / redact /
  allow with machine-readable reason codes.
* ``scan_tree`` - scans a real directory tree for policy violations.
* alert lifecycle - open / acknowledge / resolve with a durable ledger.
* quarantine - blocked payloads are stored redacted, never in clear text.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import threading
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

SKIP_DIRS = {
    ".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build",
    ".mypy_cache", ".pytest_cache", ".ruff_cache", ".vite", "coverage",
}
TEXT_EXTENSIONS = {
    ".py", ".js", ".ts", ".tsx", ".jsx", ".json", ".yaml", ".yml", ".toml", ".ini",
    ".cfg", ".conf", ".env", ".txt", ".md", ".sh", ".ps1", ".bat", ".sql", ".xml",
    ".html", ".css", ".csv", ".properties", ".gradle", ".go", ".rs", ".java",
    ".rb", ".php", ".cs", ".kt", ".swift", ".c", ".h", ".cpp", ".hpp",
}
MAX_SCAN_BYTES = 8 * 1024 * 1024
MAX_FILES = 5000

CATEGORY_ACTIONS = {"allow", "redact", "review", "block", "quarantine"}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


# ---------------------------------------------------------------------------
# Classification
# ---------------------------------------------------------------------------

BASE_PATTERNS: List[Tuple[str, str, str, str]] = [
    ("aws-access-key", "secrets", "critical", r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b"),
    ("azure-storage-key", "secrets", "critical", r"(?i)AccountKey\s*=\s*[A-Za-z0-9+/=]{60,}"),
    ("gcp-service-account", "secrets", "critical", r'"type"\s*:\s*"service_account"'),
    ("private-key", "secrets", "critical", r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"),
    ("jwt-token", "secrets", "high", r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{6,}\b"),
    ("github-token", "secrets", "critical", r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"),
    ("slack-token", "secrets", "high", r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    ("api-key", "secrets", "high", r"\b(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b"),
    ("basic-auth-url", "secrets", "high", r"\b[a-z][a-z0-9+.-]*://[^\s/:@]+:[^\s/@]{4,}@"),
    ("password-assignment", "secrets", "medium", r"(?i)\b(?:password|passwd|pwd|secret|api_key|apikey|access_token)\s*[:=]\s*[\"'][^\"'\s]{6,}[\"']"),
    ("ssn", "pii", "high", r"\b\d{3}-\d{2}-\d{4}\b"),
    ("national-id", "pii", "high", r"\b\d{3}-\d{3}-\d{4}\b"),
    ("email", "pii", "medium", r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    ("phone", "pii", "low", r"(?<!\d)(?:\+1[-. ]?)?\(?\d{3}\)?[-. ]\d{3}[-. ]\d{4}(?!\d)"),
    ("credit-card", "pci", "high", r"\b(?:\d[ -]*?){13,19}\b"),
    ("iban", "pci", "high", r"\b[A-Z]{2}\d{2}[A-Z0-9]{10,30}\b"),
    ("passport", "pii", "high", r"(?i)\bpassport\s*(?:no|number|#)?\s*[:=]?\s*[A-Z0-9]{6,12}\b"),
    ("date-of-birth", "pii", "medium", r"(?i)\b(?:dob|date of birth)\b\s*[:=]?\s*\d{4}[-/]\d{1,2}[-/]\d{1,2}"),
    ("phi-record", "phi", "high", r"(?i)\b(?:medical record|patient id|diagnosis|prescription|health plan|icd-?10)\b"),
    ("phi-lab-result", "phi", "high", r"(?i)\b(?:blood test|lab result|medication|treatment plan)\b\s*[:=]"),
    ("hipaa-dataset", "phi", "medium", r"(?i)\b(?:hipaa|protected health information)\b"),
    ("pci-dataset", "pci", "medium", r"(?i)\b(?:pci[- ]?dss|cardholder data)\b"),
    ("customer-record", "pii", "medium", r"(?i)\bcustomer[_ -]?(?:id|name|record)\b\s*[:=]"),
]

HIGH_ENTROPY_TOKEN_RE = re.compile(r"\b[A-Za-z0-9+/=_-]{24,}\b")
ASSIGNMENT_RE = re.compile(
    r"(?P<key>[A-Za-z_][A-Za-z0-9_.\-]{2,60})\s*[:=]\s*[\"']?(?P<value>[A-Za-z0-9+/=_\-]{20,})[\"']?"
)
SECRET_KEYWORDS = re.compile(
    r"(?i)(?:secret|token|password|passwd|api[_-]?key|access[_-]?key|private[_-]?key|credential|apikey)"
)


def _luhn_valid(digits: str) -> bool:
    total = 0
    parity = len(digits) % 2
    for i, ch in enumerate(digits):
        n = int(ch)
        if i % 2 == parity:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _redact_value(raw: str) -> str:
    if len(raw) <= 6:
        return "***"
    return raw[:2] + "***" + raw[-2:]


def classify_content(content: str, *, detect_entropy: bool = True) -> Dict[str, Any]:
    """Classify content for sensitive data across PII/PHI/PCI/secrets."""
    text = str(content or "")
    findings: List[Dict[str, Any]] = []
    for rule_id, category, severity, pattern in BASE_PATTERNS:
        for match in re.finditer(pattern, text):
            raw = match.group(0)
            if rule_id == "credit-card":
                digits = re.sub(r"\D", "", raw)
                if not (13 <= len(digits) <= 19) or not _luhn_valid(digits):
                    continue
            findings.append({
                "rule_id": rule_id,
                "category": category,
                "severity": severity,
                "start": match.start(),
                "end": match.end(),
                "redacted": _redact_value(raw),
                "detector": "pattern",
            })
            if len(findings) >= 500:
                break

    if detect_entropy:
        seen_spans: List[Tuple[int, int]] = []
        for match in ASSIGNMENT_RE.finditer(text):
            key = match.group("key")
            value = match.group("value")
            if len(value) < 24:
                continue
            entropy = _shannon_entropy(value)
            if entropy < 3.4:
                continue
            if not SECRET_KEYWORDS.search(key):
                continue
            start = match.start("value")
            end = match.end("value")
            if any(s <= start < e for s, e in seen_spans):
                continue
            seen_spans.append((start, end))
            findings.append({
                "rule_id": "high-entropy-credential",
                "category": "secrets",
                "severity": "high",
                "start": start,
                "end": end,
                "redacted": _redact_value(value),
                "detector": "entropy",
                "entropy": round(entropy, 2),
                "key": key,
            })
            if len(findings) >= 500:
                break
        for match in HIGH_ENTROPY_TOKEN_RE.finditer(text):
            raw = match.group(0)
            if len(raw) < 28:
                continue
            entropy = _shannon_entropy(raw)
            if entropy < 3.6:
                continue
            window = text[max(0, match.start() - 80):match.start()]
            if not SECRET_KEYWORDS.search(window):
                continue
            if any(s <= match.start() < e for s, e in seen_spans):
                continue
            if any(f["start"] <= match.start() < f["end"] for f in findings):
                continue
            findings.append({
                "rule_id": "high-entropy-credential",
                "category": "secrets",
                "severity": "high",
                "start": match.start(),
                "end": match.end(),
                "redacted": _redact_value(raw),
                "detector": "entropy",
                "entropy": round(entropy, 2),
            })
            if len(findings) >= 500:
                break

    categories = sorted({f["category"] for f in findings})
    severities = [f["severity"] for f in findings]
    score = min(100, sum({"critical": 35, "high": 25, "medium": 12, "low": 5}.get(s, 5)
                          for s in severities))
    highest = "none"
    if severities:
        order = ["none", "low", "medium", "high", "critical"]
        highest = max(severities, key=lambda s: order.index(s))
    return {
        "findings": findings,
        "total": len(findings),
        "categories": categories,
        "severity": highest,
        "risk_score": score,
        "content_sha256": hashlib.sha256(text.encode("utf-8", "ignore")).hexdigest(),
    }


def redact_content(content: str, findings: List[Dict[str, Any]]) -> str:
    """Return the content with every detected value masked."""
    text = str(content or "")
    spans = sorted(
        [(f.get("start", 0), f.get("end", 0)) for f in findings
         if isinstance(f.get("start"), int) and isinstance(f.get("end"), int)],
        key=lambda pair: pair[0], reverse=True,
    )
    for start, end in spans:
        if 0 <= start < end <= len(text):
            text = text[:start] + "[REDACTED]" + text[end:]
    return text


# ---------------------------------------------------------------------------
# Policies
# ---------------------------------------------------------------------------

DEFAULT_DLP_POLICY: Dict[str, Any] = {
    "policy_id": "dlp-default",
    "name": "Default egress DLP policy",
    "description": "Blocks critical secrets and personal data leaving the organisation.",
    "enabled": True,
    "default_action": "review",
    "category_actions": {
        "secrets": "block",
        "pii": "review",
        "phi": "block",
        "pci": "block",
    },
    "channel_overrides": {
        "usb": "block",
        "personal_email": "block",
        "personal_chat": "review",
        "external_cloud": "review",
        "clipboard": "review",
    },
    "destination_overrides": {
        "public-paste": "block",
        "personal-email": "block",
        "public-bucket": "block",
    },
    "min_severity_for_action": {
        "block": "high",
        "quarantine": "high",
        "redact": "medium",
        "review": "low",
    },
    "created_at": _now(),
    "created_by": "system",
}

PERSONAL_DESTINATIONS = (
    "gmail.com", "googlemail.com", "proton.me", "protonmail.com", "yahoo.com",
    "hotmail.com", "outlook.com", "icloud.com", "mail.ru", "yandex.ru",
)
PUBLIC_PASTE = ("pastebin.com", "paste.ee", "hastebin.com", "ghostbin.com",
                "transfer.sh", "0x0.st", "file.io", "anonfiles", "ix.io")
PUBLIC_BUCKET = ("s3.amazonaws.com", "storage.googleapis.com", "blob.core.windows.net",
                 "r2.dev", "backblazeb2.com")


def classify_destination(destination: str) -> str:
    dest = str(destination or "").strip().lower()
    if not dest:
        return "unknown"
    if any(marker in dest for marker in PUBLIC_PASTE):
        return "public-paste"
    if any(marker in dest for marker in PUBLIC_BUCKET):
        return "public-bucket"
    if any(marker in dest for marker in PERSONAL_DESTINATIONS):
        return "personal-email"
    if dest.startswith("http://"):
        return "external-plaintext"
    if dest.startswith("https://"):
        return "external-tls"
    if "@" in dest:
        return "personal-email"
    return "internal"


SEVERITY_ORDER = ["none", "low", "medium", "high", "critical"]


def _severity_at_least(value: str, minimum: str) -> bool:
    try:
        return SEVERITY_ORDER.index(value) >= SEVERITY_ORDER.index(minimum)
    except ValueError:
        return False


def enforce(
    content: str,
    *,
    channel: str = "unknown",
    destination: str = "",
    actor: str = "",
    policy: Optional[Dict[str, Any]] = None,
    classification: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Apply the DLP policy and return an enforcement decision."""
    policy = policy or DEFAULT_DLP_POLICY
    result = classification or classify_content(content)
    channel_key = str(channel or "unknown").strip().lower().replace(" ", "_").replace("-", "_")
    destination_class = classify_destination(destination)

    reasons: List[str] = []
    action = policy.get("default_action") or "review"
    source = "policy.default"

    # Review item H34: categories used to overwrite `action` in alphabetical
    # iteration order, so the alphabetically-LAST category won - a pii
    # "review" rule could downgrade a pci "block" verdict. Among all matched
    # categories the STRICTEST explicit policy action now wins. Explicit
    # category actions remain authoritative (an operator may deliberately
    # allow a category), and channel/destination overrides keep their
    # explicit last-wins semantics. The severity threshold is checked against
    # the WINNING category's own severity (the overall max let an unrelated
    # high-severity finding satisfy a threshold while the matched category
    # was lower - e.g. password+email combos could be allowed).
    ACTION_RANK = {"allow": 0, "review": 1, "redact": 2, "block": 3, "quarantine": 3}
    _SEV_ORDER = ["none", "low", "medium", "high", "critical"]

    channel_action = (policy.get("channel_overrides") or {}).get(channel_key)
    destination_action = (policy.get("destination_overrides") or {}).get(destination_class)

    winning_category = None
    best_cat_action = None
    best_cat_rank = -1

    for category in result.get("categories") or []:
        category_action = (policy.get("category_actions") or {}).get(category)
        if category_action and CATEGORY_ACTIONS:
            if category_action in CATEGORY_ACTIONS:
                rank = ACTION_RANK.get(str(category_action), 1)
                if rank > best_cat_rank:
                    best_cat_rank = rank
                    best_cat_action = category_action
                    winning_category = category
                    reasons.append(f"{category} data matched the '{category_action}' rule")

    if best_cat_action is not None:
        action = best_cat_action
        source = f"policy.category.{winning_category}"

    if destination_action:
        action = destination_action
        source = f"policy.destination.{destination_class}"
        reasons.append(f"destination class '{destination_class}' matched '{destination_action}'")
    if channel_action:
        action = channel_action
        source = f"policy.channel.{channel_key}"
        reasons.append(f"channel '{channel_key}' matched '{channel_action}'")

    severity = result.get("severity") or "none"
    if winning_category:
        cat_severities = [
            str(f.get("severity") or "none")
            for f in (result.get("findings") or [])
            if str(f.get("category") or "") == winning_category
        ]
        cat_severities = [s if s in _SEV_ORDER else "none" for s in cat_severities]
        if cat_severities:
            severity = max(cat_severities, key=lambda s: _SEV_ORDER.index(s))
    thresholds = policy.get("min_severity_for_action") or {}
    if action in thresholds and not _severity_at_least(severity, thresholds[action]):
        action = "allow"
        source = "policy.severity-threshold"
        reasons.append(
            f"severity '{severity}' is below the '{action}' threshold; downgraded to allow"
        )

    if not result.get("total"):
        action = "allow"
        source = "policy.no-match"
        reasons.append("no sensitive data detected")

    verdict = {"allow": "allow", "review": "review", "redact": "redact",
               "block": "block", "quarantine": "quarantine"}.get(action, "review")

    redacted = None
    if verdict in ("redact", "quarantine", "block"):
        redacted = redact_content(content, result.get("findings") or [])

    return {
        "verdict": verdict,
        "action": action,
        "action_source": source,
        "reasons": reasons,
        "channel": channel_key,
        "destination": destination or None,
        "destination_class": destination_class,
        "actor": actor or None,
        "policy_id": policy.get("policy_id"),
        "severity": severity,
        "risk_score": result.get("risk_score", 0),
        "categories": result.get("categories", []),
        "total": result.get("total", 0),
        "findings": result.get("findings", []),
        "redacted_content": redacted,
        "content_sha256": result.get("content_sha256"),
        "generated_at": _now(),
    }


# ---------------------------------------------------------------------------
# Tree scanning
# ---------------------------------------------------------------------------

def _looks_binary(data: bytes) -> bool:
    return b"\x00" in data[:4096]


def scan_tree(
    root: Path,
    *,
    policy: Optional[Dict[str, Any]] = None,
    max_files: int = MAX_FILES,
    extensions: Optional[Iterable[str]] = None,
) -> Dict[str, Any]:
    """Scan a real directory tree for DLP policy violations."""
    root = Path(root)
    exts = {e.lower() for e in extensions} if extensions else None
    violations: List[Dict[str, Any]] = []
    scanned = 0
    skipped_binary = 0
    errors: List[str] = []
    if not root.exists():
        return {"engine": "dlp-tree-scanner", "root": str(root), "scanned": 0,
                "violations": [], "total": 0, "errors": [f"path does not exist: {root}"],
                "generated_at": _now()}

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for filename in filenames:
            if scanned >= max_files:
                break
            full = Path(dirpath) / filename
            suffix = full.suffix.lower()
            if exts is not None and suffix not in exts:
                continue
            try:
                if full.stat().st_size > MAX_SCAN_BYTES:
                    continue
                data = full.read_bytes()
            except OSError as exc:
                errors.append(f"{full}: {exc}")
                continue
            if _looks_binary(data):
                skipped_binary += 1
                continue
            scanned += 1
            try:
                content = data.decode("utf-8")
            except UnicodeDecodeError:
                skipped_binary += 1
                continue
            decision = enforce(content, channel="file", destination=str(full), policy=policy)
            if decision["verdict"] in ("block", "quarantine", "review"):
                violations.append({
                    "path": str(full),
                    "verdict": decision["verdict"],
                    "severity": decision["severity"],
                    "categories": decision["categories"],
                    "total": decision["total"],
                    "reasons": decision["reasons"],
                    "content_sha256": decision["content_sha256"],
                })
    return {
        "engine": "dlp-tree-scanner",
        "generated_at": _now(),
        "root": str(root),
        "scanned": scanned,
        "skipped_binary": skipped_binary,
        "violations": violations,
        "total": len(violations),
        "by_verdict": dict(Counter(v["verdict"] for v in violations)),
        "errors": errors,
    }


# ---------------------------------------------------------------------------
# Alert lifecycle + quarantine
# ---------------------------------------------------------------------------

class DlpStore:
    """Durable DLP state: policies, alert ledger and quarantine records."""

    def __init__(self, data_dir: Path):
        self.data_dir = Path(data_dir)
        self.state_path = self.data_dir / "dlp_state.json"
        self.quarantine_dir = self.data_dir / "dlp_quarantine"
        self._lock = threading.RLock()

    def _load(self) -> Dict[str, Any]:
        if self.state_path.exists():
            try:
                data = json.loads(self.state_path.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    data.setdefault("policies", [])
                    data.setdefault("alerts", [])
                    return data
            except Exception:
                pass
        return {"policies": [], "alerts": [], "quarantine": []}

    def _save(self, data: Dict[str, Any]) -> None:
        with self._lock:
            self.data_dir.mkdir(parents=True, exist_ok=True)
            tmp = self.state_path.with_suffix(".json.tmp")
            tmp.write_text(json.dumps(data, indent=2, default=str), encoding="utf-8")
            os.replace(tmp, self.state_path)

    def policies(self) -> List[Dict[str, Any]]:
        with self._lock:
            return [DEFAULT_DLP_POLICY] + list(self._load()["policies"])

    def policy(self, policy_id: str) -> Optional[Dict[str, Any]]:
        for policy in self.policies():
            if policy.get("policy_id") == policy_id:
                return policy
        return None

    def add_policy(self, policy: Dict[str, Any]) -> Dict[str, Any]:
        with self._lock:
            data = self._load()
            data["policies"] = [p for p in data["policies"]
                                if p.get("policy_id") != policy.get("policy_id")]
            data["policies"].append(policy)
            self._save(data)
            return policy

    def delete_policy(self, policy_id: str) -> bool:
        with self._lock:
            data = self._load()
            before = len(data["policies"])
            data["policies"] = [p for p in data["policies"] if p.get("policy_id") != policy_id]
            if len(data["policies"]) == before:
                return False
            self._save(data)
            return True

    def record_alert(self, decision: Dict[str, Any], context: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        with self._lock:
            data = self._load()
            alert = {
                "alert_id": "dlp-" + hashlib.sha256(
                    (decision.get("content_sha256", "") + _now()).encode("utf-8")
                ).hexdigest()[:12],
                "created_at": _now(),
                "status": "open",
                "verdict": decision.get("verdict"),
                "severity": decision.get("severity"),
                "categories": decision.get("categories", []),
                "channel": decision.get("channel"),
                "destination": decision.get("destination"),
                "destination_class": decision.get("destination_class"),
                "actor": decision.get("actor"),
                "risk_score": decision.get("risk_score"),
                "reasons": decision.get("reasons", []),
                "total": decision.get("total", 0),
                "content_sha256": decision.get("content_sha256"),
                "context": context or {},
            }
            if decision.get("verdict") in ("block", "quarantine"):
                alert["quarantine_id"] = self._quarantine(decision, alert["alert_id"])
            data["alerts"] = ([alert] + data["alerts"])[:500]
            self._save(data)
            return alert

    def _quarantine(self, decision: Dict[str, Any], alert_id: str) -> str:
        """Store the offending payload redacted - never in clear text."""
        self.quarantine_dir.mkdir(parents=True, exist_ok=True)
        quarantine_id = "q-" + hashlib.sha256(
            (decision.get("content_sha256", "") + alert_id).encode("utf-8")
        ).hexdigest()[:12]
        payload = {
            "quarantine_id": quarantine_id,
            "alert_id": alert_id,
            "created_at": _now(),
            "verdict": decision.get("verdict"),
            "redacted_content": decision.get("redacted_content"),
            "content_sha256": decision.get("content_sha256"),
            "findings": decision.get("findings", []),
            "release_requires": "admin approval",
        }
        path = self.quarantine_dir / f"{quarantine_id}.json"
        path.write_text(json.dumps(payload, indent=2, default=str), encoding="utf-8")
        return quarantine_id

    def alerts(self, limit: int = 100, status: Optional[str] = None) -> List[Dict[str, Any]]:
        with self._lock:
            items = self._load()["alerts"]
            if status:
                items = [a for a in items if a.get("status") == status]
            return items[:limit]

    def set_alert_status(self, alert_id: str, status: str, actor: str = "system") -> Optional[Dict[str, Any]]:
        status = status if status in ("open", "acknowledged", "resolved", "false-positive") else "open"
        with self._lock:
            data = self._load()
            for alert in data["alerts"]:
                if alert.get("alert_id") == alert_id:
                    alert["status"] = status
                    alert["status_by"] = actor
                    alert["status_at"] = _now()
                    self._save(data)
                    return alert
            return None

    def quarantine_records(self) -> List[Dict[str, Any]]:
        if not self.quarantine_dir.exists():
            return []
        records = []
        for path in sorted(self.quarantine_dir.glob("*.json")):
            try:
                records.append(json.loads(path.read_text(encoding="utf-8")))
            except Exception:
                continue
        return records
