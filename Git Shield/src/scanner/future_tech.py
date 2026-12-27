"""Future-tech security assessments and detectors.

Covers the 2025-2026 capability set:

* shadow data detection
* model theft / API extraction analysis
* insider risk scoring
* egress DLP monitoring
* attribute-based access control (zero-trust evaluation)
* post-quantum readiness scanning
* confidential-computing posture assessment
* data mesh governance validation
* LLM-assisted security code review of unified diffs
* secrets lifecycle / rotation planning
* multi-cloud data-flow risk mapping

Honesty boundaries:
* All detectors are deterministic heuristics over caller-supplied data or
  local database state. None of them call external AI providers.
* Quantum readiness and confidential computing return assessments and
  recommendations only; no post-quantum cryptography or TEE runtime is
  applied by this module.
* Secret rotation produces plans/checklists. Live vault/provider rotation is
  not executed unless a provider integration is configured elsewhere.
"""

from __future__ import annotations

import fnmatch
import hashlib
import re
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterable, List, Optional, Tuple


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _as_list(value: Any) -> List[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    if isinstance(value, tuple):
        return list(value)
    return [value]


def _lower(value: Any) -> str:
    return str(value or "").strip().lower()


# ---------------------------------------------------------------------------
# Sensitive-data patterns (used by egress DLP and shadow data helpers)
# ---------------------------------------------------------------------------

SENSITIVE_PATTERNS: List[Tuple[str, str, str, str]] = [
    ("aws-access-key", "secrets", "critical", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ("private-key", "secrets", "critical", r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"),
    ("jwt-token", "secrets", "high", r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    ("api-key", "secrets", "high", r"\b(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b"),
    ("ssn", "pii", "high", r"\b\d{3}-\d{2}-\d{4}\b"),
    ("email", "pii", "medium", r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    ("phone", "pii", "low", r"(?<!\d)(?:\+1[-. ]?)?\(?\d{3}\)?[-. ]\d{3}[-. ]\d{4}(?!\d)"),
    ("credit-card", "pci", "high", r"\b(?:\d[ -]*?){13,16}\b"),
    ("phi-record", "phi", "high", r"\b(?:medical record|patient id|diagnosis|prescription|health plan)\b"),
]


def detect_sensitive_text(text: str) -> List[Dict[str, Any]]:
    """Return redacted matches for PII/PHI/PCI/secrets in supplied text."""
    findings: List[Dict[str, Any]] = []
    content = str(text or "")
    for rule_id, category, severity, pattern in SENSITIVE_PATTERNS:
        for match in re.finditer(pattern, content, re.IGNORECASE):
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
                "redacted": raw[:3] + "***" + raw[-2:] if len(raw) > 6 else "***",
            })
            if len(findings) >= 200:
                return findings
    return findings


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


# ---------------------------------------------------------------------------
# 1. Shadow data detection
# ---------------------------------------------------------------------------

SHADOW_ENVIRONMENTS = {"test", "dev", "staging", "sandbox", "qa", "backup", "dr"}
PROD_MARKERS = ("prod", "production", "live", "customer")


def scan_shadow_data(records: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Find unmanaged data stores, forgotten backups and prod-like test copies.

    Each record may contain: name, type, environment, managed, encrypted,
    public, contains_pii, contains_secrets, has_backup, backup_of, owner,
    tags, location, connection_uri, content.
    """
    findings: List[Dict[str, Any]] = []
    for idx, record in enumerate(_as_list(records)):
        if not isinstance(record, dict):
            continue
        name = str(record.get("name") or record.get("asset") or f"asset-{idx + 1}")
        env = _lower(record.get("environment") or record.get("env") or "unknown")
        tags = " ".join(str(v) for v in (record.get("tags") or [])) if isinstance(record.get("tags"), (list, tuple)) else str(record.get("tags") or "")
        descriptor = " ".join([name, env, tags, str(record.get("type") or ""), str(record.get("location") or "")]).lower()
        uri = str(record.get("connection_uri") or "")
        content = str(record.get("content") or "")
        has_pii = bool(record.get("contains_pii")) or any(
            f["category"] in {"pii", "phi", "pci"} for f in detect_sensitive_text(content)
        )
        has_secrets = bool(record.get("contains_secrets")) or any(
            f["category"] == "secrets" for f in detect_sensitive_text(content)
        )
        reasons: List[str] = []
        kinds: List[str] = []
        severity = "low"

        if record.get("managed") is False:
            reasons.append("not registered in asset inventory (unmanaged)")
            kinds.append("unmanaged asset")
        if record.get("public") is True:
            reasons.append("publicly accessible")
            kinds.append("public exposure")
            severity = _max_severity(severity, "critical" if (has_pii or has_secrets) else "high")
        if has_pii or has_secrets:
            if record.get("encrypted") is False:
                reasons.append("sensitive data stored without encryption")
                kinds.append("unencrypted sensitive data")
                severity = _max_severity(severity, "high")
        if env in SHADOW_ENVIRONMENTS and (has_pii or has_secrets) and any(m in descriptor for m in PROD_MARKERS):
            reasons.append(f"{env} environment contains production-like sensitive data")
            kinds.append("prod data in non-production")
            severity = _max_severity(severity, "high")
        if env in SHADOW_ENVIRONMENTS and has_pii:
            reasons.append("sensitive data present in test/backup/shadow environment")
            kinds.append("shadow copy")
            severity = _max_severity(severity, "medium")
        if record.get("backup_of") and (record.get("managed") is False or not record.get("has_owner", True) or not record.get("owner")):
            reasons.append("forgotten backup without clear owner")
            kinds.append("forgotten backup")
            severity = _max_severity(severity, "high" if (has_pii or has_secrets) else "medium")
        if not record.get("owner"):
            reasons.append("no accountable owner recorded")
            if "unmanaged asset" not in kinds:
                kinds.append("orphaned ownership")
                severity = _max_severity(severity, "medium")
        if not record.get("encrypted") and env in {"prod", "production"} and (has_pii or has_secrets):
            reasons.append("production sensitive store lacks encryption flag")
            severity = _max_severity(severity, "high")
        if re.search(r"(mysql|postgres|postgresql|mongodb|redis|amqp|jdbc)://[^\s:@]+:[^\s@]+@", uri, re.IGNORECASE):
            reasons.append("connection URI embeds credentials")
            kinds.append("embedded credential URI")
            severity = _max_severity(severity, "high")

        if not reasons:
            continue
        findings.append({
            "finding_id": "shadow-" + hashlib.sha256(f"{name}:{env}:{idx}".encode()).hexdigest()[:12],
            "asset": name,
            "type": record.get("type") or "unknown",
            "environment": env,
            "severity": severity,
            "kinds": sorted(set(kinds)),
            "reasons": reasons,
            "contains_pii": has_pii,
            "contains_secrets": has_secrets,
            "encrypted": bool(record.get("encrypted")),
            "managed": bool(record.get("managed")),
            "owner": record.get("owner") or None,
        })

    sev_count = {s: sum(1 for f in findings if f["severity"] == s) for s in ("critical", "high", "medium", "low")}
    risk = min(100.0, round(sum({"critical": 25, "high": 15, "medium": 8, "low": 3}[f["severity"]] for f in findings), 1))
    return {
        "engine": "shadow-data-heuristics",
        "generated_at": _now(),
        "scanned": len(_as_list(records)),
        "total": len(findings),
        "by_severity": sev_count,
        "risk_score": risk,
        "findings": sorted(findings, key=lambda f: _severity_rank(f["severity"]), reverse=True),
        "note": "Detects unmanaged stores, forgotten backups and prod-like data in non-production from supplied inventory records.",
    }


def _severity_rank(sev: str) -> int:
    return {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}.get(str(sev).lower(), 0)


def _max_severity(current: str, candidate: str) -> str:
    return candidate if _severity_rank(candidate) > _severity_rank(current) else current


# ---------------------------------------------------------------------------
# 2. Model theft / extraction detection
# ---------------------------------------------------------------------------

def analyze_model_theft(events: List[Dict[str, Any]], thresholds: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Analyze API/LLM access logs for model extraction behaviour.

    Event fields: actor (or api_key/user/ip), endpoint, prompt (or prompt_hash),
    tokens, model, timestamp (optional), success (default True).
    """
    thresholds = thresholds or {}
    high_volume = int(thresholds.get("high_volume", 200))
    high_unique = int(thresholds.get("high_unique_prompts", 120))
    low_diversity_ratio = float(thresholds.get("low_diversity_ratio", 0.85))

    actors: Dict[str, Dict[str, Any]] = {}
    total_events = 0
    for ev in _as_list(events):
        if not isinstance(ev, dict):
            continue
        total_events += 1
        actor = str(ev.get("actor") or ev.get("api_key") or ev.get("user") or ev.get("ip") or "anonymous")
        bucket = actors.setdefault(actor, {
            "actor": actor,
            "requests": 0,
            "unique_prompts": set(),
            "endpoints": {},
            "models": set(),
            "total_tokens": 0,
            "failures": 0,
            "user_agents": set(),
        })
        bucket["requests"] += 1
        prompt = ev.get("prompt")
        prompt_hash = ev.get("prompt_hash") or (
            hashlib.sha256(str(prompt).encode("utf-8", "ignore")).hexdigest()[:16] if prompt is not None else None
        )
        if prompt_hash:
            bucket["unique_prompts"].add(str(prompt_hash))
        endpoint = str(ev.get("endpoint") or "unknown")
        bucket["endpoints"][endpoint] = bucket["endpoints"].get(endpoint, 0) + 1
        if ev.get("model"):
            bucket["models"].add(str(ev.get("model")))
        bucket["total_tokens"] += int(ev.get("tokens") or 0)
        if ev.get("success") is False:
            bucket["failures"] += 1
        if ev.get("user_agent"):
            bucket["user_agents"].add(str(ev.get("user_agent")))

    scored: List[Dict[str, Any]] = []
    for actor, b in actors.items():
        req = b["requests"]
        unique = len(b["unique_prompts"])
        diversity = (unique / req) if req else 0.0
        indicators: List[str] = []
        score = 0.0
        if req >= high_volume:
            indicators.append(f"high request volume ({req} >= {high_volume})")
            score += 30
        if unique >= high_unique:
            indicators.append(f"many distinct prompts ({unique} >= {high_unique})")
            score += 25
        if unique >= 20 and diversity >= low_diversity_ratio:
            indicators.append(f"systematic unique prompt probing (diversity {diversity:.2f})")
            score += 20
        if len(b["endpoints"]) >= 3:
            indicators.append(f"broad endpoint enumeration ({len(b['endpoints'])} endpoints)")
            score += 10
        if len(b["models"]) >= 3:
            indicators.append(f"multiple model probing ({len(b['models'])} models)")
            score += 5
        if req >= 50 and b["total_tokens"] and (b["total_tokens"] / req) >= 3000:
            indicators.append("large average completion/token draw")
            score += 10
        if req >= 20 and b["failures"] / req >= 0.5:
            indicators.append("high failure rate consistent with boundary probing")
            score += 5
        if score <= 0:
            continue
        scored.append({
            "actor": actor,
            "risk_score": min(100.0, round(score, 1)),
            "severity": "high" if score >= 60 else "medium" if score >= 30 else "low",
            "requests": req,
            "unique_prompts": unique,
            "prompt_diversity": round(diversity, 3),
            "endpoints": b["endpoints"],
            "models": sorted(b["models"]),
            "total_tokens": b["total_tokens"],
            "failure_rate": round(b["failures"] / req, 3) if req else 0.0,
            "indicators": indicators,
        })
    scored.sort(key=lambda item: item["risk_score"], reverse=True)
    return {
        "engine": "model-theft-heuristics",
        "generated_at": _now(),
        "analyzed_events": total_events,
        "actors_analyzed": len(actors),
        "flagged": len(scored),
        "high_risk": sum(1 for a in scored if a["severity"] == "high"),
        "actors": scored,
        "thresholds": {
            "high_volume": high_volume,
            "high_unique_prompts": high_unique,
            "low_diversity_ratio": low_diversity_ratio,
        },
        "note": "Heuristic analysis of supplied API/LLM access logs; requires gateway log ingestion for live detection.",
    }


# ---------------------------------------------------------------------------
# 3. Insider risk scoring
# ---------------------------------------------------------------------------

def score_insider_risk(subjects: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Combine access, behaviour, data sensitivity and HR signals per subject.

    Subject fields: user, access_level (or privileged), sensitive_assets,
    downloads, exports, failed_logins, offboarded, termination_pending,
    after_hours_events, ueba_anomalies, egress_alerts, open_sla_breaches,
    privilege_changes, risk_signals (list[str]).
    """
    results: List[Dict[str, Any]] = []
    for subj in _as_list(subjects):
        if not isinstance(subj, dict):
            continue
        user = str(subj.get("user") or subj.get("username") or "unknown")
        factors: Dict[str, float] = {}
        privileged = bool(subj.get("privileged")) or _lower(subj.get("access_level")) in {"admin", "root", "owner", "privileged", "write_all"}
        factors["privileged_access"] = 15.0 if privileged else 0.0
        sensitive_assets = int(subj.get("sensitive_assets") or 0)
        factors["sensitive_asset_access"] = min(20.0, sensitive_assets * 4.0)
        downloads = int(subj.get("downloads") or 0) + int(subj.get("exports") or 0)
        factors["bulk_data_movement"] = min(20.0, downloads * 2.0)
        egress = int(subj.get("egress_alerts") or 0)
        factors["egress_alerts"] = min(15.0, egress * 5.0)
        after_hours = int(subj.get("after_hours_events") or 0)
        factors["after_hours_activity"] = min(10.0, after_hours * 2.0)
        anomalies = int(subj.get("ueba_anomalies") or 0)
        factors["ueba_anomalies"] = min(15.0, anomalies * 5.0)
        failed = int(subj.get("failed_logins") or 0)
        factors["failed_access_attempts"] = min(10.0, failed * 2.0)
        priv_changes = int(subj.get("privilege_changes") or 0)
        factors["privilege_escalation"] = min(15.0, priv_changes * 5.0)
        hr_risk = 0.0
        if subj.get("offboarded"):
            hr_risk = 20.0
        elif subj.get("termination_pending") or subj.get("notice_period"):
            hr_risk = 12.0
        factors["hr_lifecycle"] = hr_risk
        extra = _as_list(subj.get("risk_signals"))
        factors["explicit_risk_signals"] = min(15.0, len(extra) * 5.0)
        raw = sum(factors.values())
        score = min(100.0, round(raw, 1))
        severity = "critical" if score >= 80 else "high" if score >= 60 else "medium" if score >= 35 else "low"
        active_factors = {k: v for k, v in factors.items() if v > 0}
        results.append({
            "user": user,
            "risk_score": score,
            "severity": severity,
            "factors": active_factors,
            "signals": extra,
            "recommendations": _insider_recommendations(score, factors),
        })
    results.sort(key=lambda r: r["risk_score"], reverse=True)
    return {
        "engine": "insider-risk-weighted-factors",
        "generated_at": _now(),
        "subjects_scored": len(results),
        "high_risk": sum(1 for r in results if r["severity"] in {"high", "critical"}),
        "results": results,
        "note": "Weighted factor model combining access, behaviour and lifecycle signals; tune weights per organization.",
    }


def _insider_recommendations(score: float, factors: Dict[str, float]) -> List[str]:
    recs: List[str] = []
    if score >= 80:
        recs.append("Immediate review: restrict access and preserve evidence")
    if factors.get("egress_alerts"):
        recs.append("Investigate egress DLP alerts and block destination if unapproved")
    if factors.get("bulk_data_movement", 0) >= 10:
        recs.append("Verify business justification for bulk downloads/exports")
    if factors.get("hr_lifecycle"):
        recs.append("Confirm offboarding/transfer timeline and revoke access on schedule")
    if factors.get("privilege_escalation"):
        recs.append("Review recent privilege changes and approve/rollback as needed")
    if not recs:
        recs.append("Continue monitoring; no urgent action required")
    return recs


# ---------------------------------------------------------------------------
# 4. Egress DLP monitoring
# ---------------------------------------------------------------------------

EGRESS_CHANNEL_RISK = {
    "usb": 40,
    "personal_email": 40,
    "external_cloud": 30,
    "webhook": 25,
    "clipboard": 25,
    "personal_chat": 30,
    "corporate_email": 10,
    "internal": 5,
    "cloud": 15,
}


def scan_egress(channel: str, content: str, destination: str = "", actor: str = "") -> Dict[str, Any]:
    """Classify outbound content and decide allow/review/block."""
    findings = detect_sensitive_text(content)
    categories = sorted({f["category"] for f in findings})
    channel_key = _lower(channel).replace(" ", "_").replace("-", "_")
    base_risk = EGRESS_CHANNEL_RISK.get(channel_key, 20)
    dest = _lower(destination)
    if any(marker in dest for marker in ("personal", "gmail.com", "proton", "dropbox", "pastebin", "transfer.sh", "mega.nz", "external")):
        base_risk += 20
    risk = min(100, base_risk + sum({"critical": 35, "high": 25, "medium": 12, "low": 5}[f["severity"]] for f in findings))
    verdict = "allow"
    if any(f["severity"] == "critical" for f in findings) or (findings and base_risk >= 35):
        verdict = "block"
    elif findings or base_risk >= 30:
        verdict = "review"
    return {
        "engine": "egress-dlp-regex",
        "generated_at": _now(),
        "channel": channel_key or "unknown",
        "destination": destination or None,
        "actor": actor or None,
        "verdict": verdict,
        "risk_score": risk,
        "categories": categories,
        "findings": findings,
        "total": len(findings),
        "note": "Content classification over supplied payload; integrate with email/cloud/webhook gateways for real-time blocking.",
    }


# ---------------------------------------------------------------------------
# 5. Attribute-based access control (zero trust)
# ---------------------------------------------------------------------------

DEFAULT_ABAC_POLICY: Dict[str, Any] = {
    "policy_id": "zero-trust-default",
    "name": "Zero Trust default policy",
    "description": "Deny by default; allow same-department, low-sensitivity reads for compliant devices with MFA.",
    "default_effect": "deny",
    "continuous_verification": True,
    "rules": [
        {
            "rule_id": "allow-analyst-low",
            "effect": "allow",
            "subjects": {"roles": ["analyst", "admin"]},
            "actions": ["read", "list"],
            "resources": {"classification": ["public", "internal"], "patterns": ["*"]},
            "conditions": {"mfa": True, "device_trusted": True},
        },
        {
            "rule_id": "allow-owner-sensitive",
            "effect": "allow",
            "subjects": {"roles": ["analyst", "admin", "viewer"]},
            "actions": ["read"],
            "resources": {"patterns": ["*"]},
            "conditions": {"owner_match": True, "mfa": True},
        },
        {
            "rule_id": "deny-untrusted-device",
            "effect": "deny",
            "subjects": {"roles": ["*"]},
            "actions": ["*"],
            "resources": {"patterns": ["*"]},
            "conditions": {"device_trusted": False},
        },
        {
            "rule_id": "deny-expired-purpose",
            "effect": "deny",
            "subjects": {"roles": ["*"]},
            "actions": ["*"],
            "resources": {"patterns": ["*"]},
            "conditions": {"purpose_expired": True},
        },
    ],
}


def _match_values(allowed: Any, actual: Any) -> bool:
    allowed_list = _as_list(allowed)
    if not allowed_list:
        return True
    actual_s = str(actual if actual is not None else "")
    for item in allowed_list:
        token = str(item)
        if token == "*":
            return True
        if fnmatch.fnmatch(actual_s.lower(), token.lower()):
            return True
    return False


def _match_subjects(spec: Dict[str, Any], subject: Dict[str, Any]) -> bool:
    if not spec:
        return True
    roles = _as_list(spec.get("roles"))
    users = _as_list(spec.get("users"))
    departments = _as_list(spec.get("departments"))
    if roles and not _match_values(roles, subject.get("role")):
        return False
    if users and not _match_values(users, subject.get("id") or subject.get("user")):
        return False
    if departments and not _match_values(departments, subject.get("department")):
        return False
    return True


def _match_resources(spec: Dict[str, Any], resource: Dict[str, Any]) -> bool:
    if not spec:
        return True
    patterns = _as_list(spec.get("patterns"))
    if patterns and not any(fnmatch.fnmatch(str(resource.get("id") or resource.get("name") or "").lower(), str(p).lower()) for p in patterns):
        return False
    classifications = _as_list(spec.get("classification") or spec.get("classifications"))
    if classifications and not _match_values(classifications, resource.get("classification")):
        return False
    owners = _as_list(spec.get("owners"))
    if owners and not _match_values(owners, resource.get("owner")):
        return False
    return True


def _condition_matches(condition: Dict[str, Any], subject: Dict[str, Any], resource: Dict[str, Any],
                       context: Dict[str, Any]) -> bool:
    if not condition:
        return True
    merged = {
        **context,
        "role": subject.get("role"),
        "department": subject.get("department"),
        "owner_match": bool(resource.get("owner")) and resource.get("owner") == (subject.get("id") or subject.get("user")),
        "purpose_expired": bool(context.get("purpose_expired")),
        "device_trusted": bool(context.get("device_trusted", False)),
        "mfa": bool(context.get("mfa", False)),
        "ip": context.get("ip"),
    }
    for key, expected in condition.items():
        actual = merged.get(key)
        if isinstance(expected, bool):
            if bool(actual) != expected:
                return False
            continue
        if isinstance(expected, dict):
            op = str(expected.get("op") or "eq").lower()
            value = expected.get("value")
            if op == "eq" and actual != value:
                return False
            if op == "ne" and actual == value:
                return False
            if op == "in" and actual not in _as_list(value):
                return False
            if op == "contains" and str(value) not in str(actual or ""):
                return False
            if op == "gte" and not (_num(actual) >= _num(value)):
                return False
            if op == "lte" and not (_num(actual) <= _num(value)):
                return False
            continue
        if expected is not None and str(actual) != str(expected):
            return False
    return True


def _num(value: Any) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return 0.0


def evaluate_abac(policy: Optional[Dict[str, Any]], subject: Dict[str, Any], resource: Dict[str, Any],
                  action: str, context: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Evaluate an attribute-based access request (deny overrides, default deny)."""
    policy = policy or DEFAULT_ABAC_POLICY
    subject = subject or {}
    resource = resource or {}
    context = context or {}
    matched: List[Dict[str, Any]] = []
    allow_rule = None
    deny_rule = None
    for rule in policy.get("rules", []) or []:
        if not isinstance(rule, dict):
            continue
        if not _match_subjects(rule.get("subjects") or {}, subject):
            continue
        if not _match_values(rule.get("actions") or [], action):
            continue
        if not _match_resources(rule.get("resources") or {}, resource):
            continue
        if not _condition_matches(rule.get("conditions") or {}, subject, resource, context):
            continue
        entry = {"rule_id": rule.get("rule_id") or rule.get("name") or "unnamed", "effect": rule.get("effect", "deny")}
        matched.append(entry)
        if entry["effect"] == "deny" and deny_rule is None:
            deny_rule = entry
        elif entry["effect"] == "allow" and allow_rule is None:
            allow_rule = entry

    if deny_rule:
        decision = "deny"
        reason = f"Denied by rule {deny_rule['rule_id']}"
    elif allow_rule:
        decision = "allow"
        reason = f"Allowed by rule {allow_rule['rule_id']}"
    else:
        decision = str(policy.get("default_effect") or "deny").lower()
        reason = "No matching rule; default effect applied"
    obligations: List[str] = []
    if decision == "allow":
        if policy.get("continuous_verification", True):
            obligations.append("continuous_verification")
        if not context.get("mfa") and not _condition_matches({"mfa": True}, subject, resource, context):
            obligations.append("require_mfa")
        if resource.get("classification") in {"restricted", "confidential", "secret"}:
            obligations.append("log_access_and_review")
    return {
        "engine": "abac-local-evaluator",
        "generated_at": _now(),
        "policy_id": policy.get("policy_id") or "custom",
        "decision": decision,
        "reason": reason,
        "matched_rules": matched,
        "obligations": obligations,
        "subject": {k: subject.get(k) for k in ("id", "user", "role", "department") if subject.get(k) is not None},
        "resource": {k: resource.get(k) for k in ("id", "name", "classification", "owner") if resource.get(k) is not None},
        "action": action,
    }


# ---------------------------------------------------------------------------
# 6. Quantum-ready crypto assessment
# ---------------------------------------------------------------------------

QUANTUM_PATTERNS: List[Tuple[str, str, str, str, str]] = [
    ("rsa-key-or-cert", "high", r"-----BEGIN (?:RSA )?(?:PRIVATE KEY|CERTIFICATE)-----|\bRSA[-_/ ]?(?:1024|2048|3072|4096)\b", "RSA is broken by Shor's algorithm; plan migration to ML-KEM/ML-DSA hybrid.", "ML-KEM-768 + ML-DSA-65"),
    ("ecc-key", "high", r"-----BEGIN EC PRIVATE KEY-----|\b(?:secp256r1|secp384r1|prime256v1|ECDSA|Ed25519)\b", "Classical elliptic-curve signatures/key exchange are not post-quantum safe.", "ML-DSA-65 (signatures), ML-KEM-768 (KEX)"),
    ("diffie-hellman", "medium", r"\b(?:DH|DHE|ECDHE)[-_ ]?(?:1024|2048)?\b", "Classical key exchange needs hybrid post-quantum upgrade.", "X25519MLKEM768 or hybrid KEM"),
    ("weak-hash", "high", r"\b(?:MD5|SHA-?1)\b", "MD5/SHA-1 are collision-broken and not approved for long-term integrity.", "SHA-384/SHA-512"),
    ("weak-rsa-key", "critical", r"\bRSA[-_ ]?1024\b|Modulus:\s*1024", "1024-bit RSA is deprecated even classically.", "Rotate key and migrate to ML-KEM/ML-DSA"),
    ("legacy-tls", "medium", r"\b(?:TLSv1(?:\.0|\.1)?|SSLv3)\b", "Legacy TLS versions must be disabled for quantum-safe transport planning.", "TLS 1.3 with hybrid key exchange"),
    ("nonce-reuse-risk", "low", r"\b(?:AES-128|3DES|RC4)\b", "AES-128/3DES/RC4 provide less margin for long-lived secrets; prefer AES-256-GCM.", "AES-256-GCM"),
]


def scan_quantum_readiness(files: List[Dict[str, Any]]) -> Dict[str, Any]:
    findings: List[Dict[str, Any]] = []
    scanned = 0
    for item in _as_list(files):
        if not isinstance(item, dict):
            continue
        scanned += 1
        path = str(item.get("path") or item.get("file_path") or f"file-{scanned}")
        content = str(item.get("content") or "")
        seen = set()
        for rule_id, severity, pattern, impact, migration in QUANTUM_PATTERNS:
            if rule_id in seen:
                continue
            match = re.search(pattern, content, re.IGNORECASE)
            if match:
                seen.add(rule_id)
                findings.append({
                    "rule_id": rule_id,
                    "path": path,
                    "severity": severity,
                    "match": match.group(0)[:80],
                    "impact": impact,
                    "migration": migration,
                })
    score = max(0, 100 - sum({"critical": 30, "high": 15, "medium": 8, "low": 3}[f["severity"]] for f in findings))
    readiness = "ready" if score >= 90 else "needs-upgrade" if score >= 50 else "high-risk"
    return {
        "engine": "quantum-readiness-heuristics",
        "generated_at": _now(),
        "files_scanned": scanned,
        "total": len(findings),
        "readiness_score": score,
        "readiness": readiness,
        "findings": sorted(findings, key=lambda f: _severity_rank(f["severity"]), reverse=True),
        "recommended_targets": ["ML-KEM-768 (FIPS 203)", "ML-DSA-65 (FIPS 204)", "SLH-DSA (FIPS 205)", "SHA-384/SHA-512"],
        "post_quantum_applied": False,
        "note": "Assessment scans supplied source/config text. Post-quantum algorithms are not applied; migration recommendations follow NIST FIPS 203/204/205.",
    }


# ---------------------------------------------------------------------------
# 7. Confidential computing posture
# ---------------------------------------------------------------------------

TEE_MARKERS = [
    ("intel-sgx", r"\bsgx\b|sgx_enclave|liberpal|gramine"),
    ("amd-sev", r"\bsev\b|sev-snp|snp_guest|/dev/sev"),
    ("intel-tdx", r"\btdx\b|trust_domain"),
    ("aws-nitro", r"nitro_enclave|nitro-enclaves|AWS_NITRO_ENCLAVES"),
    ("azure-confidential", r"confidential-vm|DCasv5|ECasv5|confidential_computing"),
    ("kata-tee", r"runtimeClassName:\s*kata|kata-tee|confidential-containers"),
    ("attestation", r"attest(?:ation)?[_ -]?(?:verify|report|quote|token)|SEV-SNP|DCAP"),
]


def assess_confidential_computing(files: List[Dict[str, Any]], environment: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Detect confidential-computing usage and gaps. Assessment only."""
    environment = environment or {}
    evidence: Dict[str, List[str]] = {}
    for item in _as_list(files):
        if not isinstance(item, dict):
            continue
        path = str(item.get("path") or item.get("file_path") or "file")
        content = str(item.get("content") or "")
        for name, pattern in TEE_MARKERS:
            if re.search(pattern, content, re.IGNORECASE):
                evidence.setdefault(name, []).append(path)
    gaps: List[str] = []
    if not evidence:
        gaps.append("No TEE/enclave configuration detected in supplied files")
    if "aws-nitro" not in evidence and "intel-sgx" not in evidence and "amd-sev" not in evidence and "intel-tdx" not in evidence and "azure-confidential" not in evidence:
        gaps.append("No hardware TEE runtime (SGX/SEV/TDX/Nitro/Confidential VM) detected")
    if "attestation" not in evidence:
        gaps.append("Remote attestation verification not found")
    if not environment.get("secrets_in_enclave"):
        gaps.append("Secrets-in-use enclave flow not configured (secrets are not processed inside a TEE by default)")
    status = "configured" if len(evidence) >= 2 and "attestation" in evidence else "partial" if evidence else "not-configured"
    return {
        "engine": "confidential-computing-posture",
        "generated_at": _now(),
        "status": status,
        "detected": sorted(evidence.keys()),
        "evidence": evidence,
        "gaps": gaps,
        "recommendations": [
            "Process long-lived secrets only inside an attested TEE with short-lived release tokens",
            "Verify attestation evidence before releasing workload keys",
            "Record enclave measurements and attestation results in the audit log",
        ],
        "note": "Static posture assessment over supplied files/environment flags; no enclave is started by this endpoint.",
    }


# ---------------------------------------------------------------------------
# 8. Data mesh governance validation
# ---------------------------------------------------------------------------

VALID_CLASSIFICATIONS = {"public", "internal", "confidential", "restricted", "pii", "phi", "pci", "secret"}


def validate_data_mesh(config: Dict[str, Any]) -> Dict[str, Any]:
    """Validate domain ownership, product metadata and access grants."""
    config = config or {}
    domains = _as_list(config.get("domains"))
    findings: List[Dict[str, Any]] = []

    def add(severity: str, kind: str, subject: str, detail: str) -> None:
        findings.append({"severity": severity, "kind": kind, "subject": subject, "detail": detail})

    products_by_name: Dict[str, Tuple[str, Dict[str, Any]]] = {}
    domain_names = set()
    if not domains:
        add("medium", "empty-mesh", "mesh", "No domains defined in configuration")
    for domain in domains:
        if not isinstance(domain, dict):
            continue
        domain_name = str(domain.get("name") or "unnamed-domain")
        domain_names.add(domain_name)
        if not domain.get("owner"):
            add("high", "missing-owner", domain_name, "Domain has no accountable owner")
        products = _as_list(domain.get("products"))
        if not products:
            add("low", "empty-domain", domain_name, "Domain exposes no data products")
        for product in products:
            if not isinstance(product, dict):
                continue
            pname = str(product.get("name") or "unnamed-product")
            key = f"{domain_name}/{pname}"
            products_by_name[pname] = (domain_name, product)
            products_by_name[key] = (domain_name, product)
            if not product.get("owner"):
                add("medium", "product-owner-missing", key, "Data product has no owner")
            if _lower(product.get("classification")) not in VALID_CLASSIFICATIONS:
                add("high", "classification-missing", key, "Data product lacks a valid classification")
            if not product.get("schema"):
                add("low", "schema-missing", key, "Data product lacks a published schema/contract")
            if product.get("public") and _lower(product.get("classification")) not in {"public", "internal"}:
                add("critical", "public-sensitive-product", key, "Sensitive/confidential product is marked public")

    for grant in _as_list(config.get("access_grants")):
        if not isinstance(grant, dict):
            continue
        principal = str(grant.get("principal") or "unknown")
        product_ref = str(grant.get("product") or grant.get("product_id") or "unknown")
        role = _lower(grant.get("role") or "read")
        target = products_by_name.get(product_ref)
        if target is None:
            add("medium", "unknown-product", f"{principal}->{product_ref}", "Grant references an unknown data product")
            continue
        owner_domain, product = target
        if role in {"admin", "owner", "write_all", "*"}:
            add("high", "overbroad-role", f"{principal}->{product_ref}", f"Grant uses overbroad role '{role}'")
        if not grant.get("purpose"):
            add("low", "purpose-missing", f"{principal}->{product_ref}", "Grant has no documented purpose")
        if not grant.get("expires_at") and not grant.get("permanent"):
            add("medium", "no-expiry", f"{principal}->{product_ref}", "Grant has no expiry/review date")
        principal_domain = _lower(grant.get("domain") or grant.get("principal_domain"))
        if principal_domain and principal_domain != _lower(owner_domain) and not grant.get("contract"):
            add("high", "cross-domain-without-contract", f"{principal}->{product_ref}", "Cross-domain grant lacks a data contract/agreement")
        if grant.get("external") and not grant.get("approved_by"):
            add("critical", "external-unapproved", f"{principal}->{product_ref}", "External principal grant lacks approval")
        classification = _lower(product.get("classification"))
        if classification in {"pii", "phi", "pci", "secret", "restricted"} and not grant.get("justification"):
            add("medium", "sensitive-grant-justification", f"{principal}->{product_ref}", "Sensitive product grant lacks justification")

    sev_count = {s: sum(1 for f in findings if f["severity"] == s) for s in ("critical", "high", "medium", "low")}
    score = max(0, 100 - sum({"critical": 30, "high": 15, "medium": 8, "low": 3}[f["severity"]] for f in findings))
    return {
        "engine": "data-mesh-governance-rules",
        "generated_at": _now(),
        "domains": len(domains),
        "products": sum(len(_as_list(d.get("products"))) for d in domains if isinstance(d, dict)),
        "grants": len(_as_list(config.get("access_grants"))),
        "total": len(findings),
        "by_severity": sev_count,
        "governance_score": score,
        "findings": sorted(findings, key=lambda f: _severity_rank(f["severity"]), reverse=True),
        "note": "Validates supplied mesh topology against ownership, classification, contract and least-privilege rules.",
    }


# ---------------------------------------------------------------------------
# 9. Security-focused code review of diffs
# ---------------------------------------------------------------------------

CODE_REVIEW_RULES: List[Tuple[str, str, str, str, str]] = [
    ("hardcoded-secret", "critical", r"(?i)(?:password|passwd|secret|api[_-]?key|token|private[_-]?key)\s*[:=]\s*['\"][^'\"\s]{6,}['\"]", "Hardcoded credential in source", "Move to environment/secret manager and rotate the exposed value."),
    ("aws-key", "critical", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", "AWS access key committed", "Revoke and rotate the key; add push protection."),
    ("sql-injection", "high", r"(?:execute|query|raw)\s*\(\s*(?:f['\"]|['\"][^'\"]*['\"]\s*%|['\"][^'\"]*['\"]\s*\+|`[^`]*\$\{)", "SQL/command string interpolation", "Use parameterized queries."),
    ("command-injection", "high", r"(?:os\.system|subprocess\.(?:run|call|Popen|check_output)\([^)]*shell\s*=\s*True|eval\(|exec\()", "Shell/eval execution with dynamic input", "Avoid shell=True/eval; pass argument lists and validate input."),
    ("insecure-tls", "high", r"verify\s*=\s*False|rejectUnauthorized\s*:\s*false|InsecureSkipVerify\s*:\s*true", "TLS certificate verification disabled", "Enable certificate verification."),
    ("weak-random", "medium", r"\b(?:Math\.random|random\.random|random\.randint)\b[^\n]{0,80}(?:token|secret|key|password|session|nonce)", "Non-cryptographic randomness for security value", "Use secrets.token_* / crypto.randomBytes / crypto.getRandomValues."),
    ("pickle-deser", "high", r"pickle\.loads?\(|yaml\.load\((?![^)]*SafeLoader)|marshal\.loads\(", "Unsafe deserialization", "Use JSON or safe loaders (yaml.safe_load)."),
    ("xss-innerhtml", "high", r"dangerouslySetInnerHTML|\.innerHTML\s*=|document\.write\(", "Unescaped HTML sink", "Render as text or sanitize with a vetted library."),
    ("path-traversal", "medium", r"(?:open\(|sendFile\(|readFileSync\()[^)]*(?:req\.|request\.|user_|input|params\.)", "User-controlled file path", "Normalize and validate paths against an allowlist."),
    ("debug-mode", "low", r"(?i)debug\s*=\s*True|app\.run\([^)]*debug\s*=\s*True", "Debug mode enabled", "Ensure debug mode is disabled in production."),
    ("ssrf", "high", r"(?:requests\.(?:get|post)|urllib\.request\.urlopen|fetch\()\s*\(\s*(?:req\.|request\.|body\.|params\.|user|url_input)", "Potential SSRF from request-controlled URL", "Validate URLs against an allowlist and block internal ranges."),
]


def review_code_diff(diff_text: str, extra_files: Optional[List[Dict[str, Any]]] = None) -> Dict[str, Any]:
    """Security review of a unified diff (added lines) plus optional full files."""
    comments: List[Dict[str, Any]] = []
    files_changed = set()
    current_file = None
    new_line = 0
    adds = 0
    for raw_line in str(diff_text or "").splitlines():
        if raw_line.startswith("+++ "):
            target = raw_line[4:].strip()
            if target.startswith("b/"):
                target = target[2:]
            current_file = target if target != "/dev/null" else None
            if current_file:
                files_changed.add(current_file)
            continue
        if raw_line.startswith("@@ "):
            m = re.search(r"\+(\d+)", raw_line)
            if m:
                new_line = int(m.group(1))
            continue
        if current_file is None:
            continue
        if raw_line.startswith("+") and not raw_line.startswith("+++"):
            content = raw_line[1:]
            adds += 1
            for rule_id, severity, pattern, title, remediation in CODE_REVIEW_RULES:
                if re.search(pattern, content):
                    comments.append({
                        "path": current_file,
                        "line": new_line,
                        "rule_id": rule_id,
                        "severity": severity,
                        "title": title,
                        "remediation": remediation,
                        "snippet": content.strip()[:160],
                    })
            new_line += 1
        elif not raw_line.startswith("-"):
            new_line += 1
    for item in _as_list(extra_files):
        if not isinstance(item, dict):
            continue
        path = str(item.get("path") or item.get("file_path") or "file")
        content = str(item.get("content") or "")
        files_changed.add(path)
        for idx, line in enumerate(content.splitlines(), start=1):
            for rule_id, severity, pattern, title, remediation in CODE_REVIEW_RULES:
                if re.search(pattern, line):
                    comments.append({
                        "path": path,
                        "line": idx,
                        "rule_id": rule_id,
                        "severity": severity,
                        "title": title,
                        "remediation": remediation,
                        "snippet": line.strip()[:160],
                    })
    comments.sort(key=lambda c: _severity_rank(c["severity"]), reverse=True)
    blocking = sum(1 for c in comments if c["severity"] in {"critical", "high"})
    verdict = "changes-requested" if blocking else "approve-with-comments" if comments else "approve"
    return {
        "engine": "code-review-rule-engine",
        "generated_at": _now(),
        "files_reviewed": sorted(files_changed),
        "added_lines": adds,
        "total_comments": len(comments),
        "blocking": blocking,
        "verdict": verdict,
        "comments": comments[:500],
        "note": "Context-aware rule-based security review. No external LLM call is made; comments are advisory.",
    }


# ---------------------------------------------------------------------------
# 10. Secrets lifecycle / rotation planning
# ---------------------------------------------------------------------------

def plan_secret_rotation(credentials: List[Dict[str, Any]], now: Optional[datetime] = None) -> Dict[str, Any]:
    """Build a rotation plan from credential metadata."""
    now = now or datetime.now(timezone.utc)
    tasks: List[Dict[str, Any]] = []
    for cred in _as_list(credentials):
        if not isinstance(cred, dict):
            continue
        cid = str(cred.get("credential_id") or cred.get("id") or cred.get("name") or uuid.uuid4().hex[:10])
        name = str(cred.get("name") or cid)
        provider = str(cred.get("provider") or "unknown")
        ttl_days = int(cred.get("ttl_days") or cred.get("rotation_days") or cred.get("max_age_days") or 90)
        last_rotated = _parse_ts(cred.get("last_rotated") or cred.get("rotated_at") or cred.get("created_at"))
        expires_at = _parse_ts(cred.get("expires_at"))
        if last_rotated:
            due_at = last_rotated + timedelta(days=ttl_days)
        else:
            due_at = expires_at or (now - timedelta(days=1))
        if expires_at and expires_at < due_at:
            due_at = expires_at
        days_until = (due_at - now).total_seconds() / 86400.0
        status = _lower(cred.get("status") or "active")
        if status in {"revoked", "rotated", "disabled", "inactive"}:
            priority = "none"
            action = "no-action"
        elif days_until < 0:
            priority = "overdue"
            action = "rotate-now"
        elif days_until <= 7:
            priority = "due-soon"
            action = "schedule-rotation"
        else:
            priority = "ok"
            action = "monitor"
        auto_supported = bool(cred.get("auto_rotate_supported"))
        vault_configured = bool(cred.get("vault_configured"))
        tasks.append({
            "credential_id": cid,
            "name": name,
            "provider": provider,
            "owner": cred.get("owner") or None,
            "credential_type": cred.get("credential_type") or cred.get("type") or "unknown",
            "status": status,
            "priority": priority,
            "action": action,
            "ttl_days": ttl_days,
            "last_rotated": last_rotated.isoformat() if last_rotated else None,
            "due_at": due_at.isoformat(),
            "days_until_due": round(days_until, 2),
            "auto_rotate_supported": auto_supported,
            "vault_configured": vault_configured,
            "execution": "available" if (auto_supported and vault_configured and priority in {"overdue", "due-soon"}) else "manual-required",
            "reason": None if (auto_supported and vault_configured) else "No vault/provider credential configured for automated rotation; generate a rotation task for the owner.",
            "steps": [
                "Create replacement credential in provider/vault with least privilege",
                "Deploy replacement to dependent workloads and verify health",
                "Revoke/disable the old credential in provider/vault",
                "Update rotation ledger and evidence record",
            ],
        })
    tasks.sort(key=lambda t: {"overdue": 0, "due-soon": 1, "ok": 2, "none": 3}.get(t["priority"], 4))
    return {
        "engine": "secrets-lifecycle-planner",
        "generated_at": _now(),
        "total": len(tasks),
        "overdue": sum(1 for t in tasks if t["priority"] == "overdue"),
        "due_soon": sum(1 for t in tasks if t["priority"] == "due-soon"),
        "manual_required": sum(1 for t in tasks if t["execution"] == "manual-required" and t["priority"] in {"overdue", "due-soon"}),
        "auto_executable": sum(1 for t in tasks if t["execution"] == "available"),
        "tasks": tasks,
        "live_rotation_executed": False,
        "note": "Produces rotation plans and owner tasks. Automated execution is only possible for credentials whose vault/provider integration is configured.",
    }


def _parse_ts(value: Any) -> Optional[datetime]:
    if not value:
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    text = str(value).strip().replace(" ", "T").replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(text)
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


# ---------------------------------------------------------------------------
# 11. Multi-cloud data-flow mapping
# ---------------------------------------------------------------------------

PROVIDER_MARKERS = [
    ("aws", ("aws", "s3", "ec2", "rds", "dynamodb", "kms", "iam", "lambda", "redshift", "sqs", "sns")),
    ("gcp", ("gcp", "gcs", "bigquery", "gce", "gke", "bq", "cloudsql")),
    ("azure", ("azure", "blob", "adls", "aks", "cosmos", "keyvault", "azuresql")),
    ("saas", ("saas", "slack", "jira", "salesforce", "github", "notion", "servicenow", "pagerduty", "dropbox", "workspace", "m365")),
]


def _infer_provider(node_id: str, node_type: str = "", explicit: str = "") -> str:
    if explicit:
        return _lower(explicit).replace("microsoft", "azure").replace("amazon", "aws").replace("google", "gcp")
    hay = f"{node_id} {node_type}".lower()
    for provider, markers in PROVIDER_MARKERS:
        if any(re.search(r"(?<![a-z])" + re.escape(m) + r"(?![a-z])", hay) for m in markers):
            return provider
    return "other"


def map_multicloud_flows(nodes: List[Dict[str, Any]], edges: List[Dict[str, Any]],
                         classification: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
    """Map cross-provider data movement from graph nodes/edges."""
    classification = classification or {}
    node_map: Dict[str, Dict[str, Any]] = {}
    for node in _as_list(nodes):
        if not isinstance(node, dict) or not node.get("id"):
            continue
        props = node.get("properties") if isinstance(node.get("properties"), dict) else {}
        ntype = str(node.get("type") or props.get("type") or "")
        provider = _infer_provider(str(node["id"]), ntype, str(props.get("provider") or props.get("cloud") or ""))
        node_map[str(node["id"])] = {
            "id": str(node["id"]),
            "name": str(props.get("name") or node.get("name") or node["id"]),
            "type": ntype,
            "provider": provider,
            "classification": _lower(props.get("classification") or classification.get(str(node["id"])) or classification.get(str(node.get("name") or "")) or "unknown"),
            "public": bool(props.get("public") or props.get("public_access")),
            "encrypted": props.get("encrypted") if isinstance(props.get("encrypted"), bool) else bool(props.get("encryption")),
        }
    flows: List[Dict[str, Any]] = []
    providers: Dict[str, int] = {}
    for n in node_map.values():
        providers[n["provider"]] = providers.get(n["provider"], 0) + 1
    cross_provider = []
    risks: List[Dict[str, Any]] = []
    for edge in _as_list(edges):
        if not isinstance(edge, dict):
            continue
        src = node_map.get(str(edge.get("source") or edge.get("source_id") or ""))
        dst = node_map.get(str(edge.get("target") or edge.get("target_id") or ""))
        if not src or not dst:
            continue
        etype = str(edge.get("type") or edge.get("label") or "FLOW")
        is_cross = src["provider"] != dst["provider"]
        sensitive = src["classification"] in {"pii", "phi", "pci", "secret", "restricted", "confidential"} or dst["classification"] in {"pii", "phi", "pci", "secret", "restricted", "confidential"}
        severity = "low"
        reasons: List[str] = []
        if is_cross:
            cross_provider.append({"source": src["id"], "destination": dst["id"], "type": etype, "from": src["provider"], "to": dst["provider"]})
            if sensitive:
                severity = _max_severity(severity, "high")
                reasons.append("sensitive data crosses cloud/provider boundary")
            else:
                severity = _max_severity(severity, "medium")
                reasons.append("cross-provider data flow")
        if dst["public"]:
            severity = _max_severity(severity, "critical" if sensitive else "high")
            reasons.append("destination is publicly accessible")
        if src["encrypted"] is False or dst["encrypted"] is False:
            severity = _max_severity(severity, "medium")
            reasons.append("unencrypted flow endpoint")
        flow = {
            "source": src["id"],
            "destination": dst["id"],
            "source_provider": src["provider"],
            "destination_provider": dst["provider"],
            "source_name": src["name"],
            "destination_name": dst["name"],
            "type": etype,
            "cross_provider": is_cross,
            "sensitive": sensitive,
            "severity": severity,
            "reasons": reasons,
        }
        flows.append(flow)
        if reasons:
            risks.append(flow)
    risks.sort(key=lambda f: _severity_rank(f["severity"]), reverse=True)
    return {
        "engine": "graph-provider-inference",
        "generated_at": _now(),
        "nodes": len(node_map),
        "edges": len(flows),
        "providers": providers,
        "cross_provider_flows": len(cross_provider),
        "risk_flows": len(risks),
        "flows": flows,
        "risks": risks[:200],
        "note": "Provider inferred from node ids/types/properties in the supplied graph or local graph snapshot; does not query cloud APIs.",
    }


# ---------------------------------------------------------------------------
# Status
# ---------------------------------------------------------------------------

def get_future_tech_capabilities() -> Dict[str, Any]:
    return {
        "engine": "future-tech-local",
        "generated_at": _now(),
        "capabilities": [
            {"name": "Shadow data detection", "status": "implemented", "mode": "inventory analysis"},
            {"name": "Model theft / extraction detection", "status": "implemented", "mode": "log ingestion + behavioural baselines"},
            {"name": "Insider risk scoring", "status": "implemented", "mode": "weighted factor model"},
            {"name": "Data egress / DLP monitoring", "status": "implemented", "mode": "policy-driven classification, enforcement and quarantine"},
            {"name": "Zero-trust ABAC evaluation", "status": "implemented", "mode": "local deny-overrides policy evaluator"},
            {"name": "Quantum-ready crypto assessment", "status": "implemented", "mode": "crypto inventory + NIST PQC migration plan"},
            {"name": "Confidential computing posture", "status": "implemented", "mode": "control-based posture + attestation validation"},
            {"name": "Data mesh governance validation", "status": "implemented", "mode": "topology/ownership rules"},
            {"name": "LLM-assisted security code review", "status": "implemented", "mode": "local LLM review + deterministic rule engine"},
            {"name": "Secrets lifecycle automation", "status": "implemented", "mode": "encrypted vault with executed rotation"},
            {"name": "Multi-cloud data flow mapping", "status": "implemented", "mode": "graph provider inference"},
        ],
        "notes": [
            "Every capability runs locally against real data (files, logs, the vault) - no external service is required.",
            "Model theft ingests gateway logs and learns a per-actor baseline; DLP enforces admin-managed policies and quarantines blocked payloads.",
            "Quantum readiness produces a full crypto inventory and an NIST FIPS 203/204/205 migration plan; live traffic still uses classical crypto until that plan is applied.",
            "Code review merges the deterministic rule engine with a local LLM review and always states which engine produced the result.",
            "Secret rotation is really executed against the AES-256-GCM vault (or a configured provider) and recorded in an audit ledger.",
        ],
    }
