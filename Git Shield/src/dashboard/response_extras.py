"""Response extras (2026-12-28) - completes the response feature set.

Builds on the existing machinery (RotationTracker, remediation engine,
GitHubClient) to close the remaining QA gaps:

- POST /api/rotation/cases/from-finding/{finding_id}
    Semi-automated rotation: ONE call opens a pre-filled rotation case
    from a real finding (fingerprint/severity/repo/provider inferred from
    the finding + its credential_provider column). The analyst then drives
    the case through the existing rotation endpoints (status/notes) and
    the existing revokers (/api/remediation/execute). Automation stays
    analyst-confirmed on purpose: auto-revoking cloud keys can break
    production, so the platform prepares, the human approves.
- GET  /api/remediation/takedown-templates
    Platform-appropriate takedown/abuse channels + steps (GitHub, cloud
    providers, paste sites, registrar/hosting, general/legal).
- POST /api/remediation/takedown-draft
    Generates a ready-to-send takedown/abuse request DRAFT for a finding
    (subject, channels, description, redacted evidence, hashes, urgency,
    evidence-package references). The draft is NEVER auto-sent: a human
    files it (legally required accuracy + accountability).
- GET  /api/brand/tokens
    Configured brand/vendor tokens (BRAND_TOKENS env, comma-separated).
- GET  /api/brand/exposure?terms=a,b,c
    On-demand brand/vendor exposure check via the GitHub search API
    (requires GITHUB_TOKEN; max 5 terms per call; per-term honest status
    including rate-limit reporting; audited). Continuous scheduled sweeps
    are specified in docs/09-brand-vendor-monitoring.md.
"""
from __future__ import annotations

import os
from datetime import datetime, timezone
from typing import Any, Callable

from fastapi import Depends, HTTPException, Query
from fastapi.responses import JSONResponse

from .audit import write_audit
from .auth import require_analyst, require_viewer

# --------------------------------------------------------------------------
# brand tokens
# --------------------------------------------------------------------------


def _brand_tokens() -> list[str]:
    raw = os.getenv("BRAND_TOKENS", "")
    tokens = [t.strip() for t in raw.split(",") if t.strip()]
    return tokens[:20]


def _actor(user: dict) -> str:
    return str(user.get("id") or user.get("username") or "unknown")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


# --------------------------------------------------------------------------
# provider / credential inference for rotation cases
# --------------------------------------------------------------------------
_PROVIDER_HINTS = (
    ("aws", "AWS"), ("amazon", "AWS"), ("gcp", "GCP"), ("google", "Google"),
    ("azure", "Azure"), ("github", "GitHub"), ("ghp_", "GitHub"),
    ("slack", "Slack"), ("stripe", "Stripe"), ("twilio", "Twilio"),
    ("sendgrid", "SendGrid"), ("mailgun", "Mailgun"), ("openai", "OpenAI"),
    ("anthropic", "Anthropic"), ("npm", "npm"), ("pypi", "PyPI"),
    ("jwt", "JWT"), ("ssh", "SSH key"), ("pgp", "PGP key"),
    ("private key", "SSH/PGP key"), ("database", "Database"),
    ("postgres", "PostgreSQL"), ("mysql", "MySQL"), ("mongodb", "MongoDB"),
    ("redis", "Redis"), ("smtp", "SMTP"),
)


def _infer_provider(rule_id: str, rule_name: str, category: str) -> str:
    haystack = f"{rule_id} {rule_name} {category}".lower()
    for hint, provider in _PROVIDER_HINTS:
        if hint in haystack:
            return provider
    return "unknown"


def _infer_credential_type(rule_id: str, rule_name: str, category: str) -> str:
    cat = (category or "").lower()
    if "secret" in cat or "credential" in cat or "key" in cat:
        return "api_key"
    if "password" in cat:
        return "password"
    if "token" in cat:
        return "token"
    name = (rule_name or "").lower()
    if "key" in name:
        return "api_key"
    if "password" in name or "passwd" in name:
        return "password"
    if "token" in name:
        return "token"
    return "credential"


# --------------------------------------------------------------------------
# takedown templates (guidance - a human always files the request)
# --------------------------------------------------------------------------
TAKEDOWN_TEMPLATES = [
    {
        "id": "github_repo",
        "platform": "GitHub (public repository exposure)",
        "when_to_use": "A secret, token or confidential file was found in a PUBLIC GitHub repository.",
        "channels": [
            "GitHub Support abuse form: https://support.github.com/contact/abuse",
            "Repository owner: open a private security advisory / issue if contact is possible",
            "GitHub DMCA: https://github.com/contact/dmca (ONLY for copyrighted content)",
        ],
        "steps": [
            "Rotate/revoke the exposed credential FIRST (open a rotation case: POST /api/rotation/cases/from-finding/{id}) - removal alone does not un-leak it",
            "Record exact locations: repo, file path, commit SHA, blob URL",
            "Request removal AND history cleanup (or repo/private conversion) via the abuse form",
            "If the repo belongs to an organisation you do not control, also notify via GitHub's report-abuse flow",
            "Verify removal afterwards (re-scan) and keep the evidence package",
        ],
        "evidence": ["finding id + fingerprint", "file path + commit SHA", "redacted evidence excerpt", "evidence package ZIP (/api/reports/download)"],
    },
    {
        "id": "cloud_provider",
        "platform": "Cloud provider (AWS / GCP / Azure abuse)",
        "when_to_use": "A cloud credential (access key, service-account key, storage token) was exposed.",
        "channels": [
            "AWS: https://aws.amazon.com/support/contact/ (Account and billing support) + aws-security@amazon.com for abuse reports",
            "GCP: https://cloud.google.com/support/report-abuse",
            "Azure: https://azure.microsoft.com/en-us/support/support-options/ (abuse category)",
        ],
        "steps": [
            "Deactivate the exposed key in the provider console immediately",
            "Review cloud audit logs (CloudTrail / Cloud Audit Logs / Activity log) for misuse since exposure time",
            "File the abuse report with the exposure details + your containment actions",
            "Issue replacement credentials through your secret manager; never reuse the exposed value",
        ],
        "evidence": ["key id (partial, first 4-8 chars only)", "exposure window (exposure_at..detected_at)", "audit-log review summary", "rotation case id"],
    },
    {
        "id": "paste_site",
        "platform": "Paste site / gist / code-share",
        "when_to_use": "A secret or confidential document appeared on a paste site, gist or code-sharing platform.",
        "channels": [
            "The site's abuse/admin contact (most paste sites publish one)",
            "GitHub gists: abuse form (see github_repo template)",
            "Google search removal request if the paste is indexed (search engine removal tools)",
        ],
        "steps": [
            "Rotate the exposed secret FIRST",
            "Capture the URL + timestamp (do NOT redistribute the full secret)",
            "Send the removal request with redacted evidence only",
            "Request search-engine de-indexing if the content is indexed",
        ],
        "evidence": ["URL + capture timestamp", "redacted evidence excerpt", "file hash (sha256)"],
    },
    {
        "id": "registrar_hosting",
        "platform": "Registrar / hosting / domain abuse",
        "when_to_use": "Confidential content or credential-phishing material is hosted on infrastructure you can report (lookalike domains, phishing pages using your brand).",
        "channels": [
            "WHOIS abuse contact for the domain (registrars must publish one)",
            "Hosting provider abuse desk (from the IP/ASN of the host)",
            "Certificate Transparency monitoring for lookalike certs (optional hardening)",
        ],
        "steps": [
            "Document the URL, IP, ASN, WHOIS record and TLS certificate",
            "Send the abuse report to registrar AND hosting provider",
            "For phishing/brand impersonation, include your trademark/brand proof",
            "Track the abuse ticket; escalate via CERT/ICANN complaint channels if ignored",
        ],
        "evidence": ["WHOIS snapshot", "DNS/IP/ASN records", "screenshot references (no live credentials)", "brand token list"],
    },
    {
        "id": "general_legal",
        "platform": "General / legal channel",
        "when_to_use": "Sensitive data (PII, regulated data, contracts) is exposed and no platform-specific channel fits, or legal escalation is required.",
        "channels": [
            "Your legal/compliance team (GDPR breach-notification duties may apply - 72h clock)",
            "Data-protection authority notification where required",
            "Law-enforcement/cybercrime referral for malicious exposure",
        ],
        "steps": [
            "Preserve evidence (hash-chained ledger + evidence package) BEFORE notifying anyone",
            "Assess regulatory notification duties with legal (GDPR 72h, HIPAA, sector rules)",
            "Contain: rotate, revoke, restrict access",
            "Notify affected parties only per legal guidance",
        ],
        "evidence": ["evidence package ZIP", "audit ledger export", "timeline (exposure -> detection -> containment)"],
    },
]


def _pick_template(finding: dict, requested: str) -> dict | None:
    if requested:
        for t in TAKEDOWN_TEMPLATES:
            if t["id"] == requested:
                return t
        return None
    # auto-infer: WHERE the exposure lives decides the takedown target;
    # the credential's provider is secondary (rotation handles that side -
    # the github_repo template's step 1 opens the rotation case first).
    file_url = (finding.get("file_url") or "").lower()
    if any(p in file_url for p in ("pastebin", "ghostbin", "dpaste", "gist.github", "jsfiddle", "replit")):
        return TAKEDOWN_TEMPLATES[2]  # paste_site
    if finding.get("repo_full_name"):
        return TAKEDOWN_TEMPLATES[0]  # github_repo
    provider = (finding.get("credential_provider") or "").lower()
    if any(p in provider for p in ("aws", "gcp", "azure", "google")):
        return TAKEDOWN_TEMPLATES[1]  # cloud_provider
    return TAKEDOWN_TEMPLATES[4]      # general_legal


def _build_draft(finding: dict, template: dict, contact: str) -> dict:
    sev = str(finding.get("severity") or "medium").lower()
    urgency = {"critical": "URGENT - active exploitation risk", "high": "HIGH - same-day action requested",
               "medium": "MEDIUM - action within 72h requested", "low": "LOW - action within 7 days requested"}[sev]
    lines = [
        f"Subject: Takedown / abuse report - exposed credential in {finding.get('repo_full_name') or 'public exposure'} (finding #{finding.get('id')})",
        f"Platform: {template['platform']}",
        f"Channels: " + " | ".join(template["channels"]),
        "",
        "Description of exposure:",
        f"  - Repository/location: {finding.get('repo_full_name') or finding.get('file_url') or '(see evidence)'}",
        f"  - File path: {finding.get('file_path') or '(see evidence)'}",
        f"  - Commit SHA: {finding.get('commit_sha') or '(unknown)'}",
        f"  - Severity: {sev.upper()}   Risk score: {finding.get('risk_score', '-')}",
        f"  - Credential provider: {finding.get('credential_provider') or 'unknown'}",
        f"  - First observed: {finding.get('first_seen_at') or finding.get('detected_at') or '(unknown)'}",
        f"  - Redacted evidence excerpt: {str(finding.get('evidence_redacted') or '(redacted)')[:120]}",
        f"  - File hash (SHA-256): {finding.get('file_hash_sha256') or '(n/a)'}",
        f"  - Finding fingerprint: {finding.get('finding_fingerprint') or '(n/a)'}",
        "",
        "Requested action:",
        "  1. Remove/restrict the exposed content at the earliest opportunity",
        "  2. Preserve removal metadata for abuse-record purposes",
        "  3. Confirm once actioned (reference: finding fingerprint above)",
        "",
        "Containment already performed by reporter (state truthfully):",
        "  - Credential rotation case: see rotation tracker (case id attached if opened)",
        "  - Audit trail: hash-chained ledger entries available on request",
        "",
        f"Urgency: {urgency}",
        f"Reporter contact: {contact}",
        "",
        "Evidence attachments available:",
        "  - Evidence package ZIP: GET /api/reports/download (or compliance evidence export)",
        "  - Audit ledger export: GET /api/audit?entity_type=ip_access / finding events",
        "  - SARIF export for code-scanning platforms: GET /api/findings/export/... (analyst role)",
        "",
        "Legal note: this draft describes verified findings from an authorized",
        "monitoring deployment. Send only accurate statements; DMCA requests are",
        "for copyrighted material only - use the abuse channels for credential leaks.",
    ]
    return {
        "subject": lines[0].replace("Subject: ", "", 1),
        "platform": template["platform"],
        "channels": template["channels"],
        "urgency": urgency,
        "text": "\n".join(lines),
        "human_action_required": "A person must review, complete the containment line truthfully, and send this via the listed channels. GitShield never auto-files takedown requests.",
    }


# --------------------------------------------------------------------------
# registration
# --------------------------------------------------------------------------
def register_response_extras(app, get_db_connection: Callable) -> None:

    def _load_finding(conn, finding_id: int) -> dict:
        row = conn.execute(
            """SELECT f.id, f.finding_fingerprint, f.severity, f.status, f.file_path, f.file_url,
                      f.commit_sha, f.file_hash_sha256, f.evidence_redacted, f.risk_score,
                      f.rule_id, f.rule_name, f.category, f.credential_provider,
                      f.first_seen_at, f.detected_at, f.verified_live,
                      r.repo_full_name, u.github_username
               FROM findings f
               LEFT JOIN repositories r ON r.id = f.repository_id
               LEFT JOIN monitored_users u ON u.id = f.monitored_user_id
               WHERE f.id = ?""",
            (finding_id,),
        ).fetchone()
        return dict(row) if row is not None else {}

    # ---- semi-automated rotation: one call from a real finding ----------
    @app.post("/api/rotation/cases/from-finding/{finding_id}")
    def rotation_case_from_finding(
        finding_id: int,
        current_user: dict = Depends(require_analyst),
    ):
        """Open (or return) the rotation case for a finding, pre-filled from
        the finding record. Analyst-confirmed by design; drive the case via
        /api/rotation/cases/{id}/status and /note afterwards."""
        conn = get_db_connection()
        try:
            finding = _load_finding(conn, finding_id)
            if not finding:
                raise HTTPException(status_code=404, detail="finding not found")
            from ..scanner.rotation_tracker import RotationTracker
            tracker = RotationTracker(conn)
            provider = (finding.get("credential_provider") or "").strip() or \
                _infer_provider(finding.get("rule_id", ""), finding.get("rule_name", ""), finding.get("category", ""))
            cred_type = _infer_credential_type(
                finding.get("rule_id", ""), finding.get("rule_name", ""), finding.get("category", ""))
            result = tracker.open_case(
                finding_id=finding["id"],
                fingerprint=finding.get("finding_fingerprint") or f"fp-{finding['id']}",
                severity=finding.get("severity") or "medium",
                repository=finding.get("repo_full_name") or "",
                file_path=finding.get("file_path") or "",
                github_user=finding.get("github_username") or "",
                credential_type=cred_type,
                provider=provider,
                verified_live=bool(finding.get("verified_live")),
            )
            write_audit(conn, _actor(current_user), "rotation_case_opened", "rotation_case",
                        str(result.get("case_id", finding_id)),
                        {"finding_id": finding_id, "provider": provider,
                         "credential_type": cred_type, "result_status": result.get("status")})
            return {"finding_id": finding_id, "provider": provider,
                    "credential_type": cred_type, **result}
        finally:
            conn.close()

    # ---- takedown guidance ----------------------------------------------
    @app.get("/api/remediation/takedown-templates")
    def takedown_templates(current_user: dict = Depends(require_viewer)):
        """Platform-appropriate takedown/abuse channels + steps. Guidance
        only - a human always files the request."""
        return {"templates": TAKEDOWN_TEMPLATES, "total": len(TAKEDOWN_TEMPLATES)}

    @app.post("/api/remediation/takedown-draft")
    def takedown_draft(
        body: dict | None = None,
        current_user: dict = Depends(require_analyst),
    ):
        """Generate a ready-to-send takedown/abuse request DRAFT for a
        finding. Never auto-sent (accuracy + accountability are human
        duties); the draft marks the containment line for truthful
        completion by the reporter."""
        body = body or {}
        finding_id = body.get("finding_id")
        template_id = str(body.get("template_id") or "").strip()
        if finding_id is None:
            raise HTTPException(status_code=400, detail="finding_id is required")
        conn = get_db_connection()
        try:
            finding = _load_finding(conn, int(finding_id))
            if not finding:
                raise HTTPException(status_code=404, detail="finding not found")
            template = _pick_template(finding, template_id)
            if template is None:
                raise HTTPException(status_code=400,
                                    detail=f"unknown template_id: {template_id}")
            contact = os.getenv("IRM_EMAIL_TO", "") or _actor(current_user)
            draft = _build_draft(finding, template, contact)
            write_audit(conn, _actor(current_user), "takedown_draft_generated", "remediation",
                        str(finding_id),
                        {"template": template["id"], "platform": template["platform"],
                         "urgency": draft["urgency"]})
            return {
                "finding_id": finding_id,
                "template": template,
                "draft": draft,
                "evidence_refs": {
                    "finding_fingerprint": finding.get("finding_fingerprint"),
                    "file_hash_sha256": finding.get("file_hash_sha256"),
                    "evidence_package": "GET /api/reports/download (or compliance evidence export)",
                    "audit_trail": "GET /api/audit",
                },
            }
        finally:
            conn.close()

    # ---- brand / vendor exposure ----------------------------------------
    @app.get("/api/brand/tokens")
    def brand_tokens(current_user: dict = Depends(require_viewer)):
        tokens = _brand_tokens()
        return {
            "tokens": tokens,
            "configured": bool(tokens),
            "source": "BRAND_TOKENS env (comma-separated)",
            "note": "On-demand exposure checks: GET /api/brand/exposure?terms=... (needs GITHUB_TOKEN). "
                    "Continuous-sweep design: docs/09-brand-vendor-monitoring.md",
        }

    @app.get("/api/brand/exposure")
    def brand_exposure(
        terms: str = Query("", description="comma-separated brand/vendor terms; empty = configured BRAND_TOKENS"),
        current_user: dict = Depends(require_analyst),
    ):
        token_list = [t.strip() for t in terms.split(",") if t.strip()] or _brand_tokens()
        if not token_list:
            return {
                "checked_at": _now(), "results": [],
                "message": "No brand tokens configured. Set BRAND_TOKENS in .env or pass ?terms=a,b,c "
                           "(max 5 terms per call). Nothing was checked - nothing is simulated.",
            }
        gh_token = (os.getenv("GITHUB_TOKEN") or os.getenv("GITHUB_API_TOKEN") or "").strip()
        if not gh_token:
            raise HTTPException(
                status_code=400,
                detail="GITHUB_TOKEN is not configured - brand exposure checks run against the real "
                       "GitHub search API and will not be faked. Set GITHUB_TOKEN in .env and restart.",
            )
        token_list = token_list[:5]  # search quota politeness
        from ..scanner.github_client import GitHubClient
        client = GitHubClient(gh_token)
        results = []
        for term in token_list:
            entry: dict[str, Any] = {"term": term}
            try:
                data = client._get(
                    "https://api.github.com/search/repositories",
                    {"q": f"{term} in:name,description", "per_page": 5},
                )
                entry["status"] = "ok"
                entry["total_count"] = data.get("total_count", 0)
                entry["top"] = [
                    {"full_name": r.get("full_name"), "html_url": r.get("html_url"),
                     "stars": r.get("stargazers_count"), "pushed_at": r.get("pushed_at")}
                    for r in (data.get("items") or [])[:5]
                ]
            except Exception as exc:  # rate limit / network / auth - honest per-term status
                msg = str(exc)
                entry["status"] = "rate_limited" if ("403" in msg or "429" in msg) else "error"
                entry["error"] = msg[:200]
            results.append(entry)
        conn = get_db_connection()
        try:
            write_audit(conn, _actor(current_user), "brand_exposure_check", "brand",
                        _now(), {"terms": token_list,
                                 "statuses": [r.get("status") for r in results]})
        finally:
            conn.close()
        return {
            "checked_at": _now(),
            "terms_requested": token_list,
            "results": results,
            "note": "Real GitHub search API results only. Search quota: ~30 req/min authenticated - "
                    "max 5 terms per call. Rate-limited terms are reported honestly, never retried with invented data.",
        }
