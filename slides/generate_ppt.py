"""Generate architecture-deck.pptx from the project content.

Run: .venv\\Scripts\\python slides/generate_ppt.py
"""
from pathlib import Path
from pptx import Presentation
from pptx.util import Inches, Pt


def add_title_slide(prs, title, subtitle):
    slide = prs.slides.add_slide(prs.slide_layouts[0])
    slide.shapes.title.text = title
    slide.placeholders[1].text = subtitle


def add_bullets_slide(prs, title, bullets):
    slide = prs.slides.add_slide(prs.slide_layouts[1])
    slide.shapes.title.text = title
    tf = slide.placeholders[1].text_frame
    tf.clear()
    for i, b in enumerate(bullets):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        p.text = b
        p.font.size = Pt(18)
        p.level = 0


def main():
    prs = Presentation()
    add_title_slide(prs, "GitShield", "Architecture, Data Flow, Roadmap - Build from Scratch\nSecurity/IRM MVP Package")

    add_bullets_slide(prs, "1. Problem & Objective", [
        "Monitor approved company users' public GitHub accounts/repos.",
        "Detect customer data, company confidential data, secrets, and leakage.",
        "Track SHA-256 hashes, metadata, changes, and audit logs.",
        "Alert IRM with identified user and referenced context.",
    ])
    add_bullets_slide(prs, "2. Scope & Policy (Step 1,7)", [
        "In scope: approved users, public repos/files/metadata.",
        "Out of scope (MVP): private repos without authorization, illicit dark-web crawling.",
        "Requires legal/HR/privacy approval, policy, data minimization, retention.",
        "RBAC, encryption, audit logging, GitHub API ToS compliance.",
    ])
    add_bullets_slide(prs, "3. Architecture Components", [
        "Inventory/Scheduler -> GitHub Connector -> Scanner/DLP -> Hash Tracker.",
        "Metadata DB + Audit Log/SIEM for evidence and traceability.",
        "Notification Service: Email/Slack/Teams/Ticketing to IRM.",
        "Dashboard/API for triage; optional approved threat-intel adapter.",
    ])
    add_bullets_slide(prs, "4. Data Flow & Change Tracking (Step 3,4)", [
        "Fetch public repos/files -> filter -> compute SHA-256 -> run rules.",
        "Compare snapshots: new/unchanged/modified/deleted/renamed.",
        "Create finding fingerprint for dedupe; store metadata and audit event.",
        "New/high severity -> redact evidence -> alert IRM.",
    ])
    add_bullets_slide(prs, "5. Detection Rules (Step 2)", [
        "Secrets: AWS keys, tokens, private keys - Critical/High.",
        "Customer/PII: customer IDs, emails, account refs - High/Medium.",
        "Company confidential: internal domains, codenames - Medium/High.",
        "Methods: regex, allowlists, hash tracking; optional Gitleaks/TruffleHog.",
    ])
    add_bullets_slide(prs, "6. Alerting & IRM Workflow (Step 3)", [
        "Payload: finding ID, severity, user, repo, file, commit, hash, redacted evidence.",
        "Channels: Email/Slack/Teams/ticket; escalation by severity.",
        "Triage: Validate -> Classify -> Contain -> Assess Impact -> Remediate -> Close.",
        "Statuses: new, triaged, notified, remediated, false_positive, reopened.",
    ])
    add_bullets_slide(prs, "7. Dark Web Monitoring (Step 6)", [
        "Use approved threat-intelligence/dark-web provider APIs only.",
        "No unauthorized crawling or illicit marketplace access.",
        "Correlate provider alerts with GitHub findings and user inventory.",
        "Store only approved indicators/metadata; legal review required.",
    ])
    add_bullets_slide(prs, "8. Roadmap", [
        "Phase 0: Governance, scope, rules. Phase 1: MVP scanner+DB+alerts.",
        "Phase 2: Pilot tuning, dashboard. Phase 3: Production hardening/SIEM.",
        "Phase 4: Advanced DLP/Gitleaks/history. Phase 5: Dark web correlation.",
        "Metrics: MTTD, MTTR, false-positive rate, reopened findings.",
    ])
    add_bullets_slide(prs, "9. MVP Deliverables", [
        "Docs: A-Z, architecture, DFD, roadmap, dark web, runbook.",
        "Code: Python scanner, SHA-256 hashing, SQLite schema, notifier, dashboard.",
        "Config: .env.example, config.example.yaml, rule allowlists.",
        "Next: legal approval, configure token/channels, pilot scan, tune rules.",
    ])

    out = Path(__file__).resolve().parent / "architecture-deck.pptx"
    prs.save(str(out))
    print(f"Created {out}")


if __name__ == "__main__":
    main()