"""Generate GitShield Architecture PPTX using python-pptx."""

from pptx import Presentation
from pptx.util import Inches, Pt
from pptx.util import Emu
from pptx.dml.color import RGBColor
from pptx.enum.text import PP_ALIGN

# Colors
DARK_BLUE = RGBColor(0x1A, 0x23, 0x7E)
BLUE = RGBColor(0x30, 0x3F, 0x9F)
LIGHT_BLUE = RGBColor(0xE8, 0xEA, 0xF6)
GREEN = RGBColor(0x00, 0xC8, 0x53)
RED = RGBColor(0xFF, 0x00, 0x00)
WHITE = RGBColor(0xFF, 0xFF, 0xFF)
GRAY = RGBColor(0x64, 0x74, 0x8B)


def add_title_slide(prs):
    slide = prs.slides.add_slide(prs.slide_layouts[0])
    title = slide.shapes.title
    subtitle = slide.placeholders[1]
    title.text = "GitShield"
    subtitle.text = "Enterprise Data Leakage Detection & IRM Alerting Platform\n\nPresented by: Security Engineering Team\nDate: November 2026"


def add_title_and_content(prs, title_text, bullets):
    slide = prs.slides.add_slide(prs.slide_layouts[1])
    slide.shapes.title.text = title_text
    body = slide.placeholders[1]
    body.text = bullets[0]
    for bullet in bullets[1:]:
        p = body.text_frame.add_paragraph()
        p.text = bullet
        p.level = 0
    return slide


def build_pptx(slides_content, output_path):
    prs = Presentation()
    prs.slide_width = Inches(13.333)
    prs.slide_height = Inches(7.5)

    for title, bullets in slides_content:
        slide = prs.slides.add_slide(prs.slide_layouts[1])
        slide.shapes.title.text = title
        body = slide.placeholders[1]
        if bullets:
            body.text = bullets[0]
            for bullet in bullets[1:]:
                p = body.text_frame.add_paragraph()
                p.text = bullet
                p.level = 0

    prs.save(output_path)
    print(f"Created {output_path}")


if __name__ == "__main__":
    slides_content = [
        ("GitShield", [
            "Enterprise Data Leakage Detection & IRM Alerting Platform",
            "Presented by: Security Engineering Team",
            "Date: November 2026",
        ]),
        ("Problem Statement", [
            "Company users publish public GitHub repositories containing customer data,",
            "company confidential information, secrets, and private keys.",
            "Leaks persist, are copied, renamed, or reappear across forks.",
            "No visibility into data exposure or automated IRM notification.",
        ]),
        ("Solution Overview", [
            "Monitor approved company users' public GitHub accounts continuously.",
            "Detect customer data, company confidential data, secrets, and leakage.",
            "Track SHA-256 file hashes, metadata, and changes over time.",
            "Alert IRM team with identified user, referenced user, and evidence.",
            "100% open source - zero licensing cost.",
        ]),
        ("Architecture - Core Components", [
            "Inventory/Scheduler -> GitHub Connector -> Scanner/DLP Engine",
            "Hash Tracker -> Metadata DB + Audit Log -> Notification Service",
            "Dashboard/API for triage; optional dark web threat intel adapter.",
            "Kubernetes CronJob + Helm chart for production deployment.",
        ]),
        ("Detection - All Data Categories", [
            "Secrets: AWS keys, GitHub tokens, private keys, passwords",
            "Customer Data: Customer IDs, emails, account references",
            "Company Confidential: Internal domains, project codenames",
            "Sensitive Files: .env, .pem, DB dumps, backups",
            "ML-powered detection (TF-IDF + Random Forest)",
            "Regex rules + Shannon entropy analysis",
        ]),
        ("Hash Tracking & Change Detection", [
            "SHA-256 file hash per file snapshot.",
            "Finding fingerprint for deduplication across scans.",
            "Snapshot states: new, unchanged, modified, deleted, renamed.",
            "Append-only audit log for scan/finding/alert/analyst events.",
        ]),
        ("Alerting - IRM Notification", [
            "Channels: Email, Slack, Teams, SIEM webhook, Console.",
            "Payload: finding ID, severity, user, repo, file, commit, hash, redacted evidence.",
            "Escalation: Critical < 15 min, High < 1 hour, Medium same day.",
            "Ticketing: Jira & ServiceNow auto-ticket creation for high/critical.",
        ]),
        ("SIEM Integrations", [
            "Splunk HEC JSON format.",
            "Microsoft Sentinel CEF + native JSON.",
            "Elastic Common Schema (ECS) JSON.",
            "Prometheus-compatible /api/metrics endpoint.",
        ]),
        ("Dark Web Monitoring (Approved Providers)", [
            "MISP, CSV, STIX 2.1 threat intel import.",
            "No unauthorized crawling or illicit marketplace access.",
            "Correlate dark web alerts with GitHub findings via file hash.",
            "Legal/compliance review required before enabling.",
        ]),
        ("Compliance & Governance", [
            "Legal/HR/privacy approval before monitoring.",
            "Data minimization and redaction of evidence.",
            "RBAC (viewer/analyst/admin) + OAuth2/SSO dashboard.",
            "GitHub API ToS and rate-limit compliance.",
        ]),
        ("Roadmap & Next Steps (All 7 Phases Complete)", [
            "Phase 1: AI-Powered Secret Detection (ML/TF-IDF/Random Forest)",
            "Phase 2: Push Protection (pre-commit/push scanning)",
            "Phase 3: Dark Web Monitoring (MISP/STIX/CSV correlation)",
            "Phase 4: DSPM Data Discovery (data asset classification)",
            "Phase 5: SLA Tracking (MTTD/MTTR metrics)",
            "Phase 6: On-Call & Escalation (rotations, escalation policies)",
            "Phase 7: Post-Incident Review (postmortems, lessons learned)",
        ]),
        ("Mobile App & Browser Extension", [
            "Mobile App: React Native dashboard for IRM on-the-go.",
            "Browser Extension: Chrome/Firefox/Edge real-time scanning.",
            "View findings, triage, and manage from anywhere.",
        ]),
        ("Compliance & Governance", [
            "Legal/HR/privacy approval before monitoring.",
            "Data minimization and redaction of evidence.",
            "RBAC (viewer/analyst/admin) + OAuth2/SSO dashboard.",
            "GitHub API ToS and rate-limit compliance.",
        ]),
        ("Why Choose GitShield?", [
            "Monitor personal GitHub accounts (commercial tools don't).",
            "Zero licensing cost - completely free.",
            "SHA-256 hash tracking for change detection.",
            "Dark web correlation with threat intel.",
            "100% open source - full data ownership.",
        ]),
    ]
    out = "slides/GitShield_Presentation.pptx"
    build_pptx(slides_content, out)