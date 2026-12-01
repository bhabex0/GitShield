#!/usr/bin/env python3
"""
Generate GitShield Demo PDF - Professional presentation document
for executive review and IRM team presentation.
"""

from reportlab.lib.pagesizes import letter, A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.lib import colors
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
    HRFlowable, PageBreak, Image, ListFlowable, ListItem
)
from reportlab.lib.enums import TA_LEFT, TA_CENTER, TA_JUSTIFY, TA_RIGHT
from datetime import datetime


def build_demo_pdf(output_path="GitShield_Demo_Report.pdf"):
    """Generate a comprehensive PDF demo report."""

    doc = SimpleDocTemplate(
        output_path,
        pagesize=A4,
        leftMargin=0.7 * inch,
        rightMargin=0.7 * inch,
        topMargin=0.7 * inch,
        bottomMargin=0.7 * inch,
        title="GitShield - Demo Report",
        author="Security Engineering Team",
    )

    styles = getSampleStyleSheet()

    title_style = ParagraphStyle(
        "CustomTitle",
        parent=styles["Title"],
        fontSize=28,
        textColor=colors.HexColor("#1A237E"),
        spaceAfter=10,
        alignment=TA_CENTER,
    )

    subtitle_style = ParagraphStyle(
        "Subtitle",
        parent=styles["Heading2"],
        fontSize=16,
        textColor=colors.HexColor("#303F9F"),
        alignment=TA_CENTER,
        spaceAfter=20,
    )

    h1_style = ParagraphStyle(
        "H1",
        parent=styles["Heading1"],
        fontSize=18,
        textColor=colors.HexColor("#1A237E"),
        spaceBefore=16,
        spaceAfter=8,
    )

    h2_style = ParagraphStyle(
        "H2",
        parent=styles["Heading2"],
        fontSize=14,
        textColor=colors.HexColor("#303F9F"),
        spaceBefore=12,
        spaceAfter=6,
    )

    body_style = ParagraphStyle(
        "Body",
        parent=styles["BodyText"],
        fontSize=10,
        leading=14,
        alignment=TA_JUSTIFY,
        spaceAfter=8,
    )

    bullet_style = ParagraphStyle(
        "Bullet",
        parent=styles["BodyText"],
        fontSize=10,
        leading=14,
        leftIndent=20,
        bulletIndent=4,
        spaceAfter=4,
    )

    small_style = ParagraphStyle(
        "Small",
        parent=styles["BodyText"],
        fontSize=8,
        color=colors.HexColor("#64748B"),
        spaceAfter=4,
    )

    story = []

    # Title Page
    story.append(Paragraph("GitShield", title_style))
    story.append(Spacer(1, 12))
    story.append(
        Paragraph(
            "Enterprise Data Leakage Detection & IRM Alerting Platform",
            subtitle_style,
        )
    )
    story.append(Spacer(1, 20))

    demo_info = Table(
        [
            ["Project", "GitShield - Open Source Data Leakage Monitor"],
            ["Version", "0.2.0"],
            ["License", "Open Source (MIT)"],
            ["Demo Date", datetime.now().strftime("%Y-%m-%d")],
            ("Prepared by", "Security Engineering Team"),
            ("Target Audience", "IRM Team, Security Leadership, Executive Leadership"),
        ],
        colWidths=[1.6 * inch, 4.9 * inch],
    )
    demo_info.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#303F9F")),
                ("TEXTCOLOR", (0, 0), (0, -1), colors.white),
                ("BACKGROUND", (1, 0), (1, -1), colors.HexColor("#F5F5F5")),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#BDBDBD")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("PADDING", (0, 0), (-1, -1), 8),
            ]
        )
    )
    story.append(demo_info)
    story.append(Spacer(1, 30))

    story.append(HRFlowable(width="100%", thickness=2, color=colors.HexColor("#303F9F")))
    story.append(Spacer(1, 20))

    story.append(Paragraph("Executive Summary", h1_style))
    story.append(
        Paragraph(
            "GitShield is an open-source, self-hosted platform that continuously monitors "
            "company users' public GitHub accounts and repositories for customer data "
            "exposure, company confidential information, secrets, and data leakage. "
            "It alerts the IRM (Incident Response Management) team with full evidence, "
            "SHA-256 file hashes, metadata, and audit logs—enabling fast detection, "
            "triage, and remediation of data leaks before they become costly incidents.",
            body_style,
        )
    )
    story.append(Spacer(1, 10))

    story.append(Paragraph("Key Capabilities", h2_style))
    story.append(
        Paragraph(
            "Monitor approved company users' public GitHub accounts continuously<br/>"
            "Detect customer data, company secrets, PII, and confidential information<br/>"
            "SHA-256 file hash tracking for change detection and file integrity<br/>"
            "Real-time IRM alerts via email, Slack, Teams, or SIEM webhook<br/>"
            "Compliance reporting (GDPR, SOC2 Type II, HIPAA)<br/>"
            "Mobile dashboard and browser extension for on-the-go triage",
            bullet_style,
        )
    )
    story.append(Spacer(1, 16))

    # Problem Statement
    story.append(Paragraph("The Problem", h1_style))
    story.append(
        Paragraph(
            "Company users frequently publish public GitHub repositories containing "
            "customer data, company confidential information, API keys, private keys, "
            "and other sensitive information. Once published, this data persists in "
            "git history indefinitely—even after files are deleted. Without active "
            "monitoring, leaks can remain undetected for months, exposing customer "
            "data, proprietary code, and credentials to malicious actors.",
            body_style,
        )
    )
    story.append(Spacer(1, 10))

    story.append(Paragraph("Common Leak Scenarios", h2_style))
    story.append(
        Paragraph(
            "AWS access keys and secret keys in environment files<br/>"
            "GitHub personal access tokens in CI/CD configuration files<br/>"
            "Customer IDs and account numbers in export scripts<br/>"
            "Private keys (RSA, EC, OpenSSH) in configuration files<br/>"
            "Customer emails and PII in export scripts and documentation<br/>"
            "Internal domain names and API endpoints in documentation",
            bullet_style,
        )
    )
    story.append(Spacer(1, 16))

    # Demo Findings Example
    story.append(Paragraph("Demo Findings Example", h1_style))
    story.append(
        Paragraph(
            "The following example demonstrates a typical scan result from the "
            "GitShield demo environment. A monitored user accidentally committed "
            "three files containing sensitive data to a public GitHub repository. "
            "GitShield detected all four findings within seconds of the scan starting.",
            body_style,
        )
    )
    story.append(Spacer(1, 8))

    findings_data = [
        ["Severity", "Rule", "Repo", "File", "Evidence (Redacted)", "File Hash (SHA-256)"],
        ["Critical", "AWS Access Key", "demo-user/public-scripts", "config/prod.env",
         "AKIA****EXAMPLE", "a1b2c3d4..."],
        ["High", "Customer ID Pattern", "demo-user/public-scripts", "scripts/export.py",
         "CUST-****456", "9d966683..."],
        ["Medium", "Email Address", "demo-user/public-scripts", "scripts/export.py",
         "client@example.com", "d8aa7e85..."],
        ["Medium", "Internal Domain", "demo-user/public-scripts", "README.md",
         "api.internal.company.example", "b497ca6e..."],
    ]

    t = Table(
        findings_data,
        colWidths=[0.75 * inch, 1.1 * inch, 1.2 * inch, 1.4 * inch, 1.5 * inch, 1.2 * inch],
    )
    t.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1A237E")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("BACKGROUND", (0, 1), (-1, -1), colors.HexColor("#F5F5F5")),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#90A4AE")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 7.5),
                ("LEFTPADDING", (0, 0), (-1, -1), 4),
                ("RIGHTPADDING", (0, 0), (-1, -1), 4),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ]
        )
    )
    story.append(t)
    story.append(Spacer(1, 16))

    # Risk Assessment
    story.append(Paragraph("Risk Assessment", h2_style))
    risk_data = [
        ["Severity", "Count", "Risk Level"],
        ["Critical", "1", "Immediate action required"],
        ["High", "1", "Action within 24 hours"],
        ["Medium", "2", "Action within 72 hours"],
        ["Low", "0", "No immediate action"],
    ]

    t2 = Table(risk_data, colWidths=[1.2 * inch, 0.8 * inch, 2.5 * inch])
    t2.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1A237E")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("BACKGROUND", (0, 1), (-1, -1), colors.HexColor("#F5F5F5")),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#90A4AE")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 9),
                ("LEFTPADDING", (0, 0), (-1, -1), 4),
                ("RIGHTPADDING", (0, 0), (-1, -1), 4),
            ]
        )
    )
    story.append(t2)
    story.append(Spacer(1, 16))

    # Key Features
    story.append(Paragraph("Key Features", h1_style))

    features = [
        ("SHA-256 Hash Tracking",
         "Every file is hashed with SHA-256. Changes, renames, and re-uploads are "
         "detected automatically, providing tamper-evident tracking."),
        ("Finding Fingerprint Deduplication",
         "Each finding gets a stable fingerprint so repeat detections of the same "
         "issue are consolidated, not duplicated."),
        ("Change Detection",
         "Snapshot states (new, unchanged, modified, deleted, renamed) track how "
         "each file evolves across scans."),
        ("IRM Notification Payload",
         "Each alert includes identified company user, GitHub user, repo, file path, "
         "commit SHA, redacted evidence, hash, first/last seen timestamps, and "
         "recommended action."),
        ("Dark Web Correlation",
         "Approved threat intelligence providers (MISP, CSV, STIX) correlate GitHub "
         "findings with dark web exposures."),
        ("NHI Governance",
         "Non-human identities (API keys, OAuth tokens, service accounts) are "
         "tracked with ownership, rotation schedules, and revocation workflows."),
    ]

    for title_text, desc_text in features:
        story.append(Paragraph(f"<b>{title_text}</b>", h2_style))
        story.append(Paragraph(desc_text, body_style))
        story.append(Spacer(1, 6))

    # Compliance Reporting
    story.append(Paragraph("Compliance Reporting", h1_style))
    story.append(
        Paragraph(
            "GitShield includes built-in compliance report generators for major "
            "regulatory frameworks. Each report includes findings summary, audit "
            "trails, and recommendations.",
            body_style,
        )
    )
    story.append(Spacer(1, 8))

    compliance_data = [
        ["Framework", "Coverage", "Key Coverage Areas"],
        ["GDPR", "Full", "Personal data exposure, breach notification, data minimization"],
        ["SOC2 Type II", "Full", "Access controls, audit logging, security monitoring"],
        ["HIPAA", "Full", "PHI detection, access controls, audit trails"],
        ["PCI-DSS", "Planned", "Cardholder data protection, encryption key management"],
        ["ISO 27001", "Planned", "Information security management, risk assessment"],
    ]

    t3 = Table(
        compliance_data, colWidths=[1.5 * inch, 1 * inch, 4.2 * inch]
    )
    t3.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1A237E")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("BACKGROUND", (0, 1), (-1, -1), colors.HexColor("#F5F5F5")),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#90A4AE")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("LEFTPADDING", (0, 0), (-1, -1), 4),
                ("RIGHTPADDING", (0, 0), (-1, -1), 4),
            ]
        )
    )
    story.append(t3)
    story.append(Spacer(1, 20))

    # Competitive Advantage
    story.append(Paragraph("Competitive Advantage", h1_style))
    story.append(
        Paragraph(
            "Compared to commercial DLP and secret scanning tools, GitShield offers "
            "unique advantages at no cost:",
            body_style,
        )
    )
    story.append(Spacer(1, 8))

    comp_data = [
        ["Feature", "GitShield", "Commercial Tools"],
        ["Personal GitHub Monitoring", "Yes", "No"],
        ["SHA-256 Hash Tracking", "Yes", "No"],
        ["Dark Web Correlation", "Yes (Open Source)", "Limited / Paid"],
        ["Compliance Reports", "Yes (Included)", "Paid Add-on"],
        ["License Cost", "$0", "$50-99/user/month"],
        ["Deployment", "Self-hosted / Docker / K8s", "SaaS or Enterprise Install"],
    ]

    t4 = Table(
        comp_data, colWidths=[1.7 * inch, 1.6 * inch, 2.4 * inch]
    )
    t4.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1A237E")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("BACKGROUND", (0, 1), (-1, -1), colors.HexColor("#F5F5F5")),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#90A4AE")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 7.5),
                ("LEFTPADDING", (0, 0), (-1, -1), 4),
                ("RIGHTPADDING", (0, 0), (-1, -1), 4),
            ]
        )
    )
    story.append(t4)
    story.append(Spacer(1, 20))

    # Deployment Options
    story.append(Paragraph("Deployment Options", h1_style))
    story.append(
        Paragraph(
            "GitShield can be deployed in minutes using Docker, Kubernetes, or "
            "directly on any Python-compatible host.",
            body_style,
        )
    )
    story.append(Spacer(1, 8))

    deploy_data = [
        ["Method", "Command", "Use Case"],
        ["Docker", "docker build -t github-leak-monitor .\ndocker run -d github-leak-monitor", "Quick test, single host"],
        ["Helm", "helm install github-leak-monitor ./helm", "Kubernetes cluster"],
        ["Raw Python", "pip install -r requirements.txt\npython -m src.main --config config.yaml", "Development, small team"],
    ]

    t4 = Table(deploy_data, colWidths=[1.2 * inch, 2.6 * inch, 2.9 * inch])
    t4.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1A237E")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("BACKGROUND", (0, 1), (-1, -1), colors.HexColor("#F5F5F5")),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#90A4AE")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 7.5),
                ("LEFTPADDING", (0, 0), (-1, -1), 4),
                ("RIGHTPADDING", (0, 0), (-1, -1), 4),
            ]
        )
    )
    story.append(t4)
    story.append(Spacer(1, 20))

    # Quick Start
    story.append(Paragraph("Get Started in 5 Minutes", h1_style))
    story.append(
        Paragraph(
            "1. Configure GitHub token and approved usernames in "
            "src/config.example.yaml",
            body_style,
        )
    )
    story.append(
        Paragraph(
            "2. Initialize database: python -m src.main --init-db "
            "--config src/config.example.yaml",
            body_style,
        )
    )
    story.append(
        Paragraph(
            "3. Run scan: python -m src.main --config src/config.example.yaml",
            body_style,
        )
    )
    story.append(
        Paragraph(
            "4. Start dashboard: uvicorn src.dashboard.app:app --port 8080",
            body_style,
        )
    )
    story.append(
        Paragraph(
            "5. Review findings at http://127.0.0.1:8080",
            body_style,
        )
    )
    story.append(Spacer(1, 16))

    # Contact & Resources
    story.append(Paragraph("Contact & Resources", h1_style))
    story.append(
        Paragraph(
            "GitShield is open source and available for evaluation and production "
            "use. For deployment assistance, rule customization, or enterprise "
            "support, contact the Security Engineering team.",
            body_style,
        )
    )
    story.append(Spacer(1, 10))
    story.append(
        Paragraph(
            "GitHub: github.com/company/github-leak-monitor  |  "
            "Documentation: docs/  |  "
            "Dashboard: http://127.0.0.1:8080",
            body_style,
        )
    )
    story.append(Spacer(1, 20))

    story.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor("#90A4AE")))
    story.append(Spacer(1, 10))
    story.append(
        Paragraph(
            "GitShield v0.2.0 &copy; 2026 Security Engineering Team. "
            "Confidential - For internal evaluation purposes only.",
            small_style,
        )
    )

    doc.build(story)
    print(f"PDF generated: {output_path}")


if __name__ == "__main__":
    build_demo_pdf("GitShield_Demo_Report.pdf")