# -*- coding: utf-8 -*-
"""Build the consolidated VAPT Word report for Sensinel CPM System."""
import os
import sys
from docx import Document
from docx.shared import Pt, Inches, RGBColor, Cm
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_BREAK
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.section import WD_SECTION
from docx.oxml.ns import qn
from docx.oxml import OxmlElement

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from report_data import (APP, FINDINGS, POC, DAST_SEVERITY, MANUAL_COMMANDS,
                         PENDING_SCOPE, API_MONITOR, API_MONITOR_TOTAL,
                         TOOLS, ROADMAP, REFERENCES)

BASE = r"C:\Users\bhabe\OneDrive\Documents\apk test"
SHOTS1 = os.path.join(BASE, "TEST-1", "shots")
SHOTS2 = os.path.join(BASE, "TEST-2", "shots")
OUT = os.path.join(BASE, "Final_VAPT_Report.docx")

SEV_COLOR = {
    "Critical": RGBColor(0xC0, 0x00, 0x00),
    "CRITICAL": RGBColor(0xC0, 0x00, 0x00),
    "High": RGBColor(0xE0, 0x60, 0x00),
    "HIGH": RGBColor(0xE0, 0x60, 0x00),
    "Medium": RGBColor(0xBF, 0x90, 0x00),
    "MEDIUM": RGBColor(0xBF, 0x90, 0x00),
    "Low": RGBColor(0x2E, 0x74, 0xB5),
    "LOW": RGBColor(0x2E, 0x74, 0xB5),
    "Info": RGBColor(0x59, 0x59, 0x59),
    "INFO": RGBColor(0x59, 0x59, 0x59),
}

doc = Document()

# ---------------------------------------------------------------------------
# Base styles
# ---------------------------------------------------------------------------
normal = doc.styles["Normal"]
normal.font.name = "Calibri"
normal.font.size = Pt(10.5)
normal.paragraph_format.space_after = Pt(6)
normal.paragraph_format.line_spacing = 1.08

for name, size, color in (("Heading 1", 18, RGBColor(0x1F, 0x38, 0x64)),
                          ("Heading 2", 14, RGBColor(0x1F, 0x38, 0x64)),
                          ("Heading 3", 12, RGBColor(0x2E, 0x53, 0x94)),
                          ("Heading 4", 11, RGBColor(0x2E, 0x53, 0x94))):
    st = doc.styles[name]
    st.font.name = "Calibri"
    st.font.size = Pt(size)
    st.font.color.rgb = color
    st.font.bold = True

# margins
for section in doc.sections:
    section.top_margin = Cm(2)
    section.bottom_margin = Cm(2)
    section.left_margin = Cm(2.2)
    section.right_margin = Cm(2.2)


def para(text="", bold=False, italic=False, size=None, color=None, align=None,
         space_after=None, style=None):
    p = doc.add_paragraph(style=style)
    if text:
        r = p.add_run(text)
        r.bold = bold
        r.italic = italic
        if size:
            r.font.size = Pt(size)
        if color:
            r.font.color.rgb = color
    if align is not None:
        p.alignment = align
    if space_after is not None:
        p.paragraph_format.space_after = Pt(space_after)
    return p


def bullet(text, level=0):
    p = doc.add_paragraph(text, style="List Bullet" if level == 0 else "List Bullet 2")
    p.paragraph_format.space_after = Pt(3)
    return p


def code_block(text):
    p = doc.add_paragraph()
    p.paragraph_format.left_indent = Cm(0.6)
    p.paragraph_format.space_after = Pt(6)
    r = p.add_run(text)
    r.font.name = "Consolas"
    r.font.size = Pt(9)
    r.font.color.rgb = RGBColor(0x1A, 0x1A, 0x1A)
    # shade the paragraph
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:fill"), "F2F2F2")
    p._p.get_or_add_pPr().append(shd)
    return p


def shade_cell(cell, hex_fill):
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:fill"), hex_fill)
    cell._tc.get_or_add_tcPr().append(shd)


def make_table(headers, rows, widths=None, header_fill="1F3864", font_size=9):
    t = doc.add_table(rows=1, cols=len(headers))
    t.style = "Table Grid"
    t.alignment = WD_TABLE_ALIGNMENT.CENTER
    hdr = t.rows[0].cells
    for i, h in enumerate(headers):
        hdr[i].text = ""
        p = hdr[i].paragraphs[0]
        r = p.add_run(h)
        r.bold = True
        r.font.size = Pt(font_size)
        r.font.color.rgb = RGBColor(0xFF, 0xFF, 0xFF)
        shade_cell(hdr[i], header_fill)
    for row in rows:
        cells = t.add_row().cells
        for i, val in enumerate(row):
            cells[i].text = ""
            p = cells[i].paragraphs[0]
            p.paragraph_format.space_after = Pt(2)
            r = p.add_run(str(val))
            r.font.size = Pt(font_size)
            # color severity cells
            if str(val) in SEV_COLOR and i < 3:
                r.font.color.rgb = SEV_COLOR[str(val)]
                r.bold = True
    if widths:
        for row in t.rows:
            for i, w in enumerate(widths):
                row.cells[i].width = Inches(w)
    return t


def h1(text, page_break=True):
    if page_break:
        doc.add_page_break()
    p = doc.add_heading(text, level=1)
    return p


def h2(text):
    return doc.add_heading(text, level=2)


def h3(text):
    return doc.add_heading(text, level=3)


def add_image(path, width=6.3, caption=None):
    if not os.path.exists(path):
        para("[missing image: %s]" % path, italic=True, color=RGBColor(0x99, 0x99, 0x99))
        return
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    try:
        p.add_run().add_picture(path, width=Inches(width))
    except Exception as e:
        para("[image error: %s]" % e, italic=True)
        return
    if caption:
        c = doc.add_paragraph()
        c.alignment = WD_ALIGN_PARAGRAPH.CENTER
        r = c.add_run(caption)
        r.italic = True
        r.font.size = Pt(8.5)
        r.font.color.rgb = RGBColor(0x59, 0x59, 0x59)


# ---------------------------------------------------------------------------
# Footer with page numbers
# ---------------------------------------------------------------------------
def add_page_footer(section):
    footer = section.footer
    p = footer.paragraphs[0]
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r = p.add_run("VAPT Report — Sensinel CPM System v4.0.0 (103) — CONFIDENTIAL — Page ")
    r.font.size = Pt(8)
    r.font.color.rgb = RGBColor(0x59, 0x59, 0x59)
    fld = OxmlElement("w:fldSimple")
    fld.set(qn("w:instr"), "PAGE")
    p._p.append(fld)


add_page_footer(doc.sections[0])

# ===========================================================================
# COVER
# ===========================================================================
para(space_after=40)
p = para("MOBILE APPLICATION", bold=True, size=14, color=RGBColor(0x2E, 0x53, 0x94),
         align=WD_ALIGN_PARAGRAPH.CENTER, space_after=2)
p = para("VULNERABILITY ASSESSMENT & PENETRATION TEST", bold=True, size=24,
         color=RGBColor(0x1F, 0x38, 0x64), align=WD_ALIGN_PARAGRAPH.CENTER, space_after=6)
para("Consolidated Final Report", bold=True, size=14,
     color=RGBColor(0x2E, 0x53, 0x94), align=WD_ALIGN_PARAGRAPH.CENTER, space_after=30)

para("Target Application", bold=True, size=11, align=WD_ALIGN_PARAGRAPH.CENTER, space_after=2)
para(APP["name"], bold=True, size=16, align=WD_ALIGN_PARAGRAPH.CENTER, space_after=2)
para("Package: %s  |  Version: %s" % (APP["package"], APP["version"]), size=11,
     align=WD_ALIGN_PARAGRAPH.CENTER, space_after=30)

cover_rows = [
    ("Report title", "Mobile Application VAPT — Sensinel CPM System (QA)"),
    ("Artifact under test", "%s (%s)" % (APP["file"], APP["size"])),
    ("SHA-256", APP["sha256"]),
    ("Assessment dates", APP["dates"]),
    ("Test environment", "Android 14 / API 34 / x86_64 emulator (emulator-5554, adb root)"),
    ("Assessment type", "Black-box (static + dynamic + limited network) with source-less binary analysis"),
    ("Standards", "OWASP MASVS / MASTG, OWASP Mobile Top 10, CWE, HIPAA 45 CFR 164, NIST SP 800-53"),
    ("Classification", "CONFIDENTIAL — Authorized security testing only"),
    ("Evidence basis", "TEST-1 (2026-11-20) and TEST-2 (2026-11-22) lab runs, 65 screenshots, "
                       "PoC.docx, runtime logs, MobSF/drozer/TrashDroid/RMS/Frida outputs"),
]
t = make_table(["Field", "Value"], cover_rows, widths=[1.7, 4.8], font_size=9.5)

para()
para("Prepared for: Analog Devices Inc (ADI) — Sensinel product team",
     bold=True, align=WD_ALIGN_PARAGRAPH.CENTER, size=10.5)
para("This document contains vulnerability information. Handle as confidential and distribute "
     "on a need-to-know basis.", italic=True, size=9, color=RGBColor(0x59, 0x59, 0x59),
     align=WD_ALIGN_PARAGRAPH.CENTER)

# ===========================================================================
# TABLE OF CONTENTS
# ===========================================================================
h1("Table of Contents")
toc_items = [
    "1. Executive Summary",
    "2. Scope and Objectives",
    "3. Methodology and Tooling",
    "4. Application Profile",
    "5. Findings Summary",
    "6. Detailed Findings (F-01 – F-29)",
    "7. Proof-of-Concept Compendium (26 ranked items)",
    "8. Test Commands and Reproduction Steps",
    "9. Dynamic Analysis Evidence",
    "10. Coverage Limitations and Pending Scope",
    "11. Remediation Roadmap",
    "12. References",
    "Appendix A — Screenshot Gallery (TEST-1)",
    "Appendix B — Screenshot Gallery (TEST-2)",
    "Appendix C — Checklist Status",
]
for item in toc_items:
    p = doc.add_paragraph(item)
    p.paragraph_format.space_after = Pt(4)
    p.paragraph_format.left_indent = Cm(0.5)
para()
para("Note: page numbers update automatically in Word (References → Update Table).",
     italic=True, size=9, color=RGBColor(0x59, 0x59, 0x59))

# ===========================================================================
# 1. EXECUTIVE SUMMARY
# ===========================================================================
h1("1. Executive Summary")

para("A two-pass vulnerability assessment and penetration test was performed against the QA "
     "release of the Sensinel CPM System Android application (%s, %s). The assessment combined "
     "static analysis of the signed APK, dynamic instrumentation on an Android 14 emulator, "
     "runtime API monitoring, network interception attempts and manual adversarial testing."
     % (APP["package"], APP["version"]))

para("In total, 29 consolidated findings (F-01 – F-29) were raised from the assessment passes, "
     "26 ranked proof-of-concept issues were recorded in the PoC work, and the platform DAST "
     "scan produced 49 raw findings. No finding was confirmed as exploitable for remote code "
     "execution or direct bulk PHI exfiltration; however, several high-severity weaknesses "
     "materially increase risk for a medical/PHI-capable application.", space_after=10)

h2("1.1 Severity distribution")
para("Consolidated assessment findings (F-01 – F-29):", bold=True, space_after=4)
sev_counts = {}
for f in FINDINGS:
    sev_counts[f["sev"]] = sev_counts.get(f["sev"], 0) + 1
rows = [(s, sev_counts.get(s, 0)) for s in ("High", "Medium", "Low", "Info")]
rows.append(("Critical", 0))
rows = sorted(rows, key=lambda r: ["Critical", "High", "Medium", "Low", "Info"].index(r[0]))
make_table(["Severity", "Count"], rows, widths=[2.5, 1.2])

para()
para("Ranked PoC findings (PoC.docx):", bold=True, space_after=4)
poc_counts = {}
for f in POC:
    poc_counts[f["sev"]] = poc_counts.get(f["sev"], 0) + 1
rows = [(s, poc_counts.get(s, 0)) for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")]
make_table(["Severity", "Count"], rows, widths=[2.5, 1.2])

para()
para("Platform DAST scan (scan 9839800b408940fa, 48 findings + 1 SCA advisory):",
     bold=True, space_after=4)
make_table(["Severity", "Count"], DAST_SEVERITY, widths=[2.5, 1.2])

h2("1.2 Key risk themes")
bullet("Transport security is unproven (F-10, F-11, F-16; PoC #1/#2/#3/#14/#24). TLS validation "
       "bypass indicators, no certificate pinning and cleartext-scheme remnants were found in a "
       "PHI-capable app; interception coverage was incomplete, so transport guarantees could not "
       "be confirmed either way.")
bullet("Over-exposed component surface (F-01, F-02; PoC #4/#5/#10/#18). Three activities are "
       "exported without permission guards, and the custom msauth:// deep link is accepted by a "
       "browsable, non-auto-verified activity — a credible intent-injection/token-theft path.")
bullet("Secrets and identifiers embedded client-side (F-05, F-06, F-07; PoC #6/#7/#15). A Google "
       "API key, a Firebase Realtime Database URL and 3,914 clinical/PHI domain terms ship inside "
       "the APK.")
bullet("Telemetry and third-party SDKs in a clinical context (F-23, F-26; PoC #8/#26). Firebase "
       "Analytics/Crashlytics and AdMob are present; no PHI was observed in telemetry samples, "
       "but the data-sharing posture requires review and BAAs.")
bullet("Stability defects under test (F-09). Two runtime crashes were recorded during dynamic "
       "testing, corroborated by DAST-CRASH.")
bullet("Confirmed positives: backup is disabled (F-15), no exported providers (F-04), exported "
       "service/receiver are permission-protected (F-03), the release build is non-debuggable "
       "(run-as denied), and no real PHI values were observed in logs or captured traffic.")

h2("1.3 Overall risk rating")
para("MEDIUM-HIGH", bold=True, size=13, color=RGBColor(0xE0, 0x60, 0x00), space_after=4)
para("Driven by four high-severity findings (exported components, embedded secret, runtime "
     "crashes, TLS-validation indicators) in a medical/PHI-capable application. The risk is "
     "amplified by incomplete interception coverage, which prevents proving the transport layer "
     "safe. Remediation of the P1 roadmap items in Section 11 would reduce the residual risk to "
     "MEDIUM pending the authenticated retest described in Section 10.")

# ===========================================================================
# 2. SCOPE
# ===========================================================================
h1("2. Scope and Objectives")

h2("2.1 In scope")
bullet("The Android APK artifact: %s (%s), SHA-256 %s" % (APP["file"], APP["size"], APP["sha256"]))
bullet("Static analysis: manifest, resources, decompiled Java/smali, native libraries, "
       "dependencies, embedded secrets, crypto usage")
bullet("Dynamic analysis on Android 14 emulator: component launch, deep links, Frida hooks, "
       "runtime API monitoring, logcat, backup behaviour")
bullet("Network posture: proxy/CA setup, passive capture, TLS/pinning indicators")
bullet("OWASP MASVS domain coverage: Platform, Storage, Cryptography, Network, Authentication, "
       "Privacy, Code, Resilience")

h2("2.2 Out of scope")
bullet("Server-side / backend testing (API gateway, database, identity provider) — no written "
       "backend authorization was provided")
bullet("Authenticated clinical workflows (no QA credentials were available)")
bullet("Physical radio testing (Bluetooth/Wi-Fi/NFC over-the-air capture), firmware, bootloader "
       "and OS-level attacks")
bullet("Social engineering, physical access and denial-of-service stress testing")
bullet("Third-party SDK vulnerability research beyond dependency advisory matching")

h2("2.3 Objectives")
bullet("Establish the application's attack surface (components, deep links, permissions, data flows)")
bullet("Identify and validate weaknesses against OWASP MASVS and the OWASP Mobile Top 10")
bullet("Determine whether PHI/ePHI can be exposed through storage, logs, transport or telemetry")
bullet("Provide actionable, prioritized remediation guidance with reproduction steps and evidence")

# ===========================================================================
# 3. METHODOLOGY
# ===========================================================================
h1("3. Methodology and Tooling")

h2("3.1 Approach")
para("The assessment followed a four-phase approach aligned to OWASP MASTG:")
bullet("Phase 1 — Reconnaissance and mapping: APK identity verification (hashes, signer), manifest "
       "enumeration, permission/component inventory, endpoint and secret extraction.")
bullet("Phase 2 — Static analysis: decompilation (apktool/JADX), pattern sweeps, third-party "
       "analyzers (APKHunt, MobSF, Semgrep, QARK), SCA against OSV.dev, native binary inspection.")
bullet("Phase 3 — Dynamic analysis: install and launch on emulator, drozer attack-surface tests, "
       "TrashDroid invasive DAST, Frida instrumentation, RMS runtime API monitoring, logcat/"
       "dropbox crash review, backup and run-as probes.")
bullet("Phase 4 — Network and manual testing: proxy/CA installation, passive capture, ZAP "
       "loopback verification, manual deep-link/broadcast/intent tests, PoC documentation.")

h2("3.2 Tooling matrix")
make_table(["Tool", "Version", "Phase", "Status"],
           [(a, b, c, d) for a, b, c, d in TOOLS],
           widths=[1.9, 0.8, 2.4, 1.6], font_size=8.5)

h2("3.3 Severity ratings")
make_table(["Rating", "Definition"], [
    ("Critical", "Direct exposure of PHI/credentials or full compromise; immediate action"),
    ("High", "Significant weakness materially increasing compromise or PHI-exposure likelihood"),
    ("Medium", "Weakness requiring additional conditions or with limited direct impact"),
    ("Low", "Defense-in-depth gap, hygiene issue or informational hardening item"),
    ("Info", "Confirmed-good posture, coverage note or observation requiring no fix"),
], widths=[1.2, 5.3], font_size=9)

# ===========================================================================
# 4. APPLICATION PROFILE
# ===========================================================================
h1("4. Application Profile")
make_table(["Attribute", "Value"], [
    ("Application name", APP["name"]),
    ("File name", APP["file"]),
    ("File size", APP["size"]),
    ("Package name", APP["package"]),
    ("Version", APP["version"]),
    ("Main activity", APP["main_activity"]),
    ("MD5", APP["md5"]),
    ("SHA-1", APP["sha1"]),
    ("SHA-256", APP["sha256"]),
    ("Signer", APP["signer"]),
    ("Languages", APP["languages"]),
    ("UI framework", APP["framework"]),
    ("Native ABIs", APP["abis"]),
    ("Obfuscation/build", APP["build"]),
    ("MobSF security score", APP["mobsf_score"]),
    ("Trackers detected", APP["trackers"]),
    ("Runtime environment", APP["device"]),
    ("Instrumentation", APP["frida"]),
    ("Assessment dates", APP["dates"]),
], widths=[1.8, 4.7], font_size=9)

para()
h2("4.1 Component and permission highlights")
bullet("Exported activities (no permission): com.adi.cpm.MainActivity, "
       "com.microsoft.identity.client.BrowserTabActivity, "
       "com.microsoft.identity.client.CurrentTaskBrowserTabActivity")
bullet("Exported but permission-protected: RevocationBoundService "
       "(REVOCATION_NOTIFICATION), ProfileInstallReceiver (DUMP) — confirmed mitigated (F-03)")
bullet("No exported content providers (F-04); backup disabled via allowBackup=false + "
       "dataExtractionRules/fullBackupContent (F-15)")
bullet("Deep link: msauth://com.adi.cpm/... declared in assets/b2c_config.json, browsable, "
       "auto_verified=False")
bullet("Permissions of note: AD_ID / access-adservices (advertising), Firebase Analytics and "
       "Crashlytics present")
bullet("Native libs: libcpm_config.so (no RELRO, no canary), libresample.so, "
       "libandroidx.graphics.path.so")

# ===========================================================================
# 5. FINDINGS SUMMARY
# ===========================================================================
h1("5. Findings Summary")
para("The table below consolidates all 29 findings from both assessment passes. "
     "PoC cross-references map to the ranked proof-of-concept items in Section 7.",
     space_after=8)

poc_map = {1: "#1/#2", 2: "#2/#3", 3: "#3", 4: "#4/#5", 5: "#5", 6: "#6", 7: "#7", 8: "#8",
           9: "#9", 10: "#10/#18", 11: "#11", 12: "#12", 13: "#13", 14: "#14", 15: "#15",
           16: "#16", 17: "#17", 18: "#18", 19: "#19", 20: "#20", 21: "#21", 22: "#22",
           23: "#23", 24: "#24", 25: "#25", 26: "#26"}
f_to_poc = {
    "F-01": "#4/#5", "F-02": "#10/#18", "F-05": "#6", "F-06": "#15", "F-07": "#7",
    "F-08": "—", "F-09": "—", "F-10": "#1/#2/#3", "F-11": "#24", "F-12": "#16",
    "F-13": "#22", "F-14": "#9", "F-16": "#1/#14", "F-17": "—", "F-18": "#19/#21",
    "F-19": "#20", "F-20": "#13", "F-21": "#17", "F-22": "—", "F-23": "#8/#26",
    "F-24": "#21", "F-25": "—", "F-26": "—", "F-27": "#23/#25", "F-28": "—",
    "F-29": "#25",
}
rows = []
for f in FINDINGS:
    rows.append((f["id"], f["sev"], f["status"], f["title"], f_to_poc.get(f["id"], "—")))
make_table(["ID", "Severity", "Status", "Finding", "PoC"],
           rows, widths=[0.5, 0.7, 1.2, 3.4, 0.7], font_size=8.5)

para()
para("Cross-cutting PoC-only items (no dedicated F- row): #11 (exported receiver), "
     "#12 (exported service — see F-03 mitigated), #25 (SAST rule error — see F-27).",
     italic=True, size=9, color=RGBColor(0x59, 0x59, 0x59))

# ===========================================================================
# 6. DETAILED FINDINGS
# ===========================================================================
h1("6. Detailed Findings (F-01 – F-29)")
para("Each finding below includes severity/status, description, evidence references, "
     "recommendation and control mappings (OWASP MASVS, CWE, OWASP Mobile Top 10, HIPAA).",
     space_after=10)

for f in FINDINGS:
    h3("%s — %s" % (f["id"], f["title"]))
    p = doc.add_paragraph()
    p.paragraph_format.space_after = Pt(4)
    r = p.add_run("Severity: ")
    r.bold = True
    r.font.size = Pt(9.5)
    r = p.add_run(f["sev"])
    r.bold = True
    r.font.size = Pt(9.5)
    r.font.color.rgb = SEV_COLOR.get(f["sev"], RGBColor(0, 0, 0))
    r = p.add_run("   |   Status: %s   |   Confidence: %s" % (f["status"], f["conf"]))
    r.font.size = Pt(9.5)
    r.font.color.rgb = RGBColor(0x40, 0x40, 0x40)

    para(f["desc"], space_after=4)
    para("Evidence:", bold=True, size=9.5, space_after=2)
    for e in f["evidence"]:
        bullet(e)
    para("Recommendation: " + f["rec"], space_after=4)
    p = doc.add_paragraph()
    p.paragraph_format.space_after = Pt(10)
    r = p.add_run("Mappings: MASVS %s  |  %s  |  Mobile Top 10 %s  |  HIPAA %s"
                  % (f["masvs"], f["cwe"], f["top10"], f["hipaa"]))
    r.font.size = Pt(8.5)
    r.italic = True
    r.font.color.rgb = RGBColor(0x40, 0x40, 0x40)

    # inline evidence screenshots for selected findings
    if f["id"] == "F-01":
        add_image(os.path.join(SHOTS1, "Screenshot 2026-11-20 000338.png"), 6.3,
                  "Figure 6.1 — Manifest/analysis view showing exported component declarations "
                  "(TEST-1 evidence)")
    if f["id"] == "F-05":
        add_image(os.path.join(SHOTS2, "Screenshot (6).png"), 6.3,
                  "Figure 6.2 — MobSF static scan scorecard for the target APK "
                  "(file identity, hashes, trackers) — TEST-2 evidence")
    if f["id"] == "F-09":
        add_image(os.path.join(SHOTS2, "Screenshot (34).png"), 6.3,
                  "Figure 6.3 — Runtime/console capture associated with dynamic testing "
                  "(TEST-2 evidence)")

# ===========================================================================
# 7. POC COMPENDIUM
# ===========================================================================
h1("7. Proof-of-Concept Compendium (26 ranked items)")
para("The following ranked findings come from the PoC work package (PoC.docx). Each item "
     "records the trigger/observation, the exact indicators seen in the binary, remediation "
     "and references. Commands to reproduce the dynamic items are in Section 8.",
     space_after=10)

for f in POC:
    h3("PoC #%d — %s" % (f["n"], f["title"]))
    p = doc.add_paragraph()
    p.paragraph_format.space_after = Pt(4)
    r = p.add_run(f["sev"])
    r.bold = True
    r.font.size = Pt(10)
    r.font.color.rgb = SEV_COLOR.get(f["sev"], RGBColor(0, 0, 0))
    r = p.add_run("   |   " + f["meta"])
    r.font.size = Pt(8.5)
    r.font.color.rgb = RGBColor(0x40, 0x40, 0x40)
    para(f["desc"], space_after=4)
    if f["obs"]:
        code_block("Observed: " + f["obs"])
    para("Remediation: " + f["rec"], space_after=4)
    if f["refs"]:
        p = doc.add_paragraph()
        r = p.add_run("References: " + f["refs"])
        r.font.size = Pt(8.5)
        r.italic = True
        r.font.color.rgb = RGBColor(0x40, 0x40, 0x40)
        p.paragraph_format.space_after = Pt(10)

# ===========================================================================
# 8. TEST COMMANDS
# ===========================================================================
h1("8. Test Commands and Reproduction Steps")
para("All commands below were executed during authorized testing on the lab emulator "
     "(emulator-5554). Outputs are reproduced from the retained evidence logs.",
     space_after=8)

h2("8.1 Environment preflight")
code_block(
    "adb devices\n"
    "adb root\n"
    "adb shell getprop ro.product.model        # sdk_gphone64_x86_64\n"
    "adb shell getprop ro.build.version.release  # 14\n"
    "adb install -r Sensinel_Clinician_qa2Release_v4.0.0-103.apk\n"
    "sha256sum Sensinel_Clinician_qa2Release_v4.0.0-103.apk\n"
    "  4e4d55e6e0e01d5dc15b2ca934693d470fb485b9edd59ca66445ef99d4d2e1e5\n"
    "apksigner verify --print-certs Sensinel_Clinician_qa2Release_v4.0.0-103.apk\n"
    "  Signer #1: CN=ADI, OU=Analog Devices Inc, O=Analog Devices Inc\n"
    "  Verified using v2 scheme (APK Signature Scheme v2): true\n"
    "  Verified using v3 scheme (APK Signature Scheme v3): true"
)

h2("8.2 Manual terminal tests (TEST-2)")
for m in MANUAL_COMMANDS:
    h3(m["step"])
    code_block("$ " + m["cmd"] + "\n" + m["out"])
    p = doc.add_paragraph()
    r = p.add_run("Result: " + m["result"])
    r.bold = True
    r.font.size = Pt(9.5)
    p.paragraph_format.space_after = Pt(8)

h2("8.3 Drozer attack-surface tests")
code_block(
    "drozer console connect\n"
    "run app.package.info -a com.adi.cpm\n"
    "run app.activity.info -a com.adi.cpm            # enumerate exported activities\n"
    "run app.activity.start --component com.adi.cpm com.adi.cpm.MainActivity\n"
    "run app.activity.start --component com.adi.cpm \\\n"
    "    com.microsoft.identity.client.BrowserTabActivity\n"
    "run app.provider.finduris --package com.adi.cpm  # no responding URIs (F-04)\n"
    "run app.provider.injection --package com.adi.cpm # negative (F-04)\n"
    "run app.provider.traversal --package com.adi.cpm # negative (F-04)\n"
    "# permission-protected components denied as expected (F-03):\n"
    "run service.start --component com.adi.cpm \\\n"
    "    com.google.android.gms.auth.api.signin.RevocationBoundService\n"
    "  -> SecurityException (requires REVOCATION_NOTIFICATION permission)"
)
para("Outcome: MainActivity and BrowserTabActivity launched without any permission (F-01). "
     "Provider URIs: none. Service/receiver: denied (F-03).", space_after=8)

h2("8.4 Deep-link PoC (F-02 / PoC #10, #18)")
code_block(
    'adb shell am start -a android.intent.action.VIEW \\\n'
    '  -d "msauth://com.adi.cpm/llRNkWNiq8vTSstas+jWaWTP99c="\n'
    "Starting: Intent { act=android.intent.action.VIEW \\\n"
    "  dat=msauth://com.adi.cpm/llRNkWNiq8vTSstas+jWaWTP99c= }"
)
para("The declared msauth scheme is not auto-verified (auto_verified=False) and the browsable "
     "BrowserTabActivity accepts it from any calling app — a malicious app can register the same "
     "scheme and intercept or inject parameters (intent hijacking). Parameter injection into the "
     "auth flow could not be completed without valid credentials.", space_after=8)

h2("8.5 Frida instrumentation")
code_block(
    "# push and start frida-server (rooted emulator)\n"
    "adb push frida-server /data/local/tmp/frida-server\n"
    "adb shell chmod 755 /data/local/tmp/frida-server\n"
    "adb shell /data/local/tmp/frida-server &      # PID 15250\n"
    "\n"
    "# spawn the app with hook scripts\n"
    "frida -U -f com.adi.cpm -l hooks.js --no-pause\n"
    "\n"
    "# scripts exercised:\n"
    "#   - TrustManager / CertificatePinner / HostnameVerifier hooks\n"
    "#   - addJavascriptInterface, onReceivedSslError hooks\n"
    "#   - Debug.isDebuggerConnected, root-detection hooks\n"
    "#   - crypto (SecretKeySpec, Cipher.getInstance) logging\n"
    "#   - SharedPreferences / SQLite / log call capture"
)
para("Observed: AES/GCM-SIV/NoPadding and AES/GCM/NoPadding (32-byte keys, 16-byte IVs) in the "
     "exercised flow; Debug.isDebuggerConnected() returned false; no checkServerTrusted or "
     "CertificatePinner.check hit from the app itself (one hook fired only because the "
     "unpinning script was loaded for the MITM attempt — instrumentation, not app behavior).",
     space_after=8)

h2("8.6 Network interception attempts (F-22)")
code_block(
    "# mitmproxy listener + proxy set on device\n"
    "mitmproxy --listen-port 8080\n"
    "adb shell settings put global http_proxy 10.0.2.2:8080\n"
    "# result: listener up, 0 app flows captured (0-byte capture_second.mitm, flows.jsonl)\n"
    "\n"
    "# ZAP loopback verification\n"
    "curl http://127.0.0.1:8080/json/core/version   # 2.17.0\n"
    "# temporary daemon stopped; no authenticated target supplied\n"
    "\n"
    "# system CA install (failed — read-only system partition, locked bootloader)\n"
    "adb root && adb remount        # denied on this AVD\n"
    "\n"
    "# cleanup in finally block\n"
    "adb shell settings put global http_proxy :0"
)

h2("8.7 Platform DAST / toolchain gates")
code_block(
    "APKPT_EMULATOR_AUTO=1 APKPT_ALLOW_INVASIVE=1 APKPT_TOOL_MANAGER=1 \\\n"
    "APKPT_TOOLCHAIN_AUTO=1 APKPT_TOOL_TRASHDROID=1 APKPT_DAST_SERIAL=emulator-5554 \\\n"
    "APKPT_DAST_FRIDA=1 APKPT_DAST_UNINSTALL=0 APKPT_LIVE_CHECKS=0 \\\n"
    "APKPT_BLUETOOTH_LAB=0 APKPT_BROWSER_OPEN=0\n"
    "\n"
    "Drozer agent: com.withsecure.dz (port 31415 forwarded)\n"
    "Scan ID: 9839800b408940fa  |  status: completed  |  findings: 48 + 1 SCA = 49\n"
    "TrashDroid: 12 findings (post-logout activity exposure, exported/browsable activities,\n"
    "            sensitive background logcat data)\n"
    "Intent-fuzz: 4/5 targets passed; RevocationBoundService returned expected denial\n"
    "Frida hook checks: 0 hook events (reported explicitly, not hidden)"
)

# ===========================================================================
# 9. DYNAMIC ANALYSIS EVIDENCE
# ===========================================================================
h1("9. Dynamic Analysis Evidence")

h2("9.1 Runtime API monitor (Live API Monitor)")
para("The runtime monitor captured %d API events from the target process across six event "
     "classes:" % API_MONITOR_TOTAL, space_after=4)
make_table(["Event class", "Count", "Observation"],
           [(a, b, c) for a, b, c in API_MONITOR],
           widths=[1.3, 0.7, 4.5], font_size=9)
para()
para("Notable: consent-related SharedPreferences and Tink AES usage; Firebase/Google measurement "
     "preferences; Crashlytics session files; google_app_measurement_local.db. No real patient "
     "data was used and no authenticated clinical workflow was reached, so PHI handling remains "
     "unverified (F-26).", space_after=8)

h2("9.2 Frida / logcat observations")
bullet("Firebase session initialization and SDK telemetry present in launch logcat; 337 "
       "sensitive-looking logcat lines reported by DAST — reviewed samples contained no patient "
       "identifiers (F-08).")
bullet("Crypto in exercised flow: AES/GCM-SIV/NoPadding, AES/GCM/NoPadding — 32-byte keys, "
       "16-byte IVs; no weak primitive observed at runtime (F-12).")
bullet("Root/debugger detection strings present (TracerPid, /proc/self/status, ptrace, frida) — "
       "isDebuggerConnected() returned false on the emulator (F-18, PoC #19).")
bullet("Two data_app_crash entries recorded at 15:08:22 and 15:15:06 on 2026-11-20 (F-09).")

h2("9.3 Backup and data-at-rest probes")
code_block(
    "adb backup -noapk com.adi.cpm      # timed out awaiting confirmation -> 0-byte archive.ab\n"
    "adb shell \"run-as com.adi.cpm ls -la /data/data/com.adi.cpm/shared_prefs/\"\n"
    "  run-as: package not debuggable: com.adi.cpm"
)
para("Consistent with android:allowBackup=false (F-15). The non-debuggable release build blocks "
     "run-as data access (good).", space_after=8)

h2("9.4 Crash evidence")
code_block(
    "# Dropbox dropbox entries (2026-11-20):\n"
    "15:08:22  data_app_crash  com.adi.cpm\n"
    "15:15:06  data_app_crash  com.adi.cpm\n"
    "# Corroborated by platform DAST flag DAST-CRASH (scan 9839800b408940fa)"
)

# ===========================================================================
# 10. COVERAGE LIMITATIONS
# ===========================================================================
h1("10. Coverage Limitations and Pending Scope")
para("The following gaps are disclosed explicitly. No unavailable tool result was converted "
     "into a clean finding (F-28).", space_after=6)

h2("10.1 Technical limitations")
bullet("Network interception incomplete (F-22): system CA install failed (read-only system "
       "partition, locked bootloader); mitmproxy listener came up but captured 0 app flows; "
       "passive capture saw only Google service DNS/TLS.")
bullet("No QA credentials / backend access (F-21): authenticated workflows, session timeout, "
       "token revocation, MFA and Keystore key custody could not be verified.")
bullet("Tool failures retained: Objection (non-console shell), QARK (Windows dex2jar path), "
       "MobSF Dynamic Analyzer (service not configured), one SAST rule (rule_resilience) raised "
       "an exception.")
bullet("Radio behavior untested (F-17): Bluetooth/Wi-Fi/NFC/USB surface declared; emulator had no "
       "NFC service and USB disconnected; no OTA capture performed.")
bullet("Semgrep/APKHunt coverage partial: JADX code errors in 121/34 units; SDK/library hits "
       "need symbolicated source review before being treated as app-owned defects (F-25, F-29).")

h2("10.2 Pending scope items (require client input)")
for item in PENDING_SCOPE:
    bullet(item)
para("Recommendation: schedule an authenticated retest once QA credentials, a staging URL and "
     "backend authorization are provided. This will close F-21, F-22 and the deep-link token "
     "theft question.", space_after=8)

# ===========================================================================
# 11. REMEDIATION ROADMAP
# ===========================================================================
h1("11. Remediation Roadmap")
para("Prioritized actions derived from the findings. Effort: Low (<1 day), Medium (1–5 days), "
     "Client/Lab = dependency on external input.", space_after=6)
make_table(["Pri", "Action", "Findings", "Effort"],
           [(a, b, c, d) for a, b, c, d in ROADMAP],
           widths=[0.4, 3.9, 1.3, 0.7], font_size=8.5)

para()
h2("11.1 Quick wins (this sprint)")
bullet("Rotate/restrict the Google API key and lock Firebase RTDB rules — F-05, F-06")
bullet("Set exported=false on the three exported activities — F-01")
bullet("cleartextTrafficPermitted=false + remove http:// endpoints — F-16, PoC #14")
bullet("Disable verbose SDK logging and add a log scrubber — F-08")

# ===========================================================================
# 12. REFERENCES
# ===========================================================================
h1("12. References")
for ref in REFERENCES:
    bullet(ref)

# ===========================================================================
# APPENDIX A — TEST-1 SHOTS
# ===========================================================================
h1("Appendix A — Screenshot Gallery (TEST-1)")
para("Screenshots captured during the 2026-11-19/20 test session (manifest views, drozer "
     "enumeration, emulator state).", space_after=8)
files1 = sorted(os.listdir(SHOTS1)) if os.path.isdir(SHOTS1) else []
for i, fn in enumerate(files1, 1):
    if not fn.lower().endswith((".png", ".jpg", ".jpeg")):
        continue
    add_image(os.path.join(SHOTS1, fn), 6.1,
              "A.%d — %s" % (i, fn))
    if i % 6 == 0:
        doc.add_page_break()

# ===========================================================================
# APPENDIX B — TEST-2 SHOTS
# ===========================================================================
h1("Appendix B — Screenshot Gallery (TEST-2)")
para("Screenshots captured during the 2026-11-22 test session (MobSF static scan UI, "
     "manifest views, analyzer screens).", space_after=8)


def natkey(s):
    import re
    return [int(t) if t.isdigit() else t.lower() for t in re.split(r"(\d+)", s)]


files2 = sorted(os.listdir(SHOTS2), key=natkey) if os.path.isdir(SHOTS2) else []
for i, fn in enumerate(files2, 1):
    if not fn.lower().endswith((".png", ".jpg", ".jpeg")):
        continue
    add_image(os.path.join(SHOTS2, fn), 6.1,
              "B.%d — %s" % (i, fn))
    if i % 6 == 0:
        doc.add_page_break()

# ===========================================================================
# APPENDIX C — CHECKLIST
# ===========================================================================
h1("Appendix C — MASVS / Test Checklist Status")
checklist = [
    ("MASVS-PLATFORM-1", "Exported components, permissions, intent validation", "Tested", "F-01, F-02, F-03"),
    ("MASVS-PLATFORM-2", "WebView, provider, IPC hardening", "Tested", "F-04, F-13, F-14"),
    ("MASVS-PLATFORM-4", "Bluetooth/NFC/USB surface", "Partial", "F-17 — radio behavior not tested"),
    ("MASVS-STORAGE-1", "No sensitive data in insecure storage", "Partial", "F-07, F-26 — no creds for auth flows"),
    ("MASVS-STORAGE-2", "Backup posture", "Tested", "F-15 — confirmed restrictive"),
    ("MASVS-CRYPTO-1/2", "Crypto algorithm & key management", "Partial", "F-12 — runtime AES-GCM observed"),
    ("MASVS-NETWORK-1/2/3", "TLS, pinning, cert validation", "Partial", "F-10, F-11, F-16 — interception blocked"),
    ("MASVS-AUTH-1/2", "Session & credential handling", "Not testable", "F-21 — no QA credentials"),
    ("MASVS-PRIVACY-1/2", "PII minimization, trackers", "Tested", "F-07, F-23"),
    ("MASVS-CODE-1/2/3", "Build integrity, dependencies, crash safety", "Tested", "F-05, F-09, F-20, F-24"),
    ("MASVS-RESILIENCE-1/2/3", "Anti-tamper / reverse engineering", "Tested", "F-18, F-19 — heuristic"),
    ("OWASP API Top 10", "Server-side API testing", "Not testable", "Backend out of scope"),
    ("HIPAA 164.312", "Access control, audit, integrity, transmission security", "Partial", "Mapped per finding"),
]
make_table(["Control", "Area", "Status", "Findings"],
           [(a, b, c, d) for a, b, c, d in checklist],
           widths=[1.4, 2.4, 1.0, 1.8], font_size=8.5)

para()
para("— End of report —", bold=True, align=WD_ALIGN_PARAGRAPH.CENTER,
     color=RGBColor(0x1F, 0x38, 0x64))

doc.save(OUT)
print("Saved:", OUT)
print("Findings:", len(FINDINGS), "| PoC items:", len(POC),
      "| TEST-1 shots:", len(files1), "| TEST-2 shots:", len(files2))
