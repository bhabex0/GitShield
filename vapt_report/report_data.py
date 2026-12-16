# -*- coding: utf-8 -*-
"""Consolidated findings data for the Sensinel CPM System VAPT report.

Sources:
  - TEST-1/report.pdf + report_2ndpass.pdf (F-01..F-29)
  - PoC.docx (26 ranked PoC findings)
  - TEST-2/manual terminal test.txt, Live API Monitor.html, preflight logs
"""

APP = {
    "name": "Sensinel CPM System (QA release)",
    "file": "Sensinel_Clinician_qa2Release_v4.0.0-103.apk",
    "size": "6.96 MB",
    "package": "com.adi.cpm",
    "version": "4.0.0 (versionCode 103)",
    "md5": "98e736697b1b2024bd40a4e0eba513eb",
    "sha1": "ef84d69d3410098e1f9d0bc899af90ee0a08fdc9",
    "sha256": "4e4d55e6e0e01d5dc15b2ca934693d470fb485b9edd59ca66445ef99d4d2e1e5",
    "signer": "CN=ADI, OU=Analog Devices Inc, O=Analog Devices Inc (RSA-2048, APK Signature Scheme v2 + v3)",
    "main_activity": "com.adi.cpm.MainActivity",
    "languages": "Java, Kotlin, C/C++",
    "framework": "Jetpack Compose",
    "abis": "arm64-v8a, armeabi-v7a, x86, x86_64",
    "build": "R8 / Resources Confusion (APKiD)",
    "mobsf_score": "89/100 (Low Risk)",
    "trackers": "2 / 432",
    "device": "Android 14 (API 34), sdk_gphone64_x86_64, x86_64 emulator emulator-5554 (adb root)",
    "frida": "frida-server running (PID 15250)",
    "dates": "TEST-1: 2026-11-20 | TEST-2: 2026-11-22",
}

# ---------------------------------------------------------------------------
# Consolidated findings register (F-01 .. F-29)
# ---------------------------------------------------------------------------
# fields: id, sev, status, conf, title, desc, evidence[], rec, masvs, cwe, top10, hipaa
FINDINGS = [
    dict(id="F-01", sev="High", status="Partially confirmed", conf="high",
         title="Exported activities are launchable without a permission",
         desc=("The manifest and drozer show three exported activities with no permission guard: "
               "com.adi.cpm.MainActivity, com.microsoft.identity.client.BrowserTabActivity and "
               "com.microsoft.identity.client.CurrentTaskBrowserTabActivity. MainActivity and "
               "BrowserTabActivity were launched directly on the emulator. TrashDroid additionally "
               "reported access after logout, but that state was not independently reproduced "
               "without valid credentials."),
         evidence=["evidence/drozer/drozer_full.txt:5-20",
                   "evidence/dynamic/16_exported_activity_launch.txt",
                   "evidence/static/03_aapt_xmltree_manifest.txt:43-61",
                   "evidence/drozer/drozer_supplement.txt:181-184"],
         rec=("Set exported=false unless an external app must launch the component; add a "
              "signature-level permission or explicit intent validation; enforce authentication on "
              "every entry activity."),
         masvs="MASVS-PLATFORM-1", cwe="CWE-926", top10="M3 / M8",
         hipaa="45 CFR 164.312(a)(1)"),
    dict(id="F-02", sev="Medium", status="Confirmed launch", conf="high",
         title="Custom msauth deep link is accepted",
         desc=("The msauth://com.adi.cpm/... deep link declared in assets/b2c_config.json launched "
               "the target activity. Intent parameter injection was not demonstrated because "
               "authentication could not be completed."),
         evidence=["evidence/dynamic/14_deep_link_msauth.txt",
                   "evidence/static/pattern_scan.md:220-233",
                   "decoded/assets/b2c_config.json"],
         rec=("Validate all deep-link parameters server-side and client-side, allow only expected "
              "hosts/paths, and never treat a deep link as proof of authentication."),
         masvs="MASVS-PLATFORM-1", cwe="CWE-20", top10="M3",
         hipaa="45 CFR 164.312(d)"),
    dict(id="F-03", sev="Info", status="Confirmed mitigated", conf="high",
         title="Exported service and receiver are permission-protected",
         desc=("RevocationBoundService requires com.google.android.gms.auth.api.signin.permission."
               "REVOCATION_NOTIFICATION and ProfileInstallReceiver requires android.permission.DUMP. "
               "Drozer invocations were denied as expected."),
         evidence=["evidence/drozer/drozer_full.txt:22-36",
                   "evidence/drozer/drozer_supplement.txt:152-179"],
         rec="Keep the permission requirements and re-test after any dependency upgrade.",
         masvs="MASVS-PLATFORM-1", cwe="CWE-732", top10="M8",
         hipaa="45 CFR 164.312(a)(1)"),
    dict(id="F-04", sev="Info", status="Confirmed negative", conf="high",
         title="No exported content providers; injection/traversal negatives",
         desc=("Drozer found no exported providers. Its finduris, injection and traversal modules "
               "reported no responding URIs and no vulnerable providers; adb content queries were "
               "denied."),
         evidence=["evidence/drozer/drozer_full.txt:38-43",
                   "evidence/drozer/drozer_supplement.txt:89-150",
                   "evidence/dynamic/17_content_queries.txt"],
         rec=("Retain least-privilege provider configuration; re-run provider tests if a provider "
              "is exported in a future build."),
         masvs="MASVS-PLATFORM-2", cwe="CWE-89 / CWE-22", top10="M4",
         hipaa="45 CFR 164.312(a)(1)"),
    dict(id="F-05", sev="High", status="Confirmed static", conf="high",
         title="Google API key embedded in resources",
         desc=("res/values/strings.xml contains a Google API key in google_api_key and "
               "google_crash_reporting_api_key. The value is redacted in all generated reports. "
               "Provider-side restrictions could not be verified offline."),
         evidence=["evidence/static/pattern_scan.json (secret_google_api_key=2)",
                   "decoded/res/values/strings.xml:96,98"],
         rec=("Rotate the key if unrestricted, apply package/SHA-256/API restrictions, and move it "
              "to a server-side proxy or vendor-provided runtime configuration where possible."),
         masvs="MASVS-CODE-1", cwe="CWE-798", top10="M1",
         hipaa="45 CFR 164.312(a)(2)(iv)"),
    dict(id="F-06", sev="Medium", status="Confirmed static", conf="high",
         title="Firebase Realtime Database URL embedded",
         desc=("A Firebase Realtime Database URL is present in res/values/strings.xml. The project "
               "name is redacted in reports. Database security rules were not available for testing."),
         evidence=["evidence/static/pattern_scan.json (secret_firebase_url=1)",
                   "evidence/static/endpoints.md"],
         rec=("Verify Firebase rules deny unauthenticated read/write, enforce app-check/auth, and "
              "restrict rules by clinician/tenant where PHI is involved."),
         masvs="MASVS-CODE-1 / MASVS-NETWORK-1", cwe="CWE-798", top10="M1 / M2",
         hipaa="45 CFR 164.312(a)(1),(e)(1)"),
    dict(id="F-07", sev="Medium", status="Confirmed static", conf="high",
         title="Clinical/PHI domain terminology is embedded in the client",
         desc=("The refined scan found 3,914 clinical/PHI terms across 229 files (patient, medical, "
               "diagnosis, prescription, medication, clinician). These are domain strings, not "
               "confirmed patient records; no actual PHI values were observed in captured logs or "
               "traffic."),
         evidence=["evidence/static/refined_indicators.md (phi_clinical_term=3914)",
                   "evidence/static/pattern_scan.json (phi_indicator=4005)"],
         rec=("Review each UI string, database field and log statement to ensure identifiers are "
              "minimized, pseudonymized where possible, and never placed in logs or analytics "
              "payloads."),
         masvs="MASVS-PRIVACY-1 / MASVS-STORAGE-1", cwe="CWE-359", top10="M9",
         hipaa="45 CFR 164.312(a)(1),(e)(1)"),
    dict(id="F-08", sev="Low", status="Partially confirmed", conf="medium",
         title="Sensitive-looking logcat output",
         desc=("The platform DAST reported 337 sensitive-looking logcat lines. Frida/logcat evidence "
               "shows Firebase session IDs and SDK telemetry messages; reviewed samples did not "
               "contain patient identifiers or PHI values."),
         evidence=["evidence/dynamic/11_logcat_launch.txt",
                   "evidence/frida/hooks_stdout.log:6-15,144-151",
                   "evidence/static/refined_indicators.md (android_log_call=0)"],
         rec=("Add a production log scrubber, disable verbose SDK logging in release builds, and add "
              "regression tests that fail on patient/token strings in logs."),
         masvs="MASVS-PRIVACY-1", cwe="CWE-532", top10="M9",
         hipaa="45 CFR 164.312(b)"),
    dict(id="F-09", sev="High", status="Confirmed", conf="high",
         title="Application crashed during runtime testing",
         desc=("Two data_app_crash entries were recorded in Dropbox at 15:08:22 and 15:15:06 on "
               "2026-11-20, corroborating the DAST-CRASH finding. Crash details were not available "
               "without debugger/source symbols."),
         evidence=["evidence/dynamic/18_dropbox.txt",
                   "scans/platform_scan_9839800b408940fa.json (DAST-CRASH)"],
         rec=("Reproduce with QA credentials, attach stack traces and symbolicated R8 mappings, and "
              "fix crashes that occur during authentication or PHI workflows."),
         masvs="MASVS-CODE-3", cwe="CWE-248", top10="M10",
         hipaa="45 CFR 164.312(c)(1)"),
    dict(id="F-10", sev="High", status="Tool-only / not confirmed", conf="low",
         title="TLS validation bypass indicators require manual verification",
         desc=("The broad pattern scan reported 6 trust-all/TLS override indicators; the refined pass "
               "found 2 API-shaped matches in third-party/MSAL WebView and Conscrypt code. Frida "
               "hooks in the main run did not observe TrustManager.checkServerTrusted or a pinner "
               "bypass. A later hook deliberately fired because the unpinning script was loaded for "
               "the MITM attempt; that is test instrumentation, not app behavior."),
         evidence=["evidence/static/pattern_scan.md:105-112",
                   "evidence/static/refined_indicators.md (tls_override_api=2)",
                   "evidence/frida/hooks_stdout.log",
                   "evidence/network/frida_unpin2_stdout.log"],
         rec=("Review the WebView SSL error handler and Conscrypt hostname verifier in MSAL source, "
              "confirm no SslErrorHandler.proceed path, and add a negative TLS test with an invalid "
              "certificate."),
         masvs="MASVS-NETWORK-1 / MASVS-NETWORK-2", cwe="CWE-295", top10="M5",
         hipaa="45 CFR 164.312(e)(1),(e)(2)(ii)"),
    dict(id="F-11", sev="Info", status="Tool-only / not confirmed", conf="low",
         title="No certificate pinning detected by tooling",
         desc=("TrashDroid reported no pinning hooks placed and Frida observed no OkHttp "
               "CertificatePinner.check hit. Absence of a hook is not proof that pinning is absent "
               "on untested paths."),
         evidence=["scans/platform_scan_9839800b408940fa.json (SAST-NO-PINNING)",
                   "evidence/frida/hooks_stdout.log"],
         rec=("Decide pinning policy explicitly for PHI endpoints; if required, implement and test "
              "rotation/backup pins."),
         masvs="MASVS-NETWORK-2", cwe="CWE-295", top10="M5",
         hipaa="45 CFR 164.312(e)(1)"),
    dict(id="F-12", sev="Medium", status="Tool-only / not confirmed", conf="low",
         title="Weak-crypto indicator requires source review",
         desc=("The platform SAST produced SAST-WEAK-CRYPTO. Dynamic hooks instead showed "
               "AES/GCM-SIV/NoPadding and AES/GCM/NoPadding with 32-byte keys and 16-byte IVs. No "
               "weak primitive was observed in the exercised flow."),
         evidence=["evidence/frida/hooks_stdout.log:22-31",
                   "evidence/static/pattern_scan.json (crypto_weak=0)"],
         rec=("Trace the SAST rule to its source line, confirm the algorithm, and document key "
              "derivation/rotation and Keystore custody."),
         masvs="MASVS-CRYPTO-1 / MASVS-CRYPTO-2", cwe="CWE-327", top10="M10",
         hipaa="45 CFR 164.312(a)(2)(iv)"),
    dict(id="F-13", sev="Medium", status="Tool-only / not confirmed", conf="medium",
         title="Raw SQLite usage and dynamic SQL strings",
         desc=("The broad scan found 495 rawQuery/SQLiteDatabase references and 4 dynamic UPDATE "
               "strings. Samples are in SDK code (Firebase/MSAL/Yubico). Drozer found no exported "
               "providers and no injection/traversal."),
         evidence=["evidence/static/pattern_scan.md:50-71",
                   "evidence/drozer/drozer_supplement.txt:109-150"],
         rec=("Review app-owned queries for parameterized selection args and ensure PHI at rest is "
              "encrypted with Keystore-backed keys."),
         masvs="MASVS-STORAGE-1 / MASVS-PLATFORM-2", cwe="CWE-89", top10="M4 / M9",
         hipaa="45 CFR 164.312(a)(2)(iv)"),
    dict(id="F-14", sev="Medium", status="Tool-only / not confirmed", conf="low",
         title="WebView JavaScript bridge indicators",
         desc=("Fifteen WebView indicators were found, including addJavascriptInterface in MSAL "
               "WebView code. Frida did not observe addJavascriptInterface or onReceivedSslError "
               "calls during the exercised flow."),
         evidence=["evidence/static/pattern_scan.md:73-87",
                   "evidence/frida/hooks_stdout.log"],
         rec=("Confirm bridge objects are limited to trusted origins, disable file access, and "
              "validate all redirect URLs."),
         masvs="MASVS-PLATFORM-2", cwe="CWE-749", top10="M4",
         hipaa="45 CFR 164.312(a)(1)"),
    dict(id="F-15", sev="Info", status="Confirmed mitigated", conf="high",
         title="Backup posture is restrictive",
         desc=("The manifest sets android:allowBackup=false and includes dataExtractionRules/"
               "fullBackupContent. adb backup timed out awaiting confirmation and produced a 0-byte "
               "archive. The platform MED-PHI-BACKUP finding is not corroborated."),
         evidence=["evidence/static/03_aapt_xmltree_manifest.txt",
                   "evidence/dynamic/10_backup_result.txt",
                   "evidence/dynamic/backup.ab"],
         rec=("Keep backup disabled or explicitly exclude PHI; verify extraction rules on the target "
              "API level in a future release build."),
         masvs="MASVS-STORAGE-2", cwe="CWE-530", top10="M9",
         hipaa="45 CFR 164.312(a)(2)(iv)"),
    dict(id="F-16", sev="Low", status="Tool-only / not confirmed", conf="high",
         title="Cleartext indicators are not confirmed as PHI traffic",
         desc=("The broad scan counted 491 http:// matches, mostly Android namespace URLs and Apache "
               "license text. The refined pass found 0 cleartext security-config indicators and 2 "
               "non-framework http URLs. No cleartext PHI request was observed in logcat or the "
               "passive pcap."),
         evidence=["evidence/static/pattern_scan.md:89-103",
                   "evidence/static/refined_indicators.md",
                   "evidence/network/passive.summary.json"],
         rec=("Confirm all PHI endpoints are HTTPS with valid certificates and add CI checks for new "
              "cleartext URLs."),
         masvs="MASVS-NETWORK-1", cwe="CWE-319", top10="M5",
         hipaa="45 CFR 164.312(e)(1)"),
    dict(id="F-17", sev="Info", status="Confirmed static / not testable", conf="high",
         title="Bluetooth/Wi-Fi/NFC/USB surface declared but radio behavior not tested",
         desc=("Manifest and API evidence confirm Bluetooth, BLE, NFC and USB host surface. The "
               "emulator showed Bluetooth ON, Wi-Fi connected to AndroidWifi, no NFC service and USB "
               "disconnected. No pairing, scanning or over-the-air radio capture was performed; the "
               "broad 30,782 Bluetooth matches were refined to 182 API-shaped matches."),
         evidence=["evidence/static/refined_indicators.md",
                   "evidence/dynamic/21_bluetooth.txt",
                   "evidence/dynamic/20_wifi.txt",
                   "evidence/dynamic/22_nfc_usb.txt"],
         rec=("Test BLE/Wi-Fi provisioning on a physical device with a sniffer/monitor-mode adapter "
              "if device pairing is in scope."),
         masvs="MASVS-PLATFORM-4", cwe="CWE-926", top10="M6",
         hipaa="45 CFR 164.312(e)(1)"),
    dict(id="F-18", sev="Low", status="Confirmed static", conf="high",
         title="Anti-analysis and root/debugger checks present",
         desc=("APKiD reported Debug.isDebuggerConnected and multiple Build.* anti-VM checks with R8 "
               "obfuscation and Resources Confusion. Frida observed Debug.isDebuggerConnected() "
               "returning false; no real-device bypass testing was performed."),
         evidence=["evidence/static/05_apkid.txt",
                   "evidence/static/refined_indicators.md (root_debug_api=181)",
                   "evidence/frida/hooks_stdout.log:13,152"],
         rec=("Treat these as defense-in-depth only; never substitute root detection for server-side "
              "authorization or PHI controls."),
         masvs="MASVS-RESILIENCE-1 / MASVS-RESILIENCE-2", cwe="CWE-693", top10="M7",
         hipaa="45 CFR 164.312(a)(1)"),
    dict(id="F-19", sev="Low", status="Tool-only / not confirmed", conf="low",
         title="Native library hardening remains heuristic",
         desc=("The platform reported missing native hardening (ADV-ELF-HARDENING). Native "
               "libraries were inventoried but not dynamically analyzed; no exploitability evidence "
               "was obtained."),
         evidence=["evidence/static/11_native_libs.txt",
                   "evidence/static/10_file_inventory.txt"],
         rec=("Review RELRO/stack-canary/PIE/NX for app-owned native libraries and remove "
              "unnecessary native code."),
         masvs="MASVS-CODE-2 / MASVS-RESILIENCE-3", cwe="CWE-119", top10="M2 / M7",
         hipaa="45 CFR 164.312(c)(1)"),
    dict(id="F-20", sev="Medium", status="Partially confirmed", conf="high",
         title="Dependency posture: no OSV hits, freshness check unavailable",
         desc=("126 components were inventoried and queried against OSV.dev; none returned "
               "advisories. A low-confidence offline Guava CVE-2020-8908 row remains because the "
               "bundled version could not be determined. Maven Central freshness results timed out "
               "and are explicitly marked unavailable rather than 'outdated'."),
         evidence=["evidence/sca/inventory.json",
                   "evidence/sca/osv_results.md",
                   "evidence/sca/latest_versions.md",
                   "scans/platform_scan_9839800b408940fa.json (SCA-CVE-2020-8908)"],
         rec=("Generate an SBOM from the build, rerun SCA with network access, confirm Guava version "
              "and pin/update dependencies through CI."),
         masvs="MASVS-CODE-2", cwe="CWE-1104", top10="M2",
         hipaa="45 CFR 164.312(c)(1)"),
    dict(id="F-21", sev="Medium", status="Not testable", conf="medium",
         title="Strong local authentication / Keystore binding not evidenced",
         desc=("No valid QA credentials, backend or source access were provided. Client-side AES-GCM "
               "usage was observed, but Keystore key custody, biometric gating, session timeout and "
               "logout enforcement could not be verified."),
         evidence=["evidence/frida/hooks_stdout.log:22-31",
                   "evidence/dynamic/02_dumpsys_package.txt"],
         rec=("Test unique user ID, MFA, auto-logoff, token revocation and Keystore-backed keys with "
              "QA accounts and server audit logs."),
         masvs="MASVS-AUTH-1 / MASVS-AUTH-2 / MASVS-CRYPTO-2", cwe="CWE-287 / CWE-522",
         top10="M3 / M10", hipaa="45 CFR 164.312(a)(2)(i),(iii); 164.312(d)"),
    dict(id="F-22", sev="Info", status="Not testable", conf="high",
         title="Network interception coverage is incomplete",
         desc=("System CA installation failed because the emulator system partition is read-only and "
               "the bootloader is locked; no bootloader/radio change was attempted. Proxy was set "
               "and cleared, but no flows were captured. Passive capture saw only Google service "
               "DNS/TLS, so no app PHI endpoint was exercised."),
         evidence=["evidence/network/network_run.log",
                   "evidence/network/network_run2.log",
                   "evidence/network/passive.summary.json",
                   "evidence/network/capture.mitm"],
         rec=("Use an unlocked lab emulator or an instrumented debug build with user-CA trust "
              "overrides, plus QA credentials, to complete endpoint/token/PHI transport testing."),
         masvs="MASVS-NETWORK-1", cwe="CWE-319", top10="M5",
         hipaa="45 CFR 164.312(e)(1)"),
    dict(id="F-23", sev="Medium", status="Confirmed static", conf="high",
         title="Third-party trackers and analytics in a PHI-capable app",
         desc=("Firebase Analytics/Crashlytics, AD_ID and access-adservices permissions are present. "
               "Frida logs show Firebase session initialization and telemetry. No PHI payload was "
               "observed in telemetry samples, but data-sharing posture requires review."),
         evidence=["evidence/frida/hooks_stdout.log:5-12,142-151",
                   "evidence/dynamic/09_package_permissions.txt",
                   "evidence/static/endpoints.md"],
         rec=("Confirm no PHI, patient identifiers or free-text clinical fields are sent to "
              "analytics/crash SDKs; execute BAAs and disable advertising IDs for clinical "
              "deployments."),
         masvs="MASVS-PRIVACY-2", cwe="CWE-200", top10="M6 / M9",
         hipaa="45 CFR 164.308(b)(1); 164.312(e)(1)"),
    dict(id="F-24", sev="Info", status="Confirmed", conf="high",
         title="Signing and packaging posture",
         desc=("APK Signature Scheme v2 and v3 verification passed with a single RSA-2048 signer "
               "(CN=ADI, OU=Analog Devices Inc, O=Analog Devices Inc). v1/v3.1/v4 are false. APKiD "
               "reports R8 and Resources Confusion."),
         evidence=["evidence/static/04_apksigner_verify.txt",
                   "evidence/static/05_apkid.txt"],
         rec=("Monitor signer rotation and protect release signing keys; investigate Resources "
              "Confusion as a hardening/QA signal."),
         masvs="MASVS-CODE-1", cwe="CWE-494", top10="M2 / M7",
         hipaa="45 CFR 164.312(c)(1)"),
    dict(id="F-25", sev="Medium", status="Tool-only / not confirmed", conf="medium",
         title="APKHunt final scan adds static code-quality warnings under partial coverage",
         desc=("APKHunt scan 36f00ea0 completed with 21 findings: 5 high, 11 medium and 5 info. Its "
               "coverage ledger states 9,161 Java/Kotlin files scanned, 11,649 smali files decoded, "
               "and JADX code errors in 121 and 34 units for auto and simple modes. Rule hits "
               "include hardcoded sensitive information and raw SQL queries; unresolved decompilation "
               "units remain unknown."),
         evidence=["evidence/apkhunt/report_final.json",
                   "evidence/apkhunt/apkhunt_summary.md",
                   "evidence/apkhunt/status_final.json"],
         rec=("Trace each APKHunt warning to app-owned source, suppress SDK/library false positives "
              "with reviewed rules, and rerun after a clean decompile with symbol mappings."),
         masvs="MASVS-CODE-1 / MASVS-CODE-2", cwe="CWE-312 / CWE-89", top10="M1 / M7",
         hipaa="45 CFR 164.312(c)(1)"),
    dict(id="F-26", sev="Info", status="Confirmed runtime observation", conf="high",
         title="Runtime API monitoring confirms a privacy-sensitive call surface",
         desc=("RMS extracted 1,088 runtime API events from the target process. Events included "
               "consent-related SharedPreferences and Tink AES usage. No real patient data was used, "
               "and no authenticated clinical workflow was reached, so PHI handling remains "
               "unverified."),
         evidence=["evidence/rms/api_monitor_extract.txt"],
         rec=("Repeat RMS/Frida monitoring with QA credentials and synthetic PHI markers to verify "
              "that identifiers and clinical fields never enter logs, preferences or analytics "
              "payloads."),
         masvs="MASVS-PRIVACY-1 / MASVS-STORAGE-1", cwe="CWE-359", top10="M9",
         hipaa="45 CFR 164.312(a)(1),(e)(1)"),
    dict(id="F-27", sev="Low", status="Tool-only / not confirmed", conf="low",
         title="Rule-execution, certificate-inventory and entropy rows require manual disposition",
         desc=("The second platform scan included SAST-RULE-ERROR-RULE_RESILIENCE, "
               "PKI-LONG_VALIDITY-1, PKI-SELF_SIGNED-1 and ADV-HIGH-ENTROPY. These are inventory or "
               "rule-health rows, not demonstrated vulnerabilities: the signing certificate is "
               "long-lived and self-signed for this QA build, one SAST rule failed to execute, and "
               "high-entropy strings need source context."),
         evidence=["scans/platform_scan_d49720024c764683.json",
                   "evidence/static/04_apksigner_verify.txt"],
         rec=("Fix or replace the failing SAST rule, record signing-certificate ownership and "
              "rotation policy, and triage high-entropy constants against source and build "
              "configuration."),
         masvs="MASVS-CODE-1 / MASVS-CODE-2", cwe="CWE-1104 / CWE-326", top10="M2 / M10",
         hipaa="45 CFR 164.312(c)(1)"),
    dict(id="F-28", sev="Info", status="Coverage limitation", conf="high",
         title="Several requested tools remain blocked or partial in this lab",
         desc=("Objection CLI and API failed in the non-console shell, QARK failed on Windows "
               "dex2jar path handling, MobSF Dynamic has no configured service, and mitmproxy "
               "captured no app flows despite a working listener. These gaps are explicit; no "
               "unavailable tool result was converted into a clean finding."),
         evidence=["evidence/objection/activities.txt",
                   "evidence/objection/probe_response.json",
                   "evidence/static/07b_qark_scan.txt",
                   "evidence/network/network_second.log",
                   "evidence/platform/config_after.json"],
         rec=("Run the blocked tools in a console-capable or containerized lab with configured "
              "dynamic service URLs, QA credentials and an instrumented build; retain all outputs "
              "for the next assessment."),
         masvs="MASVS-CODE-3", cwe="CWE-1059", top10="M10",
         hipaa="45 CFR 164.312(c)(1)"),
    dict(id="F-29", sev="Low", status="Tool-only / not confirmed", conf="medium",
         title="Batched Semgrep produced rule hits requiring manual disposition",
         desc=("The batched Semgrep retry scanned 9,213 Java sources in 185 batches, returning 10 "
               "results and 1 partial-parsing error. Rule hits covered sensitive logging, weak "
               "crypto, concatenated SQL and a custom TLS trust implementation. Manual review of the "
               "trust-all rule hit showed a platform certificate-chain cleaner that calls "
               "X509TrustManagerExtensions.checkServerTrusted with hostname verification and throws "
               "on CertificateException; it is not an application-level trust-all bypass. The "
               "remaining SDK/library hits need symbolicated source review before they are treated "
               "as app-owned defects."),
         evidence=["evidence/static/semgrep_batches.json",
                   "evidence/static/semgrep_batches.txt",
                   "evidence/static/java_sources/p346xg/C7171b.java"],
         rec=("Re-run Semgrep with symbolicated app sources and app/library ownership labeling; "
              "triage each logging, crypto and SQL hit against data flow and remove or justify any "
              "app-owned rule violation."),
         masvs="MASVS-CODE-1 / MASVS-CRYPTO-1 / MASVS-NETWORK-1",
         cwe="CWE-532 / CWE-327 / CWE-89", top10="M1 / M5 / M7",
         hipaa="45 CFR 164.312(c)(1)"),
]

# ---------------------------------------------------------------------------
# Proof-of-Concept findings (PoC.docx, 26 ranked items)
# ---------------------------------------------------------------------------
# fields: n, title, sev, meta (domain · rule · CWE · MASVS · confidence), desc,
#         obs (evidence observations), rec, refs
POC = [
    dict(n=1, title="PHI-capable app permits unencrypted or weakly validated transport",
         sev="CRITICAL",
         meta="MEDICAL · MED-PHI-CLEARTEXT · CWE-319 · MASVS-PRIVACY-1 · confidence: medium",
         desc=("Cleartext traffic, missing pinning or TLS bypass was identified in an app with "
               "medical/PHI indicators. This directly undermines HIPAA transmission security and "
               "FDA encrypted-communication expectations."),
         obs="cleartext_enabled=None; TLS-related findings present.",
         rec=("Enforce TLS 1.2+, validate certificates, pin where appropriate, set "
              "cleartextTrafficPermitted=false and verify with an interception proxy using a "
              "non-production CA."),
         refs="https://www.hhs.gov/hipaa/for-professionals/security/laws-regulations/index.html; https://www.fda.gov/medical-devices/medical-device-cybersecurity"),
    dict(n=2, title="Potential TLS certificate/hostname validation bypass",
         sev="CRITICAL",
         meta="SAST · SAST-TLS-BYPASS · CWE-295 · MASVS-NETWORK-3 · confidence: medium",
         desc=("The app appears to implement a permissive TrustManager or hostname verifier. This "
               "defeats TLS and allows man-in-the-middle interception of all 'secure' traffic."),
         obs=("checkServerTrusted · Landroid/net/http/X509TrustManagerExtensions; · "
              "Ljavax/net/ssl/X509TrustManager; · null cannot be cast to non-null type "
              "javax.net.ssl.X509TrustManager · x509TrustManager == null · Ljavax/net/ssl/HostnameVerifier;"),
         rec=("Use the platform default TrustManager and hostname verifier. For custom trust, "
              "validate the full chain and hostname explicitly; never return true from "
              "checkServerTrusted()."),
         refs="https://mas.owasp.org/MASTG/0x05g-Testing-Network-Communication/"),
    dict(n=3, title="Attack chain: TLS failure plus weak crypto",
         sev="HIGH",
         meta="CHAIN · CHAIN-TLS-FAILURE-PLUS-WEAK-CRYPTO · MASVS-PLATFORM-1 · confidence: medium",
         desc=("Certificate validation can be bypassed while weak ciphers are in use, exposing data "
               "both in transit and at rest."),
         obs="SAST-TLS-BYPASS, SAST-WEAK-CRYPTO",
         rec="Restore platform TLS validation and migrate to AES-GCM/SHA-256.",
         refs=""),
    dict(n=4, title="Exported activity components",
         sev="HIGH",
         meta="SAST · SAST-EXPORTED-ACTIVITIES · CWE-926 · MASVS-PLATFORM-1 · confidence: medium",
         desc="3 activity(s) are reachable from other apps; 3 have no permission guard.",
         obs=("com.adi.cpm.MainActivity (exported=True, filters=1) · "
              "com.microsoft.identity.client.BrowserTabActivity (exported=True, filters=1) · "
              "com.microsoft.identity.client.CurrentTaskBrowserTabActivity (exported=True, filters=0)"),
         rec=("Set android:exported=\"false\" where possible. For components that must be exported, "
              "protect them with a custom android:permission with protectionLevel=\"signature\" and "
              "validate all Intent input."),
         refs="https://developer.android.com/guide/topics/manifest/activity-element#exported"),
    dict(n=5, title="Exported components on a PHI-capable app",
         sev="HIGH",
         meta="MEDICAL · MED-PHI-EXPORTED · CWE-926 · MASVS-PRIVACY-1 · confidence: medium",
         desc=("Exported activities/services/providers can expose patient data or accept hostile "
               "Intents in a medical app."),
         obs="Exported-component findings present with medical/PHI indicators.",
         rec=("Set exported=false unless required, enforce signature-level permissions and validate "
              "all Intent extras."),
         refs="https://www.hhs.gov/hipaa/for-professionals/security/laws-regulations/index.html; https://www.fda.gov/medical-devices/medical-device-cybersecurity"),
    dict(n=6, title="Possible Google API Key embedded in the app",
         sev="HIGH",
         meta="SAST · SAST-SECRET-GOOGLE-API-KEY · CWE-798 · MASVS-CODE-1 · confidence: medium",
         desc=("A string matching the Google API Key signature was found in the APK. Anything "
               "shipped inside an APK can be extracted by an attacker; secrets must never be "
               "client-side."),
         obs="AIzaSyByIvyZ8lP4JLDV2-DZ0tzkZfn-6DTmxfg (redact/rotate — see F-05)",
         rec=("Move the credential to a trusted backend, rotate the exposed credential immediately, "
              "and add a secret-scanner to CI."),
         refs="https://mas.owasp.org/MASTG/0x05i-Testing-Resiliency-Against-Reverse-Engineering/"),
    dict(n=7, title="Potential PHI or clinical identifiers in app strings",
         sev="HIGH",
         meta="MEDICAL · MED-PHI-HARDCODED · CWE-359 · MASVS-PRIVACY-1 · confidence: medium",
         desc=("The APK contains synthetic/observable medical identifiers or clinical codes: ICD10, "
               "INSURANCE. In a medical app these may be real ePHI and must not be hardcoded or "
               "logged."),
         obs=("INSURANCE: member…on / Member…es / Policy…on / Policy…ed · ICD10: F1***, M1*** · "
              "CLINICAL_TERM: patien…Id, pr***, EC***, pa***, Pa***"),
         rec=("Remove all real identifiers from release builds, use tokenisation, store ePHI only in "
              "approved encrypted stores, and add automated PHI leakage tests to CI."),
         refs="https://www.hhs.gov/hipaa/for-professionals/security/laws-regulations/index.html; https://www.fda.gov/medical-devices/medical-device-cybersecurity"),
    dict(n=8, title="Third-party trackers in a PHI-capable app",
         sev="HIGH",
         meta="MEDICAL · MED-TRACKER-PHI · CWE-359 · MASVS-PRIVACY-1 · confidence: medium",
         desc=("Analytics/advertising SDKs are present in an app with clinical data indicators. They "
               "may collect identifiers or endpoint data that becomes ePHI when linked to a patient."),
         obs="Tracker findings present with clinical/PHI indicators.",
         rec=("Remove non-essential trackers from medical builds, document all SDK data flows, "
              "obtain lawful basis and sign BAAs where required."),
         refs="https://www.hhs.gov/hipaa/for-professionals/security/laws-regulations/index.html; https://www.fda.gov/medical-devices/medical-device-cybersecurity"),
    dict(n=9, title="WebView risk: JavaScript-to-Java bridge exposed",
         sev="HIGH",
         meta="SAST · SAST-WEBVIEW-JAVASCRIPT-TO-JAVA-BRIDG · CWE-749 · MASVS-PLATFORM-2 · confidence: medium",
         desc=("A dangerous WebView configuration was detected. Combined with untrusted web content "
               "this can lead to JavaScript injection, local file theft or arbitrary code execution."),
         obs="addJavascriptInterface",
         rec=("Disable JavaScript unless required, never expose addJavascriptInterface to untrusted "
              "content, disallow file:// access, and disable remote debugging in production."),
         refs=""),
    dict(n=10, title="Attack chain: Deep-link intent injection",
         sev="MEDIUM",
         meta="CHAIN · CHAIN-DEEP-LINK-INTENT-INJECTION · MASVS-PLATFORM-1 · confidence: medium",
         desc=("An exported activity accepts unverified deep links, allowing attackers to supply "
               "crafted parameters."),
         obs="ADV-DEEPLINK-CUSTOM, SAST-EXPORTED-ACTIVITIES",
         rec="Use verified App Links and treat all deep-link input as untrusted.",
         refs=""),
    dict(n=11, title="Exported broadcast receiver components",
         sev="MEDIUM",
         meta="SAST · SAST-EXPORTED-RECEIVERS · CWE-926 · MASVS-PLATFORM-1 · confidence: medium",
         desc="1 broadcast receiver(s) are reachable from other apps.",
         obs="androidx.profileinstaller.ProfileInstallReceiver (exported=True, filters=4)",
         rec=("Set android:exported=\"false\" where possible. For components that must be exported, "
              "protect them with a custom android:permission with protectionLevel=\"signature\" and "
              "validate all Intent input."),
         refs="https://developer.android.com/guide/topics/manifest/activity-element#exported"),
    dict(n=12, title="Exported service components",
         sev="MEDIUM",
         meta="SAST · SAST-EXPORTED-SERVICES · CWE-926 · MASVS-PLATFORM-1 · confidence: medium",
         desc="1 service(s) are reachable from other apps.",
         obs="com.google.android.gms.auth.api.signin.RevocationBoundService (exported=True, filters=0)",
         rec=("Set android:exported=\"false\" where possible. For components that must be exported, "
              "protect them with a custom android:permission with protectionLevel=\"signature\" and "
              "validate all Intent input."),
         refs="https://developer.android.com/guide/topics/manifest/activity-element#exported"),
    dict(n=13, title="Guava: Guava temporary directory permissions",
         sev="MEDIUM",
         meta="SCA · SCA-CVE-2020-8908 · MASVS-CODE-1 · confidence: low",
         desc=("Guava versions before 30.0.0 create temporary directories with overly permissive "
               "permissions, allowing local information disclosure. Version could not be determined, "
               "so this is a potential match only."),
         obs="com.google.common.",
         rec="Upgrade Guava to 30.0.0 or later and avoid Files.createTempDir().",
         refs="https://nvd.nist.gov/vuln/detail/CVE-2020-8908"),
    dict(n=14, title="Hardcoded HTTP (non-TLS) endpoints",
         sev="MEDIUM",
         meta="SAST · SAST-HTTP-URLS · CWE-319 · MASVS-NETWORK-1 · confidence: medium",
         desc=("The application contains plain HTTP URLs. Traffic to these endpoints can be read "
               "and tampered with by a network attacker."),
         obs=("http://schemas.android.com/apk/res-auto · http://schemas.android.com/apk/res/android · "
              "http://www.example.com · http://Passport.NET/purpose::PURPOSE_TRANSFER_TOKEN_BACKUP_RESTORE"),
         rec="Replace all http:// endpoints with https:// and enforce TLS.",
         refs=""),
    dict(n=15, title="Possible Firebase Realtime Database URL embedded in the app",
         sev="MEDIUM",
         meta="SAST · SAST-SECRET-FIREBASE-REALTIME-DATABASE-URL · CWE-798 · MASVS-CODE-1 · confidence: low",
         desc=("A string matching the Firebase Realtime Database URL signature was found in the APK. "
               "Anything shipped inside an APK can be extracted by an attacker; secrets must never "
               "be client-side."),
         obs="https://cpm-mobile-app-android.firebaseio.com (see F-06)",
         rec=("Move the credential to a trusted backend, rotate the exposed credential immediately, "
              "and add a secret-scanner to CI."),
         refs="https://mas.owasp.org/MASTG/0x05i-Testing-Resiliency-Against-Reverse-Engineering/"),
    dict(n=16, title="Potential use of weak cryptography",
         sev="MEDIUM",
         meta="SAST · SAST-WEAK-CRYPTO · CWE-327 · MASVS-CRYPTO-1 · confidence: medium",
         desc=("References to obsolete or insecure primitives (MD5, SHA-1, DES, RC4, ECB mode) were "
               "found. These can be broken or provide no semantic security."),
         obs=("Ljavax/crypto/spec/SecretKeySpec; · AES/ECB/NOPADDING · AES/ECB/NoPadding · "
              "Could not create hashing algorithm: SHA-1, returning empty string. · Could not get "
              "MD5 instance · Failed to get MD5"),
         rec=("Use AES-256-GCM for symmetric encryption, SHA-256/512 for hashing, and RSA-OAEP or "
              "ECDH for key exchange. Never use ECB mode."),
         refs="https://mas.owasp.org/MASTG/0x05d-Testing-Cryptography/"),
    dict(n=17, title="Strong local authentication / Keystore binding not evidenced",
         sev="MEDIUM",
         meta="MEDICAL · MED-AUTH-REVIEW · CWE-287 · MASVS-PRIVACY-1 · confidence: medium",
         desc=("No biometric or Android Keystore binding signal was found in a PHI-capable app. "
               "This is a review item, not proof that authentication is absent."),
         obs="No biometric/Keystore markers in findings.",
         rec=("Require strong authentication for ePHI access, bind keys to biometrics with "
              "setUserAuthenticationRequired(true) and invalidate keys on enrolment changes."),
         refs="https://www.hhs.gov/hipaa/for-professionals/security/laws-regulations/index.html; https://www.fda.gov/medical-devices/medical-device-cybersecurity"),
    dict(n=18, title="Unverified custom-scheme deep link",
         sev="MEDIUM",
         meta="ADVANCED · ADV-DEEPLINK-CUSTOM · CWE-926 · MASVS-PLATFORM-2 · confidence: medium",
         desc=("A browsable activity accepts a custom URI scheme. Custom schemes are not owned by "
               "the app and can be registered by a malicious app, enabling intent hijacking and "
               "parameter injection."),
         obs=("activity: com.microsoft.identity.client.BrowserTabActivity · scheme: msauth · "
              "host: com.adi.cpm · browsable: True · auto_verified: False · exported: True · "
              "custom_scheme: True"),
         rec=("Prefer verified App Links (https + android:autoVerify=\"true\"), validate all "
              "deep-link parameters, and never perform privileged actions from a deep link alone."),
         refs="https://mas.owasp.org/MASTG/MASTG-TEST-0028/"),
    dict(n=19, title="Anti-analysis / environment-detection markers",
         sev="LOW",
         meta="ADVANCED · ADV-ANTI-ANALYSIS · MASVS-RESILIENCE-1 · confidence: low",
         desc=("Strings associated with debugger, emulator, root or hooking detection were found. "
               "These mechanisms can hinder dynamic testing and indicate defensive hardening."),
         obs="TracerPid · /proc/self/status · isDebuggerConnected · ptrace · frida · frida-server",
         rec="Document these checks and ensure they do not weaken genuine security controls.",
         refs=""),
    dict(n=20, title="Native libraries with missing hardening",
         sev="LOW",
         meta="ADVANCED · ADV-ELF-HARDENING · CWE-119 · MASVS-CODE-1 · confidence: medium",
         desc=("Some bundled native libraries lack NX stack, full RELRO or stack-protector canaries, "
               "increasing the impact of memory-corruption bugs."),
         obs=("libandroidx.graphics.path.so: nx=True, relro=False, canary=True · libcpm_config.so: "
              "nx=True, relro=False, canary=False · libresample.so: nx=True, relro=False, canary=True"),
         rec=("Rebuild third-party native libraries with -Wl,-z,relro,-z,now "
              "-fstack-protector-strong and prefer updated upstream binaries."),
         refs=""),
    dict(n=21, title="Packer/protector or obfuscator detected",
         sev="LOW",
         meta="ADVANCED · ADV-PACKER · MASVS-RESILIENCE-3 · confidence: medium",
         desc=("Protector/packer markers were found. Packed APKs hide code from static analysis and "
               "can complicate vulnerability assessment; unpacking may be required."),
         obs="DexGuard: Ldexc · ProGuard/R8: proguard",
         rec=("Unpack the DEX for analysis (e.g. with a runtime dump) and verify the protection is "
              "not masking malicious behaviour."),
         refs=""),
    dict(n=22, title="Potential SQL injection in local database queries",
         sev="LOW",
         meta="SAST · SAST-SQLI · CWE-89 · MASVS-CODE-2 · confidence: low",
         desc=("Raw SQLite query APIs are used. If the query is built from user or Intent input, an "
               "attacker can read or modify the app's database."),
         obs=("Landroid/database/sqlite/SQLiteDatabase$CursorFactory; · "
              "Landroid/database/sqlite/SQLiteDatabase; · "
              "Landroid/database/sqlite/SQLiteDatabaseLockedException;"),
         rec=("Use parameterized queries with selectionArgs and never concatenate untrusted values "
              "into SQL statements."),
         refs=""),
    dict(n=23, title="High-entropy string constants",
         sev="INFO",
         meta="ADVANCED · ADV-HIGH-ENTROPY · CWE-798 · MASVS-CODE-1 · confidence: low",
         desc=("High-entropy strings can indicate embedded keys, encrypted payloads or encoded "
               "configuration. Manual review is required to distinguish secrets from harmless data."),
         obs=("Base64/URL alphabets (entropy 5.95–6.0) · "
              "WhUdh04ZkQLmNb//lKmohyqDdPMWXHcI0O3AvoLMtgF/smnED4r+Vguvgj6d4QG77Jl3avUKt6LeqF2TJPZVzg== "
              "(entropy=5.54)"),
         rec="Review each candidate; move any real credential to a backend and rotate it.",
         refs=""),
    dict(n=24, title="No certificate pinning detected",
         sev="INFO",
         meta="SAST · SAST-NO-PINNING · CWE-295 · MASVS-NETWORK-4 · confidence: low",
         desc=("No certificate pinning configuration was found. Pinning is defence-in-depth; "
               "evaluate it based on the sensitivity of the traffic."),
         obs="No <pin-set> in network security config and no CertificatePinner class found.",
         rec=("Consider certificate/public-key pinning for high-value endpoints, with a rotation "
              "strategy and backup pins."),
         refs=""),
    dict(n=25, title="SAST rule failed to execute",
         sev="INFO",
         meta="SAST · SAST-RULE-ERROR-RULE_RESILIENCE · confidence: high",
         desc="Rule rule_resilience raised an exception.",
         obs="'SastContext' object has no attribute 'dex_strings'",
         rec="Report this as a tool issue.",
         refs=""),
    dict(n=26, title="Third-party tracking/analytics SDKs detected",
         sev="INFO",
         meta="ADVANCED · ADV-TRACKERS · MASVS-STORAGE-1 · confidence: high",
         desc=("Third-party SDKs can collect device identifiers and user data. Verify "
               "data-minimisation, privacy-policy disclosure and the SDK versions for known "
               "vulnerabilities."),
         obs="Analytics: Firebase Analytics · Ads: Google AdMob · Crash Reporting: Crashlytics",
         rec=("Inventory all SDKs, remove unused ones, check their privacy manifests and keep them "
              "updated."),
         refs=""),
]

# DAST platform scan severity rollup (scan 9839800b408940fa: 48 findings + 1 SCA = 49)
DAST_SEVERITY = [("Critical", 2), ("High", 15), ("Medium", 13), ("Low", 5), ("Info", 14)]

# Manual terminal test commands and results (TEST-2/manual terminal test.txt)
MANUAL_COMMANDS = [
    dict(step="Deep link abuse (msauth://)",
         cmd='adb shell am start -a android.intent.action.VIEW -d "msauth://com.adi.cpm/llRNkWNiq8vTSstas+jWaWTP99c="',
         out='Starting: Intent { act=android.intent.action.VIEW dat=msauth://com.adi.cpm/llRNkWNiq8vTSstas+jWaWTP99c= }',
         result="ACCEPTED — target activity launched (F-02, PoC #10/#18)"),
    dict(step="Local data leakage — shared_prefs",
         cmd='adb shell "run-as com.adi.cpm ls -la /data/data/com.adi.cpm/shared_prefs/"',
         out="run-as: package not debuggable: com.adi.cpm",
         result="DENIED — release build is non-debuggable (good)"),
    dict(step="Local data leakage — databases",
         cmd='adb shell "run-as com.adi.cpm ls -la /data/data/com.adi.cpm/databases/"',
         out="run-as: package not debuggable: com.adi.cpm",
         result="DENIED — release build is non-debuggable (good)"),
    dict(step="Local data leakage — read prefs XML",
         cmd='adb shell "run-as com.adi.cpm cat /data/data/com.adi.cpm/shared_prefs/*.xml"',
         out="run-as: package not debuggable: com.adi.cpm",
         result="DENIED — release build is non-debuggable (good)"),
    dict(step="Intent handling — custom broadcast to exported surface",
         cmd='adb shell am broadcast -a com.adi.cpm.CUSTOM_ACTION --es "data" "test"',
         out="Broadcasting: Intent { act=com.adi.cpm.CUSTOM_ACTION flg=0x400000 (has extras) }\nBroadcast completed: result=0",
         result="No receiver crashed; no privileged action observed (baseline for fuzzing)"),
]

# Pending scope items from the manual test file
PENDING_SCOPE = [
    "Provide QA/test credentials + staging environment URL for authenticated API testing",
    "Written scope authorization for backend (api.adi.cpm or equivalent) for server-side testing (OWASP API Top 10)",
    "Access to backend logs / SIEM for session & PHI audit verification",
    "Penetration test of the msauth:// deep link flow (potential token theft via intent interception)",
]

# Live API Monitor runtime event classes (TEST-2/Live API Monitor.html)
API_MONITOR = [
    ("Base64", 7, "Encoding/decoding of values in transit through the app process"),
    ("Database", 6, "SQLite access patterns (see F-13)"),
    ("File IO", 12, "File reads/writes incl. Crashlytics session files"),
    ("IPC", 1, "Binder/Intent activity"),
    ("Process", 1, "Process-level operation"),
    ("SharedPrefs", 7, "Firebase/Google measurement prefs and consent flags"),
]
API_MONITOR_TOTAL = 32

# Methodology tool table: (tool, version, phase, status)
TOOLS = [
    ("aapt / apktool", "3.0.3", "Static — manifest/XML decode", "Pass"),
    ("apksigner", "—", "Static — signature verification", "Pass"),
    ("APKiD", "—", "Static — packer/protector ID", "Pass"),
    ("Androguard", "4.1.4", "Static — code analysis", "Pass"),
    ("JADX", "—", "Static — decompilation", "Partial (9,213 sources recovered)"),
    ("APKLeaks", "—", "Static — secret scan", "Pass"),
    ("APKHunt", "—", "Static — rule scan", "Pass (21 findings, coverage ledger)"),
    ("Semgrep", "—", "Static — SAST (batched)", "Pass (9,213 sources / 185 batches)"),
    ("MobSF", "4.6.9", "Static — API + report", "Pass (Dynamic service not configured)"),
    ("QARK", "4.0.0", "Static — quick Android review", "Failed (Windows dex2jar path)"),
    ("drozer", "3.1.0", "Dynamic — attack surface", "Pass"),
    ("TrashDroid", "—", "Dynamic — invasive DAST (9-phase)", "Pass (12 findings)"),
    ("Frida", "—", "Dynamic — instrumentation hooks", "Pass (frida-server PID 15250)"),
    ("RMS (Runtime Mobile Security)", "—", "Dynamic — runtime API monitor", "Pass (1,088 API events)"),
    ("objection", "—", "Dynamic — runtime exploration", "Failed (non-console shell)"),
    ("mitmproxy", "—", "Network — interception", "Partial (listener up, 0 app flows)"),
    ("ZAP", "2.17.0", "Network — DAST loopback", "Pass (API verified, no target traffic)"),
    ("OSV.dev", "—", "SCA — advisory query", "Pass (126 components, 0 hits)"),
]

# Remediation roadmap: (priority, action, findings, effort)
ROADMAP = [
    ("P1", "Rotate and restrict the embedded Google API key (package + SHA-256 + API restrictions); move to server-side proxy where possible", "F-05, PoC #6", "Low"),
    ("P1", "Fix the two runtime crashes (DAST-CRASH) with symbolicated R8 mappings; crashes during auth/PHI workflows are availability defects", "F-09", "Medium"),
    ("P1", "Manually verify/clear the TLS trust indicators (MSAL WebView SSL handler, Conscrypt verifier); confirm no SslErrorHandler.proceed path", "F-10, PoC #2/#3", "Medium"),
    ("P1", "Set exported=false (or signature-level permission) on MainActivity, BrowserTabActivity, CurrentTaskBrowserTabActivity and validate Intent input", "F-01, PoC #4/#5", "Low"),
    ("P1", "Lock down Firebase Realtime Database rules (deny unauthenticated read/write, App Check) and verify per-clinician/tenant access", "F-06, PoC #15", "Medium"),
    ("P2", "Enforce cleartextTrafficPermitted=false + network security config; replace remaining http:// endpoints; decide explicit pinning policy with backup pins", "F-16, PoC #1/#14/#24", "Low"),
    ("P2", "Disable/limit WebView addJavascriptInterface, file:// access and remote debugging; validate redirect URLs", "F-14, PoC #9", "Medium"),
    ("P2", "Harden deep links: verified App Links where possible, validate all msauth parameters, never trust deep links as authentication", "F-02, PoC #10/#18", "Medium"),
    ("P2", "Remove PHI/clinical identifiers and real insurance/ICD10 values from release strings; add CI PHI-leakage tests", "F-07, PoC #7", "Medium"),
    ("P2", "Confirm no PHI/patient identifiers reach Firebase Analytics/Crashlytics/AdMob; execute BAAs; disable advertising IDs for clinical builds", "F-23, PoC #8/#26", "Medium"),
    ("P3", "Add production log scrubber; disable verbose SDK logging; regression test for patient/token strings in logcat", "F-08", "Low"),
    ("P3", "Migrate remaining weak-crypto references (MD5/SHA-1/ECB) to AES-256-GCM/SHA-256; document key custody in Keystore", "F-12, PoC #16", "Medium"),
    ("P3", "Parameterize app-owned SQLite queries; encrypt PHI at rest with Keystore-backed keys", "F-13, PoC #22", "Medium"),
    ("P3", "Rebuild native libs with full RELRO + stack canaries; remove unnecessary native code", "F-19, PoC #20", "Medium"),
    ("P3", "Generate SBOM, confirm Guava version (CVE-2020-8908), pin dependencies through CI", "F-20, PoC #13", "Low"),
    ("P4", "Provide QA credentials + staging URL + backend scope to complete auth, session, token-revocation and API testing", "F-21, F-22", "Client"),
    ("P4", "Re-run blocked tools (objection, QARK, MobSF Dynamic, interception proxy) in a console-capable lab with an instrumented build", "F-28", "Lab"),
    ("P4", "Test BLE/Wi-Fi/NFC pairing on a physical device with capture hardware if radio scope is required", "F-17", "Lab"),
]

REFERENCES = [
    "OWASP Mobile Application Security Verification Standard (MASVS) v2 — https://mas.owasp.org/MASVS/",
    "OWASP Mobile Application Security Testing Guide (MASTG) — https://mas.owasp.org/MASTG/",
    "OWASP Mobile Top 10 — https://owasp.org/www-project-mobile-top-10/",
    "OWASP API Security Top 10 — https://owasp.org/API-Security/",
    "CWE Top 25 / CWE Atlas — https://cwe.mitre.org/",
    "HIPAA Security Rule 45 CFR Part 164 Subpart C — https://www.hhs.gov/hipaa/for-professionals/security/",
    "FDA Medical Device Cybersecurity guidance — https://www.fda.gov/medical-devices/medical-device-cybersecurity",
    "NIST SP 800-53 Rev. 5 — https://csrc.nist.gov/publications/detail/sp/800-53/rev-5/final",
    "MITRE ATT&CK for Mobile — https://attack.mitre.org/matrices/enterprise/mobile/",
    "Android platform security — https://source.android.com/docs/security/",
    "CWE-926 Improper Export of Android Application Components — https://cwe.mitre.org/data/definitions/926.html",
    "CWE-295 Improper Certificate Validation — https://cwe.mitre.org/data/definitions/295.html",
    "CWE-319 Cleartext Transmission of Sensitive Information — https://cwe.mitre.org/data/definitions/319.html",
    "CWE-798 Use of Hard-coded Credentials — https://cwe.mitre.org/data/definitions/798.html",
    "NVD CVE-2020-8908 (Guava temp dir permissions) — https://nvd.nist.gov/vuln/detail/CVE-2020-8908",
]
