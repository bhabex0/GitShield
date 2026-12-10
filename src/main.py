import argparse
import csv
import json
import os
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml
from dotenv import load_dotenv

from .scanner.advanced_detector import AdvancedDetector, ADVANCED_RULES, ADVANCED_COMPOSITE_RULES, create_advanced_detector
from .scanner.compliance import ComplianceReporter, datetime_utc_now as compliance_datetime
from .scanner.config_validation import validate_config, ConfigError
from .scanner.credential_verifier import batch_verify, get_verifier, verify_finding as verify_single_finding
from .scanner.dark_web_monitor import DarkWebMonitor, create_dark_web_monitor, import_misp_file, import_stix_file
from .scanner.dspm_discovery import DSPMDiscovery, quick_scan_content
from .scanner.ml_detector import MLSecretDetector, quick_ml_scan
from .scanner.on_call import OnCallManager, create_oncall_manager, quick_escalate
from .scanner.post_incident import PostIncidentReviewManager, create_pir_manager
from .scanner.push_protection import PushProtection, push_protection
from .scanner.sla_tracker import SLA_Tracker, create_sla_tracker
from .scanner.db import (
    complete_scan,
    connect,
    create_scan,
    get_previous_file_hash,
    init_db,
    insert_alert,
    insert_dark_web_correlation,
    insert_file_snapshot,
    list_findings,
    log_event,
    upsert_dark_web_alert,
    upsert_finding,
    upsert_repo,
    upsert_user,
    utc_now,
)
from .scanner.detector import detect_text, severity_gte
from .scanner.entropy import detect_high_entropy_strings
from .scanner.github_app import GitHubAppClient, load_private_key
from .scanner.github_client import GitHubClient
from .scanner.hasher import finding_fingerprint, sha256_text
from .scanner.logging import setup_logging
from .scanner.nhi_governance import NHIGovernance, NHICredential, NHIService
from .scanner.notifier import Notifier
from .scanner.report import export_findings_csv, export_findings_json
from .scanner.remediation_engine import RemediationAction, RemediationEngine, create_default_engine
from .scanner.report import export_findings_csv, export_findings_json
from .scanner.risk_scorer import RiskScorer
from .scanner.sarif import export_findings_sarif
from .scanner.security_campaign import SecurityCampaignManager
from .scanner.siem import send_to_siem
from .scanner.siem_advanced import create_siem_event, dispatch_to_siem
from .scanner.threat_intel import (
    DarkWebCorrelationEngine,
    MISPImporter,
    ThreatIntelDatabase,
    CustomTICollector,
)
from .scanner.verification import verify_finding
from .scanner.external_scanners import ExternalScannerManager, run_all_available_scanners

logger = setup_logging(level=os.getenv("LOG_LEVEL", "INFO"), json_logs=os.getenv("JSON_LOGS", "false").lower() == "true")


def load_config(path: str | Path) -> dict[str, Any]:
    with open(path, "r", encoding="utf-8") as f:
        config = yaml.safe_load(f) or {}
    data_dir = Path(__file__).resolve().parents[1] / "data"
    custom_path = data_dir / "custom_rules.json"
    if custom_path.exists():
        try:
            custom_rules = json.loads(custom_path.read_text(encoding="utf-8"))
            if isinstance(custom_rules, list):
                config.setdefault("detection", {}).setdefault("rules", []).extend(custom_rules)
        except (OSError, json.JSONDecodeError):
            logger.warning("Unable to load custom detection rules from %s", custom_path)
    allowlist_path = data_dir / "allowlist.json"
    if allowlist_path.exists():
        try:
            allowlist = json.loads(allowlist_path.read_text(encoding="utf-8"))
            if isinstance(allowlist, list):
                config.setdefault("detection", {}).setdefault("allowlist", []).extend(allowlist)
        except (OSError, json.JSONDecodeError):
            logger.warning("Unable to load allowlist from %s", allowlist_path)
    return config


def load_users(config: dict[str, Any], config_path: str | Path) -> list[dict[str, Any]]:
    mon = config.get("monitoring", {})
    users = list(mon.get("users", []))
    csv_path = mon.get("users_csv")
    if csv_path:
        p = Path(csv_path)
        if not p.is_absolute():
            p = Path(config_path).resolve().parent / p
        if p.exists():
            with p.open("r", encoding="utf-8-sig", newline="") as f:
                for row in csv.DictReader(f):
                    if row.get("github_username"):
                        users.append({k: (v.strip() if isinstance(v, str) else v) for k, v in row.items()})

    # Merge active monitored users from the DB (dashboard-added users).
    db_url = os.getenv("DATABASE_URL", "sqlite:///./data/gitshield.db")
    if db_url.startswith("sqlite:///"):
        db_path = Path(db_url[len("sqlite:///"):])
        if not db_path.is_absolute():
            db_path = Path.cwd() / db_path
        if db_path.exists():
            try:
                conn = sqlite3.connect(str(db_path))
                conn.row_factory = sqlite3.Row
                rows = conn.execute(
                    "SELECT company_user_id, github_username, email, department, status, approved_by, approved_at FROM monitored_users WHERE status='active'"
                ).fetchall()
                conn.close()
                for row in rows:
                    users.append({k: row[k] for k in row.keys()})
            except Exception:
                pass

    seen = set()
    out = []
    for u in users:
        uname = str(u.get("github_username", "")).strip().lower()
        if not uname or uname in seen:
            continue
        seen.add(uname)
        u = dict(u)
        u["github_username"] = uname
        out.append(u)
    return out


def should_ignore(path: str, config: dict[str, Any]) -> bool:
    mon = config.get("monitoring", {})
    ignore_paths = [p.lower() for p in mon.get("ignore_paths", [])]
    ignore_exts = [e.lower() for e in mon.get("ignore_extensions", [])]
    lp = path.lower()
    if any(seg in lp for seg in ignore_paths):
        return True
    if any(lp.endswith(ext) for ext in ignore_exts):
        return True
    return False


def schema_path() -> Path:
    return Path(__file__).resolve().parents[1] / "sql" / "schema.sql"


def db_connect_from_env():
    load_dotenv()
    db_url = os.getenv("DATABASE_URL", "sqlite:///./data/gitshield.db")
    return connect(db_url)


def cmd_init_db() -> int:
    conn = db_connect_from_env()
    try:
        init_db(conn, schema_path())
        logger.info("Initialized DB using %s", schema_path())
        return 0
    finally:
        conn.close()


def cmd_export(args: argparse.Namespace) -> int:
    conn = db_connect_from_env()
    try:
        rows = conn.execute(
            """
            SELECT f.*, u.company_user_id, u.github_username, u.email as company_email, r.repo_full_name
            FROM findings f
            JOIN monitored_users u ON u.id = f.monitored_user_id
            JOIN repositories r ON r.id = f.repository_id
            ORDER BY f.last_seen_at DESC
            """
        ).fetchall()
        findings = [dict(r) for r in rows]
        if args.export_json:
            p = export_findings_json(findings, args.export_json)
            logger.info("Exported JSON: %s", p)
        if args.export_csv:
            p = export_findings_csv(findings, args.export_csv)
            logger.info("Exported CSV: %s", p)
        if args.export_sarif:
            repo = args.sarif_repo or "unknown/unknown"
            p = export_findings_sarif(findings, repo, output_path=args.export_sarif)
            logger.info("Exported SARIF: %s", p)
        if not args.export_json and not args.export_csv and not args.export_sarif:
            print("No export path provided. Use --export-json, --export-csv, or --export-sarif.")
        return 0
    finally:
        conn.close()


def _send_alerts(conn, scan_id, finding_id, payload, notifier, siem_endpoint=None, siem_type="generic", ticket_system=None, ticket_config=None):
    results = []
    for result in notifier.send(payload):
        insert_alert(
            conn,
            finding_id=finding_id,
            channel=result["channel"],
            target=result["target"],
            payload=payload,
            status=result["status"],
            error=result.get("error"),
        )
        log_event(
            conn,
            actor="system",
            event_type="alert_sent" if result["status"] == "sent" else "alert_failed",
            entity_type="alert",
            entity_id=str(finding_id),
            scan_id=scan_id,
            finding_id=finding_id,
            details=result,
        )
        results.append(result)

    if siem_endpoint:
        siem_result = send_to_siem_endpoint(
            payload,
            siem_endpoint,
            siem_type=siem_type,
        )
        log_event(
            conn,
            actor="system",
            event_type="siem_sent" if siem_result["status"] == "sent" else "siem_failed",
            entity_type="siem",
            entity_id=str(finding_id),
            scan_id=scan_id,
            finding_id=finding_id,
            details=siem_result,
        )
        results.append(siem_result)

    # Ticketing integration - only for high/critical severity
    if ticket_system and payload.get("severity") in ("high", "critical"):
        ticket_result = _create_ticket(payload, ticket_system, ticket_config)
        log_event(
            conn,
            actor="system",
            event_type="ticket_created" if ticket_result["status"] == "created" else "ticket_failed",
            entity_type="ticket",
            entity_id=str(finding_id),
            scan_id=scan_id,
            finding_id=finding_id,
            details=ticket_result,
        )
        results.append(ticket_result)
    return results


def _create_ticket(payload, ticket_system, ticket_config):
    """Create a ticket in the configured ticketing system."""
    finding = {
        "finding_fingerprint": payload.get("finding_fingerprint", ""),
        "severity": payload.get("severity", "medium"),
        "rule_id": payload.get("rule_id", ""),
        "rule_name": payload.get("rule_name", ""),
        "category": payload.get("category", ""),
        "company_user_id": payload.get("company_user", {}).get("company_user_id", ""),
        "github_username": payload.get("github_user", ""),
        "repo_full_name": payload.get("repository", ""),
        "file_path": payload.get("file_path", ""),
        "file_url": payload.get("file_url", ""),
        "commit_sha": payload.get("commit_sha", ""),
        "file_hash_sha256": payload.get("file_hash_sha256", ""),
        "evidence_redacted": payload.get("evidence_redacted", ""),
        "first_seen_at": payload.get("first_seen_at", ""),
        "last_seen_at": payload.get("last_seen_at", ""),
    }

    if ticket_system == "jira":
        return jira_create_ticket(
            finding=finding,
            jira_url=ticket_config.get("jira_url", ""),
            email=ticket_config.get("jira_email", ""),
            api_token=ticket_config.get("jira_api_token", ""),
            project_key=ticket_config.get("jira_project_key", ""),
            issue_type=ticket_config.get("jira_issue_type", "Security"),
            labels=ticket_config.get("jira_labels", ["gitshield", "data-leakage"]),
        )
    if ticket_system == "servicenow":
        return servicenow_create_incident(
            finding=finding,
            instance_url=ticket_config.get("servicenow_url", ""),
            username=ticket_config.get("servicenow_username", ""),
            password=ticket_config.get("servicenow_password", ""),
            assignment_group=ticket_config.get("servicenow_assignment_group"),
            caller_id=ticket_config.get("servicenow_caller_id"),
        )
    return {"system": ticket_system, "status": "failed", "error": "Unknown ticketing system"}


def run_scan(config_path: str) -> int:
    load_dotenv()
    config = load_config(config_path)

    try:
        warnings = validate_config(config)
        for w in warnings:
            logger.warning("Config warning: %s", w)
    except ConfigError as e:
        logger.error("Config error: %s", e)
        return 1

    siem_endpoint = os.getenv("SIEM_ENDPOINT", "")
    siem_type = os.getenv("SIEM_TYPE", "generic")
    ticket_system = os.getenv("TICKET_SYSTEM", "")
    if siem_endpoint:
        logger.info("SIEM endpoint configured: %s (type: %s)", siem_endpoint, siem_type)
    if ticket_system:
        logger.info("Ticketing system configured: %s", ticket_system)

    enable_external = config.get("detection", {}).get("enable_external_scanners", False)
    enable_entropy = config.get("detection", {}).get("enable_entropy", False)
    entropy_threshold = float(config.get("detection", {}).get("entropy_threshold", 3.5))
    verify_credentials = config.get("detection", {}).get("verify_credentials", False)

    conn = db_connect_from_env()
    init_db(conn, schema_path())

    scan_uuid = str(uuid.uuid4())
    scan_id = create_scan(conn, scan_uuid)
    log_event(conn, actor="system", event_type="scan_started", entity_type="scan", entity_id=scan_uuid, scan_id=scan_id, details={"config_path": config_path})

    # GitHub auth: App or PAT
    github_token = os.getenv("GITHUB_TOKEN")
    app_client = None
    app_id = os.getenv("GITHUB_APP_ID")
    private_key_path = os.getenv("GITHUB_APP_PRIVATE_KEY_PATH")
    installation_id = os.getenv("GITHUB_APP_INSTALLATION_ID")
    if app_id and private_key_path and installation_id:
        try:
            private_key = load_private_key(private_key_path)
            app_client = GitHubAppClient(app_id, private_key, installation_id)
            token = app_client.get_installation_token(installation_id)
            github_token = token
            logger.info("Using GitHub App authentication")
        except Exception as e:
            logger.warning("GitHub App auth failed, falling back to PAT: %s", e)

    gh = GitHubClient(token=github_token)
    notifier = Notifier(config)
    rules = config.get("detection", {}).get("rules", [])
    allowlist = config.get("detection", {}).get("allowlist", [])
    mon = config.get("monitoring", {})
    max_bytes = int(mon.get("max_file_size_kb", 512)) * 1024
    users = load_users(config, config_path)

    # Initialize ML detector
    enable_ml = config.get("detection", {}).get("enable_ml_detection", True)
    ml_detector = MLSecretDetector(entropy_threshold=entropy_threshold) if enable_ml else None

    # Initialize push protection
    enable_push_protection = config.get("detection", {}).get("enable_push_protection", False)
    push_protector = PushProtection(detector if enable_ml else None, rules, allowlist) if enable_push_protection else None

    totals = {"users": 0, "repos": 0, "files": 0, "findings": 0, "external_findings": 0, "verified_findings": 0, "ml_findings": 0}
    try:
        for user in users:
            username = user.get("github_username")
            if not username:
                continue
            monitored_user_id = upsert_user(conn, user)
            totals["users"] += 1
            logger.info("Scanning user: %s", username)
            try:
                repos = gh.list_public_repos(username)
            except Exception as e:
                logger.error("User scan error for %s: %s", username, e)
                log_event(conn, actor="system", event_type="user_scan_error", entity_type="user", entity_id=str(username), scan_id=scan_id, details={"error": str(e)})
                continue
            for repo in repos:
                repo_id = upsert_repo(conn, monitored_user_id, repo)
                totals["repos"] += 1
                branch = repo.get("default_branch") or "main"
                try:
                    branch_sha = gh.get_default_branch_sha(repo["full_name"], branch)
                except Exception as e:
                    logger.error("Repo scan error %s: %s", repo["full_name"], e)
                    log_event(conn, actor="system", event_type="repo_scan_error", entity_type="repo", entity_id=repo["full_name"], scan_id=scan_id, details={"error": str(e)})
                    continue
                if not branch_sha:
                    continue
                try:
                    tree = gh.list_tree(repo["full_name"], branch_sha)
                except Exception as e:
                    logger.error("Repo tree error %s: %s", repo["full_name"], e)
                    log_event(conn, actor="system", event_type="repo_tree_error", entity_type="repo", entity_id=repo["full_name"], scan_id=scan_id, details={"error": str(e)})
                    continue
                total_blobs = len([i for i in tree if i.get("type") == "blob"])
                blob_count = 0
                logger.info("Scanning repo %s: %d blobs to process", repo["full_name"], total_blobs)
                for item in tree:
                    if item.get("type") != "blob":
                        continue
                    path = item.get("path", "")
                    size = int(item.get("size") or 0)
                    if should_ignore(path, config) or size > max_bytes:
                        continue
                    blob_sha = item.get("sha")
                    blob_count += 1
                    if blob_count % 50 == 0:
                        logger.info("  Scanning %s: %d/%d blobs", repo["full_name"], blob_count, total_blobs)
                    try:
                        text = gh.get_blob_text(repo["full_name"], blob_sha)
                    except Exception as e:
                        logger.error("Blob fetch error %s/%s: %s", repo["full_name"], path, e)
                        log_event(conn, actor="system", event_type="blob_fetch_error", entity_type="file", entity_id=path, scan_id=scan_id, details={"repo": repo["full_name"], "error": str(e)})
                        continue
                    if text is None:
                        continue
                    totals["files"] += 1
                    file_hash = sha256_text(text)
                    prev_hash = get_previous_file_hash(conn, repo_id, path)
                    snapshot_status = "new" if prev_hash is None else ("unchanged" if prev_hash == file_hash else "modified")
                    insert_file_snapshot(conn, scan_id=scan_id, repository_id=repo_id, file_path=path, commit_sha=branch_sha, blob_sha=blob_sha, file_hash_sha256=file_hash, file_size=size, status=snapshot_status)

                    # Internal regex detection
                    detections = detect_text(text, path, rules, allowlist)
                    for det in detections:
                        fp_payload = {"rule_id": det["rule_id"], "repo": repo["full_name"], "file_path": path, "category": det["category"], "evidence": det["evidence_redacted"]}
                        fp = finding_fingerprint(fp_payload)
                        finding = {
                            "finding_fingerprint": fp, "scan_id": scan_id, "repository_id": repo_id, "monitored_user_id": monitored_user_id,
                            "rule_id": det["rule_id"], "rule_name": det["rule_name"], "category": det["category"], "severity": det["severity"],
                            "file_path": path, "file_url": f"{repo['html_url']}/blob/{branch}/{path}", "commit_sha": branch_sha,
                            "file_hash_sha256": file_hash, "evidence_redacted": det["evidence_redacted"], "match_count": det["match_count"],
                        }
                        finding_id, is_new = upsert_finding(conn, finding)
                        totals["findings"] += 1
                        event_type = "finding_created" if is_new else "finding_updated"
                        log_event(conn, actor="system", event_type=event_type, entity_type="finding", entity_id=str(finding_id), scan_id=scan_id, finding_id=finding_id, details={"rule_id": det["rule_id"], "severity": det["severity"], "repo": repo["full_name"], "path": path})

                        if notifier.enabled and severity_gte(det["severity"], notifier.min_severity()) and is_new:
                            payload = {
                                "finding_fingerprint": fp, "severity": det["severity"], "rule_id": det["rule_id"], "rule_name": det["rule_name"], "category": det["category"],
                                "company_user": {k: user.get(k) for k in ["company_user_id", "email", "department"]}, "github_user": username,
                                "referenced_user": username, "repository": repo["full_name"], "file_path": path,
                                "file_url": finding["file_url"], "commit_sha": branch_sha, "file_hash_sha256": file_hash,
                                "evidence_redacted": det["evidence_redacted"], "match_count": det["match_count"],
                                "recommended_action": "Validate with repo owner, remove sensitive data, rotate credentials if applicable, and document IRM case.",
                            }
                            ticket_config = {
                                "jira_url": os.getenv("JIRA_URL", ""),
                                "jira_email": os.getenv("JIRA_EMAIL", ""),
                                "jira_api_token": os.getenv("JIRA_API_TOKEN", ""),
                                "jira_project_key": os.getenv("JIRA_PROJECT_KEY", ""),
                                "jira_issue_type": os.getenv("JIRA_ISSUE_TYPE", "Security"),
                                "jira_labels": [l.strip() for l in os.getenv("JIRA_LABELS", "gitshield,data-leakage").split(",") if l.strip()],
                                "servicenow_url": os.getenv("SERVICENOW_URL", ""),
                                "servicenow_username": os.getenv("SERVICENOW_USERNAME", ""),
                                "servicenow_password": os.getenv("SERVICENOW_PASSWORD", ""),
                                "servicenow_assignment_group": os.getenv("SERVICENOW_ASSIGNMENT_GROUP", ""),
                                "servicenow_caller_id": os.getenv("SERVICENOW_CALLER_ID", ""),
                            }
                            _send_alerts(
                                conn, scan_id, finding_id, payload, notifier,
                                siem_endpoint, siem_type, ticket_system, ticket_config,
                            )

                    # Entropy detection
                    if enable_entropy:
                        entropy_findings = detect_high_entropy_strings(text, path, threshold=entropy_threshold, allowlist=allowlist)
                        for ef in entropy_findings:
                            fp = finding_fingerprint({"rule_id": "ENT-001", "repo": repo["full_name"], "file_path": path, "category": "potential_secret", "evidence": ef["evidence_redacted"]})
                            finding = {
                                "finding_fingerprint": fp, "scan_id": scan_id, "repository_id": repo_id, "monitored_user_id": monitored_user_id,
                                "rule_id": "ENT-001", "rule_name": ef["rule_name"], "category": ef["category"], "severity": ef["severity"],
                                "file_path": path, "file_url": f"{repo['html_url']}/blob/{branch}/{path}", "commit_sha": branch_sha,
                                "file_hash_sha256": file_hash, "evidence_redacted": ef["evidence_redacted"], "match_count": ef["match_count"],
                            }
                            finding_id, is_new = upsert_finding(conn, finding)
                            totals["findings"] += 1
                            log_event(conn, actor="system", event_type="finding_created" if is_new else "finding_updated", entity_type="finding", entity_id=str(finding_id), scan_id=scan_id, finding_id=finding_id, details={"rule_id": "ENT-001", "severity": ef["severity"], "entropy": ef["entropy"], "length": ef["string_length"]})

                    # Advanced detection engine (contextual analysis, composite rules, encoding decode)
                    enable_advanced = config.get("detection", {}).get("enable_advanced_detection", False)
                    if enable_advanced:
                        adv_detector = create_advanced_detector()
                        adv_findings = adv_detector.scan(text, path)
                        for af in adv_findings:
                            fp_payload = {"rule_id": af["rule_id"], "repo": repo["full_name"], "file_path": path, "category": af["category"], "evidence": af["evidence_redacted"]}
                            fp = finding_fingerprint(fp_payload)
                            finding = {
                                "finding_fingerprint": fp, "scan_id": scan_id, "repository_id": repo_id, "monitored_user_id": monitored_user_id,
                                "rule_id": af["rule_id"], "rule_name": af["rule_name"], "category": af["category"], "severity": af["severity"],
                                "file_path": path, "file_url": f"{repo['html_url']}/blob/{branch}/{path}", "commit_sha": branch_sha,
                                "file_hash_sha256": file_hash, "evidence_redacted": af["evidence_redacted"], "match_count": af["match_count"],
                                "confidence": af["confidence"],
                                "entropy": af["entropy"],
                                "raw_match": af["raw_match"]
                            }
                            finding_id, is_new = upsert_finding(conn, finding)
                            totals["findings"] += 1
                            event_type = "finding_created" if is_new else "finding_updated"
                            log_event(conn, actor="system", event_type=event_type, entity_type="finding", entity_id=str(finding_id), scan_id=scan_id, finding_id=finding_id, details={"rule_id": af["rule_id"], "severity": af["severity"], "confidence": af["confidence"], "repo": repo["full_name"], "path": path})

                            if notifier.enabled and severity_gte(af["severity"], notifier.min_severity()) and is_new:
                                payload = {
                                    "finding_fingerprint": fp, "severity": af["severity"], "rule_id": af["rule_id"], "rule_name": af["rule_name"], "category": af["category"],
                                    "company_user": {k: user.get(k) for k in ["company_user_id", "email", "department"]}, "github_user": username,
                                    "referenced_user": username, "repository": repo["full_name"], "file_path": path,
                                    "file_url": finding["file_url"], "commit_sha": branch_sha, "file_hash_sha256": file_hash,
                                    "evidence_redacted": af["evidence_redacted"], "match_count": af["match_count"],
                                    "confidence": af["confidence"],
                                    "recommended_action": "Validate with repo owner, remove sensitive data, rotate credentials if applicable, and document IRM case.",
                                }
                                ticket_config = {
                                    "jira_url": os.getenv("JIRA_URL", ""),
                                    "jira_email": os.getenv("JIRA_EMAIL", ""),
                                    "jira_api_token": os.getenv("JIRA_API_TOKEN", ""),
                                    "jira_project_key": os.getenv("JIRA_PROJECT_KEY", ""),
                                    "jira_issue_type": os.getenv("JIRA_ISSUE_TYPE", "Security"),
                                    "jira_labels": [l.strip() for l in os.getenv("JIRA_LABELS", "gitshield,data-leakage").split(",") if l.strip()],
                                    "servicenow_url": os.getenv("SERVICENOW_URL", ""),
                                    "servicenow_username": os.getenv("SERVICENOW_USERNAME", ""),
                                    "servicenow_password": os.getenv("SERVICENOW_PASSWORD", ""),
                                    "servicenow_assignment_group": os.getenv("SERVICENOW_ASSIGNMENT_GROUP", ""),
                                    "servicenow_caller_id": os.getenv("SERVICENOW_CALLER_ID", ""),
                                }
                                _send_alerts(
                                    conn, scan_id, finding_id, payload, notifier,
                                    siem_endpoint, siem_type, ticket_system, ticket_config,
                                )

                    # ML-based detection (Phase 1: AI-Powered Secret Detection)
                    if enable_ml and ml_detector:
                        ml_findings = ml_detector.scan_with_ml(text, path, detections if 'detections' in locals() else None, min_confidence=entropy_threshold)
                        for mf in ml_findings:
                            fp_payload = {"rule_id": mf.get("rule_id"), "repo": repo["full_name"], "file_path": path, "category": mf.get("category"), "evidence": mf.get("evidence_redacted")}
                            fp = finding_fingerprint(fp_payload)
                            finding = {
                                "finding_fingerprint": fp, "scan_id": scan_id, "repository_id": repo_id, "monitored_user_id": monitored_user_id,
                                "rule_id": mf.get("rule_id"), "rule_name": mf.get("rule_name"), "category": mf.get("category"), "severity": mf.get("severity"),
                                "file_path": path, "file_url": f"{repo['html_url']}/blob/{branch}/{path}", "commit_sha": branch_sha,
                                "file_hash_sha256": file_hash, "evidence_redacted": mf.get("evidence_redacted"), "match_count": mf.get("match_count"),
                                "ml_score": mf.get("ml_score"),
                                "combined_score": mf.get("combined_score"),
                                "entity_type": mf.get("entity_type"),
                                "source": mf.get("source"),
                            }
                            finding_id, is_new = upsert_finding(conn, finding)
                            totals["ml_findings"] += 1
                            log_event(conn, actor="system", event_type="finding_created", entity_type="finding", entity_id=str(finding_id), scan_id=scan_id, finding_id=finding_id, details={"rule_id": mf.get("rule_id"), "severity": mf.get("severity"), "ml_score": mf.get("ml_score"), "repo": repo["full_name"], "path": path})

                            if notifier.enabled and severity_gte(mf.get("severity"), notifier.min_severity()) and is_new:
                                payload = {
                                    "finding_fingerprint": fp, "severity": mf.get("severity"), "rule_id": mf.get("rule_id"), "rule_name": mf.get("rule_name"), "category": mf.get("category"),
                                    "company_user": {k: user.get(k) for k in ["company_user_id", "email", "department"]}, "github_user": username,
                                    "referenced_user": username, "repository": repo["full_name"], "file_path": path,
                                    "file_url": finding["file_url"], "commit_sha": branch_sha, "file_hash_sha256": file_hash,
                                    "evidence_redacted": mf.get("evidence_redacted"), "match_count": mf.get("match_count"),
                                    "ml_score": mf.get("ml_score"),
                                    "recommended_action": "Validate with repo owner, remove sensitive data, rotate credentials if applicable, and document IRM case.",
                                }
                                ticket_config = {
                                    "jira_url": os.getenv("JIRA_URL", ""),
                                    "jira_email": os.getenv("JIRA_EMAIL", ""),
                                    "jira_api_token": os.getenv("JIRA_API_TOKEN", ""),
                                    "jira_project_key": os.getenv("JIRA_PROJECT_KEY", ""),
                                    "jira_issue_type": os.getenv("JIRA_ISSUE_TYPE", "Security"),
                                    "jira_labels": [l.strip() for l in os.getenv("JIRA_LABELS", "gitshield,data-leakage").split(",") if l.strip()],
                                    "servicenow_url": os.getenv("SERVICENOW_URL", ""),
                                    "servicenow_username": os.getenv("SERVICENOW_USERNAME", ""),
                                    "servicenow_password": os.getenv("SERVICENOW_PASSWORD", ""),
                                    "servicenow_assignment_group": os.getenv("SERVICENOW_ASSIGNMENT_GROUP", ""),
                                    "servicenow_caller_id": os.getenv("SERVICENOW_CALLER_ID", ""),
                                }
                                _send_alerts(
                                    conn, scan_id, finding_id, payload, notifier,
                                    siem_endpoint, siem_type, ticket_system, ticket_config,
                                )

                    # External scanners (Gitleaks, TruffleHog, Semgrep, Detect-Secrets, Bandit, Safety, pip-audit, Reposilint, Hadolint, GitSecret)
                    if enable_external:
                        import tempfile
                        import subprocess as _subprocess

                        # Clone repo to temp dir for external scanners
                        repo_url = repo.get("html_url", "").replace("github.com/", "github.com/")
                        if github_token:
                            repo_url = repo_url.replace("https://github.com/", f"https://{github_token}@github.com/")

                        tmpdir = tempfile.mkdtemp(prefix="gitshield_scan_")
                        try:
                            clone_cmd = ["git", "clone", "--depth", "1", "--branch", branch, repo_url, tmpdir]
                            clone_result = _subprocess.run(clone_cmd, capture_output=True, text=True, timeout=120)
                            if clone_result.returncode == 0:
                                ext_manager = ExternalScannerManager(config.get("detection", {}))
                                ext_findings = ext_manager.run_all(tmpdir, github_token)
                                for ef in ext_findings:
                                    totals["external_findings"] += 1
                                    if ef.verified:
                                        totals["verified_findings"] += 1
                                    fp = finding_fingerprint({"rule_id": f"EXT:{ef.tool}:{ef.detector_id}", "repo": repo["full_name"], "file_path": ef.file_path, "category": ef.category, "evidence": ef.evidence_redacted})
                                    finding = {
                                        "finding_fingerprint": fp, "scan_id": scan_id, "repository_id": repo_id, "monitored_user_id": monitored_user_id,
                                        "rule_id": f"EXT:{ef.tool}:{ef.detector_id}", "rule_name": ef.detector_name, "category": ef.category, "severity": ef.severity,
                                        "file_path": ef.file_path, "file_url": f"{repo['html_url']}/blob/{branch}/{ef.file_path}", "commit_sha": ef.commit_sha or branch_sha,
                                        "file_hash_sha256": file_hash, "evidence_redacted": ef.evidence_redacted, "match_count": 1,
                                    }
                                    finding_id, is_new = upsert_finding(conn, finding)
                                    if is_new:
                                        log_event(conn, actor="system", event_type="finding_created", entity_type="finding", entity_id=str(finding_id), scan_id=scan_id, finding_id=finding_id, details={"tool": ef.tool, "detector": ef.detector_name, "verified": ef.verified})
                        except _subprocess.TimeoutExpired:
                            logger.warning("Git clone timeout for external scanners: %s", repo["full_name"])
                        except Exception as e:
                            logger.warning("External scanner error for %s: %s", repo["full_name"], e)
                        finally:
                            import shutil as _shutil
                            _shutil.rmtree(tmpdir, ignore_errors=True)

        # ===== PHASE 5: Post-Scan Processing ====
        # Risk Scoring, Campaign Management, Dark Web Correlation

        # --- Risk Scoring ---
        logger.info("Running risk scoring on findings...")
        scorer = RiskScorer()
        all_findings = list_findings(conn)
        scored_findings = scorer.score_batch(all_findings)
        risk_summary = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for f, risk in scored_findings:
            risk_level = risk.risk_level
            if risk_level in risk_summary:
                risk_summary[risk_level] += 1
            # Update finding with risk score in DB
            conn.execute(
                "UPDATE findings SET risk_score=?, updated_at=? WHERE id=?",
                (risk.total_score, utc_now(), f["id"]),
            )
            log_event(
                conn, actor="system", event_type="finding_risk_scored",
                entity_type="finding", entity_id=str(f["id"]), scan_id=scan_id,
                finding_id=f["id"],
                details={"rule_id": f.get("rule_id"), "severity": f.get("severity"),
                         "risk_score": risk.total_score, "risk_level": risk_level},
            )
        totals["risk_scores"] = risk_summary
        conn.commit()

        # --- Campaign Management ---
        logger.info("Creating/updating security campaign...")
        campaign_mgr = SecurityCampaignManager()
        campaign = campaign_mgr.create_campaign(
            name=f"GitShield Scan {scan_uuid[:8]}",
            description=f"Automated scan {scan_uuid} - {totals['findings']} findings detected",
            owner_team="IRM Team",
            assignee="irm-analyst",
            priority="high",
            sla_days=7,
        )

        # Add new findings from this scan to campaign
        for f in all_findings:
            if f.get("status") in ("new", "triaged"):
                campaign_mgr.add_finding_to_campaign(
                    campaign_id=campaign.campaign_id,
                    finding_fingerprint=f.get("finding_fingerprint", ""),
                    severity=f.get("severity", "medium"),
                    risk_score=f.get("risk_score", 0),
                    assigned_to="irm-analyst",
                )

        campaign_metrics = campaign_mgr.get_campaign_metrics(campaign.campaign_id)
        totals["campaign"] = {
            "campaign_id": campaign.campaign_id,
            "name": campaign.name,
            "status": campaign_metrics.get("status") if campaign_metrics else "unknown",
            "total_findings": campaign_metrics.get("total_findings", 0) if campaign_metrics else 0,
            "remediated": campaign_metrics.get("remediated", 0) if campaign_metrics else 0,
            "remediation_rate": campaign_metrics.get("remediation_rate", 0) if campaign_metrics else 0,
        }
        log_event(
            conn, actor="system", event_type="campaign_created",
            entity_type="campaign", entity_id=campaign.campaign_id, scan_id=scan_id,
            details={"name": campaign.name, "status": campaign.status,
                     "total_findings": len(all_findings)},
        )

        # --- Dark Web Correlation ---
        logger.info("Correlating findings with threat intelligence...")
        ti_db = ThreatIntelDatabase()
        correlator = DarkWebCorrelationEngine(ti_db)
        correlations = correlator.correlate_all_findings(all_findings)
        created = 0
        for fingerprint, matches in correlations.items():
            for match in matches:
                log_event(
                    conn, actor="system", event_type="dark_web_correlated",
                    entity_type="dark_web_alert", entity_id=match.indicator_id,
                    finding_id=fingerprint[:8] if fingerprint else None,
                    details={"match_type": match.match_type,
                             "confidence": match.confidence,
                             "source": match.source},
                )
                created += 1
        totals["dark_web_correlations"] = created
        conn.commit()

        # --- DSPM Discovery ---
        logger.info("Running DSPM data discovery...")
        dspm = DSPMDiscovery()
        dspm_findings = []
        # Re-scan files for DSPM (in production, we'd cache file content)
        for user in users:
            username = user.get("github_username")
            if not username:
                continue
            try:
                repos = gh.list_public_repos(username)
            except Exception:
                continue
            for repo in repos:
                branch = repo.get("default_branch") or "main"
                try:
                    branch_sha = gh.get_default_branch_sha(repo["full_name"], branch)
                    tree = gh.list_tree(repo["full_name"], branch_sha)
                except Exception:
                    continue
                for item in tree:
                    if item.get("type") != "blob":
                        continue
                    path = item.get("path", "")
                    size = int(item.get("size") or 0)
                    if should_ignore(path, config) or size > max_bytes:
                        continue
                    try:
                        text = gh.get_blob_text(repo["full_name"], item.get("sha"))
                    except Exception:
                        continue
                    if text is None:
                        continue
                    file_hash = sha256_text(text)
                    asset = dspm.scan_content(text, path, repo["full_name"], file_hash, utc_now())
                    if asset:
                        dspm_findings.append(asset)
        totals["dspm_assets"] = len(dspm_findings)
        critical_assets = dspm.get_critical_assets()
        totals["critical_assets"] = len(critical_assets)
        log_event(
            conn, actor="system", event_type="dspm_discovery_complete",
            entity_type="dspm", entity_id=scan_id,
            details={"assets_found": len(dspm_findings), "critical_assets": len(critical_assets)}
        )

        # --- SLA Tracking ---
        logger.info("Running SLA tracking...")
        sla_tracker = SLA_Tracker()
        sla_tracker.track_findings(all_findings)
        sla_report = sla_tracker.get_report()
        totals["sla_metrics"] = {
            "total_findings": sla_report.total_findings,
            "avg_mttr_hours": sla_report.average_mttr_hours,
            "sla_compliance_rate": sla_report.sla_compliance_rate,
            "breached_sla": sla_report.findings_breached_sla,
        }
        log_event(
            conn, actor="system", event_type="sla_tracking_complete",
            entity_type="sla", entity_id=scan_id,
            details=sla_report.__dict__ if hasattr(sla_report, '__dict__') else sla_report,
        )

        # --- On-Call Management ---
        logger.info("Running on-call escalation...")
        oncall_manager = OnCallManager()
        # Create default rotation if none exists
        if not oncall_manager.rotations:
            oncall_manager.create_rotation(
                rotation_id="primary",
                name="Primary IRM Rotation",
                members=[
                    {"id": "analyst1", "name": "IRM Analyst 1", "email": "irm1@company.example"},
                    {"id": "analyst2", "name": "IRM Analyst 2", "email": "irm2@company.example"},
                ],
                rotation_order=["analyst1", "analyst2"],
            )
        oncall_manager.create_escalation_policy(
            policy_id="default",
            name="Default Escalation Policy",
            severity_levels={
                "critical": {"escalation_after_hours": 1, "max_escalations": 3},
                "high": {"escalation_after_hours": 4, "max_escalations": 2},
                "medium": {"escalation_after_hours": 24, "max_escalations": 1},
                "low": {"escalation_after_hours": 72, "max_escalations": 0},
            },
        )

        # Auto-escalate critical findings that haven't been triaged
        escalated_count = 0
        for f in all_findings:
            if f.get("severity") in ("critical", "high") and f.get("status") == "new":
                result = oncall_manager.escalate_finding(
                    f.get("fingerprint", f.get("finding_fingerprint", "")),
                    f.get("severity", "medium"),
                )
                if result:
                    escalated_count += 1
        totals["escalations"] = escalated_count
        log_event(
            conn, actor="system", event_type="escalation_complete",
            entity_type="escalation", entity_id=scan_id,
            details={"escalated_count": escalated_count},
        )

        # --- Post-Incident Review ---
        logger.info("Creating post-incident reviews for critical findings...")
        pir_manager = PostIncidentReviewManager()
        pir_count = 0
        for f in all_findings:
            if f.get("severity") == "critical":
                pir = pir_manager.create_review(
                    finding_fingerprint=f.get("finding_fingerprint", ""),
                    incident_title=f"Data Leak: {f.get('rule_name', 'Unknown')} in {f.get('repo_full_name', 'Unknown')}",
                    incident_description=f"Data leakage detected: {f.get('rule_name', 'Unknown')} in {f.get('repo_full_name', 'Unknown')} by {f.get('github_username', 'unknown')}",
                    severity=f.get("severity", "critical"),
                    detected_at=f.get("first_seen_at"),
                    remediated_at=f.get("last_seen_at") if f.get("status") == "remediated" else None,
                    created_by="system",
                )
                pir_count += 1
        totals["pir_count"] = pir_count
        log_event(
            conn, actor="system", event_type="pir_created",
            entity_type="pir", entity_id=scan_id,
            details={"pir_count": pir_count},
        )

        complete_scan(conn, scan_id, status="completed", totals=totals)
        log_event(conn, actor="system", event_type="scan_completed", entity_type="scan", entity_id=scan_uuid, scan_id=scan_id, details=totals)
        logger.info("Scan %s completed: %s", scan_uuid, totals)
        print(f"Scan {scan_uuid} completed: {totals}")
        return 0
    except Exception as e:
        complete_scan(conn, scan_id, status="failed", totals=totals, error=str(e))
        log_event(conn, actor="system", event_type="scan_failed", entity_type="scan", entity_id=scan_uuid, scan_id=scan_id, details={"error": str(e), **totals})
        logger.error("Scan %s failed: %s", scan_uuid, e)
        print(f"Scan {scan_uuid} failed: {e}")
        return 1
    finally:
        conn.close()


def cmd_import_misp(path: str) -> int:
    """Import threat indicators from a MISP (open-source) event JSON file."""
    conn = db_connect_from_env()
    try:
        init_db(conn, schema_path())
        ti_db = ThreatIntelDatabase()
        importer = MISPImporter(ti_db)
        count = importer.import_from_file(path)
        logger.info("Imported %d MISP indicators from %s", count, path)
        print(f"Imported {count} MISP threat indicators from {path}")
        return 0
    finally:
        conn.close()


def cmd_import_custom_ti(path: str, source_type: str = "csv") -> int:
    """Import threat indicators from a custom open-source source (CSV or STIX 2.1)."""
    conn = db_connect_from_env()
    try:
        init_db(conn, schema_path())
        ti_db = ThreatIntelDatabase()
        collector = CustomTICollector(ti_db)

        if source_type == "csv":
            count = collector.import_csv(path)
        elif source_type == "stix":
            count = collector.import_stix_21(path)
        else:
            print(f"Unknown source type: {source_type}. Use 'csv' or 'stix'.")
            return 1

        logger.info("Imported %d custom TI indicators from %s", count, path)
        print(f"Imported {count} custom threat intelligence indicators from {path}")
        return 0
    finally:
        conn.close()


def cmd_correlate_dark_web() -> int:
    """Correlate findings against imported threat indicators (open-source only)."""
    conn = db_connect_from_env()
    try:
        init_db(conn, schema_path())
        ti_db = ThreatIntelDatabase()
        correlator = DarkWebCorrelationEngine(ti_db)
        findings = list_findings(conn)
        correlations = correlator.correlate_all_findings(findings)
        created = 0
        for fingerprint, matches in correlations.items():
            for match in matches:
                log_event(
                    conn, actor="system", event_type="dark_web_correlated",
                    entity_type="dark_web_alert", entity_id=match.indicator_id,
                    finding_id=fingerprint[:8] if fingerprint else None,
                    details={"match_type": match.match_type, "confidence": match.confidence, "source": match.source},
                )
                created += 1
        logger.info("Created %d dark-web/threat-intel correlations", created)
        print(f"Created {created} threat intelligence correlations")
        return 0
    finally:
        conn.close()


def run_demo(config_path: str) -> int:
    """End-to-end local demo: all 7 steps without external GitHub credentials."""
    load_dotenv()
    config = load_config(config_path)
    conn = db_connect_from_env()
    init_db(conn, schema_path())
    scan_uuid = str(uuid.uuid4())
    scan_id = create_scan(conn, scan_uuid)
    log_event(conn, actor="system", event_type="demo_scan_started", entity_type="scan", entity_id=scan_uuid, scan_id=scan_id, details={"mode": "demo"})

    siem_type = os.getenv("SIEM_TYPE", "generic")
    ticket_system = os.getenv("TICKET_SYSTEM", "")
    notifier = Notifier(config)
    rules = config.get("detection", {}).get("rules", [])
    allowlist = config.get("detection", {}).get("allowlist", [])
    users = load_users(config, config_path)
    if not users:
        users = [{"company_user_id": "EMP-DEMO", "github_username": "demo-user", "email": "demo@company.example", "department": "Engineering", "approved_by": "security-manager", "approved_at": utc_now()}]

    sample_repo = {"full_name": "demo-user/public-scripts", "html_url": "https://github.com/demo-user/public-scripts", "default_branch": "main"}
    sample_files = [
        {"path": "config/prod.env", "content": "AWS_KEY=AKIAIOSFODNN7EXAMPLE\nDB_PASSWORD=SuperSecret123\n"},
        {"path": "scripts/export.py", "content": "customer_id='CUST-123456'\nemail='client@example.com'\n"},
        {"path": "README.md", "content": "Internal host: api.internal.company.example\n"},
    ]

    totals = {"users": 0, "repos": 0, "files": 0, "findings": 0}
    try:
        for user in users:
            monitored_user_id = upsert_user(conn, user)
            totals["users"] += 1
            repo_id = upsert_repo(conn, monitored_user_id, sample_repo)
            totals["repos"] += 1
            branch_sha = "demo" + scan_uuid[:12]
            for f in sample_files:
                totals["files"] += 1
                file_hash = sha256_text(f["content"])
                prev_hash = get_previous_file_hash(conn, repo_id, f["path"])
                snapshot_status = "new" if prev_hash is None else ("unchanged" if prev_hash == file_hash else "modified")
                insert_file_snapshot(conn, scan_id=scan_id, repository_id=repo_id, file_path=f["path"], commit_sha=branch_sha, blob_sha=file_hash[:40], file_hash_sha256=file_hash, file_size=len(f["content"]), status=snapshot_status)
                detections = detect_text(f["content"], f["path"], rules, allowlist)
                for det in detections:
                    fp = finding_fingerprint({"rule_id": det["rule_id"], "repo": sample_repo["full_name"], "file_path": f["path"], "category": det["category"], "evidence": det["evidence_redacted"]})
                    finding = {
                        "finding_fingerprint": fp, "scan_id": scan_id, "repository_id": repo_id, "monitored_user_id": monitored_user_id,
                        "rule_id": det["rule_id"], "rule_name": det["rule_name"], "category": det["category"], "severity": det["severity"],
                        "file_path": f["path"], "file_url": f"{sample_repo['html_url']}/blob/main/{f['path']}", "commit_sha": branch_sha,
                        "file_hash_sha256": file_hash, "evidence_redacted": det["evidence_redacted"], "match_count": det["match_count"],
                    }
                    finding_id, is_new = upsert_finding(conn, finding)
                    totals["findings"] += 1
                    log_event(conn, actor="system", event_type="finding_created" if is_new else "finding_updated", entity_type="finding", entity_id=str(finding_id), scan_id=scan_id, finding_id=finding_id, details={"demo": True, "rule_id": det["rule_id"]})
                    if notifier.enabled and severity_gte(det["severity"], notifier.min_severity()) and is_new:
                        payload = {
                            "finding_fingerprint": fp, "severity": det["severity"], "rule_id": det["rule_id"], "rule_name": det["rule_name"], "category": det["category"],
                            "company_user": {k: user.get(k) for k in ["company_user_id", "email", "department"]}, "github_user": user.get("github_username"),
                            "referenced_user": user.get("github_username"), "repository": sample_repo["full_name"], "file_path": f["path"],
                            "file_url": finding["file_url"], "commit_sha": branch_sha, "file_hash_sha256": file_hash,
                            "evidence_redacted": det["evidence_redacted"], "match_count": det["match_count"],
                            "recommended_action": "Validate with repo owner, remove sensitive data, rotate credentials if applicable, and document IRM case.",
                        }
                        ticket_config = {
                            "jira_url": os.getenv("JIRA_URL", ""),
                            "jira_email": os.getenv("JIRA_EMAIL", ""),
                            "jira_api_token": os.getenv("JIRA_API_TOKEN", ""),
                            "jira_project_key": os.getenv("JIRA_PROJECT_KEY", ""),
                            "jira_issue_type": os.getenv("JIRA_ISSUE_TYPE", "Security"),
                            "jira_labels": [l.strip() for l in os.getenv("JIRA_LABELS", "gitshield,data-leakage").split(",") if l.strip()],
                            "servicenow_url": os.getenv("SERVICENOW_URL", ""),
                            "servicenow_username": os.getenv("SERVICENOW_USERNAME", ""),
                            "servicenow_password": os.getenv("SERVICENOW_PASSWORD", ""),
                            "servicenow_assignment_group": os.getenv("SERVICENOW_ASSIGNMENT_GROUP", ""),
                            "servicenow_caller_id": os.getenv("SERVICENOW_CALLER_ID", ""),
                        }
                        _send_alerts(
                            conn, scan_id, finding_id, payload, notifier,
                            os.getenv("SIEM_ENDPOINT", ""), siem_type, ticket_system, ticket_config,
                        )

        # Demo dark-web import/correlation (approved-provider simulation)
        sample_dw = [{"provider": "approved-threat-intel", "alert_id": "DW-DEMO-001", "indicator_type": "file_hash", "indicator_value_redacted": "hash:demo", "confidence": "high", "raw_metadata": {"file_hash_sha256": sha256_text(sample_files[0]["content"])}}]
        for a in sample_dw:
            dw_id = upsert_dark_web_alert(conn, a)
            log_event(conn, actor="system", event_type="dark_web_alert_imported", entity_type="dark_web_alert", entity_id=str(dw_id), details=a)
        findings = list_findings(conn)
        for f in findings:
            if f.get("file_hash_sha256") == sha256_text(sample_files[0]["content"]):
                dw_row = conn.execute("SELECT id FROM dark_web_alerts WHERE provider_alert_id='DW-DEMO-001'").fetchone()
                if dw_row:
                    insert_dark_web_correlation(conn, dark_web_alert_id=int(dw_row["id"]), finding_id=f["id"], monitored_user_id=f["monitored_user_id"], reason="file_hash_match")
                    log_event(conn, actor="system", event_type="dark_web_correlated", entity_type="dark_web_alert", entity_id=str(dw_row["id"]), finding_id=f["id"], details={"reason": "file_hash_match"})

        complete_scan(conn, scan_id, status="completed", totals=totals)
        log_event(conn, actor="system", event_type="demo_scan_completed", entity_type="scan", entity_id=scan_uuid, scan_id=scan_id, details=totals)
        logger.info("Demo scan %s completed: %s", scan_uuid, totals)
        print(f"Demo scan {scan_uuid} completed: {totals}")
        print("Artifacts: DB updated, audit log recorded, alerts processed, dark-web correlation simulated.")
        return 0
    except Exception as e:
        complete_scan(conn, scan_id, status="failed", totals=totals, error=str(e))
        log_event(conn, actor="system", event_type="demo_scan_failed", entity_type="scan", entity_id=scan_uuid, scan_id=scan_id, details={"error": str(e)})
        logger.error("Demo scan failed: %s", e)
        print(f"Demo scan failed: {e}")
        return 1
    finally:
        conn.close()


def cmd_verify_credentials() -> int:
    """Verify credentials for all findings using provider APIs."""
    conn = db_connect_from_env()
    try:
        init_db(conn, schema_path())
        findings = list_findings(conn)
        if not findings:
            print("No findings to verify.")
            return 0

        verified_count = 0
        live_count = 0
        for f in findings:
            secret_value = f.get("raw_match", "")
            if not secret_value:
                continue
            result = verify_single_finding(
                rule_id=f.get("rule_id", ""),
                rule_name=f.get("rule_name", ""),
                secret_value=secret_value,
                context=f
            )
            # Update finding with verification result
            conn.execute(
                "UPDATE findings SET verified=?, updated_at=? WHERE id=?",
                (result.verified, utc_now(), f["id"])
            )
            conn.execute(
                """INSERT INTO audit_log (event_time, actor, event_type, entity_type, entity_id, finding_id, details_json)
                     VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (utc_now(), "system", "credential_verified", "finding", str(f["id"]), f["id"],
                 json.dumps({"provider": result.provider, "verified": result.verified, "confidence": result.confidence, "detail": result.detail}))
            )
            if result.verified:
                live_count += 1
            verified_count += 1
        conn.commit()
        logger.info("Verified %d credentials, %d are live", verified_count, live_count)
        print(f"Verified {verified_count} credentials, {live_count} are still live.")
        return 0
    finally:
        conn.close()


def cmd_nhi_summary() -> int:
    """Show NHI (Non-Human Identity) governance summary."""
    conn = db_connect_from_env()
    try:
        init_db(conn, schema_path())
        findings = list_findings(conn)

        nhi = NHIGovernance()
        # Register default services
        nhi.register_service(NHIService(
            service_id="svc-engineering",
            service_name="Engineering",
            team="Engineering",
            environment="production",
            criticality="high",
            contact_email="eng-lead@company.example"
        ))
        nhi.register_service(NHIService(
            service_id="svc-devops",
            service_name="DevOps",
            team="DevOps",
            environment="production",
            criticality="critical",
            contact_email="devops@company.example"
        ))

        # Add rotation policies
        nhi.add_rotation_policy("api_key", 90)
        nhi.add_rotation_policy("oauth_token", 180)
        nhi.add_rotation_policy("database_password", 60)
        nhi.add_rotation_policy("service_account", 90)

        # Create NHI credentials from findings
        for f in findings:
            nhi.create_credential_from_finding(
                finding=f,
                owner_service="svc-engineering",
                owner_team="Engineering",
                service_id="svc-engineering"
            )

        summary = nhi.get_nhi_summary()
        print("=== NHI Governance Summary ===")
        print(f"Total credentials: {summary['total_credentials']}")
        print(f"Active/live: {summary['active_live']}")
        print(f"Revoked: {summary['revoked']}")
        print(f"Critical: {summary['critical']}")
        print(f"Due for rotation: {summary['due_for_rotation']}")
        print(f"Services registered: {summary['services_registered']}")
        print("\nBy type:")
        for t, c in summary["by_type"].items():
            print(f"  {t}: {c}")
        print("\nBy criticality:")
        for c, n in summary["by_criticality"].items():
            print(f"  {c}: {n}")

        # Show credentials due for rotation
        due = nhi.get_credentials_due_for_rotation()
        if due:
            print("\n=== Credentials Due for Rotation ===")
            for c in due:
                print(f"  {c.nhi_id}: {c.name} ({c.credential_type}) - Owner: {c.owner_service}")

        return 0
    finally:
        conn.close()


def cmd_risk_score() -> int:
    """Score all findings using the risk scoring engine."""
    conn = db_connect_from_env()
    try:
        init_db(conn, schema_path())
        findings = list_findings(conn)
        if not findings:
            print("No findings to score.")
            return 0

        scorer = RiskScorer()
        scored = scorer.score_batch(findings)

        print("=== Risk Scoring Results ===")
        print(f"{'Finding':<20} {'Score':<8} {'Level':<12} {'Rule':<30}")
        print("-" * 70)

        critical_count = 0
        high_count = 0
        for f, risk in scored:
            crit = risk.risk_level.upper()
            if crit == "CRITICAL":
                critical_count += 1
            elif crit == "HIGH":
                high_count += 1
            print(f"{f.get('rule_id', 'unknown'):<20} {risk.total_score:<8} {crit:<12} {f.get('rule_name', 'unknown')[:28]:<30}")

        print("-" * 70)
        print(f"Critical risk: {critical_count}, High risk: {high_count}")
        return 0
    finally:
        conn.close()


def cmd_campaign_summary() -> int:
    """Show security campaign summary."""
    conn = db_connect_from_env()
    try:
        init_db(conn, schema_path())
        findings = list_findings(conn)

        campaign_mgr = SecurityCampaignManager()

        # Create a campaign for all open findings
        campaign = campaign_mgr.create_campaign(
            name="Q4 Data Leakage Remediation",
            description="Remediate all data leakage findings from GitHub leak monitoring",
            owner_team="Security",
            assignee="irm-analyst",
            priority="high",
            sla_days=14
        )

        for f in findings:
            if f.get("status") in ("new", "triaged"):
                campaign_mgr.add_finding_to_campaign(
                    campaign_id=campaign.campaign_id,
                    finding_fingerprint=f.get("finding_fingerprint", ""),
                    severity=f.get("severity", "medium"),
                    risk_score=f.get("risk_score", 50),
                    assigned_to="irm-analyst"
                )

        summary = campaign_mgr.get_dashboard_summary()
        print("=== Security Campaign Summary ===")
        print(f"Total campaigns: {summary['total_campaigns']}")
        print(f"Open: {summary['open']}")
        print(f"In progress: {summary['in_progress']}")
        print(f"Complete: {summary['complete']}")
        print(f"Overdue: {summary['overdue']}")
        print(f"Total findings: {summary['total_findings']}")
        print(f"Total remediated: {summary['total_remediated']}")
        print(f"Remediation rate: {summary['remediation_rate']}%")

        # Show campaign metrics
        metrics = campaign_mgr.get_campaign_metrics(campaign.campaign_id)
        if metrics:
            print(f"\nCampaign '{campaign.name}':")
            print(f"  Status: {metrics['status']}")
            print(f"  MTTR: {metrics['mttr_hours']} hours")
            print(f"  SLA compliance: {metrics['sla_compliance_percent']}%")

        return 0
    finally:
        conn.close()


def cmd_compliance_report(framework: str, period_start: str, period_end: str,
                          output: str | None = None) -> int:
    """Generate a compliance report (GDPR, SOC2, HIPAA)."""
    conn = db_connect_from_env()
    try:
        init_db(conn, schema_path())
        findings = list_findings(conn)
        audit = conn.execute("SELECT * FROM audit_log ORDER BY id DESC LIMIT 500").fetchall()
        audit_list = [dict(r) for r in audit]

        reporter = ComplianceReporter(findings, audit_list)

        if framework.lower() == "gdpr":
            report = reporter.generate_gdpr_report(period_start, period_end)
        elif framework.lower() == "soc2":
            report = reporter.generate_soc2_report(period_start, period_end)
        elif framework.lower() == "hipaa":
            report = reporter.generate_hipaa_report(period_start, period_end)
        else:
            print(f"Unknown framework: {framework}. Supported: gdpr, soc2, hipaa")
            return 1

        report_dict = {
            "report_id": report.report_id,
            "framework": report.framework,
            "generated_at": report.generated_at,
            "period_start": report.period_start,
            "period_end": report.period_end,
            "total_findings": report.total_findings,
            "critical_findings": report.critical_findings,
            "high_findings": report.high_findings,
            "remediated_findings": report.remediated_findings,
            "open_findings": report.open_findings,
            "avg_mttr_hours": report.avg_mttr_hours,
            "recommendations": report.recommendations
        }

        report_json = json.dumps(report_dict, indent=2, ensure_ascii=False)
        if output:
            with open(output, "w", encoding="utf-8") as f:
                f.write(report_json)
            print(f"Compliance report saved to {output}")
        else:
            print(report_json)

        return 0
    finally:
        conn.close()


def cmd_siem_dispatch(siem_type: str, endpoint: str) -> int:
    """Dispatch findings to a SIEM system."""
    conn = db_connect_from_env()
    try:
        init_db(conn, schema_path())
        findings = list_findings(conn)
        if not findings:
            print("No findings to dispatch.")
            return 0

        scorer = RiskScorer()
        sent = 0
        for f in findings:
            risk = scorer.score_finding(f)
            event = create_siem_event(f, risk_score=risk.total_score)
            result = dispatch_to_siem(event, siem_type, endpoint=endpoint)

            log_event(
                conn, actor="system", event_type="siem_dispatched",
                entity_type="siem", entity_id=event.event_id,
                details={"siem_type": siem_type, "format": result["format"], "endpoint": endpoint}
            )
            sent += 1

        conn.commit()
        logger.info("Dispatched %d findings to %s (%s)", sent, siem_type, endpoint)
        print(f"Dispatched {sent} findings to {siem_type} at {endpoint}")
        return 0
    finally:
        conn.close()


def cmd_dspm_discovery() -> int:
    """Run DSPM data discovery on all repositories."""
    conn = db_connect_from_env()
    try:
        init_db(conn, schema_path())
        dspm = DSPMDiscovery()
        findings = list_findings(conn)
        assets_found = 0
        for f in findings:
            repo_name = f.get("repo_full_name", "unknown")
            file_path = f.get("file_path", "")
            file_hash = f.get("file_hash_sha256", "")
            # We need to re-read the file content for DSPM - in production we'd cache this
            # For now, use the evidence redacted as a proxy
            text_content = f.get("evidence_redacted", "")
            asset = dspm.scan_content(text_content, file_path, repo_name, file_hash, utc_now())
            if asset:
                assets_found += 1
        summary = dspm.get_summary()
        print("=== DSPM Discovery Summary ===")
        print(f"Total assets: {summary.get('total_assets', 0)}")
        print(f"By sensitivity: {summary.get('by_sensitivity', {})}")
        print(f"By data type: {summary.get('by_data_type', {})}")
        print(f"By asset type: {summary.get('by_asset_type', {})}")
        print(f"Compliance coverage: {summary.get('compliance_coverage', {})}")
        print(f"Average exposure score: {summary.get('average_exposure_score', 0)}")
        return 0
    finally:
        conn.close()


def cmd_sla_report() -> int:
    """Show SLA tracking report."""
    conn = db_connect_from_env()
    try:
        init_db(conn, schema_path())
        findings = list_findings(conn)
        tracker = SLA_Tracker()
        tracker.track_findings(findings)
        report = tracker.get_report()
        print("=== SLA Tracking Report ===")
        print(f"Total findings: {report.total_findings}")
        print(f"Findings with MTTD: {report.findings_with_mttd}")
        print(f"Findings with MTTR: {report.findings_with_mttr}")
        print(f"Average MTTD: {report.average_mttd_hours} hours")
        print(f"Average MTTR: {report.average_mttr_hours} hours")
        print(f"SLA compliance rate: {report.sla_compliance_rate}%")
        print(f"Findings breached SLA: {report.findings_breached_sla}")
        print(f"\nFindings by severity: {report.findings_by_severity}")
        print(f"SLA breaches by severity: {report.sla_breaches_by_severity}")
        return 0
    finally:
        conn.close()


def cmd_oncall_escalate() -> int:
    """Run on-call escalation for unacknowledged findings."""
    conn = db_connect_from_env()
    try:
        init_db(conn, schema_path())
        findings = list_findings(conn)
        manager = OnCallManager()
        # Create default rotation if none exists
        if not manager.rotations:
            manager.create_rotation(
                rotation_id="primary",
                name="Primary IRM Rotation",
                members=[
                    {"id": "analyst1", "name": "IRM Analyst 1", "email": "irm1@company.example"},
                    {"id": "analyst2", "name": "IRM Analyst 2", "email": "irm2@company.example"},
                ],
                rotation_order=["analyst1", "analyst2"],
            )
        manager.create_escalation_policy(
            policy_id="default",
            name="Default Escalation Policy",
            severity_levels={
                "critical": {"escalation_after_hours": 1, "max_escalations": 3},
                "high": {"escalation_after_hours": 4, "max_escalations": 2},
                "medium": {"escalation_after_hours": 24, "max_escalations": 1},
                "low": {"escalation_after_hours": 72, "max_escalations": 0},
            },
        )
        escalated_count = 0
        for f in findings:
            if f.get("severity") in ("critical", "high") and f.get("status") == "new":
                result = manager.escalate_finding(
                    f.get("fingerprint", f.get("finding_fingerprint", "")),
                    f.get("severity", "medium"),
                )
                if result:
                    escalated_count += 1
        print(f"Escalated {escalated_count} findings")
        summary = manager.get_escalation_summary()
        print(f"Total escalations: {summary.get('total_escalations', 0)}")
        print(f"Acknowledged: {summary.get('acknowledged', 0)}")
        print(f"Resolved: {summary.get('resolved', 0)}")
        print(f"Pending: {summary.get('pending', 0)}")
        return 0
    finally:
        conn.close()


def cmd_pir_summary() -> int:
    """Show post-incident review summary."""
    conn = db_connect_from_env()
    try:
        init_db(conn, schema_path())
        manager = PostIncidentReviewManager()
        # Create a sample review if none exist
        findings = list_findings(conn)
        if findings and not manager.reviews:
            manager.create_review(
                finding_fingerprint=findings[0].get("finding_fingerprint", ""),
                incident_title=f"Data Leak: {findings[0].get('rule_name', 'Unknown')}",
                incident_description=findings[0].get("evidence_redacted", ""),
                severity=findings[0].get("severity", "medium"),
            )
        summary = manager.get_review_summary()
        print("=== Post-Incident Review Summary ===")
        print(f"Total reviews: {summary.get('total_reviews', 0)}")
        print(f"By status: {summary.get('by_status', {})}")
        print(f"By severity: {summary.get('by_severity', {})}")
        print(f"Average MTTR: {summary.get('avg_mttr_minutes', 0)} minutes")
        print(f"Completed: {summary.get('completed_count', 0)}")
        print(f"Incomplete: {summary.get('incomplete_count', 0)}")
        return 0
    finally:
        conn.close()
    parser = argparse.ArgumentParser(description="GitShield MVP")
    parser.add_argument("--config", default="src/config.example.yaml", help="Path to YAML config")
    parser.add_argument("--init-db", action="store_true", help="Initialize database schema and exit")
    parser.add_argument("--export-json", help="Export findings to JSON file")
    parser.add_argument("--export-csv", help="Export findings to CSV file")
    parser.add_argument("--export-sarif", help="Export findings to SARIF file")
    parser.add_argument("--sarif-repo", default="unknown/unknown", help="Repo name for SARIF export")
    parser.add_argument("--demo", action="store_true", help="Run local end-to-end demo with sample data (no GitHub credentials required)")
    parser.add_argument("--import-misp", help="Import threat indicators from MISP (open-source) JSON file")
    parser.add_argument("--import-custom-ti", help="Import custom threat intelligence indicators (CSV or STIX 2.1)")
    parser.add_argument("--ti-source-type", choices=["csv", "stix"], default="csv", help="Type of custom TI source (default: csv)")
    parser.add_argument("--correlate-dark-web", action="store_true", help="Correlate findings against imported threat indicators")
    parser.add_argument("--verify-credentials", action="store_true", help="Verify credentials for all findings using provider APIs")
    parser.add_argument("--nhi-summary", action="store_true", help="Show NHI (Non-Human Identity) governance summary")
    parser.add_argument("--risk-score", action="store_true", help="Score all findings using the risk scoring engine")
    parser.add_argument("--campaign-summary", action="store_true", help="Show security campaign summary")
    parser.add_argument("--compliance-report", choices=["gdpr", "soc2", "hipaa"], help="Generate compliance report")
    parser.add_argument("--compliance-period-start", help="Compliance report period start date (ISO format)")
    parser.add_argument("--compliance-period-end", help="Compliance report period end date (ISO format)")
    parser.add_argument("--compliance-output", help="Output file for compliance report")
    parser.add_argument("--siem-dispatch", choices=["splunk_hec", "sentinel_cef", "sentinel_json", "elastic_ecs", "webhook", "soar_trigger"], help="Dispatch findings to SIEM")
    parser.add_argument("--siem-endpoint-override", help="SIEM endpoint URL (overrides SIEM_ENDPOINT env var)")
    parser.add_argument("--dspm-discovery", action="store_true", help="Run DSPM data discovery")
    parser.add_argument("--sla-report", action="store_true", help="Show SLA tracking report")
    parser.add_argument("--oncall-escalate", action="store_true", help="Run on-call escalation")
    parser.add_argument("--pir-summary", action="store_true", help="Show post-incident review summary")
    args = parser.parse_args()

    if args.init_db:
        raise SystemExit(cmd_init_db())
    if args.import_misp:
        raise SystemExit(cmd_import_misp(args.import_misp))
    if args.import_custom_ti:
        raise SystemExit(cmd_import_custom_ti(args.import_custom_ti, args.ti_source_type))
    if args.correlate_dark_web:
        raise SystemExit(cmd_correlate_dark_web())
    if args.verify_credentials:
        raise SystemExit(cmd_verify_credentials())
    if args.nhi_summary:
        raise SystemExit(cmd_nhi_summary())
    if args.risk_score:
        raise SystemExit(cmd_risk_score())
    if args.campaign_summary:
        raise SystemExit(cmd_campaign_summary())
    if args.compliance_report:
        raise SystemExit(cmd_compliance_report(
            args.compliance_report,
            args.compliance_period_start or "",
            args.compliance_period_end or "",
            args.compliance_output
        ))
    if args.siem_dispatch:
        raise SystemExit(cmd_siem_dispatch(
            args.siem_dispatch,
            args.siem_endpoint_override or os.getenv("SIEM_ENDPOINT", "")
        ))
    if args.dspm_discovery:
        raise SystemExit(cmd_dspm_discovery())
    if args.sla_report:
        raise SystemExit(cmd_sla_report())
    if args.oncall_escalate:
        raise SystemExit(cmd_oncall_escalate())


def main() -> None:
    parser = argparse.ArgumentParser(description="GitShield MVP")
    parser.add_argument("--config", default="src/config.example.yaml", help="Path to YAML config")
    parser.add_argument("--init-db", action="store_true", help="Initialize database schema and exit")
    parser.add_argument("--export-json", help="Export findings to JSON file")
    parser.add_argument("--export-csv", help="Export findings to CSV file")
    parser.add_argument("--export-sarif", help="Export findings to SARIF file")
    parser.add_argument("--sarif-repo", default="unknown/unknown", help="Repo name for SARIF export")
    parser.add_argument("--demo", action="store_true", help="Run local end-to-end demo with sample data (no GitHub credentials required)")
    parser.add_argument("--import-misp", help="Import threat indicators from MISP (open-source) JSON file")
    parser.add_argument("--import-custom-ti", help="Import custom threat intelligence indicators (CSV or STIX 2.1)")
    parser.add_argument("--ti-source-type", choices=["csv", "stix"], default="csv", help="Type of custom TI source (default: csv)")
    parser.add_argument("--correlate-dark-web", action="store_true", help="Correlate findings against imported threat indicators")
    parser.add_argument("--verify-credentials", action="store_true", help="Verify credentials for all findings using provider APIs")
    parser.add_argument("--nhi-summary", action="store_true", help="Show NHI (Non-Human Identity) governance summary")
    parser.add_argument("--risk-score", action="store_true", help="Score all findings using the risk scoring engine")
    parser.add_argument("--campaign-summary", action="store_true", help="Show security campaign summary")
    parser.add_argument("--compliance-report", choices=["gdpr", "soc2", "hipaa"], help="Generate compliance report")
    parser.add_argument("--compliance-period-start", help="Compliance report period start date (ISO format)")
    parser.add_argument("--compliance-period-end", help="Compliance report period end date (ISO format)")
    parser.add_argument("--compliance-output", help="Output file for compliance report")
    parser.add_argument("--siem-dispatch", choices=["splunk_hec", "sentinel_cef", "sentinel_json", "elastic_ecs", "webhook", "soar_trigger"], help="Dispatch findings to SIEM")
    parser.add_argument("--siem-endpoint-override", help="SIEM endpoint URL (overrides SIEM_ENDPOINT env var)")
    parser.add_argument("--dspm-discovery", action="store_true", help="Run DSPM data discovery")
    parser.add_argument("--sla-report", action="store_true", help="Show SLA tracking report")
    parser.add_argument("--oncall-escalate", action="store_true", help="Run on-call escalation")
    parser.add_argument("--pir-summary", action="store_true", help="Show post-incident review summary")
    args = parser.parse_args()

    if args.init_db:
        raise SystemExit(cmd_init_db())
    if args.import_misp:
        raise SystemExit(cmd_import_misp(args.import_misp))
    if args.import_custom_ti:
        raise SystemExit(cmd_import_custom_ti(args.import_custom_ti, args.ti_source_type))
    if args.correlate_dark_web:
        raise SystemExit(cmd_correlate_dark_web())
    if args.verify_credentials:
        raise SystemExit(cmd_verify_credentials())
    if args.nhi_summary:
        raise SystemExit(cmd_nhi_summary())
    if args.risk_score:
        raise SystemExit(cmd_risk_score())
    if args.campaign_summary:
        raise SystemExit(cmd_campaign_summary())
    if args.compliance_report:
        raise SystemExit(cmd_compliance_report(
            args.compliance_report,
            args.compliance_period_start or "",
            args.compliance_period_end or "",
            args.compliance_output
        ))
    if args.siem_dispatch:
        raise SystemExit(cmd_siem_dispatch(
            args.siem_dispatch,
            args.siem_endpoint_override or os.getenv("SIEM_ENDPOINT", "")
        ))
    if args.dspm_discovery:
        raise SystemExit(cmd_dspm_discovery())
    if args.sla_report:
        raise SystemExit(cmd_sla_report())
    if args.oncall_escalate:
        raise SystemExit(cmd_oncall_escalate())
    if args.pir_summary:
        raise SystemExit(cmd_pir_summary())
    if args.export_json or args.export_csv or args.export_sarif:
        raise SystemExit(cmd_export(args))
    if args.demo:
        raise SystemExit(run_demo(args.config))
    raise SystemExit(run_scan(args.config))


if __name__ == "__main__":
    main()