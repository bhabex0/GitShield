"""GitShield's production command-line interface.

This is the console entry point used by the package, documentation and
containers.  It drives the same scanner/database as the operational dashboard;
the older SQLAlchemy demo engine remains only for backwards-compatible tests.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
from typing import Sequence

from .main import (
    cmd_init_db,
    db_connect_from_env,
    load_config,
    run_demo,
    run_scan,
    schema_path,
)
from .scanner.db import init_db
from .scanner.ml_detector import MLSecretDetector
from .scanner.model_trainer import train as train_ml_model
from .scanner.push_protection import create_push_protection
from .scanner.report import export_findings_csv, export_findings_json
from .scanner.sarif import export_findings_sarif

DEFAULT_CONFIG = "src/config.example.yaml"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="gitshield", description="GitShield data leakage monitor")
    parser.add_argument("--version", action="version", version="GitShield 1.1.0")
    subparsers = parser.add_subparsers(dest="command", required=True)

    subparsers.add_parser("init", help="Initialize or migrate the operational database")

    for name, help_text in (("scan", "Scan approved public GitHub accounts"),
                            ("demo", "Run a local synthetic demo")):
        command = subparsers.add_parser(name, help=help_text)
        command.add_argument("--config", default=DEFAULT_CONFIG)

    report = subparsers.add_parser("report", help="Export persisted findings")
    report.add_argument("--format", choices=("json", "csv", "sarif"), default="json")
    report.add_argument("--output", help="Destination file (defaults to reports/findings.<format>)")
    report.add_argument("--repo", default="unknown/unknown", help="Repository name used in SARIF")

    alert = subparsers.add_parser("alert", help="Send a redacted test alert")
    alert.add_argument("--config", default=DEFAULT_CONFIG)

    doctor = subparsers.add_parser("doctor", help="Check database, rules and ML readiness")
    doctor.add_argument("--config", default=DEFAULT_CONFIG)

    history = subparsers.add_parser("history", help="Show recent operational scan runs")
    history.add_argument("--limit", type=int, default=10)

    train = subparsers.add_parser("train-ml", help="Train a TF-IDF + Random Forest model")
    train.add_argument("data", help="Labeled JSON, JSONL, NDJSON or CSV dataset")
    train.add_argument("--model", default="data/models/secret_detector.pkl")
    train.add_argument("--trees", type=int, default=100)
    train.add_argument("--random-state", type=int, default=42)

    push = subparsers.add_parser("push-protect", help="Scan local files before commit/push")
    push.add_argument("files", nargs="+", help="Files to scan")
    push.add_argument("--config", default=DEFAULT_CONFIG)
    push.add_argument("--repo", default="local")

    dashboard = subparsers.add_parser("dashboard", help="Start the operational FastAPI dashboard")
    dashboard.add_argument("--host", default=os.getenv("DASHBOARD_HOST", "127.0.0.1"))
    dashboard.add_argument("--port", type=int, default=int(os.getenv("DASHBOARD_PORT", "8080")))
    dashboard.add_argument("--reload", action="store_true")
    return parser


def _findings() -> list[dict]:
    from .scanner.db import list_findings

    conn = db_connect_from_env()
    try:
        init_db(conn, schema_path())
        return list_findings(conn)
    finally:
        conn.close()


def _report(args: argparse.Namespace) -> int:
    findings = _findings()
    extension = "sarif" if args.format == "sarif" else args.format
    output = Path(args.output or Path("reports") / f"findings.{extension}")
    output.parent.mkdir(parents=True, exist_ok=True)
    if args.format == "json":
        export_findings_json(findings, str(output))
    elif args.format == "csv":
        export_findings_csv(findings, str(output))
    else:
        export_findings_sarif(findings, args.repo, output_path=str(output))
    print(json.dumps({"status": "ok", "findings": len(findings), "output": str(output)}))
    return 0


def _alert(config_path: str) -> int:
    from .scanner.notifier import Notifier

    notifier = Notifier(load_config(config_path))
    if not notifier.enabled:
        print("Alerting is disabled in configuration.")
        return 1
    payload = {
        "severity": "critical",
        "rule_id": "TEST-001",
        "rule_name": "GitShield integration test",
        "category": "test",
        "repository": "local/test",
        "file_path": "synthetic.txt",
        "evidence_redacted": "***REDACTED***",
        "recommended_action": "No action required; this is a synthetic delivery test.",
    }
    results = notifier.send(payload)
    print(json.dumps({"results": results}, indent=2))
    return 0 if results and all(item.get("status") == "sent" for item in results) else 1


def _doctor(config_path: str) -> int:
    config = load_config(config_path)
    conn = db_connect_from_env()
    try:
        init_db(conn, schema_path())
        conn.execute("SELECT 1").fetchone()
    finally:
        conn.close()
    detection = config.get("detection", {})
    model_path = detection.get("ml_model_path") or os.getenv("GITSHIELD_ML_MODEL_PATH")
    ml = MLSecretDetector(model_path=model_path) if detection.get(
        "enable_ml_detection", True) else None
    result = {
        "database": "ok",
        "rules": len(detection.get("rules", [])),
        "github_token_configured": bool(os.getenv("GITHUB_TOKEN")),
        "ml": ml.get_model_status() if ml else {"status": "disabled"},
        "config": str(config_path),
    }
    print(json.dumps(result, indent=2))
    return 0


def _history(limit: int) -> int:
    conn = db_connect_from_env()
    try:
        init_db(conn, schema_path())
        rows = conn.execute(
            "SELECT scan_uuid, status, started_at, completed_at, total_users, total_repos, total_files, total_findings, error FROM scans ORDER BY id DESC LIMIT ?",
            (max(1, min(limit, 100)),),
        ).fetchall()
        print(json.dumps([dict(row) for row in rows], indent=2))
        return 0
    finally:
        conn.close()


def _push_protect(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    detection = config.get("detection", {})
    model_path = detection.get("ml_model_path") or os.getenv("GITSHIELD_ML_MODEL_PATH")
    detector = MLSecretDetector(
        entropy_threshold=float(detection.get("entropy_threshold", 3.5)),
        model_path=model_path,
    )
    protector = create_push_protection(
        detection.get("rules", []),
        detection.get("allowlist", []),
        entropy_threshold=float(detection.get("entropy_threshold", 3.5)),
    )
    # Use the configured model as well as the configured rules/allowlist.
    protector.detector = detector
    files = []
    for name in args.files:
        path = Path(name)
        if not path.is_file():
            print(json.dumps({"error": f"File not found: {name}"}))
            return 2
        files.append({"file_path": str(path), "content": path.read_text(
            encoding="utf-8", errors="replace")})
    result = protector.evaluate_push(files, args.repo)
    print(json.dumps({
        "allowed": result.allowed,
        "message": result.message,
        "scan_id": result.scan_id,
        "findings": result.blocked_findings,
        "ml_backend": detector.backend,
    }, indent=2))
    return 0 if result.allowed else 1


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "init":
        return cmd_init_db()
    if args.command == "scan":
        return run_scan(args.config)
    if args.command == "demo":
        return run_demo(args.config)
    if args.command == "report":
        return _report(args)
    if args.command == "alert":
        return _alert(args.config)
    if args.command == "doctor":
        return _doctor(args.config)
    if args.command == "history":
        return _history(args.limit)
    if args.command == "train-ml":
        metadata = train_ml_model(args.data, args.model,
                                  n_estimators=args.trees, random_state=args.random_state)
        print(json.dumps({"status": "ok", "model": args.model, "metadata": metadata}, indent=2))
        return 0
    if args.command == "push-protect":
        return _push_protect(args)
    if args.command == "dashboard":
        import uvicorn

        uvicorn.run("src.dashboard.app:app", host=args.host, port=args.port, reload=args.reload)
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
