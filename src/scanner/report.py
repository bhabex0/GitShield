import csv
import json
from pathlib import Path
from typing import Any


def export_findings_json(findings: list[dict[str, Any]], path: str | Path) -> Path:
    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(findings, indent=2, ensure_ascii=False), encoding="utf-8")
    return out


def export_findings_csv(findings: list[dict[str, Any]], path: str | Path) -> Path:
    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    fields = [
        "id", "severity", "status", "company_user_id", "github_username", "repo_full_name",
        "file_path", "file_url", "rule_id", "rule_name", "category", "file_hash_sha256",
        "evidence_redacted", "first_seen_at", "last_seen_at", "finding_fingerprint",
    ]
    with out.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        for row in findings:
            w.writerow(row)
    return out
