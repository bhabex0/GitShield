"""Seed the committed customer-data rule pack into a running GitShield instance.

Reads rules/customer_data_pack.json and POSTs each rule to /api/custom-rules
(idempotent: rules whose NAME already exists are skipped). The CustomRuleEngine
persists them to data/custom_rules.json, which the scanner merges into every
scan via load_config._normalize_custom_rules (main.py).

Usage (from the "Git Shield" directory):
    .\\git-shield\\.venv\\Scripts\\python.exe scripts\\seed_customer_rules.py
    [--base-url http://127.0.0.1:8080] [--token TOKEN] [--pack PATH]

Token: needs the ADMIN role or above. Default is the DEMO super-admin token -
DEMO MODE ONLY; for a real instance pass --token or set GITSHIELD_ADMIN_TOKEN.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_PACK = ROOT / "rules" / "customer_data_pack.json"


def api(base: str, token: str, method: str, path: str, body: dict | None = None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(
        base.rstrip("/") + path, data=data, method=method,
        headers={"Authorization": "Bearer " + token,
                 "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=60) as resp:
        return json.loads(resp.read().decode("utf-8"))


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--base-url", default=os.getenv("GITSHIELD_BASE_URL",
                                                     "http://127.0.0.1:8080"))
    ap.add_argument("--token",
                    default=os.getenv("GITSHIELD_ADMIN_TOKEN",
                                      "irm-super-admin-token"))
    ap.add_argument("--pack", default=str(DEFAULT_PACK))
    args = ap.parse_args()

    if args.token == "irm-super-admin-token":
        print("WARNING: using the DEMO super-admin token - fine for demo mode, "
              "NOT for a production instance (pass --token).")

    pack = json.loads(Path(args.pack).read_text(encoding="utf-8"))
    rules = pack.get("rules") or []
    print(f"pack: {pack.get('pack', '?')} | rules in pack: {len(rules)}")

    existing = api(args.base_url, args.token, "GET", "/api/custom-rules")
    existing_names = set()
    items = existing.get("rules") if isinstance(existing, dict) else existing
    for item in items or []:
        if isinstance(item, dict):
            existing_names.add(str(item.get("name") or ""))
    print(f"server already has {len(existing_names)} custom rule(s)")

    created = skipped = failed = 0
    for rule in rules:
        if rule.get("name") in existing_names:
            skipped += 1
            continue
        body = {
            "name": rule["name"],
            "description": rule.get("description", ""),
            "status": "enabled",
            "severity": rule.get("severity", "medium"),
            "severity_score": rule.get("severity_score", 50),
            "trigger_type": rule.get("trigger_type", "pattern_match"),
            "pattern": rule.get("pattern", ""),
            "pattern_flags": rule.get("pattern_flags", 0),
            "tags": rule.get("tags", []),
            "is_enabled": True,
        }
        try:
            api(args.base_url, args.token, "POST", "/api/custom-rules", body)
            created += 1
            print(f"  created: {rule['name']}")
        except Exception as exc:  # honest per-rule reporting
            failed += 1
            print(f"  FAILED: {rule['name']}: {exc}")

    print(f"\ndone: created={created} skipped(existing)={skipped} failed={failed}")
    print("the scanner merges these on its NEXT scan (load_config reads "
          "data/custom_rules.json); the rule-change fingerprint then forces a "
          "full walk automatically.")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
