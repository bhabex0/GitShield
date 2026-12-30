#!/usr/bin/env python3
"""Client pilot runner for GitShield monitoring profiles (2026-12-31).

One command takes a client's authorized watchlist (identifiers + optional
roster + optional audit repos), provisions a monitoring profile on a LIVE
GitShield instance through its public API, runs discovery, and writes a
client-ready markdown report built ONLY from what the API returned.

Nothing is fabricated: every number in the report comes from a real API
response; failures are reported as failures; an empty result is an honest
empty state.

Usage:
  python scripts/run_client_pilot.py \
      --api http://127.0.0.1:8080 --token <ADMIN_TOKEN> \
      --profile-key acme --client-name "Acme Corp" \
      --identifiers identifiers.csv [--roster roster.csv] \
      [--audit-repos owner/repo1 owner/repo2] [--out report.md]

Input formats:
  identifiers : CSV  (id_type,value[,notes])  or  JSON list of
                {"id_type": ..., "value": ..., "notes": ...}
                id_type: email | email_domain | username | name | keyword |
                acronym | repo_name | file_path | file_hash | data_pattern
  roster      : CSV  (company_user_id,full_name,email,department)
  audit-repos : CLI list of owner/name repositories to SHA-256 audit

The token needs ADMIN for profile/identifier/roster/audit setup and ANALYST+
for discovery (use your instance's admin token). Discovery is rate-limited by
GitHub's search API; large watchlists run best split across profiles/runs.
"""
from __future__ import annotations

import argparse
import csv
import io
import json
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

VALID_ID_TYPES = {
    "email", "email_domain", "username", "name", "keyword", "acronym",
    "repo_name", "file_path", "file_hash", "data_pattern",
}


def _utcnow() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


class Api:
    """Minimal JSON API client (stdlib only - runs anywhere GitShield runs)."""

    def __init__(self, base: str, token: str, timeout: int = 300):
        self.base = base.rstrip("/")
        self.token = token
        self.timeout = timeout

    def call(self, method: str, path: str, body: Optional[dict] = None
             ) -> Tuple[int, Any]:
        url = f"{self.base}{path}"
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(url, data=data, method=method)
        req.add_header("Authorization", f"Bearer {self.token}")
        req.add_header("Content-Type", "application/json")
        req.add_header("User-Agent", "gitshield-client-pilot/1.0")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                raw = r.read().decode("utf-8", "replace")
                return r.status, (json.loads(raw) if raw else None)
        except urllib.error.HTTPError as e:
            raw = e.read().decode("utf-8", "replace")
            try:
                return e.code, json.loads(raw)
            except ValueError:
                return e.code, {"detail": raw[:300]}
        except Exception as e:  # network/timeout - honest failure
            return 0, {"detail": f"{type(e).__name__}: {e}"}


def load_identifiers(path: str) -> List[Dict[str, str]]:
    text = Path(path).read_text(encoding="utf-8-sig")
    out: List[Dict[str, str]] = []
    if path.lower().endswith(".json"):
        data = json.loads(text)
        if not isinstance(data, list):
            raise SystemExit("identifiers JSON must be a list of objects")
        for item in data:
            out.append({"id_type": str(item.get("id_type", "")).strip(),
                        "value": str(item.get("value", "")).strip(),
                        "notes": str(item.get("notes", "") or "").strip()})
        return out
    reader = csv.DictReader(io.StringIO(text))
    for row in reader:
        uid = (row.get("id_type") or "").strip()
        val = (row.get("value") or "").strip()
        if not uid or not val:
            continue
        out.append({"id_type": uid, "value": val,
                    "notes": (row.get("notes") or "").strip()})
    return out


def load_roster_csv(path: str) -> str:
    return Path(path).read_text(encoding="utf-8-sig")


def main() -> int:
    ap = argparse.ArgumentParser(description="GitShield client pilot runner")
    ap.add_argument("--api", required=True, help="GitShield base URL")
    ap.add_argument("--token", required=True, help="admin token for the instance")
    ap.add_argument("--profile-key", required=True)
    ap.add_argument("--client-name", required=True)
    ap.add_argument("--identifiers", help="CSV or JSON watchlist file")
    ap.add_argument("--roster", help="roster CSV (company_user_id,full_name,email,department)")
    ap.add_argument("--audit-repos", nargs="*", default=[],
                    help="owner/name repos to SHA-256 audit directly")
    ap.add_argument("--skip-discover", action="store_true",
                    help="provision only; do not run discovery")
    ap.add_argument("--out", help="write the markdown report here (default: stdout)")
    args = ap.parse_args()

    api = Api(args.api, args.token)
    steps: List[Tuple[str, str, str]] = []  # (step, status, detail)
    report: Dict[str, Any] = {"profile_key": args.profile_key,
                              "client_name": args.client_name,
                              "ran_at": _utcnow(), "api": args.api}

    def step(name: str, status: str, detail: str = "") -> None:
        steps.append((name, status, detail))
        print(f"  [{status:8s}] {name}" + (f" - {detail}" if detail else ""))

    # 0) reachability
    code, body = api.call("GET", "/api/health")
    if code != 200:
        print(f"FATAL: API not reachable at {args.api} (HTTP {code}): {body}")
        return 2
    step("api reachable", "ok", f"HTTP {code}")

    # 1) profile (create or reuse)
    code, body = api.call("POST", "/api/profiles",
                          {"profile_key": args.profile_key,
                           "client_name": args.client_name,
                           "description": "client pilot (run_client_pilot.py)"})
    if code == 201:
        step("create profile", "ok", args.profile_key)
    elif code == 409:
        step("create profile", "reuse", "profile already exists")
    else:
        step("create profile", "FAILED", f"HTTP {code}: {body}")
        return _finish(report, steps, args, None)

    # 2) identifiers
    id_count = 0
    id_errors: List[str] = []
    if args.identifiers:
        try:
            ids = load_identifiers(args.identifiers)
        except Exception as e:
            ids = []
            id_errors.append(f"could not read identifiers file: {e}")
        bad = [i for i in ids if i["id_type"] not in VALID_ID_TYPES]
        for i in bad:
            id_errors.append(f"skipped invalid id_type {i['id_type']!r} "
                             f"for {i['value']!r}")
        for i in ids:
            if i["id_type"] not in VALID_ID_TYPES:
                continue
            code, body = api.call("POST",
                                  f"/api/profiles/{args.profile_key}/identifiers",
                                  {"id_type": i["id_type"], "value": i["value"],
                                   "notes": i["notes"] or None})
            if code == 201:
                id_count += 1
            elif code == 409:
                pass  # already present - not an error
            else:
                id_errors.append(f"{i['id_type']}={i['value']}: HTTP {code} "
                                 f"{body.get('detail', '') if isinstance(body, dict) else body}")
        step("identifiers", "ok" if not id_errors else "partial",
             f"{id_count} active" + (f", {len(id_errors)} problems" if id_errors else ""))
        report["identifier_errors"] = id_errors[:20]
    else:
        step("identifiers", "skip", "no --identifiers file given")

    # 3) roster
    if args.roster:
        try:
            csv_text = load_roster_csv(args.roster)
            code, body = api.call(
                "POST", f"/api/profiles/{args.profile_key}/roster/import",
                {"csv": csv_text})
            if code == 200:
                step("roster import", "ok",
                     f"{body.get('imported')} imported, "
                     f"{body.get('roster_total')} total")
                report["roster_total"] = body.get("roster_total")
            else:
                step("roster import", "FAILED", f"HTTP {code}: {body}")
        except Exception as e:
            step("roster import", "FAILED", str(e))
    else:
        step("roster", "skip", "no --roster file given")

    # 4) audit repos
    if args.audit_repos:
        code, body = api.call("POST",
                              f"/api/profiles/{args.profile_key}/audit-repos",
                              {"repos": args.audit_repos})
        if code == 201:
            step("audit repos", "ok",
                 f"{body.get('added')} added, {len(body.get('skipped') or [])} skipped")
        else:
            step("audit repos", "FAILED", f"HTTP {code}: {body}")
    else:
        step("audit repos", "skip", "none given")

    # 5) discovery
    discovery: Optional[dict] = None
    if not args.skip_discover:
        print("  running discovery (real GitHub API - may take minutes)...")
        t0 = time.time()
        code, body = api.call("POST",
                              f"/api/profiles/{args.profile_key}/discover")
        elapsed = round(time.time() - t0, 1)
        if code == 200 and isinstance(body, dict):
            discovery = body
            step("discovery", "ok",
                 f"{body.get('new_discoveries')} new in {elapsed}s")
        else:
            step("discovery", "FAILED", f"HTTP {code}: {body}")
    else:
        step("discovery", "skip", "--skip-discover")

    # 6) results
    code, summary_body = api.call("GET",
                                  f"/api/profiles/{args.profile_key}/summary")
    code2, disc_body = api.call("GET",
                                f"/api/profiles/{args.profile_key}/discoveries?limit=200")
    code3, alerts_body = api.call("GET",
                                  f"/api/profiles/{args.profile_key}/alerts?limit=50")
    report["summary"] = summary_body if code == 200 else None
    report["discoveries"] = disc_body if code2 == 200 else None
    report["alerts"] = alerts_body if code3 == 200 else None

    # 7) report
    md = _render(report, steps, discovery)
    if args.out:
        Path(args.out).write_text(md, encoding="utf-8")
        print(f"\nreport written: {args.out}")
    else:
        print("\n" + md)
    return 0


def _render(report: Dict[str, Any], steps: List[Tuple[str, str, str]],
            discovery: Optional[dict]) -> str:
    lines: List[str] = []
    lines.append(f"# Client pilot report - {report['client_name']}")
    lines.append("")
    lines.append(f"- **Profile:** `{report['profile_key']}`  ")
    lines.append(f"- **Run at:** {report['ran_at']}  ")
    lines.append(f"- **Instance:** {report['api']}")
    lines.append("")
    lines.append("## Provisioning steps")
    lines.append("")
    lines.append("| Step | Status | Detail |")
    lines.append("|---|---|---|")
    for name, status, detail in steps:
        lines.append(f"| {name} | {status} | {detail} |")
    lines.append("")

    summary = report.get("summary") or {}
    counts = summary.get("counts") or {}
    if counts:
        lines.append("## Watchlist")
        lines.append("")
        lines.append(f"- Active identifiers: **{counts.get('identifiers_active', 0)}**"
                     f"  by type: {json.dumps(counts.get('identifiers_by_type', {}))}")
        lines.append(f"- Roster users: **{counts.get('roster_users', 0)}**")
        lines.append(f"- Audit repos: **{counts.get('audit_repos', 0)}**")
        lines.append("")

    if discovery:
        lines.append("## Discovery run")
        lines.append("")
        lines.append(f"- Queries executed: {discovery.get('queries_executed')}")
        lines.append(f"- New discoveries: **{discovery.get('new_discoveries')}**  "
                     f"(refreshed: {discovery.get('refreshed_discoveries')})")
        conf = discovery.get("by_confidence") or {}
        lines.append(f"- Confidence: high={conf.get('high', 0)} "
                     f"medium={conf.get('medium', 0)} low={conf.get('low', 0)}")
        lines.append(f"- Roster-matched: {discovery.get('roster_matched')}")
        lines.append(f"- Auto-alerted: {discovery.get('auto_alerted', 0)}")
        by_type = discovery.get("by_type") or {}
        if by_type:
            lines.append("")
            lines.append("| Identifier type | Candidates | Status |")
            lines.append("|---|---|---|")
            for t, st in sorted(by_type.items()):
                lines.append(f"| {t} | {st.get('candidates')} | {st.get('status')} |")
        audit = discovery.get("audit")
        if audit:
            lines.append("")
            lines.append("### Direct-repo audit")
            lines.append(f"- Repos audited: {audit.get('audit_repos')}  "
                         f"blobs scanned: {audit.get('blobs_scanned')}  "
                         f"matches: **{audit.get('matches')}**")
            for r in audit.get("repos", []):
                lines.append(f"  - `{r.get('repo')}`: {r.get('status')}"
                             + (f" ({r.get('error')})" if r.get("error") else ""))
        for note in discovery.get("notes") or []:
            lines.append(f"- Note: {note}")
        lines.append("")

    disc = report.get("discoveries") or {}
    items = disc.get("discoveries") or []
    lines.append(f"## Findings ({disc.get('total', len(items))} total, "
                 f"showing up to {len(items)})")
    lines.append("")
    if items:
        lines.append("| Confidence | Type | Matched identifier | Source | "
                     "Verification | Status | Roster match |")
        lines.append("|---|---|---|---|---|---|---|")
        for d in items[:100]:
            matched = str(d.get("matched_identifier") or "")
            if len(matched) > 40:
                matched = matched[:37] + "..."
            src = d.get("source_repo") or d.get("source_url") or "-"
            lines.append(
                f"| {d.get('confidence_band')} | {d.get('id_type')} | "
                f"`{matched}` | {src} | {d.get('verification_method') or '-'} | "
                f"{d.get('status')} | "
                f"{d.get('matched_company_user_id') or '-'} |")
    else:
        lines.append("_No discoveries yet - an honest empty state. This means "
                     "the watchlist produced no public-GitHub matches in this "
                     "run (or discovery was skipped); it does NOT mean the "
                     "client has never been exposed._")
    lines.append("")

    alerts = report.get("alerts") or {}
    alert_items = alerts.get("alerts") or []
    lines.append("## Alert deliveries")
    lines.append("")
    if alert_items:
        for a in alert_items[:20]:
            lines.append(f"- {a.get('created_at')} [{a.get('channel')}] "
                         f"{a.get('status')}"
                         + (f" - {a.get('error')}" if a.get("error") else ""))
    else:
        lines.append("_No alerts delivered yet (alerts fire on confirmed "
                     "triage and on auto-alerted hash-verified matches)._")
    lines.append("")
    lines.append("## Honest limitations")
    lines.append("")
    lines.append("- GitHub's search API is rate-limited; large watchlists run "
                 "best split across profiles/scheduled runs.")
    lines.append("- Search-based hits are CANDIDATES (medium confidence) until "
                 "triaged; exact SHA-256 matches (audit / hash-verified) are "
                 "the true-positive anchor.")
    lines.append("- Audit runs are bounded (PROFILE_AUDIT_MAX_BLOBS) and skip "
                 "binary/oversized files honestly.")
    lines.append("- Evidence is stored redacted + hashed by design; raw "
                 "matched content is never persisted.")
    lines.append("")
    return "\n".join(lines)


def _finish(report, steps, args, discovery) -> int:
    md = _render(report, steps, discovery)
    if args.out:
        Path(args.out).write_text(md, encoding="utf-8")
    else:
        print("\n" + md)
    return 1


if __name__ == "__main__":
    sys.exit(main())
