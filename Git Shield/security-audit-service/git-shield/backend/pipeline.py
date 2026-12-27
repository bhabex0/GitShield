"""Event normalization, IP enrichment and alert pipeline."""
from __future__ import annotations

import ipaddress
import json
import urllib.request
import uuid
from datetime import datetime, timezone
from typing import Any

from . import db
from .detection import evaluate_rules

ACTIONS = {
    "push",
    "pull_request",
    "fork",
    "create",
    "delete",
    "release",
    "member",
    "public",
    "force_push",
    "clone",
    "auth_failure",
    "failed_login",
    "branch_protection_bypass",
    "branch_protection_changed",
}

GH_EVENT_ACTION = {
    "push": "push",
    "pull_request": "pull_request",
    "fork": "fork",
    "create": "create",
    "delete": "delete",
    "release": "release",
    "member": "member",
    "public": "public",
    "team_add": "member",
}


def _new_id(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex[:16]}"


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _safe_timestamp(value: Any) -> str:
    if isinstance(value, str) and value:
        try:
            dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
        except ValueError:
            pass
    return _now_iso()


def _extract_files(payload: dict[str, Any]) -> list[dict[str, Any]]:
    files: list[dict[str, Any]] = []
    raw_files = payload.get("files")
    if isinstance(raw_files, list):
        for item in raw_files:
            if isinstance(item, str):
                files.append({"filename": item})
            elif isinstance(item, dict):
                files.append(
                    {
                        "filename": item.get("filename") or item.get("path") or "",
                        "patch": item.get("patch") or item.get("diff") or item.get("content") or "",
                    }
                )
    commits = payload.get("commits")
    if isinstance(commits, list):
        seen = {f["filename"] for f in files}
        for commit in commits:
            if not isinstance(commit, dict):
                continue
            names: list[str] = []
            for key in ("added", "modified", "removed"):
                vals = commit.get(key)
                if isinstance(vals, list):
                    names.extend(str(v) for v in vals if v)
            for name in names:
                if name not in seen:
                    seen.add(name)
                    files.append({"filename": name, "patch": commit.get("message") or ""})
    return files


def _extract_submodules(payload: dict[str, Any]) -> list[dict[str, Any]]:
    subs: list[dict[str, Any]] = []
    raw = payload.get("submodules") or payload.get("submodule")
    if isinstance(raw, list):
        for item in raw:
            if isinstance(item, str):
                subs.append({"url": item})
            elif isinstance(item, dict):
                subs.append(item)
    return subs


def enrich_ip(ip: str, config: dict[str, Any]) -> dict[str, Any]:
    if not ip:
        return {"ip": "", "private": True}
    try:
        addr = ipaddress.ip_address(ip)
        if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved:
            return {"ip": ip, "private": True}
    except ValueError:
        pass
    token = config.get("ipinfo_token") or ""
    if token:
        try:
            url = f"https://ipinfo.io/{ip}/json?token={token}"
            with urllib.request.urlopen(url, timeout=2) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            if isinstance(data, dict):
                data.setdefault("ip", ip)
                data.setdefault("private", False)
                return data
        except Exception:  # noqa: BLE001
            pass
    return {"ip": ip, "private": False}


def normalize_event(
    payload: dict[str, Any],
    *,
    client_ip: str | None = None,
    config: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Normalize a GitHub webhook or custom ingest payload into an event dict."""
    config = config or {}
    payload = payload if isinstance(payload, dict) else {}
    gh_event = str(payload.pop("_gh_event", "") or "").lower()

    raw_action = payload.get("action")
    if gh_event in GH_EVENT_ACTION:
        action = GH_EVENT_ACTION[gh_event]
    elif raw_action:
        action = str(raw_action).lower()
    elif payload.get("commits") is not None or payload.get("ref"):
        action = "push"
    else:
        action = "unknown"
    if action == "created":
        action = "create"

    actor_raw = payload.get("actor") or payload.get("sender") or {}
    if not isinstance(actor_raw, dict):
        actor_raw = {}
    actor = {
        "login": str(actor_raw.get("login") or payload.get("actor_login") or "unknown"),
        "id": int(actor_raw.get("id") or payload.get("actor_id") or 0),
        "email": actor_raw.get("email") or payload.get("actor_email"),
        "avatar_url": actor_raw.get("avatar_url") or "",
        "created_at": actor_raw.get("created_at") or payload.get("actor_created_at"),
    }

    repo_raw = payload.get("repo") or payload.get("repository") or {}
    if not isinstance(repo_raw, dict):
        repo_raw = {}
    full_name = str(repo_raw.get("full_name") or "")
    name = str(repo_raw.get("name") or (full_name.split("/")[-1] if full_name else "unknown"))
    owner_raw = repo_raw.get("owner")
    owner_login = owner_raw.get("login") if isinstance(owner_raw, dict) else (str(owner_raw) if owner_raw else (full_name.split("/")[0] if "/" in full_name else "unknown"))
    repo = {
        "full_name": full_name or "unknown/unknown",
        "name": name,
        "private": bool(repo_raw.get("private", True)),
        "owner": {"login": owner_login or "unknown"},
    }

    files = _extract_files(payload)
    files_changed = payload.get("files_changed")
    if files_changed is None:
        files_changed = len(files)
    try:
        files_changed = int(files_changed)
    except (TypeError, ValueError):
        files_changed = len(files)

    ref = payload.get("ref")
    if isinstance(ref, str) and ref.startswith("refs/tags/"):
        default_ref_type = "tag"
    elif isinstance(ref, str) and ref.startswith("refs/heads/"):
        default_ref_type = "branch"
    else:
        default_ref_type = None
    ref_type = payload.get("ref_type") or default_ref_type

    commit_sha = payload.get("commit_sha") or payload.get("after")
    head_commit = payload.get("head_commit")
    if not commit_sha and isinstance(head_commit, dict):
        commit_sha = head_commit.get("id")
    if not commit_sha and isinstance(payload.get("commits"), list) and payload["commits"]:
        first = payload["commits"][0]
        if isinstance(first, dict):
            commit_sha = first.get("id")

    ip_address = str(payload.get("ip_address") or client_ip or "")
    ip_info = payload.get("ip_info")
    if not isinstance(ip_info, dict):
        ip_info = enrich_ip(ip_address, config)

    forced = bool(payload.get("forced")) or action == "force_push"
    public_flag = payload.get("public")
    branch_protection = payload.get("branch_protection")
    bypass = payload.get("bypass")
    member = payload.get("member") if isinstance(payload.get("member"), dict) else None

    event: dict[str, Any] = {
        "id": str(payload.get("id") or _new_id("evt")),
        "action": action,
        "actor": actor,
        "repo": repo,
        "ref": ref if isinstance(ref, str) else None,
        "ref_type": str(ref_type) if ref_type else None,
        "commit_sha": str(commit_sha) if commit_sha else None,
        "forced": forced if action != "force_push" else True,
        "timestamp": _safe_timestamp(payload.get("timestamp")),
        "ip_address": ip_address,
        "ip_info": ip_info,
        "branch_protection": bool(branch_protection) if branch_protection is not None else None,
        "files_changed": files_changed,
        "public": bool(public_flag) if public_flag is not None else (action == "public" or gh_event == "public" or None),
        "bypass": bool(bypass) if bypass is not None else None,
        "member": member,
        "rule_name": payload.get("rule_name"),
        "raw": {k: v for k, v in payload.items() if k != "_files"},
        # internal fields used by the detector (not persisted/serialized)
        "_files": files,
        "submodules": _extract_submodules(payload),
        "polyglot": bool(payload.get("polyglot")),
        "auto_run": bool(payload.get("auto_run")),
        "supply_chain": bool(payload.get("supply_chain")),
    }
    if action == "force_push":
        event["forced"] = True
    return event


def build_alert_message(alert: dict[str, Any], event: dict[str, Any]) -> str:
    actor = (event.get("actor") or {}).get("login", "?")
    repo = (event.get("repo") or {}).get("full_name", "?")
    ts = event.get("timestamp", "")
    detail = alert.get("detail") or alert.get("rule_detail")
    return (
        f"[{alert['severity']}] {detail}\n"
        f"Repository: {repo}\n"
        f"Actor: @{actor}\n"
        f"Time: {ts}"
    )


def process_event(event: dict[str, Any], config: dict[str, Any] | None = None) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Persist an event, run detection and create alert rows.

    Returns (stored_event, created_alerts). Caller is responsible for
    broadcasting and notification dispatch.
    """
    config = config or db.get_config()
    stored = db.insert_event(event)

    rules = db.list_rules()
    detections = evaluate_rules(event, rules, config)
    created: list[dict[str, Any]] = []
    now_iso = _now_iso()
    for det in detections:
        dedup_key = det.get("deduplication_key") or ""
        # deduplicate identical alerts for the same event/key burst
        alert = {
            "id": _new_id("alt"),
            "event_id": stored["id"],
            "threat_id": _new_id("thr"),
            "severity": det.get("severity") or "MED",
            "rule_name": det.get("rule_name") or "unknown",
            "rule_detail": det.get("rule_detail") or det.get("rule_name") or "Anomaly detected",
            "message": build_alert_message(det, event),
            "created_at": now_iso,
            "acknowledged": False,
            "acknowledged_by": None,
            "acknowledged_at": None,
            "deduplication_key": dedup_key,
        }
        saved = db.insert_alert(alert, event_snapshot=stored)
        saved["actor_login"] = (stored.get("actor") or {}).get("login") or ""
        saved["repo_full_name"] = (stored.get("repo") or {}).get("full_name") or ""
        created.append(saved)
    return stored, created
