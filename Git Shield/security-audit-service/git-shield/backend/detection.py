"""Detection rule engine for git-shield.

Evaluates normalized webhook events against configurable anomaly rules and
returns alert descriptors. Supports GitHub-style push/PR payloads as well as
custom ingest events carrying file patches, submodule metadata and flags.
"""
from __future__ import annotations

import re
import threading
import time
from datetime import datetime, timezone
from typing import Any

# Default rule set (seeded into the DB on first run).
DEFAULT_RULES: list[dict[str, Any]] = [
    {
        "name": "force_push_protected",
        "description": "Force-push to a protected branch",
        "condition": "force_push_protected",
        "threshold": 1,
        "window_seconds": 0,
        "severity": "CRIT",
    },
    {
        "name": "webhook_tampering",
        "description": "Webhook payload missing required fields",
        "condition": "webhook_tampering",
        "threshold": 1,
        "window_seconds": 0,
        "severity": "CRIT",
    },
    {
        "name": "secret_exposure",
        "description": "Potential secret exposed in a commit",
        "condition": "secret_exposure",
        "threshold": 1,
        "window_seconds": 0,
        "severity": "CRIT",
    },
    {
        "name": "malicious_submodule",
        "description": "Submodule pointing to an untrusted or attacker repository",
        "condition": "malicious_submodule",
        "threshold": 1,
        "window_seconds": 0,
        "severity": "CRIT",
    },
    {
        "name": "supply_chain_inject",
        "description": "Suspicious dependency change in a lockfile or manifest",
        "condition": "supply_chain_inject",
        "threshold": 1,
        "window_seconds": 0,
        "severity": "CRIT",
    },
    {
        "name": "polyglot_payload",
        "description": "Script payload hidden inside an image, font or media file",
        "condition": "polyglot_payload",
        "threshold": 1,
        "window_seconds": 0,
        "severity": "CRIT",
    },
    {
        "name": "branch_protection_bypass",
        "description": "Branch protection rules bypassed",
        "condition": "branch_protection_bypass",
        "threshold": 1,
        "window_seconds": 0,
        "severity": "CRIT",
    },
    {
        "name": "auto_run_config",
        "description": "Auto-run configuration added (.vscode tasks, .idea run configs)",
        "condition": "auto_run_config",
        "threshold": 1,
        "window_seconds": 0,
        "severity": "HIGH",
    },
    {
        "name": "mass_file_change",
        "description": "Mass file change in a single commit",
        "condition": "mass_file_change",
        "threshold": 100,
        "window_seconds": 0,
        "severity": "HIGH",
    },
    {
        "name": "new_account_access",
        "description": "Account younger than 7 days accessing a repository",
        "condition": "new_account_access",
        "threshold": 7,
        "window_seconds": 0,
        "severity": "HIGH",
    },
    {
        "name": "fork_then_mass_push",
        "description": "Fork followed by massive push within an hour",
        "condition": "fork_then_mass_push",
        "threshold": 50,
        "window_seconds": 3600,
        "severity": "HIGH",
    },
    {
        "name": "public_repo",
        "description": "Private repository made public",
        "condition": "public_repo",
        "threshold": 1,
        "window_seconds": 0,
        "severity": "HIGH",
    },
    {
        "name": "auth_failures",
        "description": "Multiple failed authentication attempts from one IP",
        "condition": "auth_failures",
        "threshold": 5,
        "window_seconds": 300,
        "severity": "HIGH",
    },
    {
        "name": "clone_rate",
        "description": "Excessive clones from the same account",
        "condition": "clone_rate",
        "threshold": 10,
        "window_seconds": 300,
        "severity": "MED",
    },
    {
        "name": "delete_branch",
        "description": "Branch deleted",
        "condition": "delete_branch",
        "threshold": 1,
        "window_seconds": 0,
        "severity": "MED",
    },
    {
        "name": "member_added",
        "description": "Repository collaborator or member added",
        "condition": "member_added",
        "threshold": 1,
        "window_seconds": 0,
        "severity": "MED",
    },
    {
        "name": "tag_release",
        "description": "Release or tag published",
        "condition": "tag_release",
        "threshold": 1,
        "window_seconds": 0,
        "severity": "LOW",
    },
]

CONFIDENCE: dict[str, int] = {
    "force_push_protected": 97,
    "webhook_tampering": 95,
    "secret_exposure": 92,
    "malicious_submodule": 90,
    "supply_chain_inject": 86,
    "polyglot_payload": 88,
    "branch_protection_bypass": 94,
    "auto_run_config": 85,
    "mass_file_change": 80,
    "new_account_access": 78,
    "new_account": 78,
    "fork_then_mass_push": 84,
    "public_repo": 90,
    "auth_failures": 80,
    "clone_rate": 70,
    "delete_branch": 72,
    "member_added": 65,
    "tag_release": 60,
}

POLYGLOT_HIDDEN_EXT = {"png", "jpg", "jpeg", "gif", "svg", "webp", "ico", "ttf", "woff", "woff2", "eot", "mp3", "mp4", "pdf"}
SCRIPT_EXT = {"js", "mjs", "cjs", "ts", "php", "py", "sh", "bash", "rb", "pl", "ps1", "bat", "exe", "dll", "so"}
SCRIPT_MARKERS = ("<script", "<?php", "#!/", "eval(", "exec(", "os.system", "subprocess", "child_process", "base64 -d", "powershell", "curl http", "wget http")
SECRET_PATTERNS = [
    re.compile(r"ghp_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
    re.compile(r"aws_secret_access_key\s*[:=]", re.IGNORECASE),
    re.compile(r"sk-[A-Za-z0-9]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"(?:password|passwd|secret|api[_-]?key|token)\s*[:=]\s*['\"][^'\"]{8,}['\"]", re.IGNORECASE),
]
AUTORUN_PATTERNS = (
    ".vscode/tasks.json",
    ".vscode/launch.json",
    ".vscode/settings.json",
    ".idea/runconfigurations",
    ".devcontainer/",
    ".git/hooks/",
)
LOCKFILES = (
    "package-lock.json",
    "npm-shrinkwrap.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "requirements.txt",
    "poetry.lock",
    "pipfile.lock",
    "gemfile.lock",
    "cargo.lock",
    "go.sum",
    "composer.lock",
    "setup.py",
    "pyproject.toml",
    "package.json",
)
SUSPICIOUS_DEP_MARKERS = (
    "postinstall",
    "preinstall",
    "curl http",
    "curl -",
    "wget http",
    "git+http://",
    '"resolved": "http://',
    "eval(",
    "child_process",
    "base64 -d",
    "os.system",
    "subprocess",
)
TRUSTED_SUBMODULE_HOSTS = ("github.com", "gitlab.com", "bitbucket.org")
PROTECTED_BRANCH_HINTS = ("main", "master", "release", "prod")

_WINDOWS: dict[str, list[float]] = {}
_WINDOW_LOCK = threading.Lock()


def reset_windows() -> None:
    """Clear in-memory sliding windows (used by tests)."""
    with _WINDOW_LOCK:
        _WINDOWS.clear()


def _window_hit(key: str, window_seconds: float, now_ts: float) -> int:
    with _WINDOW_LOCK:
        hits = _WINDOWS.setdefault(key, [])
        if window_seconds > 0:
            hits[:] = [t for t in hits if now_ts - t < window_seconds]
        hits.append(now_ts)
        return len(hits)


def _window_count(key: str, window_seconds: float, now_ts: float, record: bool = False) -> int:
    with _WINDOW_LOCK:
        hits = _WINDOWS.setdefault(key, [])
        hits[:] = [t for t in hits if now_ts - t < window_seconds]
        if record:
            hits.append(now_ts)
        return len(hits)


def _actor_age_days(created_at: str | None, now: datetime) -> float | None:
    if not created_at:
        return None
    try:
        created = datetime.fromisoformat(created_at.replace("Z", "+00:00"))
        if created.tzinfo is None:
            created = created.replace(tzinfo=timezone.utc)
        return (now - created).total_seconds() / 86400.0
    except (ValueError, TypeError):
        return None


def _patch_text(files: list[dict[str, Any]]) -> str:
    parts: list[str] = []
    for f in files:
        for key in ("patch", "content", "diff"):
            value = f.get(key)
            if isinstance(value, str):
                parts.append(value)
    return "\n".join(parts).lower()


def _filenames(files: list[dict[str, Any]]) -> list[str]:
    out: list[str] = []
    for f in files:
        name = f.get("filename") or f.get("path") or ""
        if name:
            out.append(str(name).replace("\\", "/").lower())
    return out


def _is_polyglot(filename: str, patch: str) -> bool:
    parts = filename.split("/")[-1].split(".")
    if len(parts) < 2:
        return False
    final_ext = parts[-1]
    prior_ext = parts[-2]
    if final_ext in POLYGLOT_HIDDEN_EXT and prior_ext in SCRIPT_EXT:
        return True
    if final_ext in POLYGLOT_HIDDEN_EXT and any(marker in patch for marker in SCRIPT_MARKERS):
        return True
    return False


def _untrusted_submodule_url(url: str) -> bool:
    url_l = url.strip().lower()
    if not url_l:
        return False
    if url_l.startswith("http://") or url_l.startswith("git@"):
        # git@github.com:org/repo.git is fine; check host
        pass
    host = ""
    if "://" in url_l:
        host = url_l.split("://", 1)[1].split("/", 1)[0].split("@")[-1].split(":")[0]
    elif url_l.startswith("git@"):
        host = url_l.split("@", 1)[1].split(":", 1)[0]
    if url_l.startswith("http://"):
        return True
    if re.match(r"^\d{1,3}(\.\d{1,3}){3}", host):
        return True
    if host and not any(host == h or host.endswith("." + h) for h in TRUSTED_SUBMODULE_HOSTS):
        return True
    return False


def _extract_submodule_urls(event: dict[str, Any], files: list[dict[str, Any]]) -> list[str]:
    urls: list[str] = []
    for sub in event.get("submodules") or []:
        if isinstance(sub, dict) and sub.get("url"):
            urls.append(str(sub["url"]))
        elif isinstance(sub, str):
            urls.append(sub)
    patch = _patch_text(files)
    for match in re.finditer(r'url\s*=\s*([^\s"\']+)', patch):
        urls.append(match.group(1))
    for match in re.finditer(r'"url"\s*:\s*"([^"]+)"', patch):
        urls.append(match.group(1))
    return urls


def _protected_branch(ref: str, branch_protection: bool, branch: str) -> bool:
    if branch_protection:
        return True
    ref_l = (ref or "").lower()
    branch_l = (branch or "").lower()
    if any(hint in ref_l for hint in ("main", "master")) or branch_l in ("main", "master"):
        return bool(ref_l or branch_l)
    return any(f"/{hint}" in ref_l or ref_l.endswith(hint) for hint in PROTECTED_BRANCH_HINTS)


def _fmt_time(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def evaluate_rules(
    event: dict[str, Any],
    rules: list[dict[str, Any]],
    config: dict[str, Any],
    now_ts: float | None = None,
) -> list[dict[str, Any]]:
    """Evaluate all rules against one event; returns alert descriptors."""
    now_ts = time.time() if now_ts is None else now_ts
    now = datetime.fromtimestamp(now_ts, tz=timezone.utc)

    actor = event.get("actor") or {}
    repo = event.get("repo") or {}
    action = (event.get("action") or "").lower()
    actor_login = actor.get("login") or ""
    actor_id = str(actor.get("id") or "")
    repo_full = repo.get("full_name") or ""
    ref = event.get("ref") or ""
    branch = ref.replace("refs/heads/", "") if ref.startswith("refs/heads/") else ref
    ref_type = (event.get("ref_type") or "").lower()
    if not ref_type:
        if ref.startswith("refs/heads/"):
            ref_type = "branch"
        elif ref.startswith("refs/tags/"):
            ref_type = "tag"
    ip_address = event.get("ip_address") or ""

    allowlist = {str(x).strip().lower() for x in (config.get("allowlist") or []) if str(x).strip()}
    if actor_login.lower() in allowlist or actor_id.lower() in allowlist:
        return []

    files = event.get("_files") or []
    filenames = _filenames(files)
    patch = _patch_text(files)
    files_changed = int(event.get("files_changed") or len(filenames) or 0)
    forced = bool(event.get("forced"))
    branch_protection = bool(event.get("branch_protection"))
    bypass = bool(event.get("bypass"))
    is_public = bool(event.get("public"))
    submodule_urls = _extract_submodule_urls(event, files)

    alerts: list[dict[str, Any]] = []

    def emit(rule: dict[str, Any], detail: str, key_suffix: str = "") -> None:
        name = rule["name"]
        dedup = f"{name}:{actor_login}:{repo_full}:{key_suffix or event.get('id', '')}"
        alerts.append(
            {
                "rule_name": name,
                "rule_detail": rule.get("description") or name,
                "condition": rule.get("condition") or name,
                "severity": rule.get("severity") or "MED",
                "detail": detail,
                "confidence": CONFIDENCE.get(rule.get("condition") or name, 75),
                "deduplication_key": dedup,
            }
        )

    for rule in rules:
        condition = (rule.get("condition") or "").lower()
        name = rule.get("name") or condition
        try:
            threshold = float(rule.get("threshold") or 0)
        except (TypeError, ValueError):
            threshold = 0.0
        try:
            window = float(rule.get("window_seconds") or 0)
        except (TypeError, ValueError):
            window = 0.0

        if condition == "force_push_protected":
            if forced and _protected_branch(ref, branch_protection, branch):
                emit(rule, f"Force-push to protected branch '{branch or 'unknown'}'")
        elif condition == "force_push":
            if forced:
                emit(rule, f"Force-push rewriting history on '{branch or 'unknown'}'")
        elif condition == "webhook_tampering":
            if not actor_login or not repo_full or not action:
                emit(rule, "Webhook payload is missing required actor, repository or action fields")
        elif condition == "secret_exposure":
            hit = next((p.pattern for p in SECRET_PATTERNS if p.search(patch)), None)
            secret_files = [n for n in filenames if n.endswith((".env", "id_rsa", "id_dsa", "credentials.json"))]
            if hit or secret_files:
                where = f" in {secret_files[0]}" if secret_files else ""
                emit(rule, f"Potential secret material committed{where}")
        elif condition == "malicious_submodule":
            bad = [u for u in submodule_urls if _untrusted_submodule_url(u)]
            if bad:
                emit(rule, f"Submodule points to untrusted repository {bad[0]}")
        elif condition == "supply_chain_inject":
            dep_files = [n for n in filenames if n.split("/")[-1] in LOCKFILES]
            suspicious = any(marker in patch for marker in SUSPICIOUS_DEP_MARKERS)
            flagged = bool(event.get("supply_chain"))
            if flagged or (dep_files and suspicious):
                where = f" in {dep_files[0]}" if dep_files else ""
                emit(rule, f"Suspicious dependency change detected{where}")
        elif condition == "polyglot_payload":
            hits = [n for n in filenames if _is_polyglot(n, patch)]
            flagged = bool(event.get("polyglot"))
            if flagged or hits:
                where = f": {hits[0]}" if hits else ""
                emit(rule, f"Polyglot payload detected{where}")
        elif condition == "branch_protection_bypass":
            if bypass or action == "branch_protection_bypass":
                emit(rule, f"Branch protection bypassed on '{branch or repo_full}'")
        elif condition == "auto_run_config":
            hits = [n for n in filenames if any(pat in n for pat in AUTORUN_PATTERNS)]
            flagged = bool(event.get("auto_run"))
            if flagged or hits:
                where = f": {hits[0]}" if hits else ""
                emit(rule, f"Auto-run configuration committed{where}")
        elif condition == "mass_file_change":
            if files_changed >= max(1, int(threshold)):
                emit(rule, f"{files_changed} files changed in a single commit (threshold {int(threshold)})")
        elif condition in ("new_account_access", "new_account"):
            age = _actor_age_days(actor.get("created_at"), now)
            if age is not None and age < threshold:
                emit(rule, f"Account @{actor_login} is {age:.1f} days old (threshold {int(threshold)} days)")
        elif condition == "fork_then_mass_push":
            fork_key = f"fork:{actor_login or ip_address}"
            if action == "fork":
                _window_hit(fork_key, max(window, 300), now_ts)
            elif action == "push" and files_changed >= max(1, int(threshold / 2)):
                if _window_count(fork_key, max(window, 300), now_ts) > 0:
                    emit(rule, f"Fork followed by {files_changed}-file push by @{actor_login}")
        elif condition == "public_repo":
            if is_public or action in ("public", "publicized"):
                emit(rule, f"Repository {repo_full} was made public")
        elif condition == "auth_failures":
            if action in ("auth_failure", "failed_login", "auth.failure"):
                count = _window_hit(f"auth:{ip_address or actor_login}", max(window, 60), now_ts)
                if count >= max(1, int(threshold)):
                    emit(rule, f"{count} failed auth attempts from {ip_address or actor_login} in {int(window)}s")
        elif condition == "clone_rate":
            if action in ("clone", "git_clone", "repo.clone"):
                count = _window_hit(f"clone:{actor_login or ip_address}", max(window, 60), now_ts)
                if count > threshold:
                    emit(rule, f"{count} clones by @{actor_login} in {int(window)}s")
        elif condition == "delete_branch":
            if action == "delete" and ref_type == "branch":
                emit(rule, f"Branch '{branch}' deleted")
        elif condition == "tag_release":
            if action == "release" or (action == "create" and ref_type == "tag") or ref_type == "tag":
                emit(rule, f"Release/tag event on {repo_full}")
        elif condition == "member_added":
            if action == "member":
                member = (event.get("member") or {}).get("login") or "unknown"
                emit(rule, f"@{member} added to {repo_full}")
        # unknown condition: ignored

    return alerts


def evaluate_event_alert_count(alerts: list[dict[str, Any]]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for a in alerts:
        counts[a["severity"]] = counts.get(a["severity"], 0) + 1
    return counts
