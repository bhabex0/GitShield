"""Filesystem + network confinement helpers.

Introduced by the 2026-12-26 security audit to close the family of
attacker-controlled-path endpoints (review items C4, H12-H15, H17):
endpoints that accept ``repo_path`` / ``root`` / ``path`` / ``report_id`` /
``targets[].path`` from request bodies and then walk, read or write server
files without containment.

Every helper FAILS CLOSED: unsafe input raises ``PathGuardError`` (or the
caller returns an honest error) instead of silently operating on the wrong
file.
"""
from __future__ import annotations

import ipaddress
import os
import re
import socket
from pathlib import Path
from typing import Iterable, Union

# Single-component ids (report_id, tracking_id, rule_id, secret names...).
# No separators, no dots-only, no leading dot, bounded length.
_SAFE_COMPONENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")

# Project root: env override, else this file's location (src/scanner -> repo).
_DEFAULT_ROOT = Path(__file__).resolve().parent.parent.parent


class PathGuardError(ValueError):
    """Raised when a caller-supplied path or id cannot be safely resolved."""


def scan_root() -> Path:
    """Root directory that filesystem-scanning endpoints are confined to.

    Override with GITSHIELD_SCAN_ROOT (absolute path recommended).
    """
    raw = os.getenv("GITSHIELD_SCAN_ROOT", "").strip()
    if raw:
        return Path(raw).resolve()
    return _DEFAULT_ROOT


def safe_component(name: Union[str, None]) -> str:
    """Validate a single path component; raise PathGuardError when unsafe."""
    value = str(name or "")
    if not _SAFE_COMPONENT_RE.match(value):
        raise PathGuardError(f"unsafe identifier: {name!r}")
    return value


def confine_path(
    raw: Union[str, Path, None],
    roots: Union[Path, str, Iterable[Union[Path, str]]] | None = None,
    *,
    must_exist: bool = False,
    must_be_dir: bool | None = None,
) -> Path:
    """Resolve ``raw`` and ensure it stays inside one of ``roots``.

    Returns the resolved Path. Raises PathGuardError on:
      - empty input
      - resolution escaping every allowed root (.. / absolute escapes /
        symlink escapes after resolve())
      - missing path when must_exist
      - non-directory when must_be_dir (or must_exist and caller wants dir)

    Symlinks are resolved BEFORE the containment check, so a symlink inside
    the root pointing outside is rejected.
    """
    if raw is None or str(raw).strip() == "":
        raise PathGuardError("empty path")
    candidate = Path(str(raw)).expanduser()
    try:
        resolved = candidate.resolve()
    except (OSError, RuntimeError) as exc:  # pragma: no cover - defensive
        raise PathGuardError(f"cannot resolve path: {exc}") from exc

    if roots is None:
        roots = [scan_root()]
    elif isinstance(roots, (str, Path)):
        roots = [roots]
    allowed = [Path(r).resolve() for r in roots]

    if not any(resolved == root or root in resolved.parents for root in allowed):
        raise PathGuardError(
            f"path escapes the allowed root(s): {raw!r}"
        )
    if must_exist and not resolved.exists():
        raise PathGuardError(f"path does not exist: {raw!r}")
    if must_be_dir and not resolved.is_dir():
        raise PathGuardError(f"path is not a directory: {raw!r}")
    return resolved


def assert_public_host(host: str, port: int | None = None) -> None:
    """Fail closed when ``host`` resolves to a non-public address (H17).

    Blocks SSRF pivots to cloud metadata (169.254.169.254), localhost
    services and RFC1918 ranges. Raises PathGuardError.
    """
    value = str(host or "").strip().strip("[]")
    if not value:
        raise PathGuardError("empty host")
    # Literal IP first (fast path, no DNS)
    try:
        ip = ipaddress.ip_address(value)
        if _is_non_public(ip):
            raise PathGuardError(f"host resolves to a non-public address: {value}")
        return
    except ValueError:
        pass  # not a literal IP - resolve it
    try:
        infos = socket.getaddrinfo(value, port, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        raise PathGuardError(f"host does not resolve: {value}") from exc
    for info in infos:
        try:
            ip = ipaddress.ip_address(info[4][0])
        except ValueError:  # pragma: no cover - defensive
            raise PathGuardError(f"invalid resolved address for {value}")
        if _is_non_public(ip):
            raise PathGuardError(
                f"host '{value}' resolves to a non-public address"
            )


def _is_non_public(ip: ipaddress.ip_address) -> bool:
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_reserved
        or ip.is_multicast
        or ip.is_unspecified
    )
