#!/usr/bin/env python3
"""Generate the GitShield Full Tutorial Guide PDF companion.

Prints the tutorial page (src/dashboard/static/tutorial.html) to PDF using
headless Microsoft Edge. The page's @media print rules switch to a light,
ink-friendly theme and force ALL technical blocks visible, so the PDF is the
complete document regardless of the viewer toggle state.

The dashboard server must be running (the script prints from the live URL so
absolute /static/... asset paths - fonts.css, favicon - resolve correctly).

Usage (from the "Git Shield" directory):
    .\\git-shield\\.venv\\Scripts\\python.exe scripts\\generate_tutorial_pdf.py
"""
from __future__ import annotations

import shutil
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "src" / "dashboard" / "static" / "gitshield_tutorial.pdf"
URL = "http://127.0.0.1:8080/tutorial"

EDGE_CANDIDATES = [
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files (x86)\Microsoft\Edge Core\Application\msedge.exe",
]


def find_edge() -> str | None:
    for path in EDGE_CANDIDATES:
        if Path(path).exists():
            return path
    return shutil.which("msedge")


def wait_for_server(timeout: float = 20.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(URL, timeout=3) as r:
                if r.status == 200:
                    return True
        except Exception:
            pass
        time.sleep(1)
    return False


def main() -> int:
    edge = find_edge()
    if not edge:
        print("ERROR: Microsoft Edge not found - cannot print to PDF.", file=sys.stderr)
        return 1
    if not wait_for_server():
        print(f"ERROR: dashboard not reachable at {URL} - start it first "
              "(python run_dashboard.py).", file=sys.stderr)
        return 1

    if OUT.exists():
        OUT.unlink()
    cmd = [
        edge, "--headless", "--disable-gpu", "--no-sandbox",
        "--no-pdf-header-footer",
        f"--print-to-pdf={OUT}",
        "--virtual-time-budget=15000",
        URL,
    ]
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    if not OUT.exists() or OUT.stat().st_size == 0:
        print(f"ERROR: Edge print failed (rc={result.returncode}): "
              f"{(result.stderr or result.stdout)[-500:]}", file=sys.stderr)
        return 1
    print(f"wrote {OUT} ({OUT.stat().st_size:,} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())