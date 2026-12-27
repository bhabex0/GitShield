"""Start the GitShield dashboard with proper configuration."""
import os
import sys
from pathlib import Path

# Load .env if it exists
try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

# Set defaults if not provided
if not os.getenv("DATABASE_URL"):
    os.environ["DATABASE_URL"] = "sqlite:///./data/gitshield.db"

if not os.getenv("DEMO_MODE"):
    os.environ["DEMO_MODE"] = "true"  # Default to demo mode for ease of use

if not os.getenv("LOG_LEVEL"):
    os.environ["LOG_LEVEL"] = "INFO"

if not os.getenv("DASHBOARD_HOST"):
    os.environ["DASHBOARD_HOST"] = "127.0.0.1"

if not os.getenv("DASHBOARD_PORT"):
    os.environ["DASHBOARD_PORT"] = "8080"

print("=" * 60)
print("GitShield - Dashboard")
print("=" * 60)
print(f"Database: {os.getenv('DATABASE_URL')}")
print(f"Demo mode: {os.getenv('DEMO_MODE')}")
print(f"Host: {os.getenv('DASHBOARD_HOST')}:{os.getenv('DASHBOARD_PORT')}")
print("=" * 60)
print()
# The old banner printed the hardcoded demo tokens under "Login credentials
# (if DEMO_MODE=false)" - they ONLY work when DEMO_MODE=true, so operators
# following the docs either set useless tokens or published known strings.
_demo_mode = os.getenv("DEMO_MODE", "").strip().lower() in {"1", "true", "yes"}
if _demo_mode:
    print("DEMO MODE is ACTIVE - development only:")
    print("  * No login required (anonymous requests get the demo viewer)")
    print("  * Hardcoded demo tokens are accepted, e.g. irm-analyst-token,")
    print("    irm-viewer-token, irm-admin-token, irm-super-admin-token,")
    print("    api-service-token")
    print("  * NEVER run demo mode exposed to a network.")
    print("  For production: DEMO_MODE=false + RBAC-issued tokens.")
else:
    print("Production mode: sign in with RBAC-issued tokens only")
    print("  (Super Admin -> Users & Roles -> Create user; tokens are")
    print("   shown once at creation).")
    print("  The hardcoded demo tokens are NOT valid in this mode.")
print("=" * 60)
print()

import subprocess
import threading

# Watchdog auto-restart is OFF by default: it watched src/ AND data/, so every
# file edit (and every DB write) restarted the server mid-request. Opt in with
# DASHBOARD_RELOAD=true only if you explicitly want auto-restart during dev.
reload_enabled = os.getenv("DASHBOARD_RELOAD", "false").lower() in {"1", "true", "yes"}
project_root = Path(__file__).resolve().parent
host = os.getenv("DASHBOARD_HOST", "127.0.0.1")
port = int(os.getenv("DASHBOARD_PORT", "8080"))


if not reload_enabled:
    import uvicorn

    uvicorn.run(
        "src.dashboard.app:app",
        host=host,
        port=port,
        reload=False,
    )
else:
    from watchdog.events import FileSystemEventHandler
    from watchdog.observers import Observer

    class GitShieldReloadHandler(FileSystemEventHandler):
        watched_suffixes = {".py", ".html", ".css", ".js", ".json", ".yaml", ".yml"}

        def __init__(self):
            self.process = None
            self.restart_timer = None

        def start_server(self):
            command = [
                sys.executable,
                "-m",
                "uvicorn",
                "src.dashboard.app:app",
                "--host",
                host,
                "--port",
                str(port),
            ]
            self.process = subprocess.Popen(command, cwd=project_root)

        def stop_server(self):
            if self.process is None:
                return
            self.process.terminate()
            try:
                self.process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=5)

        def restart_server(self):
            print("[watchdog] Change detected; restarting GitShield dashboard...", flush=True)
            self.stop_server()
            self.start_server()

        def on_any_event(self, event):
            if event.is_directory:
                return
            path = Path(event.src_path)
            if path.suffix.lower() not in self.watched_suffixes:
                return
            if any(part in {".git", "__pycache__", ".venv", ".pytest_cache"} for part in path.parts):
                return
            if self.restart_timer is not None:
                self.restart_timer.cancel()
            self.restart_timer = threading.Timer(0.3, self.restart_server)
            self.restart_timer.daemon = True
            self.restart_timer.start()

    handler = GitShieldReloadHandler()
    observer = Observer()
    handler.start_server()
    observer.schedule(handler, str(project_root / "src"), recursive=True)
    observer.schedule(handler, str(project_root / "data"), recursive=True)
    observer.start()

    try:
        observer.join()
    except KeyboardInterrupt:
        pass
    finally:
        observer.stop()
        observer.join(timeout=5)
        handler.stop_server()
