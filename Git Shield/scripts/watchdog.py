"""GitShield keep-alive watchdog (2026-12-30 resilience package).

Runs as a scheduled task (scripts/install_autostart.ps1) so the platform
survives crashes AND machine reboots (logon trigger). Behaviour:

  * health-polls http://127.0.0.1:8080/api/health every WATCHDOG_INTERVAL
    seconds (default 30)
  * healthy  -> monitor only (a server started elsewhere is never touched)
  * unhealthy + port FREE      -> (re)start uvicorn with the instance
    environment (.env + DATABASE_URL/DEMO_MODE), logging to
    data/logs/watchdog.log
  * unhealthy + port LISTENING -> a hung/zombie server: log loudly and
    email at most once per hour (the watchdog never kills a foreign
    process; human intervention may be needed)
  * repeated failed starts     -> email alert (once per hour), SMTP
    settings from .env (SMTP_HOST/PORT/USER/PASSWORD/FROM + IRM_EMAIL_TO)

--check mode: one health check, print the verdict, exit 0 (healthy) /
1 (unhealthy). No restarts, no emails - safe for monitoring/tests.
"""
from __future__ import annotations

import json
import os
import smtplib
import socket
import subprocess
import sys
import time
import urllib.request
from datetime import datetime, timezone
from email.mime.text import MIMEText
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LOG_DIR = ROOT / "data" / "logs"
LOG_FILE = LOG_DIR / "watchdog.log"
STATE_FILE = LOG_DIR / "watchdog_alert_state"

HOST = "127.0.0.1"
PORT = int(os.getenv("GITSHIELD_PORT", "8080"))
HEALTH_URL = f"http://{HOST}:{PORT}/api/health"
INTERVAL = int(os.getenv("WATCHDOG_INTERVAL", "30"))
FAILS_BEFORE_RESTART = int(os.getenv("WATCHDOG_FAILS", "3"))
ALERT_COOLDOWN_S = 3600


def log(msg: str) -> None:
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")
    line = f"{stamp} {msg}"
    try:
        with open(LOG_FILE, "a", encoding="utf-8") as fh:
            fh.write(line + "\n")
    except OSError:
        pass
    # Console output is OPTIONAL: under pythonw the stdout handle can be a
    # dead pipe (launching shell gone) - a broken pipe must NEVER kill the
    # guardian. The log file above is the primary record.
    try:
        print(line, flush=True)
    except Exception:
        pass


def load_env() -> dict[str, str]:
    """Minimal .env reader (no hard dependency for the watchdog itself)."""
    env = dict(os.environ)
    env_file = ROOT / ".env"
    if env_file.exists():
        for raw in env_file.read_text(encoding="utf-8", errors="replace").splitlines():
            raw = raw.strip()
            if not raw or raw.startswith("#") or "=" not in raw:
                continue
            key, _, val = raw.partition("=")
            env.setdefault(key.strip(), val.strip().strip('"').strip("'"))
    return env


def healthy() -> bool:
    try:
        req = urllib.request.Request(HEALTH_URL, method="GET")
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(req, timeout=6) as resp:
            return resp.status == 200
    except Exception:
        return False


def port_listening() -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(2)
        return sock.connect_ex((HOST, PORT)) == 0


def send_alert(env: dict[str, str], subject: str, body: str) -> None:
    """Best-effort email alert; never raises (the watchdog must survive)."""
    try:
        host = env.get("SMTP_HOST")
        user = env.get("SMTP_USER")
        pwd = env.get("SMTP_PASSWORD")
        to = env.get("IRM_EMAIL_TO") or user
        frm = env.get("SMTP_FROM") or user
        if not (host and user and pwd and to):
            log(f"ALERT (email not configured): {subject}")
            return
        port = int(env.get("SMTP_PORT", "465"))
        msg = MIMEText(body)
        msg["Subject"] = subject
        msg["From"] = frm
        msg["To"] = to
        with smtplib.SMTP_SSL(host, port, timeout=30) as server:
            server.login(user, pwd)
            server.sendmail(frm, [to], msg.as_string())
        log(f"alert email sent: {subject}")
    except Exception as exc:  # noqa: BLE001 - watchdog must never die here
        log(f"alert email FAILED: {exc}")


def alert_cooldown_ok() -> bool:
    try:
        if STATE_FILE.exists():
            data = json.loads(STATE_FILE.read_text(encoding="utf-8"))
            if time.time() - float(data.get("last_alert", 0)) < ALERT_COOLDOWN_S:
                return False
    except (OSError, ValueError):
        pass
    STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
    STATE_FILE.write_text(json.dumps({"last_alert": time.time()}), encoding="utf-8")
    return True


BACKUP_HOUR = int(os.getenv("GITSHIELD_BACKUP_HOUR", "3"))
BACKUP_MINUTE = int(os.getenv("GITSHIELD_BACKUP_MINUTE", "30"))


def maybe_nightly_backup() -> None:
    """Run the nightly DB backup once per day (after BACKUP_HOUR:BACKUP_MINUTE)
    when today's backup file is missing.

    The watchdog is the scheduling backbone when Scheduled Tasks are blocked
    (corporate policy): it lives at logon via the Startup-folder entry and
    triggers scripts/nightly_backup.py itself. Subprocess-isolated - the
    backup's exit code is logged, never fatal to the watchdog.
    """
    now = datetime.now()
    if (now.hour, now.minute) < (BACKUP_HOUR, BACKUP_MINUTE):
        return
    stamp = now.strftime("%Y%m%d")
    backup_file = ROOT / "data" / "backups" / f"gitshield_nightly_{stamp}.db"
    if backup_file.exists():
        return
    script = ROOT / "scripts" / "nightly_backup.py"
    if not script.exists():
        log("nightly backup skipped: scripts/nightly_backup.py not found")
        return
    log("triggering scheduled nightly backup (today's file missing)")
    try:
        proc = subprocess.run([sys.executable, str(script)], cwd=str(ROOT),
                              capture_output=True, text=True, timeout=3600)
        tail = (proc.stdout or proc.stderr or "").strip().splitlines()
        log(f"nightly backup exit={proc.returncode}"
            + (f": {tail[-1][:160]}" if tail else ""))
    except Exception as exc:  # noqa: BLE001 - watchdog must survive
        log(f"nightly backup FAILED: {exc}")


def start_server(env: dict[str, str]) -> subprocess.Popen | None:
    # Prefer console python over pythonw: uvicorn's logging setup can die
    # silently under pythonw (no usable stderr), and a crashed start is
    # worse than a visible one. stderr is captured to server.err.log so a
    # failing start leaves a diagnosable traceback behind.
    py = sys.executable
    if py.lower().endswith("pythonw.exe"):
        candidate = Path(py).with_name("python.exe")
        if candidate.exists():
            py = str(candidate)
    cmd = [py, "-m", "uvicorn", "src.dashboard.app:app",
           "--host", HOST, "--port", str(PORT)]
    child_env = dict(env)
    child_env.setdefault("DATABASE_URL", "sqlite:///./data/gitshield.db")
    log(f"starting server: {' '.join(cmd)}")
    try:
        LOG_DIR.mkdir(parents=True, exist_ok=True)
        err_fh = open(LOG_DIR / "server.err.log", "ab")  # inherited by child
        return subprocess.Popen(
            cmd, cwd=str(ROOT), env=child_env,
            stdout=subprocess.DEVNULL, stderr=err_fh,
            creationflags=getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0),
        )
    except OSError as exc:
        log(f"start FAILED: {exc}")
        return None


def main() -> int:
    if "--check" in sys.argv:
        ok = healthy()
        print(json.dumps({"healthy": ok, "url": HEALTH_URL,
                          "port_listening": port_listening()}))
        return 0 if ok else 1

    env = load_env()
    log(f"watchdog up (interval={INTERVAL}s, fails_before_restart="
        f"{FAILS_BEFORE_RESTART}, health={HEALTH_URL})")
    fails = 0
    start_failures = 0
    managed: subprocess.Popen | None = None

    while True:
        if healthy():
            if fails:
                log("health restored")
            fails = 0
            start_failures = 0
            if managed is not None and managed.poll() is not None:
                managed = None  # our child exited; stop tracking
            maybe_nightly_backup()
            time.sleep(INTERVAL)
            continue

        fails += 1
        if fails < FAILS_BEFORE_RESTART:
            log(f"health check failed ({fails}/{FAILS_BEFORE_RESTART})")
            time.sleep(INTERVAL)
            continue

        if port_listening():
            log("UNHEALTHY but port is LISTENING - zombie/hung server; "
                "watchdog will not kill a foreign process. Human may need "
                "to check the server (or restart it via Settings -> Updates).")
            if alert_cooldown_ok():
                send_alert(env, "[GitShield] SERVER UNHEALTHY (zombie) - "
                           "watchdog cannot fix automatically",
                           f"The GitShield server on port {PORT} accepts "
                           "connections but fails its health check. "
                           f"Host: {socket.gethostname()} at "
                           f"{datetime.now(timezone.utc).isoformat()}")
            time.sleep(INTERVAL)
            continue

        # port free -> (re)start
        if managed is not None and managed.poll() is None:
            managed.terminate()
            try:
                managed.wait(timeout=10)
            except subprocess.TimeoutExpired:
                managed.kill()
        managed = start_server(env)
        if managed is None or managed.poll() is not None:
            start_failures += 1
            log(f"start attempt failed ({start_failures})")
            if start_failures >= 2 and alert_cooldown_ok():
                send_alert(env, "[GitShield] SERVER DOWN - watchdog could "
                           "not restart it",
                           f"Repeated start failures on {socket.gethostname()} "
                           f"at {datetime.now(timezone.utc).isoformat()}. "
                           "See data/logs/watchdog.log")
        else:
            start_failures = 0
            log("server process spawned; waiting for health...")
            for _ in range(20):  # up to ~100s for boot
                time.sleep(5)
                if healthy():
                    log("health OK after restart")
                    break
        fails = 0
        time.sleep(INTERVAL)


if __name__ == "__main__":
    # Outer supervisor: the guardian must NEVER die silently. Any unexpected
    # exception in the loop restarts it (state re-initializes; the log keeps
    # the full history). Verified in the wild 2026-12-30: an inherited broken
    # stdout pipe killed the first instance - both this net and the guarded
    # log() print make that class of death impossible.
    while True:
        try:
            sys.exit(main())
        except KeyboardInterrupt:
            sys.exit(0)
        except SystemExit:
            raise
        except Exception as exc:  # noqa: BLE001 - supervisor net
            try:
                log(f"watchdog loop crashed (restarting in 5s): {exc}")
            except Exception:
                pass
            time.sleep(5)
