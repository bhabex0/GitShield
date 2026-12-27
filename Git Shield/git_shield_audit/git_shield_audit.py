#!/usr/bin/env python3
"""git-shield-audit — GitHub webhook receiver + anomaly notifier.
Single file, stdlib only (< 200 lines). Validates HMAC-SHA256, runs rules,
routes alerts to Slack/Teams/Email/SMS (Twilio).
LIMITATION: GitHub webhooks do NOT include end-user IP/OS/browser/device-fp/
geo/ISP/clone-IP. Those require a client-side agent; this service logs them
as null and never fabricates them or PII beyond platform exposure."""
import base64, hashlib, hmac, json, os, smtplib, ssl, urllib.request, urllib.parse
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from http.server import BaseHTTPRequestHandler, HTTPServer


def env(k, d=""): return os.getenv(k, d)


def load_rules():
    rules, cur = [], None
    for raw in open(env("RULES_FILE", "rules.yaml"), encoding="utf-8"):
        line = raw.rstrip("\n")
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        if s.startswith("- "):
            if cur: rules.append(cur)
            cur = {}
            k, _, v = s[2:].partition(":")
            cur[k.strip()] = v.strip()
        elif ":" in s and cur is not None:
            k, _, v = s.partition(":")
            cur[k.strip()] = v.strip()
    if cur: rules.append(cur)
    return rules


SEC = env("GITHUB_WEBHOOK_SECRET").encode()
ALLOW = {x.strip() for x in env("ALLOWLIST_LOGINS", "").split(",") if x.strip()}
IST = timezone(timedelta(hours=5, minutes=30))
QS, QE = int(env("QUIET_HOURS_START", "0")), int(env("QUIET_HOURS_END", "7"))
RULES = load_rules()


def quiet(): return QS <= datetime.now(IST).hour < QE


def fmt(ev):
    a, repo, head = ev.get("actor", {}), ev.get("repo", {}), ev.get("head") or {}
    sha = head.get("sha") or ev.get("after") or "?"
    return (
        f"🔔 [{ev.get('_sev')}] git-shield-alert\n─────────────────────────────\n"
        f"Actor: @{a.get('login','?')} (id: {a.get('id','?')})\n"
        f"Action: {ev.get('action','?')}\nRepo: {repo.get('full_name','?')}\n"
        f"Branch: {ev.get('ref','?')}\nCommit: {sha}\nTime: {ev.get('ts','?')}\n"
        f"IP: {ev.get('ip','?')} (webhook IP; clone/download IP not available)\n"
        f"Rule: {ev.get('_rule','?')}\n─────────────────────────────\n"
    )


def _post(u, payload):
    req = urllib.request.Request(u, data=json.dumps(payload).encode(),
                                 headers={"Content-Type": "application/json"})
    urllib.request.urlopen(req, timeout=10)


def slack(t):
    u = env("SLACK_WEBHOOK_URL")
    if u: _post(u, {"text": t})


def teams(t):
    u = env("TEAMS_WEBHOOK_URL")
    if u: _post(u, {"text": t})


def email(s, b):
    h = env("SMTP_HOST")
    if not h: return
    m = EmailMessage(); m["Subject"] = s; m["From"] = env("SMTP_USER"); m["To"] = env("ALERT_EMAIL_TO")
    m.set_content(b)
    ctx = ssl.create_default_context()
    with smtplib.SMTP(h, int(env("SMTP_PORT", "587")), timeout=10) as s:
        s.starttls(context=ctx)
        if env("SMTP_USER"): s.login(env("SMTP_USER"), env("SMTP_PASS"))
        s.send_message(m)


def sms(b):
    sid, tok = env("TWILIO_ACCOUNT_SID"), env("TWILIO_AUTH_TOKEN")
    if not (sid and tok): return
    u = f"https://api.twilio.com/2010-04-01/Accounts/{sid}/Messages.json"
    d = urllib.parse.urlencode({"From": env("TWILIO_FROM"), "To": env("TWILIO_TO"), "Body": b}).encode()
    req = urllib.request.Request(u, data=d)
    req.add_header("Authorization", "Basic " + base64.b64encode(f"{sid}:{tok}".encode()).decode())
    urllib.request.urlopen(req, timeout=10)


ROUTE = {"LOW": ["log"], "MED": ["slack"], "HIGH": ["slack", "teams", "email"],
         "CRIT": ["slack", "teams", "email", "sms"]}


def alert(ev):
    if ev.get("actor", {}).get("login") in ALLOW: return
    if quiet() and ev.get("_sev") != "CRIT": return
    t = fmt(ev)
    for ch in ROUTE.get(ev.get("_sev"), ["log"]):
        if ch == "log": print(t)
        elif ch == "slack": slack(t)
        elif ch == "teams": teams(t)
        elif ch == "email": email(f"GitShield {ev.get('_sev')} alert", t)
        elif ch == "sms": sms(t[:160])


def evaluate(ev):
    for r in RULES:
        if r.get("event") != ev.get("event"): continue
        c, ok = r.get("condition", ""), False
        if "forced == true" in c and ev.get("forced"): ok = True
        if "files_changed > 100" in c and ev.get("files_changed", 0) > 100: ok = True
        if "new_account" in c and ev.get("account_age_days", 999) < 7: ok = True
        if "missing_fields" in c and not all(k in ev for k in ("actor", "repo", "ref")): ok = True
        if ok:
            ev["_sev"], ev["_rule"] = r.get("severity", "MED"), r.get("name", "rule")
            alert(ev)
            return


class H(BaseHTTPRequestHandler):
    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(n)
        sig = self.headers.get("X-Hub-Signature-256", "")
        if not hmac.compare_digest(sig, "sha256=" + hmac.new(SEC, body, hashlib.sha256).hexdigest()):
            self.send_response(401); self.end_headers(); return
        ev = json.loads(body); ev["ts"] = datetime.now(timezone.utc).isoformat()
        ev["action"] = {"push": "push", "pull_request": "pull_request", "create": "create",
            "delete": "delete", "release": "release", "fork": "fork", "member": "member_added",
            "public": "repo_public", "repository": "repository_changed"}.get(ev.get("hook", "event"), "event")
        ev["actor"], ev["repo"], ev["ref"] = ev.get("sender", {}), ev.get("repository", {}), ev.get("ref", "")
        ev["ip"] = self.client_address[0]
        ev["device_fp"] = ev["os"] = ev["browser"] = ev["geo"] = ev["isp"] = None  # not in webhooks
        evaluate(ev)
        self.send_response(200); self.end_headers()

    def log_message(self, *a): pass


if __name__ == "__main__":
    HTTPServer(("0.0.0.0", int(env("PORT", "8080"))), H).serve_forever()
