#!/usr/bin/env python3
"""git-shield: GitHub webhook audit & alerting (<200 lines, no framework)"""
import os, hmac, json, logging, yaml, smtplib
from datetime import datetime, timezone
from typing import Dict, List
from http.server import HTTPServer, BaseHTTPRequestHandler
import requests
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart

logging.basicConfig(level=logging.INFO, format='%(asctime)s %(levelname)s %(message)s')
log = logging.getLogger("git-shield")

C = {
    "secret": os.getenv("WEBHOOK_SECRET", ""),
    "slack": os.getenv("SLACK_WEBHOOK", ""),
    "teams": os.getenv("TEAMS_WEBHOOK", ""),
    "smtp": os.getenv("EMAIL_SMTP", ""), "port": int(os.getenv("EMAIL_PORT", "587")),
    "euser": os.getenv("EMAIL_USER", ""), "epass": os.getenv("EMAIL_PASS", ""),
    "eto": os.getenv("EMAIL_TO", "").split(","),
    "tsid": os.getenv("TWILIO_SID", ""), "ttok": os.getenv("TWILIO_TOKEN", ""),
    "tfrom": os.getenv("TWILIO_FROM", ""), "tto": os.getenv("TWILIO_TO", "").split(","),
    "allow": set(os.getenv("ALLOWLIST", "").split(",")),
    "qstart": int(os.getenv("QUIET_START", "0")), "qend": int(os.getenv("QUIET_END", "7")),
    "ipinfo": os.getenv("IPINFO_TOKEN", ""),
}

RULES = yaml.safe_load(open("rules.yaml")) or [] if os.path.exists("rules.yaml") else []
EC, AF = {}, {}

def vsig(p, s):
    if not C["secret"]: return True
    return hmac.compare_digest("sha256=" + hmac.new(C["secret"].encode(), p, "sha256").hexdigest(), s)

def enrich(ip):
    if not ip or ip.startswith(("10.", "192.168.", "172.")): return {"ip": ip, "private": True}
    try:
        if C["ipinfo"]:
            r = requests.get(f"https://ipinfo.io/{ip}/json?token={C['ipinfo']}", timeout=3)
            return r.json()
    except: pass
    return {"ip": ip}

def quiet():
    h = datetime.now(timezone.utc).hour
    return C["qstart"] <= h < C["qend"]

def check(e, ip_info):
    a = e.get("actor", {}); aid = str(a.get("id", "")); alog = a.get("login", "")
    act = e.get("action", ""); repo = e.get("repo", {}).get("full_name", "")
    ref = e.get("ref", ""); ip = e.get("ip_address", ""); now = datetime.now(timezone.utc)
    if alog in C["allow"] or aid in C["allow"]: return []
    alerts = []
    for r in RULES:
        cn, th, win, sev, cond = r.get("name"), r.get("threshold",0), r.get("window_seconds",600), r.get("severity","MED"), r.get("condition","")
        if cond == "clone_rate":
            k = f"clone:{aid}"; EC.setdefault(k,[]).append(now)
            EC[k] = [t for t in EC[k] if (now-t).total_seconds() < win]
            if len(EC[k]) > th: alerts.append({"r": cn, "s": sev, "d": f"{len(EC[k])} clones in {win}s"})
        elif cond == "force_push_protected" and act == "push" and "protected" in str(e.get("branch_protection", "")).lower():
            alerts.append({"r": cn, "s": sev, "d": "Force-push to protected branch"})
        elif cond == "fork_then_mass_push":
            if act == "fork": EC.setdefault(f"fork:{aid}", []).append(now)
            elif act == "push" and EC.get(f"fork:{aid}") and (now - EC[f"fork:{aid}"][-1]).total_seconds() < 300:
                fc = e.get("files_changed", 0)
                if fc > th: alerts.append({"r": cn, "s": sev, "d": f"Fork+push {fc} files"})
        elif cond == "new_account":
            ca = a.get("created_at", "")
            if ca and (now - datetime.fromisoformat(ca.replace("Z","+00:00"))).days < th:
                alerts.append({"r": cn, "s": sev, "d": f"Account {(now - datetime.fromisoformat(ca.replace('Z','+00:00'))).days}d old"})
        elif cond == "auth_failures" and act in ("auth_failure", "failed_login"):
            k = f"auth:{ip}"; AF.setdefault(k,[]).append(now)
            AF[k] = [t for t in AF[k] if (now-t).total_seconds() < win]
            if len(AF[k]) >= th: alerts.append({"r": cn, "s": sev, "d": f"{len(AF[k])} failed auth from {ip}"})
        elif cond == "webhook_tampering" and not all(e.get(f) for f in ["actor", "repo", "action"]):
            alerts.append({"r": cn, "s": sev, "d": "Missing required fields"})
        elif cond == "public_repo" and (act == "public" or e.get("public")):
            alerts.append({"r": cn, "s": sev, "d": "Repo made public"})
        elif cond == "branch_protection_bypass" and (act == "branch_protection_bypass" or e.get("bypass")):
            alerts.append({"r": cn, "s": sev, "d": "Branch protection bypassed"})
    return alerts

def fmt(s, e, al, ipi):
    a = e.get("actor", {})
    return f"""🔔 [{s}] git-shield-alert
─────────────────────────────
Actor: @{a.get('login','?')} (id: {a.get('id','?')})
Action: {e.get('action','?')}
Repo: {e.get('repo',{}).get('full_name','?')}
Branch: {e.get('ref','?').replace('refs/heads/','')}
Commit: {e.get('commit_sha','?')[:7]}
Time: {e.get('timestamp', datetime.now(timezone.utc).isoformat())}
IP: {e.get('ip_address','?')} ({ipi.get('city','')}, {ipi.get('region','')}, {ipi.get('country','')})
Rule: {al.get('d', al.get('r','?'))}
─────────────────────────────"""

def send(url, msg):
    try: requests.post(url, json={"text": msg}, timeout=5)
    except Exception as ex: log.error(f"Send failed: {ex}")

def email(subj, msg):
    if not all([C["smtp"], C["euser"], C["epass"], C["eto"][0]]): return
    try:
        m = MIMEMultipart(); m["From"]=C["euser"]; m["To"]=", ".join(C["eto"]); m["Subject"]=subj
        m.attach(MIMEText(msg, "plain"))
        with smtplib.SMTP(C["smtp"], C["port"]) as s: s.starttls(); s.login(C["euser"], C["epass"]); s.send_message(m)
    except Exception as ex: log.error(f"Email failed: {ex}")

def sms(msg):
    if not all([C["tsid"], C["ttok"], C["tfrom"], C["tto"][0]]): return
    try:
        from twilio.rest import Client
        cl = Client(C["tsid"], C["ttok"])
        for to in C["tto"]:
            if to: cl.messages.create(body=msg[:160], from_=C["tfrom"], to=to)
    except Exception as ex: log.error(f"SMS failed: {ex}")

def route(sev, msg):
    if sev == "LOW": log.info(msg)
    elif sev == "MED": send(C["slack"], msg)
    elif sev == "HIGH": send(C["slack"], msg); send(C["teams"], msg); email("[HIGH] git-shield", msg)
    elif sev == "CRIT": send(C["slack"], msg); send(C["teams"], msg); email("[CRIT] git-shield", msg)
    if not quiet(): sms(msg)

class H(BaseHTTPRequestHandler):
    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        p = self.rfile.read(n)
        if not vsig(p, self.headers.get("X-Hub-Signature-256", "")):
            self.send_response(401); self.end_headers(); self.wfile.write(b"Bad sig"); return
        try: e = json.loads(p)
        except: self.send_response(400); self.end_headers(); return
        e["ip_address"] = self.client_address[0]; e["timestamp"] = datetime.now(timezone.utc).isoformat()
        ipi = enrich(e["ip_address"])
        for al in check(e, ipi): route(al["s"], fmt(al["s"], e, al, ipi))
        self.send_response(200); self.end_headers(); self.wfile.write(b"OK")
    def log_message(self, fmt, *a): log.info("%s - %s", self.client_address[0], fmt % a)

if __name__ == "__main__":
    HTTPServer(("", 8080), H).serve_forever()