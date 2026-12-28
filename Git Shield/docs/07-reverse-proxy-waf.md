# 07 - Reverse Proxy & WAF IP-Blocking Setup

GitShield now has **platform-native IP access control** (Super Admin →
Governance → IP Access Control: allow/blocklist rules, audit-logged blocks,
loopback safety, `GITSHIELD_IP_ACCESS_DISABLED` kill-switch — see
`SECURITY.md`). This guide adds the **infrastructure layer** in front of it:
a reverse proxy / WAF that filters traffic before it ever reaches Python.

Two layers, one policy — use both:

| Layer | Blocks | Survives |
|---|---|---|
| Reverse proxy / WAF (this doc) | Floods, scanners, bad IPs, TLS issues — *before* your app spends resources | App crashes/restarts; hides app from direct access |
| Platform IP Access Control (`/api/security/ip-rules`) | Specific IPs/CIDRs per policy, audited blocks, allowlist mode | Proxy misconfig; gives auditors a tamper-evident record |

## 1. Nginx (self-hosted VM / bare metal)

```nginx
# /etc/nginx/sites-available/gitshield
# ---- IP policy (infrastructure layer) ----
# Block known-abuse ranges (replace with your threat feed / fail2ban output)
deny 198.51.100.0/24;
deny 203.0.113.66;
# allow 10.0.0.0/8;          # corporate-only deployments: uncomment
# deny all;                  # ...and uncomment to whitelist-only

# ---- Rate limiting ----
limit_req_zone $binary_remote_addr zone=gitshield_api:10m rate=30r/s;
limit_req_zone $binary_remote_addr zone=gitshield_auth:10m rate=5r/m;

server {
    listen 443 ssl http2;
    server_name gitshield.your-domain.example;

    ssl_certificate     /etc/letsencrypt/live/gitshield.your-domain.example/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/gitshield.your-domain.example/privkey.pem;

    # Pass the REAL client IP to GitShield so its IP access control +
    # audit ledger see the true source (not 127.0.0.1):
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header Host $host;

    # Tighten the login/SSO surface hard (brute-force shield)
    location /api/auth/ {
        limit_req zone=gitshield_auth burst=10 nodelay;
        proxy_pass http://127.0.0.1:8080;
    }
    location /api/ {
        limit_req zone=gitshield_api burst=60 nodelay;
        proxy_pass http://127.0.0.1:8080;
    }
    location / {
        proxy_pass http://127.0.0.1:8080;
    }
}
server {
    listen 80;
    server_name gitshield.your-domain.example;
    return 301 https://$host$request_uri;   # TLS-only
}
```

**CRITICAL — trusted-proxy wiring:** after Nginx fronts GitShield, every
request appears to come from `127.0.0.1`. The platform's IP rules would then
only ever see the proxy. Tell GitShield which proxy to trust:

```
# Git Shield/.env
GITSHIELD_TRUSTED_PROXIES=127.0.0.1        # Nginx on the same host
# GITSHIELD_TRUSTED_PROXIES=127.0.0.1,10.0.0.0/8   # + internal LB tier
```

Only then does GitShield honour `X-Forwarded-For` and enforce its rules
against the REAL client IP (spoof-proof: headers from untrusted peers are
ignored — covered by tests).

**fail2ban integration (optional, automatic blocks):**

```ini
# /etc/fail2ban/jail.local
[gitshield-auth]
enabled  = true
port     = http,https
filter   = gitshield-auth
logpath  = /var/log/gitshield/access.log   # or journalctl -u gitshield
maxretry = 5
findtime = 300
bantime  = 3600
action   = iptables-multiport[name=gitshield, port="http,https"]
```

Optionally have the ban action also call the platform API so blocks appear in
the audit ledger: `curl -X POST -H "Authorization: Bearer $TOKEN"
http://127.0.0.1:8080/api/security/ip-rules -d '{"cidr":"<banned-ip>","mode":"deny","reason":"fail2ban"}'`.

## 2. Caddy (simplest TLS)

```caddyfile
gitshield.your-domain.example {
    # IP policy at the edge
    @blocked remote_ip 198.51.100.0/24 203.0.113.66
    respond @blocked 403

    rate_limit_auth {
        # Caddy v2: use a plugin or pair with fail2ban; built-in:
    }
    reverse_proxy 127.0.0.1:8080 {
        # Caddy sets X-Forwarded-For automatically
        header_up X-Forwarded-Proto {scheme}
    }
    tls your-email@your-domain.example
}
```

Set the same `GITSHIELD_TRUSTED_PROXIES=127.0.0.1` in `.env`.

## 3. Cloudflare (managed WAF — best effort against floods)

1. Put the domain behind Cloudflare (orange cloud = proxied).
2. **SSL/TLS mode: Full (strict)** — origin cert from Let's Encrypt.
3. **WAF → Managed rules: High** + custom rules:
   - `(ip.src in $IP_LIST) or (ip.geoip.country in {"XX","YY"})` → **Block**
     (keep your country/ASN lists in a Cloudflare IP List)
   - `http.request.uri.path contains "/api/auth/"` → **Rate limit** (5/min/IP)
4. **Security Level: High** during any active incident.
5. Origin firewall: allow **only Cloudflare IP ranges** to reach the VM
   (otherwise attackers bypass Cloudflare by hitting the IP directly).
6. `.env`: `GITSHIELD_TRUSTED_PROXIES` must then contain the **Cloudflare
   origin-facing peer** — with Cloudflare, the real client IP arrives in
   `CF-Connecting-IP` AND `X-Forwarded-For`; GitShield trusts XFF from
   Cloudflare ranges only. Add Cloudflare's published ranges to the trusted
   list, or run Nginx on the VM as a second hop (Nginx becomes the trusted
   peer, Cloudflare's header is preserved through it).

## 4. Verification checklist

- [ ] `curl -I https://gitshield.../api/health` → 200 with TLS cert valid
- [ ] Direct hit on the VM IP:8080 from outside → **refused** (firewall: only
      proxy allowed: `ufw allow from <proxy-ip> to any port 8080`)
- [ ] Blocked IP test → 403 at proxy layer (nginx `deny`) and, for
      platform rules, a `ip_blocked` row in Super Admin → Governance → IP
      Access Control (audit ledger)
- [ ] `GITSHIELD_TRUSTED_PROXIES` set → platform sees real client IPs
      (check `/api/audit` access rows, not `127.0.0.1` for everything)
- [ ] Kill-switch tested: `GITSHIELD_IP_ACCESS_DISABLED=true` + restart →
      enforcement off (emergency only)
- [ ] Loopback safety: console access (`ssh` + `curl 127.0.0.1:8080`) always
      works even in allowlist mode

## 5. What this does NOT cover

- **Application-layer auth** — tokens/RBAC still enforce who can do what
  (the proxy only filters IPs/volumes)
- **Dark-web / leak intelligence** — unrelated to network perimeter
- GitShield monitors **outbound leakage** (your data on GitHub); inbound
  network attack protection is the proxy/WAF's job — this doc is the bridge