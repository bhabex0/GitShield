#!/usr/bin/env bash
set -euo pipefail

umask 027
export LC_ALL=C

APP_ROOT=/opt/company-dmz
RELEASES_DIR="$APP_ROOT/releases"
CURRENT_RELEASE="$APP_ROOT/current"
DATA_DIR=/var/lib/company-dmz
LOG_DIR=/var/log/company-dmz
CONFIG_DIR=/etc/company-dmz
POLICY_DIR=/etc/company-dmz-agent
SPOOL_ROOT="$DATA_DIR/launch-spool"
REQUEST_DIR="$SPOOL_ROOT/requests"
ACK_DIR="$SPOOL_ROOT/acks"
QUARANTINE_DIR="$SPOOL_ROOT/quarantine"
REVOCATION_DIR="$DATA_DIR/revocation"
REVOCATION_FILE="$REVOCATION_DIR/revoked-sessions.json"
STORAGE_LOCK_FILE="$DATA_DIR/.storage-quota.lock"
BROWSER_PROFILE="$DATA_DIR/browser-profile"
SERVICE_USER=companydmz
AGENT_GROUP=companydmz-agent
MANAGEMENT_USER=dmzadmin
DESKTOP_USER=dmzkiosk
PAYLOAD_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RESET_ONLY=false

for argument in "$@"; do
  case "$argument" in
    --reset-only) RESET_ONLY=true ;;
    *) echo "Unknown argument: $argument" >&2; exit 19 ;;
  esac
done

if [[ ! -f "$PAYLOAD_DIR/provision.env" ]]; then
  echo "provision.env is missing" >&2
  exit 20
fi
if [[ ! -x "$PAYLOAD_DIR/runtime/CompanyDmz.Guest" ]]; then
  echo "Linux guest payload is missing" >&2
  exit 21
fi

read_provision_value() {
  local wanted="$1"
  local key value
  while IFS='=' read -r key value || [[ -n "$key" ]]; do
    value="${value%$'\r'}"
    if [[ "$key" == "$wanted" ]]; then
      printf '%s' "$value"
      return 0
    fi
  done < "$PAYLOAD_DIR/provision.env"
  return 0
}

PORTAL_USERNAME="$(read_provision_value COMPANY_DMZ_USERNAME)"
PUBLIC_PORTAL_PORT="$(read_provision_value COMPANY_DMZ_PUBLIC_PORT)"
PASSWORD_HASH_B64="$(read_provision_value COMPANY_DMZ_PASSWORD_HASH_B64)"
SESSION_SECRET_B64="$(read_provision_value COMPANY_DMZ_SESSION_SECRET_B64)"
ALLOWED_HOSTS_B64="$(read_provision_value COMPANY_DMZ_ALLOWED_HOSTS_B64)"
GUEST_USER="$(read_provision_value COMPANY_DMZ_GUEST_USER)"
GUEST_PASSWORD_B64="$(read_provision_value COMPANY_DMZ_GUEST_PASSWORD_B64)"
PASSWORD_HASH="$(printf '%s' "$PASSWORD_HASH_B64" | base64 --decode)"
SESSION_SECRET="$(printf '%s' "$SESSION_SECRET_B64" | base64 --decode)"
ALLOWED_HOSTS="$(printf '%s' "$ALLOWED_HOSTS_B64" | base64 --decode)"
GUEST_PASSWORD="$(printf '%s' "$GUEST_PASSWORD_B64" | base64 --decode)"

if [[ -z "$PORTAL_USERNAME" || -z "$PUBLIC_PORTAL_PORT" || -z "$PASSWORD_HASH" || -z "$SESSION_SECRET" || -z "$ALLOWED_HOSTS" || -z "$GUEST_USER" || -z "$GUEST_PASSWORD" ]]; then
  echo "provision.env is incomplete" >&2
  exit 23
fi
if [[ ! "$PUBLIC_PORTAL_PORT" =~ ^[0-9]+$ || "$PUBLIC_PORTAL_PORT" -lt 1024 || "$PUBLIC_PORTAL_PORT" -gt 65535 ]]; then
  echo "The public portal port is invalid" >&2
  exit 24
fi
if [[ "$GUEST_USER" != "$DESKTOP_USER" ]]; then
  echo "The kiosk username must be dmzkiosk" >&2
  exit 24
fi
if [[ ${#GUEST_PASSWORD} -lt 20 ]]; then
  echo "The kiosk password is too short" >&2
  exit 24
fi
IFS=',' read -r -a ALLOWED_HOST_LIST <<< "$ALLOWED_HOSTS"
for host_pattern in "${ALLOWED_HOST_LIST[@]}"; do
  if [[ ! "$host_pattern" =~ ^[A-Za-z0-9.*-]+$ || "$host_pattern" == '*' ]]; then
    echo "The destination allowlist contains an invalid hostname pattern" >&2
    exit 24
  fi
done

# The manifest is the only source of guest-local credentials. Remove it as
# soon as it has been decoded so a later failure cannot leave secrets behind.
shred -u "$PAYLOAD_DIR/provision.env" >/dev/null 2>&1 || rm -f "$PAYLOAD_DIR/provision.env"
unset GUEST_PASSWORD PASSWORD_HASH SESSION_SECRET

if getent passwd "$DESKTOP_USER" >/dev/null && [[ "$RESET_ONLY" != true ]]; then
  echo "The dedicated kiosk account already exists; refusing to reuse it during initial provisioning" >&2
  exit 28
fi
if [[ "$RESET_ONLY" == true ]] && ! getent passwd "$DESKTOP_USER" >/dev/null; then
  echo "The dedicated kiosk account does not exist" >&2
  exit 28
fi

install_root_file() {
  local path="$1"
  local mode="$2"
  local owner="$3"
  local group="$4"
  local temporary
  temporary="$(mktemp "${path}.tmp.XXXXXX")"
  cat > "$temporary"
  chown "$owner":"$group" "$temporary"
  chmod "$mode" "$temporary"
  mv -Tf "$temporary" "$path"
}

verify_current_release() {
  local link_target resolved expected runtime mode
  if [[ ! -d "$APP_ROOT" || -L "$APP_ROOT" ||
        ! -d "$RELEASES_DIR" || -L "$RELEASES_DIR" ]]; then
    echo "The guest release roots are invalid" >&2
    exit 30
  fi
  if [[ "$(stat -c '%u' "$APP_ROOT")" != "0" ||
        "$(stat -c '%u' "$RELEASES_DIR")" != "0" ]]; then
    echo "The guest release roots must be owned by root" >&2
    exit 30
  fi
  mode="$(stat -c '%a' "$APP_ROOT")"
  if (( (8#$mode & 022) != 0 )); then
    echo "The guest release root cannot be writable by group or other users" >&2
    exit 30
  fi
  mode="$(stat -c '%a' "$RELEASES_DIR")"
  if (( (8#$mode & 022) != 0 )); then
    echo "The guest releases directory cannot be writable by group or other users" >&2
    exit 30
  fi
  if [[ ! -L "$CURRENT_RELEASE" ]]; then
    echo "The current guest release must be a symbolic link" >&2
    exit 30
  fi
  if [[ "$(stat -c '%u' "$CURRENT_RELEASE")" != "0" ]]; then
    echo "The current guest release link must be owned by root" >&2
    exit 30
  fi
  link_target="$(readlink -- "$CURRENT_RELEASE")" || {
    echo "The current guest release link cannot be read" >&2
    exit 30
  }
  if [[ ! "$link_target" =~ ^releases/[0-9a-f]{64}$ ]]; then
    echo "The current guest release link has an invalid target" >&2
    exit 30
  fi
  resolved="$(readlink -f -- "$CURRENT_RELEASE")" || {
    echo "The current guest release cannot be resolved" >&2
    exit 30
  }
  expected="$RELEASES_DIR/${link_target#releases/}"
  if [[ "$resolved" != "$expected" || ! -d "$resolved" || -L "$resolved" ]]; then
    echo "The current guest release resolves outside the protected release directory" >&2
    exit 30
  fi
  if [[ "$(stat -c '%u' "$resolved")" != "0" ]]; then
    echo "The current guest release must be owned by root" >&2
    exit 30
  fi
  mode="$(stat -c '%a' "$resolved")"
  if (( (8#$mode & 022) != 0 )); then
    echo "The current guest release cannot be writable by group or other users" >&2
    exit 30
  fi
  if [[ -n "$(find "$resolved" -type l -print -quit)" ]]; then
    echo "The current guest release cannot contain symbolic links" >&2
    exit 30
  fi
  runtime="$resolved/CompanyDmz.Guest"
  if [[ ! -f "$runtime" || -L "$runtime" || ! -x "$runtime" ||
        "$(stat -c '%u' "$runtime")" != "0" ]]; then
    echo "The installed guest runtime is missing or invalid" >&2
    exit 30
  fi
  mode="$(stat -c '%a' "$runtime")"
  if (( (8#$mode & 022) != 0 )); then
    echo "The installed guest runtime cannot be writable by group or other users" >&2
    exit 30
  fi
}

write_service_config() {
  install_root_file "$CONFIG_DIR/company-dmz.env" 0640 root "$SERVICE_USER" <<EOF
COMPANY_DMZ_USERNAME=$PORTAL_USERNAME
COMPANY_DMZ_PUBLIC_PORT=$PUBLIC_PORTAL_PORT
COMPANY_DMZ_PASSWORD_HASH_B64=$PASSWORD_HASH_B64
COMPANY_DMZ_SESSION_SECRET_B64=$SESSION_SECRET_B64
COMPANY_DMZ_DATA_DIR=$DATA_DIR
COMPANY_DMZ_AUDIT_FILE=$LOG_DIR/audit.jsonl
COMPANY_DMZ_SPOOL_DIR=$REQUEST_DIR
COMPANY_DMZ_ACK_DIR=$ACK_DIR
COMPANY_DMZ_QUARANTINE_DIR=$QUARANTINE_DIR
COMPANY_DMZ_REVOCATION_FILE=$REVOCATION_FILE
COMPANY_DMZ_STORAGE_LOCK_FILE=$STORAGE_LOCK_FILE
COMPANY_DMZ_ALLOWED_HOSTS=$ALLOWED_HOSTS
COMPANY_DMZ_PROXY_URL=http://127.0.0.1:8081
COMPANY_DMZ_URLS=http://0.0.0.0:8080
COMPANY_DMZ_SECURE_COOKIE=0
COMPANY_DMZ_SESSION_TTL_MINUTES=120
COMPANY_DMZ_LOGIN_MAX_ATTEMPTS=5
COMPANY_DMZ_LOGIN_WINDOW_SECONDS=300
COMPANY_DMZ_MAX_APPS=100
COMPANY_DMZ_ALLOW_PRIVATE_HOSTS=0
EOF
}

if [[ "$RESET_ONLY" == true ]]; then
  if ! getent passwd "$SERVICE_USER" >/dev/null || ! getent passwd "$DESKTOP_USER" >/dev/null; then
    echo "The dedicated guest accounts do not exist" >&2
    exit 28
  fi
  verify_current_release
  if [[ ! -d "$CONFIG_DIR" || -L "$CONFIG_DIR" ]]; then
    echo "The installed guest service is incomplete" >&2
    exit 30
  fi
  write_service_config
  systemctl restart company-dmz.service
  for attempt in $(seq 1 45); do
    if curl --silent --fail --max-time 2 http://127.0.0.1:8080/api/status >/dev/null; then
      echo "Company DMZ portal credentials were reset without reinstalling applications."
      exit 0
    fi
    sleep 2
  done
  echo "The guest service did not become ready after the credential reset" >&2
  exit 22
fi

write_policy() {
  local allowed_hosts_json=""
  local host_pattern
  for host_pattern in "${ALLOWED_HOST_LIST[@]}"; do
    if [[ -n "$allowed_hosts_json" ]]; then
      allowed_hosts_json+=","
    fi
    allowed_hosts_json+="\"$host_pattern\""
  done
  install_root_file "$POLICY_DIR/policy.json" 0644 root root <<EOF
{
  "allow_private_hosts": false,
  "username": "$PORTAL_USERNAME",
  "allowed_hosts": [$allowed_hosts_json],
  "proxy_url": "http://127.0.0.1:8081",
  "browser_executable": "/usr/bin/firefox-esr",
  "browser_profile_directory": "$BROWSER_PROFILE",
  "revocation_file": "$REVOCATION_FILE",
  "storage_lock_file": "$STORAGE_LOCK_FILE"
}
EOF
}

verify_kiosk_privileges() {
  local actual_groups
  local group
  local privileged_group
  actual_groups="$(id -Gn "$DESKTOP_USER")"
  for privileged_group in sudo admin wheel shadow disk lxd docker; do
    if id -nG "$DESKTOP_USER" | tr ' ' '\n' | grep -Fxq "$privileged_group"; then
      echo "The kiosk account remains in privileged group $privileged_group" >&2
      exit 29
    fi
  done
  for group in $actual_groups; do
    case "$group" in
      "$DESKTOP_USER"|"$AGENT_GROUP"|audio|video|netdev|cdrom) ;;
      *) echo "The kiosk account has an unexpected group: $group" >&2; exit 29 ;;
    esac
  done
}

if [[ "$RESET_ONLY" != true ]]; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update
  apt-get install -y --no-install-recommends \
    ca-certificates curl firefox-esr xdg-utils dbus-x11 \
    xorg xinit lightdm xfce4 xfce4-terminal \
    policykit-1 fonts-dejavu-core libgtk-3-0 libgl1 \
    ufw systemd-sysv sudo iptables coreutils
fi

if ! getent group "$SERVICE_USER" >/dev/null; then
  groupadd --system "$SERVICE_USER"
fi
if ! getent group "$AGENT_GROUP" >/dev/null; then
  groupadd --system "$AGENT_GROUP"
fi
if ! getent passwd "$SERVICE_USER" >/dev/null; then
  useradd --system --gid "$SERVICE_USER" --home-dir "$DATA_DIR" --shell /usr/sbin/nologin "$SERVICE_USER"
fi
if ! getent passwd "$DESKTOP_USER" >/dev/null; then
  useradd --create-home --shell /bin/bash "$DESKTOP_USER"
fi
printf '%s:%s\n' "$DESKTOP_USER" "$GUEST_PASSWORD" | chpasswd
unset GUEST_PASSWORD

safe_groups="$AGENT_GROUP"
for safe_group in audio video netdev cdrom; do
  if getent group "$safe_group" >/dev/null; then
    safe_groups+=",$safe_group"
  fi
done
usermod -G "$safe_groups" "$DESKTOP_USER"
verify_kiosk_privileges

for release_root in "$APP_ROOT" "$RELEASES_DIR"; do
  if [[ -L "$release_root" || ( -e "$release_root" && ! -d "$release_root" ) ]]; then
    echo "The guest release root is invalid" >&2
    exit 30
  fi
done
install -d -m 0755 -o root -g root "$APP_ROOT" "$RELEASES_DIR"
if [[ "$RESET_ONLY" != true ]]; then
  if [[ ! -f "$PAYLOAD_DIR/runtime/CompanyDmz.Guest" ||
        -L "$PAYLOAD_DIR/runtime/CompanyDmz.Guest" ]]; then
    echo "The Linux guest runtime is invalid" >&2
    exit 21
  fi
  if [[ -n "$(find "$PAYLOAD_DIR/runtime" ! -type d ! -type f -print -quit)" ]]; then
    echo "The Linux guest runtime contains an unsupported filesystem entry" >&2
    exit 21
  fi
  release_id="$(sha256sum "$PAYLOAD_DIR/runtime/CompanyDmz.Guest" | cut -d' ' -f1)"
  if [[ ! "$release_id" =~ ^[0-9a-f]{64}$ ]]; then
    echo "The Linux guest runtime digest is invalid" >&2
    exit 21
  fi
  release_dir="$RELEASES_DIR/$release_id"
  rm -rf -- "$release_dir"
  install -d -m 0755 -o root -g root "$release_dir"
  cp -a "$PAYLOAD_DIR/runtime/." "$release_dir/"
  chown -R root:root "$release_dir"
  chmod 0755 "$release_dir" "$release_dir/CompanyDmz.Guest"
  if [[ -n "$(find "$release_dir" -type l -print -quit)" ]]; then
    echo "The installed guest runtime contains a symbolic link" >&2
    exit 30
  fi
  if [[ -L "$CURRENT_RELEASE" ]]; then
    rm -f -- "$CURRENT_RELEASE"
  elif [[ -e "$CURRENT_RELEASE" ]]; then
    echo "The current guest release path is not a symbolic link" >&2
    exit 30
  fi
  ln -s "releases/$release_id" "$CURRENT_RELEASE"
fi
verify_current_release

install -d -m 0750 -o root -g "$SERVICE_USER" "$CONFIG_DIR"
install -d -m 0755 -o root -g root "$POLICY_DIR"
install -d -m 2750 -o "$SERVICE_USER" -g "$AGENT_GROUP" "$DATA_DIR"
install -d -m 0750 -o "$SERVICE_USER" -g "$SERVICE_USER" "$LOG_DIR"
install -d -m 0750 -o "$SERVICE_USER" -g "$AGENT_GROUP" "$SPOOL_ROOT"
install -d -m 2750 -o "$SERVICE_USER" -g "$AGENT_GROUP" "$REQUEST_DIR"
install -d -m 3770 -o "$SERVICE_USER" -g "$AGENT_GROUP" "$ACK_DIR"
install -d -m 0700 -o "$SERVICE_USER" -g "$SERVICE_USER" "$QUARANTINE_DIR"
install -d -m 2750 -o "$SERVICE_USER" -g "$AGENT_GROUP" "$REVOCATION_DIR"
install -d -m 0700 -o "$DESKTOP_USER" -g "$DESKTOP_USER" "$BROWSER_PROFILE"
if [[ ! -f "$REVOCATION_FILE" ]]; then
  install_root_file "$REVOCATION_FILE" 0640 "$SERVICE_USER" "$AGENT_GROUP" <<<'{}'
else
  chown "$SERVICE_USER":"$AGENT_GROUP" "$REVOCATION_FILE"
  chmod 0640 "$REVOCATION_FILE"
fi
install_root_file "$STORAGE_LOCK_FILE" 0660 "$SERVICE_USER" "$AGENT_GROUP" </dev/null

write_service_config
write_policy

if [[ "$RESET_ONLY" != true ]]; then
  # Root never writes through the kiosk-owned browser profile. Every
  # recognized Firefox policy candidate receives the same locked proxy policy
  # so a stale regular-Firefox file cannot silently conflict with ESR.
  install -d -m 0755 /etc/firefox-esr/policies /etc/firefox/policies
  install_root_file /etc/firefox-esr/policies/policies.json 0644 root root <<'EOF'
{
  "policies": {
    "Proxy": {
      "Mode": "manual",
      "HTTPProxy": "127.0.0.1:8081",
      "SSLProxy": "127.0.0.1:8081",
      "Passthrough": "",
      "Locked": true
    },
    "Preferences": {
      "network.proxy.allow_hijacking_localhost": true,
      "network.trr.mode": 5,
      "network.proxy.socks_remote_dns": true
    }
  }
}
EOF
  install -m 0644 -o root -g root \
    /etc/firefox-esr/policies/policies.json \
    /etc/firefox/policies/policies.json
  for policy_directory in \
    /usr/lib/firefox-esr/distribution \
    /usr/lib/firefox/distribution; do
    if [[ -d "$policy_directory" ]]; then
      rm -f "$policy_directory/policies.json"
      install -m 0644 -o root -g root \
        /etc/firefox-esr/policies/policies.json \
        "$policy_directory/policies.json"
    fi
  done

  DESKTOP_HOME="$(getent passwd "$DESKTOP_USER" | cut -d: -f6)"
  if [[ -L "$DESKTOP_HOME" || ! -d "$DESKTOP_HOME" ]]; then
    echo "The kiosk home directory is invalid" >&2
    exit 31
  fi
  if [[ -L "$DESKTOP_HOME/.config" ]]; then
    echo "The kiosk .config directory cannot be a symbolic link" >&2
    exit 31
  fi
  install -d -m 0755 -o "$DESKTOP_USER" -g "$DESKTOP_USER" "$DESKTOP_HOME/.config"
  if [[ -L "$DESKTOP_HOME/.config/autostart" ]]; then
    echo "The kiosk autostart directory cannot be a symbolic link" >&2
    exit 31
  fi
  install -d -m 0755 -o root -g root "$DESKTOP_HOME/.config/autostart"
  install_root_file "$DESKTOP_HOME/.dmrc" 0600 "$DESKTOP_USER" "$DESKTOP_USER" <<'EOF'
[Desktop]
Session=xfce
EOF
  install_root_file "$DESKTOP_HOME/.config/autostart/company-dmz-agent.desktop" 0644 root root <<EOF
[Desktop Entry]
Type=Application
Name=Company DMZ Browser Agent
Comment=Open approved company applications inside this guest
Exec=$CURRENT_RELEASE/CompanyDmz.Guest --agent --request-dir $REQUEST_DIR --ack-dir $ACK_DIR --policy-file $POLICY_DIR/policy.json
Terminal=false
NoDisplay=true
X-GNOME-Autostart-enabled=true
EOF
  rm -f /etc/xdg/autostart/company-dmz-agent.desktop

  install -d -m 0755 /etc/lightdm/lightdm.conf.d
  install_root_file /etc/lightdm/lightdm.conf.d/company-dmz-autologin.conf 0644 root root <<EOF
[Seat:*]
user-autologin=$DESKTOP_USER
autologin-user=$DESKTOP_USER
EOF

  # Direct application launchers would bypass the authenticated queue and
  # session-cancellation boundary. Applications are launched only from the
  # portal, so remove any shortcuts created by an earlier appliance version.
  rm -f /usr/share/applications/company-dmz-teams.desktop \
    /usr/share/applications/company-dmz-mail.desktop
fi

# VirtualBox's NAT DHCP assignment is deterministic. Do not add a second
# static stanza beside the installer's DHCP configuration; remove only a file
# created by older versions of this appliance and then verify the live lease.
rm -f /etc/network/interfaces.d/company-dmz
if [[ "$RESET_ONLY" != true ]]; then
  ip -4 address show scope global | grep -Eq '[[:space:]]10\.0\.2\.15/24([[:space:]]|$)' || {
    echo "The VirtualBox NAT interface did not receive 10.0.2.15/24" >&2
    exit 32
  }
  ip route show default | grep -Eq '[[:space:]]via[[:space:]]10\.0\.2\.2([[:space:]]|$)' || {
    echo "The VirtualBox NAT default route does not use 10.0.2.2" >&2
    exit 32
  }
fi

# Guest control uses Guest Additions, not shared folders. Block vboxsf and
# remove any group membership that could mount a host share.
gpasswd -d "$DESKTOP_USER" vboxsf >/dev/null 2>&1 || true
for mountpoint in $(findmnt -rn -t vboxsf -o TARGET 2>/dev/null || true); do
  umount "$mountpoint" >/dev/null 2>&1 || true
done
install -d -m 0755 /etc/modprobe.d
install_root_file /etc/modprobe.d/company-dmz-no-vboxsf.conf 0644 root root <<'EOF'
blacklist vboxsf
EOF
rmmod vboxsf >/dev/null 2>&1 || true

install_root_file /usr/local/sbin/company-dmz-kiosk-firewall 0755 root root <<EOF
#!/bin/sh
set -eu
service_uid="\$(id -u "$SERVICE_USER")"
kiosk_uid="\$(id -u "$DESKTOP_USER")"
iptables -N COMPANY_DMZ_KIOSK >/dev/null 2>&1 || true
iptables -F COMPANY_DMZ_KIOSK
# The privileged filtering proxy owns all upstream connections. The kiosk may
# connect only to its loopback proxy endpoint; every other direct path fails
# closed before the host's normal OUTPUT policy is evaluated.
iptables -A COMPANY_DMZ_KIOSK -m owner --uid-owner "\$service_uid" -j ACCEPT
iptables -A COMPANY_DMZ_KIOSK -m owner --uid-owner "\$kiosk_uid" -o lo -d 127.0.0.1 -p tcp --dport 8081 -j ACCEPT
iptables -A COMPANY_DMZ_KIOSK -m owner --uid-owner "\$kiosk_uid" -j REJECT
iptables -C OUTPUT -j COMPANY_DMZ_KIOSK >/dev/null 2>&1 || iptables -I OUTPUT 1 -j COMPANY_DMZ_KIOSK
if command -v ip6tables >/dev/null 2>&1; then
  ip6tables -N COMPANY_DMZ_KIOSK >/dev/null 2>&1 || true
  ip6tables -F COMPANY_DMZ_KIOSK
  ip6tables -A COMPANY_DMZ_KIOSK -m owner --uid-owner "\$service_uid" -j ACCEPT
  ip6tables -A COMPANY_DMZ_KIOSK -m owner --uid-owner "\$kiosk_uid" -o lo -d ::1 -p tcp --dport 8081 -j ACCEPT
  ip6tables -A COMPANY_DMZ_KIOSK -m owner --uid-owner "\$kiosk_uid" -j REJECT
  ip6tables -C OUTPUT -j COMPANY_DMZ_KIOSK >/dev/null 2>&1 || ip6tables -I OUTPUT 1 -j COMPANY_DMZ_KIOSK
fi
EOF

install_root_file /etc/systemd/system/company-dmz-firewall.service 0644 root root <<EOF
[Unit]
Description=Company DMZ fail-closed kiosk outbound isolation
After=network-pre.target ufw.service
Before=company-dmz.service lightdm.service
Requires=ufw.service

[Service]
Type=oneshot
User=root
Group=root
ExecStart=/usr/local/sbin/company-dmz-kiosk-firewall
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
EOF

install_root_file /etc/systemd/system/company-dmz.service 0644 root root <<EOF
[Unit]
Description=Company DMZ isolated workspace service
After=network-online.target company-dmz-firewall.service
Requires=company-dmz-firewall.service
Wants=network-online.target

[Service]
Type=simple
User=$SERVICE_USER
Group=$SERVICE_USER
SupplementaryGroups=$AGENT_GROUP
EnvironmentFile=$CONFIG_DIR/company-dmz.env
WorkingDirectory=$CURRENT_RELEASE
ExecStart=$CURRENT_RELEASE/CompanyDmz.Guest
Restart=on-failure
RestartSec=5
TimeoutStopSec=20
UMask=0027
NoNewPrivileges=true
PrivateTmp=true
PrivateDevices=true
ProtectSystem=strict
ProtectHome=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictSUIDSGID=true
LockPersonality=true
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
SystemCallFilter=@system-service
SystemCallErrorNumber=EPERM
ReadWritePaths=$DATA_DIR $LOG_DIR

[Install]
WantedBy=multi-user.target
EOF

install -d -m 0755 /etc/systemd/system/lightdm.service.d
install_root_file /etc/systemd/system/lightdm.service.d/company-dmz-firewall.conf 0644 root root <<'EOF'
[Unit]
Requires=company-dmz-firewall.service
After=company-dmz-firewall.service
EOF

if [[ "$RESET_ONLY" != true ]]; then
  # UFW defaults to deny egress. The dedicated service identity is allowed
  # only by the fail-closed owner chain above; the kiosk is explicitly denied.
  ufw --force reset >/dev/null
  ufw default deny incoming >/dev/null
  ufw default deny outgoing >/dev/null
  ufw allow from 10.0.2.2 to 10.0.2.15 port 8080 proto tcp >/dev/null
  ufw --force enable >/dev/null
else
  ufw default deny incoming >/dev/null
  ufw default deny outgoing >/dev/null
  ufw --force enable >/dev/null
fi

systemctl daemon-reload
systemctl enable company-dmz-firewall.service >/dev/null
systemctl restart company-dmz-firewall.service
systemctl enable company-dmz.service >/dev/null
systemctl restart company-dmz.service
if ! systemctl is-active --quiet company-dmz-firewall.service; then
  echo "The fail-closed firewall service is not active" >&2
  exit 33
fi
if ! iptables -C COMPANY_DMZ_KIOSK -m owner --uid-owner "$(id -u "$DESKTOP_USER")" -o lo -d 127.0.0.1 -p tcp --dport 8081 -j ACCEPT >/dev/null 2>&1; then
  echo "The kiosk loopback filtering-proxy rule is missing" >&2
  exit 33
fi
if ! iptables -C COMPANY_DMZ_KIOSK -m owner --uid-owner "$(id -u "$DESKTOP_USER")" -j REJECT >/dev/null 2>&1; then
  echo "The kiosk direct-egress rejection rule is missing" >&2
  exit 33
fi
if ! iptables -C COMPANY_DMZ_KIOSK -m owner --uid-owner "$(id -u "$SERVICE_USER")" -j ACCEPT >/dev/null 2>&1; then
  echo "The service egress allow rule is missing" >&2
  exit 33
fi
if ! ufw status verbose | grep -Eiq 'Default:.*deny.*outgoing'; then
  echo "UFW is not configured to deny outgoing traffic by default" >&2
  exit 33
fi

if [[ "$RESET_ONLY" != true ]]; then
  systemctl enable lightdm.service >/dev/null 2>&1 || true
  loginctl terminate-user "$MANAGEMENT_USER" >/dev/null 2>&1 || true
  loginctl terminate-user "$DESKTOP_USER" >/dev/null 2>&1 || true
  rm -f "$ACK_DIR/agent.alive"
  systemctl restart lightdm.service >/dev/null 2>&1 || true
  systemctl set-default graphical.target >/dev/null
fi

for attempt in $(seq 1 45); do
  if curl --silent --fail --max-time 2 http://127.0.0.1:8080/api/status >/dev/null; then
    break
  fi
  sleep 2
done
if ! curl --silent --fail --max-time 2 http://127.0.0.1:8080/api/status >/dev/null; then
  echo "The service did not become ready. Check: journalctl -u company-dmz.service" >&2
  exit 22
fi
if [[ "$RESET_ONLY" == true ]]; then
  echo "Company DMZ portal credentials were reset without reinstalling applications."
  exit 0
fi
if [[ ! -x /usr/bin/firefox-esr ]]; then
  echo "Firefox ESR is unavailable" >&2
  exit 25
fi
for attempt in $(seq 1 45); do
  if [[ -f "$ACK_DIR/agent.alive" ]]; then
    echo "Company DMZ guest service and desktop agent are ready."
    exit 0
  fi
  sleep 2
done
echo "The desktop agent did not start. Check the LightDM session and per-user autostart entry." >&2
exit 26
