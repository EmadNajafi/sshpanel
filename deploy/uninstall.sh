#!/usr/bin/env bash
# Remove only resources owned by SSH VPN Panel. Run from an interactive root shell.
set -euo pipefail

if [[ $EUID -ne 0 ]]; then echo 'Run as root (sudo menu uninstall).' >&2; exit 1; fi
if [[ $# -gt 1 || ( $# -eq 1 && $1 != --dry-run ) ]]; then
  echo 'Usage: sudo menu uninstall [--dry-run]' >&2
  exit 1
fi
if [[ ! -f /etc/sshvpn/panel.env || ! -d /opt/ssh-vpn-panel ]]; then
  echo 'A complete SSH VPN Panel installation was not found; no changes made.' >&2
  exit 1
fi
if [[ -e /etc/sshvpn/ssh-port-pending.json ]]; then
  echo 'Confirm or cancel the pending SSH port change in panel settings first.' >&2
  exit 1
fi
if [[ -e /etc/sshvpn/web-change-pending/state.json ]]; then
  echo 'Confirm or cancel the pending web address change in panel settings first.' >&2
  exit 1
fi

ssh_config=/etc/ssh/sshd_config
pam_config=/etc/pam.d/sshd
marker='# sshvpn-panel shared-port policy; keep this block at the end of sshd_config'
hook='account requisite pam_exec.so quiet /usr/local/sbin/sshvpn-authz'
site=/etc/nginx/sites-available/sshvpn-panel
enabled=/etc/nginx/sites-enabled/sshvpn-panel
catchall_site=/etc/nginx/sites-available/sshvpn-catchall
catchall_enabled=/etc/nginx/sites-enabled/sshvpn-catchall
default_link=/etc/nginx/sites-enabled/default
default_site=/etc/nginx/sites-available/default
default_marker=/etc/sshvpn/default-nginx-site.disabled-by-panel
checkout=/root/sshpanel

if [[ -f $default_marker && $(cat "$default_marker") != "$default_site" ]]; then
  echo 'The saved default Nginx site marker has changed; no changes made.' >&2
  exit 1
fi

if [[ ! -f $ssh_config || ! -f $pam_config ]]; then
  echo 'SSH or PAM configuration is missing; no changes made.' >&2
  exit 1
fi
if [[ -L $enabled && $(readlink "$enabled") != "$site" ]]; then
  echo 'The Nginx site link points elsewhere; no changes made.' >&2
  exit 1
fi
managed_catchall=0
if [[ -e $catchall_site || -L $catchall_site || -e $catchall_enabled || -L $catchall_enabled ]]; then
  if [[ ! -f $catchall_site || ! -L $catchall_enabled ||
        $(readlink "$catchall_enabled") != "$catchall_site" ]] ||
     ! cmp -s /opt/ssh-vpn-panel/deploy/nginx-catchall.conf "$catchall_site"; then
    echo 'The Nginx catch-all has changed; review it before uninstalling.' >&2
    exit 1
  fi
  managed_catchall=1
fi
if [[ -L $checkout ]]; then
  echo "$checkout is a symbolic link; no changes made." >&2
  exit 1
fi
if [[ -e $checkout ]]; then
  if [[ ! -d $checkout/.git ]]; then
    echo "$checkout is not the panel checkout; no changes made." >&2
    exit 1
  fi
  case "$(git -C "$checkout" remote get-url origin 2>/dev/null || true)" in
    https://github.com/EmadNajafi/sshpanel.git|git@github.com:EmadNajafi/sshpanel.git|ssh://git@ssh.github.com:443/EmadNajafi/sshpanel.git) ;;
    *) echo "$checkout points to another repository; no changes made." >&2; exit 1 ;;
  esac
fi

temp_dir=$(mktemp -d)
trap 'rm -rf -- "$temp_dir"' EXIT
# An interrupted uninstall may already have removed the SSH block and PAM hook;
# then skip their checks and removal so the rest can be completed.
ssh_integrated=1
if ! grep -Fx "$marker" "$ssh_config" >/dev/null && ! grep -F '/usr/local/sbin/sshvpn-authz' "$pam_config" >/dev/null; then
  ssh_integrated=0
  echo 'The SSH integration was already removed; continuing with the remaining steps.'
fi
if (( ssh_integrated )); then
python3 - "$ssh_config" "$temp_dir/sshd_config" "$marker" <<'PY'
from pathlib import Path
import re
import sys

source = Path(sys.argv[1]).read_text()
sys.path.insert(0, "/opt/ssh-vpn-panel/helper")
from sshvpn_legacy_site_cleanup import without_website_rules
source = without_website_rules(source)
marker = sys.argv[3]
block = """# sshvpn-panel shared-port policy; keep this block at the end of sshd_config
Match Group sshvpn
    PasswordAuthentication yes
    PubkeyAuthentication no
    KbdInteractiveAuthentication no
    AllowTcpForwarding local
    AllowStreamLocalForwarding no
    AllowAgentForwarding no
    X11Forwarding no
    PermitTTY no
    PermitTunnel no
    PermitUserRC no
    MaxSessions 0
    ForceCommand /usr/sbin/nologin
"""
banner_include = "    Include /etc/sshvpn/ssh-banners.conf"
if source.count(marker) != 1:
    raise SystemExit("Managed SSH block has changed; review sshd_config before uninstalling.")
prefix, managed = source.split(marker, 1)
managed_lines = (marker + managed).rstrip().splitlines()
if managed_lines and managed_lines[-1] == banner_include:
    managed_lines.pop()
expected_lines = block.rstrip().splitlines()
port_line = ""
if len(managed_lines) == len(expected_lines) + 1 and managed_lines[0] == marker:
    match = re.fullmatch(r"Port ([1-9][0-9]{0,4})", managed_lines[1])
    if match and int(match.group(1)) <= 65535:
        port_line = managed_lines.pop(1) + "\n"
if managed_lines != expected_lines:
    raise SystemExit("Managed SSH block has changed; review sshd_config before uninstalling.")
if port_line and re.search(r"(?im)^\s*(?:Port\s+\d+|Match\s+)", prefix):
    raise SystemExit("SSH port placement is ambiguous; review sshd_config before uninstalling.")
Path(sys.argv[2]).write_text(prefix.rstrip() + "\n" + port_line)
PY
/usr/sbin/sshd -t -f "$temp_dir/sshd_config"
current_ports=$(/usr/sbin/sshd -T | awk '$1 == "port" { print $2 }')
remaining_ports=$(/usr/sbin/sshd -T -f "$temp_dir/sshd_config" | awk '$1 == "port" { print $2 }')
if [[ "$remaining_ports" != "$current_ports" ]]; then
  echo 'Uninstall would change the administrator SSH port; no changes made.' >&2
  exit 1
fi
if [[ $(grep -Fxc "$hook" "$pam_config" || true) != 1 ]] || \
   [[ $(grep -Fc '/usr/local/sbin/sshvpn-authz' "$pam_config" || true) != 1 ]]; then
  echo 'The SSH PAM hook has changed; review it before uninstalling.' >&2
  exit 1
fi
awk -v hook="$hook" '$0 != hook { print }' "$pam_config" > "$temp_dir/pam-sshd"
fi
if grep -RFl 'sshvpn_login' /etc/nginx/sites-available /etc/nginx/conf.d 2>/dev/null | grep -Fvx -e "$site" -e /etc/nginx/conf.d/sshvpn-rate.conf | grep . >/dev/null; then
  echo 'Another Nginx site uses the panel rate limit zone; no changes made.' >&2
  exit 1
fi

python3 - > "$temp_dir/vpn-users" <<'PY'
import grp
import pwd
from pathlib import Path

try:
    gid = grp.getgrnam('sshvpn').gr_gid
except KeyError:  # Already removed by an interrupted uninstall.
    raise SystemExit(0)
for user in pwd.getpwall():
    if user.pw_gid == gid:
        if user.pw_dir != '/var/empty' or user.pw_shell != '/usr/sbin/nologin' or not Path(f'/etc/sshvpn/accounts/{user.pw_name}.json').is_file():
            raise SystemExit(f'Unrecognized account in sshvpn group: {user.pw_name}')
        print(user.pw_name)
PY
mapfile -t vpn_users < "$temp_dir/vpn-users"
echo 'This will permanently delete the web panel, PostgreSQL panel database, VPN accounts,'
echo 'stored passwords and secrets, all panel backups, traffic records, services, firewall'
echo 'tables, UDP gateway, Nginx site, panel certificate when dedicated to this site, and Git checkout.'
echo "VPN accounts to delete: ${#vpn_users[@]}"
echo 'The current administrator SSH port and PostgreSQL server remain.'
echo 'Nginx is purged if no other site or custom configuration uses it.'
if [[ ${1:-} == --dry-run ]]; then
  echo 'Dry run only; nothing was deleted.'
  exit 0
fi
if [[ ! -t 0 ]]; then
  echo 'Uninstall requires an interactive terminal.' >&2
  exit 1
fi
read -r -p 'Type DELETE SSHVPN to continue: ' answer
if [[ $answer != 'DELETE SSHVPN' ]]; then
  echo 'Cancelled; nothing was deleted.'
  exit 1
fi

# Remove the SSH integration first. Roll it back if the main SSH service cannot reload.
if (( ssh_integrated )); then
cp -a "$ssh_config" "$temp_dir/original-sshd_config"
cp -a "$pam_config" "$temp_dir/original-pam-sshd"
install -m 0644 -o root -g root "$temp_dir/sshd_config" "$ssh_config"
install -m 0644 -o root -g root "$temp_dir/pam-sshd" "$pam_config"
if ! /usr/sbin/sshd -t || ! systemctl reload ssh; then
  cp -a "$temp_dir/original-sshd_config" "$ssh_config"
  cp -a "$temp_dir/original-pam-sshd" "$pam_config"
  systemctl reload ssh || true
  echo 'SSH reload failed; configuration restored. Uninstall stopped.' >&2
  exit 1
fi
fi

# One unit per call: `systemctl disable --now A B` changes nothing at all when
# any listed unit does not exist (for example services from older or newer
# releases), which would leave the panel running and stop the uninstall.
for unit in sshvpn-policy.timer sshvpn-usage.timer sshvpn-backup.timer sshvpn-telegram.service \
            sshvpn-panel.service sshvpn-sshd.service sshvpn-udpgw.service sshvpn-egress.service; do
  systemctl disable --now "$unit" 2>/dev/null || true
done
for unit in sshvpn-policy.service sshvpn-usage.service sshvpn-backup.service; do
  systemctl stop "$unit" 2>/dev/null || true
done
if [[ -x /usr/local/sbin/sshvpnctl ]]; then
  /usr/local/sbin/sshvpnctl disconnect-all || true
fi
/usr/sbin/nft delete table inet sshvpn_usage 2>/dev/null || true
/usr/sbin/nft delete table inet sshvpn_egress 2>/dev/null || true
for user in "${vpn_users[@]}"; do
  userdel "$user"
done

if [[ -L $enabled ]]; then rm -- "$enabled"; fi
if [[ -f $site ]]; then cp -a "$site" "$temp_dir/nginx-panel"; rm -- "$site"; fi
if (( managed_catchall )); then
  cp -a "$catchall_site" "$temp_dir/nginx-catchall"
  rm -- "$catchall_enabled" "$catchall_site"
fi
restored_default=0
if [[ -f $default_marker && $(cat "$default_marker") == "$default_site" &&
      ! -e $default_link && ! -L $default_link ]]; then
  ln -s "$default_site" "$default_link"
  restored_default=1
fi
if [[ -f /etc/nginx/conf.d/sshvpn-rate.conf ]]; then
  cp -a /etc/nginx/conf.d/sshvpn-rate.conf "$temp_dir/nginx-rate"
fi
rm -f -- /etc/nginx/conf.d/sshvpn-rate.conf
if ! nginx -t || ! systemctl reload nginx; then
  if (( restored_default )); then rm -- "$default_link"; fi
  if [[ -f $temp_dir/nginx-catchall ]]; then
    cp -a "$temp_dir/nginx-catchall" "$catchall_site"
    ln -s "$catchall_site" "$catchall_enabled"
  fi
  if [[ -f $temp_dir/nginx-panel ]]; then cp -a "$temp_dir/nginx-panel" "$site"; fi
  if [[ -f $temp_dir/nginx-rate ]]; then cp -a "$temp_dir/nginx-rate" /etc/nginx/conf.d/sshvpn-rate.conf; fi
  if [[ -f $site && ! -e $enabled ]]; then ln -s "$site" "$enabled"; fi
  systemctl reload nginx || true
  echo 'Nginx check failed; its panel configuration was restored. Uninstall stopped.' >&2
  exit 1
fi
# Certbot may share a certificate with another site; never delete a shared cert.
panel_domain=$(sed -n 's/^PANEL_DOMAIN=//p' /etc/sshvpn/panel.env | head -n 1)
if [[ $panel_domain =~ ^[A-Za-z0-9][A-Za-z0-9.-]*\.[A-Za-z]{2,}$ ]] && \
   [[ -f /etc/letsencrypt/live/$panel_domain/cert.pem ]] && \
   openssl x509 -in "/etc/letsencrypt/live/$panel_domain/cert.pem" -noout -ext subjectAltName | \
     grep -Eq "^[[:space:]]*DNS:$panel_domain[[:space:]]*$" && \
   ! grep -RFl -- "/etc/letsencrypt/live/$panel_domain/" /etc/nginx /etc/apache2 2>/dev/null | grep . >/dev/null; then
  certbot delete --cert-name "$panel_domain" --non-interactive || \
    echo "Certificate $panel_domain could not be removed; remove it manually." >&2
fi

runuser -u postgres -- dropdb --if-exists --force sshvpn
runuser -u postgres -- dropuser --if-exists sshvpn
rm -f -- /etc/systemd/system/sshvpn-egress.service /etc/systemd/system/sshvpn-panel.service \
  /etc/systemd/system/sshvpn-policy.service /etc/systemd/system/sshvpn-policy.timer \
  /etc/systemd/system/sshvpn-usage.service /etc/systemd/system/sshvpn-usage.timer \
  /etc/systemd/system/sshvpn-backup.service /etc/systemd/system/sshvpn-backup.timer \
  /etc/systemd/system/sshvpn-telegram.service \
  /etc/systemd/system/sshvpn-sshd.service /etc/systemd/system/sshvpn-udpgw.service /etc/ssh/sshvpn_sshd_config \
  /etc/sudoers.d/sshvpn-panel
systemctl daemon-reload
systemctl reset-failed sshvpn-egress.service sshvpn-panel.service sshvpn-policy.service sshvpn-usage.service 2>/dev/null || true

# userdel refuses a user that still owns processes (a panel worker that
# outlived its service, for example); end them first.
for service_user in sshvpn-panel sshvpn-udpgw; do
  if id "$service_user" >/dev/null 2>&1; then
    pkill -KILL -u "$service_user" 2>/dev/null || true
    for _ in $(seq 1 20); do
      pgrep -u "$service_user" >/dev/null || break
      sleep 0.25
    done
  fi
done
if id sshvpn-panel >/dev/null 2>&1; then userdel sshvpn-panel; fi
if getent group sshvpn-panel >/dev/null; then groupdel sshvpn-panel; fi
if getent group sshvpn >/dev/null; then groupdel sshvpn; fi
if id sshvpn-udpgw >/dev/null 2>&1; then userdel sshvpn-udpgw; fi
if getent group sshvpn-udpgw >/dev/null; then groupdel sshvpn-udpgw; fi

if ! bash /opt/ssh-vpn-panel/deploy/purge-unused-nginx.sh --yes; then
  echo 'Nginx was kept because it has other configuration or could not be purged.' >&2
fi
rm -rf -- /opt/ssh-vpn-panel /etc/sshvpn /var/lib/sshvpn-panel /var/lib/sshvpn /var/backups/sshvpn-panel
rm -rf -- /run/sshvpn-policy
rm -f -- /usr/local/sbin/sshvpnctl /usr/local/sbin/sshvpn-backup /usr/local/libexec/sshvpn-badvpn-udpgw \
  /usr/local/sbin/sshvpn_policy.py /usr/local/sbin/sshvpn_port.py /usr/local/sbin/sshvpn_banner.py \
  /usr/local/sbin/sshvpn_user_import.py \
  /usr/local/sbin/sshvpn_usage.py /usr/local/sbin/sshvpn_sites.py /usr/local/sbin/sshvpn_web.py /usr/local/sbin/sshvpn-tls \
  /usr/local/sbin/sshvpn-authz /usr/local/sbin/sshvpn-install-pam-hook \
  /usr/local/sbin/sshvpn-configure-main-ssh
rm -f -- /usr/local/sbin/__pycache__/sshvpn_*.pyc /run/lock/sshvpn-backup.lock /run/lock/sshvpn-site-access.lock
rm -f -- /etc/letsencrypt/renewal-hooks/deploy/sshvpn-panel
# Remove the panel's fail2ban jail and filter; the fail2ban package stays installed.
if [[ -f /etc/fail2ban/jail.d/sshvpn.local ]] &&    head -n 1 /etc/fail2ban/jail.d/sshvpn.local | grep -F '# Managed by sshvpn-panel.' >/dev/null; then
  rm -f -- /etc/fail2ban/jail.d/sshvpn.local /etc/fail2ban/filter.d/sshvpn-admin.conf
  systemctl restart fail2ban 2>/dev/null || true
fi
rmdir /usr/local/sbin/__pycache__ 2>/dev/null || true
if [[ -L /usr/local/bin/menu && $(readlink /usr/local/bin/menu) == /usr/local/bin/sshvpn-menu ]]; then
  rm -- /usr/local/bin/menu
fi
rm -f -- /usr/local/bin/sshvpn-menu
if [[ -d $checkout ]]; then rm -rf -- "$checkout"; fi
echo 'SSH VPN Panel was removed. The current administrator SSH port remains.'
