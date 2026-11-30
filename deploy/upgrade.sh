#!/usr/bin/env bash
set -euo pipefail

if [[ $EUID -ne 0 ]]; then echo "Run as root." >&2; exit 1; fi
if (( $# != 0 )); then echo "Usage: sudo bash deploy/upgrade.sh" >&2; exit 1; fi
if ! grep -q '^ID=ubuntu$' /etc/os-release || ! grep -q '^VERSION_ID="24.04"$' /etc/os-release; then
  echo "This upgrade targets Ubuntu 24.04 only." >&2; exit 1
fi

repo_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$repo_dir/deploy/install-helpers.sh"
if [[ "$repo_dir" == /opt/ssh-vpn-panel ]]; then
  echo "Run this upgrade from a separate Git checkout, not the live installation." >&2; exit 1
fi
if [[ ! -f /opt/ssh-vpn-panel/manage.py || ! -x /opt/ssh-vpn-panel/.venv/bin/python || \
      ! -f /etc/sshvpn/panel.env || ! -f /etc/nginx/sites-available/sshvpn-panel ]]; then
  echo "A complete existing SSH VPN panel installation was not found; refusing to change it." >&2; exit 1
fi
/usr/sbin/sshd -t

if [[ -e /etc/ssh/sshvpn_sshd_config && -e /etc/sshvpn/ssh-port-pending.json ]]; then
  # Releases with a dedicated VPN SSH listener used this file for a change of
  # that listener's port; this release would read it as a main SSH port change.
  echo "Cancel the pending VPN SSH port change in panel settings, then upgrade again." >&2; exit 1
fi

# Preserve the live configuration, application code, and database before copying files.
load_panel_env
backup_dir="/var/backups/sshvpn-panel/upgrade-$(date -u +%Y%m%dT%H%M%SZ)-$$"
install -d -m 0700 -o root -g root "$backup_dir"
# Small servers get a 1 GiB swap file if they have none (see configure-swap.sh).
if ! bash "$repo_dir/deploy/configure-swap.sh"; then
  echo "Warning: the swap file could not be set up; continuing without it." >&2
fi
cp -a /etc/sshvpn/panel.env "$backup_dir/panel.env"
cp -a /etc/nginx/sites-available/sshvpn-panel "$backup_dir/nginx-panel"
if [[ -f /etc/ssh/sshvpn_sshd_config ]]; then
  cp -a /etc/ssh/sshvpn_sshd_config "$backup_dir/sshvpn_sshd_config"
fi
cp -a /etc/pam.d/sshd "$backup_dir/pam-sshd"
cp -a /etc/systemd/system/sshvpn-panel.service "$backup_dir/sshvpn-panel.service"
if [[ -f /etc/sshvpn/egress.nft ]]; then cp -a /etc/sshvpn/egress.nft "$backup_dir/egress.nft"; fi
if [[ -f /etc/systemd/system/sshvpn-udpgw.service ]]; then cp -a /etc/systemd/system/sshvpn-udpgw.service "$backup_dir/sshvpn-udpgw.service"; fi
tar -C /opt --exclude='ssh-vpn-panel/.venv' --exclude='ssh-vpn-panel/staticfiles' \
  -czf "$backup_dir/application.tar.gz" ssh-vpn-panel
runuser -u postgres -- pg_dump -Fc "${DB_NAME:-sshvpn}" > "$backup_dir/database.dump"
chmod 0600 "$backup_dir/database.dump"

# Keep the existing administrator, VPN accounts, listener addresses, and TLS mode.
# --delete removes files that were deleted from the repository; excluded paths are kept.
rsync -a --delete --exclude='.git' --exclude='.venv' --exclude='.env' --exclude='.installed-commit' \
  --exclude='staticfiles' --exclude='__pycache__' --exclude='frontend/node_modules' "$repo_dir/" /opt/ssh-vpn-panel/
rm -f -- /opt/ssh-vpn-panel/helper/sshvpn_sites.py /opt/ssh-vpn-panel/helper/tests/test_sites.py \
  /opt/ssh-vpn-panel/accounts/static/site-access.js /opt/ssh-vpn-panel/staticfiles/site-access.js
chown -R root:root /opt/ssh-vpn-panel
/opt/ssh-vpn-panel/.venv/bin/pip install --no-cache-dir -r /opt/ssh-vpn-panel/requirements.txt

if ! grep -q '^PANEL_HTTP_PORT=' /etc/sshvpn/panel.env; then
  if grep -Eq '^[[:space:]]*listen[[:space:]]+127\.0\.0\.1:8080;' /etc/nginx/sites-available/sshvpn-panel; then
    printf '%s\n' 'PANEL_HTTP_PORT=8080' >> /etc/sshvpn/panel.env
  else
    printf '%s\n' 'PANEL_HTTP_PORT=80' >> /etc/sshvpn/panel.env
  fi
fi
if ! grep -q '^PANEL_WEB_PATH=' /etc/sshvpn/panel.env; then
  printf '%s\n' 'PANEL_WEB_PATH=' >> /etc/sshvpn/panel.env
fi
if ! grep -q '^PANEL_HTTPS_PORT=' /etc/sshvpn/panel.env; then
  printf '%s\n' 'PANEL_HTTPS_PORT=443' >> /etc/sshvpn/panel.env
fi
if ! grep -q '^VPN_UDPGW_PORT=' /etc/sshvpn/panel.env; then
  printf '%s\n' 'VPN_UDPGW_PORT=7302' >> /etc/sshvpn/panel.env
fi
udpgw_port="$(sed -n 's/^VPN_UDPGW_PORT=//p' /etc/sshvpn/panel.env | head -n 1)"
main_ssh_port="$(/usr/sbin/sshd -T | awk '$1 == "port" && !found {print $2; found=1}')"
if grep -q '^VPN_SSH_PORT=' /etc/sshvpn/panel.env; then
  sed -i -E "s/^VPN_SSH_PORT=.*/VPN_SSH_PORT=$main_ssh_port/" /etc/sshvpn/panel.env
else
  printf 'VPN_SSH_PORT=%s\n' "$main_ssh_port" >> /etc/sshvpn/panel.env
fi
# Earlier catch-all setup reset this directory to root:root, which stopped the
# panel user from reading panel.env. Repair it on every upgrade.
chown root:sshvpn-panel /etc/sshvpn
chmod 0750 /etc/sshvpn
chown root:sshvpn-panel /etc/sshvpn/panel.env
chmod 0640 /etc/sshvpn/panel.env
load_panel_env

install -m 0755 -o root -g root /opt/ssh-vpn-panel/helper/sshvpnctl /usr/local/sbin/sshvpnctl
install -m 0755 -o root -g root /opt/ssh-vpn-panel/helper/sshvpn_backup.py /usr/local/sbin/sshvpn-backup
install -m 0644 -o root -g root /opt/ssh-vpn-panel/helper/sshvpn_user_import.py /usr/local/sbin/sshvpn_user_import.py
install -m 0644 -o root -g root /opt/ssh-vpn-panel/helper/sshvpn_policy.py /usr/local/sbin/sshvpn_policy.py
install -m 0644 -o root -g root /opt/ssh-vpn-panel/helper/sshvpn_port.py /usr/local/sbin/sshvpn_port.py
install -m 0644 -o root -g root /opt/ssh-vpn-panel/helper/sshvpn_usage.py /usr/local/sbin/sshvpn_usage.py
install -m 0644 -o root -g root /opt/ssh-vpn-panel/helper/sshvpn_banner.py /usr/local/sbin/sshvpn_banner.py
install -m 0755 -o root -g root /opt/ssh-vpn-panel/helper/sshvpn_web.py /usr/local/sbin/sshvpn_web.py
install -m 0755 -o root -g root /opt/ssh-vpn-panel/helper/sshvpn_tls.py /usr/local/sbin/sshvpn-tls
install -d -m 0755 -o root -g root /etc/letsencrypt/renewal-hooks/deploy
install -m 0755 -o root -g root /opt/ssh-vpn-panel/deploy/sshvpn-tls-renew-hook.sh /etc/letsencrypt/renewal-hooks/deploy/sshvpn-panel
install -m 0755 -o root -g root /opt/ssh-vpn-panel/helper/sshvpn-authz /usr/local/sbin/sshvpn-authz
bash "$repo_dir/deploy/remove-legacy-site-rules.sh"
install -d -m 0700 -o root -g root /etc/sshvpn/accounts
install -d -m 0750 -o root -g sshvpn-panel /var/lib/sshvpn-panel/backups
install -d -m 0700 -o sshvpn-panel -g sshvpn-panel /var/lib/sshvpn-panel/restore-uploads
printf '%s\n' 'sshvpn-panel ALL=(root) NOPASSWD: /usr/local/sbin/sshvpnctl, /usr/local/sbin/sshvpn-backup' > /etc/sudoers.d/sshvpn-panel
chmod 0440 /etc/sudoers.d/sshvpn-panel
visudo -cf /etc/sudoers.d/sshvpn-panel
if ! grep -q 'client_max_body_size' /etc/nginx/sites-available/sshvpn-panel; then
  sed -i '/^[[:space:]]*server[[:space:]]*{/a\    client_max_body_size 1100m;' /etc/nginx/sites-available/sshvpn-panel
fi
if ! grep -q 'proxy_read_timeout 420s' /etc/nginx/sites-available/sshvpn-panel; then
  sed -i '/^[[:space:]]*server[[:space:]]*{/a\    proxy_read_timeout 420s;' /etc/nginx/sites-available/sshvpn-panel
fi
install -m 0755 -o root -g root "$repo_dir/deploy/install-pam-hook.sh" /usr/local/sbin/sshvpn-install-pam-hook
install -m 0755 -o root -g root "$repo_dir/deploy/configure-main-ssh.sh" /usr/local/sbin/sshvpn-configure-main-ssh
install -m 0644 "$repo_dir/deploy/sshvpn-egress.service" /etc/systemd/system/sshvpn-egress.service
install -m 0644 "$repo_dir/deploy/sshvpn-policy.service" /etc/systemd/system/sshvpn-policy.service
install -m 0644 "$repo_dir/deploy/sshvpn-policy.timer" /etc/systemd/system/sshvpn-policy.timer
install -m 0644 "$repo_dir/deploy/sshvpn-usage.service" /etc/systemd/system/sshvpn-usage.service
install -m 0644 "$repo_dir/deploy/sshvpn-usage.timer" /etc/systemd/system/sshvpn-usage.timer
install -m 0644 "$repo_dir/deploy/sshvpn-backup.service" /etc/systemd/system/sshvpn-backup.service
if [[ ! -f /etc/sshvpn/backup-schedule.json ]]; then
  install -m 0644 "$repo_dir/deploy/sshvpn-backup.timer" /etc/systemd/system/sshvpn-backup.timer
fi
install -m 0644 "$repo_dir/deploy/sshvpn-panel.service" /etc/systemd/system/sshvpn-panel.service
old_egress_checksum="$(sha256sum /etc/sshvpn/egress.nft 2>/dev/null | cut -d' ' -f1)"
bash "$repo_dir/deploy/install-udpgw.sh" "$udpgw_port"
new_egress_checksum="$(sha256sum /etc/sshvpn/egress.nft | cut -d' ' -f1)"
install -m 0755 -o root -g root /opt/ssh-vpn-panel/deploy/menu.sh /usr/local/bin/sshvpn-menu
# Close unmatched requests on existing panel sites without changing other Nginx sites.
python3 - <<'PY'
from pathlib import Path
import os
import sys

sys.path.insert(0, "/opt/ssh-vpn-panel/helper")
from sshvpn_web import harden_existing_nginx_config

site = Path("/etc/nginx/sites-available/sshvpn-panel")
old = site.read_text(encoding="utf-8")
updated = harden_existing_nginx_config(old, os.environ.get("PANEL_WEB_PATH", ""))
if updated != old:
    site.write_text(updated, encoding="utf-8")
PY
bash "$repo_dir/deploy/configure-nginx-catchall.sh"
if ! nginx -t; then
  install -m 0644 -o root -g root "$backup_dir/nginx-panel" /etc/nginx/sites-available/sshvpn-panel
  nginx -t
  echo "Panel Nginx configuration failed validation; the previous site was restored." >&2
  exit 1
fi
systemctl reload nginx
/usr/sbin/sshd -t
cd /opt/ssh-vpn-panel
runuser -u sshvpn-panel -- .venv/bin/python manage.py check
runuser -u sshvpn-panel -- .venv/bin/python manage.py migrate --noinput
.venv/bin/python manage.py collectstatic --noinput
# Older VPN accounts retain their previous unlimited policy on upgrade.
/usr/local/sbin/sshvpnctl seed-legacy
sshvpn-install-pam-hook "$backup_dir/pam-sshd"
systemctl daemon-reload
if [[ ! -f /etc/sshvpn/backup-schedule.json ]]; then
  printf '%s\n' '{"enabled":true,"time":"03:00"}' | /usr/local/sbin/sshvpn-backup schedule-set
fi
if [[ "$old_egress_checksum" != "$new_egress_checksum" ]] || ! systemctl is-active --quiet sshvpn-egress; then
  systemctl restart sshvpn-egress
fi
systemctl enable sshvpn-egress
/usr/local/sbin/sshvpnctl usage-sync
sshvpn-configure-main-ssh "$backup_dir"
# VPN accounts use the main SSH port (configured above, which also removes the
# DenyGroups drop-in). Retire any dedicated VPN listener from earlier releases;
# its config was saved to $backup_dir before this upgrade changed anything.
if systemctl cat sshvpn-sshd.service >/dev/null 2>&1; then
  systemctl disable --now sshvpn-sshd.service
fi
if [[ -e /etc/systemd/system/sshvpn-sshd.service || -e /etc/ssh/sshvpn_sshd_config ]]; then
  rm -f -- /etc/systemd/system/sshvpn-sshd.service /etc/ssh/sshvpn_sshd_config
  systemctl daemon-reload
  echo "Removed the dedicated VPN SSH listener; VPN accounts use the main SSH port."
fi
# SSH brute-force protection (root and unknown-user guessing). The panel still
# works without it, so a failed package download only prints a warning.
if ! bash "$repo_dir/deploy/install-fail2ban.sh"; then
  echo "Warning: fail2ban could not be set up; SSH password guessing is not rate-limited." >&2
fi
systemctl enable --now sshvpn-policy.timer
systemctl enable --now sshvpn-usage.timer
# The built-in Telegram bot was removed (use the REST API instead).
if [[ -e /etc/systemd/system/sshvpn-telegram.service ]]; then
  systemctl disable --now sshvpn-telegram.service 2>/dev/null || true
  rm -f -- /etc/systemd/system/sshvpn-telegram.service
  systemctl daemon-reload
  echo "Removed the Telegram bot service; integrations now use the REST API."
fi
systemctl enable sshvpn-udpgw.service
systemctl restart sshvpn-udpgw.service
systemctl is-active --quiet sshvpn-udpgw.service
systemctl restart sshvpn-panel
systemctl is-active --quiet sshvpn-panel
if git -C "$repo_dir" rev-parse --verify HEAD >/dev/null 2>&1; then
  git -C "$repo_dir" rev-parse --verify HEAD > /opt/ssh-vpn-panel/.installed-commit
fi

echo "Upgrade complete. Existing accounts and web administrator were retained."
echo "Backup: $backup_dir"
echo "Panel URL and SSL mode remain as configured before this upgrade."
