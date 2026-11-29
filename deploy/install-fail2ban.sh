#!/usr/bin/env bash
# Install fail2ban with the panel's SSH jail (root and unknown-user guessing only).
#   install-fail2ban.sh [ADMIN_IP ...]   extra addresses that must never be banned
# Safe to run again: the filter is refreshed, the jail keeps its ignoreip line.
set -euo pipefail

if [[ $EUID -ne 0 ]]; then echo 'Run as root.' >&2; exit 1; fi
repo_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
filter=/etc/fail2ban/filter.d/sshvpn-admin.conf
jail=/etc/fail2ban/jail.d/sshvpn.local
marker='# Managed by sshvpn-panel.'

valid_ip() {
  python3 - "$1" <<'PY'
import ipaddress
import sys

try:
    ipaddress.ip_network(sys.argv[1], strict=False)
except ValueError:
    raise SystemExit(1)
PY
}

if ! command -v fail2ban-client >/dev/null; then
  DEBIAN_FRONTEND=noninteractive apt-get install -y fail2ban
fi

if [[ -e $jail ]] && ! head -n 1 "$jail" | grep -F "$marker" >/dev/null; then
  echo "A custom $jail exists; leaving fail2ban unchanged." >&2
  exit 0
fi

# Never ban loopback, the addresses already allowed, or the administrator
# running this script (from the SSH connection or the arguments).
ignore=(127.0.0.1/8 ::1)
if [[ -f $jail ]]; then
  # grep -m1 reads the file itself; no early-exit pipeline under pipefail.
  existing="$(grep -m1 '^ignoreip[[:space:]]*=' "$jail" || true)"
  read -r -a kept <<< "${existing#*=}"
  ignore+=("${kept[@]}")
fi
admin_ip="${SSH_CLIENT%% *}"
if [[ -z $admin_ip ]]; then
  # `sudo` drops SSH_CLIENT; the login record still has the client address.
  admin_ip="$(who -m 2>/dev/null | sed -n 's/.*(\([0-9a-fA-F.:]*\)).*/\1/p')"
fi
for item in "$admin_ip" "$@"; do
  [[ -n $item ]] && valid_ip "$item" && ignore+=("$item")
done
ignoreip="$(printf '%s\n' "${ignore[@]}" | awk 'NF && !seen[$0]++' | paste -sd' ')"

install -m 0644 -o root -g root "$repo_dir/deploy/fail2ban/sshvpn-admin.conf" "$filter"
temporary="$(mktemp "$jail.XXXXXX")"
trap 'rm -f "$temporary"' EXIT
sed "s|__IGNOREIP__|$ignoreip|" "$repo_dir/deploy/fail2ban/sshvpn.local" > "$temporary"
chmod 0644 "$temporary"
mv -f "$temporary" "$jail"

# Ubuntu 24.04's fail2ban prints a harmless 'allowipv6' warning on every check;
# show the output only when the configuration is actually invalid.
if ! fail2ban-client -t >/dev/null 2>&1; then
  fail2ban-client -t
  exit 1
fi
systemctl enable fail2ban >/dev/null 2>&1
systemctl restart fail2ban
for _ in $(seq 1 20); do
  if fail2ban-client status sshvpn-admin >/dev/null 2>&1; then
    echo "fail2ban protects SSH (root and unknown-user logins). Never banned: $ignoreip"
    exit 0
  fi
  sleep 0.5
done
echo 'fail2ban did not start the sshvpn-admin jail; see journalctl -u fail2ban.' >&2
exit 1
