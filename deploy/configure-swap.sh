#!/usr/bin/env bash
# Add a 1 GiB swap file on small servers (under 2 GiB RAM) that have no swap.
# Swap is a safety margin for many simultaneous VPN connections, upgrades and
# backups; swappiness 10 keeps it unused until memory is actually short.
# Safe to run again; never touches an existing swap configuration.
set -euo pipefail

if [[ $EUID -ne 0 ]]; then echo 'Run as root.' >&2; exit 1; fi
swapfile=/swapfile
size_mib=1024
sysctl_file=/etc/sysctl.d/90-sshvpn-swap.conf

if [[ -n "$(swapon --show --noheadings 2>/dev/null)" ]]; then
  echo "Swap already configured; leaving it unchanged."
  exit 0
fi
ram_mib=$(( $(awk '/^MemTotal:/ {print $2}' /proc/meminfo) / 1024 ))
if (( ram_mib >= 2048 )); then
  echo "RAM is ${ram_mib} MiB; no swap file needed."
  exit 0
fi
if [[ -e $swapfile ]]; then
  echo "$swapfile exists but is not active; leaving it unchanged." >&2
  exit 0
fi
free_mib=$(( $(df --output=avail -k / | tail -n 1) / 1024 ))
if (( free_mib < size_mib + 1024 )); then
  echo "Only ${free_mib} MiB free on /; not creating a swap file." >&2
  exit 0
fi

cleanup() { swapoff "$swapfile" 2>/dev/null || true; rm -f -- "$swapfile"; }
if ! fallocate -l "${size_mib}M" "$swapfile" 2>/dev/null; then
  dd if=/dev/zero of="$swapfile" bs=1M count="$size_mib" status=none
fi
chmod 0600 "$swapfile"
mkswap "$swapfile" >/dev/null
if ! swapon "$swapfile" 2>/dev/null; then
  # Containers (OpenVZ, LXC) usually cannot enable swap.
  cleanup
  echo "This server does not allow swap files (container?); continuing without swap." >&2
  exit 0
fi
if ! grep -E "^[[:space:]]*$swapfile[[:space:]]" /etc/fstab >/dev/null; then
  printf '%s none swap sw 0 0\n' "$swapfile" >> /etc/fstab
fi
printf '%s\n' '# Managed by sshvpn-panel: use swap only when memory is short.' 'vm.swappiness = 10' > "$sysctl_file"
sysctl -q -p "$sysctl_file" || true
echo "Added a ${size_mib} MiB swap file ($swapfile) for this ${ram_mib} MiB server."
