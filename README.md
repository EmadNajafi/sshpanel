# SSH VPN Panel

A web panel for password based OpenSSH SOCKS and local forwarding accounts on Ubuntu 24.04. The public repository can be installed directly on a new server.

The interface uses React for navigation, live resource indicators and account overview cards, with Tailwind CSS for the shared visual system across the dashboard, account dialogs, settings, backups, audit log and sign-in. The compiled JavaScript and CSS are committed under `accounts/static/`, so installing or updating the panel does not require Node.js on the server. To rebuild the frontend locally, run `cd frontend && npm ci && npm run build` and commit both source and generated assets. Existing Django forms and routes continue to handle account and server operations.

## Components

- Django staff sign in, account creation and editing with active days and simultaneous VPN connection limit, quick 30/60/90-day renewal, traffic reset, disabling, enabling, password reset, deletion, and audit events. The account list shows remaining days; row actions use labeled icons. The copy action includes host, SSH port, username, password, exact expiry in the Persian calendar and Tehran time, and connection limit.
- Dashboard cards show server CPU, available-memory usage, and root-filesystem disk usage. They refresh every 15 seconds while the dashboard is open and are accessible only to staff.
- The account list shows live SSH tunnel connection counts and per-account upload, download and combined traffic. Readings refresh every 15 seconds. A root-owned counter snapshot persists totals across panel restarts and server reboots.
- PostgreSQL for metadata. New and changed VPN passwords are encrypted before storage and can be revealed by a signed-in staff administrator. Existing passwords created before this feature cannot be recovered from Linux hashes; set a new password to make them available in the list.
- Settings → Backup and restore creates a downloadable archive containing the complete PostgreSQL dump, panel secret, managed Linux login hashes and policies, saved traffic totals, and copies of the panel and SSH configuration. Upload that file to a newly installed panel to restore users and administrators.
- A root owned helper with a fixed set of allowed operations; the web service can run only that helper through sudo.
- Nginx and Gunicorn for the panel, VPN accounts on the server's existing SSH port, and a `menu` command for administration and later SSL issuance.
- BadVPN UDPGW for clients that support UDP over an SSH tunnel. Fresh installation asks for its local TCP port; pressing Enter uses 7302. Settings → Server connection displays that port. Existing installations receive 7302 on upgrade. The gateway listens only on 127.0.0.1 and must be reached through the SSH tunnel, not directly from the internet. Its dedicated system account is blocked from accessing local and private UDP destinations by the panel's nftables rules.
- An nftables output policy for VPN forwarding sockets that blocks this host, loopback, private, link local, and other nonpublic destination ranges. Ubuntu's local DNS stub is allowed on port 53.

## Security model

VPN users belong to `sshvpn`. A `Match Group sshvpn` block at the end of the main SSH configuration permits password authentication and local forwarding for that group, while `MaxSessions 0` prevents shell, command, and SFTP sessions. Administrator SSH accounts keep their existing authentication and port. Clients must use a forwarding only connection, such as `ssh -N -D 1080 -p YOUR_EXISTING_SSH_PORT vpn_alice@server.example.com`.

At account creation, enter the Linux login name, VPN password, number of active days, and maximum simultaneous SSH connections. Set the connection limit to `0` for unlimited connections; the account list displays this as **Unlimited**. The expiration clock starts when the account is created. A PAM account hook denies new VPN logins after expiration or when a positive connection limit is reached. A systemd timer runs every minute to lock expired Linux accounts and disconnect their existing tunnels. The limit counts SSH transport connections, not people or individual SOCKS requests; someone sharing credentials can open many SOCKS requests through one connection. VPN and web administrator passwords can be short, including one character. Empty passwords are rejected, as are duplicate or invalid Linux login names.

The PAM hook is added only once to `/etc/pam.d/sshd`, before the normal account rules, and bypasses Linux users outside the `sshvpn` group. Its previous file is saved under `/var/backups/sshvpn-panel`. Earlier VPN accounts receive an unlimited policy on upgrade; new accounts receive the selected limits. The hook and the timer must both be working for the limits to be enforced.

Online status counts live VPN SSH transports admitted by the PAM hook. Existing connections made before traffic tracking was installed may need to reconnect before they appear online. Network usage starts at the time this feature is installed; past traffic cannot be reconstructed. The counters track IP packets from each VPN user's forwarding sockets, including packet overhead and a small amount of DNS traffic, so they are an approximation of VPN transfer rather than exact application payload. Counter totals are saved on each panel refresh and every minute by `sshvpn-usage.timer`; an abrupt reboot can lose traffic since the last snapshot.

Reset traffic starts a new accounting period at zero using the current network counters as its baseline. It does not disconnect the user's active VPN sessions. Renewal adds days to a future expiry; an expired account starts counting from the renewal time. If the account was otherwise enabled, renewal makes it usable again. Passwords created before encrypted password storage was added cannot be copied until they are changed in the panel. On HTTP, the copy button uses the browser's selection based clipboard fallback and offers a manual copy dialog if clipboard access is blocked.

Click an online account name or its online badge to see the source IP of each active SSH connection. The server records the address supplied by OpenSSH to the PAM account hook; it is the address seen by the VPS, which may be a NAT or upstream proxy address. Already active connections created before IP tracking was installed show an unavailable address until they reconnect. Addresses are only returned to signed-in staff and are not saved as a connection history.

The installer keeps the SSH port already configured on the server. UDPGW adds a loopback-only TCP listener and a narrow forwarding exception for that port; other local and private destinations remain blocked. Review existing firewall and cloud network rules for the SSH port. On servers with public address translation, test that forwarding cannot reach the server through its external address. The managed SSH block is appended to `/etc/ssh/sshd_config`; keep it at the end when editing SSH settings later. The installer and upgrade back up SSH configuration before changing it and validate it before reloading the service.

The hamburger menu opens **Settings**. There an administrator can change their own password using the current password, or stage a new shared SSH port. Staging keeps the original port active, validates SSH configuration and verifies that the new port is listening locally. Open a separate SSH connection through the new port from outside the server, then confirm in Settings to close the old port. Cancel restores the original port. Host and provider firewalls may need a rule for the new port. Keep a working administrator session open while changing ports.

The credential display uses a server-side encrypted database field; its encryption key is derived from `DJANGO_SECRET_KEY` in `/etc/sshvpn/panel.env`. Preserve that value in backups. Passwords are always shown in the staff-only account list, which is served with `Cache-Control: no-store`. Enable HTTPS before opening the account list over an untrusted network; the initial HTTP mode does not encrypt browser traffic.

## SSH brute-force protection (fail2ban)

Install and upgrade set up **fail2ban** with a panel jail (`sshvpn-admin`) for the shared SSH port.

**What it counts:** only SSH logins as `root` and logins with usernames that do not exist. Wrong passwords of real VPN accounts are not counted: many customers share carrier NAT addresses, and one customer's typo must not block the others.

**Ban rule:** 6 such failures within 10 minutes bans the address for 1 hour, on every port.

**Never banned:**
- loopback
- the administrator address that ran the install or upgrade (detected from the SSH connection)
- any address you add to `ignoreip` in `/etc/fail2ban/jail.d/sshvpn.local` (upgrades keep that line)

Ubuntu's stock `sshd` jail is disabled because it counts every wrong password.

**Commands:**
- `sudo menu fail2ban` shows failures and bans.
- `sudo menu unban IP` lifts a ban.

If fail2ban cannot be installed, for example without access to the package mirror, install and upgrade print a warning and continue. Uninstall removes the jail and filter but keeps the fail2ban package.

## Backup and migration

Open **Settings → Backup and restore**, create a backup, then download its `.tar.gz` file. No backup password is required. The archive is **not encrypted**: it includes the entire PostgreSQL database (administrators, VPN credentials, referrals, audit history and all other rows), the key required to decrypt VPN passwords, every managed VPN account's Linux login hash and lock state, account policy, password aging fields, and saved traffic totals. Every data member in new backups has a SHA-256 checksum verified before restoration. The source panel environment, Nginx and SSH configurations are also included in the archive for reference. Keep the archive private. Restore only archives you created yourself: an archive grants full panel access, and its database is restored with the panel's own unprivileged PostgreSQL role, never as the database superuser. Linux UIDs are reassigned on the destination to avoid conflicts. Active connections and their transient source IPs cannot be moved to another server; users reconnect after restore. Complete automatic backups run daily at a configurable time in `Asia/Tehran` (03:00 by default). They are named `sshpanel-auto-...tar.gz` and remain on the server until removed; monitor free disk space and download copies for off-server recovery. The saved-backup list offers Download, Restore, and Remove.

For migration, install the same version of this panel on a fresh Ubuntu 24.04 server, open **Settings → Backup and restore**, upload the file or choose a saved backup, and confirm. The destination database and administrator accounts are replaced. Restore checks the archive, stages its database in a temporary PostgreSQL database and checks that VPN account names match before changing the live installation. A root-only pre-restore recovery copy is saved under `/var/backups/sshvpn-panel/`. After restoration, sign in with an administrator from the backup. The destination IP/domain, private path, TLS mode, web and SSH ports, and database connection remain local, so the new server remains reachable. Existing VPN accounts absent from the backup stop the restore; use a fresh destination to avoid discarding them. Uploads are limited to 1 GiB. Enable HTTPS or use an administrator SSH tunnel before downloading or uploading sensitive backup files on an untrusted network; HTTP does not protect browser traffic. Older `.svpb` backups remain on disk but require the earlier passphrase-based release to restore.

**Shahan user migration:** Convert a ShahanPanel MySQL `.sql` backup with `python3 tools/shahan_to_user_import.py SOURCE.sql users.tar.gz`, then upload the result through the same **Restore from file** form. The panel detects this users-only archive and adds usernames, original passwords, simultaneous-connection limits, expiry or first-connection validity, enabled status, and referral text. It preserves existing panel administrators, VPN accounts and server settings; any username conflict rejects the whole import. A normal panel backup is saved before importing. Empty Shahan traffic limits become unlimited. Historic traffic usage, contact information and other Shahan-only fields are not imported. Dates in the SQL backup are interpreted in `Asia/Tehran`; a finish date lasts through the end of that local day. The archive contains plaintext passwords and is not encrypted.

New full archives include the daily backup enabled state and scheduled time. Version 5 archives containing retired website rules remain restorable; those rules are ignored.

## Install: HTTP first

With a private panel path, Nginx closes requests to other paths and unknown hosts without an HTTP response. The correct panel path still works, and HTTPS redirects apply only to that path. This does not hide an open TCP port or a TLS certificate from network scans.
On a standard Ubuntu Nginx installation, the installer also replaces the stock welcome page with a managed catch-all: unmatched HTTP hosts close without a response, and unmatched HTTPS handshakes are rejected. Other named virtual hosts continue to work. The original default site is restored if the panel is uninstalled.

In **Settings → Web address**, an administrator can set a single-segment URL path and the current HTTP or HTTPS listener port. The change applies automatically a few seconds after submission, without a confirmation step. A failed local health check restores the previous Nginx and panel configuration. Allow the chosen port through host and provider firewalls first; a provider firewall block cannot be detected by the local check. HTTPS changes preserve the installed certificate and keep port 80 for renewal. The path is an address choice, not an authentication or TLS substitute.

Run the same one-line command below on an existing installation to upgrade it. It detects the installed panel and checks the repository for a newer revision without asking for administrator credentials or an IP address. If the installed revision is current, it prints a short message and stops; otherwise it runs `deploy/upgrade.sh`. Successful installs and upgrades record the installed revision. Older installations without this record receive one upgrade to establish it. The upgrade backs up the database and configuration and retains the web administrator, VPN accounts, listener addresses, and current TLS mode. You can also run `git pull --ff-only` followed by `sudo bash deploy/upgrade.sh` from `/root/sshpanel`.

To make a previously loopback-only HTTP panel reachable at the server's public IPv4, run `sudo menu web-public SERVER_PUBLIC_IP` after upgrading. This switches Nginx to port 80 and updates Django's allowed host without changing VPN users or SSH ports. Allow inbound TCP 80 in the host and provider firewalls if needed. Administrator credentials are unencrypted over HTTP until you opt into SSL.

1. Keep an administrator SSH session open and take a server snapshot. Open a root shell with `sudo -i` if needed.
2. Run the bootstrap command below. It clears the terminal, clones the public repository to `/root/sshpanel`, and runs `deploy/install.sh`. You can pass a domain or IPv4 address after the process substitution to override automatic IPv4 detection.
3. The installer offers the web administrator `admin` with a randomly generated 14-character password. Confirm it or choose your own username and password. A custom password is hidden while entering it and confirmed once. The password is sent to Django through stdin and stored only as a hash. The chosen credentials are printed once at the end of installation; keep the terminal output private. Installations upgraded from an older release may still use `123456`: after signing in with it, the panel allows only the password change form (and sign-out) until a different password is chosen. That default password cannot be chosen again.
4. The installer detects the server's public IPv4 address automatically. If detection fails, rerun it with a domain or IPv4 address as an argument. It starts the panel on **HTTP port 80** with a generated path, prints the full URL and administrator credentials, and does not request a certificate.
5. Test VPN forwarding and denied shell/SFTP/internal destinations on the server's existing SSH port.

From an interactive root shell, run this command:

```sh
bash <(curl -fsSL --ipv4 https://raw.githubusercontent.com/EmadNajafi/sshpanel/main/install.sh)
```

When you choose to use HTTPS later, first set a custom HTTP panel port (1024–65535) in **Settings → Web address**, then point your domain to the server and run `sudo menu ssl panel.example.com admin@example.com`. HTTPS opens on that same port; for example, HTTP port 8443 becomes `https://panel.example.com:8443/PRIVATE_PATH/`. Port 80 cannot be reused for panel HTTPS because it must remain HTTP for certificate issuance, renewal, and any other sites on the server. An explicit optional `HTTPS_PORT` argument remains available if you intentionally want a different port. Allow inbound TCP 80 for certificate issuance and renewal, plus the panel port for access. The certificate is obtained without letting Certbot change the panel listener; renewal keeps the selected port. A failed certificate request restores the previous HTTP configuration. Until HTTPS is enabled, administrator credentials travel over HTTP; use a trusted network or an SSH tunnel.

The installer targets Ubuntu 24.04. Its one-line bootstrap upgrades an existing installation and refuses to overwrite a partial installation. It does not change the existing administrator SSH port or firewall. It installs Git if needed, downloads all project files from GitHub, and runs entirely on the destination server. No GitHub credentials are required.

## Local test without a domain or SSL

Run `sudo bash deploy/install.sh --local-test`. This binds **the web panel** to `127.0.0.1:8080` and leaves it on HTTP, so access it only through an encrypted administrator SSH tunnel:

```sh
ssh -N -L 127.0.0.1:8080:127.0.0.1:8080 root@SERVER_IP
```

Open the full `http://localhost:8080/.../` URL printed by the installer on the computer running the tunnel. The installer asks for and creates the administrator before it starts the web service. When you are ready to use a domain, point its DNS record to the server, make TCP 80 and the current panel port reachable, and run `sudo menu ssl panel.example.com admin@example.com`. This switches the panel to HTTPS on the same port while retaining its path. A failed certificate request restores the local Nginx settings. Any preexisting Nginx sites remain active.

`sudo menu` opens an interactive list. Direct commands include `ssl`, `renew`, `status`, `restart`, `logs`, `backup`, and `admin-password USERNAME`.

To remove the installation, inspect the plan with `sudo menu uninstall --dry-run`, then run `sudo menu uninstall` in an interactive terminal and type `DELETE SSHVPN`. This permanently removes the panel database, web administrators, VPN Linux accounts and their policies, all local panel backups, services, Nginx site, dedicated certificate, firewall tables, and `/root/sshpanel` checkout. It removes the panel's SSH/PAM hooks while preserving the current administrator SSH port. It also purges Nginx when no other site or custom configuration uses it. For a server already uninstalled with an older release, run `bash <(curl -fsSL https://raw.githubusercontent.com/EmadNajafi/sshpanel/main/deploy/purge-unused-nginx.sh)` from an interactive root Bash shell; it checks for other Nginx sites and asks for `PURGE NGINX`. PostgreSQL, unrelated sites, shared packages, and system journals remain. Download any backup you need before uninstalling.

## Telegram administration bot

Enable HTTPS for the panel before setting up the Telegram bot. On HTTP, the token form is hidden, configuration and test requests are rejected, polling stops, and automatic backups are not sent to Telegram. A saved bot resumes when HTTPS is enabled again. The token removal action remains available on HTTP. Then open **Settings → Telegram bot**. Create a bot with [@BotFather](https://t.me/BotFather), paste its token, and enable it. In a private chat with your bot, send `/id`; save the returned numeric ID in the settings page. Up to ten IDs can be allowed. The token is encrypted with the panel secret in PostgreSQL and is never displayed again. Only allowed IDs in private chats can run administrative commands. The service uses outgoing long polling over HTTPS and does not need a webhook, public Telegram port, or a change to the panel's private path. Use **Send test message** after entering the ID.

The bot's `/help` menu covers the dashboard summary and resource usage, account search/details (including stored password and active IP), single and bulk creation, editing, password changes, enable/disable, 30/60/90-day extension, traffic reset, deletion, bulk account actions, audit history, backups, restore/removal, daily backup schedule, SSH/web port and path, and administrator password. Commands that can delete data or disrupt access require a separate confirmation button. The bot runs as the panel service user and invokes the same privileged account and backup helpers as the web panel. It does not expose the panel's uninstall command.

To restore an archive from Telegram, send a `.tar.gz` document in the allowed private chat, then use the `/restore FILE` command returned by the bot. Telegram's cloud Bot API currently limits bot downloads to 20 MB; use the web restore form for larger incoming files.

Each successful automatic backup is sent to every allowed Telegram ID. The Bot API currently limits uploaded documents to 50 MB, so this panel splits archives above 45 MiB into numbered parts; concatenate them in order to restore the original `.tar.gz`. Automatic backup creation still succeeds if Telegram delivery fails; inspect `journalctl -u sshvpn-backup.service` and use `/download FILE` to retry. The file is unencrypted and contains all administrators, VPN passwords, account hashes, and the panel secret. Telegram will store any backup and credential messages you send; remove them from the chat when no longer needed. Passwords typed into bot commands also pass through Telegram; the bot deletes those messages from the chat after reading them, but Telegram has already received them. Bot actions appear in the audit log with the Telegram ID that performed them. Restore files received by the bot are deleted after a restore attempt, or after one day if no restore is run.

Only one server should poll a given bot token at a time. After restoring a full backup to another server, disable the bot on the old server or set a new token before enabling it on the destination.

## App import links (NPV Tunnel, Rocket Tunnel) and connection address

Each account row has an **app import links** button (QR icon). It shows the account's import link and QR code for **NPV Tunnel** (`npvt-ssh://…`) or **Rocket Tunnel** (`https://rcktnl.site/i/…`); switch between the two apps in the dialog.

The user pastes the link in the app, or scans the code, and the SSH profile fills in automatically: host, SSH port, username, password and UDPGW port. The profile is named after the username. The link contains the password, so send it only to that user.

Links for both apps also appear:
- on the bulk creation result and in its CSV
- in the Telegram bot's user details
- in the REST API

**Settings → SSH access → Connection address for users** sets the domain or IP address clients connect to, for example a domain pointing at this server. It is used in copied connection details, app import links, the bot and the API. Leave it blank to use the panel address.

## REST API

Other applications can manage the panel through a JSON API at `PANEL_URL/api/v1/`. Create a bearer token in **Settings → API**.

- **Access levels:** `read`, `accounts` (create and manage VPN accounts, see passwords) or `full` (also server settings, backups and restore).
- **Token options:** an expiry date and allowed client IP addresses.
- **What it covers:** everything the panel and the Telegram bot can do, including bulk creation and bulk actions, live usage and connection IPs, the audit log, SSH port changes and the web address.
- **Security:** tokens are shown once and stored only as SHA-256 digests. They can only be created or revoked in the panel. API actions appear in the audit log with the token's name.
- **HTTP:** on plain HTTP, tokens travel unencrypted. Enable HTTPS, or limit each token to its client's IP address.

The full reference, with examples, is in [docs/API.md](docs/API.md). The OpenAPI description is served at `GET /api/v1/openapi.json`.

## Verification

On an Ubuntu 24.04 test VPS, the shared-port configuration was tested with a disposable password account. Password authentication and public TCP forwarding succeeded; shell sessions, forwarding to the server's loopback SSH port, and a second concurrent login at a limit of one were denied. The disposable account was deleted afterward. A new administrator SSH connection still succeeded. The web operations create, disable, enable, reset password, and delete passed against PostgreSQL and Linux accounts.

Each new server needs its own verification, particularly if it uses public address translation or an existing firewall. The installer does not automatically expose the web panel in local test mode.
