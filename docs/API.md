# SSH VPN Panel REST API (v1)

The API lets other applications (a shop, a reseller bot, a monitoring script) do everything the panel can do: create and manage VPN accounts, read live usage, and manage server settings and backups.

- **Base URL:** `http(s)://PANEL_HOST[:PORT]/PRIVATE_PATH/api/v1/`. **Settings → API** shows the exact address.
- **Format:** JSON request and response bodies (`Content-Type: application/json`). The exceptions are backup downloads and backup uploads.
- **Machine-readable description:** `GET /api/v1/openapi.json` (OpenAPI 3.0). `GET /api/v1/` lists every endpoint with its required access level.

## Authentication

Create a token in **Settings → API** and send it with every request:

```sh
curl -H "Authorization: Bearer svpn_…" https://panel.example.com/my-panel/api/v1/accounts
```

- The token is shown **once**, when it is created. The panel stores only a SHA-256 digest of it.
- Tokens are created and revoked only in the panel, never through the API. A leaked token cannot create more tokens.
- A token stops working when it is revoked, when it expires, or when the administrator who created it is deactivated or loses staff access.
- **Allowed IP addresses:** a token can be limited to IP addresses or networks. The client address is the one seen by Nginx.
- Session cookies are ignored. Browsers never send the `Authorization` header on their own, so the API needs no CSRF token.
- On plain HTTP, tokens and passwords travel unencrypted. Enable HTTPS, or at least limit each token to its client's IP address.

### Access levels

Each level includes everything in the levels before it.

| Level | Can do |
|---|---|
| `read` | View accounts (without passwords), usage, live connections, server status, the audit log, and the SSH and web settings. |
| `accounts` | Everything in `read`, plus create, edit, extend, enable, disable, delete and reorder accounts, reset traffic, and view or change VPN passwords. |
| `full` | Everything in `accounts`, plus backups (list, create, download, delete, schedule, restore), SSH port changes, web address, panel language, and the token owner's own panel password. |

Choose the lowest level the application needs. A `full` token can download backups, which contain every password and the panel's secret key.

## Errors

Every error uses the same envelope and an HTTP status:

```json
{"error": {"code": "invalid_request", "message": "valid_days must be an integer from 1 to 36500.", "fields": {"valid_days": "invalid"}}}
```

| Status | `code` | Meaning |
|---|---|---|
| 400 | `invalid_request`, `invalid_json` | The body or query is invalid. `fields` names each problem field. Unknown fields are rejected. |
| 401 | `unauthorized` | The token is missing, invalid, revoked or expired, or its owner is inactive. |
| 403 | `forbidden`, `insufficient_scope`, `wrong_password` | The IP address is not allowed, or the token's access level is too low. |
| 404 | `not_found` | Unknown account, backup or endpoint. |
| 405 | `method_not_allowed` | The response's `Allow` header lists the valid methods. |
| 409 | `conflict`, `account_expired`, `not_configured` | The request conflicts with the current state, for example a duplicate username or enabling an expired account. |
| 413 | `payload_too_large` | A JSON body is larger than 2.5 MB. Backup files must be uploaded as `multipart/form-data`. |
| 415 | `unsupported_media_type` | The body is not JSON. |
| 502 | `server_operation_failed`, `backup_failed` | A system step on the server failed. The message says why. |
| 503 | `usage_unavailable` | Live traffic and connection counters are unavailable. |
| 500 | `server_error` | Unexpected. Details go to the panel log, never into the response. |

Requests are validated strictly:
- Integers must be JSON numbers, not strings.
- Booleans must be `true` or `false`.
- Text cannot contain NUL characters.

Responses are sent with `Cache-Control: no-store`.

## Account object

```json
{
  "id": 12,
  "username": "ali",
  "enabled": true,
  "status": "active",
  "online": true,
  "created_at": "2026-11-29T09:30:00+00:00",
  "expires_at": "2026-12-29T09:30:00+00:00",
  "days_remaining": 30,
  "start_on_first_connection": false,
  "valid_days": null,
  "activated_at": null,
  "max_connections": 1,
  "traffic_limit_bytes": 53687091200,
  "usage": {"upload_bytes": 1048576, "download_bytes": 52428800, "total_bytes": 53477376, "connections": 1, "ips": ["203.0.113.5"]},
  "referral_code": "",
  "referral_note": "shop order 1042",
  "referred_by": null
}
```

| Field | Meaning |
|---|---|
| `status` | One of `active`, `pending_activation` (first-connection validity not started yet), `disabled`, `expired`, `traffic_exhausted`. |
| `max_connections` | `0` means unlimited. |
| `traffic_limit_bytes` | `null` means unlimited. |
| `days_remaining` | Whole calendar days (Asia/Tehran) from today to the last valid day; `0` on the final day or after expiry, `null` when unlimited. |
| `usage`, `online` | `null` when live counters are unavailable. |
| `password` | Included only with `?include=password` (needs `accounts` access). It is `null` for passwords set before encrypted storage existed. |
| `npv_link`, `rocket_link` | Included together with `password`: NPV Tunnel and Rocket Tunnel import links (see below). They are `null` when the password is unavailable. |

Single-account responses also contain `connection`, with `host`, `ssh_port` and `udpgw_port`. That is everything a client app needs to connect: `ssh -N -D 1080 -p SSH_PORT USERNAME@HOST`. `host` is the **connection address** set in Settings → SSH access (`GET/PUT /settings/connection`); without one, it is the panel address.

### App import links (NPV Tunnel, Rocket Tunnel)

Both apps import an SSH profile from a link. The panel builds the same profile each app exports; the profile name is the username.

| App | Field | Link format |
|---|---|---|
| NPV Tunnel | `npv_link` | `npvt-ssh://` + Base64 of a JSON profile (`sshHost`, `sshPort`, `sshUsername`, `sshPassword`, `udpgwPort`, `remarks`, `sshConfigType` = `SSH-Direct`). |
| Rocket Tunnel | `rocket_link` | `https://rcktnl.site/i/` + URL-encoded Base64 of a 2-byte format version (5) followed by a zlib-compressed MessagePack profile (type `ssh_direct`, host, port, username, password, UDPGW on 127.0.0.1). |

Send the link to the user, who pastes it in the app or scans its QR code. It contains the password, so treat it like the password. Links are returned by:
- `POST /accounts` and `POST /bulk/accounts`
- `?include=password` on account reads
- `GET /accounts/{u}/links` (both apps) and `GET /accounts/{u}/npv` (NPV only)

## Endpoints

`{u}` is a username. Every path is relative to the base URL.

### General

| Method & path | Level | Description |
|---|---|---|
| `GET /` | read | API version, the calling token, and the endpoint list. |
| `GET /openapi.json` | read | OpenAPI 3.0 description. |
| `GET /server` | read | Connection details, panel version and TLS, CPU/memory/disk usage, and account counts by status. |

### Accounts

| Method & path | Level | Description |
|---|---|---|
| `GET /accounts` | read | List accounts in dashboard order. |
| `POST /accounts` | accounts | Create an account. |
| `GET /accounts/{u}` | read | One account. |
| `PATCH /accounts/{u}` | accounts | Change an account. |
| `DELETE /accounts/{u}` | accounts | Delete the account and its Linux login. Its tunnels are closed. |
| `POST /accounts/{u}/enable` | accounts | Enable an account (`409 account_expired` if it is expired; extend it first). Returns `changed: false` if it was already enabled. |
| `POST /accounts/{u}/disable` | accounts | Disable and disconnect. |
| `POST /accounts/{u}/extend` | accounts | Add days. |
| `POST /accounts/{u}/reset-traffic` | accounts | Start a new traffic period at zero without disconnecting. |
| `GET /accounts/{u}/password` | accounts | Reveal the VPN password. |
| `GET /accounts/{u}/links` | accounts | Import links for every supported app: `apps.npv_tunnel.link`, `apps.rocket_tunnel.link`, plus `connection`. Add `?qr=svg` for an inline SVG QR code per app (`qr_svg`). `409 password_unavailable` if no password is stored. |
| `GET /accounts/{u}/npv` | accounts | NPV Tunnel import link (`npv_link`) and `connection`. Add `?qr=svg` for an inline SVG QR code (`qr_svg`). `409 password_unavailable` if no password is stored. |
| `PUT /accounts/{u}/password` | accounts | Set a new VPN password. Active tunnels are closed. Body: `{"password": "…"}`. |
| `GET /accounts/{u}/connections` | read | Live connections and their source IPs. |
| `POST /accounts/{u}/move` | accounts | Change the position in the dashboard list. |
| `POST /bulk/accounts` | accounts | Create up to 100 accounts at once. |
| `POST /bulk/actions` | accounts | Apply one action to many accounts. |

**`GET /accounts`** query parameters:

| Parameter | Meaning |
|---|---|
| `search` | Matches username, referral code, referral note or referrer. |
| `status` | One of `active`, `pending_activation`, `disabled`, `expired`, `traffic_exhausted`, `inactive`, `online`, `offline`. |
| `limit` | 1–1000, default 100. |
| `offset` | Number of results to skip. |
| `include=password` | Include each account's password (needs `accounts` access). |

The response also contains `total`, `connection` and `usage_available`.

**`POST /accounts`** body fields:

| Field | Required | Meaning |
|---|---|---|
| `username` | yes | 1–32 characters: lowercase letters, digits, `_` or `-`, starting with a letter or `_`. |
| `password` | yes | 1–256 characters. |
| `valid_days` | yes | 1–36500. |
| `max_connections` | no | 0 = unlimited (default). |
| `traffic_limit_gb` or `traffic_limit_bytes` | no | `null` or `0` = unlimited. |
| `referral_note` | no | Free text. |
| `referral_code` | no | Unique, case-insensitive. |
| `start_on_first_connection` | no | `true` makes validity start at the first login. |

It returns `201` with the account, its `password` and `connection`.

**`GET /accounts/{u}`** accepts `?include=password`.

**`PATCH /accounts/{u}`** takes any of these fields:

| Field | Meaning |
|---|---|
| `password` | New VPN password. |
| `valid_days` | Counted from **now**. For an account still waiting for its first connection, this sets its validity instead. |
| `max_connections` | 0 = unlimited. |
| `traffic_limit_gb` or `traffic_limit_bytes` | 0 or `null` = unlimited. |
| `referral_code` | Set or change the code; send `""` to clear it. |
| `referral_note` | Free text. |

It returns the account and a `changed` list of the fields that changed. If only the referral fields change, the server's login settings are not touched.

**`POST /accounts/{u}/extend`** takes `{"days": 1–36500}`:
- An active account gets the days added to its expiry.
- An expired account counts from now.
- A pending first-connection account gets the days added to its validity.

**`GET /accounts/{u}/connections`** accepts `?isp=true` to look up each IP address's provider (via ipwho.is).

**`POST /accounts/{u}/move`** takes either `{"move": "top"|"up"|"down"|"bottom"}` or `{"position": N}`, where `N` is a 1-based position.

**`POST /bulk/accounts`** creates up to 100 accounts named `prefix` + a random number.

| Field | Required | Meaning |
|---|---|---|
| `count` | yes | 1–100. |
| `prefix` | yes | Start of every username. |
| `valid_days` | yes | 1–36500. |
| `start_number` | no | Lowest number to use (default 1000). |
| `password` | no | One fixed password for every account. Without it, each account gets a unique generated password. |
| `password_mode` | no | `digits` or `mixed`, for generated passwords. |
| `password_length` | no | 4–64, for generated passwords. |
| `max_connections`, `traffic_limit_gb` / `traffic_limit_bytes`, `referral_note`, `start_on_first_connection` | no | Same as `POST /accounts`. |

It returns `201` with every created account and its password. If an account fails, creation stops there and the response is `207` with a `failure` object; the accounts already created are kept.

**`POST /bulk/actions`** takes:

| Field | Meaning |
|---|---|
| `action` | `enable`, `disable`, `extend`, `reset-traffic` or `delete`. |
| `usernames` | 1–100 usernames. Each one is a separate system operation, so send larger lists in batches of 100. |
| `days` | Required for `extend`. |

The response has `results`, with an entry per username whose `result` is `ok`, `unchanged` or `error` (with a message), plus totals in `counts`.

### Audit log

| Method & path | Level | Description |
|---|---|---|
| `GET /audit` | read | Events, newest first. |

Query parameters:

| Parameter | Meaning |
|---|---|
| `limit` | 1–500, default 50. |
| `offset` | Number of results to skip. |
| `username` | Only events for this account. |
| `action` | Only this action. |
| `source` | `panel`, `telegram` (events from the former built-in bot) or `api`. |

Actions made through the API record the token that made them.

### Backups

| Method & path | Level | Description |
|---|---|---|
| `GET /backups` | full | Saved backups (name, size, automatic or manual, time) and the schedule. |
| `POST /backups` | full | Create a complete backup now. |
| `GET /backups/{name}` | full | Download a backup (`application/gzip`). |
| `DELETE /backups/{name}` | full | Remove a saved backup. |
| `GET /backups/schedule` | full | The daily backup schedule. |
| `PUT /backups/schedule` | full | Change the schedule. Body: `{"enabled": true, "time": "03:00"}`, in Asia/Tehran time. |
| `POST /backups/restore` | full | Restore a backup or import users. |

`POST /backups/restore` accepts either of these:
- A saved backup: `{"name": "sshpanel-….tar.gz", "confirm": true}`.
- An upload: `multipart/form-data` with `file` and `confirm=yes`. `file` can be a panel archive, a users-only import archive, or a ShahanPanel `.sql` backup, which is converted to a users import on the fly.

Notes on restoring:
- A full restore replaces the database, including administrators and **API tokens**, with the backup's. The panel then restarts within a few seconds, so tokens that are not in the backup stop working.
- A users-only import archive only adds accounts.

### Settings

| Method & path | Level | Description |
|---|---|---|
| `GET /settings/ssh` | read | The SSH port shared by administrators and VPN accounts, any pending change, and the UDPGW port. |
| `GET /settings/connection` | read | The address clients connect to: `host` (effective), `configured` (`null` means the panel address) and `panel_host`. |
| `PUT /settings/connection` | full | `{"host": "vpn.example.com"}` sets the connection address used in connection details and NPV Tunnel links. A domain or IP only; `null` or `""` goes back to the panel address. |
| `POST /settings/ssh/stage` | full | `{"port": N}` opens the new port next to the current one. |
| `POST /settings/ssh/finalize` | full | Closes the old port. Only call it after a new SSH connection on the new port has worked from outside the server. |
| `POST /settings/ssh/cancel` | full | Keep the original port. |
| `GET /settings/web` | read | The panel address: path, port, TLS and URL. |
| `PUT /settings/web` | full | `{"path": "/new-path", "port": 8443}` changes the panel address **and the API base URL** a few seconds after the response. The response contains `new_api_base`. |
| `GET /settings/banner` | full | SSH login banner: `enabled`, `template`, `language`, `placeholders`, `include_active` (whether SSH loads the banners; `null` if unknown), `accounts` and `preview` (`{username, text}`). `?username=NAME` previews that account. |
| `PUT /settings/banner` | full | `{"enabled": true, "template": "User: {username}\nStatus: {status}", "language": "fa"}`. Omitted fields keep their values. Placeholders: `{username}`, `{status}`, `{expiry}`, `{days_left}`, `{traffic_used}`, `{traffic_limit}`, `{traffic_left}`, `{max_connections}`. `language` sets the words and calendar of generated values (`fa`: Persian calendar). `{status}` starts with ✅ when the account can connect and ❌ when it is disabled, expired or out of traffic. At most 2000 characters. |
| `GET /settings/language` | read | Panel interface language. |
| `PUT /settings/language` | full | `{"language": "fa"\|"en"}`. |
| `PUT /settings/admin-password` | full | `{"current_password": "…", "new_password": "…"}` changes the password of the administrator who owns the token. |

## Examples

Create an account that starts on its first connection, with a 50 GB limit:

```sh
curl -X POST "$BASE/accounts" -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"username": "ali", "password": "x7k2p9", "valid_days": 30, "max_connections": 1,
       "traffic_limit_gb": 50, "start_on_first_connection": true}'
```

Renew by 30 days, then check usage:

```sh
curl -X POST "$BASE/accounts/ali/extend" -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" -d '{"days": 30}'
curl "$BASE/accounts/ali" -H "Authorization: Bearer $TOKEN"
```

List the accounts that are online right now:

```sh
curl "$BASE/accounts?status=online" -H "Authorization: Bearer $TOKEN"
```

Disable three accounts at once:

```sh
curl -X POST "$BASE/bulk/actions" -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"action": "disable", "usernames": ["ali", "reza", "sara"]}'
```

Python:

```python
import requests

BASE = "https://panel.example.com/my-panel/api/v1/"
session = requests.Session()
session.headers["Authorization"] = "Bearer svpn_…"

response = session.post(BASE + "accounts", json={"username": "ali", "password": "x7k2p9", "valid_days": 30})
if response.ok:
    account = response.json()
    print(account["username"], account["expires_at"], account["connection"])
else:
    print(response.status_code, response.json()["error"]["message"])
```

## Behaviour notes

- **Linux before database:** account changes go to the server's Linux login first. If that step fails, nothing is saved and the API returns `502` with the reason. A new account whose database row cannot be saved is removed from Linux again.
- **Auditing:** every change made through the API appears in the panel's audit log with the token's name, as `(API: name)`.
- **Rate limits:** there is no per-token rate limit. Tokens are long random values that cannot be guessed.
- **Polling:** to watch usage or online status, call `GET /accounts` (optionally with `status=online`) every 15 seconds or more. Do not request each account separately: every request reads live counters from the server, so a single list request is much cheaper than one request per account.
- **Paths:** paths work with or without a trailing slash (`/accounts` and `/accounts/`).
- **CORS:** CORS is not enabled. Call the API from a server or app, not from a web page on another site.
