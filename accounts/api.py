"""REST API v1.

Authentication: `Authorization: Bearer <token>` with a token created in
Settings → API. Session cookies are ignored, so CSRF protection is not needed.
Every response is JSON (except backup downloads) and is sent with
`Cache-Control: no-store`. Errors use one envelope:

    {"error": {"code": "not_found", "message": "Account not found.", "fields": {}}}
"""

from dataclasses import dataclass
import json
import logging
import math
import re

from django.conf import settings
from django.core.exceptions import RequestDataTooBig
from django.http import FileResponse, HttpResponseBase, JsonResponse, UnreadablePostError
from django.http.multipartparser import MultiPartParserError
from django.urls import path
from django.utils import timezone
from django.views.decorators.csrf import csrf_exempt

from . import operations as ops
from . import services
from .api_tokens import TokenError, authenticate
from .backups import BACKUP_DIR, BACKUP_NAME, UPLOAD_DIR, BackupError, call_backup, list_backups, save_upload
from .client_links import ConnectionHostError, client_links, connection_host, npv_link, qr_svg, save_connection_host
from .isp import lookup_isp
from .models import ApiToken, AuditEvent, ClientConnection, PanelAppearance, TelegramBotConfig, VpnAccount
from .password_policy import is_default_password
from .secrets import decrypt_bot_token, decrypt_password, encrypt_bot_token
from .system_metrics import get_system_metrics
from .telegram_api import TelegramAPI, TelegramError


logger = logging.getLogger(__name__)
API_VERSION = "1.0"
READ, ACCOUNTS, FULL = ApiToken.SCOPE_READ, ApiToken.SCOPE_ACCOUNTS, ApiToken.SCOPE_FULL


# ---------------------------------------------------------------- plumbing

@dataclass
class Context:
    request: object
    token: ApiToken
    body: dict

    @property
    def actor(self):
        return self.token.created_by

    def audit(self, username, action, succeeded):
        AuditEvent.objects.create(actor=self.actor, api_token=self.token, username=username[:32],
                                  action=action[:20], succeeded=succeeded)

    def query(self, name, default=None):
        return self.request.GET.get(name, default)


@dataclass
class Route:
    pattern: str
    method: str
    handler: object
    scope: str
    summary: str
    tag: str


ROUTES = []


def route(pattern, method, scope, summary, tag):
    def register(handler):
        ROUTES.append(Route(pattern, method, handler, scope, summary, tag))
        return handler
    return register


def error_response(status, code, message, fields=None, headers=None):
    response = JsonResponse({"error": {"code": code, "message": message, "fields": fields or {}}}, status=status)
    for name, value in (headers or {}).items():
        response[name] = value
    return response


def finish(response):
    response["Cache-Control"] = "no-store, private"
    response["X-Content-Type-Options"] = "nosniff"
    return response


def parse_body(request):
    if request.method not in ("POST", "PUT", "PATCH", "DELETE"):
        return {}
    content_type = request.META.get("CONTENT_TYPE", "").split(";")[0].strip().lower()
    if content_type == "multipart/form-data":
        return {key: request.POST.get(key) for key in request.POST}
    raw = request.body
    if not raw.strip():
        return {}
    if content_type not in ("application/json", ""):
        raise ops.OperationError("Send the request body as application/json.", status=415,
                                 code="unsupported_media_type")
    try:
        body = json.loads(raw)
    except (ValueError, UnicodeDecodeError) as exc:
        raise ops.OperationError("The request body is not valid JSON.", code="invalid_json") from exc
    if not isinstance(body, dict):
        raise ops.OperationError("The request body must be a JSON object.", code="invalid_json")
    return body


def make_view(pattern, routes):
    by_method = {item.method: item for item in routes}
    allowed = ", ".join(sorted(by_method))

    @csrf_exempt
    def view(request, **kwargs):
        try:
            token = authenticate(request)
        except TokenError as exc:
            headers = {"WWW-Authenticate": 'Bearer realm="sshvpn-panel"'} if exc.status == 401 else {}
            return finish(error_response(exc.status, "unauthorized" if exc.status == 401 else "forbidden",
                                         str(exc), headers=headers))
        item = by_method.get(request.method)
        if item is None:
            return finish(error_response(405, "method_not_allowed",
                                         f"Use one of: {allowed}.", headers={"Allow": allowed}))
        if not token.allows(item.scope):
            return finish(error_response(
                403, "insufficient_scope",
                f"This token has '{token.scope}' access; this endpoint needs '{item.scope}'."))
        try:
            context = Context(request, token, parse_body(request))
            result = item.handler(context, **kwargs)
        except ops.OperationError as exc:
            return finish(error_response(exc.status, exc.code, exc.message, exc.fields))
        except RequestDataTooBig:
            return finish(error_response(413, "payload_too_large",
                                         "The request body is too large. Upload backups as multipart/form-data."))
        except (MultiPartParserError, UnreadablePostError):
            return finish(error_response(400, "invalid_request", "The request body could not be read."))
        except Exception:  # Never leak internals; the traceback goes to the panel log.
            logger.exception("Unhandled REST API error on %s %s", request.method, request.path)
            return finish(error_response(500, "server_error", "The server could not complete this request."))
        if isinstance(result, HttpResponseBase):  # Includes streaming FileResponse.
            return finish(result)
        status = 200
        if isinstance(result, tuple):
            result, status = result
        return finish(JsonResponse(result, status=status, safe=False))

    return view


@csrf_exempt
def not_found(request, rest=""):
    return finish(error_response(404, "not_found", "This API endpoint does not exist. See GET /api/v1/."))


def urlpatterns_for_routes():
    grouped = {}
    for item in ROUTES:
        grouped.setdefault(item.pattern, []).append(item)
    patterns = []
    for pattern, items in grouped.items():
        view = make_view(pattern, items)
        patterns.append(path(pattern, view))
        if pattern:
            # Accept a trailing slash too: many clients join paths onto the base URL that way.
            patterns.append(path(pattern + "/", view))
    patterns.append(path("<path:rest>", not_found))
    return patterns


def require_fields(body, *names):
    for name in names:
        if name not in body:
            raise ops.OperationError(f"{name} is required.", fields={name: "required"})


def only_fields(body, *names):
    unknown = sorted(set(body) - set(names))
    if unknown:
        raise ops.OperationError("Unknown fields: " + ", ".join(unknown),
                                 fields={name: "unknown" for name in unknown})


def query_bool(context, name):
    value = (context.query(name, "") or "").lower()
    if value in ("", "0", "false", "no"):
        return False
    if value in ("1", "true", "yes"):
        return True
    raise ops.OperationError(f"{name} must be true or false.", fields={name: "invalid"})


def query_int(context, name, default, minimum, maximum):
    raw = context.query(name)
    if raw is None or raw == "":
        return default
    if not raw.isdecimal() or not minimum <= int(raw) <= maximum:
        raise ops.OperationError(f"{name} must be an integer from {minimum} to {maximum}.", fields={name: "invalid"})
    return int(raw)


def iso(value):
    return value.isoformat() if value is not None else None


def connection_info():
    return {"host": connection_host(), "ssh_port": services.get_ssh_port(),
            "udpgw_port": settings.VPN_UDPGW_PORT}


def account_npv_link(username, password, connection):
    return npv_link(username, password, connection["host"], connection["ssh_port"], connection["udpgw_port"])


def account_app_links(username, password, connection):
    """{"npv_link": ..., "rocket_link": ...} for responses that include the password."""
    links = client_links(username, password, connection["host"], connection["ssh_port"], connection["udpgw_port"])
    return {"npv_link": links["npv_tunnel"], "rocket_link": links["rocket_tunnel"]}


def serialize_account(account, usage, now, *, include_password=False, position=None, connection=None):
    """`connection` (from connection_info) adds npv_link when the password is included."""
    entry = usage.get(account.username) if usage is not None else None
    if usage is not None and entry is None:
        entry = {"upload_bytes": 0, "download_bytes": 0, "total_bytes": 0, "connections": 0, "ips": []}
    data = {
        "id": account.pk,
        "username": account.username,
        "enabled": account.enabled,
        "status": ops.account_status(account, usage, now),
        "online": bool(entry and entry["connections"] > 0) if entry is not None else None,
        "created_at": iso(account.created_at),
        "expires_at": iso(account.expires_at),
        "days_remaining": (max(0, math.ceil((account.expires_at - now).total_seconds() / 86400))
                           if account.expires_at is not None else None),
        "start_on_first_connection": account.valid_days is not None,
        "valid_days": account.valid_days,
        "activated_at": iso(account.activated_at),
        "max_connections": account.max_connections or 0,
        "traffic_limit_bytes": account.traffic_limit_bytes,
        "usage": entry,
        "referral_code": account.referral_code,
        "referral_note": account.referral_note,
        "referred_by": account.referred_by.username if account.referred_by_id else None,
    }
    if position is not None:
        data["position"] = position
    if include_password:
        data["password"] = decrypt_password(account.password_ciphertext)
        if connection is not None:
            data.update(account_app_links(account.username, data["password"], connection))
    return data


def wants_password(context):
    include = {item.strip() for item in (context.query("include", "") or "").split(",") if item.strip()}
    unknown = include - {"password"}
    if unknown:
        raise ops.OperationError("include accepts only: password.", fields={"include": "invalid"})
    if "password" in include and not context.token.allows(ACCOUNTS):
        raise ops.OperationError("Revealing passwords needs a token with 'accounts' or 'full' access.",
                                 status=403, code="insufficient_scope")
    return "password" in include


def account_detail(context, account, *, include_password=False, connection=None):
    usage = ops.usage_snapshot()
    return serialize_account(account, usage, timezone.now(), include_password=include_password,
                             connection=connection)


def run_account_action(context, username, action, operation):
    """Run an account operation with auditing; returns the operation's result."""
    account = ops.get_account(username)
    try:
        result = operation(account)
    except ops.OperationError as exc:
        # A malformed request changes nothing; audit refusals (409) and server failures.
        if exc.status not in (400, 404):
            context.audit(account.username, action, False)
        raise
    context.audit(account.username, action, True)
    return result


# ---------------------------------------------------------------- general

@route("", "GET", READ, "API information, the calling token and the endpoint list.", "General")
def api_index(context):
    token = context.token
    return {
        "api_version": API_VERSION,
        "server_time": iso(timezone.now()),
        "token": {"id": token.pk, "name": token.name, "scope": token.scope, "prefix": token.prefix,
                  "expires_at": iso(token.expires_at)},
        "endpoints": [{"method": item.method, "path": "/api/v1/" + openapi_path(item.pattern),
                       "scope": item.scope, "summary": item.summary} for item in ROUTES],
    }


@route("openapi.json", "GET", READ, "OpenAPI 3.0 description of this API.", "General")
def api_openapi(context):
    return openapi_document(context.request)


@route("server", "GET", READ, "Connection details, resource usage, account summary and panel version.", "Server")
def server_info(context):
    ops.sync_activation()
    accounts = list(VpnAccount.objects.all())
    usage = ops.usage_snapshot()
    now = timezone.now()
    statuses = [ops.account_status(account, usage, now) for account in accounts]
    version_file = settings.BASE_DIR / ".installed-commit"
    try:
        version = version_file.read_text(encoding="utf-8").strip()[:40] or None
    except OSError:
        version = None
    return {
        "connection": connection_info(),
        "panel": {"version": version, "tls": settings.TLS_ENABLED, "web_path": settings.WEB_PATH or "/",
                  "language": (PanelAppearance.objects.filter(pk=1).values_list("language", flat=True).first() or "fa")},
        "metrics": get_system_metrics(),
        "accounts": {
            "total": len(accounts),
            "online": (sum(usage.get(account.username, {}).get("connections", 0) > 0 for account in accounts)
                       if usage is not None else None),
            "active": statuses.count("active") + statuses.count("pending_activation"),
            "inactive": sum(status in ("disabled", "expired", "traffic_exhausted") for status in statuses),
            "by_status": {status: statuses.count(status) for status in
                          ("active", "pending_activation", "disabled", "expired", "traffic_exhausted")},
        },
        "usage_available": usage is not None,
    }


# ---------------------------------------------------------------- accounts

LIST_STATUSES = {"active", "pending_activation", "disabled", "expired", "traffic_exhausted",
                 "inactive", "online", "offline"}


@route("accounts", "GET", READ,
       "List accounts in dashboard order. Query: search, status, limit (1–1000, default 100), offset, "
       "include=password.", "Accounts")
def list_accounts(context):
    include_password = wants_password(context)
    status = context.query("status", "") or ""
    if status and status not in LIST_STATUSES:
        raise ops.OperationError("status must be one of: " + ", ".join(sorted(LIST_STATUSES)) + ".",
                                 fields={"status": "invalid"})
    limit = query_int(context, "limit", 100, 1, 1000)
    offset = query_int(context, "offset", 0, 0, 10 ** 9)
    search = (context.query("search", "") or "").strip()[:200].casefold()
    ops.sync_activation()
    accounts = list(ops.ordered_accounts(VpnAccount.objects.select_related("referred_by")))
    usage = ops.usage_snapshot()
    now = timezone.now()
    connection = connection_info()
    if status in ("online", "offline") and usage is None:
        raise ops.OperationError("Live connection data is unavailable right now.", status=503,
                                 code="usage_unavailable")
    items = []
    for position, account in enumerate(accounts, start=1):
        if search and not any(search in value.casefold() for value in (
                account.username, account.referral_code, account.referral_note,
                account.referred_by.username if account.referred_by_id else "")):
            continue
        data = serialize_account(account, usage, now, include_password=include_password, position=position,
                                 connection=connection)
        if status == "inactive" and data["status"] not in ("disabled", "expired", "traffic_exhausted"):
            continue
        if status == "online" and not data["online"]:
            continue
        if status == "offline" and data["online"]:
            continue
        if status not in ("", "inactive", "online", "offline") and data["status"] != status:
            continue
        items.append(data)
    return {"total": len(items), "limit": limit, "offset": offset, "items": items[offset:offset + limit],
            "connection": connection, "usage_available": usage is not None}


@route("accounts", "POST", ACCOUNTS,
       "Create an account. Body: username, password, valid_days; optional max_connections (0 = unlimited), "
       "traffic_limit_gb or traffic_limit_bytes, referral_note, referral_code, start_on_first_connection.",
       "Accounts")
def create_account(context):
    username = context.body.get("username") if isinstance(context.body.get("username"), str) else "?"
    try:
        account = ops.create_account(context.actor, context.body)
    except ops.OperationError as exc:
        # Validation errors change nothing; audit only attempts that reached the server.
        if exc.status >= 500:
            context.audit(username, "create", False)
        raise
    context.audit(account.username, "create", True)
    connection = connection_info()
    data = account_detail(context, account, include_password=True, connection=connection)
    data["connection"] = connection
    return data, 201


@route("bulk/accounts", "POST", ACCOUNTS,
       "Create up to 100 accounts named prefix + random number. Body: count, prefix, valid_days; optional "
       "start_number, password (fixed) or password_mode (digits|mixed) and password_length, max_connections, "
       "traffic_limit_gb/bytes, referral_note, start_on_first_connection. Stops at the first failure.",
       "Accounts")
def bulk_create(context):
    result = ops.bulk_create(context.actor, context.body,
                             on_result=lambda name, ok: context.audit(name, "create", ok))
    now = timezone.now()
    connection = connection_info()
    created = []
    for account, password in result.created:
        data = serialize_account(account, None, now)
        data["password"] = password
        data.update(account_app_links(account.username, password, connection))
        created.append(data)
    body = {"requested": context.body["count"], "created_count": len(created), "created": created,
            "failure": None if result.failure is None else {"username": result.failed_username,
                                                             "message": result.failure},
            "connection": connection}
    return body, (201 if result.failure is None else 207)


BULK_ACTIONS = {"enable", "disable", "extend", "reset-traffic", "delete"}
# Each item is a separate root-helper call; keep a batch well inside the proxy timeout.
MAX_BULK_ACTION = 100


@route("bulk/actions", "POST", ACCOUNTS,
       "Apply enable, disable, extend, reset-traffic or delete to many accounts. Body: action, usernames "
       "(1–100), days (for extend). Returns a result per username.", "Accounts")
def bulk_action(context):
    body = context.body
    only_fields(body, "action", "usernames", "days")
    require_fields(body, "action", "usernames")
    action = body["action"]
    if action not in BULK_ACTIONS:
        raise ops.OperationError("action must be one of: " + ", ".join(sorted(BULK_ACTIONS)) + ".",
                                 fields={"action": "invalid"})
    names = body["usernames"]
    if (not isinstance(names, list) or not 1 <= len(names) <= MAX_BULK_ACTION
            or any(not isinstance(name, str) for name in names)):
        raise ops.OperationError("usernames must be a list of 1–100 usernames.", fields={"usernames": "invalid"})
    names = list(dict.fromkeys(names))
    days = None
    if action == "extend":
        require_fields(body, "days")
        days = ops.validate_int(body["days"], "days", 1, ops.MAX_DAYS)
    elif "days" in body:
        raise ops.OperationError("days is only used with extend.", fields={"days": "unexpected"})
    audit_action = "usage-reset" if action == "reset-traffic" else action
    results = []
    for name in names:
        try:
            account = ops.get_account(name)
        except ops.OperationError as exc:
            results.append({"username": name, "result": "error", "code": exc.code, "message": exc.message})
            continue
        try:
            if action in ("enable", "disable"):
                changed = ops.set_enabled(account, action == "enable")
                if not changed:
                    results.append({"username": name, "result": "unchanged"})
                    continue
            elif action == "extend":
                ops.extend_account(account, days)
            elif action == "reset-traffic":
                ops.reset_traffic(account)
            else:
                ops.delete_account(account)
        except ops.OperationError as exc:
            context.audit(name, audit_action, False)
            results.append({"username": name, "result": "error", "code": exc.code, "message": exc.message})
            continue
        context.audit(name, audit_action, True)
        results.append({"username": name, "result": "ok"})
    counts = {kind: sum(item["result"] == kind for item in results) for kind in ("ok", "unchanged", "error")}
    return {"action": action, "counts": counts, "results": results}


@route("accounts/<str:username>", "GET", READ, "One account with live usage. Query: include=password.",
       "Accounts")
def get_account(context, username):
    include_password = wants_password(context)
    ops.sync_activation()
    account = ops.get_account(username)
    connection = connection_info()
    data = account_detail(context, account, include_password=include_password, connection=connection)
    data["connection"] = connection
    return data


@route("accounts/<str:username>", "PATCH", ACCOUNTS,
       "Change an account. Body (all optional): password, valid_days (counted from now; for a pending "
       "first-connection account, its validity), max_connections, traffic_limit_gb/bytes (0 or null = "
       "unlimited), referral_code, referral_note.", "Accounts")
def update_account(context, username):
    changed = run_account_action(context, username, "update",
                                 lambda account: ops.update_account(account, context.body))
    data = account_detail(context, ops.get_account(username))
    data["changed"] = changed
    return data


@route("accounts/<str:username>", "DELETE", ACCOUNTS,
       "Delete an account and its Linux login; active tunnels are closed.", "Accounts")
def delete_account(context, username):
    run_account_action(context, username, "delete", ops.delete_account)
    return {"deleted": username}


@route("accounts/<str:username>/enable", "POST", ACCOUNTS, "Enable an account (not allowed while expired).",
       "Accounts")
def enable_account(context, username):
    changed = run_account_action(context, username, "enable", lambda account: ops.set_enabled(account, True))
    data = account_detail(context, ops.get_account(username))
    data["changed"] = changed
    return data


@route("accounts/<str:username>/disable", "POST", ACCOUNTS, "Disable an account and close its tunnels.",
       "Accounts")
def disable_account(context, username):
    changed = run_account_action(context, username, "disable", lambda account: ops.set_enabled(account, False))
    data = account_detail(context, ops.get_account(username))
    data["changed"] = changed
    return data


@route("accounts/<str:username>/extend", "POST", ACCOUNTS,
       "Add days (1–36500) to the expiry, or to the validity of a pending first-connection account. "
       "An expired account counts from now. Body: days.", "Accounts")
def extend_account(context, username):
    only_fields(context.body, "days")
    require_fields(context.body, "days")
    run_account_action(context, username, "extend", lambda account: ops.extend_account(account, context.body["days"]))
    return account_detail(context, ops.get_account(username))


@route("accounts/<str:username>/reset-traffic", "POST", ACCOUNTS,
       "Start a new traffic period at zero without disconnecting the account.", "Accounts")
def reset_traffic(context, username):
    run_account_action(context, username, "usage-reset", ops.reset_traffic)
    return account_detail(context, ops.get_account(username))


@route("accounts/<str:username>/password", "GET", ACCOUNTS,
       "Reveal the stored VPN password (null for passwords set before encrypted storage).", "Accounts")
def reveal_password(context, username):
    account = ops.get_account(username)
    return {"username": account.username, "password": decrypt_password(account.password_ciphertext)}


@route("accounts/<str:username>/npv", "GET", ACCOUNTS,
       "NPV Tunnel import link (npvt-ssh://) for the account. Query: qr=svg to also get an inline SVG QR code.",
       "Accounts")
def npv_account_link(context, username):
    account = ops.get_account(username)
    want_qr = context.query("qr", "")
    if want_qr not in ("", "svg"):
        raise ops.OperationError("qr must be svg.", fields={"qr": "invalid"})
    password = decrypt_password(account.password_ciphertext)
    if not password:
        raise ops.OperationError("The password is unavailable; set a new password first.", status=409,
                                 code="password_unavailable")
    connection = connection_info()
    link = account_npv_link(account.username, password, connection)
    body = {"username": account.username, "npv_link": link, "connection": connection}
    if want_qr:
        try:
            body["qr_svg"] = qr_svg(link)
        except ImportError as exc:
            raise ops.OperationError("QR codes need the segno package on the server.", status=503,
                                     code="qr_unavailable") from exc
    return body


@route("accounts/<str:username>/links", "GET", ACCOUNTS,
       "Import links for every supported client app (npv_tunnel, rocket_tunnel). Query: qr=svg to add an "
       "inline SVG QR code to each.", "Accounts")
def account_links(context, username):
    account = ops.get_account(username)
    want_qr = context.query("qr", "")
    if want_qr not in ("", "svg"):
        raise ops.OperationError("qr must be svg.", fields={"qr": "invalid"})
    password = decrypt_password(account.password_ciphertext)
    if not password:
        raise ops.OperationError("The password is unavailable; set a new password first.", status=409,
                                 code="password_unavailable")
    connection = connection_info()
    apps = {}
    for app, link in client_links(account.username, password, connection["host"], connection["ssh_port"],
                                  connection["udpgw_port"]).items():
        apps[app] = {"link": link}
        if want_qr:
            try:
                apps[app]["qr_svg"] = qr_svg(link)
            except ImportError as exc:
                raise ops.OperationError("QR codes need the segno package on the server.", status=503,
                                         code="qr_unavailable") from exc
    return {"username": account.username, "apps": apps, "connection": connection}


@route("accounts/<str:username>/password", "PUT", ACCOUNTS,
       "Set a new VPN password; active tunnels are closed. Body: password.", "Accounts")
def change_password(context, username):
    only_fields(context.body, "password")
    require_fields(context.body, "password")
    run_account_action(context, username, "password",
                       lambda account: ops.set_password(account, context.body["password"]))
    return {"username": username, "password_changed": True}


@route("accounts/<str:username>/connections", "GET", READ,
       "Live SSH connections and their source IPs. Query: isp=true to look up each IP's provider "
       "(uses ipwho.is).", "Accounts")
def account_connections(context, username):
    account = ops.get_account(username)
    with_isp = query_bool(context, "isp")
    usage = ops.usage_snapshot()
    if usage is None:
        raise ops.OperationError("Live connection data is unavailable right now.", status=503,
                                 code="usage_unavailable")
    entry = usage.get(account.username, {"connections": 0, "ips": []})
    connections = [{"ip": ip, **({"isp": lookup_isp(ip) if ip else None} if with_isp else {})}
                   for ip in entry["ips"]]
    return {"username": account.username, "online": entry["connections"] > 0,
            "count": entry["connections"], "connections": connections}


@route("accounts/<str:username>/move", "POST", ACCOUNTS,
       "Change the account's position in the dashboard list. Body: move (top|up|down|bottom) or "
       "position (1-based).", "Accounts")
def move_account(context, username):
    only_fields(context.body, "move", "position")
    position = run_account_action(context, username, "reorder", lambda account: ops.move_account(
        account, move=context.body.get("move"), position=context.body.get("position")))
    return {"username": username, "position": position}


# ---------------------------------------------------------------- audit log

@route("audit", "GET", READ,
       "Audit events, newest first. Query: limit (1–500, default 50), offset, username, action, "
       "source (panel|telegram|api).", "Audit")
def audit_log(context):
    limit = query_int(context, "limit", 50, 1, 500)
    offset = query_int(context, "offset", 0, 0, 10 ** 9)
    events = AuditEvent.objects.select_related("actor", "api_token")
    username = context.query("username")
    if username:
        events = events.filter(username=username[:32])
    action = context.query("action")
    if action:
        events = events.filter(action=action[:20])
    source = context.query("source")
    if source == "api":
        events = events.filter(api_token__isnull=False)
    elif source == "telegram":
        events = events.filter(telegram_user_id__isnull=False)
    elif source == "panel":
        events = events.filter(api_token__isnull=True, telegram_user_id__isnull=True)
    elif source:
        raise ops.OperationError("source must be panel, telegram or api.", fields={"source": "invalid"})
    total = events.count()
    items = [{
        "id": event.pk, "created_at": iso(event.created_at), "username": event.username,
        "action": event.action, "succeeded": event.succeeded,
        "actor": event.actor.get_username() if event.actor_id else None,
        "source": "api" if event.api_token_id else ("telegram" if event.telegram_user_id else "panel"),
        "telegram_user_id": event.telegram_user_id,
        "api_token": {"id": event.api_token.pk, "name": event.api_token.name} if event.api_token_id else None,
    } for event in events[offset:offset + limit]]
    return {"total": total, "limit": limit, "offset": offset, "items": items}


# ---------------------------------------------------------------- backups

def backup_call(action, **fields):
    try:
        return call_backup(action, **fields)
    except BackupError as exc:
        raise ops.OperationError(str(exc), status=502, code="backup_failed") from exc


def checked_backup_name(name):
    if not BACKUP_NAME.fullmatch(name):
        raise ops.OperationError("Backup not found.", status=404, code="not_found")
    return name


@route("backups", "GET", FULL, "Saved backups, newest first, and the automatic backup schedule.", "Backups")
def backups_list(context):
    try:
        items = list_backups()
    except OSError as exc:
        raise ops.OperationError("Backups could not be listed.", status=502, code="backup_failed") from exc
    return {"items": [{"name": item["name"], "size_bytes": item["size"], "automatic": item["automatic"],
                       "created_at": iso(item["created"])} for item in items],
            "schedule": backup_call("schedule-status")}


@route("backups", "POST", FULL, "Create a complete backup now (it contains every password and the panel "
       "secret).", "Backups")
def backups_create(context):
    result = backup_call("create")
    context.audit("server", "backup", True)
    return {"name": result["name"]}, 201


@route("backups/schedule", "GET", FULL, "The daily automatic backup schedule (Asia/Tehran time).", "Backups")
def backups_schedule(context):
    return backup_call("schedule-status")


@route("backups/schedule", "PUT", FULL, "Change the automatic backup schedule. Body: enabled (bool), "
       "time (HH:MM, Asia/Tehran).", "Backups")
def backups_schedule_set(context):
    only_fields(context.body, "enabled", "time")
    require_fields(context.body, "enabled", "time")
    if type(context.body["enabled"]) is not bool or not isinstance(context.body["time"], str):
        raise ops.OperationError("enabled must be a boolean and time a string (HH:MM).")
    return backup_call("schedule-set", enabled=context.body["enabled"], time=context.body["time"])


@route("backups/restore", "POST", FULL,
       "Restore a full backup or import a users-only archive. Send multipart/form-data with file and "
       "confirm=yes, or JSON {\"name\": saved backup, \"confirm\": true}. A full restore replaces the "
       "database, administrators and API tokens, and restarts the panel.", "Backups")
def backups_restore(context):
    upload = context.request.FILES.get("file")
    name = context.body.get("name")
    confirm = context.body.get("confirm")
    if confirm not in (True, "yes", "true"):
        raise ops.OperationError("Set confirm to true (or yes) to replace the current panel data.",
                                 fields={"confirm": "required"})
    if bool(upload) == bool(name):
        raise ops.OperationError("Send either a file upload or the name of a saved backup.")
    uploaded = None
    try:
        if upload:
            try:
                uploaded = save_upload(upload)
            except (BackupError, OSError) as exc:
                raise ops.OperationError(str(exc), status=400, code="invalid_upload") from exc
            result = backup_call("restore", name=uploaded, actor_id=context.actor.pk)
        else:
            if not isinstance(name, str):
                raise ops.OperationError("name must be a string.", fields={"name": "invalid"})
            result = backup_call("restore", name=checked_backup_name(name), actor_id=context.actor.pk)
    except ops.OperationError:
        try:
            context.audit("server", "restore", False)
        except Exception:  # The database may be mid-restore.
            pass
        raise
    finally:
        if uploaded:
            (UPLOAD_DIR / uploaded).unlink(missing_ok=True)
    if result.get("type") == "users":
        context.audit("server", "import", True)
        return {"type": "users", "imported_accounts": result["accounts"],
                "recovery_backup": result.get("recovery_backup")}
    return {"type": "full", "restored_accounts": result["accounts"],
            "note": "The panel restarts in a few seconds. API tokens now come from the restored backup."}


@route("backups/<str:name>", "GET", FULL, "Download a saved backup (application/gzip).", "Backups")
def backups_download(context, name):
    path_ = BACKUP_DIR / checked_backup_name(name)
    if not path_.is_file() or path_.is_symlink():
        raise ops.OperationError("Backup not found.", status=404, code="not_found")
    try:
        handle = path_.open("rb")
    except OSError as exc:
        raise ops.OperationError("Backup not found.", status=404, code="not_found") from exc
    context.audit("server", "backup-download", True)
    return FileResponse(handle, as_attachment=True, filename=name, content_type="application/gzip")


@route("backups/<str:name>", "DELETE", FULL, "Remove a saved backup.", "Backups")
def backups_remove(context, name):
    backup_call("remove", name=checked_backup_name(name))
    context.audit("server", "backup-remove", True)
    return {"removed": name}


# ---------------------------------------------------------------- settings

def helper_json(action, **kwargs):
    try:
        return json.loads(services.call_helper(action, **kwargs) or "null")
    except services.ProvisionError as exc:
        raise ops.OperationError(str(exc), status=502, code="server_operation_failed") from exc
    except ValueError as exc:
        raise ops.OperationError("The server helper returned an invalid response.", status=502,
                                 code="server_operation_failed") from exc


@route("settings/ssh", "GET", READ, "SSH port used by administrators and VPN accounts, any pending port "
       "change, and the UDPGW port.", "Settings")
def ssh_settings(context):
    return {"port": services.get_ssh_port(), "pending_change": helper_json("port-status"),
            "udpgw_port": settings.VPN_UDPGW_PORT}


def ssh_step(context, action, **kwargs):
    try:
        result = helper_json(action, **kwargs)
    except ops.OperationError:
        context.audit("server", action, False)
        raise
    context.audit("server", action, True)
    return result


@route("settings/ssh/stage", "POST", FULL,
       "Open a new SSH port next to the current one. Test it from outside, then finalize. Body: port.",
       "Settings")
def ssh_stage(context):
    only_fields(context.body, "port")
    require_fields(context.body, "port")
    port = ops.validate_int(context.body["port"], "port", 1, 65535)
    ssh_step(context, "port-stage", port=port)
    return {"pending_change": helper_json("port-status"),
            "message": f"Port {port} is listening. Open a new SSH connection on it before finalizing."}


@route("settings/ssh/finalize", "POST", FULL, "Close the old SSH port after the new one was tested.",
       "Settings")
def ssh_finalize(context):
    result = ssh_step(context, "port-finalize")
    return {"port": result.get("new") if isinstance(result, dict) else None}


@route("settings/ssh/cancel", "POST", FULL, "Cancel a pending SSH port change and keep the original port.",
       "Settings")
def ssh_cancel(context):
    ssh_step(context, "port-cancel")
    return {"port": services.get_ssh_port(), "pending_change": None}


@route("settings/web", "GET", READ, "Current panel address (path, port, TLS) and any change being applied.",
       "Settings")
def web_settings(context):
    port = settings.HTTPS_PORT if settings.TLS_ENABLED else settings.HTTP_PORT
    scheme = "https" if settings.TLS_ENABLED else "http"
    suffix = "" if port == ("443" if settings.TLS_ENABLED else "80") else f":{port}"
    return {"path": settings.WEB_PATH or "/", "port": int(port), "tls": settings.TLS_ENABLED,
            "url": f"{scheme}://{settings.ALLOWED_HOSTS[0]}{suffix}{settings.WEB_PATH}/",
            "pending_change": helper_json("web-status")}


@route("settings/web", "PUT", FULL,
       "Change the panel's private path and port. This also changes the API base URL; the change applies "
       "a few seconds after the response. Body: path, port.", "Settings")
def web_settings_set(context):
    only_fields(context.body, "path", "port")
    require_fields(context.body, "path", "port")
    if not isinstance(context.body["path"], str):
        raise ops.OperationError("path must be a string such as /my-panel or /.", fields={"path": "invalid"})
    port = ops.validate_int(context.body["port"], "port", 1, 65535)
    try:
        result = helper_json("web-stage", web_path=context.body["path"], web_port=port)
    except ops.OperationError as exc:
        context.audit("server", "web-stage", False)
        if exc.status == 502 and exc.code == "server_operation_failed":
            exc.status, exc.code = 400, "invalid_request"
        raise
    context.audit("server", "web-stage", True)
    new_url = result.get("url") if isinstance(result, dict) else None
    return {"new_url": new_url, "new_api_base": (new_url.rstrip("/") + "/api/v1/") if new_url else None}


def connection_address_state():
    configured = ClientConnection.objects.filter(pk=1).values_list("host", flat=True).first() or ""
    return {"host": connection_host(), "configured": configured or None, "panel_host": settings.ALLOWED_HOSTS[0]}


@route("settings/connection", "GET", READ,
       "Address VPN clients connect to (used in connection details and NPV Tunnel links).", "Settings")
def connection_get(context):
    return connection_address_state()


@route("settings/connection", "PUT", FULL,
       "Set the address VPN clients connect to. Body: host (domain or IP; empty or null to use the panel "
       "address).", "Settings")
def connection_set(context):
    only_fields(context.body, "host")
    require_fields(context.body, "host")
    host = context.body["host"]
    if host is not None and not isinstance(host, str):
        raise ops.OperationError("host must be a string or null.", fields={"host": "invalid"})
    try:
        save_connection_host(host or "")
    except ConnectionHostError as exc:
        raise ops.OperationError(str(exc), fields={"host": "invalid"}) from exc
    context.audit("server", "connection-host", True)
    return connection_address_state()


@route("settings/language", "GET", READ, "Panel interface language.", "Settings")
def language_get(context):
    return {"language": PanelAppearance.objects.filter(pk=1).values_list("language", flat=True).first() or "fa"}


@route("settings/language", "PUT", FULL, "Set the panel interface language. Body: language (fa|en).",
       "Settings")
def language_set(context):
    only_fields(context.body, "language")
    language = context.body.get("language")
    if language not in ("fa", "en"):
        raise ops.OperationError("language must be fa or en.", fields={"language": "invalid"})
    PanelAppearance.objects.update_or_create(pk=1, defaults={"language": language})
    return {"language": language}


@route("settings/admin-password", "PUT", FULL,
       "Change the password of the administrator who owns this token. Body: current_password, new_password.",
       "Settings")
def admin_password(context):
    only_fields(context.body, "current_password", "new_password")
    require_fields(context.body, "current_password", "new_password")
    current, new = context.body["current_password"], context.body["new_password"]
    if not isinstance(current, str) or not isinstance(new, str) or not new or len(new) > 4096:
        raise ops.OperationError("Send current_password and a nonempty new_password as strings.")
    user = context.actor
    if not user.check_password(current):
        context.audit("administrator", "password", False)
        raise ops.OperationError("The current password is incorrect.", status=403, code="wrong_password",
                                 fields={"current_password": "incorrect"})
    if is_default_password(new):
        raise ops.OperationError("Choose a password other than the installer default.",
                                 fields={"new_password": "default_password"})
    user.set_password(new)
    user.save(update_fields=["password"])
    context.audit("administrator", "password", True)
    return {"username": user.get_username(), "password_changed": True}


def telegram_state():
    config = TelegramBotConfig.objects.filter(pk=1).first()
    return {"https_required": True, "https_enabled": settings.TLS_ENABLED,
            "configured": bool(config and config.token_ciphertext),
            "enabled": bool(config and config.enabled),
            "bot_username": (config.bot_username or None) if config else None,
            "allowed_user_ids": list(config.allowed_user_ids) if config else []}


@route("settings/telegram", "GET", FULL, "Telegram bot status (the token is never returned).", "Settings")
def telegram_get(context):
    return telegram_state()


@route("settings/telegram", "PUT", FULL,
       "Configure the Telegram bot (HTTPS only). Body: token (optional; omit to keep), allowed_user_ids "
       "(list of up to 10 IDs), enabled.", "Settings")
def telegram_set(context):
    only_fields(context.body, "token", "allowed_user_ids", "enabled")
    if not settings.TLS_ENABLED:
        raise ops.OperationError("HTTPS is required to configure or use the Telegram bot.", status=409,
                                 code="https_required")
    config = TelegramBotConfig.objects.filter(pk=1).first()
    token = context.body.get("token")
    if token is not None and (not isinstance(token, str)
                              or not re.fullmatch(r"[0-9]{5,15}:[A-Za-z0-9_-]{20,}", token.strip())):
        raise ops.OperationError("The Telegram bot token format is invalid.", fields={"token": "invalid"})
    ids = context.body.get("allowed_user_ids", list(config.allowed_user_ids) if config else [])
    if (not isinstance(ids, list) or len(ids) > 10
            or any(type(item) is not int or not 0 < item < 10 ** 20 for item in ids)):
        raise ops.OperationError("allowed_user_ids must be a list of up to 10 positive integers.",
                                 fields={"allowed_user_ids": "invalid"})
    enabled = context.body.get("enabled", bool(config and config.enabled))
    if type(enabled) is not bool:
        raise ops.OperationError("enabled must be true or false.", fields={"enabled": "invalid"})
    if enabled and not token and not (config and decrypt_bot_token(config.token_ciphertext)):
        raise ops.OperationError("Send a bot token before enabling Telegram.", fields={"token": "required"})
    bot_username = config.bot_username if config else ""
    if token:
        token = token.strip()
        try:
            identity = TelegramAPI(token).call("getMe", timeout=10)
        except TelegramError as exc:
            raise ops.OperationError(str(exc), status=502, code="telegram_failed") from exc
        if not isinstance(identity, dict) or not identity.get("is_bot") or not identity.get("username"):
            raise ops.OperationError("Telegram did not identify this token as a bot.", fields={"token": "invalid"})
        bot_username = identity["username"][:64]
    if config is None:
        config = TelegramBotConfig(pk=1, owner=context.actor)
    config.owner = context.actor
    config.enabled = enabled
    config.allowed_user_ids = list(dict.fromkeys(ids))
    config.bot_username = bot_username
    if token:
        config.token_ciphertext = encrypt_bot_token(token)
        config.last_update_id = 0
    config.save()
    context.audit("server", "telegram", True)
    return telegram_state()


@route("settings/telegram", "DELETE", FULL, "Remove the Telegram bot token and allowed IDs.", "Settings")
def telegram_remove(context):
    config = TelegramBotConfig.objects.filter(pk=1).first()
    if config:
        config.enabled = False
        config.token_ciphertext = ""
        config.bot_username = ""
        config.allowed_user_ids = []
        config.last_update_id = 0
        config.save()
    context.audit("server", "telegram", True)
    return telegram_state()


@route("settings/telegram/test", "POST", FULL, "Send a test message to every allowed Telegram ID.", "Settings")
def telegram_test(context):
    if not settings.TLS_ENABLED:
        raise ops.OperationError("HTTPS is required to configure or use the Telegram bot.", status=409,
                                 code="https_required")
    config = TelegramBotConfig.objects.filter(pk=1).first()
    token = decrypt_bot_token(config.token_ciphertext) if config else None
    if not token or not config.allowed_user_ids:
        raise ops.OperationError("Save a bot token and at least one Telegram user ID first.", status=409,
                                 code="not_configured")
    try:
        api = TelegramAPI(token)
        for user_id in config.allowed_user_ids:
            api.send_message(user_id, "SSH VPN Panel: test message from the API.")
    except TelegramError as exc:
        raise ops.OperationError(f"Telegram test failed: {exc}", status=502, code="telegram_failed") from exc
    return {"sent_to": list(config.allowed_user_ids)}


# ---------------------------------------------------------------- OpenAPI

def openapi_path(pattern):
    return re.sub(r"<(?:\w+:)?(\w+)>", r"{\1}", pattern)


def openapi_document(request):
    base = f"{settings.WEB_PATH}/api/v1"
    paths = {}
    for item in ROUTES:
        key = "/" + openapi_path(item.pattern) if item.pattern else "/"
        parameters = [{"name": name, "in": "path", "required": True, "schema": {"type": "string"}}
                      for name in re.findall(r"<(?:\w+:)?(\w+)>", item.pattern)]
        operation = {
            "summary": item.summary,
            "tags": [item.tag],
            "operationId": item.handler.__name__,
            "x-required-scope": item.scope,
            "responses": {
                "200": {"description": "Success (201 for creation, 207 for a partially completed bulk "
                                       "creation)."},
                "400": {"$ref": "#/components/responses/Error"},
                "401": {"$ref": "#/components/responses/Error"},
                "403": {"$ref": "#/components/responses/Error"},
                "404": {"$ref": "#/components/responses/Error"},
                "409": {"$ref": "#/components/responses/Error"},
                "502": {"$ref": "#/components/responses/Error"},
            },
        }
        if parameters:
            operation["parameters"] = parameters
        if item.method in ("POST", "PUT", "PATCH"):
            operation["requestBody"] = {"required": False,
                                        "content": {"application/json": {"schema": {"type": "object"}}}}
        paths.setdefault(key, {})[item.method.lower()] = operation
    return {
        "openapi": "3.0.3",
        "info": {"title": "SSH VPN Panel API", "version": API_VERSION,
                 "description": "Manage VPN accounts and panel settings. Authenticate with "
                                "`Authorization: Bearer <token>`; create tokens in Settings → API. "
                                "Access levels: read < accounts < full (x-required-scope)."},
        "servers": [{"url": base}],
        "security": [{"bearer": []}],
        "paths": paths,
        "components": {
            "securitySchemes": {"bearer": {"type": "http", "scheme": "bearer"}},
            "responses": {"Error": {"description": "Error envelope", "content": {"application/json": {
                "schema": {"type": "object", "properties": {"error": {"type": "object", "properties": {
                    "code": {"type": "string"}, "message": {"type": "string"},
                    "fields": {"type": "object", "additionalProperties": {"type": "string"}}}}}}}}}},
        },
    }


urlpatterns = urlpatterns_for_routes()
