from datetime import datetime, timedelta, timezone as datetime_timezone
from urllib.parse import urlencode
import json
import math
import re
import secrets
import string

from django.contrib import messages
from django.contrib.auth import update_session_auth_hash
from django.contrib.auth.forms import PasswordChangeForm
from django.contrib.auth.decorators import user_passes_test
from django.conf import settings
from django.db import IntegrityError, transaction
from django.db.models import F
from django.http import FileResponse, Http404, JsonResponse
from django.core.paginator import Paginator
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.views.decorators.http import require_GET, require_POST
from django.views.decorators.cache import never_cache
from django.utils import timezone

from .forms import BulkCreateAccountForm, CreateAccountForm, EditAccountForm, PasswordForm
from .isp import lookup_isp
from .password_policy import SESSION_FLAG as PASSWORD_CHANGE_FLAG, is_default_password
from .backups import BACKUP_DIR, BACKUP_NAME, UPLOAD_DIR, BackupError, call_backup, list_backups, save_upload
from .api_tokens import TokenError, create_token as create_api_token_record
from .client_links import ConnectionHostError, client_links, connection_host, npv_link, qr_svg, rocket_link, save_connection_host
from .models import ApiToken, AuditEvent, ClientConnection, PanelAppearance, TelegramBotConfig, VpnAccount, normalized_referral_code, referral_code_digest
from .services import ProvisionError, call_helper, get_ssh_port
from .secrets import decrypt_password, encrypt_password, encrypt_bot_token, decrypt_bot_token
from .system_metrics import get_system_metrics
from .telegram_api import TelegramAPI, TelegramError


staff_required = user_passes_test(lambda user: user.is_active and user.is_staff, login_url="login")


@staff_required
@require_POST
def set_panel_language(request):
    language = request.POST.get("language")
    if language not in ("fa", "en"):
        return JsonResponse({"error": "Invalid language."}, status=400)
    PanelAppearance.objects.update_or_create(pk=1, defaults={"language": language})
    response = JsonResponse({"language": language})
    response.set_cookie("django_language", language, max_age=365 * 24 * 60 * 60,
                        secure=settings.CSRF_COOKIE_SECURE, samesite="Lax", path="/")
    response["Cache-Control"] = "no-store"
    return response


def format_bytes(value):
    amount = float(value)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if amount < 1024 or unit == "TiB":
            return f"{amount:.0f} {unit}" if unit == "B" else f"{amount:.1f} {unit}"
        amount /= 1024


def get_account_usage():
    try:
        raw = json.loads(call_helper("usage-status"))
        return {username: {
            "connections": item["connections"],
            "ips": item.get("ips", []),
            "upload": format_bytes(item["upload_bytes"]),
            "download": format_bytes(item["download_bytes"]),
            "total": format_bytes(item["upload_bytes"] + item["download_bytes"]),
            "total_bytes": item["upload_bytes"] + item["download_bytes"],
        } for username, item in raw.items()}
    except (ProvisionError, ValueError, TypeError, KeyError, OverflowError, AttributeError):
        return None


def sync_account_activation():
    """The PAM hook owns the first successful connection timestamp."""
    pending = VpnAccount.objects.filter(valid_days__isnull=False, activated_at__isnull=True)
    if not pending.exists():
        return
    try:
        policies = json.loads(call_helper("policy-status"))
    except (ProvisionError, ValueError, TypeError):
        return
    for account in pending:
        policy = policies.get(account.username)
        if not isinstance(policy, dict) or not isinstance(policy.get("activated_at"), int) or not isinstance(policy.get("expires_at"), int):
            continue
        account.activated_at = datetime.fromtimestamp(policy["activated_at"], tz=datetime_timezone.utc)
        account.expires_at = datetime.fromtimestamp(policy["expires_at"], tz=datetime_timezone.utc)
        account.save(update_fields=["activated_at", "expires_at"])


def account_summary(accounts, usage, now):
    inactive = sum(not account.enabled or (account.expires_at is not None and account.expires_at <= now) or
                   (usage is not None and account.traffic_limit_bytes is not None and
                    usage.get(account.username, {}).get("total_bytes", 0) >= account.traffic_limit_bytes)
                   for account in accounts)
    return {
        "total": len(accounts),
        "online": (sum(usage.get(account.username, {}).get("connections", 0) > 0 for account in accounts)
                   if usage is not None else None),
        "inactive": inactive,
    }


@never_cache
@staff_required
def dashboard(request):
    bulk_token = secrets.token_urlsafe(24)
    request.session["bulk_create_token"] = bulk_token
    sync_account_activation()
    accounts = list(VpnAccount.objects.select_related("created_by", "referred_by").order_by(
        F("sort_order").asc(nulls_last=True), "created_at", "pk"))
    usage = get_account_usage()
    now = timezone.now()
    summary = account_summary(accounts, usage, now)
    referrals = {}
    for account in accounts:
        if account.referred_by_id:
            referrals.setdefault(account.referred_by_id, []).append(account)
    for position, account in enumerate(accounts, start=1):
        account.list_position = position
        account.usage = usage.get(account.username) if usage is not None else None
        account.traffic_limit_display = (format_bytes(account.traffic_limit_bytes)
                                         if account.traffic_limit_bytes is not None else None)
        account.traffic_exhausted = (account.traffic_limit_bytes is not None and account.usage is not None and
                                     account.usage.get("total_bytes", 0) >= account.traffic_limit_bytes)
        account.is_online = bool(account.usage and account.usage.get("connections", 0) > 0)
        account.is_inactive = (not account.enabled or
                               (account.expires_at is not None and account.expires_at <= now) or
                               account.traffic_exhausted)
        account.display_password = decrypt_password(account.password_ciphertext)
        account.referral_users = referrals.get(account.pk, [])
        account.days_remaining = (max(0, math.ceil((account.expires_at - now).total_seconds() / 86400))
                                  if account.expires_at is not None else None)
    search_query = request.GET.get("q", "").strip()
    needle = search_query.casefold()
    for account in accounts:
        account.matches_search = not needle or any(needle in value.casefold() for value in (
            account.username,
            account.referral_code,
            account.referral_note,
            account.referred_by.referral_code if account.referred_by else "",
            account.referred_by.username if account.referred_by else "",
        ))
    return render(request, "dashboard.html", {
        "accounts": accounts,
        "search_query": search_query,
        "search_result_count": sum(account.matches_search for account in accounts),
        "account_total": summary["total"],
        "account_online": summary["online"],
        "account_inactive": summary["inactive"],
        "metrics": get_system_metrics(),
        "create_form": CreateAccountForm(),
        "bulk_create_form": BulkCreateAccountForm(),
        "bulk_create_token": bulk_token,
        "vpn_ssh_port": get_ssh_port(),
        "vpn_host": connection_host(),
    })


@staff_required
def audit_log(request):
    events = AuditEvent.objects.select_related("actor", "api_token")
    page = Paginator(events, 25).get_page(request.GET.get("page"))
    return render(request, "audit_log.html", {"page": page})


@staff_required
def system_metrics(request):
    response = JsonResponse(get_system_metrics())
    response["Cache-Control"] = "no-store, private"
    return response


@staff_required
@require_GET
def account_usage(request):
    sync_account_activation()
    usage = get_account_usage()
    accounts = list(VpnAccount.objects.only("username", "enabled", "expires_at", "valid_days", "activated_at", "traffic_limit_bytes"))
    response = JsonResponse({"accounts": usage, "available": usage is not None,
                             "activated": [account.username for account in accounts if account.activated_at is not None],
                             "summary": account_summary(accounts, usage, timezone.now())})
    response["Cache-Control"] = "no-store, private"
    return response


@staff_required
@require_GET
def account_isp(request, pk):
    """Resolve only an IP currently connected to this account."""
    account = get_object_or_404(VpnAccount, pk=pk)
    ip = request.GET.get("ip", "")
    usage = get_account_usage()
    if usage is None:
        return JsonResponse({"error": "Usage unavailable."}, status=503)
    if not ip or ip not in usage.get(account.username, {}).get("ips", []):
        raise Http404
    response = JsonResponse({"ip": ip, "isp": lookup_isp(ip)})
    response["Cache-Control"] = "no-store, private"
    return response


def record(request, username, action, succeeded):
    AuditEvent.objects.create(actor=request.user, username=username, action=action, succeeded=succeeded)


def traffic_bytes(gigabytes):
    return int(gigabytes * 1024 ** 3) if gigabytes is not None else None


def unique_referral_code(code, *, exclude_pk=None):
    try:
        code = normalized_referral_code(code)
    except ValueError as exc:
        raise ProvisionError(str(exc)) from exc
    digest = referral_code_digest(code)
    if digest is not None:
        matches = VpnAccount.objects.filter(referral_code_hash=digest)
        if exclude_pk is not None:
            matches = matches.exclude(pk=exclude_pk)
        if matches.exists():
            raise ProvisionError("This referral code is already in use.")
    return code


def provision_account(actor, username, password, valid_days, max_connections,
                      referral, first_connection, traffic_limit_bytes, own_referral_code="", referral_note=""):
    own_referral_code = unique_referral_code(own_referral_code)
    expires_at = None if first_connection else timezone.now() + timedelta(days=valid_days)
    stored_max_connections = max_connections or None
    options = {"max_connections": max_connections}
    if first_connection:
        options["valid_days"] = valid_days
    else:
        options["expires_at"] = int(expires_at.timestamp())
    if traffic_limit_bytes is not None:
        options["traffic_limit_bytes"] = traffic_limit_bytes
    call_helper("create", username, password, **options)
    try:
        return VpnAccount.objects.create(
            username=username, created_by=actor, expires_at=expires_at,
            valid_days=valid_days if first_connection else None,
            max_connections=stored_max_connections, traffic_limit_bytes=traffic_limit_bytes,
            referral_code=own_referral_code, referred_by=referral, referral_note=referral_note,
            password_ciphertext=encrypt_password(password),
        )
    except Exception as exc:
        try:
            call_helper("delete", username)
        except ProvisionError as cleanup_error:
            raise ProvisionError(f"Could not save {username}; its Linux account needs manual cleanup: {cleanup_error}") from exc
        raise ProvisionError(f"Could not save {username}.") from exc


@staff_required
@require_POST
def create_account(request):
    form = CreateAccountForm(request.POST)
    if not form.is_valid():
        for field_errors in form.errors.values():
            for error in field_errors:
                messages.error(request, error)
        return redirect("dashboard")
    username = form.cleaned_data["username"]
    if VpnAccount.objects.filter(username=username).exists():
        messages.error(request, "This account already exists.")
        return redirect("dashboard")
    try:
        provision_account(
            request.user, username, form.cleaned_data["password"], form.cleaned_data["valid_days"],
            form.cleaned_data["max_connections"], None,
            form.cleaned_data["start_on_first_connection"], traffic_bytes(form.cleaned_data["traffic_gb"]),
            referral_note=form.cleaned_data["referral_note"],
        )
    except ProvisionError as exc:
        record(request, username, "create", False)
        messages.error(request, str(exc))
    else:
        record(request, username, "create", True)
        messages.success(request, f"Created {username}.")
    return redirect("dashboard")


def generated_password(mode, length):
    if mode == "digits":
        return "".join(secrets.choice(string.digits) for _ in range(length))
    letters = string.ascii_letters
    characters = [secrets.choice(letters), secrets.choice(string.digits)]
    characters.extend(secrets.choice(letters + string.digits) for _ in range(length - 2))
    secrets.SystemRandom().shuffle(characters)
    return "".join(characters)


@staff_required
@require_POST
def bulk_create_accounts(request):
    submitted_token = request.POST.get("batch_token", "")
    saved_token = request.session.get("bulk_create_token", "")
    if not saved_token or not secrets.compare_digest(submitted_token, saved_token):
        messages.error(request, "This bulk request has already been processed. Open the form again.")
        return redirect("dashboard")
    request.session.pop("bulk_create_token", None)
    request.session.save()
    form = BulkCreateAccountForm(request.POST)
    if not form.is_valid():
        for field_errors in form.errors.values():
            for error in field_errors:
                messages.error(request, error)
        return redirect("dashboard")
    data = form.cleaned_data
    referral_note = data["referral_note"]
    numbers = secrets.SystemRandom().sample(range(data["start_number"], data["start_number"] + 1_000_000),
                                             data["count"])
    usernames = [f"{data['prefix']}{number}" for number in numbers]
    collisions = set(VpnAccount.objects.filter(username__in=usernames).values_list("username", flat=True))
    if collisions:
        messages.error(request, "These generated names already exist: " + ", ".join(sorted(collisions)))
        return redirect("dashboard")
    created = []
    used_passwords = set()
    failure = None
    for username in usernames:
        password = data["password"]
        if not password:
            for _ in range(100):
                password = generated_password(data["password_mode"], data["password_length"])
                if password not in used_passwords:
                    break
            else:
                failure = "Could not generate enough unique passwords. Increase the password length."
                break
            used_passwords.add(password)
        try:
            account = provision_account(
                request.user, username, password, data["valid_days"], data["max_connections"],
                None, data["start_on_first_connection"], traffic_bytes(data["traffic_gb"]),
                referral_note=referral_note,
            )
        except ProvisionError as exc:
            record(request, username, "create", False)
            failure = f"Stopped at {username}: {exc}"
            break
        record(request, username, "create", True)
        created.append({"username": username, "password": password, "referral_note": account.referral_note,
                        "expires_at": account.expires_at, "valid_days": data["valid_days"],
                        "first_connection": data["start_on_first_connection"]})
    host, ssh_port = connection_host(), get_ssh_port()
    for item in created:
        item["npv_link"] = npv_link(item["username"], item["password"], host, ssh_port, settings.VPN_UDPGW_PORT)
        item["rocket_link"] = rocket_link(item["username"], item["password"], host, ssh_port,
                                          settings.VPN_UDPGW_PORT)
    response = render(request, "bulk_create_result.html", {
        "created": created, "requested": data["count"], "failure": failure,
        "vpn_ssh_port": ssh_port, "panel_host": host,
        "traffic_gb": data["traffic_gb"], "max_connections": data["max_connections"],
    })
    response["Cache-Control"] = "no-store, private"
    return response


@staff_required
@require_POST
def reorder_account(request, pk):
    filters = {}
    query = request.POST.get("q", "").strip()[:200]
    status = request.POST.get("status", "")
    if query:
        filters["q"] = query
    if status in ("online", "inactive"):
        filters["status"] = status
    dashboard_url = reverse("dashboard")
    if filters:
        dashboard_url += "?" + urlencode(filters)

    move = request.POST.get("move", "")
    if move not in ("top", "up", "down", "bottom", "position"):
        messages.error(request, "Choose a valid position.")
        return redirect(dashboard_url)
    raw_position = request.POST.get("position", "").strip() if move == "position" else ""
    if move == "position" and (not raw_position.isdecimal() or len(raw_position) > 19):
        messages.error(request, "Enter a valid list position.")
        return redirect(dashboard_url)

    with transaction.atomic():
        accounts = list(VpnAccount.objects.select_for_update().only(
            "pk", "username", "sort_order", "created_at").order_by("pk"))
        accounts.sort(key=lambda account: (
            account.sort_order is None, account.sort_order or 0, account.created_at, account.pk))
        current_index = next((index for index, account in enumerate(accounts) if account.pk == pk), None)
        if current_index is None:
            raise Http404("Account not found.")
        if move == "position":
            target_index = int(raw_position) - 1
            if not 0 <= target_index < len(accounts):
                messages.error(request, f"Position must be between 1 and {len(accounts)}.")
                return redirect(dashboard_url)
        else:
            target_index = {
                "top": 0,
                "up": max(0, current_index - 1),
                "down": min(len(accounts) - 1, current_index + 1),
                "bottom": len(accounts) - 1,
            }[move]
        account = accounts.pop(current_index)
        accounts.insert(target_index, account)
        if current_index != target_index:
            for position, item in enumerate(accounts, start=1):
                item.sort_order = position
            VpnAccount.objects.bulk_update(accounts, ["sort_order"])

    if current_index != target_index:
        record(request, account.username, "reorder", True)
        messages.success(request, f"Moved {account.username} to position {target_index + 1}.")
    else:
        messages.info(request, f"{account.username} is already at that position.")
    return redirect(dashboard_url)


@staff_required
@require_POST
def edit_account(request, pk):
    sync_account_activation()
    account = get_object_or_404(VpnAccount, pk=pk)
    form = EditAccountForm(request.POST)
    if not form.is_valid():
        for field_errors in form.errors.values():
            for error in field_errors:
                messages.error(request, error)
        return redirect("dashboard")

    days = form.cleaned_data["valid_days"]
    pending = account.valid_days is not None and account.activated_at is None
    expires_at = (timezone.now() + timedelta(days=days) if days is not None and not pending
                  else account.expires_at)
    max_connections = form.cleaned_data["max_connections"]
    if max_connections is None:
        max_connections = account.max_connections
    elif max_connections == 0:
        max_connections = None
    password = form.cleaned_data["password"] or None
    traffic_gb = form.cleaned_data["traffic_gb"]
    traffic_limit_bytes = account.traffic_limit_bytes if traffic_gb is None else traffic_bytes(traffic_gb) or None
    try:
        own_code = unique_referral_code(
            form.cleaned_data["referral_code"] if "referral_code" in request.POST else account.referral_code,
            exclude_pk=account.pk,
        )
    except ProvisionError as exc:
        messages.error(request, str(exc))
        return redirect("dashboard")
    referral_changed = own_code != account.referral_code
    linux_changed = (max_connections != account.max_connections or expires_at != account.expires_at or
                     traffic_limit_bytes != account.traffic_limit_bytes or
                     (days is not None and pending and days != account.valid_days) or password is not None)
    if not linux_changed and not referral_changed:
        messages.info(request, f"No changes to {account.username}.")
        return redirect("dashboard")
    try:
        if linux_changed:
            call_helper(
                "update", account.username, password,
                expires_at=int(expires_at.timestamp()) if days is not None and not pending else None,
                valid_days=days if days is not None and pending else None,
                max_connections=(max_connections if max_connections is not None else 0), enabled=account.enabled,
                traffic_limit_bytes=(traffic_limit_bytes if traffic_limit_bytes is not None else 0)
                                    if traffic_gb is not None else None,
            )
    except ProvisionError as exc:
        record(request, account.username, "update", False)
        messages.error(request, str(exc))
    else:
        account.expires_at = expires_at
        if pending and days is not None:
            account.valid_days = days
        account.max_connections = max_connections
        account.traffic_limit_bytes = traffic_limit_bytes
        account.referral_code = own_code
        fields = ["expires_at", "max_connections", "valid_days", "traffic_limit_bytes"]
        if referral_changed:
            fields.append("referral_code")
        if password is not None:
            account.password_ciphertext = encrypt_password(password)
            fields.append("password_ciphertext")
        try:
            account.save(update_fields=fields)
        except IntegrityError:
            record(request, account.username, "update", False)
            messages.error(request, "This referral code is already in use.")
            return redirect("dashboard")
        record(request, account.username, "update", True)
        messages.success(request, f"Updated {account.username}.")
    return redirect("dashboard")


@staff_required
@require_POST
def extend_account(request, pk):
    sync_account_activation()
    account = get_object_or_404(VpnAccount, pk=pk)
    try:
        days = int(request.POST.get("days", ""))
        if days not in (30, 60, 90):
            raise ValueError("Choose 30, 60, or 90 days.")
        now = timezone.now()
        pending = account.valid_days is not None and account.activated_at is None
        if pending:
            valid_days = account.valid_days + days
            if valid_days > 36500:
                raise ValueError("Validity cannot exceed 36500 days.")
            call_helper("update", account.username, valid_days=valid_days,
                        max_connections=account.max_connections, enabled=account.enabled)
        else:
            expires_at = max(account.expires_at or now, now) + timedelta(days=days)
            call_helper("update", account.username,
                        expires_at=int(expires_at.timestamp()),
                        max_connections=account.max_connections, enabled=account.enabled)
    except (ValueError, ProvisionError) as exc:
        record(request, account.username, "extend", False)
        messages.error(request, str(exc))
    else:
        if pending:
            account.valid_days = valid_days
            account.save(update_fields=["valid_days"])
        else:
            account.expires_at = expires_at
            account.save(update_fields=["expires_at"])
        record(request, account.username, "extend", True)
        messages.success(request, f"Added {days} days to {account.username}.")
    return redirect("dashboard")


@staff_required
@require_POST
def reset_account_traffic(request, pk):
    account = get_object_or_404(VpnAccount, pk=pk)
    try:
        call_helper("usage-reset", account.username)
    except ProvisionError as exc:
        record(request, account.username, "usage-reset", False)
        messages.error(request, str(exc))
    else:
        record(request, account.username, "usage-reset", True)
        messages.success(request, f"Traffic reset for {account.username}.")
    return redirect("dashboard")


def account_action(request, pk, action, enabled=None):
    account = get_object_or_404(VpnAccount, pk=pk)
    try:
        call_helper(action, account.username)
    except ProvisionError as exc:
        record(request, account.username, action, False)
        messages.error(request, str(exc))
    else:
        if enabled is None:
            account.delete()
        else:
            account.enabled = enabled
            account.save(update_fields=["enabled"])
        record(request, account.username, action, True)
        messages.success(request, f"{action.capitalize()}d {account.username}.")
    return redirect("dashboard")


@staff_required
@require_POST
def disable_account(request, pk):
    return account_action(request, pk, "disable", False)


@staff_required
@require_POST
def enable_account(request, pk):
    return account_action(request, pk, "enable", True)


@staff_required
@require_POST
def delete_account(request, pk):
    return account_action(request, pk, "delete")


@staff_required
@require_POST
def bulk_account_action(request):
    requested_action = request.POST.get("action", "")
    action, separator, selected_days = requested_action.partition(":")
    if separator and action != "extend":
        action = ""
    if action not in {"enable", "disable", "extend", "usage-reset", "delete"}:
        messages.error(request, "Choose a valid bulk action.")
        return redirect("dashboard")
    raw_ids = request.POST.getlist("account_ids")
    if not raw_ids or any(not value.isdecimal() for value in raw_ids):
        messages.error(request, "Select at least one valid user.")
        return redirect("dashboard")
    account_ids = list(dict.fromkeys(int(value) for value in raw_ids))
    found = {account.pk: account for account in VpnAccount.objects.filter(pk__in=account_ids)}
    if len(found) != len(account_ids):
        messages.error(request, "The selection includes a user that no longer exists. Refresh the list and try again.")
        return redirect("dashboard")
    days = None
    if action == "extend":
        try:
            days = int(selected_days if separator else request.POST.get("days", ""))
        except ValueError:
            days = None
        if days not in (30, 60, 90):
            messages.error(request, "Choose 30, 60, or 90 days.")
            return redirect("dashboard")
        sync_account_activation()
        found = {account.pk: account for account in VpnAccount.objects.filter(pk__in=account_ids)}
        if len(found) != len(account_ids):
            messages.error(request, "The selection changed while processing. Refresh the list and try again.")
            return redirect("dashboard")

    succeeded = 0
    skipped = 0
    failures = []
    for pk in account_ids:
        account = found[pk]
        try:
            if action in ("enable", "disable"):
                enabled = action == "enable"
                if account.enabled == enabled:
                    skipped += 1
                    continue
                if enabled and account.is_expired:
                    raise ValueError("Extend this expired user before enabling it.")
                call_helper(action, account.username)
                account.enabled = enabled
                account.save(update_fields=["enabled"])
            elif action == "extend":
                now = timezone.now()
                pending = account.valid_days is not None and account.activated_at is None
                if pending:
                    valid_days = account.valid_days + days
                    if valid_days > 36500:
                        raise ValueError("Validity cannot exceed 36500 days.")
                    call_helper("update", account.username, valid_days=valid_days,
                                max_connections=account.max_connections, enabled=account.enabled)
                    account.valid_days = valid_days
                    account.save(update_fields=["valid_days"])
                else:
                    expires_at = max(account.expires_at or now, now) + timedelta(days=days)
                    call_helper("update", account.username, expires_at=int(expires_at.timestamp()),
                                max_connections=account.max_connections, enabled=account.enabled)
                    account.expires_at = expires_at
                    account.save(update_fields=["expires_at"])
            elif action == "usage-reset":
                call_helper("usage-reset", account.username)
            else:
                call_helper("delete", account.username)
                account.delete()
        except (ProvisionError, ValueError) as exc:
            record(request, account.username, action, False)
            failures.append(f"{account.username}: {exc}")
        else:
            record(request, account.username, action, True)
            succeeded += 1
    if succeeded or skipped:
        messages.success(request, f"Bulk {action}: {succeeded} completed, {skipped} already in the requested state.")
    if failures:
        messages.error(request, f"{len(failures)} failed. " + "; ".join(failures[:5]))
    return redirect("dashboard")


@staff_required
@require_POST
def reset_password(request, pk):
    account = get_object_or_404(VpnAccount, pk=pk)
    form = PasswordForm(request.POST)
    if not form.is_valid():
        for field_errors in form.errors.values():
            for error in field_errors:
                messages.error(request, error)
        return redirect("dashboard")
    try:
        call_helper("password", account.username, form.cleaned_data["password"])
    except ProvisionError as exc:
        record(request, account.username, "password", False)
        messages.error(request, str(exc))
    else:
        account.password_ciphertext = encrypt_password(form.cleaned_data["password"])
        account.save(update_fields=["password_ciphertext"])
        record(request, account.username, "password", True)
        messages.success(request, f"Changed password for {account.username}.")
    return redirect("dashboard")


@staff_required
@require_GET
def account_password(request, pk):
    account = get_object_or_404(VpnAccount, pk=pk)
    response = JsonResponse({"password": decrypt_password(account.password_ciphertext)})
    response["Cache-Control"] = "no-store, private"
    return response


@staff_required
@require_GET
def account_npv(request, pk):
    """Import links (NPV Tunnel, Rocket Tunnel) and their QR codes for one account."""
    account = get_object_or_404(VpnAccount, pk=pk)
    password = decrypt_password(account.password_ciphertext)
    if not password:
        response = JsonResponse({"error": "Password unavailable. Set a new password first."}, status=409)
    else:
        host, port = connection_host(), get_ssh_port()
        apps = {}
        for app, link in client_links(account.username, password, host, port, settings.VPN_UDPGW_PORT).items():
            try:
                svg = qr_svg(link)
            except ImportError:
                svg = None  # segno missing: the links still work without QR codes.
            apps[app] = {"link": link, "qr_svg": svg}
        response = JsonResponse({"username": account.username, "apps": apps,
                                 # Kept for clients of the first (NPV-only) version.
                                 "link": apps["npv_tunnel"]["link"], "qr_svg": apps["npv_tunnel"]["qr_svg"],
                                 "host": host, "ssh_port": port, "udpgw_port": settings.VPN_UDPGW_PORT})
    response["Cache-Control"] = "no-store, private"
    return response


@staff_required
@require_POST
def save_connection_address(request):
    try:
        host = save_connection_host(request.POST.get("host", ""))
    except ConnectionHostError as exc:
        messages.error(request, str(exc))
    else:
        record(request, "server", "connection-host", True)
        if host:
            messages.success(request, f"VPN clients now connect to {host}.")
        else:
            messages.success(request, "VPN clients now connect to the panel address.")
    return redirect("settings_ssh")


@staff_required
@require_GET
def panel_settings(request, section=None):
    context = {"section": section}
    if section == "ssh":
        try:
            context["pending_port"] = json.loads(call_helper("port-status"))
        except (ProvisionError, ValueError):
            context["pending_port"] = None
        context["ssh_port"] = get_ssh_port()
        context["connection_host"] = ClientConnection.objects.filter(pk=1).values_list("host", flat=True).first() or ""
        context["panel_host"] = settings.ALLOWED_HOSTS[0]
        context["udpgw_port"] = settings.VPN_UDPGW_PORT
    elif section == "web":
        try:
            context["pending_web"] = json.loads(call_helper("web-status"))
        except (ProvisionError, ValueError, TypeError):
            context["pending_web"] = None
        web_path = settings.WEB_PATH
        web_port = settings.HTTPS_PORT if settings.TLS_ENABLED else settings.HTTP_PORT
        web_scheme = "https" if settings.TLS_ENABLED else "http"
        web_port_suffix = "" if web_port == ("443" if settings.TLS_ENABLED else "80") else f":{web_port}"
        context.update({
            "panel_web_path": web_path or "/",
            "panel_web_port": web_port,
            "panel_web_url": f"{web_scheme}://{settings.ALLOWED_HOSTS[0]}{web_port_suffix}{web_path}/",
            "tls_enabled": settings.TLS_ENABLED,
        })
    elif section == "admin":
        context["password_form"] = PasswordChangeForm(request.user)
    elif section == "api":
        context.update(api_settings_context())
    elif section == "telegram":
        telegram = TelegramBotConfig.objects.filter(pk=1).first()
        try:
            backup_schedule = call_backup("schedule-status")
        except BackupError:
            backup_schedule = None
        context.update({
            "tls_enabled": settings.TLS_ENABLED,
            "telegram": telegram,
            "telegram_allowed_ids": "\n".join(str(item) for item in telegram.allowed_user_ids) if telegram else "",
            "backup_schedule": backup_schedule,
        })
    return render(request, "settings.html", context)


def api_base_url():
    port = settings.HTTPS_PORT if settings.TLS_ENABLED else settings.HTTP_PORT
    scheme = "https" if settings.TLS_ENABLED else "http"
    suffix = "" if port == ("443" if settings.TLS_ENABLED else "80") else f":{port}"
    return f"{scheme}://{settings.ALLOWED_HOSTS[0]}{suffix}{settings.WEB_PATH}/api/v1/"


def api_settings_context(**extra):
    tokens = list(ApiToken.objects.select_related("created_by").order_by("revoked_at", "-created_at")[:200])
    return {
        "section": "api",
        "api_tokens": tokens,
        "api_active_count": sum(token.is_usable for token in tokens),
        "api_scopes": ApiToken.SCOPES,
        "api_base_url": api_base_url(),
        "tls_enabled": settings.TLS_ENABLED,
        **extra,
    }


@never_cache
@staff_required
@require_POST
def create_api_token(request):
    raw_days = request.POST.get("expires_in_days", "").strip()
    form_values = {"name": request.POST.get("name", "")[:64], "scope": request.POST.get("scope", ""),
                   "expires_in_days": raw_days[:5], "allowed_ips": request.POST.get("allowed_ips", "")[:2000]}
    try:
        if raw_days and not (raw_days.isascii() and raw_days.isdecimal()):
            raise TokenError("Token lifetime must be a whole number of days.")
        token, plain = create_api_token_record(
            request.user, form_values["name"], form_values["scope"],
            expires_in_days=int(raw_days) if raw_days else None, allowed_ips=form_values["allowed_ips"],
        )
    except TokenError as exc:
        messages.error(request, str(exc))
        response = render(request, "settings.html", api_settings_context(api_form=form_values))
        response["Cache-Control"] = "no-store, private"
        return response
    AuditEvent.objects.create(actor=request.user, api_token=token, username="api",
                              action="api-token-create", succeeded=True)
    # Render instead of redirecting: the plain token must not pass through the
    # cookie-backed message storage and is shown exactly once.
    response = render(request, "settings.html", api_settings_context(new_api_token=plain, new_api_token_record=token))
    response["Cache-Control"] = "no-store, private"
    return response


@staff_required
@require_POST
def revoke_api_token(request, pk):
    token = get_object_or_404(ApiToken, pk=pk)
    if token.revoked_at is None:
        token.revoked_at = timezone.now()
        token.save(update_fields=["revoked_at"])
        AuditEvent.objects.create(actor=request.user, api_token=token, username="api",
                                  action="api-token-revoke", succeeded=True)
        messages.success(request, f"API token “{token.name}” revoked.")
    return redirect("settings_api")


@staff_required
@require_POST
def save_telegram_bot(request):
    config = TelegramBotConfig.objects.filter(pk=1).first()
    if request.POST.get("remove") == "yes":
        if config:
            config.enabled = False
            config.token_ciphertext = ""
            config.bot_username = ""
            config.allowed_user_ids = []
            config.last_update_id = 0
            config.save()
        messages.success(request, "Telegram bot token and access list removed.")
        return redirect("settings_telegram")
    if not settings.TLS_ENABLED:
        messages.error(request, "HTTPS is required to configure or use the Telegram bot.")
        return redirect("settings_telegram")
    token = request.POST.get("token", "").strip()
    enabled = request.POST.get("enabled") == "yes"
    raw_ids = request.POST.get("allowed_ids", "")
    try:
        parts = [item.strip() for item in re.split(r"[,\s]+", raw_ids) if item.strip()]
        if len(parts) > 10 or any(
            len(item) > 20 or not item.isascii() or not item.isdecimal() or int(item) <= 0
            for item in parts
        ):
            raise ValueError("Enter up to 10 positive numeric Telegram user IDs.")
        allowed_ids = list(dict.fromkeys(int(item) for item in parts))
        if token and not re.fullmatch(r"[0-9]{5,15}:[A-Za-z0-9_-]{20,}", token):
            raise ValueError("The Telegram bot token format is invalid.")
        if enabled and not token and not (config and decrypt_bot_token(config.token_ciphertext)):
            raise ValueError("Enter a bot token before enabling Telegram.")
        bot_username = config.bot_username if config else ""
        if token:
            identity = TelegramAPI(token).call("getMe", timeout=10)
            if not isinstance(identity, dict) or not identity.get("is_bot") or not identity.get("username"):
                raise ValueError("Telegram did not identify this token as a bot.")
            bot_username = identity["username"][:64]
    except (ValueError, TelegramError) as exc:
        messages.error(request, str(exc))
        return redirect("settings_telegram")
    if config is None:
        config = TelegramBotConfig(pk=1, owner=request.user)
    config.owner = request.user
    config.enabled = enabled
    config.allowed_user_ids = allowed_ids
    config.bot_username = bot_username
    if token:
        config.token_ciphertext = encrypt_bot_token(token)
        config.last_update_id = 0
    config.save()
    messages.success(request, "Telegram bot settings saved.")
    return redirect("settings_telegram")


@staff_required
@require_POST
def test_telegram_bot(request):
    if not settings.TLS_ENABLED:
        messages.error(request, "HTTPS is required to configure or use the Telegram bot.")
        return redirect("settings_telegram")
    config = TelegramBotConfig.objects.filter(pk=1).first()
    token = decrypt_bot_token(config.token_ciphertext) if config else None
    if not token or not config.allowed_user_ids:
        messages.error(request, "Save a bot token and at least one Telegram user ID first.")
        return redirect("settings_telegram")
    try:
        api = TelegramAPI(token)
        for user_id in config.allowed_user_ids:
            api.send_message(user_id, "SSH VPN Panel: test message from your server.")
    except TelegramError as exc:
        messages.error(request, f"Telegram test failed: {exc}")
    else:
        messages.success(request, "Telegram test message sent.")
    return redirect("settings_telegram")


@staff_required
@require_POST
def stage_web_address(request):
    try:
        port = int(request.POST.get("port", ""))
        result = json.loads(call_helper("web-stage", web_path=request.POST.get("path", ""), web_port=port))
    except (ValueError, ProvisionError) as exc:
        record(request, "server", "web-stage", False)
        messages.error(request, str(exc))
        return redirect("settings_web")
    record(request, "server", "web-stage", True)
    return render(request, "web_change_pending.html", {
        "new_url": result["url"], "auto_follow": result.get("same_port", False),
    })


@staff_required
@require_GET
def backup_settings(request):
    try:
        backups = list_backups()
    except OSError:
        backups = []
        messages.error(request, "Backups could not be listed.")
    try:
        schedule = call_backup("schedule-status")
    except BackupError as exc:
        schedule = {"enabled": False, "time": "03:00"}
        messages.error(request, str(exc))
    return render(request, "backups.html", {"section": "backups", "backups": backups, "schedule": schedule,
                                             "tls_enabled": settings.TLS_ENABLED})


@staff_required
@require_POST
def create_backup(request):
    try:
        result = call_backup("create")
    except BackupError as exc:
        messages.error(request, str(exc))
    else:
        messages.success(request, f"Backup created: {result['name']}. Download it and keep it private.")
    return redirect("backup_settings")


@staff_required
@require_GET
def download_backup(request, name):
    if not BACKUP_NAME.fullmatch(name):
        raise Http404
    path = BACKUP_DIR / name
    if not path.is_file() or path.is_symlink():
        raise Http404
    try:
        response = FileResponse(path.open("rb"), as_attachment=True, filename=name, content_type="application/octet-stream")
    except OSError as exc:
        raise Http404 from exc
    response["Cache-Control"] = "no-store, private"
    return response


@staff_required
@require_POST
def restore_backup(request):
    upload = request.FILES.get("backup_file")
    saved_name = request.POST.get("saved_name", "")
    if bool(upload) == bool(saved_name) or request.POST.get("confirm_replace") != "yes":
        messages.error(request, "Choose one backup and confirm the restore.")
        return redirect("backup_settings")
    name = None
    try:
        if upload:
            name = save_upload(upload)
            result = call_backup("restore", name=name, actor_id=request.user.pk)
        else:
            result = call_backup("restore", name=saved_name, actor_id=request.user.pk)
    except (BackupError, OSError) as exc:
        messages.error(request, str(exc))
        return redirect("backup_settings")
    finally:
        if name:
            try:
                (UPLOAD_DIR / name).unlink(missing_ok=True)
            except OSError:
                pass
    if result.get("type") == "users":
        messages.success(request, f"Imported {result['accounts']} users. Recovery backup: {result['recovery_backup']}.")
        return redirect("backup_settings")
    # Restored administrator accounts and signing key take effect after restart.
    return render(request, "restore_complete.html", {"restored_accounts": result["accounts"]})


@staff_required
@require_POST
def update_backup_schedule(request):
    enabled = request.POST.get("enabled") == "yes"
    time = request.POST.get("time", "")
    try:
        call_backup("schedule-set", enabled=enabled, time=time)
    except BackupError as exc:
        messages.error(request, str(exc))
    else:
        messages.success(request, "Automatic backup schedule updated.")
    return redirect("backup_settings")


@staff_required
@require_POST
def remove_backup(request, name):
    if not BACKUP_NAME.fullmatch(name):
        raise Http404
    try:
        call_backup("remove", name=name)
    except BackupError as exc:
        messages.error(request, str(exc))
    else:
        messages.success(request, f"Backup removed: {name}.")
    return redirect("backup_settings")


@staff_required
@require_POST
def change_admin_password(request):
    form = PasswordChangeForm(request.user, request.POST)
    if form.is_valid() and is_default_password(form.cleaned_data["new_password1"]):
        form.add_error("new_password1", "Choose a password other than the installer default.")
    if form.is_valid():
        user = form.save()
        update_session_auth_hash(request, user)
        request.session.pop(PASSWORD_CHANGE_FLAG, None)
        messages.success(request, "Administrator password changed.")
    else:
        for field_errors in form.errors.values():
            for error in field_errors:
                messages.error(request, error)
    return redirect("settings_admin")


@staff_required
@require_POST
def stage_ssh_port(request):
    try:
        port = int(request.POST.get("port", ""))
        if not 1 <= port <= 65535:
            raise ValueError("Enter a valid TCP port (1–65535).")
        call_helper("port-stage", port=port)
    except (ValueError, ProvisionError) as exc:
        record(request, "server", "port-stage", False)
        messages.error(request, str(exc))
    else:
        record(request, "server", "port-stage", True)
        messages.success(request, f"Port {port} is listening. Test a new SSH connection before closing the old port.")
    return redirect("settings_ssh")


@staff_required
@require_POST
def finalize_ssh_port(request):
    try:
        result = json.loads(call_helper("port-finalize"))
    except (ProvisionError, ValueError) as exc:
        record(request, "server", "port-finalize", False)
        messages.error(request, str(exc))
    else:
        record(request, "server", "port-finalize", True)
        messages.success(request, f"SSH now uses port {result['new']}. The old port is closed.")
    return redirect("settings_ssh")


@staff_required
@require_POST
def cancel_ssh_port(request):
    try:
        call_helper("port-cancel")
    except ProvisionError as exc:
        record(request, "server", "port-cancel", False)
        messages.error(request, str(exc))
    else:
        record(request, "server", "port-cancel", True)
        messages.success(request, "Port change canceled; the original SSH port is active.")
    return redirect("settings_ssh")
