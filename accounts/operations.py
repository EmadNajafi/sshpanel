"""VPN account operations for the REST API.

The web views and the Telegram bot keep their own copies of this logic for
now; this module follows the same rules (pending first-connection validity,
helper-before-database ordering, cleanup on failure) and returns structured
results instead of messages and redirects. Every Linux change goes through
`services.call_helper`, the root helper's sudo wrapper.
"""

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone as datetime_timezone
import json
import secrets
import string

from django.db import IntegrityError, transaction
from django.utils import timezone

from . import services
from .forms import USERNAME_RE
from .models import VpnAccount, normalized_referral_code, referral_code_digest
from .secrets import encrypt_password


MAX_DAYS = 36500
MAX_CONNECTIONS = 10000
MAX_TRAFFIC_BYTES = 100000 * 1024 ** 3
MAX_BULK = 100


class OperationError(Exception):
    """A failure with an HTTP status and a stable machine-readable code."""

    def __init__(self, message, *, status=400, code="invalid_request", fields=None):
        super().__init__(message)
        self.message = message
        self.status = status
        self.code = code
        self.fields = fields or {}


def helper(action, *args, **kwargs):
    try:
        return services.call_helper(action, *args, **kwargs)
    except services.ProvisionError as exc:
        raise OperationError(str(exc), status=502, code="server_operation_failed") from exc


# ---------------------------------------------------------------- validation

def validate_password(value, name="password"):
    if not isinstance(value, str) or not 1 <= len(value) <= 256:
        raise OperationError("The password must be 1–256 characters.", fields={name: "invalid"})
    if any(character in value for character in "\r\n\x00"):
        raise OperationError("The password cannot contain a line break or NUL character.", fields={name: "invalid"})
    return value


def validate_username(value):
    if not isinstance(value, str) or not USERNAME_RE.fullmatch(value):
        raise OperationError(
            "Use 1–32 lowercase letters, digits, underscores or hyphens; start with a letter or underscore.",
            fields={"username": "invalid"})
    return value


def validate_int(value, name, minimum, maximum):
    if type(value) is not int or not minimum <= value <= maximum:
        raise OperationError(f"{name} must be an integer from {minimum} to {maximum}.", fields={name: "invalid"})
    return value


def validate_text(value, name, max_length=10000):
    if not isinstance(value, str) or len(value) > max_length or "\x00" in value:
        raise OperationError(f"{name} must be text of at most {max_length} characters without NUL.",
                             fields={name: "invalid"})
    return value


def traffic_limit(data, *, allow_zero):
    """Read traffic_limit_bytes or traffic_limit_gb. Returns (present, bytes_or_None)."""
    if "traffic_limit_bytes" in data and "traffic_limit_gb" in data:
        raise OperationError("Send either traffic_limit_bytes or traffic_limit_gb, not both.",
                             fields={"traffic_limit_gb": "conflict"})
    if "traffic_limit_bytes" in data:
        value = data["traffic_limit_bytes"]
        if value is None:
            return True, None
        validate_int(value, "traffic_limit_bytes", 0 if allow_zero else 1, MAX_TRAFFIC_BYTES)
        return True, value or None
    if "traffic_limit_gb" in data:
        value = data["traffic_limit_gb"]
        if value is None:
            return True, None
        if isinstance(value, bool) or not isinstance(value, (int, float)) or value != value:
            raise OperationError("traffic_limit_gb must be a number.", fields={"traffic_limit_gb": "invalid"})
        if value < 0 or value > 100000 or (value == 0 and not allow_zero) or 0 < value < 0.001:
            raise OperationError("traffic_limit_gb must be 0.001–100000 (0 or null for unlimited).",
                                 fields={"traffic_limit_gb": "invalid"})
        return True, int(value * 1024 ** 3) or None
    return False, None


def unique_referral_code(code, *, exclude_pk=None):
    try:
        code = normalized_referral_code(code)
    except ValueError as exc:
        raise OperationError(str(exc), fields={"referral_code": "invalid"}) from exc
    digest = referral_code_digest(code)
    if digest is not None:
        matches = VpnAccount.objects.filter(referral_code_hash=digest)
        if exclude_pk is not None:
            matches = matches.exclude(pk=exclude_pk)
        if matches.exists():
            raise OperationError("This referral code is already in use.", status=409, code="conflict",
                                 fields={"referral_code": "taken"})
    return code


# ---------------------------------------------------------------- state

def usage_snapshot():
    """Raw per-account usage keyed by username, or None if counters are unavailable."""
    try:
        raw = json.loads(services.call_helper("usage-status"))
        return {name: {
            "upload_bytes": int(item["upload_bytes"]),
            "download_bytes": int(item["download_bytes"]),
            "total_bytes": int(item["upload_bytes"]) + int(item["download_bytes"]),
            "connections": int(item["connections"]),
            "ips": [ip for ip in item.get("ips", []) if isinstance(ip, str) or ip is None],
        } for name, item in raw.items()}
    except (services.ProvisionError, ValueError, TypeError, KeyError, AttributeError):
        return None


def sync_activation():
    """Copy first-connection activation times written by the PAM hook into the database."""
    pending = VpnAccount.objects.filter(valid_days__isnull=False, activated_at__isnull=True)
    if not pending.exists():
        return
    try:
        policies = json.loads(services.call_helper("policy-status"))
    except (services.ProvisionError, ValueError, TypeError):
        return
    for account in pending:
        policy = policies.get(account.username)
        if (not isinstance(policy, dict) or not isinstance(policy.get("activated_at"), int)
                or not isinstance(policy.get("expires_at"), int)):
            continue
        account.activated_at = datetime.fromtimestamp(policy["activated_at"], tz=datetime_timezone.utc)
        account.expires_at = datetime.fromtimestamp(policy["expires_at"], tz=datetime_timezone.utc)
        account.save(update_fields=["activated_at", "expires_at"])


def is_pending(account):
    return account.valid_days is not None and account.activated_at is None


def account_status(account, usage, now=None):
    now = now or timezone.now()
    if not account.enabled:
        return "disabled"
    if account.expires_at is not None and account.expires_at <= now:
        return "expired"
    if (usage is not None and account.traffic_limit_bytes is not None and
            usage.get(account.username, {}).get("total_bytes", 0) >= account.traffic_limit_bytes):
        return "traffic_exhausted"
    if is_pending(account):
        return "pending_activation"
    return "active"


def get_account(username):
    if not isinstance(username, str) or not USERNAME_RE.fullmatch(username):
        raise OperationError("Account not found.", status=404, code="not_found")
    account = VpnAccount.objects.select_related("referred_by").filter(username=username).first()
    if account is None:
        raise OperationError("Account not found.", status=404, code="not_found")
    return account


# ---------------------------------------------------------------- operations

@dataclass
class CreateSpec:
    username: str
    password: str
    valid_days: int
    max_connections: int = 0
    traffic_limit_bytes: int | None = None
    referral_note: str = ""
    referral_code: str = ""
    start_on_first_connection: bool = False


def provision(actor, spec):
    """Create the Linux account, then the database row; undo the Linux account if saving fails."""
    code = unique_referral_code(spec.referral_code)
    first = spec.start_on_first_connection
    expires_at = None if first else timezone.now() + timedelta(days=spec.valid_days)
    options = {"max_connections": spec.max_connections}
    if first:
        options["valid_days"] = spec.valid_days
    else:
        options["expires_at"] = int(expires_at.timestamp())
    if spec.traffic_limit_bytes is not None:
        options["traffic_limit_bytes"] = spec.traffic_limit_bytes
    helper("create", spec.username, spec.password, **options)
    try:
        return VpnAccount.objects.create(
            username=spec.username, created_by=actor, expires_at=expires_at,
            valid_days=spec.valid_days if first else None,
            max_connections=spec.max_connections or None, traffic_limit_bytes=spec.traffic_limit_bytes,
            referral_code=code, referral_note=spec.referral_note,
            password_ciphertext=encrypt_password(spec.password),
        )
    except Exception as exc:
        try:
            services.call_helper("delete", spec.username)
        except services.ProvisionError as cleanup_error:
            raise OperationError(
                f"Could not save {spec.username}; its Linux account needs manual cleanup: {cleanup_error}",
                status=500, code="partial_failure") from exc
        raise OperationError(f"Could not save {spec.username}.", status=500, code="server_error") from exc


def create_spec(data):
    """Validate a create request body."""
    allowed = {"username", "password", "valid_days", "max_connections", "traffic_limit_bytes",
               "traffic_limit_gb", "referral_note", "referral_code", "start_on_first_connection"}
    unknown = sorted(set(data) - allowed)
    if unknown:
        raise OperationError("Unknown fields: " + ", ".join(unknown), fields={name: "unknown" for name in unknown})
    for name in ("username", "password", "valid_days"):
        if name not in data:
            raise OperationError(f"{name} is required.", fields={name: "required"})
    first = data.get("start_on_first_connection", False)
    if type(first) is not bool:
        raise OperationError("start_on_first_connection must be true or false.",
                             fields={"start_on_first_connection": "invalid"})
    _, traffic = traffic_limit(data, allow_zero=True)
    return CreateSpec(
        username=validate_username(data["username"]),
        password=validate_password(data["password"]),
        valid_days=validate_int(data["valid_days"], "valid_days", 1, MAX_DAYS),
        max_connections=validate_int(data.get("max_connections", 0), "max_connections", 0, MAX_CONNECTIONS),
        traffic_limit_bytes=traffic,
        referral_note=validate_text(data.get("referral_note", ""), "referral_note"),
        referral_code=validate_text(data.get("referral_code", ""), "referral_code", 1000),
        start_on_first_connection=first,
    )


def create_account(actor, data):
    spec = create_spec(data)
    if VpnAccount.objects.filter(username=spec.username).exists():
        raise OperationError("This account already exists.", status=409, code="conflict",
                             fields={"username": "taken"})
    return provision(actor, spec)


def generated_password(mode, length):
    if mode == "digits":
        return "".join(secrets.choice(string.digits) for _ in range(length))
    letters = string.ascii_letters
    characters = [secrets.choice(letters), secrets.choice(string.digits)]
    characters.extend(secrets.choice(letters + string.digits) for _ in range(length - 2))
    secrets.SystemRandom().shuffle(characters)
    return "".join(characters)


@dataclass
class BulkResult:
    created: list = field(default_factory=list)
    failure: str | None = None
    failed_username: str | None = None


def bulk_create(actor, data, on_result=None):
    """Create up to 100 accounts named prefix+random number. Stops at the first failure.

    `on_result(username, succeeded)` is called after each attempt, for auditing.
    """
    allowed = {"count", "prefix", "start_number", "password", "password_mode", "password_length",
               "valid_days", "max_connections", "traffic_limit_bytes", "traffic_limit_gb",
               "referral_note", "start_on_first_connection"}
    unknown = sorted(set(data) - allowed)
    if unknown:
        raise OperationError("Unknown fields: " + ", ".join(unknown), fields={name: "unknown" for name in unknown})
    for name in ("count", "prefix", "valid_days"):
        if name not in data:
            raise OperationError(f"{name} is required.", fields={name: "required"})
    count = validate_int(data["count"], "count", 1, MAX_BULK)
    prefix = data["prefix"]
    if not isinstance(prefix, str) or len(prefix) > 20 or not USERNAME_RE.fullmatch(prefix):
        raise OperationError("prefix must be 1–20 lowercase letters, digits, underscores or hyphens, "
                             "starting with a letter or underscore.", fields={"prefix": "invalid"})
    start = validate_int(data.get("start_number", 1000), "start_number", 0, 999999999)
    fixed_password = data.get("password")
    if fixed_password is not None:
        validate_password(fixed_password)
    mode = data.get("password_mode", "digits")
    if mode not in ("digits", "mixed"):
        raise OperationError("password_mode must be digits or mixed.", fields={"password_mode": "invalid"})
    length = validate_int(data.get("password_length", 8), "password_length", 4, 64)
    first = data.get("start_on_first_connection", False)
    if type(first) is not bool:
        raise OperationError("start_on_first_connection must be true or false.",
                             fields={"start_on_first_connection": "invalid"})
    _, traffic = traffic_limit(data, allow_zero=True)
    template = CreateSpec(
        username="", password="",
        valid_days=validate_int(data["valid_days"], "valid_days", 1, MAX_DAYS),
        max_connections=validate_int(data.get("max_connections", 0), "max_connections", 0, MAX_CONNECTIONS),
        traffic_limit_bytes=traffic,
        referral_note=validate_text(data.get("referral_note", ""), "referral_note"),
        start_on_first_connection=first,
    )
    numbers = secrets.SystemRandom().sample(range(start, start + 1_000_000), count)
    usernames = [f"{prefix}{number}" for number in numbers]
    if any(len(name) > 32 for name in usernames):
        raise OperationError("Generated usernames would exceed 32 characters; use a shorter prefix or number.",
                             fields={"prefix": "too_long"})
    existing = sorted(VpnAccount.objects.filter(username__in=usernames).values_list("username", flat=True))
    if existing:
        raise OperationError("Generated usernames already exist; try again: " + ", ".join(existing),
                             status=409, code="conflict")
    result = BulkResult()
    used = set()
    for username in usernames:
        password = fixed_password
        if password is None:
            for _ in range(100):
                password = generated_password(mode, length)
                if password not in used:
                    break
            else:
                result.failure = "Could not generate enough unique passwords. Increase password_length."
                break
            used.add(password)
        spec = CreateSpec(**{**template.__dict__, "username": username, "password": password})
        try:
            account = provision(actor, spec)
        except OperationError as exc:
            if on_result:
                on_result(username, False)
            result.failure, result.failed_username = str(exc), username
            break
        if on_result:
            on_result(username, True)
        result.created.append((account, password))
    return result


def update_account(account, data):
    """Apply a partial update. Returns the list of changed field names (empty if nothing changed)."""
    allowed = {"password", "valid_days", "max_connections", "traffic_limit_bytes", "traffic_limit_gb",
               "referral_code", "referral_note"}
    unknown = sorted(set(data) - allowed)
    if unknown:
        raise OperationError("Unknown fields: " + ", ".join(unknown), fields={name: "unknown" for name in unknown})
    if not data:
        raise OperationError("Send at least one field to change.")
    password = validate_password(data["password"]) if data.get("password") is not None else None
    days = validate_int(data["valid_days"], "valid_days", 1, MAX_DAYS) if data.get("valid_days") is not None else None
    if "max_connections" in data and data["max_connections"] is not None:
        limit = validate_int(data["max_connections"], "max_connections", 0, MAX_CONNECTIONS) or None
    else:
        limit = account.max_connections
    traffic_sent, traffic = traffic_limit(data, allow_zero=True)
    if not traffic_sent:
        traffic = account.traffic_limit_bytes
    note = (validate_text(data["referral_note"], "referral_note")
            if "referral_note" in data and data["referral_note"] is not None else account.referral_note)
    code = account.referral_code
    if "referral_code" in data:
        code = unique_referral_code(validate_text(data["referral_code"] or "", "referral_code", 1000),
                                    exclude_pk=account.pk)

    sync_activation()
    account.refresh_from_db()
    pending = is_pending(account)
    expires_at = (timezone.now() + timedelta(days=days) if days is not None and not pending
                  else account.expires_at)
    linux_changed = (limit != account.max_connections or expires_at != account.expires_at or
                     traffic != account.traffic_limit_bytes or
                     (pending and days is not None and days != account.valid_days) or password is not None)
    changed = []
    if linux_changed:
        helper(
            "update", account.username, password,
            expires_at=int(expires_at.timestamp()) if days is not None and not pending else None,
            valid_days=days if days is not None and pending else None,
            max_connections=limit or 0, enabled=account.enabled,
            traffic_limit_bytes=(traffic or 0) if traffic_sent else None,
        )
    for name, value in (("expires_at", expires_at), ("max_connections", limit),
                        ("traffic_limit_bytes", traffic), ("referral_code", code), ("referral_note", note)):
        if getattr(account, name) != value:
            setattr(account, name, value)
            changed.append(name)
    if pending and days is not None and days != account.valid_days:
        account.valid_days = days
        changed.append("valid_days")
    if password is not None:
        account.password_ciphertext = encrypt_password(password)
        changed.append("password")
    if changed:
        fields = [name if name != "password" else "password_ciphertext" for name in changed]
        try:
            account.save(update_fields=fields)
        except IntegrityError as exc:
            raise OperationError("This referral code is already in use.", status=409, code="conflict",
                                 fields={"referral_code": "taken"}) from exc
    return changed


def extend_account(account, days):
    """Add days to the expiry (or to pending first-connection validity)."""
    validate_int(days, "days", 1, MAX_DAYS)
    sync_activation()
    account.refresh_from_db()
    if is_pending(account):
        total = account.valid_days + days
        if total > MAX_DAYS:
            raise OperationError(f"Validity cannot exceed {MAX_DAYS} days.", fields={"days": "too_large"})
        helper("update", account.username, valid_days=total,
               max_connections=account.max_connections, enabled=account.enabled)
        account.valid_days = total
        account.save(update_fields=["valid_days"])
    else:
        now = timezone.now()
        expires_at = max(account.expires_at or now, now) + timedelta(days=days)
        if expires_at > now + timedelta(days=MAX_DAYS):
            raise OperationError(f"Expiry cannot be more than {MAX_DAYS} days from now.", fields={"days": "too_large"})
        helper("update", account.username, expires_at=int(expires_at.timestamp()),
               max_connections=account.max_connections, enabled=account.enabled)
        account.expires_at = expires_at
        account.save(update_fields=["expires_at"])
    return account


def set_enabled(account, enabled):
    """Enable or disable. Returns False when the account was already in that state."""
    if account.enabled == enabled:
        return False
    if enabled and account.is_expired:
        raise OperationError("Extend this expired account before enabling it.", status=409, code="account_expired")
    helper("enable" if enabled else "disable", account.username)
    account.enabled = enabled
    account.save(update_fields=["enabled"])
    return True


def delete_account(account):
    helper("delete", account.username)
    account.delete()


def reset_traffic(account):
    helper("usage-reset", account.username)


def set_password(account, password):
    validate_password(password)
    helper("password", account.username, password)
    account.password_ciphertext = encrypt_password(password)
    account.save(update_fields=["password_ciphertext"])


def ordered_accounts(queryset=None):
    from django.db.models import F
    queryset = VpnAccount.objects.all() if queryset is None else queryset
    return queryset.order_by(F("sort_order").asc(nulls_last=True), "created_at", "pk")


def move_account(account, *, move=None, position=None):
    """Move in the dashboard order. Returns the new 1-based position."""
    if (move is None) == (position is None):
        raise OperationError("Send either move (top, up, down, bottom) or position.")
    if move is not None and move not in ("top", "up", "down", "bottom"):
        raise OperationError("move must be top, up, down or bottom.", fields={"move": "invalid"})
    with transaction.atomic():
        accounts = list(VpnAccount.objects.select_for_update().only(
            "pk", "username", "sort_order", "created_at").order_by("pk"))
        accounts.sort(key=lambda item: (item.sort_order is None, item.sort_order or 0, item.created_at, item.pk))
        current = next(index for index, item in enumerate(accounts) if item.pk == account.pk)
        if position is not None:
            validate_int(position, "position", 1, len(accounts))
            target = position - 1
        else:
            target = {"top": 0, "up": max(0, current - 1),
                      "down": min(len(accounts) - 1, current + 1), "bottom": len(accounts) - 1}[move]
        item = accounts.pop(current)
        accounts.insert(target, item)
        if current != target:
            for index, entry in enumerate(accounts, start=1):
                entry.sort_order = index
            VpnAccount.objects.bulk_update(accounts, ["sort_order"])
    return target + 1
