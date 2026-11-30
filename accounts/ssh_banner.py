"""SSH login banner settings: stored in the panel database, applied by the root helper.

The database row is the source of truth, so banner settings are part of panel
backups. Saving pushes them to the helper, which renders one banner per VPN
account (see helper/sshvpn_banner.py) and refreshes them every minute.
"""

import json
import re

from django.db import transaction

from .models import SshBanner
from .services import ProvisionError, call_helper


MAX_TEMPLATE_CHARS = 2000
PLACEHOLDERS = ("username", "status", "expiry", "days_left", "traffic_used", "traffic_limit",
                "traffic_left", "max_connections")
PLACEHOLDER = re.compile(r"\{([a-z_]+)\}")
CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
LANGUAGES = ("fa", "en")

DEFAULT_TEMPLATE = (
    "کاربر: {username}\n"
    "وضعیت: {status}\n"
    "انقضا: {expiry}\n"
    "روز باقی‌مانده: {days_left}\n"
    "مصرف: {traffic_used} از {traffic_limit}\n"
    "حداکثر اتصال: {max_connections}\n"
)


# Earlier default texts; see migration 0016.
LEGACY_DEFAULTS = (
    "👤 کاربر: {username}\n"
    "📌 وضعیت: {status}\n"
    "📅 انقضا: {expiry}\n"
    "⏳ روز باقی‌مانده: {days_left}\n"
    "📊 مصرف: {traffic_used} از {traffic_limit}\n"
    "🔌 حداکثر اتصال: {max_connections}\n",
)


class BannerError(Exception):
    def __init__(self, message, field=None):
        super().__init__(message)
        self.field = field


def current_settings():
    row = SshBanner.objects.filter(pk=1).first()
    if row is None:
        return {"enabled": False, "template": DEFAULT_TEMPLATE, "language": "fa"}
    template = DEFAULT_TEMPLATE if not row.template or row.template in LEGACY_DEFAULTS else row.template
    return {"enabled": row.enabled, "template": template, "language": row.language}


def clean(enabled, template, language):
    if not isinstance(enabled, bool):
        raise BannerError("enabled must be true or false.", "enabled")
    if not isinstance(template, str):
        raise BannerError("Enter the banner text.", "template")
    template = template.replace("\r\n", "\n").replace("\r", "\n")
    if len(template) > MAX_TEMPLATE_CHARS:
        raise BannerError(f"The banner text can be at most {MAX_TEMPLATE_CHARS} characters.", "template")
    if CONTROL.search(template):
        raise BannerError("The banner text contains control characters.", "template")
    if enabled and not template.strip():
        raise BannerError("Enter the banner text.", "template")
    unknown = sorted(set(PLACEHOLDER.findall(template)) - set(PLACEHOLDERS))
    if unknown:
        raise BannerError("Unknown placeholder: " + ", ".join("{" + name + "}" for name in unknown) + ".", "template")
    if language not in LANGUAGES:
        raise BannerError("language must be fa or en.", "language")
    return {"enabled": enabled, "template": template, "language": language}


def save_banner(enabled, template, language):
    """Validate, store and apply the settings; nothing is stored if the helper fails."""
    settings = clean(enabled, template, language)
    with transaction.atomic():
        SshBanner.objects.update_or_create(pk=1, defaults=settings)
        try:
            call_helper("banner-set", **settings)
        except ProvisionError as exc:
            raise BannerError(str(exc)) from exc
    return settings


def push_banner():
    """Re-apply the stored settings, for example after a full backup restore.

    If the settings cannot be read, banners are switched off rather than left
    showing account details that the panel no longer reports as enabled.
    """
    try:
        settings = current_settings()
    except Exception:  # noqa: BLE001 - e.g. a database that is still being restored
        settings = {"enabled": False, "template": DEFAULT_TEMPLATE, "language": "fa"}
    call_helper("banner-set", **settings)


def banner_state(preview_username=None):
    """Stored settings plus what the helper reports (None when unavailable)."""
    state = {**current_settings(), "placeholders": list(PLACEHOLDERS), "include_active": None,
             "accounts": None, "preview": None}
    try:
        live = json.loads(call_helper("banner-status", username=preview_username))
    except (ProvisionError, ValueError):
        return state
    state.update({"include_active": live.get("include_active"), "accounts": live.get("accounts"),
                  "preview": live.get("preview")})
    return state
