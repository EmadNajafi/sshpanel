from django.conf import settings
from django.db import models
from django.utils import timezone
from datetime import timedelta
import hashlib
import unicodedata
from zoneinfo import ZoneInfo


# Calendar days are counted in Tehran time, like ShahanPanel and the Persian expiry text.
LOCAL_TIMEZONE = ZoneInfo("Asia/Tehran")


def days_remaining(expires_at, now):
    """Whole calendar days from today until the last valid day (0 on the final day).

    An expiry at exactly midnight ends the previous day, so it does not count the
    day it starts.
    """
    if expires_at is None:
        return None
    if expires_at <= now:
        return 0
    last_day = (expires_at - timedelta(microseconds=1)).astimezone(LOCAL_TIMEZONE).date()
    return max(0, (last_day - now.astimezone(LOCAL_TIMEZONE).date()).days)


def normalized_referral_code(value):
    code = unicodedata.normalize("NFC", value or "").strip()
    if "\x00" in code:
        raise ValueError("A referral code cannot contain NUL.")
    return code


def referral_code_digest(value):
    code = normalized_referral_code(value)
    return hashlib.sha256(code.casefold().encode("utf-8")).hexdigest() if code else None


class VpnAccount(models.Model):
    username = models.CharField(max_length=32, unique=True)
    enabled = models.BooleanField(default=True)
    created_at = models.DateTimeField(auto_now_add=True)
    sort_order = models.PositiveBigIntegerField(null=True, blank=True, db_index=True)
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT)
    expires_at = models.DateTimeField(null=True, blank=True)
    valid_days = models.PositiveIntegerField(null=True, blank=True)
    activated_at = models.DateTimeField(null=True, blank=True)
    referral_code = models.TextField(blank=True, default="")
    referral_code_hash = models.CharField(max_length=64, unique=True, null=True, blank=True)
    referral_note = models.TextField(blank=True, default="")
    referred_by = models.ForeignKey("self", on_delete=models.SET_NULL, null=True, blank=True, related_name="referrals")
    max_connections = models.PositiveIntegerField(null=True, blank=True)
    traffic_limit_bytes = models.PositiveBigIntegerField(null=True, blank=True)
    password_ciphertext = models.TextField(blank=True)

    def __str__(self):
        return self.username

    def save(self, *args, **kwargs):
        self.referral_code = normalized_referral_code(self.referral_code)
        self.referral_code_hash = referral_code_digest(self.referral_code)
        update_fields = kwargs.get("update_fields")
        if update_fields is not None and "referral_code" in update_fields:
            kwargs["update_fields"] = set(update_fields) | {"referral_code_hash"}
        super().save(*args, **kwargs)

    @property
    def is_expired(self):
        return self.expires_at is not None and timezone.now() >= self.expires_at


class AuditEvent(models.Model):
    actor = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True)
    username = models.CharField(max_length=32)
    action = models.CharField(max_length=20)
    succeeded = models.BooleanField()
    created_at = models.DateTimeField(auto_now_add=True)
    # Set on events recorded by the former Telegram bot (removed); kept for audit history.
    telegram_user_id = models.BigIntegerField(null=True, blank=True)
    # Set when the action came through the REST API; actor is the token's owner.
    api_token = models.ForeignKey("ApiToken", on_delete=models.SET_NULL, null=True, blank=True,
                                  related_name="audit_events")

    class Meta:
        ordering = ["-created_at"]


class ApiToken(models.Model):
    """A bearer token for the REST API. Only a SHA-256 digest of the secret is stored."""

    SCOPE_READ = "read"
    SCOPE_ACCOUNTS = "accounts"
    SCOPE_FULL = "full"
    SCOPES = (
        (SCOPE_READ, "Read only"),
        (SCOPE_ACCOUNTS, "Manage VPN accounts"),
        (SCOPE_FULL, "Full access"),
    )
    # Each scope includes every scope before it.
    SCOPE_RANK = {SCOPE_READ: 0, SCOPE_ACCOUNTS: 1, SCOPE_FULL: 2}

    name = models.CharField(max_length=64)
    prefix = models.CharField(max_length=16)
    token_hash = models.CharField(max_length=64, unique=True)
    scope = models.CharField(max_length=16, choices=SCOPES, default=SCOPE_READ)
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="api_tokens")
    created_at = models.DateTimeField(auto_now_add=True)
    expires_at = models.DateTimeField(null=True, blank=True)
    revoked_at = models.DateTimeField(null=True, blank=True)
    last_used_at = models.DateTimeField(null=True, blank=True)
    last_used_ip = models.GenericIPAddressField(null=True, blank=True)
    allowed_ips = models.JSONField(default=list, blank=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self):
        return f"{self.name} ({self.prefix}…)"

    @property
    def is_expired(self):
        return self.expires_at is not None and timezone.now() >= self.expires_at

    @property
    def is_usable(self):
        return self.revoked_at is None and not self.is_expired

    def allows(self, scope):
        return self.SCOPE_RANK[self.scope] >= self.SCOPE_RANK[scope]


class ClientConnection(models.Model):
    """Address VPN clients connect to (one row, pk=1).

    It may differ from the panel address, for example a domain that points at
    this server. Empty means the panel's configured host.
    """

    host = models.CharField(max_length=253, blank=True, default="")
    updated_at = models.DateTimeField(auto_now=True)


class PanelAppearance(models.Model):
    """Language shared by the panel, including the sign-in page on new devices."""

    language = models.CharField(max_length=2, choices=(("fa", "فارسی"), ("en", "English")), default="fa")


class SshBanner(models.Model):
    """Per-user SSH login banner settings (one row, pk=1).

    The root helper renders one banner per VPN account from this template; SSH
    apps such as NPV Tunnel and Rocket Tunnel show it while connecting.
    """

    enabled = models.BooleanField(default=False)
    template = models.TextField(blank=True, default="")
    language = models.CharField(max_length=2, choices=(("fa", "فارسی"), ("en", "English")), default="fa")
    updated_at = models.DateTimeField(auto_now=True)
