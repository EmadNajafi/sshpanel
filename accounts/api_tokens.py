"""Creation and verification of REST API bearer tokens.

A token is `svpn_` followed by 43 URL-safe characters (32 random bytes). The
panel stores only its SHA-256 digest, so a database or backup leak does not
reveal usable tokens, and the plain value is shown exactly once.
"""

import hashlib
import ipaddress
import re
import secrets
from datetime import timedelta

from django.db import transaction
from django.utils import timezone

from .models import ApiToken


TOKEN_PREFIX = "svpn_"
TOKEN_PATTERN = re.compile(r"^svpn_[A-Za-z0-9_-]{43}$")
MAX_TOKENS = 50
MAX_ALLOWED_NETWORKS = 20
# Writing last_used_at on every request would turn reads into writes.
LAST_USED_RESOLUTION = timedelta(minutes=1)


class TokenError(ValueError):
    def __init__(self, message, status=401):
        super().__init__(message)
        self.status = status


def digest(token):
    return hashlib.sha256(token.encode("ascii")).hexdigest()


def parse_allowed_ips(raw):
    """Parse a whitespace or comma separated list of IP addresses and CIDR networks."""
    if isinstance(raw, str):
        parts = [item for item in re.split(r"[\s,]+", raw) if item]
    else:
        parts = list(raw or [])
    if len(parts) > MAX_ALLOWED_NETWORKS:
        raise TokenError(f"Enter at most {MAX_ALLOWED_NETWORKS} IP addresses or networks.")
    networks = []
    for item in parts:
        if not isinstance(item, str) or len(item) > 64:
            raise TokenError("Enter valid IP addresses or networks, such as 203.0.113.5 or 203.0.113.0/24.")
        try:
            network = ipaddress.ip_network(item.strip(), strict=False)
        except ValueError as exc:
            raise TokenError(f"Invalid IP address or network: {item}") from exc
        if network.compressed not in networks:
            networks.append(network.compressed)
    return networks


def create_token(user, name, scope, *, expires_in_days=None, allowed_ips=()):
    """Create a token and return (ApiToken, plain_token). The plain token is never stored."""
    name = (name or "").strip()
    if not name or len(name) > 64 or any(ord(character) < 32 for character in name):
        raise TokenError("Enter a token name of 1–64 printable characters.")
    if scope not in ApiToken.SCOPE_RANK:
        raise TokenError("Choose a valid access level.")
    expires_at = None
    if expires_in_days is not None:
        if type(expires_in_days) is not int or not 1 <= expires_in_days <= 3650:
            raise TokenError("Token lifetime must be between 1 and 3650 days.")
        expires_at = timezone.now() + timedelta(days=expires_in_days)
    networks = parse_allowed_ips(allowed_ips)
    with transaction.atomic():
        if ApiToken.objects.filter(revoked_at__isnull=True).count() >= MAX_TOKENS:
            raise TokenError(f"Revoke an unused token first; at most {MAX_TOKENS} active tokens are allowed.")
        plain = TOKEN_PREFIX + secrets.token_urlsafe(32)
        token = ApiToken.objects.create(
            name=name, prefix=plain[:12], token_hash=digest(plain), scope=scope,
            created_by=user, expires_at=expires_at, allowed_ips=networks,
        )
    return token, plain


def client_ip(request):
    """The client address seen by Nginx.

    Gunicorn listens only on 127.0.0.1, so X-Real-IP (set by the panel's Nginx
    site) is trusted only when the direct peer is the local proxy.
    """
    remote = request.META.get("REMOTE_ADDR", "")
    try:
        peer = ipaddress.ip_address(remote)
    except ValueError:
        return None
    if peer.is_loopback:
        forwarded = request.META.get("HTTP_X_REAL_IP", "").strip()
        try:
            return ipaddress.ip_address(forwarded).compressed
        except ValueError:
            return peer.compressed
    return peer.compressed


def ip_allowed(token, ip):
    if not token.allowed_ips:
        return True
    if ip is None:
        return False
    address = ipaddress.ip_address(ip)
    for network in token.allowed_ips:
        try:
            if address in ipaddress.ip_network(network, strict=False):
                return True
        except ValueError:
            continue
    return False


def bearer_token(request):
    header = request.META.get("HTTP_AUTHORIZATION", "")
    scheme, _, value = header.partition(" ")
    if scheme.lower() != "bearer":
        return None
    return value.strip() or None


def authenticate(request):
    """Return the ApiToken for this request or raise TokenError with a client-safe message."""
    plain = bearer_token(request)
    if plain is None:
        raise TokenError("Send an API token in the Authorization header: Bearer <token>.")
    if not TOKEN_PATTERN.fullmatch(plain):
        raise TokenError("The API token is invalid.")
    token = (ApiToken.objects.select_related("created_by")
             .filter(token_hash=digest(plain)).first())
    # Compare digests in constant time as defence in depth; the lookup is by digest.
    if token is None or not secrets.compare_digest(token.token_hash, digest(plain)):
        raise TokenError("The API token is invalid.")
    if token.revoked_at is not None:
        raise TokenError("This API token has been revoked.")
    if token.is_expired:
        raise TokenError("This API token has expired.")
    owner = token.created_by
    if not owner.is_active or not owner.is_staff:
        raise TokenError("The administrator who created this API token is no longer active.")
    ip = client_ip(request)
    if not ip_allowed(token, ip):
        raise TokenError("This API token cannot be used from your IP address.", status=403)
    now = timezone.now()
    if token.last_used_at is None or now - token.last_used_at >= LAST_USED_RESOLUTION or token.last_used_ip != ip:
        ApiToken.objects.filter(pk=token.pk).update(last_used_at=now, last_used_ip=ip)
        token.last_used_at, token.last_used_ip = now, ip
    return token
