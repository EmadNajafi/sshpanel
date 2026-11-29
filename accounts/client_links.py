"""Client connection address and app import links (NPV Tunnel).

NPV Tunnel imports an SSH profile from `npvt-ssh://` followed by the standard
Base64 encoding of a JSON object. The keys and their order below match a
profile exported by the app itself; only the connection fields vary.
"""

import base64
import ipaddress
import json
import re

from django.conf import settings

from .models import ClientConnection


NPV_SCHEME = "npvt-ssh://"
HOST_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")


class ConnectionHostError(ValueError):
    pass


def normalize_connection_host(value):
    """Validate a hostname or IP address for clients. Returns '' to use the panel host."""
    host = (value or "").strip().lower().rstrip(".")
    if not host:
        return ""
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    try:
        return ipaddress.ip_address(host).compressed
    except ValueError:
        pass
    labels = host.split(".")
    if len(host) > 253 or len(labels) < 2 or not all(HOST_LABEL.fullmatch(label) for label in labels) \
            or labels[-1].isdigit():
        raise ConnectionHostError(
            "Enter a domain such as vpn.example.com or an IP address, without http://, a port or a path.")
    return host


def connection_host():
    """The address VPN clients should connect to."""
    configured = ClientConnection.objects.filter(pk=1).values_list("host", flat=True).first()
    return configured or settings.ALLOWED_HOSTS[0]


def save_connection_host(value):
    host = normalize_connection_host(value)
    ClientConnection.objects.update_or_create(pk=1, defaults={"host": host})
    return host


def npv_profile(username, password, host, ssh_port, udpgw_port):
    return {
        "sshConfigType": "SSH-Direct",
        "sni": "",
        "tlsVersion": "DEFAULT",
        "httpProxy": "",
        "authenticateProxy": False,
        "proxyUsername": "",
        "proxyPassword": "",
        "payload": "",
        "dnsTTMode": "UDP",
        "dnsServer": "",
        "nameserver": "",
        "publicKey": "",
        "udpgwPort": int(udpgw_port),
        "remarks": username,
        "sshHost": host,
        "sshPort": int(ssh_port),
        "sshUsername": username,
        "sshPassword": password,
        "udpgwTransparentDNS": True,
    }


def npv_link(username, password, host, ssh_port, udpgw_port):
    """Return the NPV Tunnel import link, or None when the password is unknown."""
    if not password:
        return None
    profile = json.dumps(npv_profile(username, password, host, ssh_port, udpgw_port), indent=4, ensure_ascii=False)
    return NPV_SCHEME + base64.b64encode(profile.encode("utf-8")).decode("ascii")


def decode_npv_link(link):
    """Parse an NPV Tunnel SSH link (used by tests and diagnostics)."""
    if not link.startswith(NPV_SCHEME):
        raise ValueError("Not an NPV Tunnel SSH link.")
    return json.loads(base64.b64decode(link[len(NPV_SCHEME):], validate=True).decode("utf-8"))


def qr_svg(text):
    """An inline SVG QR code for `text` (medium error correction)."""
    import segno  # Imported lazily so the panel still starts if the package is missing.
    return segno.make(text, error="m").svg_inline(scale=4, border=2, dark="#000", light="#fff")
