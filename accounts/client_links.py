"""Client connection address and app import links (NPV Tunnel, Rocket Tunnel).

NPV Tunnel imports an SSH profile from `npvt-ssh://` followed by the standard
Base64 encoding of a JSON object.

Rocket Tunnel shares profiles as `https://rcktnl.site/i/` followed by the
URL-encoded Base64 of: a 2-byte little-endian format version (5), then a
zlib stream holding a MessagePack array with one profile map whose keys are
numeric strings.

For both apps the keys, their order and the encodings below match profiles
exported by the apps themselves; only the connection fields vary.
"""

import base64
import ipaddress
import json
import re
import urllib.parse
import zlib

from django.conf import settings

from .models import ClientConnection


NPV_SCHEME = "npvt-ssh://"
ROCKET_PREFIX = "https://rcktnl.site/i/"
ROCKET_FORMAT_VERSION = 5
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


# ------------------------------------------------------------ Rocket Tunnel

def _msgpack(value):
    """Encode the small subset of MessagePack Rocket Tunnel profiles use.

    Maps are always written as map16 (0xde), as the app itself does.
    """
    if isinstance(value, bool):
        return b"\xc3" if value else b"\xc2"
    if isinstance(value, int):
        if not 0 <= value <= 0xFFFFFFFF:
            raise ValueError("Only unsigned 32-bit integers are supported.")
        if value <= 0x7F:
            return bytes([value])
        if value <= 0xFF:
            return b"\xcc" + bytes([value])
        if value <= 0xFFFF:
            return b"\xcd" + value.to_bytes(2, "big")
        return b"\xce" + value.to_bytes(4, "big")
    if isinstance(value, str):
        data = value.encode("utf-8")
        if len(data) <= 31:
            return bytes([0xA0 | len(data)]) + data
        if len(data) <= 0xFF:
            return b"\xd9" + bytes([len(data)]) + data
        if len(data) <= 0xFFFF:
            return b"\xda" + len(data).to_bytes(2, "big") + data
        raise ValueError("String too long.")
    if isinstance(value, list):
        if len(value) > 15:
            raise ValueError("Only short arrays are supported.")
        return bytes([0x90 | len(value)]) + b"".join(_msgpack(item) for item in value)
    if isinstance(value, dict):
        return b"\xde" + len(value).to_bytes(2, "big") + b"".join(
            _msgpack(key) + _msgpack(item) for key, item in value.items())
    raise TypeError(f"Cannot encode {type(value).__name__}.")


def _unmsgpack(data, index=0):
    """Decode what _msgpack writes (plus fixmap); returns (value, next_index)."""
    kind = data[index]
    if kind <= 0x7F:
        return kind, index + 1
    if kind in (0xC2, 0xC3):
        return kind == 0xC3, index + 1
    if kind == 0xCC:
        return data[index + 1], index + 2
    if kind == 0xCD:
        return int.from_bytes(data[index + 1:index + 3], "big"), index + 3
    if kind == 0xCE:
        return int.from_bytes(data[index + 1:index + 5], "big"), index + 5
    if 0xA0 <= kind <= 0xBF or kind in (0xD9, 0xDA):
        if kind == 0xD9:
            size, start = data[index + 1], index + 2
        elif kind == 0xDA:
            size, start = int.from_bytes(data[index + 1:index + 3], "big"), index + 3
        else:
            size, start = kind & 0x1F, index + 1
        return data[start:start + size].decode("utf-8"), start + size
    if 0x90 <= kind <= 0x9F:
        items, index = [], index + 1
        for _ in range(kind & 0x0F):
            item, index = _unmsgpack(data, index)
            items.append(item)
        return items, index
    if kind == 0xDE or 0x80 <= kind <= 0x8F:
        if kind == 0xDE:
            size, index = int.from_bytes(data[index + 1:index + 3], "big"), index + 3
        else:
            size, index = kind & 0x0F, index + 1
        result = {}
        for _ in range(size):
            key, index = _unmsgpack(data, index)
            result[key], index = _unmsgpack(data, index)
        return result, index
    raise ValueError(f"Unsupported MessagePack type 0x{kind:02x}.")


def rocket_profile(username, password, host, ssh_port, udpgw_port):
    return {
        "0": "ssh_direct",
        "1": username,
        "2": host,
        "3": int(ssh_port),
        "4": username,
        "5": password,
        "6": {"hostname": "127.0.0.1", "port": int(udpgw_port)},
        "9": "password",
        "18": True,
    }


def rocket_link(username, password, host, ssh_port, udpgw_port):
    """Return the Rocket Tunnel import link, or None when the password is unknown."""
    if not password:
        return None
    payload = _msgpack([rocket_profile(username, password, host, ssh_port, udpgw_port)])
    # Fixed Huffman coding, like the app's own exports; any zlib reader accepts it.
    compressor = zlib.compressobj(9, zlib.DEFLATED, 15, 8, zlib.Z_FIXED)
    body = ROCKET_FORMAT_VERSION.to_bytes(2, "little") + compressor.compress(payload) + compressor.flush()
    return ROCKET_PREFIX + urllib.parse.quote(base64.b64encode(body).decode("ascii"), safe="")


def decode_rocket_link(link):
    """Parse a Rocket Tunnel link into its profile map (used by tests and diagnostics)."""
    if not link.startswith(ROCKET_PREFIX):
        raise ValueError("Not a Rocket Tunnel link.")
    raw = base64.b64decode(urllib.parse.unquote(link[len(ROCKET_PREFIX):]), validate=True)
    if int.from_bytes(raw[:2], "little") != ROCKET_FORMAT_VERSION:
        raise ValueError("Unsupported Rocket Tunnel link version.")
    payload = zlib.decompress(raw[2:])
    value, end = _unmsgpack(payload)
    if end != len(payload) or not isinstance(value, list) or len(value) != 1:
        raise ValueError("Unexpected Rocket Tunnel payload.")
    return value[0]


def client_links(username, password, host, ssh_port, udpgw_port):
    """Every supported app import link for one account, keyed by app."""
    return {
        "npv_tunnel": npv_link(username, password, host, ssh_port, udpgw_port),
        "rocket_tunnel": rocket_link(username, password, host, ssh_port, udpgw_port),
    }


def qr_svg(text):
    """An inline SVG QR code for `text` (medium error correction)."""
    import segno  # Imported lazily so the panel still starts if the package is missing.
    return segno.make(text, error="m").svg_inline(scale=4, border=2, dark="#000", light="#fff")
