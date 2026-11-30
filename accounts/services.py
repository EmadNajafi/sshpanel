import json
import subprocess
import threading
import time


class ProvisionError(Exception):
    pass


_MISSING = object()


def call_helper(action, username=None, password=None, *, expires_at=None, valid_days=None, max_connections=None, traffic_limit_bytes=None, enabled=None, port=None, web_path=None, web_port=None, domains=_MISSING, template=None, language=None):
    payload = {}
    if template is not None:
        payload["template"] = template
    if language is not None:
        payload["language"] = language
    if username is not None:
        payload["username"] = username
    if password is not None:
        payload["password"] = password
    if expires_at is not None:
        payload["expires_at"] = expires_at
    if valid_days is not None:
        payload["valid_days"] = valid_days
    if max_connections is not None:
        payload["max_connections"] = max_connections
    if traffic_limit_bytes is not None:
        payload["traffic_limit_bytes"] = traffic_limit_bytes
    if enabled is not None:
        payload["enabled"] = enabled
    if port is not None:
        payload["port"] = port
    if web_path is not None:
        payload["path"] = web_path
    if web_port is not None:
        payload["port"] = web_port
    if domains is not _MISSING:
        payload["domains"] = domains
    if action in PORT_CHANGING_ACTIONS:
        clear_port_cache()
    try:
        result = subprocess.run(
            ["sudo", "-n", "/usr/local/sbin/sshvpnctl", action],
            input=json.dumps(payload), text=True, capture_output=True,
            # SSH port changes wait for sshd to re-bind and may roll back; never
            # cut them off halfway.
            timeout=60 if action in {"port-stage", "port-finalize", "port-cancel", "banner-set"} else 15, check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ProvisionError("The account service is unavailable.") from exc
    if action in PORT_CHANGING_ACTIONS:
        clear_port_cache()  # Also after the change, so the next read sees it.
    if result.returncode != 0:
        raise ProvisionError(result.stderr.strip() or "The account operation failed.")
    return result.stdout.strip()


# The SSH port changes only through the port-* helper actions, which clear this
# cache; the time limit covers changes made outside the panel. Each lookup
# otherwise starts a root helper process, several times per page or API call.
PORT_CHANGING_ACTIONS = {"port-stage", "port-finalize", "port-cancel"}
_port_cache = {"port": None, "at": 0.0}
_port_lock = threading.Lock()


def clear_port_cache():
    with _port_lock:
        _port_cache["port"] = None


def get_ssh_port():
    from django.conf import settings
    ttl = getattr(settings, "SSH_PORT_CACHE_SECONDS", 60)
    with _port_lock:
        if _port_cache["port"] is not None and time.monotonic() - _port_cache["at"] < ttl:
            return _port_cache["port"]
    try:
        port = json.loads(call_helper("port-current"))["port"]
        if type(port) is int and 1 <= port <= 65535:
            if ttl > 0:
                with _port_lock:
                    _port_cache.update(port=port, at=time.monotonic())
            return port
    except (ProvisionError, ValueError, KeyError, TypeError):
        pass
    with _port_lock:
        if _port_cache["port"] is not None:
            return _port_cache["port"]  # Last known port beats the install-time default.
    return settings.VPN_SSH_PORT
