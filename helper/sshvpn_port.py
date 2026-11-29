"""Two-step SSH port changes that retain the old listener until confirmed."""
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import tempfile
import time


CONFIG = Path("/etc/ssh/sshd_config")
STATE = Path("/etc/sshvpn/ssh-port-pending.json")
BACKUP = Path("/etc/sshvpn/sshd_config_before_port_change")
PORT_LINE = re.compile(r"^\s*Port\s+(\d+)\s*(?:#.*)?$", re.IGNORECASE | re.MULTILINE)
MATCH_LINE = re.compile(r"^\s*Match\s+", re.IGNORECASE | re.MULTILINE)


def command(*args):
    result = subprocess.run(args, text=True, capture_output=True, timeout=15)
    if result.returncode:
        raise ValueError(result.stderr.strip() or f"Could not run {args[0]}.")
    return result.stdout


def effective_ports():
    ports = []
    for line in command("/usr/sbin/sshd", "-T").splitlines():
        if line.startswith("port "):
            ports.append(int(line.split()[1]))
    if not ports:
        raise ValueError("Could not find the current SSH port.")
    return ports


PORT_CACHE = Path("/run/sshvpn-policy/ssh-ports.json")


def _config_signature():
    """Change marker for the SSH configuration files that decide the listener ports."""
    signature = []
    for path in [CONFIG, *sorted(CONFIG.parent.glob("sshd_config.d/*.conf"))]:
        try:
            info = path.stat()
        except FileNotFoundError:
            continue
        signature.append([str(path), info.st_mtime_ns, info.st_size, info.st_ino])
    return signature


def cached_effective_ports():
    """effective_ports() without starting sshd -T while the configuration is unchanged."""
    signature = _config_signature()
    try:
        cached = json.loads(PORT_CACHE.read_text(encoding="utf-8"))
        if cached["signature"] == signature and cached["ports"]:
            return cached["ports"]
    except (OSError, ValueError, KeyError, TypeError):
        pass
    ports = effective_ports()
    try:
        PORT_CACHE.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        descriptor, temporary = tempfile.mkstemp(prefix=".ssh-ports-", dir=PORT_CACHE.parent)
        with os.fdopen(descriptor, "w", encoding="utf-8") as output:
            json.dump({"signature": signature, "ports": ports}, output)
        os.replace(temporary, PORT_CACHE)
    except OSError:
        pass  # The cache is only an optimization.
    return ports


def current_state():
    if not STATE.exists():
        return None
    return json.loads(STATE.read_text(encoding="utf-8"))


def current_port():
    ports = cached_effective_ports()
    state = current_state()
    if state is not None and state["old"] in ports:
        return state["old"]
    if len(ports) != 1:
        raise ValueError("Multiple SSH ports are configured; the current port is ambiguous.")
    return ports[0]


def _write_config(content):
    original = CONFIG.stat()
    descriptor, temporary = tempfile.mkstemp(prefix=".sshvpn-port-", dir=CONFIG.parent)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as output:
            output.write(content)
            output.flush()
            os.fsync(output.fileno())
        os.chmod(temporary, original.st_mode & 0o777)
        os.chown(temporary, original.st_uid, original.st_gid)
        os.replace(temporary, CONFIG)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)
    command("/usr/sbin/sshd", "-t")
    reload_ssh()


def reload_ssh():
    """Apply sshd_config, including Port, on socket- and service-activated SSH.

    Ubuntu 24.04 can start OpenSSH from ssh.socket. Its listeners come from a
    systemd generator, so a plain `reload ssh` never opens or closes a port.
    """
    def active(unit):
        return subprocess.run(["/usr/bin/systemctl", "is-active", "--quiet", unit],
                              capture_output=True, timeout=15).returncode == 0

    if not active("ssh.socket"):
        command("/usr/bin/systemctl", "reload", "ssh")
        return
    service_active = active("ssh.service")
    command("/usr/bin/systemctl", "daemon-reload")
    command("/usr/bin/systemctl", "restart", "ssh.socket")
    if service_active:
        # The running daemon still holds the previous listening sockets; a
        # restart picks up the regenerated ones. ssh.service uses
        # KillMode=process, so established sessions stay connected.
        command("/usr/bin/systemctl", "restart", "ssh.service")


def _listener_works(port):
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=3):
            return True
    except OSError:
        return False


LISTEN_TIMEOUT = 10


def _wait_for_listener(port, timeout=None):
    """Wait until sshd listens on port after a reload.

    `systemctl reload ssh` only sends SIGHUP and returns at once; sshd then
    re-executes and binds its ports a moment later. Checking once right away
    can fail, and restoring the old configuration in that window makes the
    re-executed sshd read the old file, so the new port never opens.
    """
    deadline = time.monotonic() + (LISTEN_TIMEOUT if timeout is None else timeout)
    while True:
        if _listener_works(port):
            return True
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.25)


def _add_global_port(content, port):
    line = f"Port {port}\n"
    match = MATCH_LINE.search(content)
    if match:
        return content[:match.start()] + line + content[match.start():]
    return content.rstrip() + "\n" + line


def stage_port(port):
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("Enter a valid TCP port (1–65535).")
    if current_state() is not None:
        raise ValueError("Confirm or cancel the pending port change first.")
    ports = effective_ports()
    if len(ports) != 1:
        raise ValueError("Multiple SSH ports are already configured; change them manually.")
    old = ports[0]
    if port == old:
        raise ValueError("The new port matches the current port.")
    if _listener_works(port):
        raise ValueError("Another service is already listening on the new port.")
    original = CONFIG.read_text(encoding="utf-8")
    matches = PORT_LINE.findall(original)
    if len(matches) > 1 or (matches and int(matches[0]) != old) or (not matches and old != 22):
        raise ValueError("SSH port is configured outside the standard main setting; change it manually.")
    shutil.copy2(CONFIG, BACKUP)
    staged = original
    if not matches:
        staged = _add_global_port(staged, old)
    staged = _add_global_port(staged, port)
    try:
        STATE.write_text(json.dumps({"old": old, "new": port}), encoding="utf-8")
        STATE.chmod(0o600)
        _write_config(staged)
        if not _wait_for_listener(port):
            raise ValueError("The new SSH port did not start listening.")
    except Exception:
        shutil.copy2(BACKUP, CONFIG)
        reload_ssh()
        STATE.unlink(missing_ok=True)
        BACKUP.unlink(missing_ok=True)
        raise
    return {"old": old, "new": port}


def finalize_port():
    state = current_state()
    if state is None or not BACKUP.exists():
        raise ValueError("There is no pending port change.")
    new = state["new"]
    if not _listener_works(new):
        raise ValueError("The new SSH port is not listening.")
    staged = CONFIG.read_text(encoding="utf-8")
    original = BACKUP.read_text(encoding="utf-8")
    if PORT_LINE.search(original):
        final = PORT_LINE.sub(f"Port {new}", original, count=1)
    else:
        final = _add_global_port(original, new)
    try:
        _write_config(final)
        if not _wait_for_listener(new) or effective_ports() != [new]:
            raise ValueError("The new SSH port could not be verified after closing the old port.")
    except Exception:
        _write_config(staged)
        raise
    STATE.unlink()
    BACKUP.unlink()
    return state


def cancel_port():
    state = current_state()
    if state is None or not BACKUP.exists():
        raise ValueError("There is no pending port change.")
    _write_config(BACKUP.read_text(encoding="utf-8"))
    STATE.unlink()
    BACKUP.unlink()
    return state
