"""Per-account VPN socket counters and active SSH transport leases."""
import fcntl
import ipaddress
import json
import os
from pathlib import Path
import pwd
import grp
import re
import subprocess
import tempfile

from sshvpn_policy import GROUP, USERNAME, lease_path, process_start_time
from sshvpn_port import cached_listener_ports


TABLE = "sshvpn_usage"
STATE_DIR = Path("/var/lib/sshvpn")
STATE = STATE_DIR / "usage.json"
LOCK = STATE_DIR / "usage.lock"
SSH_PROCESS = re.compile(r'\("sshd",pid=(\d+),')


def nft(*args, missing_ok=False):
    result = subprocess.run(["/usr/sbin/nft", *args], text=True, capture_output=True, timeout=15)
    if result.returncode:
        if missing_ok and "No such file or directory" in result.stderr:
            return None
        raise RuntimeError(result.stderr.strip() or "Could not read network counters.")
    return result.stdout


def nft_script(lines):
    """Apply several nftables changes atomically with a single process."""
    if not lines:
        return
    result = subprocess.run(["/usr/sbin/nft", "-f", "-"], input="\n".join(lines) + "\n",
                            text=True, capture_output=True, timeout=30)
    if result.returncode:
        raise RuntimeError(result.stderr.strip() or "Could not update network counters.")


def table_data():
    output = nft("-j", "list", "table", "inet", TABLE, missing_ok=True)
    return json.loads(output)["nftables"] if output is not None else None


def managed_accounts():
    group_id = grp.getgrnam(GROUP).gr_gid
    return {user.pw_name: user.pw_uid for user in pwd.getpwall()
            if user.pw_gid == group_id and USERNAME.fullmatch(user.pw_name)}


def _save_state(state):
    descriptor, temporary = tempfile.mkstemp(prefix=".usage-", dir=STATE_DIR)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as output:
            json.dump(state, output)
            output.flush()
            os.fsync(output.fileno())
        os.chmod(temporary, 0o600)
        os.replace(temporary, STATE)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def _read_state():
    if not STATE.exists():
        return {}
    with STATE.open(encoding="utf-8") as source:
        return json.load(source)


def _locked(action):
    STATE_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    with LOCK.open("a+", encoding="utf-8") as handle:
        os.chmod(LOCK, 0o600)
        fcntl.flock(handle, fcntl.LOCK_EX)
        return action()


def _counter_names(username):
    return f"up_{username}", f"down_{username}"


def _mark(uid):
    if not 0 <= uid < 0x1000000:
        raise ValueError("Linux UID is too large for traffic accounting.")
    return 0x53000000 | uid


def _counter_values(data):
    return {item["counter"]["name"]: item["counter"]["bytes"]
            for item in data if "counter" in item}


# One map lookup per packet, whatever the number of accounts. Earlier releases
# used one rule per account in each chain, so every packet on the server was
# compared against every account.
MAPS = {
    "uid_mark": "type uid : mark ;",
    "up_counter": "type uid : counter ;",
    "down_counter": "type mark : counter ;",
}
RULES = {
    "output": "ct mark set meta skuid map @uid_mark counter name meta skuid map @up_counter",
    "input": "counter name ct mark map @down_counter",
}


def _map_elements(data):
    elements = {name: {} for name in MAPS}
    for item in data:
        current = item.get("map")
        if current and current.get("name") in elements:
            for key, value in current.get("elem", []):
                elements[current["name"]][key] = value
    return elements


def _layout_current(data):
    maps = {item["map"]["name"] for item in data if "map" in item}
    rules = {}
    for item in data:
        if "rule" in item:
            rules.setdefault(item["rule"]["chain"], []).append(json.dumps(item["rule"]["expr"]))
    return (set(MAPS) <= maps and set(rules) == set(RULES) and
            len(rules["output"]) == 1 and "@up_counter" in rules["output"][0] and
            len(rules["input"]) == 1 and "@down_counter" in rules["input"][0])


def _sync_script(state, data, accounts):
    """Return the nft commands that make the table match the managed accounts."""
    script = []
    if data is None:
        data = []
        script.append(f"add table inet {TABLE}")
        for totals in state.values():
            totals["last_up"] = 0
            totals["last_down"] = 0
    if not _layout_current(data):
        chains = {item["chain"]["name"] for item in data if "chain" in item}
        for name, definition in MAPS.items():
            script.append(f"add map inet {TABLE} {name} {{ {definition} }}")
        for hook, priority in (("output", "10"), ("input", "0")):
            script.append(f"add chain inet {TABLE} {hook} {{ type filter hook {hook} priority {priority} ; policy accept ; }}")
            if hook in chains:
                script.append(f"flush chain inet {TABLE} {hook}")
            script.append(f"add rule inet {TABLE} {hook} {RULES[hook]}")
    counters = _counter_values(data)
    elements = _map_elements(data)
    wanted = {"uid_mark": {}, "up_counter": {}, "down_counter": {}}
    for username, uid in accounts.items():
        up, down = _counter_names(username)
        mark = _mark(uid)
        if username in state and state[username].get("uid", uid) != uid:
            # The login name was reused by a new Linux account: start from zero.
            state.pop(username)
            for name in (up, down):
                if name in counters:
                    script.append(f'reset counter inet {TABLE} {name}')
        entry = state.setdefault(username, {"up": 0, "down": 0, "last_up": 0, "last_down": 0})
        entry["uid"] = uid
        for name, direction in ((up, "up"), (down, "down")):
            if name not in counters:
                script.append(f'add counter inet {TABLE} {name}')
                entry[f"last_{direction}"] = 0
        wanted["uid_mark"][uid] = mark
        wanted["up_counter"][uid] = up
        wanted["down_counter"][mark] = down
    for name in MAPS:
        for key, value in elements[name].items():
            if wanted[name].get(key) != value:
                script.append(f"delete element inet {TABLE} {name} {{ {key} }}")
        for key, value in wanted[name].items():
            if elements[name].get(key) != value:
                shown = f'"{value}"' if isinstance(value, str) else str(value)
                script.append(f"add element inet {TABLE} {name} {{ {key} : {shown} }}")
    for username in set(state) - set(accounts):
        state.pop(username, None)
    managed = {name for username in accounts for name in _counter_names(username)}
    for name in counters:
        if name.startswith(("up_", "down_")) and name not in managed:
            script.append(f'delete counter inet {TABLE} {name}')
    return script


def _sync(state):
    data = table_data()
    accounts = managed_accounts()
    script = _sync_script(state, data, accounts)
    if script:
        nft_script(script)
        data = table_data()
    return accounts, data


def read_totals(username=None):
    """Current totals without changing nftables or the saved state.

    Returns None when the counters are not available yet, so callers can fall
    back to a full snapshot that creates them.
    """
    if username is not None:
        if not USERNAME.fullmatch(username):
            raise ValueError("Invalid username.")
        counters = {}
        for name in _counter_names(username):
            output = nft("-j", "list", "counter", "inet", TABLE, name, missing_ok=True)
            if output is None:
                return None
            counters.update(_counter_values(json.loads(output)["nftables"]))
    else:
        output = nft("-j", "list", "counters", "table", "inet", TABLE, missing_ok=True)
        if output is None:
            return None
        counters = _counter_values(json.loads(output)["nftables"])
    state = _read_state()
    names = [username] if username is not None else list(state)
    result = {}
    for name in names:
        entry = state.get(name)
        if entry is None:
            return None if username is not None else result
        totals = {}
        for direction, counter in zip(("up", "down"), _counter_names(name)):
            raw = counters.get(counter, 0)
            previous = entry[f"last_{direction}"]
            totals[direction] = entry[direction] + (raw - previous if raw >= previous else raw)
        result[name] = {"upload_bytes": totals["up"], "download_bytes": totals["down"]}
    return result


def _live_connections(username):
    path = lease_path(username)
    if not path.exists():
        return []
    with path.open(encoding="utf-8") as source:
        try:
            leases = json.load(source)
        except json.JSONDecodeError:
            return []
    live = []
    for lease in leases:
        try:
            if process_start_time(lease["pid"]) == lease["start_time"]:
                try:
                    address = str(ipaddress.ip_address(lease.get("ip"))) if lease.get("ip") else None
                except ValueError:
                    address = None
                live.append(address)
        except (FileNotFoundError, ProcessLookupError, KeyError, ValueError, TypeError):
            continue
    return live


def _ssh_ports():
    """Ports of the main SSH service and of the dedicated VPN listener (cached)."""
    return set(cached_listener_ports())


def _ssh_process_uid(pid):
    if Path(f"/proc/{pid}/comm").read_text().strip() != "sshd":
        return None
    for line in Path(f"/proc/{pid}/status").read_text().splitlines():
        if line.startswith("Uid:"):
            return int(line.split()[2])  # Effective UID of the SSH session process.
    return None


def _active_ssh_transports(accounts):
    """Read established SSH transports; older sessions can predate a repaired PAM hook."""
    sessions = {}
    uid_names = {uid: username for username, uid in accounts.items()}
    try:
        ports = sorted(_ssh_ports())
        if not ports:
            return {}
        port_filter = []
        for port in ports:
            port_filter += (["or"] if port_filter else []) + ["sport", "=", f":{port}"]
        result = subprocess.run(
            ["/usr/bin/ss", "-Htnp", "state", "established", "(", *port_filter, ")"],
            text=True, capture_output=True, timeout=5,
        )
        if not result.returncode:
            for line in result.stdout.splitlines():
                fields = line.split(maxsplit=4)
                if len(fields) < 5:
                    continue
                username = None
                for match in SSH_PROCESS.finditer(fields[4]):
                    try:
                        username = uid_names.get(_ssh_process_uid(int(match.group(1))))
                    except (OSError, ValueError, IndexError):
                        continue
                    if username:
                        break
                if not username:
                    continue
                try:
                    ip = str(ipaddress.ip_address(fields[3].rsplit(":", 1)[0].strip("[]")))
                except ValueError:
                    ip = None
                sessions.setdefault(username, []).append(ip)
    except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired):
        return {}
    return sessions


def snapshot(include_transports=True):
    def collect():
        state = _read_state()
        accounts, data = _sync(state)
        counters = _counter_values(data)
        transports = _active_ssh_transports(accounts) if include_transports else {}
        result = {}
        for username in accounts:
            entry = state[username]
            up, down = _counter_names(username)
            for direction, name in (("up", up), ("down", down)):
                raw = counters.get(name, 0)
                previous = entry[f"last_{direction}"]
                entry[direction] += raw - previous if raw >= previous else raw
                entry[f"last_{direction}"] = raw
            leases = _live_connections(username)
            observed = transports.get(username, [])
            ips = observed if len(observed) >= len(leases) else leases
            result[username] = {
                "upload_bytes": entry["up"],
                "download_bytes": entry["down"],
                "connections": len(ips),
                "ips": ips,
            }
        _save_state(state)
        return result
    return _locked(collect)


def reset_account(username):
    """Start a new accounting period without disturbing live VPN sessions."""
    if not USERNAME.fullmatch(username):
        raise ValueError("Invalid username.")

    def reset():
        state = _read_state()
        accounts, data = _sync(state)
        if username not in accounts:
            raise ValueError("Account does not exist.")
        counters = _counter_values(data)
        entry = state[username]
        for direction, counter in zip(("up", "down"), _counter_names(username)):
            entry[direction] = 0
            entry[f"last_{direction}"] = counters.get(counter, 0)
        _save_state(state)

    return _locked(reset)


def remove_account(username):
    if not USERNAME.fullmatch(username):
        raise ValueError("Invalid username.")
    def remove():
        state = _read_state()
        data = table_data()
        state.pop(username, None)
        if data is not None:
            # The deleted Linux account is no longer managed, so a sync drops
            # its map entries before deleting its counters.
            nft_script(_sync_script(state, data, managed_accounts()))
        _save_state(state)
    return _locked(remove)
