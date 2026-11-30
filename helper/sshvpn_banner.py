"""Per-user SSH login banners for VPN accounts.

SSH clients such as NPV Tunnel and Rocket Tunnel show the server's banner while
connecting. OpenSSH's Banner option takes no %u token, so each VPN account gets
its own `Match User NAME` block in SSHD_INCLUDE, which the managed
block at the end of sshd_config includes. The block lists only existing VPN
accounts, so unknown usernames and administrators get no banner.

sshd reads a banner file again for every connection, so refreshing the text
needs no reload. Only a change in the set of accounts rewrites SSHD_INCLUDE;
that file is validated with `sshd -t` and restored if validation fails, so a
bad banner configuration can never take SSH down.
"""

import contextlib
from datetime import datetime, timedelta, timezone
import fcntl
import grp
import json
import os
from pathlib import Path
import pwd
import re
import subprocess
import tempfile
import time
from zoneinfo import ZoneInfo

from sshvpn_policy import GROUP, SHADOW, USERNAME, read_policy


SETTINGS = Path("/etc/sshvpn/banner.json")
BANNER_DIR = Path("/etc/sshvpn/banners")
SSHD_INCLUDE = Path("/etc/sshvpn/ssh-banners.conf")
SSHD_CONFIG = Path("/etc/ssh/sshd_config")
LOCK = Path("/run/sshvpn-policy/banner.lock")
TEHRAN = ZoneInfo("Asia/Tehran")

MAX_TEMPLATE_CHARS = 2000
MAX_BANNER_BYTES = 8192
PLACEHOLDER = re.compile(r"\{([a-z_]+)\}")
CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
LANGUAGES = ("fa", "en")
PLACEHOLDERS = ("username", "status", "expiry", "days_left", "traffic_used", "traffic_limit",
                "traffic_left", "max_connections")
INCLUDE_HEADER = "# Managed by sshvpn-panel: per-user SSH banners. Do not edit.\n"

DEFAULT_TEMPLATE = (
    "کاربر: {username}\n"
    "وضعیت: {status}\n"
    "انقضا: {expiry}\n"
    "روز باقی‌مانده: {days_left}\n"
    "مصرف: {traffic_used} از {traffic_limit}\n"
    "حداکثر اتصال: {max_connections}\n"
)

# Earlier default texts. Settings that still use one are shown with the current
# default, so servers that never customised the text follow the new default.
LEGACY_DEFAULTS = (
    "👤 کاربر: {username}\n"
    "📌 وضعیت: {status}\n"
    "📅 انقضا: {expiry}\n"
    "⏳ روز باقی‌مانده: {days_left}\n"
    "📊 مصرف: {traffic_used} از {traffic_limit}\n"
    "🔌 حداکثر اتصال: {max_connections}\n",
)

WORDS = {
    "fa": {
        "unlimited": "نامحدود", "unknown": "نامشخص", "active": "✅ فعال", "disabled": "❌ غیرفعال",
        "expired": "❌ منقضی شده", "exhausted": "❌ حجم تمام شده", "waiting": "✅ در انتظار اولین اتصال",
        "after_first": "{days} روز پس از اولین اتصال",
    },
    "en": {
        "unlimited": "Unlimited", "unknown": "Unknown", "active": "✅ Active", "disabled": "❌ Disabled",
        "expired": "❌ Expired", "exhausted": "❌ Traffic exhausted", "waiting": "✅ Awaiting first connection",
        "after_first": "{days} days after first connection",
    },
}


def gregorian_to_jalali(year, month, day):
    """Convert a Gregorian date to the Persian (Jalali) calendar."""
    month_days = (0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334)
    year2 = year + 1 if month > 2 else year
    days = (355666 + 365 * year + (year2 + 3) // 4 - (year2 + 99) // 100 + (year2 + 399) // 400
            + day + month_days[month - 1])
    jalali_year = -1595 + 33 * (days // 12053)
    days %= 12053
    jalali_year += 4 * (days // 1461)
    days %= 1461
    if days > 365:
        jalali_year += (days - 1) // 365
        days = (days - 1) % 365
    if days < 186:
        return jalali_year, 1 + days // 31, 1 + days % 31
    return jalali_year, 7 + (days - 186) // 30, 1 + (days - 186) % 30


def days_remaining(expires_at, now):
    """Whole Tehran calendar days to the last valid day, as the panel shows them."""
    if expires_at <= now:
        return 0
    last_day = (datetime.fromtimestamp(expires_at, timezone.utc) - timedelta(microseconds=1)).astimezone(TEHRAN).date()
    return max(0, (last_day - datetime.fromtimestamp(now, timezone.utc).astimezone(TEHRAN).date()).days)


def format_bytes(value):
    if value >= 1024 ** 3:
        return f"{value / 1024 ** 3:.2f} GB"
    return f"{value / 1024 ** 2:.0f} MB"


def validate_settings(enabled, template, language):
    if enabled is not True and enabled is not False:
        raise ValueError("Invalid banner status.")
    if not isinstance(template, str):
        raise ValueError("Invalid banner text.")
    template = template.replace("\r\n", "\n").replace("\r", "\n")
    if len(template) > MAX_TEMPLATE_CHARS:
        raise ValueError(f"The banner text can be at most {MAX_TEMPLATE_CHARS} characters.")
    if CONTROL.search(template):
        raise ValueError("The banner text contains control characters.")
    if enabled and not template.strip():
        raise ValueError("Enter the banner text.")
    unknown = sorted(set(PLACEHOLDER.findall(template)) - set(PLACEHOLDERS))
    if unknown:
        raise ValueError("Unknown placeholder: " + ", ".join("{" + name + "}" for name in unknown) + ".")
    if language not in LANGUAGES:
        raise ValueError("Invalid banner language.")
    return {"enabled": enabled, "template": template, "language": language}


def load_settings():
    try:
        data = json.loads(SETTINGS.read_text(encoding="utf-8"))
        template = DEFAULT_TEMPLATE if data["template"] in LEGACY_DEFAULTS else data["template"]
        return validate_settings(data["enabled"], template, data["language"])
    except FileNotFoundError:
        return {"enabled": False, "template": DEFAULT_TEMPLATE, "language": "fa"}


def account_values(username, policy, locked, usage, language, now):
    """The placeholder values for one account."""
    words = WORDS[language]
    expires_at, valid_days = policy["expires_at"], policy["valid_days"]
    waiting = valid_days is not None and policy["activated_at"] is None
    limit = policy["traffic_limit_bytes"]
    used = None if usage is None else usage.get("upload_bytes", 0) + usage.get("download_bytes", 0)
    expired = expires_at is not None and now >= expires_at
    exhausted = limit is not None and used is not None and used >= limit

    if expired:
        status = words["expired"]
    elif locked:
        status = words["disabled"]
    elif exhausted:
        status = words["exhausted"]
    elif waiting:
        status = words["waiting"]
    else:
        status = words["active"]

    if waiting:
        expiry = words["after_first"].format(days=valid_days)
        days_left = str(valid_days)
    elif expires_at is None:
        expiry = days_left = words["unlimited"]
    else:
        local = datetime.fromtimestamp(expires_at - 1, timezone.utc).astimezone(TEHRAN).date()
        if language == "fa":
            year, month, day = gregorian_to_jalali(local.year, local.month, local.day)
            expiry = f"{year}/{month:02d}/{day:02d}"
        else:
            expiry = local.isoformat()
        days_left = str(days_remaining(expires_at, now))

    return {
        "username": username,
        "status": status,
        "expiry": expiry,
        "days_left": days_left,
        "traffic_used": words["unknown"] if used is None else format_bytes(used),
        "traffic_limit": words["unlimited"] if limit is None else format_bytes(limit),
        "traffic_left": (words["unlimited"] if limit is None else
                         words["unknown"] if used is None else format_bytes(max(0, limit - used))),
        "max_connections": words["unlimited"] if policy["max_connections"] is None else str(policy["max_connections"]),
    }


def render(template, values):
    """Fill the whitelisted placeholders by plain substitution (never str.format)."""
    text = PLACEHOLDER.sub(lambda match: values.get(match.group(1), match.group(0)), template)
    text = CONTROL.sub("", text).rstrip("\n") + "\n"
    encoded = text.encode("utf-8")
    if len(encoded) > MAX_BANNER_BYTES:
        text = encoded[:MAX_BANNER_BYTES].decode("utf-8", "ignore").rstrip("\n") + "\n"
    return text


def locked_accounts():
    """Usernames whose password is locked, read from /etc/shadow once."""
    locked = set()
    with SHADOW.open(encoding="utf-8", errors="surrogateescape") as source:
        for line in source:
            fields = line.split(":", 2)
            if len(fields) >= 2 and fields[1].startswith("!"):
                locked.add(fields[0])
    return locked


def vpn_accounts():
    group_id = grp.getgrnam(GROUP).gr_gid
    return sorted(user.pw_name for user in pwd.getpwall()
                  if user.pw_gid == group_id and USERNAME.fullmatch(user.pw_name))


def read_usage():
    """Read-only traffic totals, or None when counters cannot be read."""
    try:
        from sshvpn_usage import read_totals
        return read_totals()
    except (ImportError, OSError, RuntimeError, ValueError, subprocess.SubprocessError):
        return None


def build_banners(settings, now=None):
    """{username: banner text} for every VPN account (empty when disabled)."""
    if not settings["enabled"]:
        return {}
    now = int(time.time()) if now is None else now
    usage = read_usage()
    locked = locked_accounts()
    banners = {}
    for username in vpn_accounts():
        try:
            policy = read_policy(username)
        except (FileNotFoundError, ValueError, KeyError):
            continue
        account_usage = None if usage is None else usage.get(username, {"upload_bytes": 0, "download_bytes": 0})
        values = account_values(username, policy, username in locked, account_usage, settings["language"], now)
        banners[username] = render(settings["template"], values)
    return banners


def include_content(usernames):
    return INCLUDE_HEADER + "".join(
        # Only VPN group members are listed. `Match User` alone keeps sshd's
        # per-connection cost negligible: adding `Group` made sshd look up the
        # group for every block (~60 ms per login with 182 accounts).
        f"Match User {name}\n    Banner {BANNER_DIR / (name + '.txt')}\n" for name in usernames
    )


def write_file(path, content, mode=0o600):
    """Atomically replace path; returns False when the content is unchanged."""
    data = content.encode("utf-8")
    try:
        if path.read_bytes() == data:
            return False
    except FileNotFoundError:
        pass
    descriptor, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(descriptor, "wb") as output:
            output.write(data)
            output.flush()
            os.fsync(output.fileno())
        os.chmod(temporary, mode)
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)
    return True


def include_active():
    """Whether sshd_config includes the banner file (installed by configure-main-ssh)."""
    try:
        return any(line.split() == ["Include", str(SSHD_INCLUDE)]
                   for line in SSHD_CONFIG.read_text(encoding="utf-8").splitlines())
    except OSError:
        return False


def apply_include(content):
    """Replace SSHD_INCLUDE, validate it with sshd -t and reload SSH.

    Restores the previous file if sshd rejects the configuration. Returns
    whether the file changed.
    """
    try:
        previous = SSHD_INCLUDE.read_text(encoding="utf-8")
    except FileNotFoundError:
        previous = None
    if previous == content:
        return False
    def restore_previous():
        write_file(SSHD_INCLUDE, INCLUDE_HEADER if previous is None else previous, 0o600)

    write_file(SSHD_INCLUDE, content, 0o600)
    check = subprocess.run(["/usr/sbin/sshd", "-t"], text=True, capture_output=True, timeout=15)
    if check.returncode:
        restore_previous()
        raise RuntimeError("SSH rejected the banner configuration; the previous one was kept.")
    if include_active():
        from sshvpn_port import reload_ssh
        try:
            reload_ssh()
        except Exception:
            # Put the old file back so the next run sees a change and retries
            # the reload instead of assuming the new set is already live.
            restore_previous()
            raise
    return True


@contextlib.contextmanager
def _locked():
    LOCK.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with LOCK.open("a") as handle:
        fcntl.flock(handle, fcntl.LOCK_EX)
        yield


def sync(now=None):
    """Bring banner files and the sshd include in line with the settings."""
    with _locked():
        settings = load_settings()
        banners = build_banners(settings, now)
        BANNER_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
        for username, text in banners.items():
            write_file(BANNER_DIR / f"{username}.txt", text)
        reloaded = apply_include(include_content(sorted(banners)))
        # Remove stale files only after sshd stopped referring to them.
        for path in BANNER_DIR.glob("*.txt"):
            if path.stem not in banners:
                path.unlink(missing_ok=True)
        return {"accounts": len(banners), "reloaded": reloaded}


def save_settings(enabled, template, language):
    settings = validate_settings(enabled, template, language)
    with _locked():
        try:
            previous = SETTINGS.read_text(encoding="utf-8")
        except FileNotFoundError:
            previous = None
        write_file(SETTINGS, json.dumps(settings, ensure_ascii=False) + "\n", 0o600)
    try:
        return sync()
    except Exception:
        # The panel keeps its old settings when this fails; keep the helper in
        # step so the next timer run does not apply the rejected settings.
        with _locked():
            if previous is None:
                SETTINGS.unlink(missing_ok=True)
            else:
                write_file(SETTINGS, previous, 0o600)
        raise


def status(username=None):
    settings = load_settings()
    names = vpn_accounts()
    result = {**settings, "include_active": include_active(), "placeholders": list(PLACEHOLDERS),
              "accounts": len(names) if settings["enabled"] else 0, "preview": None}
    if username is not None and username not in names:
        raise ValueError("Account does not exist.")
    name = username or (names[0] if names else None)
    if name is not None:
        try:
            policy = read_policy(name)
        except (FileNotFoundError, ValueError, KeyError):
            policy = None
        if policy is not None:
            usage = read_usage()
            account_usage = None if usage is None else usage.get(name, {"upload_bytes": 0, "download_bytes": 0})
            values = account_values(name, policy, name in locked_accounts(), account_usage,
                                    settings["language"], int(time.time()))
            result["preview"] = {"username": name, "text": render(settings["template"], values)}
    return result
