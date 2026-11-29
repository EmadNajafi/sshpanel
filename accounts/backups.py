"""Unprivileged web-side interface to the root-owned backup utility."""

import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import uuid
from datetime import datetime, timezone

from django.conf import settings


BACKUP_DIR = Path("/var/lib/sshvpn-panel/backups")
UPLOAD_DIR = Path("/var/lib/sshvpn-panel/restore-uploads")
BACKUP_NAME = re.compile(r"^sshpanel-(?:auto-)?\d{8}T\d{6}Z-[0-9a-f]{8}\.tar\.gz$")
MAX_UPLOAD_SIZE = 1024 * 1024 * 1024
# ShahanPanel dumps of a few thousand users are well under 1 MB.
MAX_SQL_SIZE = 50 * 1024 * 1024
SQL_DUMP_HEADER = re.compile(rb"\A\s*--\s*(?:MariaDB|MySQL) dump")


class BackupError(Exception):
    pass


def list_backups():
    if not BACKUP_DIR.is_dir():
        return []
    result = []
    for path in BACKUP_DIR.iterdir():
        if BACKUP_NAME.fullmatch(path.name) and path.is_file() and not path.is_symlink():
            stat = path.stat()
            result.append({"name": path.name, "size": stat.st_size,
                           "automatic": path.name.startswith("sshpanel-auto-"),
                           "created": datetime.fromtimestamp(stat.st_mtime, timezone.utc)})
    return sorted(result, key=lambda item: item["name"], reverse=True)


def call_backup(action, **fields):
    try:
        result = subprocess.run(
            ["sudo", "-n", "/usr/local/sbin/sshvpn-backup", action],
            input=json.dumps(fields), text=True, capture_output=True, timeout=360,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise BackupError("Backup service is unavailable or timed out.") from exc
    if result.returncode:
        raise BackupError(result.stderr.strip()[:300] or "Backup operation failed.")
    try:
        return json.loads(result.stdout)
    except ValueError as exc:
        raise BackupError("Backup service returned an invalid response.") from exc


def _shahan_converter():
    path = Path(settings.BASE_DIR) / "tools" / "shahan_to_user_import.py"
    spec = importlib.util.spec_from_file_location("shahan_to_user_import", path)
    if spec is None or not path.is_file():
        raise BackupError("The ShahanPanel converter is missing from this installation.")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def is_sql_dump(upload):
    """A MySQL/MariaDB dump (such as a ShahanPanel backup) rather than a panel archive."""
    head = next(upload.chunks(chunk_size=4096), b"")
    upload.seek(0)
    return bool(SQL_DUMP_HEADER.match(head)) or (upload.name or "").lower().endswith(".sql")


def convert_shahan_upload(upload):
    """Convert an uploaded ShahanPanel .sql backup into users-only import archive bytes.

    The SQL file is read in memory and never written to disk: besides the VPN
    users it holds the old panel's administrator password and bot token.
    """
    if upload.size > MAX_SQL_SIZE:
        raise BackupError("ShahanPanel backups larger than 50 MB are not supported.")
    data = b"".join(upload.chunks())
    try:
        source = data.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise BackupError("The .sql backup is not UTF-8 text.") from exc
    converter = _shahan_converter()
    try:
        users = converter.convert(source)
    except ValueError as exc:
        raise BackupError(f"This .sql file could not be converted as a ShahanPanel backup: {exc}") from exc
    return converter.build_archive(users)


def save_upload(upload):
    """Store an uploaded archive for the root helper and return its name.

    A ShahanPanel .sql backup is converted to a users-only import archive first.
    """
    if upload.size > MAX_UPLOAD_SIZE:
        raise BackupError("Backup upload exceeds the 1 GiB limit.")
    converted = convert_shahan_upload(upload) if is_sql_dump(upload) else None
    UPLOAD_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    name = f"restore-{uuid.uuid4().hex}.tar.gz"
    destination_path = UPLOAD_DIR / name
    try:
        with destination_path.open("xb") as destination:
            if converted is not None:
                destination.write(converted)
            else:
                size = 0
                for block in upload.chunks():
                    size += len(block)
                    if size > MAX_UPLOAD_SIZE:
                        raise BackupError("Backup upload exceeds the 1 GiB limit.")
                    destination.write(block)
    except Exception:
        destination_path.unlink(missing_ok=True)
        raise
    os.chmod(destination_path, 0o600)
    return name
