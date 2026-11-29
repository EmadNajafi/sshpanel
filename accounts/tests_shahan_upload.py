"""Uploading a ShahanPanel .sql backup directly in Restore from file."""

import hashlib
import io
import json
from pathlib import Path
import tarfile
from tempfile import TemporaryDirectory
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import Client, TestCase, override_settings
from django.urls import reverse

from .api_tokens import create_token


COLUMNS = ("id", "username", "password", "email", "mobile", "multiuser", "startdate", "finishdate", "enable",
           "traffic", "referral", "info", "days", "telegramid", "userport", "usersub", "shadowport", "guid",
           "signbox", "signbox2")


def shahan_dump(rows):
    """A minimal MariaDB dump in ShahanPanel's layout, with made-up users."""
    schema = "CREATE TABLE `users` (\n" + ",\n".join(f"  `{name}` varchar(100) DEFAULT NULL" for name in COLUMNS) \
             + "\n) ENGINE=InnoDB;\n"
    values = ",\n".join("(" + ",".join("'" + str(value).replace("'", "\\'") + "'" for value in row) + ")"
                        for row in rows)
    return (" \n-- MariaDB dump 10.19  Distrib 10.11.14-MariaDB, for debian-linux-gnu (x86_64)\n--\n"
            "-- Host: localhost    Database: ShaHaN\n\n"
            "CREATE TABLE `setting` (`adminuser` varchar(100), `adminpassword` varchar(100), `tgtoken` varchar(100));\n"
            "INSERT INTO `setting` VALUES ('admin','old-admin-secret','12345:ABCDEF');\n"
            + schema + "INSERT INTO `users` VALUES\n" + values + ";\n").encode()


USERS = [
    (1, "ali", "pw-ali", "", "", "2", "2026-01-01", "2030-01-01", "true", "0", "shop", "", "30", "", "", "", "", "", "", ""),
    (2, "reza", "pw-reza", "", "", "1", "2026-01-01", "", "true", "", "", "", "30", "", "", "", "", "", "", ""),
    (3, "sara", "pw-sara", "", "", "0", "2025-01-01", "2025-06-01", "expired", "", "", "", "", "", "", "", "", "", "", ""),
]


def read_users_archive(path):
    with tarfile.open(path, "r:gz") as archive:
        assert sorted(archive.getnames()) == ["manifest.json", "users.json"]
        manifest = json.load(archive.extractfile("manifest.json"))
        payload = archive.extractfile("users.json").read()
    assert manifest["format"] == "sshpanel-user-import-v1"
    assert manifest["users_sha256"] == hashlib.sha256(payload).hexdigest()
    return manifest, json.loads(payload)


@override_settings(ALLOWED_HOSTS=["localhost"])
class ShahanUploadTests(TestCase):
    def setUp(self):
        self.admin = get_user_model().objects.create_user("owner", password="correct-long-password", is_staff=True)
        self.client = Client(HTTP_HOST="localhost")
        self.client.force_login(self.admin)
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.upload_dir = Path(directory.name)
        for target in ("accounts.backups.UPLOAD_DIR", "accounts.views.UPLOAD_DIR", "accounts.api.UPLOAD_DIR"):
            patcher = patch(target, self.upload_dir)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.seen = {}

    def fake_backup(self, action, **fields):
        """Stand-in for the root helper: inspect what it would receive."""
        path = self.upload_dir / fields["name"]
        self.seen["files"] = sorted(item.name for item in self.upload_dir.iterdir())
        self.seen["manifest"], self.seen["users"] = read_users_archive(path)
        return {"type": "users", "accounts": len(self.seen["users"]), "recovery_backup": "sshpanel-x.tar.gz"}

    def post(self, content, name="backup.sql"):
        return self.client.post(reverse("restore_backup"), {
            "backup_file": SimpleUploadedFile(name, content, content_type="application/sql"),
            "confirm_replace": "yes",
        })

    def test_sql_dump_is_converted_and_imported(self):
        with patch("accounts.views.call_backup", side_effect=self.fake_backup) as backup:
            response = self.post(shahan_dump(USERS))
        self.assertRedirects(response, reverse("backup_settings"), fetch_redirect_response=False)
        backup.assert_called_once()
        self.assertEqual(backup.call_args.kwargs["actor_id"], self.admin.pk)
        users = {item["username"]: item for item in self.seen["users"]}
        self.assertEqual(set(users), {"ali", "reza", "sara"})
        self.assertEqual(users["ali"]["password"], "pw-ali")
        self.assertIsNone(users["ali"]["traffic_limit_bytes"])  # "0" means unlimited
        self.assertEqual(users["reza"]["valid_days"], 30)       # validity starts on first connection
        self.assertFalse(users["sara"]["enabled"])              # expired in Shahan
        self.assertEqual(self.seen["manifest"]["source"], "ShahanPanel")
        # Only the converted archive reaches disk; it is removed after the import.
        self.assertEqual(len(self.seen["files"]), 1)
        self.assertTrue(self.seen["files"][0].endswith(".tar.gz"))
        self.assertEqual(list(self.upload_dir.iterdir()), [])
        stored = b"".join(path.read_bytes() for path in self.upload_dir.rglob("*") if path.is_file())
        self.assertNotIn(b"old-admin-secret", stored)

    def test_detected_by_content_even_without_sql_extension(self):
        with patch("accounts.views.call_backup", side_effect=self.fake_backup):
            self.post(shahan_dump(USERS), name="shahan-backup.txt")
        self.assertEqual(len(self.seen["users"]), 3)

    def test_unconvertible_sql_is_rejected_without_calling_the_helper(self):
        bad = shahan_dump([USERS[0][:9] + ("50",) + USERS[0][10:]])  # traffic with unknown unit
        with patch("accounts.views.call_backup") as backup:
            response = self.client.post(reverse("restore_backup"), {
                "backup_file": SimpleUploadedFile("bad.sql", bad), "confirm_replace": "yes",
            }, follow=True)
        self.assertNotIn("restore", [call.args[0] for call in backup.call_args_list])
        self.assertContains(response, "could not be converted as a ShahanPanel backup")
        self.assertEqual(list(self.upload_dir.iterdir()), [])
        with patch("accounts.views.call_backup") as backup:
            response = self.client.post(reverse("restore_backup"), {
                "backup_file": SimpleUploadedFile("other.sql", b"-- MySQL dump 10.13\nCREATE TABLE x (a int);\n"),
                "confirm_replace": "yes",
            }, follow=True)
        self.assertNotIn("restore", [call.args[0] for call in backup.call_args_list])
        self.assertContains(response, "could not be converted as a ShahanPanel backup")

    def test_regular_archive_is_stored_unchanged(self):
        archive = io.BytesIO()
        with tarfile.open(fileobj=archive, mode="w:gz") as tar:
            info = tarfile.TarInfo("manifest.json")
            info.size = 2
            tar.addfile(info, io.BytesIO(b"{}"))
        original = archive.getvalue()

        def check(action, **fields):
            self.assertEqual((self.upload_dir / fields["name"]).read_bytes(), original)
            return {"type": "users", "accounts": 0, "recovery_backup": "x"}

        with patch("accounts.views.call_backup", side_effect=check) as backup:
            self.post(original, name="sshpanel-backup.tar.gz")
        backup.assert_called_once()

    def test_api_restore_accepts_sql_dump(self):
        _, token = create_token(self.admin, "full", "full")
        api = Client(HTTP_HOST="localhost")
        with patch("accounts.api.call_backup", side_effect=self.fake_backup):
            response = api.post("/api/v1/backups/restore", {
                "file": SimpleUploadedFile("backup.sql", shahan_dump(USERS)), "confirm": "yes",
            }, HTTP_AUTHORIZATION=f"Bearer {token}")
        self.assertEqual(response.status_code, 200, response.content)
        self.assertEqual(response.json()["imported_accounts"], 3)

    def test_settings_page_offers_sql(self):
        with patch("accounts.views.call_backup", return_value={"enabled": False, "time": "03:00"}), \
             patch("accounts.views.list_backups", return_value=[]):
            page = self.client.get(reverse("backup_settings"))
        self.assertContains(page, "ShahanPanel .sql")
        self.assertContains(page, 'accept=".tar.gz,.sql,')
