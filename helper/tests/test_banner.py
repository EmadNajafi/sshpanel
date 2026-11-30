"""Per-user SSH banners: rendering, Persian dates and safe sshd configuration updates."""

from datetime import datetime
import importlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

for module_name in ("fcntl", "pwd", "grp"):
    try:
        importlib.import_module(module_name)
    except ImportError:  # Windows development host
        sys.modules[module_name] = types.ModuleType(module_name)
if not hasattr(sys.modules["fcntl"], "flock"):
    sys.modules["fcntl"].LOCK_EX = 2
    sys.modules["fcntl"].flock = lambda *_: None

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import sshvpn_banner as banner  # noqa: E402


def tehran(*args):
    return int(datetime(*args, tzinfo=banner.TEHRAN).timestamp())


POLICY = {"expires_at": tehran(2026, 12, 26, 23, 59, 59), "max_connections": 2, "valid_days": None,
          "activated_at": None, "traffic_limit_bytes": 50 * 1024 ** 3}
NOW = tehran(2026, 11, 29, 20, 10)


class JalaliTests(unittest.TestCase):
    def test_known_dates(self):
        self.assertEqual(banner.gregorian_to_jalali(2026, 12, 26), (1405, 10, 5))
        self.assertEqual(banner.gregorian_to_jalali(2026, 3, 21), (1405, 1, 1))
        self.assertEqual(banner.gregorian_to_jalali(2025, 3, 20), (1403, 12, 30))  # leap year
        self.assertEqual(banner.gregorian_to_jalali(2023, 9, 1), (1402, 6, 10))
        self.assertEqual(banner.gregorian_to_jalali(2024, 2, 29), (1402, 12, 10))


class ValuesTests(unittest.TestCase):
    def values(self, policy=POLICY, locked=False, usage=None, language="fa", now=NOW):
        usage = {"upload_bytes": 2 * 1024 ** 3, "download_bytes": 10 * 1024 ** 3} if usage is None else usage
        return banner.account_values("ir7009", policy, locked, usage, language, now)

    def test_active_account_like_the_panel(self):
        values = self.values()
        self.assertEqual(values["expiry"], "1405/10/05")
        self.assertEqual(values["days_left"], "27")  # same calendar rule as the panel and ShahanPanel
        self.assertEqual(values["status"], "✅ فعال")
        self.assertEqual(values["traffic_used"], "12.00 GB")
        self.assertEqual(values["traffic_limit"], "50.00 GB")
        self.assertEqual(values["traffic_left"], "38.00 GB")
        self.assertEqual(values["max_connections"], "2")

    def test_english_values_use_gregorian_dates(self):
        values = self.values(language="en")
        self.assertEqual(values["expiry"], "2026-12-26")
        self.assertEqual(values["status"], "✅ Active")

    def test_waiting_for_first_connection(self):
        policy = {**POLICY, "expires_at": None, "valid_days": 30}
        values = self.values(policy)
        self.assertEqual(values["expiry"], "30 روز پس از اولین اتصال")
        self.assertEqual(values["days_left"], "30")
        self.assertEqual(values["status"], "✅ در انتظار اولین اتصال")

    def test_unlimited(self):
        policy = {**POLICY, "expires_at": None, "max_connections": None, "traffic_limit_bytes": None}
        values = self.values(policy)
        self.assertEqual((values["expiry"], values["days_left"], values["traffic_limit"], values["traffic_left"],
                          values["max_connections"]), ("نامحدود",) * 5)

    def test_statuses(self):
        self.assertEqual(self.values(now=POLICY["expires_at"] + 1)["status"], "❌ منقضی شده")
        self.assertEqual(self.values(now=POLICY["expires_at"] + 1)["days_left"], "0")
        self.assertEqual(self.values(locked=True)["status"], "❌ غیرفعال")
        self.assertEqual(self.values(usage={"upload_bytes": 50 * 1024 ** 3, "download_bytes": 1})["status"],
                         "❌ حجم تمام شده")

    def test_unknown_usage(self):
        account = banner.account_values("ir7009", POLICY, False, None, "en", NOW)
        self.assertEqual((account["traffic_used"], account["traffic_left"]), ("Unknown", "Unknown"))


class RenderTests(unittest.TestCase):
    def test_only_whitelisted_placeholders_are_filled(self):
        values = {"username": "ir7009"}
        text = banner.render("{username} {username.__class__} {missing} {{x}}", values)
        self.assertEqual(text, "ir7009 {username.__class__} {missing} {{x}}\n")

    def test_strips_control_characters_and_caps_size(self):
        self.assertEqual(banner.render("a\x1b[31mb\x07", {}), "a[31mb\n")
        long = banner.render("ب" * 10000, {})
        self.assertLessEqual(len(long.encode()), banner.MAX_BANNER_BYTES + 1)

    def test_validation(self):
        with self.assertRaisesRegex(ValueError, "Unknown placeholder: {password}"):
            banner.validate_settings(True, "{password}", "fa")
        with self.assertRaisesRegex(ValueError, "control"):
            banner.validate_settings(True, "a\x1bb", "fa")
        with self.assertRaisesRegex(ValueError, "Enter"):
            banner.validate_settings(True, "  ", "fa")
        with self.assertRaises(ValueError):
            banner.validate_settings("yes", "x", "fa")
        with self.assertRaises(ValueError):
            banner.validate_settings(True, "x", "de")
        self.assertEqual(banner.validate_settings(False, "a\r\nb", "en")["template"], "a\nb")


class SyncTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        self.root = root
        self.include = root / "ssh-banners.conf"
        self.sshd_config = root / "sshd_config"
        self.sshd_config.write_text("Match Group sshvpn\n    ForceCommand /usr/sbin/nologin\n"
                                    f"    Include {self.include}\n")
        self.accounts = ["ali", "reza"]
        self.reloads = 0
        self.sshd_ok = True
        patches = {
            "SETTINGS": root / "banner.json", "BANNER_DIR": root / "banners", "SSHD_INCLUDE": self.include,
            "SSHD_CONFIG": self.sshd_config, "LOCK": root / "run" / "banner.lock",
        }
        for name, value in patches.items():
            patcher = patch.object(banner, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        for name, value in {
            "vpn_accounts": lambda: list(self.accounts),
            "read_policy": lambda username: dict(POLICY),
            "read_usage": lambda: {},
            "locked_accounts": lambda: set(),
        }.items():
            patcher = patch.object(banner, name, side_effect=value)
            patcher.start()
            self.addCleanup(patcher.stop)
        patcher = patch.object(banner.subprocess, "run", side_effect=self.fake_run)
        patcher.start()
        self.addCleanup(patcher.stop)
        fake_port = types.ModuleType("sshvpn_port")
        fake_port.reload_ssh = self.fake_reload
        patcher = patch.dict(sys.modules, {"sshvpn_port": fake_port})
        patcher.start()
        self.addCleanup(patcher.stop)

    def fake_run(self, args, **kwargs):
        return subprocess.CompletedProcess(args, 0 if self.sshd_ok else 255, "", "bad config")

    def fake_reload(self):
        self.reloads += 1

    def save(self, enabled=True, template="{username}: {days_left}"):
        return banner.save_settings(enabled, template, "fa")

    def test_enable_writes_files_and_reloads_once(self):
        result = self.save()
        self.assertEqual(result, {"accounts": 2, "reloaded": True})
        days = banner.days_remaining(POLICY["expires_at"], int(banner.time.time()))
        self.assertEqual((self.root / "banners" / "ali.txt").read_text(encoding="utf-8"), f"ali: {days}\n")
        content = self.include.read_text()
        self.assertIn("Match User ali\n    Banner ", content)
        self.assertIn("Match User reza\n", content)
        self.assertNotIn("Group", content.replace(banner.INCLUDE_HEADER, ""))
        self.assertEqual(self.reloads, 1)
        self.assertEqual(json.loads((self.root / "banner.json").read_text(encoding="utf-8"))["enabled"], True)

    def test_text_refresh_needs_no_reload(self):
        self.save()
        self.save(template="{username} · {status}")
        self.assertEqual(self.reloads, 1)
        self.assertIn("فعال", (self.root / "banners" / "ali.txt").read_text(encoding="utf-8"))
        banner.sync()
        self.assertEqual(self.reloads, 1)

    def test_account_set_change_reloads_and_removes_stale_files(self):
        self.save()
        self.accounts = ["ali"]
        self.assertEqual(banner.sync()["accounts"], 1)
        self.assertEqual(self.reloads, 2)
        self.assertNotIn("reza", self.include.read_text())
        self.assertFalse((self.root / "banners" / "reza.txt").exists())

    def test_disable_removes_everything(self):
        self.save()
        self.save(enabled=False)
        self.assertEqual(self.include.read_text(), banner.INCLUDE_HEADER)
        self.assertEqual(list((self.root / "banners").glob("*.txt")), [])

    def test_rejected_configuration_is_rolled_back(self):
        self.save()
        good = self.include.read_text()
        self.accounts = ["ali", "reza", "sara"]
        self.sshd_ok = False
        with self.assertRaisesRegex(RuntimeError, "previous one was kept"):
            banner.sync()
        self.assertEqual(self.include.read_text(), good)
        self.assertEqual(self.reloads, 1)

    def test_failed_save_keeps_previous_helper_settings(self):
        self.save(template="old {username}")
        before = (self.root / "banner.json").read_text(encoding="utf-8")
        self.accounts = ["ali", "reza", "sara"]
        self.sshd_ok = False
        with self.assertRaises(RuntimeError):
            self.save(template="new {username}")
        self.assertEqual((self.root / "banner.json").read_text(encoding="utf-8"), before)

    def test_failed_reload_is_retried_on_next_run(self):
        self.save()
        good = self.include.read_text()
        self.accounts = ["ali", "reza", "sara"]

        def broken_reload():
            raise RuntimeError("reload failed")

        with patch.object(sys.modules["sshvpn_port"], "reload_ssh", side_effect=broken_reload):
            with self.assertRaisesRegex(RuntimeError, "reload failed"):
                banner.sync()
        self.assertEqual(self.include.read_text(), good)  # unchanged, so the next run retries
        self.assertTrue(banner.sync()["reloaded"])
        self.assertIn("User sara", self.include.read_text())

    def test_no_reload_until_sshd_config_includes_the_file(self):
        self.sshd_config.write_text("Match Group sshvpn\n    ForceCommand /usr/sbin/nologin\n")
        self.save()
        self.assertTrue(self.include.exists())
        self.assertEqual(self.reloads, 0)
        self.assertFalse(banner.include_active())

    def test_default_text_has_no_emoji_except_the_status_icon(self):
        values = banner.account_values("ali", POLICY, False, {}, "fa", NOW)
        text = banner.render(banner.DEFAULT_TEMPLATE, values)
        self.assertTrue(text.startswith("کاربر: ali\nوضعیت: ✅ فعال\n"))
        self.assertEqual([char for char in text if ord(char) > 0x2000 and char not in "\u200c"], ["✅"])

    def test_old_default_text_follows_the_new_default(self):
        (self.root / "banner.json").write_text(json.dumps(
            {"enabled": True, "template": banner.LEGACY_DEFAULTS[0], "language": "fa"}), encoding="utf-8")
        self.assertEqual(banner.load_settings()["template"], banner.DEFAULT_TEMPLATE)
        banner.sync()
        self.assertNotIn("👤", (self.root / "banners" / "ali.txt").read_text(encoding="utf-8"))

    def test_defaults_when_never_configured(self):
        settings = banner.load_settings()
        self.assertFalse(settings["enabled"])
        self.assertEqual(banner.sync()["accounts"], 0)


if __name__ == "__main__":
    unittest.main()
