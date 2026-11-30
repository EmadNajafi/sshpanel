"""SSH banner settings in the panel and the API."""

import json
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.test import Client, TestCase, override_settings
from django.urls import reverse

from .api_tokens import create_token
from .models import SshBanner, VpnAccount
from .services import ProvisionError
from .ssh_banner import DEFAULT_TEMPLATE


STATUS = {"enabled": True, "template": "x", "language": "fa", "include_active": True, "accounts": 2,
          "placeholders": [], "preview": {"username": "ali", "text": "کاربر: ali\nانقضا: 1405/10/05\n"}}


class FakeHelper:
    def __init__(self, fail_set=False):
        self.calls = []
        self.fail_set = fail_set

    def __call__(self, action, **fields):
        self.calls.append((action, fields))
        if action == "banner-set":
            if self.fail_set:
                raise ProvisionError("SSH rejected the banner configuration; the previous one was kept.")
            return json.dumps({"accounts": 2, "reloaded": True})
        if action == "banner-status":
            return json.dumps(STATUS)
        if action == "port-status":
            return "null"
        raise AssertionError(action)

    def sets(self):
        return [fields for action, fields in self.calls if action == "banner-set"]


@override_settings(ALLOWED_HOSTS=["localhost"])
class BannerSettingsTests(TestCase):
    def setUp(self):
        self.admin = get_user_model().objects.create_user("owner", password="correct-long-password", is_staff=True)
        self.client = Client(HTTP_HOST="localhost")
        self.client.force_login(self.admin)

    def post(self, helper, **data):
        with patch("accounts.ssh_banner.call_helper", side_effect=helper):
            return self.client.post(reverse("save_ssh_banner"), data, follow=True)

    def get_page(self):
        helper = FakeHelper()
        with patch("accounts.ssh_banner.call_helper", side_effect=helper), \
             patch("accounts.views.call_helper", side_effect=helper), \
             patch("accounts.views.get_ssh_port", return_value=22):
            return self.client.get(reverse("settings_ssh"))

    def test_page_shows_default_template_while_off(self):
        page = self.get_page()
        self.assertContains(page, 'id="ssh-banner"')
        self.assertContains(page, "{username}")
        self.assertContains(page, "مصرف: {traffic_used} از {traffic_limit}")  # default text in the textarea
        self.assertNotContains(page, "1405/10/05")  # no preview while off

    def test_page_shows_preview_when_on(self):
        SshBanner.objects.create(pk=1, enabled=True, template="{username}", language="fa")
        page = self.get_page()
        self.assertContains(page, "1405/10/05")  # preview from the helper
        self.assertContains(page, "2 users")
        self.assertContains(page, 'name="enabled" value="yes" checked')

    def test_save_stores_and_applies(self):
        helper = FakeHelper()
        response = self.post(helper, enabled="yes", template="{username}\r\n{expiry}", language="fa")
        self.assertContains(response, "SSH banner settings saved.")
        row = SshBanner.objects.get(pk=1)
        self.assertEqual((row.enabled, row.template, row.language), (True, "{username}\n{expiry}", "fa"))
        self.assertEqual(helper.sets(), [{"enabled": True, "template": "{username}\n{expiry}", "language": "fa"}])

    def test_unchecked_box_disables(self):
        helper = FakeHelper()
        self.post(helper, template=DEFAULT_TEMPLATE, language="en")
        self.assertFalse(SshBanner.objects.get(pk=1).enabled)
        self.assertIs(helper.sets()[0]["enabled"], False)

    def test_invalid_template_is_rejected_without_calling_the_helper(self):
        helper = FakeHelper()
        response = self.post(helper, enabled="yes", template="{password}", language="fa")
        self.assertContains(response, "Unknown placeholder: {password}.")
        self.assertFalse(SshBanner.objects.exists())
        self.assertEqual(helper.sets(), [])

    def test_helper_failure_keeps_previous_settings(self):
        SshBanner.objects.create(pk=1, enabled=False, template="old", language="fa")
        response = self.post(FakeHelper(fail_set=True), enabled="yes", template="new {username}", language="fa")
        self.assertContains(response, "previous one was kept")
        row = SshBanner.objects.get(pk=1)
        self.assertEqual((row.enabled, row.template), (False, "old"))

    def test_full_restore_reapplies_banner_from_restored_database(self):
        SshBanner.objects.create(pk=1, enabled=True, template="{username}", language="en")
        helper = FakeHelper()
        from django.core.files.uploadedfile import SimpleUploadedFile
        with patch("accounts.views.save_upload", return_value="x.tar.gz"), \
             patch("accounts.views.call_backup", return_value={"type": "full", "accounts": 3}), \
             patch("accounts.ssh_banner.call_helper", side_effect=helper):
            self.client.post(reverse("restore_backup"), {
                "backup_file": SimpleUploadedFile("b.tar.gz", b"x"), "confirm_replace": "yes"})
        self.assertEqual(helper.sets(), [{"enabled": True, "template": "{username}", "language": "en"}])

    def test_stored_old_default_is_migrated_and_shown_as_new_default(self):
        from importlib import import_module
        from django.apps import apps as django_apps
        from .ssh_banner import LEGACY_DEFAULTS, current_settings
        migration = import_module("accounts.migrations.0016_ssh_banner_plain_default")
        SshBanner.objects.create(pk=1, enabled=True, template=LEGACY_DEFAULTS[0], language="fa")
        self.assertEqual(current_settings()["template"], DEFAULT_TEMPLATE)
        migration.forwards(django_apps, None)
        self.assertEqual(SshBanner.objects.get(pk=1).template, DEFAULT_TEMPLATE)
        SshBanner.objects.filter(pk=1).update(template="my own text {username}")
        migration.forwards(django_apps, None)
        self.assertEqual(SshBanner.objects.get(pk=1).template, "my own text {username}")

    def test_restore_of_backup_without_banner_settings_turns_banners_off(self):
        # An older backup has no banner row (restore migrates, leaving the table empty).
        helper = FakeHelper()
        with patch("accounts.ssh_banner.call_helper", side_effect=helper):
            from .ssh_banner import push_banner
            push_banner()
            with patch("accounts.ssh_banner.SshBanner.objects.filter", side_effect=RuntimeError("db down")):
                push_banner()
        self.assertEqual([fields["enabled"] for fields in helper.sets()], [False, False])


@override_settings(ALLOWED_HOSTS=["localhost"])
class BannerApiTests(TestCase):
    def setUp(self):
        self.admin = get_user_model().objects.create_user("owner", password="correct-long-password", is_staff=True)
        _, self.token = create_token(self.admin, "full", "full")
        _, self.read_token = create_token(self.admin, "read", "read")
        self.client = Client(HTTP_HOST="localhost")

    def call(self, method, body=None, token=None, query=""):
        kwargs = {"HTTP_AUTHORIZATION": f"Bearer {token or self.token}"}
        if body is not None:
            kwargs.update(data=json.dumps(body), content_type="application/json")
        return getattr(self.client, method)("/api/v1/settings/banner" + query, **kwargs)

    def test_get_and_put(self):
        helper = FakeHelper()
        with patch("accounts.ssh_banner.call_helper", side_effect=helper):
            response = self.call("get")
            self.assertEqual(response.status_code, 200, response.content)
            self.assertEqual(response.json()["template"], DEFAULT_TEMPLATE)
            self.assertEqual(response.json()["preview"]["username"], "ali")
            response = self.call("put", {"enabled": True})
            self.assertEqual(response.status_code, 200, response.content)
        # Omitted fields keep their current values.
        self.assertEqual(helper.sets(), [{"enabled": True, "template": DEFAULT_TEMPLATE, "language": "fa"}])

    def test_validation_errors(self):
        with patch("accounts.ssh_banner.call_helper", side_effect=FakeHelper()):
            response = self.call("put", {"enabled": "yes"})
            self.assertEqual(response.status_code, 400)
            self.assertEqual(response.json()["error"]["fields"], {"enabled": "invalid"})
            response = self.call("put", {"template": "{secret}"})
            self.assertEqual(response.status_code, 400)
            response = self.call("put", {"colour": "red"})
            self.assertEqual(response.status_code, 400)

    def test_helper_failure_is_reported(self):
        with patch("accounts.ssh_banner.call_helper", side_effect=FakeHelper(fail_set=True)):
            response = self.call("put", {"enabled": True})
        self.assertEqual(response.status_code, 502)
        self.assertFalse(SshBanner.objects.exists())

    def test_preview_for_unknown_user_and_scope(self):
        with patch("accounts.ssh_banner.call_helper", side_effect=FakeHelper()):
            self.assertEqual(self.call("get", query="?username=ghost").status_code, 404)
            VpnAccount.objects.create(username="ali", created_by=self.admin)
            self.assertEqual(self.call("get", query="?username=ali").status_code, 200)
            self.assertEqual(self.call("get", token=self.read_token).status_code, 403)
