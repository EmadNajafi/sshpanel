"""Client connection address and NPV Tunnel import links."""

import base64
from datetime import timedelta
import json
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.test import Client, TestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from .api_tokens import create_token
from .client_links import (
    ConnectionHostError, connection_host, decode_npv_link, normalize_connection_host, npv_link, qr_svg,
    save_connection_host,
)
from .models import AuditEvent, ClientConnection, VpnAccount
from .secrets import encrypt_password
from .tests_api import FakeHelper


# Layout of a profile exported by NPV Tunnel itself (4-space indent, this key
# order, no trailing newline), with made-up connection values.
APP_EXPORT = """{
    "sshConfigType": "SSH-Direct",
    "sni": "",
    "tlsVersion": "DEFAULT",
    "httpProxy": "",
    "authenticateProxy": false,
    "proxyUsername": "",
    "proxyPassword": "",
    "payload": "",
    "dnsTTMode": "UDP",
    "dnsServer": "",
    "nameserver": "",
    "publicKey": "",
    "udpgwPort": 7300,
    "remarks": "testuser",
    "sshHost": "vpn.example.com",
    "sshPort": 2222,
    "sshUsername": "testuser",
    "sshPassword": "testpass",
    "udpgwTransparentDNS": true
}"""


class LinkFormatTests(TestCase):
    def test_link_matches_app_export_byte_for_byte(self):
        expected = "npvt-ssh://" + base64.b64encode(APP_EXPORT.encode()).decode()
        self.assertEqual(npv_link("testuser", "testpass", "vpn.example.com", 2222, 7300), expected)

    def test_round_trip_and_special_characters(self):
        link = npv_link("ali", 'p"a\\s s', "203.0.113.5", 5656, 7302)
        profile = decode_npv_link(link)
        self.assertEqual((profile["sshPassword"], profile["sshPort"], profile["udpgwPort"], profile["remarks"]),
                         ('p"a\\s s', 5656, 7302, "ali"))
        self.assertIsNone(npv_link("ali", None, "h.example", 1, 2))
        self.assertIsNone(npv_link("ali", "", "h.example", 1, 2))

    def test_qr_svg(self):
        svg = qr_svg(npv_link("testuser", "testpass", "vpn.example.com", 2222, 7300))
        self.assertTrue(svg.startswith("<svg"))


def mp_str(text):
    data = text.encode()
    return bytes([0xA0 | len(data)]) + data


class RocketLinkTests(TestCase):
    """Rocket Tunnel: https://rcktnl.site/i/ + urlquote(b64(version LE16 + zlib(msgpack)))."""

    # Byte layout of a profile exported by Rocket Tunnel, written out by hand
    # (map16 everywhere, numeric string keys) with made-up values.
    EXPECTED_PAYLOAD = (
        b"\x91\xde\x00\x09"
        + mp_str("0") + mp_str("ssh_direct")
        + mp_str("1") + mp_str("testuser")
        + mp_str("2") + mp_str("vpn.example.com")
        + mp_str("3") + b"\xcd\x08\xae"  # 2222
        + mp_str("4") + mp_str("testuser")
        + mp_str("5") + mp_str("testpass")
        + mp_str("6") + b"\xde\x00\x02" + mp_str("hostname") + mp_str("127.0.0.1") + mp_str("port") + b"\xcd\x1c\x86"
        + mp_str("9") + mp_str("password")
        + mp_str("18") + b"\xc3"
    )

    def test_payload_matches_app_layout(self):
        from .client_links import ROCKET_PREFIX, rocket_link
        import urllib.parse
        import zlib
        link = rocket_link("testuser", "testpass", "vpn.example.com", 2222, 7302)
        self.assertTrue(link.startswith(ROCKET_PREFIX))
        token = link[len(ROCKET_PREFIX):]
        self.assertNotRegex(token, r"[+/=]")  # Base64 specials are percent-encoded, as in app links.
        raw = base64.b64decode(urllib.parse.unquote(token))
        self.assertEqual(raw[:2], b"\x05\x00")
        self.assertEqual(zlib.decompress(raw[2:]), self.EXPECTED_PAYLOAD)

    def test_round_trip_unicode_and_long_values(self):
        from .client_links import decode_rocket_link, rocket_link
        long_password = "p" * 40 + "ü"
        profile = decode_rocket_link(rocket_link("ali", long_password, "203.0.113.5", 5656, 7300))
        self.assertEqual((profile["5"], profile["3"], profile["6"]["port"], profile["1"]),
                         (long_password, 5656, 7300, "ali"))
        self.assertIsNone(rocket_link("ali", "", "h.example", 1, 2))

    def test_client_links_lists_both_apps(self):
        from .client_links import client_links, decode_rocket_link
        links = client_links("ali", "pw", "h.example.com", 22, 7302)
        self.assertEqual(set(links), {"npv_tunnel", "rocket_tunnel"})
        self.assertEqual(decode_npv_link(links["npv_tunnel"])["sshHost"], "h.example.com")
        self.assertEqual(decode_rocket_link(links["rocket_tunnel"])["2"], "h.example.com")


class ConnectionHostTests(TestCase):
    def test_valid_hosts_are_normalized(self):
        for raw, expected in (("VPN.Example.com", "vpn.example.com"), (" ir.stellarlink.ir. ", "ir.stellarlink.ir"),
                              ("203.0.113.5", "203.0.113.5"), ("[2001:db8::1]", "2001:db8::1"), ("", "")):
            self.assertEqual(normalize_connection_host(raw), expected)

    def test_invalid_hosts_are_rejected(self):
        for raw in ("http://vpn.example.com", "vpn.example.com:22", "vpn.example.com/x", "localhost", "a..b",
                    "-a.example.com", "x" * 64 + ".com", "1.2.3", "has space.com"):
            with self.subTest(raw=raw), self.assertRaises(ConnectionHostError):
                normalize_connection_host(raw)

    @override_settings(ALLOWED_HOSTS=["panel.example.com"])
    def test_default_and_saved_host(self):
        self.assertEqual(connection_host(), "panel.example.com")
        save_connection_host("ir.example.com")
        self.assertEqual(connection_host(), "ir.example.com")
        save_connection_host("")
        self.assertEqual(connection_host(), "panel.example.com")


@override_settings(ALLOWED_HOSTS=["localhost"], VPN_UDPGW_PORT=7302)
class PanelTests(TestCase):
    def setUp(self):
        self.admin = get_user_model().objects.create_user("owner", password="correct-long-password", is_staff=True)
        self.client = Client(HTTP_HOST="localhost")
        self.client.force_login(self.admin)
        self.helper = FakeHelper()
        for target in ("accounts.services.call_helper", "accounts.views.call_helper", "accounts.telegram_bot.call_helper"):
            patcher = patch(target, side_effect=self.helper)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.account = VpnAccount.objects.create(
            username="alice", created_by=self.admin, expires_at=timezone.now() + timedelta(days=5),
            password_ciphertext=encrypt_password("secret-1"))

    def test_settings_save_connection_address(self):
        response = self.client.post(reverse("save_connection_address"), {"host": "IR.Example.com"})
        self.assertRedirects(response, reverse("settings_ssh"), fetch_redirect_response=False)
        self.assertEqual(ClientConnection.objects.get(pk=1).host, "ir.example.com")
        self.assertTrue(AuditEvent.objects.filter(action="connection-host").exists())
        page = self.client.get(reverse("settings_ssh"))
        self.assertContains(page, 'value="ir.example.com"')
        self.client.post(reverse("save_connection_address"), {"host": "http://bad"})
        self.assertEqual(ClientConnection.objects.get(pk=1).host, "ir.example.com")

    def test_dashboard_uses_connection_address(self):
        save_connection_host("ir.example.com")
        page = self.client.get(reverse("dashboard"))
        self.assertContains(page, 'data-ssh-host="ir.example.com"')
        self.assertContains(page, reverse("account_npv", args=[self.account.pk]))

    def test_npv_endpoint(self):
        save_connection_host("ir.example.com")
        response = self.client.get(reverse("account_npv", args=[self.account.pk]))
        self.assertEqual(response.status_code, 200)
        self.assertIn("no-store", response["Cache-Control"])
        body = response.json()
        profile = decode_npv_link(body["link"])
        self.assertEqual((profile["sshHost"], profile["sshPort"], profile["sshUsername"], profile["sshPassword"],
                          profile["udpgwPort"]), ("ir.example.com", 5656, "alice", "secret-1", 7302))
        self.assertTrue(body["qr_svg"].startswith("<svg"))

    def test_npv_endpoint_without_password(self):
        self.account.password_ciphertext = ""
        self.account.save()
        self.assertEqual(self.client.get(reverse("account_npv", args=[self.account.pk])).status_code, 409)

    def test_npv_endpoint_requires_staff(self):
        self.client.logout()
        response = self.client.get(reverse("account_npv", args=[self.account.pk]))
        self.assertEqual(response.status_code, 302)

    def test_bulk_result_includes_links(self):
        self.client.get(reverse("dashboard"))
        token = self.client.session["bulk_create_token"]
        response = self.client.post(reverse("bulk_create_accounts"), {
            "batch_token": token, "count": 2, "prefix": "user", "start_number": 1000, "password_mode": "digits",
            "password_length": 8, "max_connections": 1, "valid_days": 30,
        })
        self.assertEqual(response.status_code, 200)
        created = response.context["created"]
        self.assertEqual(len(created), 2)
        from .client_links import decode_rocket_link
        for item in created:
            self.assertEqual(decode_npv_link(item["npv_link"])["sshPassword"], item["password"])
            self.assertEqual(decode_rocket_link(item["rocket_link"])["5"], item["password"])
            self.assertContains(response, item["npv_link"])
            self.assertContains(response, item["rocket_link"])

    def test_telegram_user_text_includes_links(self):
        from accounts.telegram_bot import user_text
        from .client_links import decode_rocket_link
        save_connection_host("ir.example.com")
        text = user_text("alice")
        self.assertIn("هاست: ir.example.com", text)
        lines = text.split("\n")
        npv = next(line for line in lines if line.startswith("npvt-ssh://"))
        rocket = next(line for line in lines if line.startswith("https://rcktnl.site/i/"))
        self.assertEqual(decode_npv_link(npv)["sshPassword"], "secret-1")
        self.assertEqual(decode_rocket_link(rocket)["2"], "ir.example.com")

    def test_dialog_endpoint_returns_both_apps(self):
        from .client_links import decode_rocket_link
        body = self.client.get(reverse("account_npv", args=[self.account.pk])).json()
        self.assertEqual(set(body["apps"]), {"npv_tunnel", "rocket_tunnel"})
        rocket = decode_rocket_link(body["apps"]["rocket_tunnel"]["link"])
        self.assertEqual((rocket["4"], rocket["5"], rocket["6"]["port"]), ("alice", "secret-1", 7302))
        self.assertTrue(body["apps"]["rocket_tunnel"]["qr_svg"].startswith("<svg"))
        self.assertEqual(body["link"], body["apps"]["npv_tunnel"]["link"])
        page = self.client.get(reverse("dashboard"))
        self.assertContains(page, 'data-client-app="rocket_tunnel"')


@override_settings(ALLOWED_HOSTS=["localhost"], VPN_UDPGW_PORT=7302)
class ApiTests(TestCase):
    def setUp(self):
        self.admin = get_user_model().objects.create_user("owner", password="pw", is_staff=True)
        self.helper = FakeHelper()
        patcher = patch("accounts.services.call_helper", side_effect=self.helper)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.client = Client(HTTP_HOST="localhost")
        _, self.full = create_token(self.admin, "full", "full")
        _, self.read = create_token(self.admin, "read", "read")
        VpnAccount.objects.create(username="alice", created_by=self.admin, password_ciphertext=encrypt_password("pw1"),
                                  expires_at=timezone.now() + timedelta(days=5))
        save_connection_host("ir.example.com")

    def call(self, method, url, token, body=None):
        return getattr(self.client, method)("/api/v1/" + url, data=json.dumps(body) if body is not None else "",
                                            content_type="application/json", HTTP_AUTHORIZATION=f"Bearer {token}")

    def test_connection_uses_saved_address(self):
        self.assertEqual(self.call("get", "server", self.read).json()["connection"]["host"], "ir.example.com")

    def test_links_only_with_passwords(self):
        self.assertNotIn("npv_link", self.call("get", "accounts/alice", self.full).json())
        body = self.call("get", "accounts/alice?include=password", self.full).json()
        self.assertEqual(decode_npv_link(body["npv_link"])["sshHost"], "ir.example.com")
        items = self.call("get", "accounts?include=password", self.full).json()["items"]
        self.assertEqual(decode_npv_link(items[0]["npv_link"])["sshPassword"], "pw1")

    def test_npv_endpoint_and_scope(self):
        body = self.call("get", "accounts/alice/npv?qr=svg", self.full).json()
        self.assertEqual(decode_npv_link(body["npv_link"])["sshUsername"], "alice")
        self.assertTrue(body["qr_svg"].startswith("<svg"))
        self.assertEqual(self.call("get", "accounts/alice/npv", self.read).status_code, 403)
        self.assertEqual(self.call("get", "accounts/alice/npv?qr=png", self.full).status_code, 400)

    def test_create_and_bulk_return_links(self):
        body = self.call("post", "accounts", self.full, {"username": "bob", "password": "pw2", "valid_days": 3}).json()
        self.assertEqual(decode_npv_link(body["npv_link"])["sshPassword"], "pw2")
        body = self.call("post", "bulk/accounts", self.full, {"count": 2, "prefix": "u", "valid_days": 3}).json()
        for item in body["created"]:
            self.assertEqual(decode_npv_link(item["npv_link"])["sshPassword"], item["password"])

    def test_rocket_links_in_api(self):
        from .client_links import decode_rocket_link
        body = self.call("get", "accounts/alice?include=password", self.full).json()
        self.assertEqual(decode_rocket_link(body["rocket_link"])["5"], "pw1")
        self.assertNotIn("rocket_link", self.call("get", "accounts/alice", self.full).json())
        body = self.call("post", "bulk/accounts", self.full, {"count": 1, "prefix": "r", "valid_days": 3}).json()
        self.assertEqual(decode_rocket_link(body["created"][0]["rocket_link"])["5"], body["created"][0]["password"])
        body = self.call("get", "accounts/alice/links?qr=svg", self.full).json()
        self.assertEqual(decode_rocket_link(body["apps"]["rocket_tunnel"]["link"])["2"], "ir.example.com")
        self.assertTrue(body["apps"]["npv_tunnel"]["qr_svg"].startswith("<svg"))
        self.assertEqual(self.call("get", "accounts/alice/links", self.read).status_code, 403)

    def test_connection_setting(self):
        self.assertEqual(self.call("get", "settings/connection", self.read).json()["configured"], "ir.example.com")
        body = self.call("put", "settings/connection", self.full, {"host": None}).json()
        self.assertEqual((body["host"], body["configured"]), ("localhost", None))
        self.assertEqual(self.call("put", "settings/connection", self.full, {"host": "a:b"}).status_code, 400)
        self.assertEqual(self.call("put", "settings/connection", self.read, {"host": "x.example"}).status_code, 403)
