"""REST API v1 and its settings page."""

from datetime import timedelta
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.test import Client, TestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from . import api as api_module
from .api_tokens import create_token, digest
from .models import ApiToken, AuditEvent, PanelAppearance, VpnAccount
from .secrets import decrypt_password, encrypt_password
from .services import ProvisionError


class FakeHelper:
    """Stands in for the root helper (sudo sshvpnctl) and records every call."""

    def __init__(self):
        self.calls = []
        self.usage = {}
        self.policies = {}
        self.fail = {}
        self.port_status = None

    def __call__(self, action, username=None, password=None, **kwargs):
        self.calls.append((action, username, password, kwargs))
        if action in self.fail:
            raise ProvisionError(self.fail[action])
        if action == "usage-status":
            return json.dumps(self.usage)
        if action == "policy-status":
            return json.dumps(self.policies)
        if action == "port-current":
            return json.dumps({"port": 5656})
        if action == "port-status":
            return json.dumps(self.port_status)
        if action == "port-finalize":
            return json.dumps({"old": 5656, "new": 6000})
        if action == "web-status":
            return "null"
        if action == "web-stage":
            return json.dumps({"url": f"http://localhost:{kwargs['web_port']}{kwargs['web_path']}/", "same_port": False})
        return ""

    def actions(self, name=None):
        return [call for call in self.calls if name is None or call[0] == name]


@override_settings(ALLOWED_HOSTS=["localhost"])
class ApiTestCase(TestCase):
    scope = ApiToken.SCOPE_FULL

    def setUp(self):
        self.admin = get_user_model().objects.create_user("owner", password="correct-long-password", is_staff=True)
        self.token, self.plain = create_token(self.admin, "test", self.scope)
        self.helper = FakeHelper()
        patcher = patch("accounts.services.call_helper", side_effect=self.helper)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.client = Client(HTTP_HOST="localhost")

    def auth(self, token=None):
        return {"HTTP_AUTHORIZATION": f"Bearer {token or self.plain}"}

    def get(self, url, token=None, **extra):
        return self.client.get("/api/v1/" + url, **self.auth(token), **extra)

    def send(self, method, url, body=None, token=None):
        return getattr(self.client, method)("/api/v1/" + url, data=json.dumps(body) if body is not None else "",
                                            content_type="application/json", **self.auth(token))

    def make_account(self, username="alice", **fields):
        defaults = {"created_by": self.admin, "expires_at": timezone.now() + timedelta(days=10),
                    "max_connections": 2, "password_ciphertext": encrypt_password("secret-1")}
        defaults.update(fields)
        return VpnAccount.objects.create(username=username, **defaults)

    def assertError(self, response, status, code):
        self.assertEqual(response.status_code, status, response.content)
        self.assertEqual(response["Content-Type"], "application/json")
        body = response.json()
        self.assertEqual(body["error"]["code"], code, body)
        self.assertIsInstance(body["error"]["message"], str)
        return body["error"]


class AuthenticationTests(ApiTestCase):
    def test_missing_token_is_rejected_with_bearer_challenge(self):
        response = self.client.get("/api/v1/accounts")
        error = self.assertError(response, 401, "unauthorized")
        self.assertIn("Bearer", response["WWW-Authenticate"])
        self.assertIn("Authorization", error["message"])

    def test_signed_in_session_without_token_is_rejected(self):
        self.client.force_login(self.admin)
        self.assertError(self.client.get("/api/v1/accounts"), 401, "unauthorized")

    def test_wrong_malformed_and_query_string_tokens_are_rejected(self):
        self.assertError(self.get("accounts", token="svpn_" + "x" * 43), 401, "unauthorized")
        self.assertError(self.get("accounts", token="not-a-token"), 401, "unauthorized")
        self.assertError(self.client.get(f"/api/v1/accounts?token={self.plain}"), 401, "unauthorized")

    def test_only_digest_is_stored(self):
        self.token.refresh_from_db()
        self.assertEqual(self.token.token_hash, digest(self.plain))
        self.assertTrue(self.plain.startswith("svpn_"))
        self.assertEqual(len(self.plain), 48)
        self.assertFalse(ApiToken.objects.filter(token_hash=self.plain).exists())
        self.assertEqual(self.token.prefix, self.plain[:12])

    def test_revoked_and_expired_tokens_are_rejected(self):
        self.token.revoked_at = timezone.now()
        self.token.save()
        self.assertIn("revoked", self.assertError(self.get("accounts"), 401, "unauthorized")["message"])
        self.token.revoked_at = None
        self.token.expires_at = timezone.now() - timedelta(seconds=1)
        self.token.save()
        self.assertIn("expired", self.assertError(self.get("accounts"), 401, "unauthorized")["message"])

    def test_token_stops_working_when_owner_loses_staff_access(self):
        self.admin.is_staff = False
        self.admin.save()
        self.assertError(self.get("accounts"), 401, "unauthorized")
        self.admin.is_staff = True
        self.admin.is_active = False
        self.admin.save()
        self.assertError(self.get("accounts"), 401, "unauthorized")

    def test_allowed_ips_use_the_nginx_client_address(self):
        self.token.allowed_ips = ["203.0.113.0/24"]
        self.token.save()
        self.assertEqual(self.get("", HTTP_X_REAL_IP="203.0.113.9").status_code, 200)
        self.assertError(self.get("", HTTP_X_REAL_IP="198.51.100.1"), 403, "forbidden")
        # X-Real-IP is only trusted from the local proxy.
        self.assertError(self.get("", HTTP_X_REAL_IP="203.0.113.9", REMOTE_ADDR="198.51.100.1"),
                         403, "forbidden")

    def test_last_use_is_recorded(self):
        self.get("", HTTP_X_REAL_IP="203.0.113.7")
        self.token.refresh_from_db()
        self.assertIsNotNone(self.token.last_used_at)
        self.assertEqual(self.token.last_used_ip, "203.0.113.7")

    def test_unknown_endpoint_and_method_return_json(self):
        self.assertError(self.get("no/such/endpoint"), 404, "not_found")
        response = self.send("delete", "server")
        self.assertError(response, 405, "method_not_allowed")
        self.assertEqual(response["Allow"], "GET")

    def test_trailing_slash_is_accepted(self):
        self.assertEqual(self.get("accounts/").status_code, 200)
        self.assertEqual(self.get("server/").status_code, 200)
        self.assertError(self.get("accounts/ghost/"), 404, "not_found")

    @override_settings(DATA_UPLOAD_MAX_MEMORY_SIZE=100)
    def test_oversized_body_is_413(self):
        response = self.send("post", "accounts", {"username": "alice", "password": "x" * 500, "valid_days": 3})
        self.assertError(response, 413, "payload_too_large")

    def test_responses_are_not_cached(self):
        response = self.get("")
        self.assertIn("no-store", response["Cache-Control"])

    def test_invalid_json_body(self):
        response = self.client.post("/api/v1/accounts", data="{nope", content_type="application/json", **self.auth())
        self.assertError(response, 400, "invalid_json")
        response = self.client.post("/api/v1/accounts", data="[1]", content_type="application/json", **self.auth())
        self.assertError(response, 400, "invalid_json")
        response = self.client.post("/api/v1/accounts", data="a=b", content_type="text/plain", **self.auth())
        self.assertError(response, 415, "unsupported_media_type")

    def test_index_describes_token_and_every_endpoint(self):
        body = self.get("").json()
        self.assertEqual(body["token"]["scope"], "full")
        self.assertEqual(len(body["endpoints"]), len(api_module.ROUTES))
        extend = next(item for item in api_module.ROUTES if item.pattern == "accounts/<str:username>/extend")
        self.assertIn({"method": "POST", "path": "/api/v1/accounts/{username}/extend", "scope": "accounts",
                       "summary": extend.summary}, body["endpoints"])

    def test_openapi_document_lists_paths(self):
        spec = self.get("openapi.json").json()
        self.assertEqual(spec["openapi"], "3.0.3")
        self.assertIn("/accounts/{username}", spec["paths"])
        self.assertEqual(set(spec["paths"]["/accounts/{username}"]), {"get", "patch", "delete"})
        self.assertEqual(spec["paths"]["/accounts"]["post"]["x-required-scope"], "accounts")


class ScopeTests(ApiTestCase):
    scope = ApiToken.SCOPE_READ

    def test_read_token_can_read_but_not_write(self):
        self.make_account()
        self.assertEqual(self.get("accounts").status_code, 200)
        self.assertEqual(self.get("accounts/alice").status_code, 200)
        error = self.assertError(self.send("post", "accounts/alice/disable"), 403, "insufficient_scope")
        self.assertIn("'read'", error["message"])
        self.assertError(self.send("post", "accounts", {"username": "bob"}), 403, "insufficient_scope")
        self.assertEqual(self.helper.actions("disable"), [])

    def test_read_token_cannot_reveal_passwords(self):
        self.make_account()
        self.assertError(self.get("accounts?include=password"), 403, "insufficient_scope")
        self.assertError(self.get("accounts/alice/password"), 403, "insufficient_scope")
        self.assertNotIn("password", self.get("accounts/alice").json())

    def test_accounts_token_cannot_touch_server_settings_or_backups(self):
        token, plain = create_token(self.admin, "reseller", ApiToken.SCOPE_ACCOUNTS)
        self.assertEqual(self.get("accounts", token=plain).status_code, 200)
        self.assertError(self.get("backups", token=plain), 403, "insufficient_scope")
        self.assertError(self.send("post", "settings/ssh/stage", {"port": 6000}, token=plain), 403,
                         "insufficient_scope")
        self.assertError(self.send("put", "settings/admin-password", {}, token=plain), 403, "insufficient_scope")


class AccountReadTests(ApiTestCase):
    def test_list_in_dashboard_order_with_usage(self):
        self.make_account("bob", sort_order=2)
        self.make_account("alice", sort_order=1, traffic_limit_bytes=1000)
        self.helper.usage = {"alice": {"upload_bytes": 600, "download_bytes": 500, "connections": 1,
                                       "ips": ["203.0.113.5"]}}
        body = self.get("accounts").json()
        self.assertEqual([item["username"] for item in body["items"]], ["alice", "bob"])
        alice, bob = body["items"]
        self.assertEqual(alice["position"], 1)
        self.assertEqual(alice["usage"]["total_bytes"], 1100)
        self.assertEqual(alice["status"], "traffic_exhausted")
        self.assertTrue(alice["online"])
        self.assertEqual(bob["usage"]["total_bytes"], 0)
        self.assertFalse(bob["online"])
        self.assertEqual(body["connection"], {"host": "localhost", "ssh_port": 5656, "udpgw_port": 7302})
        self.assertNotIn("password", alice)

    def test_filters_search_and_pagination(self):
        self.make_account("alice", referral_note="from shop")
        self.make_account("bob", enabled=False)
        self.make_account("carol", expires_at=timezone.now() - timedelta(days=1))
        self.assertEqual([i["username"] for i in self.get("accounts?status=disabled").json()["items"]], ["bob"])
        self.assertEqual([i["username"] for i in self.get("accounts?status=expired").json()["items"]], ["carol"])
        self.assertEqual({i["username"] for i in self.get("accounts?status=inactive").json()["items"]},
                         {"bob", "carol"})
        self.assertEqual([i["username"] for i in self.get("accounts?search=SHOP").json()["items"]], ["alice"])
        page = self.get("accounts?limit=1&offset=1").json()
        self.assertEqual((page["total"], len(page["items"]), page["items"][0]["username"]), (3, 1, "bob"))
        self.assertError(self.get("accounts?status=nope"), 400, "invalid_request")
        self.assertError(self.get("accounts?limit=0"), 400, "invalid_request")

    def test_online_filter_needs_usage(self):
        self.make_account()
        self.helper.fail["usage-status"] = "counters down"
        self.assertError(self.get("accounts?status=online"), 503, "usage_unavailable")
        body = self.get("accounts").json()
        self.assertFalse(body["usage_available"])
        self.assertIsNone(body["items"][0]["usage"])

    def test_detail_password_and_not_found(self):
        self.make_account()
        body = self.get("accounts/alice?include=password").json()
        self.assertEqual(body["password"], "secret-1")
        self.assertEqual(body["max_connections"], 2)
        self.assertEqual(self.get("accounts/alice/password").json(), {"username": "alice", "password": "secret-1"})
        self.assertError(self.get("accounts/ghost"), 404, "not_found")
        self.assertError(self.get("accounts/Bad%20Name"), 404, "not_found")

    def test_pending_activation_is_synced_from_policy(self):
        self.make_account(expires_at=None, valid_days=30)
        self.assertEqual(self.get("accounts/alice").json()["status"], "pending_activation")
        activated = int(timezone.now().timestamp())
        self.helper.policies = {"alice": {"activated_at": activated, "expires_at": activated + 30 * 86400}}
        body = self.get("accounts/alice").json()
        self.assertEqual(body["status"], "active")
        self.assertIsNotNone(body["activated_at"])

    def test_connections_with_isp(self):
        self.make_account()
        self.helper.usage = {"alice": {"upload_bytes": 1, "download_bytes": 1, "connections": 2,
                                       "ips": ["203.0.113.5", None]}}
        with patch("accounts.api.lookup_isp", return_value="Example ISP") as lookup:
            body = self.get("accounts/alice/connections?isp=true").json()
        self.assertEqual(body["count"], 2)
        self.assertEqual(body["connections"], [{"ip": "203.0.113.5", "isp": "Example ISP"},
                                               {"ip": None, "isp": None}])
        lookup.assert_called_once_with("203.0.113.5")


class AccountWriteTests(ApiTestCase):
    def test_create_account(self):
        response = self.send("post", "accounts", {
            "username": "alice", "password": "p", "valid_days": 30, "max_connections": 1,
            "traffic_limit_gb": 1.5, "referral_note": "shop",
        })
        self.assertEqual(response.status_code, 201, response.content)
        body = response.json()
        self.assertEqual(body["username"], "alice")
        self.assertEqual(body["password"], "p")
        self.assertEqual(body["traffic_limit_bytes"], int(1.5 * 1024 ** 3))
        self.assertEqual(body["connection"]["ssh_port"], 5656)
        action, username, password, options = self.helper.actions("create")[0]
        self.assertEqual((username, password, options["max_connections"]), ("alice", "p", 1))
        self.assertIn("expires_at", options)
        account = VpnAccount.objects.get(username="alice")
        self.assertEqual(decrypt_password(account.password_ciphertext), "p")
        self.assertEqual(account.created_by, self.admin)
        event = AuditEvent.objects.get(action="create")
        self.assertEqual((event.username, event.api_token, event.actor, event.succeeded),
                         ("alice", self.token, self.admin, True))

    def test_create_first_connection_account(self):
        self.send("post", "accounts", {"username": "alice", "password": "p", "valid_days": 7,
                                       "start_on_first_connection": True})
        options = self.helper.actions("create")[0][3]
        self.assertEqual(options["valid_days"], 7)
        self.assertNotIn("expires_at", options)
        account = VpnAccount.objects.get()
        self.assertIsNone(account.expires_at)
        self.assertEqual(account.valid_days, 7)

    def test_create_validation(self):
        cases = [
            ({"password": "p", "valid_days": 3}, "username"),
            ({"username": "Alice", "password": "p", "valid_days": 3}, "username"),
            ({"username": "alice", "password": "", "valid_days": 3}, "password"),
            ({"username": "alice", "password": "a\nb", "valid_days": 3}, "password"),
            ({"username": "alice", "password": "p", "valid_days": "30"}, "valid_days"),
            ({"username": "alice", "password": "p", "valid_days": 0}, "valid_days"),
            ({"username": "alice", "password": "p", "valid_days": 3, "max_connections": True}, "max_connections"),
            ({"username": "alice", "password": "p", "valid_days": 3, "traffic_limit_gb": -1}, "traffic_limit_gb"),
            ({"username": "alice", "password": "p", "valid_days": 3, "colour": "red"}, "colour"),
        ]
        for body, field in cases:
            with self.subTest(body=body):
                error = self.assertError(self.send("post", "accounts", body), 400, "invalid_request")
                self.assertIn(field, error["fields"])
        self.assertEqual(self.helper.actions("create"), [])
        self.assertFalse(VpnAccount.objects.exists())

    def test_create_conflicts(self):
        self.make_account()
        self.assertError(self.send("post", "accounts", {"username": "alice", "password": "p", "valid_days": 3}),
                         409, "conflict")
        self.make_account("bob", referral_code="SHOP")
        error = self.assertError(self.send("post", "accounts", {"username": "carol", "password": "p",
                                                                "valid_days": 3, "referral_code": "shop"}),
                                 409, "conflict")
        self.assertIn("referral_code", error["fields"])

    def test_create_helper_failure_saves_nothing(self):
        self.helper.fail["create"] = "useradd failed"
        error = self.assertError(self.send("post", "accounts", {"username": "alice", "password": "p",
                                                                "valid_days": 3}), 502, "server_operation_failed")
        self.assertIn("useradd failed", error["message"])
        self.assertFalse(VpnAccount.objects.exists())
        self.assertFalse(AuditEvent.objects.get().succeeded)

    def test_update_account(self):
        self.make_account()
        response = self.send("patch", "accounts/alice", {"password": "new", "max_connections": 0,
                                                         "traffic_limit_gb": 2, "referral_note": "vip"})
        self.assertEqual(response.status_code, 200, response.content)
        self.assertEqual(set(response.json()["changed"]),
                         {"password", "max_connections", "traffic_limit_bytes", "referral_note"})
        action, username, password, options = self.helper.actions("update")[0]
        self.assertEqual((username, password, options["max_connections"], options["traffic_limit_bytes"]),
                         ("alice", "new", 0, 2 * 1024 ** 3))
        self.assertIsNone(options.get("expires_at"))
        account = VpnAccount.objects.get()
        self.assertIsNone(account.max_connections)
        self.assertEqual(decrypt_password(account.password_ciphertext), "new")
        self.assertEqual(account.referral_note, "vip")

    def test_update_note_only_does_not_call_helper(self):
        self.make_account()
        self.send("patch", "accounts/alice", {"referral_note": "x"})
        self.assertEqual(self.helper.actions("update"), [])

    def test_update_days_for_pending_account_changes_validity(self):
        self.make_account(expires_at=None, valid_days=10)
        self.send("patch", "accounts/alice", {"valid_days": 20})
        options = self.helper.actions("update")[0][3]
        self.assertEqual(options["valid_days"], 20)
        self.assertIsNone(options.get("expires_at"))
        self.assertEqual(VpnAccount.objects.get().valid_days, 20)

    def test_update_days_counts_from_now_for_active_account(self):
        self.make_account(expires_at=timezone.now() + timedelta(days=100))
        self.send("patch", "accounts/alice", {"valid_days": 5})
        expires = VpnAccount.objects.get().expires_at
        self.assertAlmostEqual((expires - timezone.now()).total_seconds(), 5 * 86400, delta=60)

    def test_update_validation_and_failure(self):
        self.make_account()
        self.assertError(self.send("patch", "accounts/alice", {}), 400, "invalid_request")
        self.assertError(self.send("patch", "accounts/alice", {"username": "x"}), 400, "invalid_request")
        self.helper.fail["update"] = "usermod failed"
        self.assertError(self.send("patch", "accounts/alice", {"max_connections": 5}), 502,
                         "server_operation_failed")
        self.assertEqual(VpnAccount.objects.get().max_connections, 2)
        self.assertFalse(AuditEvent.objects.get(action="update").succeeded)

    def test_extend_active_expired_and_pending(self):
        now = timezone.now()
        self.make_account("alice", expires_at=now + timedelta(days=10))
        self.make_account("bob", expires_at=now - timedelta(days=5))
        self.make_account("carol", expires_at=None, valid_days=10)
        for name in ("alice", "bob", "carol"):
            self.assertEqual(self.send("post", f"accounts/{name}/extend", {"days": 7}).status_code, 200)
        alice, bob, carol = (VpnAccount.objects.get(username=name) for name in ("alice", "bob", "carol"))
        self.assertAlmostEqual((alice.expires_at - now).total_seconds(), 17 * 86400, delta=60)
        self.assertAlmostEqual((bob.expires_at - now).total_seconds(), 7 * 86400, delta=60)
        self.assertEqual(carol.valid_days, 17)
        self.assertError(self.send("post", "accounts/alice/extend", {"days": 0}), 400, "invalid_request")
        self.assertError(self.send("post", "accounts/alice/extend", {}), 400, "invalid_request")

    def test_enable_disable(self):
        self.make_account()
        body = self.send("post", "accounts/alice/disable").json()
        self.assertEqual((body["enabled"], body["status"], body["changed"]), (False, "disabled", True))
        self.assertEqual(len(self.helper.actions("disable")), 1)
        self.assertFalse(self.send("post", "accounts/alice/disable").json()["changed"])
        self.assertEqual(len(self.helper.actions("disable")), 1)
        self.assertTrue(self.send("post", "accounts/alice/enable").json()["enabled"])

    def test_enable_expired_account_conflicts(self):
        self.make_account(enabled=False, expires_at=timezone.now() - timedelta(days=1))
        self.assertError(self.send("post", "accounts/alice/enable"), 409, "account_expired")
        self.assertEqual(self.helper.actions("enable"), [])

    def test_delete_reset_traffic_and_password(self):
        self.make_account()
        self.assertEqual(self.send("post", "accounts/alice/reset-traffic").status_code, 200)
        self.assertEqual(self.helper.actions("usage-reset")[0][1], "alice")
        self.assertEqual(self.send("put", "accounts/alice/password", {"password": "fresh"}).status_code, 200)
        self.assertEqual(self.helper.actions("password")[0][1:3], ("alice", "fresh"))
        self.assertEqual(decrypt_password(VpnAccount.objects.get().password_ciphertext), "fresh")
        self.assertError(self.send("put", "accounts/alice/password", {"password": ""}), 400, "invalid_request")
        self.assertEqual(self.send("delete", "accounts/alice").json(), {"deleted": "alice"})
        self.assertFalse(VpnAccount.objects.exists())
        self.assertEqual(self.helper.actions("delete")[0][1], "alice")
        self.assertEqual(set(AuditEvent.objects.values_list("action", flat=True)),
                         {"usage-reset", "password", "delete"})

    def test_move(self):
        for index, name in enumerate(("a1", "b1", "c1"), start=1):
            self.make_account(name, sort_order=index)
        self.assertEqual(self.send("post", "accounts/c1/move", {"move": "top"}).json()["position"], 1)
        self.assertEqual(self.send("post", "accounts/a1/move", {"position": 3}).json()["position"], 3)
        self.assertEqual([i["username"] for i in self.get("accounts").json()["items"]], ["c1", "b1", "a1"])
        self.assertError(self.send("post", "accounts/a1/move", {"position": 9}), 400, "invalid_request")
        self.assertError(self.send("post", "accounts/a1/move", {"move": "top", "position": 1}), 400,
                         "invalid_request")


class BulkTests(ApiTestCase):
    def test_bulk_create_generates_unique_passwords(self):
        response = self.send("post", "bulk/accounts", {"count": 3, "prefix": "user", "valid_days": 30,
                                                       "password_mode": "mixed", "password_length": 10})
        self.assertEqual(response.status_code, 201, response.content)
        body = response.json()
        self.assertEqual(body["created_count"], 3)
        passwords = [item["password"] for item in body["created"]]
        self.assertEqual(len(set(passwords)), 3)
        self.assertTrue(all(len(item) == 10 for item in passwords))
        self.assertEqual(VpnAccount.objects.count(), 3)
        self.assertEqual(AuditEvent.objects.filter(action="create", succeeded=True).count(), 3)

    def test_bulk_create_stops_at_failure(self):
        calls = {"count": 0}
        original = self.helper.__call__

        def flaky(action, *args, **kwargs):
            if action == "create":
                calls["count"] += 1
                if calls["count"] == 2:
                    raise ProvisionError("disk full")
            return original(action, *args, **kwargs)

        with patch("accounts.services.call_helper", side_effect=flaky):
            response = self.send("post", "bulk/accounts", {"count": 3, "prefix": "user", "valid_days": 30,
                                                           "password": "same"})
        self.assertEqual(response.status_code, 207)
        body = response.json()
        self.assertEqual(body["created_count"], 1)
        self.assertIn("disk full", body["failure"]["message"])
        self.assertEqual(VpnAccount.objects.count(), 1)

    def test_bulk_action_reports_each_account(self):
        self.make_account("alice")
        self.make_account("bob", enabled=False)
        body = self.send("post", "bulk/actions", {"action": "disable", "usernames": ["alice", "bob", "ghost"]}).json()
        self.assertEqual(body["counts"], {"ok": 1, "unchanged": 1, "error": 1})
        self.assertEqual([item["result"] for item in body["results"]], ["ok", "unchanged", "error"])
        body = self.send("post", "bulk/actions", {"action": "extend", "usernames": ["alice"], "days": 30}).json()
        self.assertEqual(body["counts"]["ok"], 1)
        self.assertError(self.send("post", "bulk/actions", {"action": "extend", "usernames": ["alice"]}), 400,
                         "invalid_request")
        self.assertError(self.send("post", "bulk/actions", {"action": "explode", "usernames": ["alice"]}), 400,
                         "invalid_request")
        self.assertError(self.send("post", "bulk/actions", {"action": "delete", "usernames": []}), 400,
                         "invalid_request")
        self.assertError(self.send("post", "bulk/actions", {"action": "delete",
                                                            "usernames": [f"u{i}" for i in range(101)]}),
                         400, "invalid_request")


class ServerAndSettingsTests(ApiTestCase):
    def test_server_info(self):
        self.make_account("alice")
        self.make_account("bob", enabled=False)
        with patch("accounts.api.get_system_metrics", return_value={"cpu": {"percent": 5, "detail": "x"}}):
            body = self.get("server").json()
        self.assertEqual(body["connection"]["ssh_port"], 5656)
        self.assertEqual(body["accounts"]["total"], 2)
        self.assertEqual(body["accounts"]["by_status"]["disabled"], 1)
        self.assertEqual(body["metrics"]["cpu"]["percent"], 5)

    def test_audit_log_with_source_filter(self):
        AuditEvent.objects.create(actor=self.admin, username="a", action="create", succeeded=True)
        AuditEvent.objects.create(actor=self.admin, username="b", action="delete", succeeded=True,
                                  api_token=self.token)
        body = self.get("audit?source=api").json()
        self.assertEqual(body["total"], 1)
        self.assertEqual(body["items"][0]["api_token"], {"id": self.token.pk, "name": "test"})
        self.assertEqual(self.get("audit?source=panel").json()["items"][0]["username"], "a")
        self.assertError(self.get("audit?source=fax"), 400, "invalid_request")

    def test_ssh_port_flow(self):
        self.assertEqual(self.get("settings/ssh").json()["port"], 5656)
        self.assertEqual(self.send("post", "settings/ssh/stage", {"port": 6000}).status_code, 200)
        self.assertEqual(self.helper.actions("port-stage")[0][3], {"port": 6000})
        self.assertEqual(self.send("post", "settings/ssh/finalize").json(), {"port": 6000})
        self.send("post", "settings/ssh/cancel")
        self.assertEqual(len(self.helper.actions("port-cancel")), 1)
        self.assertError(self.send("post", "settings/ssh/stage", {"port": 70000}), 400, "invalid_request")
        self.helper.fail["port-stage"] = "port busy"
        self.assertError(self.send("post", "settings/ssh/stage", {"port": 6001}), 502, "server_operation_failed")
        self.assertTrue(AuditEvent.objects.filter(action="port-stage", succeeded=False).exists())

    def test_web_address_change(self):
        body = self.send("put", "settings/web", {"path": "/new-panel", "port": 8080}).json()
        self.assertEqual(body["new_api_base"], "http://localhost:8080/new-panel/api/v1/")
        self.assertEqual(self.helper.actions("web-stage")[0][3], {"web_path": "/new-panel", "web_port": 8080})

    def test_language(self):
        self.assertEqual(self.send("put", "settings/language", {"language": "en"}).json(), {"language": "en"})
        self.assertEqual(PanelAppearance.objects.get().language, "en")
        self.assertError(self.send("put", "settings/language", {"language": "de"}), 400, "invalid_request")

    def test_admin_password(self):
        self.assertError(self.send("put", "settings/admin-password", {"current_password": "wrong",
                                                                     "new_password": "x"}), 403, "wrong_password")
        self.assertError(self.send("put", "settings/admin-password", {"current_password": "correct-long-password",
                                                                     "new_password": "123456"}), 400,
                         "invalid_request")
        response = self.send("put", "settings/admin-password", {"current_password": "correct-long-password",
                                                               "new_password": "brand-new"})
        self.assertEqual(response.status_code, 200)
        self.admin.refresh_from_db()
        self.assertTrue(self.admin.check_password("brand-new"))

    def test_telegram_requires_https(self):
        self.assertFalse(self.get("settings/telegram").json()["configured"])
        self.assertError(self.send("put", "settings/telegram", {"enabled": False}), 409, "https_required")

    def test_backups(self):
        with TemporaryDirectory() as directory:
            name = "sshpanel-20261129T000000Z-0123abcd.tar.gz"
            (Path(directory) / name).write_bytes(b"archive")
            with patch("accounts.api.BACKUP_DIR", Path(directory)), \
                 patch("accounts.backups.BACKUP_DIR", Path(directory)), \
                 patch("accounts.api.call_backup", return_value={"enabled": True, "time": "03:00"}) as backup:
                listing = self.get("backups").json()
                self.assertEqual(listing["items"][0]["name"], name)
                self.assertEqual(listing["items"][0]["size_bytes"], 7)
                download = self.get(f"backups/{name}")
                self.assertEqual(b"".join(download.streaming_content), b"archive")
                self.assertError(self.get("backups/sshpanel-bad.tar.gz"), 404, "not_found")
                self.assertError(self.send("post", "backups/restore", {"name": name}), 400, "invalid_request")
                backup.return_value = {"type": "full", "accounts": 3}
                body = self.send("post", "backups/restore", {"name": name, "confirm": True}).json()
                self.assertEqual(body["restored_accounts"], 3)
                backup.assert_called_with("restore", name=name, actor_id=self.admin.pk)
                backup.return_value = {"name": name}
                self.assertEqual(self.send("delete", f"backups/{name}").json(), {"removed": name})

    def test_restore_from_multipart_upload(self):
        from django.core.files.uploadedfile import SimpleUploadedFile
        with TemporaryDirectory() as directory:
            upload_dir = Path(directory)
            with patch("accounts.backups.UPLOAD_DIR", upload_dir), patch("accounts.api.UPLOAD_DIR", upload_dir), \
                 patch("accounts.api.call_backup", return_value={"type": "users", "accounts": 2,
                                                                 "recovery_backup": "r.tar.gz"}) as backup:
                archive = SimpleUploadedFile("users.tar.gz", b"archive-bytes", content_type="application/gzip")
                response = self.client.post("/api/v1/backups/restore", {"file": archive, "confirm": "yes"},
                                            **self.auth())
                self.assertEqual(response.status_code, 200, response.content)
                self.assertEqual(response.json(), {"type": "users", "imported_accounts": 2,
                                                   "recovery_backup": "r.tar.gz"})
                action, kwargs = backup.call_args.args[0], backup.call_args.kwargs
                self.assertEqual((action, kwargs["actor_id"]), ("restore", self.admin.pk))
                self.assertRegex(kwargs["name"], r"^restore-[0-9a-f]{32}\.tar\.gz$")
                # The uploaded file is removed once the helper is done with it.
                self.assertEqual(list(upload_dir.iterdir()), [])
                # Without confirmation nothing is uploaded or restored.
                backup.reset_mock()
                archive = SimpleUploadedFile("users.tar.gz", b"archive-bytes")
                response = self.client.post("/api/v1/backups/restore", {"file": archive}, **self.auth())
                self.assertError(response, 400, "invalid_request")
                backup.assert_not_called()

    def test_unexpected_error_is_hidden(self):
        with patch("accounts.api.get_system_metrics", side_effect=RuntimeError("secret detail")):
            response = self.get("server")
        error = self.assertError(response, 500, "server_error")
        self.assertNotIn("secret", error["message"])


@override_settings(ALLOWED_HOSTS=["localhost"])
class ApiSettingsPageTests(TestCase):
    def setUp(self):
        self.admin = get_user_model().objects.create_user("owner", password="correct-long-password", is_staff=True)
        self.client = Client(HTTP_HOST="localhost")
        self.client.force_login(self.admin)

    def test_create_shows_token_once_and_stores_digest(self):
        response = self.client.post(reverse("create_api_token"), {
            "name": "Shop bot", "scope": "accounts", "expires_in_days": "30", "allowed_ips": "203.0.113.5\n10.0.0.0/8",
        })
        self.assertEqual(response.status_code, 200)
        self.assertIn("no-store", response["Cache-Control"])
        token = ApiToken.objects.get()
        plain = response.context["new_api_token"]
        self.assertContains(response, plain)
        self.assertEqual(token.token_hash, digest(plain))
        self.assertEqual(token.scope, "accounts")
        self.assertEqual(token.allowed_ips, ["203.0.113.5/32", "10.0.0.0/8"])
        self.assertIsNotNone(token.expires_at)
        page = self.client.get(reverse("settings_api"))
        self.assertNotContains(page, plain)
        self.assertContains(page, token.prefix)
        self.assertTrue(AuditEvent.objects.filter(action="api-token-create", api_token=token).exists())

    def test_create_validation_keeps_form_values(self):
        response = self.client.post(reverse("create_api_token"), {"name": "x", "scope": "root",
                                                                  "allowed_ips": "nonsense"})
        self.assertFalse(ApiToken.objects.exists())
        self.assertContains(response, "Choose a valid access level.")
        response = self.client.post(reverse("create_api_token"), {"name": "x", "scope": "read",
                                                                  "allowed_ips": "nonsense"})
        self.assertContains(response, "Invalid IP address or network: nonsense")
        self.assertContains(response, 'value="x"')

    def test_revoke(self):
        token, plain = create_token(self.admin, "old", "read")
        response = self.client.post(reverse("revoke_api_token", args=[token.pk]))
        self.assertRedirects(response, reverse("settings_api"), fetch_redirect_response=False)
        token.refresh_from_db()
        self.assertIsNotNone(token.revoked_at)
        api = Client(HTTP_HOST="localhost")
        self.assertEqual(api.get("/api/v1/", HTTP_AUTHORIZATION=f"Bearer {plain}").status_code, 401)

    def test_settings_pages_link_to_api(self):
        self.assertContains(self.client.get(reverse("panel_settings")), reverse("settings_api"))
        page = self.client.get(reverse("settings_api"))
        self.assertContains(page, "http://localhost/api/v1/")
        self.assertContains(page, "API tokens and passwords travel unencrypted over HTTP.")

    def test_non_staff_cannot_manage_tokens(self):
        user = get_user_model().objects.create_user("plain", password="pw")
        client = Client(HTTP_HOST="localhost")
        client.force_login(user)
        client.post(reverse("create_api_token"), {"name": "x", "scope": "full"})
        self.assertFalse(ApiToken.objects.exists())

    def test_audit_log_names_api_token(self):
        token, _ = create_token(self.admin, "Shop bot", "read")
        AuditEvent.objects.create(actor=self.admin, username="alice", action="create", succeeded=True, api_token=token)
        self.assertContains(self.client.get(reverse("audit_log")), "(API: Shop bot)")
