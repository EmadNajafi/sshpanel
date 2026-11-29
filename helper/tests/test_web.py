import importlib.util
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch


spec = importlib.util.spec_from_file_location("sshvpn_web", Path(__file__).resolve().parents[1] / "sshvpn_web.py")
web = importlib.util.module_from_spec(spec)
spec.loader.exec_module(web)


class WebAddressTests(unittest.TestCase):
    def test_validates_path_and_port(self):
        self.assertEqual(web.web_path("/private-42/"), "/private-42")
        self.assertEqual(web.web_path("/"), "")
        for bad in ("/two/parts", "/../../etc", "/a b", "/a;return 200"):
            with self.assertRaises(ValueError):
                web.web_path(bad)
        for bad in (0, 22, 443, 1023, 65536, "8080", True):
            with self.assertRaises(ValueError):
                web.web_port(bad)
        self.assertEqual(web.web_port(80), 80)
        self.assertEqual(web.web_port(18080), 18080)
        self.assertEqual(web.web_port(443, tls=True), 443)
        with self.assertRaises(ValueError):
            web.web_port(80, tls=True)

    def test_nginx_config_routes_only_under_selected_path(self):
        config = web.nginx_config("65.20.109.66", 18080, "/private-42")
        self.assertIn("listen 18080;", config)
        self.assertIn("location /private-42/static/", config)
        self.assertIn("location = /private-42/login/", config)
        self.assertIn("location /private-42/", config)
        self.assertIn("location / { return 444; }", config)
        self.assertIn("if ($host != $server_name) { return 444; }", config)
        self.assertIn("proxy_intercept_errors on;", config)
        self.assertIn("error_page 404 = @sshvpn_no_response;", config)
        self.assertIn("server_tokens off;", config)
        self.assertIn("proxy_pass http://127.0.0.1:8000/;", config)
        self.assertNotIn("location = /login/", config)
        # REST API errors (including 404) must reach clients instead of a dropped connection.
        api = config[config.index("location /private-42/api/v1/ {"):]
        api = api[:api.index("}")]
        self.assertIn("proxy_intercept_errors off;", api)
        self.assertIn("proxy_pass http://127.0.0.1:8000/api/v1/;", api)
        self.assertLess(config.index("location /private-42/api/v1/"), config.index("location /private-42/ {"))

    def test_api_location_at_root_path(self):
        config = web.nginx_config("example.com", 80, "")
        self.assertIn("location /api/v1/ {", config)

    def test_tls_config_preserves_certificate_and_http_challenge_port(self):
        old_site = """server {
    listen 443 ssl;
    ssl_certificate /etc/letsencrypt/live/example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/example.com/privkey.pem;
    include /etc/letsencrypt/options-ssl-nginx.conf;
    ssl_dhparam /etc/letsencrypt/ssl-dhparams.pem;
}
"""
        directives = web._ssl_directives(old_site)
        config = web.nginx_config("example.com", 18443, "/private-42", tls=True,
                                  ssl_directives=directives)
        self.assertIn("listen 18443 ssl;", config)
        self.assertIn("listen 18443 ssl default_server;", config)
        self.assertIn("ssl_reject_handshake on;", config)
        self.assertIn("listen 80;", config)
        self.assertEqual(config.count("server_tokens off;"), 2)
        self.assertIn("https://$host:18443$request_uri", config)
        self.assertIn("ssl_certificate /etc/letsencrypt/live/example.com/fullchain.pem;", config)
        self.assertIn("location /private-42/", config)
        self.assertIn("location / { return 444; }", config)
        self.assertIn("location = /private-42 { return 308 https://$host:18443/private-42/; }", config)

    def test_upgrades_existing_site_without_changing_listener_and_is_idempotent(self):
        old = '''server {
    listen 18080;
    server_name example.com;
    proxy_read_timeout 420s;
    location /private-42/ { proxy_pass http://127.0.0.1:8000/; }
    location / { default_type text/plain; return 404 "Not Found"; }
}
'''
        updated = web.harden_existing_nginx_config(old, "/private-42")
        self.assertIn("listen 18080;", updated)
        self.assertIn("location / { return 444; }", updated)
        self.assertIn("proxy_intercept_errors on;", updated)
        self.assertIn("if ($host != $server_name) { return 444; }", updated)
        self.assertEqual(updated.count("location /private-42/api/v1/ {"), 1)
        self.assertLess(updated.index("location /private-42/api/v1/"), updated.index("location /private-42/ {"))
        self.assertEqual(web.harden_existing_nginx_config(updated, "/private-42"), updated)

    def test_upgrade_adds_api_location_to_current_multiline_site(self):
        current = web.nginx_config("example.com", 18080, "/private-42").replace(
            web.api_location("/private-42"), "")
        self.assertNotIn("/api/v1/", current)
        updated = web.harden_existing_nginx_config(current, "/private-42")
        self.assertEqual(updated, web.nginx_config("example.com", 18080, "/private-42"))

    def test_upgrades_legacy_https_redirect_only_for_panel_path(self):
        old = '''server {
    listen 443 ssl;
    server_name example.com;
    proxy_read_timeout 420s;
    location /private-42/ { proxy_pass http://127.0.0.1:8000/; }
    location / { return 404; }
}
server {
    listen 80;
    server_name example.com;
    location / { return 301 https://$host$request_uri; }
}
'''
        updated = web.harden_existing_nginx_config(old, "/private-42")
        self.assertIn("location = /private-42 { return 308 https://$host/private-42/; }", updated)
        self.assertIn("location /private-42/ { return 301 https://$host$request_uri; }", updated)
        self.assertEqual(updated.count("location / { return 444; }"), 2)
        self.assertEqual(updated.count("if ($host != $server_name) { return 444; }"), 2)
        self.assertEqual(web.harden_existing_nginx_config(updated, "/private-42"), updated)

    def test_stage_preserves_active_config_until_background_apply(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            env_file = root / "panel.env"
            site_file = root / "sshvpn-panel"
            state_dir = root / "pending"
            env_file.write_text("PANEL_DOMAIN=example.com\nPANEL_TLS_ENABLED=0\nPANEL_HTTP_PORT=80\nDB_PASSWORD=test\n")
            site_file.write_text("server {\n    listen 80;\n    server_name example.com;\n}\n")
            with patch.object(web, "ENV_FILE", env_file), patch.object(web, "SITE_FILE", site_file), \
                 patch.object(web, "STATE_DIR", state_dir), patch.object(web, "STATE_FILE", state_dir / "state.json"), \
                 patch.object(web, "_port_available", return_value=True), patch.object(web, "_command") as command:
                result = web.stage_change("/private-42", 18080)
                self.assertEqual(result["url"], "http://example.com:18080/private-42/")
                self.assertFalse(result["same_port"])
                self.assertIn("PANEL_HTTP_PORT=80", env_file.read_text())
                self.assertIn("listen 80;", site_file.read_text())
                self.assertIn("PANEL_WEB_PATH=/private-42", (state_dir / "new.env").read_text())
                self.assertEqual(web.status()["phase"], "scheduled")
                command.assert_called_once()

    def test_stage_tls_change_uses_selected_https_port_and_keeps_certificate(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            env_file = root / "panel.env"
            site_file = root / "sshvpn-panel"
            state_dir = root / "pending"
            env_file.write_text("PANEL_DOMAIN=example.com\nPANEL_TLS_ENABLED=1\n"
                                "PANEL_HTTPS_PORT=443\nPANEL_WEB_PATH=/secret\n")
            site_file.write_text("server {\n    listen 443 ssl;\n"
                                 "    ssl_certificate /etc/letsencrypt/live/example.com/fullchain.pem;\n"
                                 "    ssl_certificate_key /etc/letsencrypt/live/example.com/privkey.pem;\n}\n")
            with patch.object(web, "ENV_FILE", env_file), patch.object(web, "SITE_FILE", site_file), \
                 patch.object(web, "STATE_DIR", state_dir), patch.object(web, "STATE_FILE", state_dir / "state.json"), \
                 patch.object(web, "_port_available", return_value=True), patch.object(web, "_command"):
                result = web.stage_change("/secret", 8443)
            self.assertEqual(result["url"], "https://example.com:8443/secret/")
            self.assertIn("PANEL_HTTPS_PORT=8443", (state_dir / "new.env").read_text())
            new_site = (state_dir / "new.nginx").read_text()
            self.assertIn("listen 8443 ssl;", new_site)
            self.assertIn("https://$host:8443$request_uri", new_site)
            self.assertIn("ssl_certificate /etc/letsencrypt/live/example.com/fullchain.pem;", new_site)
            self.assertIn("PANEL_HTTPS_PORT=443", env_file.read_text())

    def test_failed_activation_restores_previous_address(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            env_file = root / "panel.env"
            site_file = root / "sshvpn-panel"
            state_dir = root / "pending"
            old_env = "PANEL_DOMAIN=example.com\nPANEL_TLS_ENABLED=0\nPANEL_HTTP_PORT=80\n"
            old_site = "server { listen 80; server_name example.com; }\n"
            env_file.write_text(old_env)
            site_file.write_text(old_site)
            with patch.object(web, "ENV_FILE", env_file), patch.object(web, "SITE_FILE", site_file), \
                 patch.object(web, "STATE_DIR", state_dir), patch.object(web, "STATE_FILE", state_dir / "state.json"), \
                 patch.object(web, "_port_available", return_value=True), patch.object(web, "_command"):
                web.stage_change("/private-42", 18080)
            token = json.loads((state_dir / "state.json").read_text())["token"]
            checks = 0

            def command(*args):
                nonlocal checks
                if args[:2] == ("/usr/sbin/nginx", "-t"):
                    checks += 1
                    if checks == 1:
                        raise RuntimeError("invalid nginx config")

            with patch.object(web, "ENV_FILE", env_file), patch.object(web, "SITE_FILE", site_file), \
                 patch.object(web, "STATE_DIR", state_dir), patch.object(web, "STATE_FILE", state_dir / "state.json"), \
                 patch.object(web, "_write_owned", side_effect=lambda path, content: path.write_text(content)), \
                 patch.object(web, "_port_available", return_value=True), patch.object(web, "_command", side_effect=command):
                with self.assertRaises(RuntimeError):
                    web.apply_change(token)
            self.assertEqual(env_file.read_text(), old_env)
            self.assertEqual(site_file.read_text(), old_site)
            self.assertFalse(state_dir.exists())

    def test_successful_activation_commits_without_confirmation(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            env_file = root / "panel.env"
            site_file = root / "sshvpn-panel"
            state_dir = root / "pending"
            env_file.write_text("PANEL_DOMAIN=example.com\nPANEL_TLS_ENABLED=0\nPANEL_HTTP_PORT=80\n")
            site_file.write_text("server { listen 80; server_name example.com; }\n")
            with patch.object(web, "ENV_FILE", env_file), patch.object(web, "SITE_FILE", site_file), \
                 patch.object(web, "STATE_DIR", state_dir), patch.object(web, "STATE_FILE", state_dir / "state.json"), \
                 patch.object(web, "_port_available", return_value=True), patch.object(web, "_command"):
                web.stage_change("/private-42", 18080)
            token = json.loads((state_dir / "state.json").read_text())["token"]
            responses = iter((502, 200))
            class Connection:
                def request(self, *args, **kwargs):
                    pass

                def getresponse(self):
                    return type("Response", (), {"status": next(responses)})()

                def close(self):
                    pass

            with patch.object(web, "ENV_FILE", env_file), patch.object(web, "SITE_FILE", site_file), \
                 patch.object(web, "STATE_DIR", state_dir), patch.object(web, "STATE_FILE", state_dir / "state.json"), \
                 patch.object(web, "_port_available", return_value=True), \
                 patch.object(web, "_write_owned", side_effect=lambda path, content: path.write_text(content)), \
                 patch.object(web, "_command") as command, \
                 patch.object(web.time, "sleep") as pause, \
                 patch.object(web.http.client, "HTTPConnection", return_value=Connection()):
                web.apply_change(token)
                self.assertIn("PANEL_WEB_PATH=/private-42", env_file.read_text())
                self.assertIn("listen 18080", site_file.read_text())
                self.assertIsNone(web.status())
                self.assertFalse(state_dir.exists())
                pause.assert_called_once_with(1)
                self.assertFalse(any(call.args[0] == "/usr/bin/systemd-run" for call in command.call_args_list))


if __name__ == "__main__":
    unittest.main()
