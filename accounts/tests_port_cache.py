"""The SSH port is cached so pages and API calls do not start a root helper each time."""

import json
from unittest.mock import patch

from django.test import SimpleTestCase, override_settings

from . import services
from .services import ProvisionError, call_helper, clear_port_cache, get_ssh_port


class FakeRun:
    """Stands in for subprocess.run of `sudo sshvpnctl ACTION`."""

    def __init__(self, port=5656):
        self.port = port
        self.actions = []
        self.fail = False

    def __call__(self, args, **kwargs):
        action = args[-1]
        self.actions.append(action)

        class Result:
            returncode = 1 if self.fail else 0
            stdout = json.dumps({"port": self.port}) if action == "port-current" else "{}"
            stderr = "helper down" if self.fail else ""
        return Result()


@override_settings(SSH_PORT_CACHE_SECONDS=60, VPN_SSH_PORT=22)
class PortCacheTests(SimpleTestCase):
    def setUp(self):
        clear_port_cache()
        self.addCleanup(clear_port_cache)
        self.run = FakeRun()
        patcher = patch.object(services.subprocess, "run", side_effect=self.run)
        patcher.start()
        self.addCleanup(patcher.stop)

    def lookups(self):
        return self.run.actions.count("port-current")

    def test_repeated_lookups_start_one_helper(self):
        self.assertEqual([get_ssh_port() for _ in range(5)], [5656] * 5)
        self.assertEqual(self.lookups(), 1)

    def test_port_change_clears_the_cache(self):
        get_ssh_port()
        self.run.port = 2222
        call_helper("port-finalize")
        self.assertEqual(get_ssh_port(), 2222)
        self.assertEqual(self.lookups(), 2)

    def clock(self):
        now = [100.0]
        patcher = patch.object(services.time, "monotonic", side_effect=lambda: now[0])
        patcher.start()
        self.addCleanup(patcher.stop)
        return now

    def test_cache_expires(self):
        now = self.clock()
        get_ssh_port()
        self.run.port = 7000
        now[0] += 30
        self.assertEqual(get_ssh_port(), 5656)  # still cached
        now[0] += 31
        self.assertEqual(get_ssh_port(), 7000)

    def test_helper_failure_returns_last_known_port_not_install_default(self):
        now = self.clock()
        get_ssh_port()
        self.run.fail = True
        now[0] += 120
        self.assertEqual(get_ssh_port(), 5656)
        self.assertEqual(self.lookups(), 2)

    def test_helper_failure_without_known_port_uses_setting(self):
        self.run.fail = True
        self.assertEqual(get_ssh_port(), 22)

    @override_settings(SSH_PORT_CACHE_SECONDS=0)
    def test_cache_can_be_disabled(self):
        get_ssh_port()
        get_ssh_port()
        self.assertEqual(self.lookups(), 2)
