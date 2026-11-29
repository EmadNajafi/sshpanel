"""The current panel port follows completed SSH changes."""

import os
import sys
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import sshvpn_port as port  # noqa: E402


class CurrentPortTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.config = self.root / "sshd_config"
        self.config.write_text("Port 5656\n")
        for name, value in (("PORT_CACHE", self.root / "run" / "ssh-ports.json"), ("CONFIG", self.config)):
            patcher = patch.object(port, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_port_cache_skips_sshd_until_configuration_changes(self):
        with patch.object(port, "effective_ports", side_effect=[[5656], [6677]]) as sshd:
            self.assertEqual(port.cached_effective_ports(), [5656])
            self.assertEqual(port.cached_effective_ports(), [5656])
            self.assertEqual(sshd.call_count, 1)
            self.config.write_text("Port 6677\n")
            os.utime(self.config, ns=(1, 1))
            self.assertEqual(port.cached_effective_ports(), [6677])
            self.assertEqual(sshd.call_count, 2)

    def test_waits_for_sshd_to_bind_after_reload(self):
        # sshd re-binds a moment after `systemctl reload` returns.
        with patch.object(port, "_listener_works", side_effect=[False, False, True]) as listener, \
             patch.object(port.time, "sleep") as sleep:
            self.assertTrue(port._wait_for_listener(6677, timeout=10))
        self.assertEqual(listener.call_count, 3)
        self.assertEqual(sleep.call_count, 2)

    def test_gives_up_when_port_never_opens(self):
        with patch.object(port, "_listener_works", return_value=False), \
             patch.object(port.time, "sleep"), \
             patch.object(port.time, "monotonic", side_effect=[0, 1, 5, 11]):
            self.assertFalse(port._wait_for_listener(6677, timeout=10))

    def test_stage_keeps_new_config_when_listener_is_slow(self):
        self.config.write_text("Include /etc/ssh/sshd_config.d/*.conf\nMatch Group sshvpn\n    X11Forwarding no\n")
        state, backup = self.root / "pending.json", self.root / "backup"
        with patch.object(port, "STATE", state), patch.object(port, "BACKUP", backup), \
             patch.object(port, "effective_ports", return_value=[22]), \
             patch.object(port, "command"), patch.object(port, "reload_ssh") as reload, \
             patch.object(port, "_listener_works", side_effect=[False, False, False, True]), \
             patch.object(port.time, "sleep"), patch.object(port.os, "chown", create=True):
            self.assertEqual(port.stage_port(6677), {"old": 22, "new": 6677})
        reload.assert_called_once()  # no rollback
        self.assertIn("Port 22\nPort 6677\nMatch Group sshvpn", self.config.read_text())
        self.assertTrue(state.exists())

    def test_completed_change_uses_new_port(self):
        with patch.object(port, "effective_ports", return_value=[6677]), \
             patch.object(port, "current_state", return_value=None):
            self.assertEqual(port.current_port(), 6677)

    def test_staged_change_uses_old_port_until_confirmed(self):
        with patch.object(port, "effective_ports", return_value=[5656, 6677]), \
             patch.object(port, "current_state", return_value={"old": 5656, "new": 6677}):
            self.assertEqual(port.current_port(), 5656)
