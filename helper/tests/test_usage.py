"""Active VPN sessions must include transports that lack an old PAM lease."""

import importlib
from pathlib import Path
import sys
import types
import unittest
from unittest.mock import patch


for module_name in ("fcntl", "pwd", "grp"):
    try:
        importlib.import_module(module_name)
    except ImportError:  # Windows development host
        sys.modules[module_name] = types.ModuleType(module_name)

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import sshvpn_usage as usage  # noqa: E402


class ActiveSessionTests(unittest.TestCase):
    def test_established_ssh_transport_belongs_to_managed_user(self):
        output = (
            '0 0 70.34.223.57:5656 198.51.100.25:39668 '
            'users:(("sshd",pid=2662,fd=4),("sshd",pid=2596,fd=4))\n'
            '0 0 70.34.223.57:5656 203.0.113.20:48800 '
            'users:(("sshd",pid=1912,fd=4))\n'
        )
        with patch.object(usage, "_ssh_ports", return_value={5656}), \
             patch.object(usage.subprocess, "run", return_value=types.SimpleNamespace(returncode=0, stdout=output)) as run, \
             patch.object(usage, "_ssh_process_uid", side_effect=lambda pid: {2662: 1001, 2596: 0, 1912: 0}[pid]):
            sessions = usage._active_ssh_transports({"gc5001": 1001})
        self.assertEqual(sessions, {"gc5001": ["198.51.100.25"]})
        self.assertEqual(run.call_args.args[0][-3:], ["=", ":5656", ")"])

    def test_snapshot_counts_unleased_transport_without_double_counting_lease(self):
        for leases in ([], ["198.51.100.25"]):
            state = {"gc5001": {"up": 0, "down": 0, "last_up": 0, "last_down": 0}}
            with self.subTest(leases=leases), \
                 patch.object(usage, "_locked", side_effect=lambda action: action()), \
                 patch.object(usage, "_read_state", return_value=state), \
                 patch.object(usage, "_sync", return_value=({"gc5001": 1001}, [])), \
                 patch.object(usage, "_counter_values", return_value={}), \
                 patch.object(usage, "_active_ssh_transports", return_value={"gc5001": ["198.51.100.25"]}), \
                 patch.object(usage, "_live_connections", return_value=leases), \
                 patch.object(usage, "_save_state"):
                result = usage.snapshot()
            self.assertEqual(result["gc5001"]["connections"], 1)
            self.assertEqual(result["gc5001"]["ips"], ["198.51.100.25"])


def old_layout(accounts):
    """nft -j output of the earlier one-rule-per-account table."""
    data = [{"table": {"name": usage.TABLE}},
            {"chain": {"name": "output"}}, {"chain": {"name": "input"}}]
    for username, uid in accounts.items():
        mark = usage._mark(uid)
        data += [{"counter": {"name": f"up_{username}", "bytes": 500}},
                 {"counter": {"name": f"down_{username}", "bytes": 700}},
                 {"rule": {"chain": "output", "handle": 1, "expr": [
                     {"match": {"left": {"meta": {"key": "skuid"}}, "right": uid}},
                     {"counter": f"up_{username}"}]}},
                 {"rule": {"chain": "input", "handle": 2, "expr": [
                     {"match": {"left": {"ct": {"key": "mark"}}, "right": mark}},
                     {"counter": f"down_{username}"}]}}]
    return data


def map_layout(accounts):
    data = [{"table": {"name": usage.TABLE}}, {"chain": {"name": "output"}}, {"chain": {"name": "input"}},
            {"rule": {"chain": "output", "expr": [{"counter": {"map": {"data": "@up_counter"}}}]}},
            {"rule": {"chain": "input", "expr": [{"counter": {"map": {"data": "@down_counter"}}}]}}]
    elements = {"uid_mark": [], "up_counter": [], "down_counter": []}
    for username, uid in accounts.items():
        mark = usage._mark(uid)
        data += [{"counter": {"name": f"up_{username}", "bytes": 1}}, {"counter": {"name": f"down_{username}", "bytes": 1}}]
        elements["uid_mark"].append([uid, mark])
        elements["up_counter"].append([uid, f"up_{username}"])
        elements["down_counter"].append([mark, f"down_{username}"])
    data += [{"map": {"name": name, "elem": elem}} for name, elem in elements.items()]
    return data


class MapLayoutTests(unittest.TestCase):
    def test_old_per_account_rules_are_replaced_and_counters_kept(self):
        state = {"alice": {"up": 10, "down": 20, "last_up": 500, "last_down": 700, "uid": 1001}}
        script = usage._sync_script(state, old_layout({"alice": 1001}), {"alice": 1001})
        self.assertIn("flush chain inet sshvpn_usage output", script)
        self.assertIn("add rule inet sshvpn_usage output " + usage.RULES["output"], script)
        self.assertIn('add element inet sshvpn_usage up_counter { 1001 : "up_alice" }', script)
        self.assertFalse(any(line.startswith(("add counter", "delete counter")) for line in script))
        self.assertEqual(state["alice"]["last_up"], 500)  # Same counter object, same baseline.

    def test_current_layout_needs_no_commands(self):
        accounts = {"alice": 1001, "bob-x": 1002}
        state = {name: {"up": 0, "down": 0, "last_up": 0, "last_down": 0, "uid": uid} for name, uid in accounts.items()}
        self.assertEqual(usage._sync_script(state, map_layout(accounts), accounts), [])

    def test_removed_account_drops_map_entries_before_counters(self):
        state = {"alice": {"up": 0, "down": 0, "last_up": 0, "last_down": 0, "uid": 1001}}
        script = usage._sync_script(state, map_layout({"alice": 1001}), {})
        deletes = [line for line in script if line.startswith("delete")]
        self.assertEqual(deletes[-2:], ["delete counter inet sshvpn_usage up_alice",
                                        "delete counter inet sshvpn_usage down_alice"])
        self.assertEqual(len(deletes), 5)
        self.assertEqual(state, {})

    def test_new_table_is_created_with_maps(self):
        state = {}
        script = usage._sync_script(state, None, {"alice": 1001})
        self.assertEqual(script[0], "add table inet sshvpn_usage")
        self.assertIn("add counter inet sshvpn_usage up_alice", script)
        self.assertEqual(state["alice"]["uid"], 1001)

    def test_read_totals_does_not_change_state(self):
        state = {"alice": {"up": 100, "down": 50, "last_up": 40, "last_down": 900, "uid": 1001}}
        counters = '{"nftables": [{"counter": {"name": "up_alice", "bytes": 60}}, {"counter": {"name": "down_alice", "bytes": 30}}]}'
        with patch.object(usage, "nft", return_value=counters), \
             patch.object(usage, "_read_state", return_value=state):
            # Upload grew by 20; the download counter restarted at 30.
            self.assertEqual(usage.read_totals("alice"), {"alice": {"upload_bytes": 120, "download_bytes": 80}})
        self.assertEqual(state["alice"]["last_up"], 40)

    def test_read_totals_reports_missing_counters(self):
        with patch.object(usage, "nft", return_value=None):
            self.assertIsNone(usage.read_totals("alice"))
            self.assertIsNone(usage.read_totals())


if __name__ == "__main__":
    unittest.main()
