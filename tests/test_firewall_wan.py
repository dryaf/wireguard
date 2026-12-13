"""Automatic egress follows interface changes and fails before altering rules."""

from pathlib import Path
import shlex
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "files"), str(ROOT / "filter_plugins")]
from wireguard_firewall import DOH_ADDRESSES, HELPER, OperationError, WireGuardFirewall, managed_policy


class RoutingFirewallTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.route = '[{"dev":"eth0"}]'
        self.commands = []
        self.rules = {"filter": ["-A FORWARD -i other0 -j ACCEPT"], "nat": []}
        self.writes = []
        self.firewall = WireGuardFirewall(self.directory.name, self.runner)

    def runner(self, argv, stdin=None):
        self.commands.append(argv)
        if argv == ["ip", "-j", "-4", "route", "get", "1.1.1.1"]:
            if isinstance(self.route, Exception):
                raise self.route
            return self.route
        if argv == ["ip", "-j", "-4", "address", "show", "dev", "wg0"]:
            return '[{"addr_info":[{"family":"inet","local":"10.99.0.1","prefixlen":24}]}]'
        if argv[0] == "iptables-save":
            return "\n".join(self.rules[argv[-1]])
        if argv[0] == "iptables-restore":
            self.writes.append(stdin)
            table = None
            for line in stdin.splitlines():
                if line.startswith("*"):
                    table = line[1:]
                elif line.startswith("-A "):
                    self.rules[table].append(line)
                elif line.startswith("-I FORWARD 1 "):
                    self.rules[table].insert(0, line.replace("-I FORWARD 1 ", "-A FORWARD ", 1))
                elif line.startswith("-D "):
                    rule = shlex.split(line.replace("-D ", "-A ", 1))
                    existing = next(value for value in self.rules[table] if shlex.split(value) == rule)
                    self.rules[table].remove(existing)
            return ""
        raise AssertionError(f"Unexpected command {argv}")

    def test_only_filtered_peers_get_dedicated_resolver_restrictions(self):
        with patch.object(self.firewall, "protect_dns"):
            self.firewall.up("10.99.0.1", "eth0", 1053)
            self.assertFalse(self.firewall.up("10.99.0.1", "eth0", 1053))
        denied = set()
        for line in self.rules["filter"]:
            if "-j REJECT" in line:
                fields = shlex.split(line)
                rule = dict(zip(fields[::2], fields[1::2]))
                self.assertEqual((rule["-A"], rule["-i"]), ("FORWARD", "wg0"))
                denied.add((rule["-p"], rule["--dport"], rule.get("-d")))
        for protocol in ("tcp", "udp"):
            self.assertIn((protocol, "853", None), denied)
            self.assertEqual({addr for proto, port, addr in denied if proto == protocol and port == "443"},
                             {address + "/32" for address in DOH_ADDRESSES})
        self.assertEqual(len(denied), 2 * (1 + len(DOH_ADDRESSES)))
        self.assertNotIn("203.0.113.1", DOH_ADDRESSES)
        self.assertTrue(self.firewall.up("1.1.1.1", "eth0"))
        self.assertFalse(any("REJECT" in line for line in self.rules["filter"]))

    def test_failed_live_change_restores_previous_dns_restrictions(self):
        with patch.object(self.firewall, "protect_dns"):
            self.firewall.up("10.99.0.1", "eth0", 1053)
        previous = self.firewall.owned_rules()

        def fail_after_filter(argv, stdin=None):
            if stdin and "--to-destination 8.8.8.8:53" in stdin:
                self.runner(argv, stdin.split("*nat")[0])
                raise OperationError("NAT failure")
            return self.runner(argv, stdin)

        self.firewall.run = fail_after_filter
        with self.assertRaisesRegex(OperationError, "NAT failure"):
            self.firewall.up("8.8.8.8", "eth0")
        self.assertEqual(self.firewall.owned_rules(), previous)
        self.assertTrue(self.firewall.dns_egress_active())

    def test_interface_change_reconciles_nat_without_editing_the_saved_hook(self):
        config = f"[Interface]\nPostUp = {HELPER} up --dns 1.1.1.1 --wan auto\nPostDown = {HELPER} down\n"
        policy = managed_policy(config)
        self.assertTrue(self.firewall.up(*policy))
        self.assertIn("-o eth0", "\n".join(self.rules["nat"]))
        self.assertFalse(self.firewall.up(*policy))
        self.route = '[{"dev":"ens3"}]'
        self.assertTrue(self.firewall.up(*policy))
        self.assertIn("-o ens3", "\n".join(self.rules["nat"]))
        self.assertNotIn("-o eth0", "\n".join(self.rules["nat"]))
        self.assertNotIn("-o auto", "\n".join(self.rules["nat"]))
        self.assertIn("-A FORWARD -i other0 -j ACCEPT", self.rules["filter"])
        self.assertFalse(self.firewall.up(*policy))
        # The same saved policy is also sufficient after shutdown and startup.
        self.assertTrue(self.firewall.down())
        self.assertTrue(self.firewall.up(*policy))
        self.assertIn("-o ens3", "\n".join(self.rules["nat"]))

    def test_invalid_or_missing_route_retains_existing_rules(self):
        self.firewall.up("1.1.1.1", "eth0")
        original = {table: list(rules) for table, rules in self.rules.items()}
        writes = len(self.writes)
        routes = ["invalid json", "[]", "{}", '[null]', '["ens3"]', '[{}]',
                  '[{"dev":"ens3"},{"dev":"ens4"}]', '[{"dev":"wg0"}]', '[{"dev":"lo"}]',
                  '[{"dev":"ens3;touch /tmp/injected"}]', '[{"type":"blackhole","dev":"ens3"}]',
                  OperationError("ip operation failed")]
        for route in routes:
            with self.subTest(route=route):
                self.route = route
                with self.assertRaisesRegex(OperationError, "Cannot determine the IPv4 WAN"):
                    # Also prove failure happens before optional DNS guards change.
                    self.firewall.up("10.99.0.1", "auto", 1053)
                self.assertEqual(self.rules, original)
                self.assertEqual(len(self.writes), writes)

    def test_explicit_legacy_interfaces_do_not_require_route_detection(self):
        self.route = OperationError("No route")
        config = f"PostUp = {HELPER} up --dns 1.1.1.1 --wan ens3\nPostDown = {HELPER} down\n"
        self.assertTrue(self.firewall.up(*managed_policy(config)))
        self.assertFalse(any("route" in command for command in self.commands))
        self.assertIn("-o ens3", "\n".join(self.rules["nat"]))


if __name__ == "__main__":
    unittest.main()
