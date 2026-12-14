"""Exercise the public Make and shell interfaces without a deployment or real credentials."""

import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]

# Keep this baseline independent of today's menu and Makefile. Removing a
# command from both should still fail the compatibility check.
ORIGINAL_TARGETS = """
build init trust-host check-ssh clean_known_hosts vpn-server-setup vpn-server-status vpn-firewall-setup
server-hardening server-ipv6-status server-ipv6-disable server-ipv6-restore vpn-client-add vpn-client-qrcode vpn-client-remove vpn-client-list vpn-check vpn-debug
vpn-monitor dnsfilter-admin-setup dnsfilter-check-update dnsfilter-upgrade dnsfilter-rollback
dnsfilter-status dnsfilter-logs dnsfilter-monitor dnsfilter-enable-ads dnsfilter-disable-ads
dnsfilter-enable-porn dnsfilter-disable-porn dnsfilter-enable-malware dnsfilter-disable-malware
check-auto-upgrades enable-auto-upgrades disable-auto-upgrades test recovery-test dnsfilter-test
firewall-test integration-test syntax-check deps-lock deps-check audit osv-scan dnsfilter-update-resolvers
dnsfilter-rollback-resolvers dnsfilter-renewal-setup dnsfilter-renew dnsfilter-renewal-disable
server-backup server-backup-verify server-restore security-reports security-critical help
""".split()


class CommandCompatibilityTests(unittest.TestCase):
    def test_existing_targets_are_documented_and_dispatch_without_the_menu(self):
        help_text = subprocess.check_output(["make", "--no-print-directory", "help"], cwd=ROOT, text=True)
        for target in ORIGINAL_TARGETS:
            self.assertIn(f"  {target} ", help_text)
        targets = [name for name in ORIGINAL_TARGETS if name != "help"]
        recipes = subprocess.check_output(["make", "--no-print-directory", "-n", *targets], cwd=ROOT, text=True)
        self.assertEqual(recipes.splitlines(), [
            "./scripts/container test -p 'test_server_recovery.py'" if name == "recovery-test"
            else f"./scripts/container {name}" for name in targets
        ])


class ScriptTests(unittest.TestCase):
    """Run Make → launcher → controller with only the environment the engine would pass."""

    def setUp(self):
        self.temp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        inventory = self.temp / "example inventory.ini"
        inventory.write_text("[servers]\none\ntwo\n")
        keys = self.temp / "known_hosts"
        keys.write_text("test fixture\n")
        agent = self.enterContext(socket.socket(socket.AF_UNIX))
        agent.bind(str(self.temp / "agent"))
        self.env = dict(PATH=os.environ["PATH"], CONTAINER_ENGINE=str(self.temp / "engine"),
                        WG_INVENTORY=str(inventory), WG_KNOWN_HOSTS=str(keys),
                        WG_CLIENTS_DIR=str(self.temp / "client exports"),
                        WG_SSH_AUTH_SOCK=str(self.temp / "agent"), TERM="xterm")
        self.tool("engine", """
import os, sys
from pathlib import Path
args = sys.argv[1:]
if args == ["--version"]:
    print("Docker test fixture")
elif args[0] == "build":
    Path(args[args.index("--iidfile") + 1]).write_text("sha256:" + "a" * 64)
elif args[0] == "run":
    assert "--tty" not in args
    env = {"PATH": str(Path(__file__).parent), "PYTHONDONTWRITEBYTECODE": "1"}
    for i, flag in enumerate(args):
        if flag == "--env":
            key, _, value = args[i + 1].partition("=")
            env[key] = value or os.environ[key]
    command = args[args.index("sha256:" + "a" * 64) + 1:]
    os.execve(sys.executable, [sys.executable, "scripts/container_cli.py", *command], env)
else:
    sys.exit(99)
""")
        self.tool("ansible-inventory", """
print('{"servers":{"hosts":["two","one"]},"_meta":{"hostvars":{"two":{"ansible_host":"2001:db8::2","ansible_port":2222}}}}')
""")
        self.tool("ansible-playbook", """
import json, os, sys
if "--fail-fixture" in sys.argv:
    print("fixture failure", file=sys.stderr)
    sys.exit(37)
print(json.dumps({"args": sys.argv[1:], "env": {k: v for k, v in os.environ.items()
                  if k.startswith("WG_") or k == "CLIENT_NAME"}}))
""")

    def tool(self, name, source):
        path = self.temp / name
        path.write_text(f"#!{sys.executable}\n" + source)
        path.chmod(0o700)

    def invoke(self, *args, status=0, **env):
        result = subprocess.run(args, cwd=ROOT, env=dict(self.env, **env), stdin=subprocess.DEVNULL,
                                text=True, capture_output=True, timeout=15)
        self.assertEqual(result.returncode, status, result.stdout + result.stderr)
        self.assertNotIn("\033", result.stdout + result.stderr)
        return result

    def test_piped_rows_build_id_and_vpn_output_modes(self):
        self.assertEqual(self.invoke("make", "server-list").stdout, "one\tone:22\ntwo\t[2001:db8::2]:2222\n")
        self.assertEqual(self.invoke("make", "build").stdout, "sha256:" + "a" * 64 + "\n")
        direct = self.invoke("make", "vpn-check", "WG_SERVER=two")
        alias = self.invoke("make", "vpn-debug", WG_SERVER="two")
        verbose = self.invoke("make", "vpn-check", "WG_VERBOSE=1", WG_SERVER="two")
        self.assertEqual(json.loads(direct.stdout)["args"], json.loads(alias.stdout)["args"])
        self.assertEqual(json.loads(direct.stdout)["env"]["WG_VPN_SUMMARY"], "1")
        for full in (alias, verbose):
            self.assertNotIn("WG_VPN_SUMMARY", json.loads(full.stdout)["env"])
            self.assertEqual(json.loads(full.stdout)["args"], json.loads(direct.stdout)["args"])
        self.assertEqual(json.loads(direct.stdout)["args"][-3:], ["server_debug_vpn.yml", "--limit", "two"])

    def test_ipv6_actions_only_pass_approval_for_changes(self):
        for action in ("disable", "restore", "status"):
            command = "server-ipv6-" + action
            result = self.invoke("make", command, "WG_SERVER=one", WG_CONFIRM=command + "/one")
            data = json.loads(result.stdout)
            self.assertIn("server_ipv6.yml", data["args"])
            self.assertEqual(data["env"].get("WG_CONFIRM"), None if action == "status" else command + "/one")

    def test_setup_and_custom_playbook_preserve_inputs_and_quoting(self):
        setup = self.invoke("make", "vpn-server-setup", "WG_SERVER=one", DNSFILTER="no", DNS_SERVER="9.9.9.9")
        args = json.loads(setup.stdout)["args"]
        self.assertEqual(json.loads(args[args.index("--extra-vars") + 1]),
                         {"dnsfilter_enabled": False, "dns_server": "9.9.9.9"})
        values = '{"client_name":"office-phone","pqc_mode":"psk","label":"A B"}'
        result = self.invoke("./scripts/container", "playbook", "wireguard_client_add.yml", "-e", values,
                             "--limit=two", "--check", "--diff", WG_CONFIRM_REMOVE="two/office-phone")
        data = json.loads(result.stdout)
        self.assertEqual(data["args"][2:], ["wireguard_client_add.yml", "-e", values, "--check", "--diff", "--limit", "two"])
        self.assertEqual(data["env"], {"WG_CLIENTS_DIR": self.env["WG_CLIENTS_DIR"]})

    def test_scripted_removal_and_preview_are_scoped_to_the_selected_pair(self):
        self.env.update(WG_SERVER="one", CLIENT_NAME="phone")
        for extra in ({}, {"WG_CONFIRM_REMOVE": "two/phone"}, {"WG_CONFIRM_REMOVE": "one/laptop"}):
            result = self.invoke("make", "vpn-client-remove", status=2, **extra)
            self.assertEqual(result.stdout, "")
        self.env["WG_CONFIRM_REMOVE"] = "one/phone"
        removal = self.invoke("make", "vpn-client-remove")
        raw = self.invoke("./scripts/container", "playbook", "wireguard_client_remove.yml", "-e", "client_name=phone")
        for result in (removal, raw):
            self.assertEqual(json.loads(result.stdout)["env"]["WG_CONFIRM_REMOVE"], "one/phone")
        preview = self.invoke("./scripts/container", "vpn-client-remove", "-CDlone")
        self.assertNotIn("WG_CONFIRM_REMOVE", json.loads(preview.stdout)["env"])
        self.assertIn("-CD", json.loads(preview.stdout)["args"])
        self.invoke("./scripts/container", "vpn-client-remove", "--check", "-e", "client_name=other", status=1)

    def test_missing_or_conflicting_target_and_child_failures(self):
        missing = self.invoke("./scripts/container", "vpn-check", status=1)
        self.assertIn("WG_SERVER", missing.stderr)
        self.assertEqual(missing.stdout, "")
        for limit in ("--limit=one", "-lone", "-Clone", "--lim=one"):
            with self.subTest(limit=limit):
                self.invoke("./scripts/container", "vpn-check", limit, WG_SERVER="two", status=1)
        failed = self.invoke("./scripts/container", "vpn-check", "--limit", "one", "--fail-fixture", status=37)
        self.assertEqual(failed.stdout, "")
        self.assertIn("fixture failure", failed.stderr)
        self.assertIn("vpn-check failed (exit 37)", failed.stderr)
