"""Exercise the real Make entry point in a terminal with a recording controller."""

import errno
import os
from pathlib import Path
import pty
import re
import select
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]


class MenuTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        (self.root / "scripts").mkdir()
        for name in ("Makefile", "scripts/menu", "scripts/install_wizard", "scripts/terminal.sh"):
            shutil.copyfile(ROOT / name, self.root / name)
        self.log = self.root / "calls"
        self.log.touch()
        # Run the actual selector against an in-memory inventory. No engine or SSH.
        (self.root / "picker.py").write_text(r"""
import os
import sys
import container_cli

def servers():
    for line in os.environ["SERVERS"].splitlines():
        alias, address = line.split("\t")
        host, port = address.rsplit(":", 1)
        yield alias, host, int(port), ({"server_profile": "app", "ansible_user": "admin", "ansible_port": int(port)} if os.environ.get("APP_FIXTURE") else {})

container_cli.servers = lambda: list(servers())
try:
    container_cli.main(sys.argv[1], sys.argv[2:])
except ValueError as error:
    sys.exit(str(error))
""")
        controller = self.root / "scripts/container"
        controller.write_text(r"""#!/bin/bash
printf '%s|%s\n' "$*" "$WG_SERVER" >> calls
case $1 in
    vpn-firewall-setup|server-hardening|server-ipv6-disable|server-ipv6-restore|dnsfilter-rollback|dnsfilter-rollback-resolvers|clean_known_hosts)
        [[ $WG_CONFIRM == "$1/$WG_SERVER" ]] || exit 9 ;;
    *) [[ -z $WG_CONFIRM ]] || exit 9 ;;
esac
if [[ $1 == "$FAIL_ONCE" && ! -f failed ]]; then
    touch failed
    exit 7
fi
case $1 in
    init) printf 'fixture\n' > "${WG_INVENTORY:-inventory.ini}" ;;
    trust-host) read -r -p 'Fingerprint: ' key && [[ $key == verified ]] ;;
    vpn-server-setup)
        [[ -z $DNSFILTER && -z $DNS_SERVER && -z $DNSFILTER_MODE ]] || exit 1
        read -r -p 'DNS choice: ' dns
        echo "Received DNS choice [$dns]"
        ;;
    menu-select|server-list) exec "$PYTHON" picker.py "$@" ;;
    vpn-check) exit "${CHECK_STATUS:-7}" ;;
    vpn-monitor) echo 'stream started'; sleep 20 ;;
    vpn-client-remove)
        [[ -z $WG_CONFIRM_REMOVE && -z $CLIENT_NAME ]] || exit 1
        read -r -p 'Type confirmation: ' answer
        echo "Received $answer"
        ;;
esac
""")
        controller.chmod(0o700)
        self.env = dict(PATH=os.environ["PATH"], PYTHON=sys.executable, PYTHONPATH=str(ROOT / "scripts"),
                        PYTHONDONTWRITEBYTECODE="1", SERVERS="one\t192.0.2.1:22\ntwo\t192.0.2.2:2222")

    def menu(self, keys, *args, interrupt=False, success=True):
        pid, terminal = pty.fork()
        if pid == 0:
            os.chdir(self.root)
            os.execvpe("make", ["make", *args], self.env)
        output = bytearray()
        try:
            os.write(terminal, keys.encode())
            resumed = False
            deadline = time.monotonic() + 8
            while True:
                if not select.select([terminal], [], [], max(0, deadline - time.monotonic()))[0]:
                    self.fail(f"Menu timed out: {output[-500:]!r}")
                try:
                    block = os.read(terminal, 4096)
                except OSError as error:
                    if error.errno != errno.EIO:
                        raise
                    break
                if not block:
                    break
                output.extend(block)
                if interrupt and b"stream started" in output:
                    os.write(terminal, b"\x03")
                    interrupt = False
                if not resumed and b"Interrupted make" in output and b"Enter to return" in output:
                    os.write(terminal, b"\nq\n")
                    resumed = True
        except BaseException:
            os.kill(pid, signal.SIGKILL)
            raise
        finally:
            _, status = os.waitpid(pid, 0)
            os.close(terminal)
        self.assertEqual(status == 0, success, output[-500:])
        return output.decode().replace("\r", "")

    def test_non_interactive_help_and_target_coverage(self):
        def run(*args):
            return subprocess.check_output(["make", *args], cwd=self.root, env=self.env,
                                           stdin=subprocess.DEVNULL, text=True)
        help_text = run("help")
        self.assertEqual(run(), help_text)
        self.assertEqual(run("menu"), help_text)
        targets = set(re.findall(r"^  ([\w-]+) ", help_text, re.M))
        entries = re.findall(r"\b(?:action|change|local_action|item wizard) ([\w-]+) '", (ROOT / "scripts/menu").read_text())
        self.assertEqual(set(entries), targets - {"help", "menu"})

    def test_terminal_menu_and_help_use_identical_text_with_or_without_color(self):
        self.env["TERM"] = "xterm-256color"
        for target, keys in (("menu", "0\n5\nb\nq\n"), ("help", "")):
            with self.subTest(target=target):
                colored = self.menu(keys, target)
                self.assertIn("\033[1;36m", colored)
                self.assertIn("\033[0m", colored)
                plain = re.sub(r"\033\[[0-9;]+m", "", colored)
                for option in ("NO_COLOR=1", "NO_COLOR=0", "WG_PLAIN=1", "TERM=dumb"):
                    self.assertEqual(self.menu(keys, target, option), plain)
        piped = subprocess.check_output(["make", "help"], cwd=self.root, env=self.env)
        self.assertNotIn(b"\033", piped)

    def test_color_distinguishes_results_and_does_not_change_picker_data(self):
        self.env.update(TERM="xterm", SERVERS="one\t192.0.2.1:22")
        output = self.menu("2\n\n4\n1\nq\n")
        self.assertIn("\033[31m  make vpn-check on one", output)
        self.assertIn("\033[32m  Completed make vpn-client-list on one", output)
        self.assertEqual(self.menu("", "server-list"), "one\t192.0.2.1:22\n")
        self.assertEqual(self.log.read_text().splitlines(), [
            "menu-select|", "vpn-check|one", "vpn-client-list|one", "server-list|"])

    def test_wizard_colors_reset_before_confirmation_input(self):
        self.env["TERM"] = "xterm"
        output = self.menu("\n", "setup", success=False)
        self.assertIn("\033[1;36m  [1/9] Choose the server\033[0m", output)
        self.assertIn("\033[33m  Create inventory.ini with the server alias vpn? [y/N]\033[0m ", output)
        self.assertNotIn("\033", self.menu("\n", "setup", "WG_PLAIN=1", success=False))

    def test_wizard_requires_a_terminal(self):
        result = subprocess.run(["make", "setup"], cwd=self.root, env=self.env, input="y\n",
                                text=True, capture_output=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("in a terminal", result.stderr)
        self.assertEqual(self.log.read_text(), "")

    def test_wizard_new_inventory_and_complete_install(self):
        self.env.update(SERVERS="vpn\t192.0.2.1:22", CHECK_STATUS="0", DNSFILTER="yes",
                        DNS_SERVER="192.0.2.53", DNSFILTER_MODE="full")
        output = self.menu("y\ny\nverified\nvpn-firewall-setup/vpn\ny\n\nserver-hardening/vpn\n", "setup")
        self.assertIn("Create inventory.ini", output)
        self.assertIn("Received DNS choice []", output)
        self.assertIn("[9/9]", output)
        self.assertIn("Installation steps completed for vpn (192.0.2.1:22)", output)
        self.assertRegex(output, r"Total time including prompts was \d+m \d{2}s")
        self.assertEqual(self.log.read_text().splitlines(), [
            "init|", "menu-select|", "trust-host|vpn", "check-ssh|vpn", "vpn-firewall-setup|vpn",
            "vpn-server-setup|vpn", "server-hardening|vpn", "check-ssh|vpn", "check-auto-upgrades|vpn",
            "vpn-check|vpn"])

    def test_wizard_menu_keeps_inventory_and_retries_only_the_failed_step(self):
        inventory = self.root / "custom.ini"
        inventory.write_text("unchanged")
        self.env.update(WG_INVENTORY=str(inventory), FAIL_ONCE="check-ssh")
        output = self.menu("1\n1\n2\ny\nverified\nr\n\n\nq\n")
        self.assertIn("Guided installation", output)
        self.assertIn("Setup stopped at make check-ssh on two", output)
        self.assertIn("Retrying make check-ssh on two (attempt 2)", output)
        self.assertIn("Apply firewall rules to two (192.0.2.2:2222).", output)
        self.assertIn("Selected server: two", output)
        self.assertEqual(inventory.read_text(), "unchanged")
        self.assertEqual(self.log.read_text().splitlines(), [
            "menu-select|", "trust-host|two", "check-ssh|two", "check-ssh|two"])

    def test_runtime_wizard_retries_only_the_failed_stage_and_gateway_refuses(self):
        inventory = self.root / "inventory.ini"
        inventory.write_text("untouched")
        self.env.update(APP_FIXTURE="1", WG_SERVER="one", FAIL_ONCE="host-plan", DEPLOY_PUBLIC_KEY="/fixture.pub")
        self.menu("", "setup", success=False)
        self.assertEqual(self.log.read_text().splitlines(), ["menu-select|one"])
        output = self.menu("y\nverified\nr\n", "host-setup")
        self.assertIn("Retrying make host-plan", output)
        self.assertEqual(self.log.read_text().splitlines()[1:], [
            "menu-select|one", "trust-host|one", "check-ssh|one", "host-plan|one", "host-plan|one",
            "host-apply|one", "host-check|one"])
        self.assertEqual(inventory.read_text(), "untouched")

    def test_wizard_prompted_key_is_scoped_to_one_invocation(self):
        (self.root / "inventory.ini").touch()
        program = """
source scripts/install_wizard
section() { :; }
select_server() { WG_SERVER=fixture; WG_MENU_ENDPOINT=fixture:22; }
confirm_action() { :; }
wizard_step() { if [[ $1 == host-plan ]]; then echo "selected $DEPLOY_PUBLIC_KEY"; fi; }
host_wizard
host_wizard
"""
        result = subprocess.run(["bash", "-c", program], cwd=self.root, env=self.env, check=True,
                                input="/first.pub\n/second.pub\n", text=True, capture_output=True)
        self.assertIn("selected /first.pub", result.stdout)
        self.assertIn("selected /second.pub", result.stdout)

    def test_wizard_wrong_server_or_failed_trust_never_runs_ssh(self):
        (self.root / "inventory.ini").write_text("existing")
        self.menu("y\n", "setup", "WG_SERVER=missing", success=False)
        self.menu("y\nmismatch\n\n", "setup", "WG_SERVER=two", success=False)
        self.assertEqual(self.log.read_text().splitlines(), [
            "menu-select|missing", "menu-select|two", "trust-host|two"])

    def test_wizard_stops_before_hardening_unless_confirmed(self):
        (self.root / "inventory.ini").write_text("existing")
        output = self.menu("y\nverified\nvpn-firewall-setup/one\ny\nyes\n\n", "setup", "WG_SERVER=one", success=False)
        self.assertIn("Received DNS choice [yes]", output)
        self.assertIn("Apply SSH and system hardening to one", output)
        self.assertTrue(self.log.read_text().endswith("vpn-server-setup|one\n"))

    def test_failed_health_check_cannot_report_success(self):
        (self.root / "inventory.ini").write_text("existing")
        output = self.menu("y\nverified\nvpn-firewall-setup/one\ny\nyes\nserver-hardening/one\n\n", "setup", "WG_SERVER=one", success=False)
        self.assertIn("Setup stopped at make vpn-check on one", output)
        self.assertNotIn("Installation steps completed", output)

    def test_browse_back_help_and_invalid_input_are_local(self):
        output = self.menu("0\n1+1\n5\n2\nh\nb\nb\nq\n")
        self.assertIn("Enter a number", output)
        self.assertIn("SERVER / DNS filtering / Filter categories", output)
        self.assertIn("(make dnsfilter-disable-malware)", output)
        self.assertEqual(output.count("GETTING STARTED"), 2)
        self.assertEqual(self.log.read_text(), "")

    def test_cancelling_first_selection_or_invalid_inventory_runs_no_action(self):
        self.menu("2\nb\nq\n")
        self.env["SERVERS"] = "invalid alias\t192.0.2.1:22"
        output = self.menu("2\nq\n")
        self.assertIn("Invalid server alias", output)
        self.assertEqual(self.log.read_text().splitlines(), ["menu-select|", "menu-select|"])

    def test_select_switch_cancel_and_recover_from_failed_action(self):
        output = self.menu("2\n2\n\ns\n1\ns\nb\n4\n1\nq\n", "menu")
        self.assertRegex(output, r"vpn-check on two \(192\.0\.2\.2:2222\) failed after \d+m \d{2}s")
        self.assertIn("Selected server: one", output)
        self.assertEqual(self.log.read_text().splitlines(), [
            "menu-select|", "vpn-check|two", "menu-select --switch|two", "menu-select --switch|one", "vpn-client-list|one"])

    def test_menu_alias_selection_and_invalid_preselection(self):
        output = self.menu("2\ns\ninvalid\ntwo\n4\n1\nq\n", "WG_SERVER=missing")
        self.assertIn("Choose one server by its inventory alias", output)
        self.assertIn("Choose a listed number or alias", output)
        self.assertIn("Selected server: two (192.0.2.2:2222)", output)
        self.assertEqual(self.log.read_text().splitlines(), [
            "menu-select|missing", "menu-select --switch|missing", "vpn-client-list|two"])

    def test_server_list_never_prompts_or_selects_a_host(self):
        output = self.menu("", "server-list")
        self.assertIn("one\t192.0.2.1:22", output)
        self.assertIn("two\t192.0.2.2:2222", output)
        self.assertEqual(self.log.read_text(), "server-list|\n")

    def test_single_server_and_confirmation_default_to_cancel(self):
        self.env["SERVERS"] = "one\t192.0.2.1:22"
        output = self.menu("5\n6\n3\n\n3\ny\n3\ndnsfilter-rollback/two\n3\ndnsfilter-rollback/one\nq\n",
                           "WG_CONFIRM=dnsfilter-rollback/one")
        self.assertIn("overwrite SQLite with its snapshot on one (192.0.2.1:22).", output)
        self.assertEqual(output.count("Cancelled."), 3)
        self.assertIn("Completed make dnsfilter-rollback", output)
        self.assertEqual(self.log.read_text().splitlines(), ["menu-select|", "dnsfilter-rollback|one"])

    def test_command_line_server_can_change_and_confirmation_is_interactive(self):
        output = self.menu("s\n2\n4\n4\ntwo/phone\nq\n", "WG_SERVER=one",
                           "CLIENT_NAME=stale", "WG_CONFIRM_REMOVE=one/stale")
        self.assertIn("Received two/phone", output)
        self.assertIn("Completed make vpn-client-remove on two", output)

    def test_ipv6_changes_require_separate_approvals(self):
        output = self.menu("6\n7\n\n8\nserver-ipv6-disable/two\n8\nserver-ipv6-disable/one\n\n"
                           "9\nserver-ipv6-restore/one\nq\n", "WG_SERVER=one")
        self.assertIn("Cancelled.", output)
        self.assertIn("Completed make server-ipv6-restore", output)
        self.assertEqual(self.log.read_text().splitlines(), [
            "menu-select|one", "server-ipv6-status|one", "server-ipv6-disable|one", "server-ipv6-restore|one"])

    def test_security_scans_select_once_and_reports_are_local(self):
        output = self.menu("12\n4\n\n5\n\n1\n2\n\n2\n\n3\nq\n")
        self.assertIn("Security scans", output)
        self.assertEqual(self.log.read_text().splitlines(), [
            "security-reports|", "security-critical|", "menu-select|", "server-security-scan|two",
            "server-osv-scan|two", "podman-osv-scan|two"])

    def test_local_rehearsal_needs_no_inventory(self):
        self.menu("8\n4\nq\n")
        self.assertEqual(self.log.read_text(), "test -p test_server_recovery.py|\n")

    def test_interrupt_monitor_returns_to_menu(self):
        output = self.menu("10\n1\n", "WG_SERVER=one", interrupt=True)
        self.assertIn("Interrupted make vpn-monitor", output)
        self.assertEqual(output.count("SERVER / Logs and monitoring"), 2)
