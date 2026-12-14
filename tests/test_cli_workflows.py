"""Operator prompts, exact host selection and the playbooks behind status and revocation."""

import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import yaml
from test_dnsfilter import ROOT, container_cli as cli, templates
from controller_renewal import renewal
from gateway import inventory_servers, select_server
from wireguard_manager import saved_dns_route, OperationError
from wireguard_settings import settings as interface_settings

HOSTS = [("one", "192.0.2.1", 22, {"ansible_user": "root"}),
         ("two", "192.0.2.2", 2222, {"ansible_user": "admin"})]


class OperatorTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.dict(os.environ, {}, clear=True))
        self.enterContext(patch.object(cli, "servers", return_value=HOSTS))
        self.run = self.enterContext(patch.object(cli, "run"))

    def test_limit_is_an_exact_alias_for_every_playbook(self):
        os.environ.update(WG_SERVER="two", CLIENT_NAME="phone", DNSFILTER="yes", WG_CONFIRM_REMOVE="two/phone")
        for command in [*cli.PLAYBOOKS, "dnsfilter-update-resolvers", "dnsfilter-rollback-resolvers",
                        "check-auto-upgrades", "playbook"]:
            with self.subTest(command=command):
                self.run.reset_mock()
                cli.main(command, ["wireguard_client_list.yml"] if command == "playbook" else [])
                self.assertTrue(self.run.called)
                for call in self.run.call_args_list:
                    self.assertEqual(call.args.count("--limit"), 1)
                    self.assertEqual(call.args[call.args.index("--limit") + 1], "two")

    def test_boot_policy_commands_select_the_exact_operation(self):
        for action in ("disable", "restore", "status"):
            cli.main(f"server-ipv6-{action}", ["--limit", "two", "--check"])
            args = self.run.call_args.args
            self.assertIn("server_ipv6.yml", args)
            self.assertEqual(json.loads(args[args.index("--extra-vars") + 1]), {"server_ipv6_action": action})
            self.assertIn("--check", args)

    def test_no_default_or_group_on_multiple_servers(self):
        with patch.object(sys.stdin, "isatty", return_value=False):
            with self.assertRaisesRegex(ValueError, "WG_SERVER"):
                cli.main("vpn-client-remove", [])
        for alias in ("all", "one,two", "*", "unknown", "one:two", ""):
            with self.assertRaises(ValueError):
                cli.main("dnsfilter-status", ["--limit", alias])
        self.run.assert_not_called()
        cli.main("dnsfilter-rollback", ["--limit", "two", "--check"])
        self.assertIn("--check", self.run.call_args.args)
        self.assertIn("two", self.run.call_args.args)
        with patch.dict(os.environ, WG_SERVER="one"), self.assertRaises(ValueError):
            cli.main("vpn-check", ["--limit=two"])

    def test_direct_number_retry_and_alias_selection_are_identical(self):
        for answers in (["bad", "0", "2"], ["two"]):
            with patch.object(sys.stdin, "isatty", return_value=True), \
                    patch("builtins.input", side_effect=answers), patch("sys.stderr", new_callable=io.StringIO) as ui:
                cli.main("vpn-check", [])
            self.assertIn("Selected server: two (192.0.2.2:2222)", ui.getvalue())
            self.assertEqual(self.run.call_args.args[-2:], ("--limit", "two"))
        for answer in ("b", "q", ""):
            with patch.object(sys.stdin, "isatty", return_value=True), patch("builtins.input", return_value=answer), \
                    self.assertRaisesRegex(ValueError, "cancelled"):
                cli.main("vpn-check", [])
        self.assertEqual(self.run.call_count, 2)

    def test_numbers_are_only_indexes_at_the_interactive_prompt(self):
        for value in ("2", "@two", ""):
            with patch.dict(os.environ, WG_SERVER=value), self.assertRaises(ValueError):
                select_server(HOSTS)
        hosts = [("2", "2001:db8::1", 2222, {}), ("q", "192.0.2.2", 22, {})]
        with patch.object(sys.stdin, "isatty", return_value=True), patch("sys.stderr", new_callable=io.StringIO) as ui, \
                patch("builtins.input", side_effect=["2", "@2", "@q"]):
            self.assertEqual(select_server(hosts), hosts[0])
            self.assertIn("Type @2 or @q", ui.getvalue())
            self.assertIn("[2001:db8::1]:2222", ui.getvalue())
            self.assertEqual(select_server(hosts), hosts[1])
        self.assertEqual(select_server(hosts, requested="2"), hosts[0])

    def test_non_playbook_commands_honor_limits_and_reject_conflicts(self):
        cli.main("check-ssh", ["--limit", "two"])
        self.assertEqual(self.run.call_args.args[-2:], ("192.0.2.2", "sudo -n true"))
        with patch.object(cli, "update_trust") as trust:
            cli.main("trust-host", ["-ltwo"])
            self.assertEqual(trust.call_args.args[2], HOSTS[1])
        with patch.object(os, "execvp") as execute:
            cli.main("dnsfilter-logs", ["--limit=one"])
            self.assertEqual(execute.call_args.args[1][-2], HOSTS[0][1])
        with patch.object(sys.stdin, "isatty", return_value=True), patch.dict(os.environ, WG_SERVER="one"):
            for command in ("check-auto-upgrades", "trust-host", "clean_known_hosts", "check-ssh", "vpn-monitor",
                            "dnsfilter-logs", "dnsfilter-admin-setup", "dnsfilter-renew", "server-backup", "server-restore"):
                with self.subTest(command=command), self.assertRaisesRegex(ValueError, "same server"):
                    cli.main(command, ["--limit", "two"])
        with self.assertRaisesRegex(ValueError, "only one"):
            cli.main("vpn-check", ["--limit", "one", "-ltwo"])
        with self.assertRaisesRegex(ValueError, "Only --limit"):
            cli.main("check-ssh", ["--unknown"])

    def test_session_rejects_an_endpoint_change_until_reselected(self):
        for previous in ("192.0.2.1:2222", "192.0.2.2:22"):
            with patch.dict(os.environ, WG_SERVER="two", WG_MENU_ENDPOINT=previous):
                with self.assertRaisesRegex(ValueError, "changed"):
                    cli.main("server-hardening", [])
                with patch("builtins.input", return_value="two"):
                    self.assertEqual(select_server(HOSTS, menu=True, switch=True), HOSTS[1])
        self.run.assert_not_called()
        with patch.dict(os.environ, WG_SERVER="two", WG_MENU_ENDPOINT="192.0.2.2:2222"):
            cli.main("vpn-check", [])
            self.assertEqual(self.run.call_args.args[-2:], ("--limit", "two"))

    def test_interactive_monitor_uses_selected_server(self):
        with patch.object(sys.stdin, "isatty", return_value=True), patch("builtins.input", return_value="two"), \
                patch.object(os, "execvp") as execute:
            cli.main("vpn-monitor", [])
        self.assertEqual(execute.call_args.args[1][-2], HOSTS[1][1])
        self.assertEqual(select_server(HOSTS[:1]), HOSTS[0])

    def test_removal_requires_confirmation_even_with_a_supplied_name(self):
        os.environ.update(WG_SERVER="two", CLIENT_NAME="phone")
        with patch.object(sys.stdin, "isatty", return_value=False), self.assertRaisesRegex(ValueError, "WG_CONFIRM_REMOVE"):
            cli.main("vpn-client-remove", [])
        with patch.object(sys.stdin, "isatty", return_value=True):
            for answer in ("", "yes", "one/phone", "two/other"):
                with patch("builtins.input", return_value=answer), self.assertRaisesRegex(ValueError, "cancelled"):
                    cli.main("vpn-client-remove", [])
            self.run.assert_not_called()
            with patch("builtins.input", return_value="two/phone"):
                cli.main("vpn-client-remove", [])
        self.assertEqual(self.run.call_args.kwargs["env"]["WG_CONFIRM_REMOVE"], "two/phone")
        self.assertNotIn("--extra-vars", self.run.call_args.args)

    def test_enter_preserves_filter_or_external_route(self):
        os.environ["WG_SERVER"] = "one"
        with patch("builtins.input", side_effect=[""]):
            cli.main("vpn-server-setup", [])
        self.assertEqual(json.loads(self.run.call_args.args[-1]), {"wireguard_keep_dns": True})
        for enabled, dns in ((True, "10.44.0.1"), (False, "9.9.9.9")):
            config = templates().get_template("wg0.conf.j2").render(
                wireguard_address="10.44.0.1/24", wireguard_port=51820,
                server_priv_key_final="fixture", dnsfilter_enabled=enabled, dns_server=dns)
            self.assertEqual(saved_dns_route(config), {"enabled": enabled, "resolver": dns})
        with self.assertRaises(OperationError):
            saved_dns_route("[Interface]\n")

    def test_resolver_prompt_and_scripted_keep(self):
        os.environ["WG_SERVER"] = "one"
        with patch("builtins.input", side_effect=["no", ""]):
            cli.main("vpn-server-setup", [])
        self.assertEqual(json.loads(self.run.call_args.args[-1]),
                         {"dnsfilter_enabled": False, "wireguard_keep_resolver": True})
        with patch.dict(os.environ, DNSFILTER="keep"), patch("builtins.input", side_effect=AssertionError):
            cli.main("vpn-server-setup", [])
        self.assertEqual(json.loads(self.run.call_args.args[-1]), {"wireguard_keep_dns": True})

    def test_settings_reader_rejects_malformed_or_ambiguous_values(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.assertEqual(interface_settings(root), {})
            config = root / "wg0.conf"
            for extra in ("MTU = 1279", "ListenPort = 1234", "Address = 10.1.1.1/24", "[Interface]"):
                config.write_text("[Interface]\nAddress = 10.0.0.1/24\nListenPort = 51820\n" + extra)
                with self.assertRaises(ValueError):
                    interface_settings(root)

    def test_invalid_ssh_ports_retry_without_losing_other_fields(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "inventory.ini"
            path.touch()
            with patch.object(cli, "INVENTORY", str(path)), patch("builtins.print") as notices, \
                    patch("builtins.input", side_effect=["vpn.example.test", "admin", "oops", "-1", "65536", "2222"]):
                cli.init()
            self.assertIn("ansible_user=admin ansible_port=2222", path.read_text())
            self.assertEqual(str(notices.call_args_list).count("between 1 and 65535"), 3)
        bad = {"servers": {"hosts": ["vpn"]}, "_meta": {"hostvars": {"vpn": {"ansible_port": "oops"}}}}
        with self.assertRaisesRegex(ValueError, "Invalid ansible_port for vpn"):
            inventory_servers("test", lambda *a, **kw: subprocess.CompletedProcess([], 0, stdout=json.dumps(bad)))
        with self.assertRaisesRegex(ValueError, "also a group"):
            inventory_servers("test", lambda *a, **kw: subprocess.CompletedProcess([], 0, stdout='{"servers":{"hosts":["servers"]}}'))

    def test_renewal_disable_requires_the_action_and_server(self):
        with tempfile.TemporaryDirectory() as state, patch("controller_renewal.STATE", Path(state)), \
                patch.object(sys.stdin, "isatty", return_value=True), patch.object(subprocess, "run") as run:
            for answer in ("", "yes", "dnsfilter-renewal-disable/two"):
                with patch("builtins.input", return_value=answer), self.assertRaisesRegex(ValueError, "Cancelled"):
                    renewal("dnsfilter-renewal-disable", HOSTS[0], lambda _: ["ssh"])
            run.assert_not_called()
            with patch("builtins.input", return_value="dnsfilter-renewal-disable/one"):
                renewal("dnsfilter-renewal-disable", HOSTS[0], lambda _: ["ssh"])
            self.assertIn("disable", run.call_args.args[0][-1])

    def test_forget_host_checks_the_selected_alias_before_updating_trust(self):
        os.environ["WG_SERVER"] = "two"
        with patch.object(cli, "update_trust") as update, patch.object(sys.stdin, "isatty", return_value=False):
            with self.assertRaisesRegex(ValueError, "WG_CONFIRM=clean_known_hosts/two"):
                cli.main("clean_known_hosts", [])
            for wrong in ("yes", "clean_known_hosts/one", "dnsfilter-rollback/two"):
                with patch.dict(os.environ, WG_CONFIRM=wrong), self.assertRaisesRegex(ValueError, "Cancelled"):
                    cli.main("clean_known_hosts", [])
            update.assert_not_called()
            with patch.dict(os.environ, WG_CONFIRM="clean_known_hosts/two"):
                cli.main("clean_known_hosts", [])
            self.assertEqual(update.call_args.args[2], HOSTS[1])


class LocalPlaybookTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.env = dict(os.environ, ANSIBLE_FILTER_PLUGINS=str(ROOT / "filter_plugins"),
                        ANSIBLE_NOCOLOR="1", ANSIBLE_GATHERING="explicit",
                        PATH=str(self.root) + os.pathsep + os.environ["PATH"])
        self.inventory = self.root / "inventory.ini"
        self.inventory.write_text("[servers]\nvpn ansible_connection=local ansible_become=false "
                                  f"ansible_python_interpreter={sys.executable}\n")

    def play(self, tasks, success=True, check=False, **variables):
        path = self.root / "play.yml"
        path.write_text(yaml.safe_dump([dict(hosts="servers", gather_facts=False, tasks=tasks, vars=variables)]))
        result = subprocess.run(["ansible-playbook", "-i", str(self.inventory), str(path)] + (["--check"] if check else []),
                                stdin=subprocess.DEVNULL, env=self.env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=60)
        self.assertEqual(result.returncode == 0, success, result.stdout)
        return result.stdout

    def test_real_ansible_list_hosts_honors_the_selected_alias_before_double_dash(self):
        self.inventory.write_text("[servers]\nfirst ansible_connection=local\nsecond ansible_connection=local\n")
        self.env.pop("WG_SERVER", None)
        self.env["PYTHONPATH"] = str(ROOT / "scripts")
        result = subprocess.run(
            [sys.executable, "-c", "import container_cli as cli, sys; cli.INVENTORY = sys.argv[1]; "
             "cli.main('playbook', sys.argv[2:])", str(self.inventory),
             "-Clsecond", "--list-hosts", "--", "wireguard_client_list.yml"],
            cwd=ROOT, stdin=subprocess.DEVNULL, env=self.env, text=True, capture_output=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertRegex(result.stdout, r"(?m)^\s+second\s*$")
        self.assertNotRegex(result.stdout, r"(?m)^\s+first\s*$")

    def test_destructive_playbooks_require_an_exact_confirmation_and_allow_previews(self):
        (self.root / "tasks").symlink_to(ROOT / "tasks", target_is_directory=True)
        for path, expected, variables in (
            ("wireguard_client_add.yml", "rotate-psk/vpn/phone", dict(client_name="phone", rotate_psk=True)),
            ("wireguard_disable_insecure_clients.yml", "revoke-insecure/vpn", {}),
            ("wireguard_dnsfilter.yml", "dnsfilter-rollback/vpn", dict(dnsfilter_action="rollback")),
            ("wireguard_resolvers.yml", "dnsfilter-rollback-resolvers/vpn", dict(dnsfilter_resolver_action="rollback")),
            ("server_hardening.yml", "server-hardening/vpn", {}),
            ("server_ipv6.yml", "server-ipv6-disable/vpn", {"server_ipv6_action": "disable"}),
            ("server_ipv6.yml", "server-ipv6-restore/vpn", {"server_ipv6_action": "restore"}),
            ("server_firewall_setup.yml", "vpn-firewall-setup/vpn", {}),
        ):
            with self.subTest(path=path):
                play = yaml.safe_load((ROOT / path).read_text())[0]
                guard = next(t for t in play.get("pre_tasks", []) + play["tasks"]
                             if t.get("ansible.builtin.include_tasks") == "tasks/confirm_operation.yml")
                self.env.pop("WG_CONFIRM", None)
                output = self.play([guard], success=False, **variables)
                self.assertIn(f"WG_CONFIRM={expected}", output)
                self.play([guard], check=True, **variables)
                self.env["WG_CONFIRM"] = expected
                self.play([guard], **variables)
        self.env["WG_CONFIRM"] = "rotate-psk/vpn/other"
        rotate = yaml.safe_load((ROOT / "wireguard_client_add.yml").read_text())[0]["tasks"]
        guard = next(t for t in rotate if t.get("ansible.builtin.include_tasks") == "tasks/confirm_operation.yml")
        self.play([guard], success=False, client_name="phone", rotate_psk=True)
        self.play([guard], client_name="phone", rotate_psk=False)

    def test_dns_administrator_guard_only_runs_for_changed_grants(self):
        (self.root / "tasks").symlink_to(ROOT / "tasks", target_is_directory=True)
        policy = yaml.safe_load((ROOT / "roles/dnsfilter/tasks/policy.yml").read_text())
        guard = next(t for t in policy if t["name"].startswith("Confirm removal"))
        current = {"enabled": True, "allowed_clients": ["10.0.0.4/32"], "origin": "https://admin.example.test:18443"}
        previous = {"dashboard": {"admin": current}}
        self.env.pop("WG_CONFIRM", None)
        self.play([guard], dnsfilter_saved_policy=previous, dnsfilter_candidate_policy=previous)
        for new, action in (({}, "disable"), (dict(current, allowed_clients=["10.0.0.5/32"]), "setup")):
            output = self.play([guard], success=False, dnsfilter_saved_policy=previous,
                               dnsfilter_candidate_policy={"dashboard": {"admin": new}})
            self.assertIn(f"WG_CONFIRM=dnsfilter-admin-{action}/vpn", output)

    def test_wireguard_status_is_read_only_and_returns_nonzero_on_failure(self):
        wg = self.root / "wg"
        wg.write_text('#!/bin/sh\necho "fixture wg0"\nexit "$FIXTURE_STATUS"\n')
        wg.chmod(0o700)
        tasks = yaml.safe_load((ROOT / "wireguard_server_status.yml").read_text())[0]["tasks"]
        for code in (1, 0):
            self.env["FIXTURE_STATUS"] = str(code)
            output = self.play(tasks, success=not code)
            self.assertIn("changed=0", output)
            self.assertIn("fixture wg0", output)

    def test_export_displays_host_directory(self):
        self.env["WG_CLIENTS_DIR"] = "/home/operator/vpn exports"
        report = yaml.safe_load((ROOT / "tasks/export_client.yml").read_text())[-1]
        output = self.play([report], client_name="phone", export_extension="png")
        self.assertIn("/home/operator/vpn exports/vpn/phone.png", output)

    def test_removal_checks_confirmation_and_reads_admin_privately(self):
        policy = self.root / "config.yml"
        policy.write_text("dashboard:\n  admin:\n    enabled: true\n    allowed_clients: [10.99.0.2/32]\n")
        source = (ROOT / "wireguard_client_remove.yml").read_text().replace(
            "/etc/wireguard-dnsfilter/config.yml", str(policy))
        tasks = yaml.safe_load(source)[0]["tasks"]
        guard = tasks[1:5]
        self.env.pop("WG_CONFIRM_REMOVE", None)
        self.assertIn("confirm", self.play(guard, success=False, client_name="phone"))
        # A check-mode preview must stop before reaching the mutation block.
        install = next(i for i, t in enumerate(tasks) if t["name"] == "Install transaction helper")
        sentinel = {"ansible.builtin.fail": {"msg": "ran past preview"}}
        preview = self.play([*tasks[1:install], sentinel], check=True, client_name="phone")
        self.assertIn("Selected client phone on vpn", preview)
        self.assertNotIn("10.99.0.2", preview)
        self.env["WG_CONFIRM_REMOVE"] = "vpn/phone"
        self.assertIn("confirm", self.play(guard, success=False, client_name="other"))
        check = {"ansible.builtin.assert": {"that": "admin_network == expected"}}
        for network in ("10.99.0.2/32", ""):
            self.play([*guard, check], client_name="phone", expected=network)
            policy.unlink(missing_ok=True)

    def test_setup_defaults_explicit_overrides_and_existing_public_settings(self):
        script = self.root / "settings.py"
        script.write_text((ROOT / "files/wireguard_settings.py").read_text().replace("/etc/wireguard", str(self.root)))
        tasks = yaml.safe_load((ROOT / "tasks/load_wireguard_settings.yml").read_text())
        tasks[0]["ansible.builtin.script"].update(cmd=str(script), executable=sys.executable)
        defaults = yaml.safe_load((ROOT / "wireguard_server_setup.yml").read_text())[0]["pre_tasks"][-1]
        verify = {"ansible.builtin.assert": {"that": [
            "wireguard_address == expected[0]", "wireguard_port == expected[1]", "wireguard_mtu == expected[2]",
            "(rosenpass_port | default(9999)) == expected[3]", "wireguard_previously_configured == expected[4]",
            "wireguard_keep_dns == expected[5]"]}}
        self.play([*tasks, defaults, verify], expected=["10.99.0.1/24", 51820, 1280, 9999, False, True])
        (self.root / "wg0.conf").write_text("[Interface]\nPrivateKey = PRIVATE_FIXTURE\nAddress = 10.28.1.1/24\n"
                                           "ListenPort = 50000\nMTU = 1360\n[Peer]\nPresharedKey = PRIVATE_FIXTURE\n")
        (self.root / "rosenpass").mkdir()
        (self.root / "rosenpass/port").write_text("9876")
        self.assertNotIn("PRIVATE_FIXTURE", json.dumps(interface_settings(self.root)))
        self.play([*tasks, defaults, verify], expected=["10.28.1.1/24", 50000, 1360, 9876, True, True])
        self.play([*tasks, defaults, verify], wireguard_port=55555, dnsfilter_enabled=True,
                  expected=["10.28.1.1/24", 55555, 1360, 9876, True, False])

    def test_disabled_update_schedule_survives_setup_but_restore_can_replace_it(self):
        tasks = yaml.safe_load((ROOT / "tasks/configure_wireguard.yml").read_text())
        adapter = next(t for t in tasks if t.get("ansible.builtin.import_role", {}).get("name") == "host_updates")
        role = yaml.safe_load((ROOT / "roles/host_updates/tasks/main.yml").read_text())
        periodic = next(t for t in role if t["name"] == "Configure periodic updates")
        periodic["vars"].update(adapter["vars"])
        target = self.root / "20auto-upgrades"
        periodic["ansible.builtin.copy"]["dest"] = str(target)
        disabled = 'APT::Periodic::Unattended-Upgrade "0";\n'
        target.write_text(disabled)
        self.play([periodic], wireguard_previously_configured=True)
        self.assertEqual(target.read_text(), disabled)
        self.play([periodic], wireguard_previously_configured=True, wireguard_restore_updates=True)
        self.assertIn('Unattended-Upgrade "1";', target.read_text())

        self.play([periodic], wireguard_previously_configured=True, wireguard_restore_updates=False)
        self.assertIn('Unattended-Upgrade "0";', target.read_text())
        before = target.stat().st_mtime_ns
        self.play([periodic], wireguard_previously_configured=True, wireguard_restore_updates=False)
        self.assertEqual(target.stat().st_mtime_ns, before)
        self.play([periodic], wireguard_previously_configured=False)
        self.assertIn('Unattended-Upgrade "1";', target.read_text())

    def test_empty_external_resolver_never_reuses_filter_gateway(self):
        tasks = yaml.safe_load((ROOT / "wireguard_server_setup.yml").read_text())[0]["tasks"]
        reuse = next(t for t in tasks if t["name"].startswith("Reuse the external resolver"))
        for filtered, resolver in ((True, "10.99.0.1"), (False, "9.9.9.9")):
            policy = json.dumps({"dns": {"enabled": filtered, "resolver": resolver}})
            verify = {"ansible.builtin.assert": {"that": "dns_server == expected"}}
            self.play([reuse, verify], wireguard_policy={"stdout": policy}, wireguard_keep_resolver=True,
                      dns_server="1.1.1.1", expected="1.1.1.1" if filtered else resolver)

    def test_saved_route_overrides_setup_defaults(self):
        tasks = yaml.safe_load((ROOT / "wireguard_server_setup.yml").read_text())[0]["tasks"]
        preserve = next(t for t in tasks if t["name"].startswith("Preserve the DNS route"))
        for route in (None, {"enabled": True, "resolver": "10.99.0.1"}, {"enabled": False, "resolver": "9.9.9.9"}):
            policy = json.dumps({"dns": route} if route else {})
            verify = {"ansible.builtin.assert": {"that": ["dnsfilter_enabled == expected.enabled",
                                                          "dns_server == expected.resolver"]}}
            self.play([preserve, verify], wireguard_policy={"stdout": policy}, wireguard_keep_dns=True,
                      dnsfilter_enabled=False, dns_server="1.1.1.1",
                      expected=route or {"enabled": False, "resolver": "1.1.1.1"})
