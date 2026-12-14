"""Guided setup runs with isolated SSH and Ansible substitutes."""

import json
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch, Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import container_cli
import dnsfilter_admin as admin


class GuidedAdminTests(unittest.TestCase):
    def test_select_individual_enrolled_ip_and_validate_dns_hostname(self):
        self.assertEqual(admin.hostname("Dns.Example.test."), "dns.example.test")
        for value in ["10.99.0.1", "dns", "name/test.example", "name.test;id", "https://dns.example.test", "abc..test"]:
            with self.assertRaises(ValueError):
                admin.hostname(value)
        peers = "key 10.99.0.2/32 10.99.0.0/24 2001:db8::/32\nkey2 (none)"
        with patch("builtins.input", return_value="10.99.0.3"), self.assertRaises(ValueError):
            admin.choose_peer(peers, None)
        with patch("builtins.input", return_value=""):
            self.assertEqual(admin.choose_peer(peers, "10.99.0.2"), "10.99.0.2")

    def test_setup_over_verified_ssh_keeps_password_and_hash_out_of_arguments(self):
        password = "test-only-password"
        hashed = "$argon2id$v=19$m=65536,t=3,p=1$" + "A" * 22 + "$" + "B" * 43
        files = []
        requests = []
        server = ("vpn", "192.0.2.1", 2222, {"ansible_user": "operator"})

        def execute(argv, **kwargs):
            self.assertNotIn(password, str(argv))
            self.assertNotIn(hashed, str(argv))
            if argv[0] == "ansible-playbook":
                self.assertEqual(argv[argv.index("--limit") + 1], "vpn")
                files.append(path := Path(argv[-1][1:]))
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)
                settings = json.loads(path.read_text())
                self.assertEqual(settings["dnsfilter_action"], "admin-setup")
                self.assertEqual(settings["dnsfilter_admin_peer"], "10.99.0.2")
                self.assertEqual(settings["dnsfilter_admin_source"], "certbot")
                self.assertEqual(settings["dnsfilter_new_hash"], hashed)
                self.assertNotIn(password, path.read_text())
                return
            self.assertEqual(argv[0], "ssh")
            self.assertIn("StrictHostKeyChecking=yes", argv)
            self.assertIn("ForwardAgent=no", argv)
            self.assertTrue(argv[-1].startswith("sudo -n -- "))
            requests.append(argv[-1])
            out = ""
            if "-checkConfig" in argv[-1]:
                out = '{"dashboard_addr":"10.99.0.1:18081","database_path":"/var/lib/dnsfilter/dnsfilter.db"}'
            if "allowed-ips" in argv[-1]:
                out = "key 10.99.0.2/32"
            if "-hashPassword" in argv[-1]:
                self.assertIn("-T", argv)
                self.assertEqual(kwargs["input"], password + "\n")
                out = hashed
            missing = "/etc/wireguard-dnsfilter/admin/" in argv[-1]
            return subprocess.CompletedProcess(argv, int(missing), stdout=out)

        with patch.object(container_cli, "servers", return_value=[server]), patch.object(admin.sys.stdin, "isatty", return_value=True), \
                patch("builtins.input", side_effect=["dns.example.test", "10.99.0.2", ""]), \
                patch.object(admin.getpass, "getpass", side_effect=["short", password, "mismatch", password, password]), \
                patch.object(admin.subprocess, "run", execute):
            container_cli.main("dnsfilter-admin-setup", [])
        self.assertFalse(any("/usr/bin/certbot" in command for command in requests))
        self.assertEqual(sum("-hashPassword" in command for command in requests), 1)
        self.assertEqual(len(files), 1)
        self.assertFalse(files[0].exists())

    def test_enter_reuses_installed_grant_certificate_and_password(self):
        saved = {"enabled": True, "origin": "https://admin.example.test:18443", "allowed_clients": ["10.44.0.4/32"]}
        settings = {}

        def execute(argv, **kwargs):
            if argv[0] == "ansible-playbook":
                settings.update(json.loads(Path(argv[-1][1:]).read_text()))
            out = ""
            if "-checkConfig" in argv[-1]:
                out = '{"dashboard_addr":"10.44.0.1:18081","database_path":"fixture"}'
            if "config.yml" in argv[-1]:
                out = json.dumps({"dashboard": {"admin": saved}})
            if "allowed-ips" in argv[-1]:
                out = "key 10.44.0.4/32"
            return subprocess.CompletedProcess(argv, 0, stdout=out)

        server = ("vpn", "192.0.2.1", 22, {"ansible_user": "root"})
        with patch.object(admin.sys.stdin, "isatty", return_value=True), patch("builtins.input", return_value=""), \
                patch.object(admin.getpass, "getpass", return_value=""), patch.object(admin.subprocess, "run", execute):
            admin.configure(server, lambda _: ["ssh"], "fixture")
        self.assertEqual(settings["dnsfilter_admin_hostname"], "admin.example.test")
        self.assertEqual(settings["dnsfilter_admin_peer"], "10.44.0.4")
        self.assertEqual(settings["dnsfilter_admin_source"], "installed")
        self.assertEqual(settings["dnsfilter_new_hash"], "")

    def test_reassigning_the_administrator_stops_before_certificate_or_password_changes(self):
        server = ("vpn", "192.0.2.1", 22, {"ansible_user": "root"})
        report = '{"dashboard_addr":"10.44.0.1:18081","database_path":"fixture"}'
        with patch.object(admin.sys.stdin, "isatty", return_value=True), \
                patch.object(admin, "installed_admin", return_value=("admin.example.test", "10.44.0.4")), \
                patch.object(admin.subprocess, "run", side_effect=[Mock(stdout=report), Mock(stdout="key 10.44.0.5/32")]), \
                patch.object(admin, "certificate") as certificate, patch("builtins.input", side_effect=["", "10.44.0.5", "yes"]):
            with self.assertRaisesRegex(ValueError, "dnsfilter-admin-setup/vpn"):
                admin.configure(server, lambda _: ["ssh"], "fixture")
            certificate.assert_not_called()

    def test_missing_certificate_offers_dns_challenge_without_opening_ports(self):
        remote = Mock(return_value=subprocess.CompletedProcess([], 1))
        with patch("builtins.input", return_value="no"), self.assertRaisesRegex(ValueError, "cancelled"):
            admin.certificate(remote, "vpn.example.test")
        self.assertTrue(all(call.args[0] == "test" for call in remote.call_args_list))
        with patch("builtins.input", return_value="yes"):
            self.assertEqual(admin.certificate(remote, "vpn.example.test"), "certbot")
        remote.assert_called_with("/usr/bin/certbot", "certonly", "--manual", "--preferred-challenges",
                                  "dns", "--cert-name", "vpn.example.test", "-d", "vpn.example.test", tty=True)

    def test_keep_existing_password(self):
        remote = Mock()
        with patch.object(admin.getpass, "getpass", return_value=""):
            self.assertEqual(admin.password_hash(remote, True), "")
        remote.assert_not_called()

    def test_invalid_entries_stay_local_and_allow_retry_at_byte_limits(self):
        for password in ("é" * 6, "x" * 1024):
            with self.subTest(length=len(password.encode())):
                remote = Mock()
                remote.return_value.stdout = "$argon2id$v=19$m=65536,t=3,p=1$" + "A" * 22 + "$" + "B" * 43
                entries = ["", "x" * 11, "é" * 513, "test-only\npassword", password, "wrong", password, password]
                with patch.object(admin.getpass, "getpass", side_effect=entries), patch("builtins.print") as output:
                    self.assertEqual(admin.password_hash(remote, False), remote.return_value.stdout)
                self.assertIn("12 to 1024 bytes", output.call_args_list[0].args[0])
                self.assertNotIn(password, str(output.call_args_list))
                remote.assert_called_once()
                self.assertEqual(remote.call_args.kwargs["data"], password + "\n")

    def test_failed_challenge_shows_checks_and_stops_before_password_setup(self):
        def remote(*args, **kwargs):
            if args[0] == "/usr/bin/certbot":
                raise subprocess.CalledProcessError(1, args)
            return subprocess.CompletedProcess(args, 1 if args[1] == "-s" else 0)

        with patch("builtins.input", return_value="yes"), patch("builtins.print") as output:
            with self.assertRaisesRegex(ValueError, "rerun make dnsfilter-admin-setup"):
                admin.certificate(remote, "vpn.example.test")
        for resolver in ("1.1.1.1", "8.8.8.8"):
            self.assertIn(f"dig @{resolver} +short TXT _acme-challenge.vpn.example.test.",
                          output.call_args.args[0])
