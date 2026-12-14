"""Real file operations and failure recovery with simulated system commands."""

import base64
import hashlib
import json
import multiprocessing
import os
from pathlib import Path
import sys
import tempfile
import time
import unittest
import zipfile
from unittest.mock import patch

from jinja2 import Environment, FileSystemLoader

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "files"), str(ROOT / "filter_plugins")]

from wireguard_config import atomic_write, sections
from wireguard_manager import OperationError, WireGuardManager
from wireguard_policy import split_peers, usable_key
from wireguard_firewall import run_command
from wireguard import FilterModule


def public_key(private):
    return base64.b64encode(hashlib.sha256(private.strip().encode()).digest()).decode()


class FakeSystem:
    def __init__(self, directory):
        self.directory = Path(directory)
        self.fail_sync = False
        self.calls = []
        self.live = set()
        self.psks = {}
        self.active = True
        self.fail_start = False
        self.fail_rollback_stop = False
        self.ssh_connected = True
        self.generated_keys = 0
        self.delay_ip = 0
        self.interface_missing = False
        self.rosenpass_enabled = False
        self.rosenpass_active = False
        self.ufw_rules = set()

    def __call__(self, argv, stdin=None):
        self.calls.append(argv)
        if argv == ["wg", "pubkey"]:
            return public_key(stdin) + "\n"
        if argv == ["wg", "genpsk"]:
            return base64.b64encode(os.urandom(32)).decode() + "\n"
        if argv[:1] == ["qrencode"]:
            Path(argv[4]).write_bytes(hashlib.sha256(Path(argv[6]).read_bytes()).digest())
            return ""
        if argv[:4] == ["wg", "set", "wg0", "peer"] and argv[-1] == "remove":
            if self.fail_sync:
                raise OperationError("Simulated interruption before revocation")
            self.live.discard(argv[4])
            return ""
        if argv == ["wg", "show", "wg0", "preshared-keys"]:
            return "".join(f"{key}\t{self.psks.get(key, '(none)')}\n" for key in self.live)
        if argv[:2] == ["rosenpass", "gen-keys"]:
            Path(argv[3]).write_bytes(os.urandom(32))
            Path(argv[5]).write_bytes(os.urandom(32))
            return ""
        if argv == ["systemctl", "show", "--property=MainPID", "--value", "rosenpass.service"]:
            return "4321\n"
        if argv == ["systemctl", "show", "--property=ActiveState,UnitFileState", "rosenpass.service"]:
            return (f"ActiveState={'active' if self.rosenpass_active else 'inactive'}\n"
                    f"UnitFileState={'enabled' if self.rosenpass_enabled else 'disabled'}\n")
        if argv[0] == "systemctl" and argv[-1] == "rosenpass.service":
            if "enable" in argv or "disable" in argv:
                self.rosenpass_enabled = "enable" in argv
            if "--now" in argv or "start" in argv or "stop" in argv or "restart" in argv:
                self.rosenpass_active = "stop" not in argv and "disable" not in argv
            return ""
        if argv == ["ufw", "show", "added"]:
            return "\n".join(sorted(self.ufw_rules))
        if argv[:2] == ["ufw", "allow"]:
            self.ufw_rules.add(f"ufw allow {argv[2]} comment '{argv[4]}'")
            return ""
        if argv[:3] == ["ufw", "delete", "allow"]:
            self.ufw_rules.discard(f"ufw allow {argv[3]} comment 'Rosenpass'")
            self.ufw_rules.discard(f"ufw allow {argv[3]}")
            return ""
        if argv[0] == "ss":
            return 'UNCONN 0 0 *:9999 *:* users:(("rosenpass",pid=4321,fd=3))'
        if argv[:2] == ["rosenpass", "validate"]:
            return ""
        if argv == ["wg", "genkey"]:
            self.generated_keys += 1
            return base64.b64encode(os.urandom(32)).decode() + "\n"
        if argv == ["ip", "-j", "-4", "address", "show", "dev", "wg0"]:
            time.sleep(self.delay_ip)
            return json.dumps([{"addr_info": [{"family": "inet", "local": "10.99.0.1", "prefixlen": 24}]}])
        if argv == ["wg", "show", "wg0", "listen-port"]:
            return "51821\n"
        if argv == ["wg", "show", "interfaces"]:
            return "wg0\n" if self.active and not self.interface_missing else ""
        if argv[:2] == ["wg-quick", "strip"]:
            return Path(argv[2]).read_text()
        if argv[:2] == ["/usr/bin/python3", "-I"] and Path(argv[2]).name == "wireguard_update_only.py":
            for fields in json.loads(stdin):
                assert "presharedkey" not in fields
            return ""
        if argv[:2] in (["wg", "syncconf"], ["wg", "addconf"]):
            if self.fail_sync:
                raise OperationError("Simulated interruption before syncing")
            for part in sections(stdin):
                if part["section"] == "peer" and "presharedkey" in part["values"]:
                    self.psks[part["values"]["publickey"][0]] = part["values"]["presharedkey"][0]
            peers = {
                key for part in sections(stdin) if part["section"] == "peer"
                for key in part["values"].get("publickey", [])
            }
            assert all(usable_key(self.psks.get(key, "")) for key in peers)
            self.live = peers if argv[1] == "syncconf" else self.live | peers
            return ""
        if argv == ["systemctl", "disable", "--now", "wg-quick@wg0"]:
            self.active = False
            return ""
        if argv == ["systemctl", "stop", "wg-quick@wg0"]:
            if self.fail_rollback_stop and not self.fail_start:
                raise OperationError("Injected rollback stop failure")
            self.active = False
            self.ssh_connected = False
            return ""
        if argv in (["systemctl", "enable", "--now", "wg-quick@wg0"], ["systemctl", "start", "wg-quick@wg0"], ["systemctl", "restart", "wg-quick@wg0"]):
            if self.fail_start:
                self.fail_start = False
                raise OperationError("Simulated invalid new configuration")
            self.active = True
            if argv[1] == "restart":
                self.interface_missing = False
            self.ssh_connected = True
            return ""
        raise AssertionError(f"Unexpected command: {argv}")


class ManagerFixture(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.directory = Path(self.temporary.name)
        (self.directory / "privatekey").write_text("SERVER_PRIVATE")
        self.client_key = public_key("CLIENT_PRIVATE")
        (self.directory / "wg0.conf").write_text(
            "[Interface]\nPrivateKey = SERVER_PRIVATE\n\n"
            "# BEGIN ANSIBLE MANAGED BLOCK FOR alice\n"
            f"[Peer]\n# pqc_mode: psk\nPresharedKey = {public_key('alice-psk')}\nPublicKey = {self.client_key}\nAllowedIPs = 10.99.0.2/32\n"
            "# END ANSIBLE MANAGED BLOCK FOR alice\n"
        )
        (self.directory / "alice.conf").write_text(
            "[Interface]\nPrivateKey = CLIENT_PRIVATE\nAddress = 10.99.0.2/32\n"
            f"[Peer]\n# pqc_mode: psk\nPresharedKey = {public_key('alice-psk')}\nPublicKey = {public_key('SERVER_PRIVATE')}\n"
        )
        (self.directory / "alice.zip").write_bytes(b"DUMMY_ARCHIVE")
        self.system = FakeSystem(self.directory)
        self.system.live = {self.client_key}
        self.system.psks[self.client_key] = public_key("alice-psk")
        self.manager = WireGuardManager(self.directory, self.system)

    def client_template(self):
        environment = Environment(loader=FileSystemLoader(ROOT / "templates"))
        environment.filters.update(FilterModule().filters())
        template = environment.get_template("client.conf.j2")
        text = template.render(
            client_address="$WG_CLIENT_ADDRESS", client_private_key={"stdout": "$WG_CLIENT_PRIVATE_KEY"},
            server_public_key={"stdout": "$WG_SERVER_PUBLIC_KEY"}, wireguard_gateway_ip="$WG_GATEWAY_IP",
            wireguard_port="$WG_SERVER_PORT", ansible_host="vpn.example.com",
            ansible_facts={"default_ipv4": {"address": "192.0.2.1"}},
        )
        path = self.directory / "client.template"
        path.write_text(text)
        return path


class RemovalTests(ManagerFixture):
    def test_dns_administrator_must_be_reassigned_before_revocation(self):
        before = self.manager.server_config()
        with self.assertRaisesRegex(OperationError, "dnsfilter-admin-setup"):
            self.manager.remove("alice", "10.99.0.2/32")
        self.assertEqual(self.manager.server_config(), before)
        self.assertFalse((self.directory / ".remove-alice.json").exists())
        self.assertIn(self.client_key, self.system.live)
        self.assertTrue(self.manager.remove("alice", "10.99.0.3/32")["changed"])

    def test_dnsfilter_addresses_do_not_pass_to_a_new_peer(self):
        with patch.object(Path, "is_dir", return_value=True):
            self.manager.remove("alice")
        self.assertEqual((self.directory / ".dnsfilter-reserved").read_text(), "10.99.0.2/32\n")
        result = self.manager.add("bob", self.client_template(), "psk")
        self.assertEqual(result["address"], "10.99.0.3/32")


    def test_rosenpass_failure_preserves_receipt_but_revokes_access_immediately(self):
        with patch.object(self.manager, "reconcile_rosenpass", side_effect=OperationError("Rosenpass unavailable")):
            with self.assertRaisesRegex(OperationError, "Rosenpass unavailable"):
                self.manager.remove("alice")
        self.assertNotIn(self.client_key, self.system.live)
        self.assertNotIn(self.client_key, self.manager.server_config())
        self.assertTrue((self.directory / ".remove-alice.json").exists())
        self.manager.remove("alice")
        self.assertFalse((self.directory / ".remove-alice.json").exists())

    def test_missing_profile_does_not_hide_an_unmanaged_duplicate(self):
        (self.directory / "alice.conf").unlink()
        with self.manager.config_path.open("a") as stream:
            stream.write(f"\n[Peer]\nPublicKey = {self.client_key}\nAllowedIPs = 10.99.0.3/32\n")
        before = self.manager.config_path.read_text()
        with self.assertRaisesRegex(OperationError, "unmanaged"):
            self.manager.remove("alice")
        self.assertEqual(self.manager.config_path.read_text(), before)
        self.assertIn(self.client_key, self.system.live)

    def test_missing_profile_revocation_keeps_identity_until_sync_succeeds(self):
        (self.directory / "alice.conf").unlink()
        self.system.fail_sync = True
        with self.assertRaises(OperationError):
            self.manager.remove("alice")
        pending = self.directory / ".remove-alice.json"
        self.assertEqual(json.loads(pending.read_text())["public_key"], self.client_key)
        with self.assertRaisesRegex(OperationError, "removal is unfinished"):
            self.manager.add("alice", self.client_template(), "psk")
        with self.manager.config_path.open("a") as stream:
            stream.write(f"\n[Peer]\nPublicKey = {self.client_key}\nAllowedIPs = 10.99.0.3/32\n")
        self.system.fail_sync = False
        with self.assertRaisesRegex(OperationError, "unmanaged"):
            self.manager.remove("alice")
        self.manager.config_path.write_text("[Interface]\nPrivateKey = SERVER_PRIVATE\n")
        self.manager.remove("alice")
        self.assertNotIn(self.client_key, self.system.live)
        self.assertFalse(pending.exists())

    def test_mismatched_profile_cannot_remove_another_clients_peer(self):
        before = self.manager.config_path.read_text().replace(self.client_key, public_key("BOB_PRIVATE"))
        self.manager.config_path.write_text(before)
        with self.assertRaisesRegex(OperationError, "disagree"):
            self.manager.remove("alice")
        self.assertEqual(self.manager.config_path.read_text(), before)

    def test_retry_revokes_live_peer_after_disk_update_was_interrupted(self):
        self.system.fail_sync = True
        with self.assertRaises(OperationError):
            self.manager.remove("alice")
        self.assertNotIn(self.client_key, (self.directory / "wg0.conf").read_text())
        self.assertIn(self.client_key, self.system.live)
        self.assertTrue((self.directory / "alice.conf").exists())
        self.system.fail_sync = False
        self.manager.remove("alice")
        self.assertNotIn(self.client_key, self.system.live)
        self.assertFalse((self.directory / "alice.conf").exists())
        self.assertFalse((self.directory / "alice.zip").exists())

    def test_unknown_name_and_completed_removal_never_prune_live_only_peers(self):
        extra = public_key("independent")
        self.system.live.add(extra)
        self.system.psks[extra] = public_key("independent PSK")
        self.assertFalse(self.manager.remove("alcie")["changed"])
        self.assertEqual(self.system.live, {self.client_key, extra})
        self.manager.remove("alice")
        self.assertFalse(self.manager.remove("alice")["changed"])
        self.assertEqual(self.system.live, {extra})

    def test_pending_receipt_recovers_identity_when_all_client_files_are_absent(self):
        (self.directory / "wg0.conf").write_text("[Interface]\nPrivateKey = SERVER_PRIVATE\n")
        (self.directory / "alice.conf").unlink()
        (self.directory / "alice.zip").unlink()
        (self.directory / ".remove-alice.json").write_text(json.dumps({"public_key": self.client_key}))
        self.manager.remove("alice")
        self.assertEqual(self.system.live, set())
        self.manager.remove("alice")
        self.assertEqual(self.system.live, set())

    def test_offline_revocation_is_persistent(self):
        self.system.active = False
        self.manager.remove("alice")
        self.assertNotIn(self.client_key, (self.directory / "wg0.conf").read_text())

    def test_unmanaged_peer_does_not_report_a_successful_revocation(self):
        config = (self.directory / "wg0.conf").read_text()
        config = "\n".join(line for line in config.splitlines() if "ANSIBLE MANAGED" not in line)
        (self.directory / "wg0.conf").write_text(config)
        with self.assertRaisesRegex(OperationError, "unmanaged"):
            self.manager.remove("alice")
        self.assertTrue((self.directory / "alice.conf").exists())

    def test_legacy_client_names_can_be_revoked(self):
        for name in ("sal.mac", "alice-personal-phone"):
            with self.subTest(name=name):
                config = (self.directory / "wg0.conf").read_text()
                config = config.replace("FOR alice\n", f"FOR {name}\n")
                (self.directory / "wg0.conf").write_text(config)
                for extension in ("conf", "zip"):
                    (self.directory / f"alice.{extension}").rename(self.directory / f"{name}.{extension}")
                self.manager.remove(name)
                self.assertNotIn(self.client_key, self.system.live)
                self.assertFalse((self.directory / f"{name}.conf").exists())
                if name == "sal.mac":
                    self.setUp()


class ApplyTests(ManagerFixture):
    def test_unchanged_setup_repairs_missing_kernel_peers(self):
        candidate = self.stage()
        self.manager.apply(candidate)
        self.system.live.clear()
        self.assertFalse(self.manager.apply(candidate)["changed"])
        self.assertIn(self.client_key, self.system.live)

    def test_active_unit_with_missing_interface_is_restarted(self):
        candidate = self.stage()
        self.manager.apply(candidate)
        self.system.interface_missing = True
        self.manager.apply(candidate)
        self.assertFalse(self.system.interface_missing)
        self.assertIn(["systemctl", "restart", "wg-quick@wg0"], self.system.calls)

    def test_arbitrary_new_hooks_are_rejected_before_stopping_service(self):
        candidate = self.stage()
        with candidate.open("a") as stream:
            stream.write("PostUp = touch /tmp/should-not-exist\n")
        with self.assertRaisesRegex(OperationError, "managed firewall hooks"):
            self.manager.apply(candidate)
        self.assertFalse(any(call[0] == "systemctl" for call in self.system.calls))

    def test_missing_key_file_is_recovered_without_changing_server_identity(self):
        original = (self.directory / "privatekey").read_text()
        (self.directory / "privatekey").unlink()
        self.manager.initialize_key()
        self.assertEqual((self.directory / "privatekey").read_text(), original)
        self.assertEqual(self.system.generated_keys, 0)
        self.assertFalse(self.manager.initialize_key()["changed"])

    def test_fresh_key_initialization_does_not_rotate_on_retry(self):
        (self.directory / "privatekey").unlink()
        (self.directory / "wg0.conf").unlink()
        self.manager.initialize_key()
        self.manager.initialize_key()
        self.assertEqual(self.system.generated_keys, 1)

    def stage(self):
        stage = self.directory / "staged"
        stage.mkdir()
        candidate = stage / "wg0.conf"
        candidate.write_text("[Interface]\nPrivateKey = SERVER_PRIVATE\nMTU = 1280\n")
        return candidate

    def test_apply_finishes_without_any_controller_calls_after_stop(self):
        candidate = self.stage()
        self.manager.apply(candidate)
        self.assertTrue(self.system.active)
        self.assertTrue(self.system.ssh_connected)
        self.assertIn(self.client_key, (self.directory / "wg0.conf").read_text())
        self.system.calls.clear()
        self.assertFalse(self.manager.apply(candidate)["changed"])
        self.assertNotIn(["systemctl", "stop", "wg-quick@wg0"], self.system.calls)

    def test_failed_start_restores_previous_configuration_and_service(self):
        candidate = self.stage()
        original = (self.directory / "wg0.conf").read_text()
        self.system.fail_start = True
        with self.assertRaisesRegex(OperationError, "previous configuration was restored") as raised:
            self.manager.apply(candidate)
        self.assertIn("Simulated invalid new configuration", str(raised.exception))
        self.assertEqual((self.directory / "wg0.conf").read_text(), original)
        self.assertTrue(self.system.active)

    def test_unchanged_settings_keep_the_running_tunnel_on_rosenpass_failure(self):
        candidate = self.stage()
        self.manager.apply(candidate)
        self.system.calls.clear()
        with patch.object(self.manager, "reconcile_rosenpass", side_effect=OperationError("Rosenpass unavailable")):
            with self.assertRaisesRegex(OperationError, "Existing WireGuard settings were retained"):
                self.manager.apply(candidate)
        self.assertNotIn(["systemctl", "stop", "wg-quick@wg0"], self.system.calls)
        self.assertTrue(self.system.ssh_connected)

    def test_first_activation_failure_cleans_new_vpn(self):
        candidate = self.stage()
        self.manager.config_path.unlink()
        with patch.object(self.manager, "reconcile_rosenpass", side_effect=OperationError("Rosenpass unavailable")):
            with self.assertRaisesRegex(OperationError, "Rosenpass unavailable"):
                self.manager.apply(candidate)
        self.assertFalse(self.system.active)
        self.assertFalse(self.manager.config_path.exists())

    def test_peers_added_after_staging_are_preserved(self):
        candidate = self.stage()
        with (self.directory / "wg0.conf").open("a") as stream:
            stream.write(f"[peer]\n# pqc_mode: psk\nPresharedKey = {public_key('later-psk')}\nPublicKey = {public_key('later')}\nallowedips = 10.99.0.3/32\n")
        self.manager.apply(candidate)
        self.assertIn(public_key("later"), (self.directory / "wg0.conf").read_text())

    def test_rollback_attempts_restart_even_when_its_stop_command_fails(self):
        original = (self.directory / "wg0.conf").read_text()
        self.system.fail_start = True
        self.system.fail_rollback_stop = True
        with self.assertRaisesRegex(OperationError, "rollback failed"):
            self.manager.apply(self.stage())
        self.assertEqual((self.directory / "wg0.conf").read_text(), original)
        self.assertTrue(self.system.active)


class AdditionTests(ManagerFixture):
    def test_duplicate_key_cannot_be_exported_with_ambiguous_routes(self):
        with self.manager.config_path.open("a") as stream:
            stream.write(f"\n[Peer]\nPublicKey = {self.client_key}\nAllowedIPs = 192.168.0.0/24\n")
        with self.assertRaisesRegex(OperationError, "another peer entry"):
            self.manager.add("alice", self.client_template(), "psk")

    def test_retry_after_archive_failure_keeps_key_and_active_peer(self):
        template = self.client_template()
        with patch.object(self.manager, "archive", side_effect=OSError("Disk full")):
            with self.assertRaises(OSError):
                self.manager.add("bob", template, "psk")
        profile = (self.directory / "bob.conf").read_text()
        key = self.manager.profile_keys(profile)[1]
        self.assertIn(key, self.system.live)
        self.manager.add("bob", template, "psk")
        self.assertEqual((self.directory / "bob.conf").read_text(), profile)
        self.assertEqual(self.system.generated_keys, 1)
        self.assertTrue((self.directory / "bob.zip").exists())
        self.assertEqual((self.directory / "bob.zip").stat().st_mode & 0o777, 0o600)
        self.assertIn("Endpoint = vpn.example.com:51821", profile)
        self.assertIn("AllowedIPs = 0.0.0.0/0, ::/0", profile)

    def test_retry_after_sync_failure_activates_same_profile(self):
        template = self.client_template()
        self.system.fail_sync = True
        with self.assertRaises(OperationError):
            self.manager.add("bob", template, "psk")
        profile = (self.directory / "bob.conf").read_text()
        self.system.fail_sync = False
        self.manager.add("bob", template, "psk")
        self.assertEqual((self.directory / "bob.conf").read_text(), profile)
        self.assertIn(self.manager.profile_keys(profile)[1], self.system.live)
        self.assertEqual(self.system.generated_keys, 1)

    def test_interrupted_profile_is_reserved_before_its_peer_is_persisted(self):
        template = self.client_template()
        def interrupt_peer_write(path, content):
            if path == self.manager.config_path:
                raise OSError("Interrupted after persisting client profile")
            return atomic_write(path, content)
        with patch("wireguard_manager.atomic_write", side_effect=interrupt_peer_write):
            with self.assertRaises(OSError):
                self.manager.add("bob", template, "psk")
        saved_profile = (self.directory / "bob.conf").read_text()
        pending = self.manager.pending_enrollment(self.manager.profile_keys(saved_profile)[1])
        self.assertEqual(pending.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.manager.add("charlie", template, "psk")["address"], "10.99.0.4/32")
        self.assertEqual(self.manager.add("bob", template, "psk")["address"], "10.99.0.3/32")
        self.assertEqual((self.directory / "bob.conf").read_text(), saved_profile)
        self.assertFalse(pending.exists())

    def test_missing_private_profile_does_not_rotate_an_existing_peer(self):
        (self.directory / "alice.conf").unlink()
        before = (self.directory / "wg0.conf").read_text()
        with self.assertRaisesRegex(OperationError, "private profile is missing"):
            self.manager.add("alice", self.client_template(), "psk")
        self.assertEqual((self.directory / "wg0.conf").read_text(), before)
        self.assertEqual(self.system.generated_keys, 0)

    def test_keep_only_reuses_an_enrolled_mode_without_rotating_keys(self):
        template = self.client_template()
        before = (self.directory / "alice.conf").read_bytes()
        self.assertEqual(self.manager.add("alice", template, "keep")["mode"], "psk")
        self.assertEqual((self.directory / "alice.conf").read_bytes(), before)
        with self.assertRaisesRegex(OperationError, "explicitly"):
            self.manager.add("newphone", template, "keep")
        self.assertEqual(self.system.generated_keys, 0)
        self.assertFalse((self.directory / "newphone.conf").exists())

    def test_existing_profile_can_be_exported_repeatedly(self):
        original = (self.directory / "alice.conf").read_text()
        self.manager.add("alice", self.client_template(), "psk")
        self.manager.add("alice", self.client_template(), "psk")
        self.assertEqual((self.directory / "alice.conf").read_text(), original)
        self.assertEqual(self.system.generated_keys, 0)

    def test_new_long_names_are_rejected_but_existing_long_names_can_resume(self):
        name = "alice-personal-phone"
        template = self.client_template()
        with self.assertRaises(OperationError):
            self.manager.add(name, template, "psk")
        (self.directory / "alice.conf").rename(self.directory / f"{name}.conf")
        config = (self.directory / "wg0.conf").read_text().replace("FOR alice\n", f"FOR {name}\n")
        (self.directory / "wg0.conf").write_text(config)
        self.manager.add(name, template, "psk")
        self.assertTrue((self.directory / f"{name}.zip").exists())


class ProtectionTests(ManagerFixture):
    @patch("wireguard_rosenpass.check_service")
    def test_legacy_rosenpass_migration_inserts_hooks_before_actual_peer_section(self, _check_service):
        profile = self.directory / "alice.conf"
        def legacy(text):
            return "".join(line for line in text.splitlines(keepends=True)
                           if not line.startswith(("# pqc_mode:", "PresharedKey =")))

        original = legacy(profile.read_text())
        template = self.client_template()
        for header in ("[peer]", "  [PeEr]  # server", "[Peer]"):
            with self.subTest(header=header):
                atomic_write(profile, original.replace("[Peer]", "# [Peer] is below\n" + header)
                             + "Endpoint = 192.0.2.1:51820\nAllowedIPs = 0.0.0.0/0, ::/0\n")
                atomic_write(self.manager.config_path, legacy(self.manager.server_config()))
                self.system.psks.pop(self.client_key, None)
                self.manager.audit(False)
                self.manager.add("alice", template, "rosenpass")
                saved = profile.read_text()
                interface, peers = split_peers(saved)
                self.assertIn("# [Peer] is below", interface)
                self.assertTrue(peers[0].text.startswith(header))
                self.assertEqual(interface.count("PostUp = ip -4 rule add to 192.0.2.1/32"), 1)
                self.assertEqual(interface.count("PreDown = ip -4 rule del to 192.0.2.1/32"), 1)
                with zipfile.ZipFile(self.directory / "alice.zip") as archive:
                    self.assertEqual(archive.read("alice.conf"), saved.encode())
                self.assertFalse(self.manager.add("alice", template, "rosenpass")["changed"])

    @patch("wireguard_rosenpass.check_service")
    def test_reexport_repairs_missing_hooks_from_pinned_toml_without_new_keys(self, _check_service):
        template = self.client_template()
        address = "2001:db8::1"
        with patch("wireguard_rosenpass.socket.getaddrinfo", return_value=[(0, 0, 0, "", (address, 9999))]):
            self.manager.add("laptop", template, "rosenpass")
        profile = self.directory / "laptop.conf"
        saved = profile.read_text().replace("[Peer]", "[peer]")
        key = self.manager.profile_keys(saved)[1]
        self.system.psks[key] = negotiated = public_key("negotiated")
        broken = "".join(line for line in saved.splitlines(keepends=True)
                         if not line.startswith(("PostUp", "PreDown")))
        atomic_write(profile, broken)
        with patch("wireguard_rosenpass.socket.getaddrinfo", side_effect=AssertionError("unexpected DNS")):
            self.assertTrue(self.manager.add("laptop", template, "rosenpass")["changed"])
            self.assertFalse(self.manager.add("laptop", template, "rosenpass")["changed"])
        self.assertIn(f"PostUp = ip -6 rule add to {address}/128", profile.read_text())
        self.assertIn(f"PreDown = ip -6 rule del to {address}/128", profile.read_text())
        self.assertEqual(self.manager.live_psks()[key], negotiated)
        self.assertEqual(self.manager.profile_keys(profile.read_text()), self.manager.profile_keys(saved))
        atomic_write(profile, saved.replace("rule del", "rule add"))
        with self.assertRaisesRegex(OperationError, "Conflicting Rosenpass"):
            self.manager.add("laptop", template, "rosenpass")

    def test_damaged_static_block_never_reactivates_a_stale_profile_psk(self):
        template = self.client_template()
        profile = self.directory / "alice.conf"
        stale = profile.read_bytes()
        retired = self.system.psks[self.client_key]
        self.manager.add("alice", template, "psk", rotate_psk=True)
        rotated = self.system.psks[self.client_key]
        committed = self.manager.server_config()
        for replacement in ("", "PresharedKey = invalid\n", "PresharedKey = " + base64.b64encode(bytes(32)).decode() + "\n"):
            with self.subTest(replacement=replacement):
                atomic_write(profile, stale)
                atomic_write(self.manager.config_path, committed.replace(f"PresharedKey = {rotated}\n", replacement))
                self.assertEqual(self.manager.audit(True)["insecure_peers"], [self.client_key])
                self.manager.add("alice", template, "psk")
                fresh = self.manager.live_psks()[self.client_key]
                self.assertNotIn(fresh, (retired, rotated))
                self.assertEqual(split_peers(profile.read_text())[1][0].psk, fresh)
                self.assertEqual(split_peers(self.manager.server_config())[1][0].psk, fresh)
                self.assertFalse(self.manager.add("alice", template, "psk")["changed"])

    def test_legacy_static_key_is_never_treated_as_a_rosenpass_exchange(self):
        template = self.client_template()
        profile = self.directory / "alice.conf"
        saved = profile.read_text().replace("# pqc_mode: psk\n", "") + "Endpoint = 192.0.2.1:51820\n"
        registry = self.manager.server_config().replace("# pqc_mode: psk\n", "")
        old = self.system.psks[self.client_key]
        for source in ("client", "server", "live", "all"):
            with self.subTest(source=source):
                line = f"PresharedKey = {old}\n"
                atomic_write(profile, saved if source in ("client", "all") else saved.replace(line, ""))
                atomic_write(self.manager.config_path, registry if source in ("server", "all") else registry.replace(line, ""))
                self.system.psks[self.client_key] = old if source in ("live", "all") else "(none)"
                before = (profile.read_bytes(), self.manager.server_config(), self.manager.live_psks())
                with self.assertRaisesRegex(OperationError, "Remove and re-enroll"):
                    self.manager.add("alice", template, "rosenpass")
                self.assertEqual(before, (profile.read_bytes(), self.manager.server_config(), self.manager.live_psks()))
                self.assertFalse(self.manager.rp.exists())

    @patch("wireguard_rosenpass.check_service")
    def test_recover_missing_rosenpass_toml_from_saved_route_without_dns_or_rekey(self, _check_service):
        for name, address in (("laptop", "192.0.2.1"), ("router", "2001:db8::1")):
            template = self.client_template()
            with patch("wireguard_rosenpass.socket.getaddrinfo", return_value=[(0, 0, 0, "", (address, 9999))]):
                self.manager.add(name, template, "rosenpass")
            directory = self.manager.rp / "clients" / name
            config = directory / "client.toml"
            original = {p.name: p.read_bytes() for p in directory.iterdir()}
            profile = self.directory / f"{name}.conf"
            key = self.manager.profile_keys(profile.read_text())[1]
            self.system.psks[key] = negotiated = public_key("exchange-" + name)
            config.unlink()
            with patch("wireguard_rosenpass.socket.getaddrinfo", side_effect=AssertionError("unexpected DNS")):
                self.assertTrue(self.manager.add(name, template, "rosenpass")["changed"])
            self.assertEqual({p.name: p.read_bytes() for p in directory.iterdir()}, original)
            self.assertEqual(config.stat().st_mode & 0o777, 0o600)
            self.assertEqual(self.manager.live_psks()[key], negotiated)
            with zipfile.ZipFile(self.directory / f"{name}.zip") as archive:
                self.assertEqual(archive.read("rosenpass/client.toml"), original["client.toml"])
            self.assertFalse(self.manager.add(name, template, "rosenpass")["changed"])
            self.assertEqual(self.manager.add(name, template, "keep")["mode"], "rosenpass")
            self.assertEqual(self.manager.live_psks()[key], negotiated)
            config.unlink()
            atomic_write(profile, profile.read_text().replace("rule del", "rule add"))
            with self.assertRaisesRegex(OperationError, "matching Rosenpass routes"):
                self.manager.add(name, template, "rosenpass")
            self.assertFalse(config.exists())

    def test_audit_detects_interrupted_rotation_without_replacing_working_keys(self):
        template = self.client_template()
        old = self.system.psks[self.client_key]
        self.system.fail_sync = True
        with self.assertRaises(OperationError):
            self.manager.add("alice", template, "psk", rotate_psk=True)
        self.system.fail_sync = False
        committed = split_peers(self.manager.server_config())[1][0].psk
        self.assertNotEqual(old, committed)
        for check in (True, False):
            report = self.manager.audit(check)
            self.assertEqual(report["static_psk_mismatches"], [self.client_key])
            self.assertFalse(report["changed"])
            self.assertEqual(report["insecure_peers"], [])
            self.assertNotIn(old, str(report))
            self.assertNotIn(committed, str(report))
            self.assertEqual(self.manager.live_psks()[self.client_key], old)
        self.manager.add("alice", template, "psk")
        self.assertEqual(self.manager.live_psks()[self.client_key], committed)
        self.assertEqual(self.manager.audit(True)["static_psk_mismatches"], [])

    def test_reenrollment_after_audit_does_not_restore_a_retired_static_psk(self):
        template = self.client_template()
        profile = self.directory / "alice.conf"
        stale = profile.read_bytes()
        old = self.system.psks[self.client_key]
        self.manager.add("alice", template, "psk", rotate_psk=True)
        rotated = self.system.psks[self.client_key]
        profile.write_bytes(stale)
        self.system.psks.pop(self.client_key)
        self.assertEqual(self.manager.audit(False)["insecure_peers"], [self.client_key])
        self.assertEqual(profile.read_bytes(), stale)
        self.manager.add("alice", template, "psk")
        fresh = self.manager.live_psks()[self.client_key]
        self.assertNotIn(fresh, (old, rotated))
        self.assertEqual(split_peers(profile.read_text())[1][0].psk, fresh)
        with zipfile.ZipFile(self.directory / "alice.zip") as archive:
            self.assertEqual(archive.read("alice.conf"), profile.read_bytes())
            self.assertEqual(archive.read("alice.png"), hashlib.sha256(profile.read_bytes()).digest())
        self.assertFalse(self.manager.add("alice", template, "psk")["changed"])

    def test_export_after_restoring_stale_profile_uses_current_server_psk(self):
        profile = self.directory / "alice.conf"
        original = profile.read_bytes()
        template = self.client_template()
        self.manager.add("alice", template, "psk", rotate_psk=True)
        rotated = profile.read_bytes()
        current = self.system.psks[self.client_key]
        profile.write_bytes(original)
        self.manager.add("alice", template, "psk")
        self.assertEqual(self.system.psks[self.client_key], current)
        self.assertEqual(profile.read_bytes(), rotated)
        with zipfile.ZipFile(self.directory / "alice.zip") as archive:
            self.assertEqual(archive.read("alice.conf"), rotated)
            self.assertEqual(archive.read("alice.png"), hashlib.sha256(rotated).digest())

    def test_interrupted_rotation_reexports_the_committed_key(self):
        def interrupt_profile(path, content):
            if path.name == "alice.conf":
                raise OSError("Profile write failed")
            return atomic_write(path, content)

        with patch("wireguard_manager.atomic_write", side_effect=interrupt_profile):
            with self.assertRaises(OSError):
                self.manager.add("alice", self.client_template(), "psk", rotate_psk=True)
        committed = split_peers(self.manager.server_config())[1][0].psk
        self.assertNotEqual(committed, public_key("alice-psk"))
        self.assertEqual(committed, self.system.psks[self.client_key])
        self.manager.add("alice", self.client_template(), "psk")
        self.assertEqual(committed, self.system.psks[self.client_key])

    def test_setup_rejects_missing_mode_and_zero_keys_before_restarting(self):
        template = self.directory / "stage.conf"
        template.write_text("[Interface]\nPrivateKey = SERVER_PRIVATE\n")
        original = self.manager.server_config()
        for config in (original.replace("# pqc_mode: psk", "# legacy"),
                       original.replace(public_key("alice-psk"), base64.b64encode(bytes(32)).decode())):
            self.manager.config_path.write_text(config)
            with self.assertRaisesRegex(OperationError, "pqc_mode"):
                self.manager.apply(template)
            self.assertFalse(any(call[0] == "systemctl" for call in self.system.calls))
        with self.assertRaises(OperationError):
            self.manager.add("bob", self.client_template(), "none")

    def test_rotation_changes_only_one_secret_and_refreshes_private_mobile_artifacts(self):
        template = self.client_template()
        self.manager.add("phone", template, "psk")
        original = (self.directory / "phone.conf").read_text()
        key = self.manager.profile_keys(original)[1]
        previous_psk = self.system.psks[key]
        self.assertFalse(self.manager.add("phone", template, "psk")["changed"])
        self.manager.add("phone", template, "psk", rotate_psk=True)
        self.assertNotEqual(self.system.psks[key], previous_psk)
        self.assertEqual(self.system.psks[self.client_key], public_key("alice-psk"))
        with zipfile.ZipFile(self.directory / "phone.zip") as archive:
            self.assertEqual(archive.read("phone.conf").decode(), original.replace(previous_psk, self.system.psks[key]))
            self.assertEqual(archive.read("phone.png"), (self.directory / "phone.png").read_bytes())
            self.assertTrue(all(info.external_attr >> 16 == 0o600 for info in archive.infolist()))

    def test_rosenpass_listeners_follow_linux_wildcard_socket_behavior(self):
        import tomllib
        from wireguard_rosenpass import server_config
        for disabled, v6only, expected in (
            ("0", "0", ["[::]:9999"]),
            ("0", "1", ["0.0.0.0:9999", "[::]:9999"]),
            ("1", "0", ["0.0.0.0:9999"]),
        ):
            settings = {"disable_ipv6": disabled, "bindv6only": v6only}
            with patch.object(Path, "exists", return_value=True), \
                    patch.object(Path, "read_text", lambda path: settings[path.name]):
                actual = tomllib.loads(server_config(self.manager.rp, [], 9999))["listen"]
                self.assertEqual(actual, expected)

    def test_ipv6_rosenpass_endpoint_has_a_host_scoped_udp_exception(self):
        from wireguard_rosenpass import client_config
        config, hooks = client_config("router", "[2001:db8::1]:51820", 9999, self.client_key)
        self.assertIn('endpoint = "[2001:db8::1]:9999"', config)
        self.assertIn("ip -6 rule add to 2001:db8::1/128 ipproto udp dport 9999 table main", hooks)

    @patch("wireguard_rosenpass.check_service")
    @patch("wireguard_rosenpass.shutil.which", return_value="/usr/sbin/ufw")
    def test_first_and_last_peer_control_unit_and_firewall(self, _ufw, _ownership):
        template = self.client_template()
        template.write_text(template.read_text().replace("vpn.example.com", "192.0.2.1"))
        untouched = {"ufw allow 22/tcp", "ufw allow 51821/udp", "ufw allow 9999/udp comment 'Other'"}
        self.system.ufw_rules.update(untouched)
        rule = "ufw allow 10001/udp comment 'Rosenpass'"
        self.assertFalse(self.manager.reconcile_service()["changed"])
        self.manager.add("laptop", template, "rosenpass", rosenpass_port=10001)
        identity = (self.manager.rp / "server/secret").read_bytes()
        self.assertEqual(self.system.ufw_rules, untouched | {rule})
        self.assertTrue(self.system.rosenpass_enabled and self.system.rosenpass_active)
        self.manager.add("router", template, "rosenpass", rosenpass_port=10001)
        self.manager.remove("laptop")
        self.assertTrue(self.system.rosenpass_active)
        self.assertIn(rule, self.system.ufw_rules)
        self.manager.remove("router")
        self.assertFalse(self.system.rosenpass_enabled or self.system.rosenpass_active)
        self.assertEqual(self.system.ufw_rules, untouched)
        self.assertFalse((self.manager.rp / ".loaded").exists())
        self.system.calls.clear()
        self.manager.add("phone", template, "psk")
        self.manager.reload()
        self.assertFalse(self.manager.reconcile_service()["changed"])
        self.assertFalse(any(c[0] == "systemctl" and c[1] != "show" for c in self.system.calls))
        self.assertEqual(self.system.ufw_rules, untouched)
        self.assertEqual(self.manager.live_psks()[self.client_key], public_key("alice-psk"))
        self.system.rosenpass_active = self.system.rosenpass_enabled = True
        self.system.ufw_rules.add("ufw allow 10001/udp")
        self.assertTrue(self.manager.reconcile_service()["changed"])
        self.assertFalse(self.system.rosenpass_active or self.system.rosenpass_enabled)
        self.assertEqual(self.system.ufw_rules, untouched)
        self.manager.add("laptop", template, "rosenpass", rosenpass_port=10001)
        self.assertEqual((self.manager.rp / "server/secret").read_bytes(), identity)
        self.assertTrue(self.system.rosenpass_enabled and self.system.rosenpass_active)
        self.assertIn(rule, self.system.ufw_rules)

    @patch("wireguard_rosenpass.check_service")
    def test_reload_prunes_removed_rosenpass_peers_and_preserves_negotiated_keys(self, _check_service):
        template = self.client_template()
        template.write_text(template.read_text().replace("vpn.example.com", "192.0.2.1"))
        original = self.manager.server_config()
        self.manager.add("laptop", template, "rosenpass")
        retained = self.manager.server_config()
        laptop = split_peers(retained)[1][-1].key
        self.manager.add("router", template, "rosenpass")
        router = split_peers(self.manager.server_config())[1][-1].key
        self.system.psks[laptop] = negotiated = public_key("negotiated")
        self.assertEqual(self.manager.audit(True)["static_psk_mismatches"], [])
        self.system.calls.clear()
        atomic_write(self.manager.config_path, retained)
        self.manager.reload()
        toml = self.manager.rp / "server.toml"
        self.assertIn(laptop, toml.read_text())
        self.assertNotIn(router, toml.read_text())
        self.assertNotIn(router, self.system.live)
        self.assertEqual(self.manager.live_psks()[laptop], negotiated)
        self.assertLess(self.system.calls.index(["systemctl", "stop", "rosenpass.service"]),
                        self.system.calls.index(["wg", "set", "wg0", "peer", router, "remove"]))
        atomic_write(self.manager.config_path, original)
        self.manager.reload()
        self.assertIn("peers = []", toml.read_text())
        self.assertFalse(self.system.rosenpass_enabled or self.system.rosenpass_active)
        self.assertEqual(self.system.live, {self.client_key})
        self.assertTrue(self.system.ssh_connected)

    @patch("wireguard_rosenpass.check_service")
    def test_reload_failure_does_not_roll_back_revocation(self, _check_service):
        template = self.client_template()
        template.write_text(template.read_text().replace("vpn.example.com", "192.0.2.1"))
        original = self.manager.server_config()
        self.manager.add("laptop", template, "rosenpass")
        atomic_write(self.manager.config_path, original)

        def fail_disable(argv, stdin=None):
            if argv == ["systemctl", "disable", "--now", "rosenpass.service"]:
                raise OperationError("Disable failed")
            return self.system(argv, stdin)

        self.manager.run = fail_disable
        with self.assertRaisesRegex(OperationError, "Disable failed"):
            self.manager.reload()
        self.assertEqual(self.system.live, {self.client_key})
        self.assertIn("peers = []", (self.manager.rp / "server.toml").read_text())
        self.assertFalse((self.manager.rp / ".loaded").exists())
        self.manager.run = self.system
        self.manager.reload()
        self.assertFalse((self.manager.rp / ".loaded").exists())
        self.assertFalse(self.system.rosenpass_active or self.system.rosenpass_enabled)

    @patch("wireguard_rosenpass.check_service")
    def test_dynamic_startup_keys_and_preservation_of_negotiated_psks(self, _check_service):
        template = self.client_template()
        template.write_text(template.read_text().replace("vpn.example.com", "192.0.2.1"))
        self.manager.add("laptop", template, "rosenpass")
        config = (self.directory / "laptop.conf").read_text()
        client = split_peers(config)[1][0]
        self.assertTrue(usable_key(client.psk))
        self.assertIn("ip -4 rule add to 192.0.2.1/32 ipproto udp dport 9999 table main", config)
        key = self.manager.profile_keys(config)[1]
        self.assertNotEqual(client.psk, self.system.psks[key])
        self.assertTrue(usable_key(self.system.psks[key]))
        self.system.psks[key] = public_key("negotiated")
        self.manager.add("phone", template, "psk")
        self.assertEqual(self.system.psks[key], public_key("negotiated"))
        self.assertFalse(self.manager.add("laptop", template, "rosenpass")["changed"])
        self.assertEqual(self.system.calls.count(["systemctl", "restart", "rosenpass.service"]), 1)
        with zipfile.ZipFile(self.directory / "laptop.zip") as archive:
            self.assertEqual(set(archive.namelist()), {"laptop.conf", "rosenpass/client.toml", "rosenpass/secret",
                                                       "rosenpass/public", "rosenpass/server-public"})
            self.assertNotEqual(archive.read("rosenpass/secret"), (self.manager.rp / "server/secret").read_bytes())
        with self.assertRaises(OperationError):
            self.manager.qr("laptop")
        self.manager.remove("laptop")
        self.assertNotIn(key, (self.manager.rp / "server.toml").read_text())
        self.assertNotIn(key, self.system.live)

    def test_reload_during_external_peer_removal_cannot_recreate_an_unkeyed_peer(self):
        config = self.manager.server_config().replace("pqc_mode: psk", "pqc_mode: rosenpass")
        self.manager.config_path.write_text(config)
        with self.assertRaisesRegex(OperationError, "Rosenpass identity"):
            self.manager.sync()
        for path in ("server/public", "server/secret", "clients/alice/public", "port"):
            target = self.manager.rp / path
            target.parent.mkdir(parents=True, exist_ok=True)
            atomic_write(target, "9999" if path == "port" else "test key")

        def concurrent_remove(argv, stdin=None):
            if argv[:2] == ["/usr/bin/python3", "-I"]:
                self.system.live.remove(self.client_key)
                self.system.psks.pop(self.client_key)
                self.assertEqual(json.loads(stdin)[0]["publickey"], [self.client_key])
            return self.system(argv, stdin)
        self.manager.run = concurrent_remove
        self.manager.sync()
        self.assertEqual(self.manager.live_psks()[self.client_key], public_key("alice-psk"))

    @patch("wireguard_rosenpass.check_service")
    def test_rosenpass_validation_and_activation_failures_preserve_last_good_config(self, _ownership):
        template = self.client_template()
        template.write_text(template.read_text().replace("vpn.example.com", "192.0.2.1"))
        self.manager.add("laptop", template, "rosenpass")
        path = self.manager.rp / "server.toml"
        stamp = self.manager.rp / ".loaded"
        previous = path.read_bytes()
        loaded = stamp.read_bytes()

        def reject_candidate(argv, stdin=None):
            if argv[:2] == ["rosenpass", "validate"]:
                self.assertNotEqual(Path(argv[2]), path)
                self.assertEqual(Path(argv[2]).stat().st_mode & 0o777, 0o600)
                self.assertEqual(path.read_bytes(), previous)
                raise OperationError("Invalid candidate")
            return self.system(argv, stdin)

        self.manager.run = reject_candidate
        with self.assertRaisesRegex(OperationError, "Invalid candidate"):
            self.manager.add("router", template, "rosenpass")
        self.assertEqual(path.read_bytes(), previous)
        self.assertEqual(stamp.read_bytes(), loaded)
        self.manager.run = self.system
        with patch("wireguard_rosenpass.wait_ready", side_effect=[OperationError("Port busy"), None]) as ready:
            with self.assertRaisesRegex(OperationError, "Port busy"):
                self.manager.add("router", template, "rosenpass")
            self.assertEqual(ready.call_count, 2)
        self.assertEqual(path.read_bytes(), previous)
        self.assertEqual(stamp.read_bytes(), loaded)
        self.assertFalse((self.directory / "router.zip").exists())
        self.manager.add("router", template, "rosenpass")
        self.assertNotEqual(path.read_bytes(), previous)

    @patch("wireguard_rosenpass.check_service")
    def test_first_rosenpass_listener_failure_can_be_retried(self, _ownership):
        template = self.client_template()
        template.write_text(template.read_text().replace("vpn.example.com", "192.0.2.1"))
        with patch("wireguard_rosenpass.wait_ready", side_effect=OperationError("Port busy")):
            with self.assertRaisesRegex(OperationError, "Port busy"):
                self.manager.add("router", template, "rosenpass")
        self.assertFalse((self.manager.rp / ".loaded").exists())
        self.assertFalse((self.manager.rp / "server.toml").exists())
        self.assertIn(["systemctl", "disable", "--now", "rosenpass.service"], self.system.calls)
        self.manager.add("router", template, "rosenpass")
        self.assertTrue((self.directory / "router.zip").exists())

    def test_audit_attempts_all_revocations_and_retries_only_the_failure(self):
        first, second = sorted([public_key("one"), public_key("two")])
        self.system.live.update([first, second])

        def fail_first(argv, stdin=None):
            if argv == ["wg", "set", "wg0", "peer", first, "remove"]:
                raise OperationError("Revocation failed")
            return self.system(argv, stdin)

        self.manager.run = fail_first
        with self.assertRaises(OperationError) as failure:
            self.manager.audit(False)
        self.assertIn(first, str(failure.exception))
        self.assertNotIn(second, str(failure.exception))
        self.assertEqual(self.system.live, {self.client_key, first})
        pending = self.directory / ".audit-revoke.json"
        self.assertEqual(json.loads(pending.read_text()), [first])
        self.manager.run = self.system
        self.assertEqual(self.manager.audit(False)["insecure_peers"], [first])
        self.assertEqual(self.system.live, {self.client_key})
        self.assertFalse(pending.exists())

    def test_audit_reports_duplicate_secrets_by_identity_and_keeps_keyed_peers(self):
        other = public_key("other")
        shared = self.system.psks[self.client_key]
        with self.manager.config_path.open("a") as stream:
            stream.write(f"[Peer]\n# pqc_mode: psk\nPublicKey = {other}\nPresharedKey = {shared}\n")
        self.system.live.add(other)
        self.system.psks[other] = shared
        for check in (True, False):
            report = self.manager.audit(check)
            self.assertEqual(report["shared_psk_peers"], sorted(self.system.live))
            self.assertEqual(report["live_shared_psk_peers"], sorted(self.system.live))
            self.assertNotIn(shared, str(report))
            self.assertFalse(report["changed"])
        with self.assertRaisesRegex(OperationError, "shared PSK"):
            self.manager.validate_registry(self.manager.server_config())

    def test_audit_revokes_disk_and_live_only_insecure_peers_and_preserves_secure_peers(self):
        legacy, unknown = public_key("legacy"), public_key("unknown")
        zero = base64.b64encode(bytes(32)).decode()
        secure_block = self.manager.server_config()
        self.manager.config_path.write_text(secure_block + f"[Peer]\nPublicKey = {legacy}\n")
        self.system.live.update([legacy, unknown])
        self.system.psks.update({legacy: public_key("only-live"), unknown: zero})
        before = {p.name: p.read_bytes() for p in self.directory.iterdir()}
        report = self.manager.audit(check=True)
        self.assertEqual(set(report["insecure_peers"]), {unknown, legacy})
        self.assertEqual(report["missing_or_invalid_mode"], [legacy])
        self.assertNotIn(self.system.psks[self.client_key], str(report))
        self.assertEqual(before, {p.name: p.read_bytes() for p in self.directory.iterdir()})
        self.system.fail_sync = True
        with self.assertRaises(OperationError):
            self.manager.audit(check=False)
        self.system.fail_sync = False
        self.manager.audit(check=False)
        self.assertEqual(self.system.live, {self.client_key})
        self.assertEqual(self.manager.server_config(), secure_block)
        self.assertFalse(self.manager.audit(check=True)["changed"])
        self.assertFalse(any(call[0] == "systemctl" or call[:2] == ["wg", "syncconf"] for call in self.system.calls))


def concurrent_add(directory, template, name, start, output):
    try:
        system = FakeSystem(directory)
        system.delay_ip = 0.1
        start.wait(5)
        result = WireGuardManager(directory, system, lock_timeout=3).add(name, template, "psk")
        output.put((name, result["address"]))
    except Exception as error:
        output.put((name, "ERROR: " + str(error)))


def hold_server_lock(directory, ready):
    with WireGuardManager(directory, FakeSystem(directory)).locked():
        ready.set()
        time.sleep(10)


class ConcurrencyTests(ManagerFixture):
    def test_separate_processes_allocate_distinct_addresses_without_losing_peers(self):
        template = self.client_template()
        context = multiprocessing.get_context("fork")
        start = context.Event()
        output = context.Queue()
        jobs = [context.Process(target=concurrent_add, args=(str(self.directory), str(template), name, start, output)) for name in ("bob", "charlie")]
        for job in jobs:
            job.start()
            self.addCleanup(lambda process=job: process.terminate() if process.is_alive() else None)
        start.set()
        results = dict(output.get(timeout=5) for _ in jobs)
        for job in jobs:
            job.join(5)
            self.assertEqual(job.exitcode, 0)
        self.assertEqual(set(results.values()), {"10.99.0.3/32", "10.99.0.4/32"})
        config = (self.directory / "wg0.conf").read_text()
        self.assertEqual(len([part for part in sections(config) if part["section"] == "peer"]), 3)
        for name in ("alice", "bob", "charlie"):
            self.assertIn(f"# BEGIN ANSIBLE MANAGED BLOCK FOR {name}", config)

    def test_lock_times_out_and_is_released_when_its_process_dies(self):
        context = multiprocessing.get_context("fork")
        ready = context.Event()
        holder = context.Process(target=hold_server_lock, args=(str(self.directory), ready))
        holder.start()
        self.addCleanup(lambda: holder.terminate() if holder.is_alive() else None)
        self.assertTrue(ready.wait(5))
        contender = WireGuardManager(self.directory, self.system, lock_timeout=0.1)
        with self.assertRaisesRegex(OperationError, "Another WireGuard operation"):
            with contender.locked():
                self.fail("Concurrent operation entered the locked region")
        holder.terminate()
        holder.join(5)
        with contender.locked():
            self.assertTrue((self.directory / ".management.lock").exists())


class CommandFailureTests(unittest.TestCase):
    def test_service_failure_gives_diagnostics_without_exposing_process_output(self):
        with patch("wireguard_firewall.subprocess.run") as process:
            process.return_value.returncode = 1
            process.return_value.stdout = "PRIVATE_KEY_IN_STDOUT"
            process.return_value.stderr = "PRIVATE_KEY_IN_STDERR"
            for command in (["systemctl", "enable", "--now", "wg-quick@wg0"], ["wg", "pubkey"]):
                with self.subTest(command=command), self.assertRaises(OperationError) as raised:
                    run_command(command, stdin="PRIVATE_KEY_IN_STDIN")
                message = str(raised.exception)
                self.assertNotIn("PRIVATE_KEY", message)
                if command[0] == "systemctl":
                    self.assertIn("journalctl -u wg-quick@wg0", message)
                    self.assertIn("AppArmor", message)


if __name__ == "__main__":
    unittest.main()
