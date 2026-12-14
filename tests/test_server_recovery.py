"""Round-trip verified backups and interrupt live file transfers on disposable roots."""

import base64
from contextlib import closing
from datetime import datetime, timedelta, timezone
import hashlib
import io
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

import yaml
from test_dnsfilter import templates
from test_server_operations import SERVER, DOMAIN, CREDENTIALS, TemporaryRoot, certificate
import server_backup as controller
import server_restore
import server_state as state
from dnsfilter import setup_policy

PASSWORD = b"fixture passphrase"


class BackupTests(TemporaryRoot):
    def setUp(self):
        super().setUp()
        self.target = self.root / "fresh"
        for root in (self.root, self.target):
            for d in ("etc", "run", "var/lib"):
                (root / d).mkdir(parents=True)
        self.wg, self.dns, self.data = (self.root / sub for sub in state.ROOTS.values())
        self.wg.mkdir()
        self.private = base64.b64encode(os.urandom(32)).decode()
        (self.wg / "privatekey").write_text(self.private)
        interface = templates().get_template("wg0.conf.j2").render(
            wireguard_address="10.99.0.1/24", wireguard_port=51821, server_priv_key_final=self.private,
            wireguard_mtu=1300, dnsfilter_enabled=True, wireguard_existing_peers="")
        peer, psk = (base64.b64encode(os.urandom(32)).decode() for _ in range(2))
        (self.wg / "wg0.conf").write_text(interface + f"""
# BEGIN ANSIBLE MANAGED BLOCK FOR phone
[Peer]
# pqc_mode: rosenpass
PublicKey = {peer}
PresharedKey = {psk}
AllowedIPs = 10.99.0.2/32
# END ANSIBLE MANAGED BLOCK FOR phone
""")
        (self.wg / "phone.conf").write_text("private profile")
        (self.wg / ".dnsfilter-reserved").write_text("10.99.0.3")
        for entry in ("server/public", "server/secret", "clients/phone/public", "port"):
            path = self.wg / "rosenpass" / entry
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("9100" if entry == "port" else "key fixture")
        self.dns.mkdir()
        self.admin.rename(self.dns / "admin")
        certificate(self.dns / "admin")
        (self.dns / "admin/admin.hash").write_text("$argon2id$v=19$m=65536,t=3,p=1$" + "A" * 22 + "$" + "B" * 43)
        self.storage.rename(self.dns / "renewal")
        (self.dns / "renewal/inwx.json").write_text(json.dumps(CREDENTIALS))
        defaults = yaml.safe_load(templates().get_template("dnsfilter.yml.j2").render(wireguard_address="10.99.0.1/24"))
        (self.dns / "config.yml").write_text(yaml.safe_dump(setup_policy(defaults, {}, "10.99.0.2", DOMAIN)))
        self.data.mkdir()
        self.live = sqlite3.connect(self.data / "dnsfilter.db")
        self.addCleanup(self.live.close)
        self.live.execute("PRAGMA journal_mode=WAL")
        self.live.execute("CREATE TABLE blocklists (name TEXT)")
        self.live.execute("INSERT INTO blocklists VALUES ('committed')")
        self.live.commit()

    def archive(self):
        stream = io.BytesIO()
        state.backup(stream, self.root)
        stream.seek(0)
        return stream

    def inspected(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths = {k: Path(tmp) / k for k in state.ROOTS}
            state.unpack(self.archive(), paths)
            return controller.inspect_state(paths)

    def test_encrypted_restore_includes_wal_identity_policy_and_renewal(self):
        apt = self.root / "etc/apt/apt.conf.d/20auto-upgrades"
        apt.parent.mkdir(parents=True)
        apt.write_text('APT::Periodic::Unattended-Upgrade "0";')
        encrypted, plain = io.BytesIO(), io.BytesIO()
        controller.encrypt(self.archive(), encrypted, PASSWORD)
        self.assertNotIn(self.private.encode(), encrypted.getvalue())
        self.assertNotIn(CREDENTIALS["password"].encode(), encrypted.getvalue())
        settings, timer = controller.verify(encrypted, PASSWORD, plain)
        self.assertFalse(settings["wireguard_restore_updates"])
        self.assertEqual(settings["wireguard_port"], 51821)
        self.assertEqual(settings["rosenpass_port"], 9100)
        self.assertEqual(settings["wireguard_mtu"], 1300)
        self.assertTrue(settings["dnsfilter_enabled"] and timer)
        self.assertEqual(settings["dnsfilter_mode"], "full")
        guard = templates().get_template("ufw-private-services.rules.j2").render(
            item={"chain": "ufw-before-input"}, ssh_port=22, **settings)
        for port in (18081, 18443):
            self.assertIn(f"-d 10.99.0.1/32 -p tcp --dport {port} -j DROP", guard)
        with patch.object(os, "chown") as chown:
            state.restore(plain, self.target)
            self.assertIn((65532, 65532), [call.args[1:] for call in chown.call_args_list])
        wg, dns, data = (self.target / sub for sub in state.ROOTS.values())
        for entry in ("wg0.conf", "privatekey", "phone.conf", ".dnsfilter-reserved", "rosenpass/server/secret"):
            self.assertEqual((wg / entry).read_bytes(), (self.wg / entry).read_bytes())
            self.assertEqual((wg / entry).stat().st_mode & 0o777, 0o600)
        self.assertEqual((dns / "admin/admin.key").stat().st_mode & 0o777, 0o640)
        self.assertEqual((dns / "renewal/inwx.json").stat().st_mode & 0o777, 0o600)
        with closing(sqlite3.connect(data / "dnsfilter.db")) as db:
            self.assertEqual(db.execute("SELECT name FROM blocklists").fetchone(), ("committed",))
        with self.assertRaisesRegex(ValueError, "empty"):
            state.restore(plain, self.target)

    def test_snapshot_is_private_and_never_replaces_an_existing_file(self):
        target = self.root / "online.db"
        source = self.data / "dnsfilter.db"
        previous = os.umask(0o022)
        try:
            state.snapshot(source, target)
        finally:
            os.umask(previous)
        self.assertEqual(target.stat().st_mode & 0o777, 0o600)
        self.assertEqual(target.stat().st_nlink, 1)
        with closing(sqlite3.connect(target)) as db:
            self.assertEqual(db.execute("SELECT name FROM blocklists").fetchone(), ("committed",))
        self.live.execute("DELETE FROM blocklists")
        self.live.commit()
        original = target.read_bytes()
        with self.assertRaises(FileExistsError):
            state.snapshot(source, target)
        self.assertEqual(target.read_bytes(), original)

    def test_failed_snapshot_does_not_publish_a_partial_database(self):
        source, target = self.root / "broken.db", self.root / "snapshot.db"
        source.write_bytes(b"invalid database")
        before = set(self.root.iterdir())
        with self.assertRaises(sqlite3.DatabaseError):
            state.snapshot(source, target)
        self.assertEqual(set(self.root.iterdir()), before)

    def test_cold_database_snapshot_does_not_create_root_owned_sidecars(self):
        self.live.close()
        state.snapshot(self.data / "dnsfilter.db", self.root / "cold.db")
        self.assertEqual(list(self.data.iterdir()), [self.data / "dnsfilter.db"])

    def test_backup_publishes_only_after_transfer_and_offline_verification(self):
        destination = self.root / "backups"
        destination.mkdir()
        sender = """
import sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from server_state import backup
backup(sys.stdout.buffer, Path(sys.argv[2]))
sys.exit(int(sys.argv[3]))
"""
        command = [sys.executable, "-I", "-c", sender, str(Path(state.__file__).parent), str(self.root)]
        with patch.object(controller, "BACKUPS", destination), patch.object(controller, "gateway") as gateway:
            gateway.return_value = command + ["1"]
            with self.assertRaisesRegex(ValueError, "Gateway backup failed"):
                controller.save(SERVER, None, PASSWORD)
            self.assertEqual(list(destination.iterdir()), [])
            gateway.return_value = command + ["0"]
            (self.wg / "privatekey").write_text("wrong")
            with self.assertRaisesRegex(ValueError, "validation"):
                controller.save(SERVER, None, PASSWORD)
            self.assertEqual(list(destination.iterdir()), [])
            (self.wg / "privatekey").write_text(self.private)
            with patch.object(controller, "progress") as progress:
                controller.save(SERVER, None, PASSWORD)
                self.assertEqual([call.args[0][:5] for call in progress.call_args_list], ["[1/2]", "[2/2]"])
            saved, = destination.iterdir()
            self.assertEqual(saved.suffix, ".wgbackup")
            self.assertEqual(saved.stat().st_mode & 0o777, 0o600)
            gateway.reset_mock()
            with patch("builtins.input", side_effect=["bad", "0", "1"]), patch("getpass.getpass", return_value=PASSWORD.decode()), \
                    patch("os.umask"):
                controller.manage("server-backup-verify", None, None, None)
            gateway.assert_not_called()

    def test_wrong_password_tampering_and_incomplete_state_fail_before_use(self):
        encrypted = io.BytesIO()
        controller.encrypt(self.archive(), encrypted, PASSWORD)
        with self.assertRaisesRegex(ValueError, "authentication"):
            controller.verify(encrypted, b"wrong", io.BytesIO())
        encrypted.seek(48)
        encrypted.write(bytes([encrypted.getvalue()[48] ^ 1]))
        with self.assertRaisesRegex(ValueError, "authentication"):
            controller.verify(encrypted, PASSWORD, io.BytesIO())
        (self.wg / "privatekey").write_text("mismatch")
        with tempfile.TemporaryDirectory() as tmp:
            paths = {k: Path(tmp) / k for k in state.ROOTS}
            state.unpack(self.archive(), paths)
            with self.assertRaisesRegex(ValueError, "key mismatch"):
                controller.inspect_state(paths)

    def test_pending_operations_unsafe_files_and_unsafe_members(self):
        pending = self.wg / ".remove-phone.json"
        pending.touch()
        with self.assertRaisesRegex(ValueError, "pending"):
            self.archive()
        self.assertFalse((self.root / "run/wireguard-dnsfilter-setup.lock").exists())
        pending.unlink()
        (self.wg / "unsafe").symlink_to(self.wg / "privatekey")
        with self.assertRaises(ValueError):
            self.archive()
        for name, kind in (("wireguard/../bad", tarfile.REGTYPE), ("/etc/shadow", tarfile.REGTYPE),
                           ("dns/admin/admin.key", tarfile.SYMTYPE), ("wireguard/file", tarfile.LNKTYPE)):
            stream = io.BytesIO()
            with tarfile.open(fileobj=stream, mode="w") as archive:
                item = tarfile.TarInfo(name)
                item.type = kind
                archive.addfile(item)
            stream.seek(0)
            with self.assertRaises(ValueError):
                state.restore(stream, self.target)
            self.assertFalse((self.target / "etc/wireguard").exists())

    def test_typed_confirmation_before_remote_actions(self):
        with patch("builtins.input", return_value="y"), patch.object(subprocess, "run") as command:
            with self.assertRaises(ValueError):
                controller.recover(SERVER, None, "inventory", None, {}, False)
            command.assert_not_called()

    def test_invalid_admin_credentials_fail_authenticated_verification(self):
        path = self.dns / "config.yml"
        saved = path.read_text()
        password = self.dns / "admin/admin.hash"
        saved_hash = password.read_bytes()
        for case in ("name", "origin", "renewal", "password", "key"):
            with self.subTest(case=case):
                path.write_text(saved)
                password.write_bytes(saved_hash)
                (self.dns / "renewal/inwx.json").write_text(json.dumps(CREDENTIALS))
                if case == "name":
                    # Also change provider settings, isolating the certificate mismatch.
                    path.write_text(saved.replace(DOMAIN, "other.example.test"))
                    (self.dns / "renewal/inwx.json").write_text(json.dumps(dict(CREDENTIALS, hostname="other.example.test")))
                elif case == "origin":
                    path.write_text(saved.replace("https://", "http://"))
                elif case == "renewal":
                    (self.dns / "renewal/inwx.json").write_text(json.dumps(dict(CREDENTIALS, hostname="other.example.test")))
                elif case == "password":
                    (self.dns / "admin/admin.hash").write_text("invalid")
                else:
                    cert, key = certificate(self.root)
                    (self.dns / "admin/admin.key").write_bytes(key.read_bytes())
                encrypted = io.BytesIO()
                controller.encrypt(self.archive(), encrypted, PASSWORD)
                with self.assertRaisesRegex(ValueError, "validation") as failure:
                    controller.verify(encrypted, PASSWORD, io.BytesIO())
                self.assertNotIn(CREDENTIALS["password"], str(failure.exception))

    def test_legacy_revocation_still_allows_backups_without_restoring_admin_access(self):
        config = self.wg / "wg0.conf"
        config.write_text(config.read_text().split("# BEGIN ANSIBLE")[0])
        encrypted, plain = io.BytesIO(), io.BytesIO()
        controller.encrypt(self.archive(), encrypted, PASSWORD)
        with patch("builtins.print") as notice:
            settings, renew = controller.verify(encrypted, PASSWORD, plain)
        self.assertIn("no longer enrolled", str(notice.call_args))
        self.assertTrue(settings["dnsfilter_enabled"])
        self.assertEqual(settings["dnsfilter_admin_peer"], "disabled")
        self.assertFalse(renew)

    def test_expired_certificate_preserves_dns_without_enabling_a_broken_timer(self):
        import backup_validation
        with patch.object(backup_validation, "datetime") as clock:
            clock.now.return_value = datetime.now(timezone.utc) + timedelta(days=10)
            settings, renew = self.inspected()
        self.assertTrue(settings["dnsfilter_enabled"])
        self.assertEqual(settings["dnsfilter_admin_peer"], "disabled")
        self.assertFalse(renew)

    def test_disabled_and_lightweight_dns_restore_independently(self):
        config = self.dns / "config.yml"
        config.write_text(templates().get_template("dnsfilter.yml.j2").render(
            wireguard_address="10.99.0.1/24", dnsfilter_full=False))
        settings, renew = self.inspected()
        self.assertEqual(settings["dnsfilter_mode"], "lightweight")
        self.assertNotIn("wireguard_restore_web_gateway", settings)
        self.assertFalse(renew)
        p = self.wg / "wg0.conf"
        p.write_text(p.read_text().replace("--dns 10.99.0.1 --wan auto --dns-port 1053", "--dns 9.9.9.9 --wan auto"))
        settings, renew = self.inspected()
        self.assertFalse(settings["dnsfilter_enabled"])
        self.assertNotIn("wireguard_restore_web_gateway", settings)
        self.assertEqual(settings["dns_server"], "9.9.9.9")
        self.assertFalse(renew)

    def test_recover_process_stops_at_each_failure_and_reuses_uploaded_state(self):
        # Exercise the actual controller, pipe and remote session. Only ownership,
        # external playbooks and the SSH transport are substituted.
        stream = self.archive()
        settings = {"dnsfilter_enabled": True}
        events = []
        helper = """
import os, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import server_state
os.umask(0o077)
os.chown = lambda *a: None
try:
    server_state.recovery_session(sys.stdin.buffer, sys.stdout, sys.argv[3], int(sys.argv[4]), Path(sys.argv[2]))
except ValueError:
    sys.exit(1)
"""
        def local(server, ssh, operation, digest, size):
            self.assertEqual(operation, "recover")
            return [sys.executable, "-I", "-c", helper, str(Path(state.__file__).parent), str(self.target), digest, size]

        def execute(command, **kwargs):
            if command[0] == "ansible-playbook":
                self.assertEqual(command[command.index("--limit") + 1], SERVER[0])
                action = command[3]
                approved = {"server_hardening.yml": "server-hardening", "server_firewall_setup.yml": "vpn-firewall-setup"}
                expected = f"{approved[action]}/{SERVER[0]}" if action in approved else None
                self.assertEqual(kwargs.get("env", {}).get("WG_CONFIRM"), expected)
            else:
                self.assertIn("enable --now wireguard-dnsfilter-renew.timer", command[-1])
                action = "timer"
            events.append(action)
            if action == fail_at:
                raise subprocess.CalledProcessError(1, action)

        def recover():
            controller.recover(SERVER, lambda server: ["ssh"], "inventory", stream, settings, True)

        journal = self.target / state.JOURNAL
        installed = self.target / state.ROOTS["data"] / "dnsfilter.db"
        with patch.object(server_restore, "gateway", side_effect=local), patch.object(subprocess, "run", side_effect=execute), \
                patch("builtins.input", side_effect=["RESTORE vpn", "y"] + ["RESTORE vpn"] * 4):
            for fail_at, phase in [("server_hardening.yml", "prepare"), ("wireguard_server_setup.yml", "setup"),
                                   ("timer", "renewal"), ("server_debug_vpn.yml", "verify")]:
                with self.assertRaises(subprocess.CalledProcessError):
                    recover()
                self.assertEqual(json.loads(journal.read_text())["step"], phase)
                self.assertEqual(journal.stat().st_mode & 0o777, 0o600)
                if phase == "setup":
                    with closing(sqlite3.connect(installed)) as db:
                        db.execute("INSERT INTO blocklists VALUES ('new')")
                        db.commit()
            fail_at = None
            recover()
        self.assertEqual(events, ["server_hardening.yml"] * 2 + ["wireguard_server_setup.yml"] * 2 +
                         ["wireguard_renewal.yml", "timer"] * 2 + ["server_debug_vpn.yml"] * 2)
        self.assertFalse(journal.exists())
        with closing(sqlite3.connect(installed)) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM blocklists").fetchone()[0], 2)

    def session(self, payload, control, digest=None):
        output = io.StringIO()
        with patch.object(os, "chown"):
            state.recovery_session(io.BytesIO(control), output, digest or hashlib.sha256(payload).hexdigest(),
                                   len(payload), self.target)
        return output.getvalue().splitlines()

    def test_upload_interruption_and_wrong_archive_never_replace_a_gateway(self):
        data = self.archive().getvalue()
        begin = b"firewall\nok\n"
        with self.assertRaisesRegex(ValueError, "Interrupted"):
            self.session(data, begin + data[:1024])
        with self.assertRaisesRegex(ValueError, "original backup"):
            self.session(data, data, "0" * 64)
        with self.assertRaisesRegex(ValueError, "checksum"):
            self.session(data, data[:-1] + b"x")
        self.assertFalse((self.target / "etc/wireguard").exists())
        self.assertEqual(self.session(data, data + b"ok\n" * 3), ["upload", "setup", "renewal", "verify", "complete"])
        with self.assertRaisesRegex(ValueError, "empty"):
            self.session(data, begin + data)

    def test_partial_publication_recognizes_only_the_recorded_directories(self):
        data = self.archive().getvalue()
        rename = Path.rename

        def interrupt(path, dest):
            if dest == self.target / state.ROOTS["dns"]:
                raise KeyboardInterrupt
            return rename(path, dest)

        with patch.object(Path, "rename", interrupt), self.assertRaises(KeyboardInterrupt):
            self.session(data, b"firewall\nok\n" + data)
        wg = self.target / state.ROOTS["wireguard"]
        inode = wg.stat().st_ino
        self.assertFalse((self.target / state.ROOTS["dns"]).exists())
        (wg / "privatekey").write_text("different")
        with self.assertRaisesRegex(ValueError, "identity changed"):
            self.session(data, data)
        self.assertFalse((self.target / state.ROOTS["dns"]).exists())
        (wg / "privatekey").write_text(self.private)
        (wg / "phone.conf").write_text("changed profile")
        with self.assertRaisesRegex(ValueError, "file changed"):
            self.session(data, data)
        self.assertFalse((self.target / state.ROOTS["dns"]).exists())
        (wg / "phone.conf").write_bytes((self.wg / "phone.conf").read_bytes())
        self.session(data, data + b"ok\n" * 3)
        self.assertEqual(wg.stat().st_ino, inode)

    def test_setup_retry_rejects_changed_identity_and_concurrent_operations(self):
        data = self.archive().getvalue()
        with self.assertRaisesRegex(ValueError, "paused"):
            self.session(data, b"firewall\nok\n" + data)
        wg = self.target / state.ROOTS["wireguard"]
        (wg / "privatekey").write_text("different")
        with self.assertRaisesRegex(ValueError, "identity changed"):
            self.session(data, b"ok\n")
        with self.assertRaisesRegex(ValueError, "pending restore"):
            state.backup(io.BytesIO(), self.target)
        with state.ExitStack() as stack:
            state.lock(stack, self.target / state.SESSION_LOCK)
            with self.assertRaises(BlockingIOError):
                self.session(data, b"ok\n")

    def test_publication_error_rolls_back_moved_files_and_can_retry(self):
        data = self.archive().getvalue()
        rename = Path.rename

        def fail(path, dest):
            if dest == self.target / state.ROOTS["data"]:
                raise OSError("no space")
            return rename(path, dest)

        with patch.object(Path, "rename", fail), self.assertRaises(OSError):
            self.session(data, b"firewall\nok\n" + data)
        self.assertFalse(any((self.target / d).exists() for d in state.ROOTS.values()))
        self.session(data, data + b"ok\n" * 3)
