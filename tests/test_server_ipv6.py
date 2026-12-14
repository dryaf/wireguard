"""Exercise the GRUB transaction with a disposable boot tree and no live changes."""

import errno
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "library"), str(ROOT / "files"), str(ROOT / "filter_plugins")]
import server_ipv6 as ipv6
import wireguard_firewall as firewall

SSH = "192.0.2.2 50000 192.0.2.1 22"
BASE = """menuentry 'Linux' {
    linux /boot/vmlinuz-current root=UUID=a ro console=tty0
}
menuentry 'Recovery' {
    linux /boot/vmlinuz-old root=UUID=a ro recovery
}
"""


class BootTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.config = self.root / "boot/grub/grub.cfg"
        self.drop = self.root / "etc/default/grub.d" / ipv6.DROP_IN
        self.cmdline = self.root / "proc/cmdline"
        for path in (self.config, self.drop, self.cmdline):
            path.parent.mkdir(parents=True)
        for tool in ("usr/sbin/grub-mkconfig", "usr/bin/grub-script-check"):
            executable = self.root / tool
            executable.parent.mkdir(parents=True)
            executable.touch(mode=0o755)
        self.defaults = self.root / "etc/default/grub"
        self.defaults.write_text('GRUB_CMDLINE_LINUX="console=tty0"\n')
        self.config.write_text(BASE)
        self.cmdline.write_text("root=UUID=a ro")
        self.enterContext(patch.object(ipv6.platform, "release", return_value="current"))
        self.enterContext(patch.object(ipv6.platform, "freedesktop_os_release", return_value={"ID": "ubuntu"}))
        self.socket = self.enterContext(patch.object(ipv6, "ipv6_available", return_value=True))
        self.generator = self.enterContext(patch.object(ipv6, "generate", side_effect=self.render))

    def render(self, path):
        # Source only our own fixture to verify that existing options survive.
        if self.drop.exists():
            script = 'if test -f "$1"; then . "$1"; fi; . "$2"; echo "$GRUB_CMDLINE_LINUX"'
            args = subprocess.check_output(["sh", "-ec", script, "sh", str(self.defaults), str(self.drop)],
                                           text=True, env={}).strip()
            self.assertEqual(args, "console=tty0 ipv6.disable=1" if self.defaults.exists() else ipv6.OPTION)
            path.write_text(BASE.replace(" ro ", " ro ipv6.disable=1 "))
        else:
            path.write_text(BASE)
        if Path("/usr/bin/grub-script-check").exists():
            subprocess.run(["/usr/bin/grub-script-check", str(path)], check=True)

    def manage(self, action, connection=SSH, check=False):
        return ipv6.manage(action, connection, check, self.root)

    def test_preview_disable_verify_restore_and_cancel(self):
        self.assertTrue(self.manage("disable", check=True)["changed"])
        self.assertFalse(self.drop.exists())
        self.generator.assert_not_called()
        result = self.manage("disable")
        self.assertEqual(result["ipv6_sockets"], "available")
        self.assertEqual(result["grub"], "disabled")
        self.assertIn("Reboot manually", result["next_step"])
        self.assertEqual(self.config.read_text().count(ipv6.OPTION), 2)
        self.assertFalse(self.manage("disable")["changed"])
        cancelled = self.manage("restore")
        self.assertTrue(cancelled["changed"])
        self.assertIn("No kernel", cancelled["next_step"])
        self.assertEqual(self.config.read_text(), BASE)
        self.assertFalse(self.drop.exists())
        self.assertFalse(self.manage("restore")["changed"])
        self.manage("disable")
        self.cmdline.write_text("root=UUID=a ro ipv6.disable=1")
        self.assertIn("still work", self.manage("status")["next_step"])
        self.socket.return_value = False
        self.assertIn("verified", self.manage("status")["next_step"])
        self.assertIn("Reboot manually", self.manage("restore")["next_step"])
        self.assertEqual(self.defaults.read_text(), 'GRUB_CMDLINE_LINUX="console=tty0"\n')

    def test_grub_with_only_drop_ins(self):
        self.defaults.unlink()
        self.assertEqual(self.manage("status")["grub"], "default")
        self.assertTrue(self.manage("disable", check=True)["changed"])
        self.generator.assert_not_called()
        self.assertFalse(self.drop.exists())
        self.assertEqual(self.manage("disable")["grub"], "disabled")
        self.assertFalse(self.manage("disable")["changed"])
        self.assertFalse(self.defaults.exists())
        self.assertEqual(self.manage("restore")["grub"], "default")
        self.assertEqual(self.config.read_text(), BASE)
        self.assertFalse(self.defaults.exists())
        self.assertFalse(self.drop.exists())

    def test_invalid_defaults_and_missing_drop_in_directory_are_rejected(self):
        self.defaults.unlink()
        self.defaults.symlink_to("missing")
        with self.assertRaisesRegex(ValueError, "Invalid /etc/default/grub"):
            self.manage("disable")
        self.defaults.unlink()
        self.drop.parent.rmdir()
        with self.assertRaisesRegex(ValueError, "Missing GRUB drop-in directory"):
            self.manage("disable")
        self.generator.assert_not_called()

    def test_refuse_ipv6_ssh_missing_transport_or_unsupported_boot(self):
        for connection in ("", "2001:db8::2 50000 2001:db8::1 22", "invalid 50000 192.0.2.1 22"):
            with self.assertRaisesRegex(ValueError, "IPv4 SSH"):
                self.manage("disable", connection)
        self.config.unlink()
        self.assertEqual(self.manage("status")["grub"], "unknown")
        with self.assertRaisesRegex(ValueError, "GRUB"):
            self.manage("disable")
        self.generator.assert_not_called()

    def test_never_take_over_unmanaged_options_or_modified_drop_in(self):
        for option in ("ipv6.disable=0", "ipv6.disable=1"):
            self.config.write_text(BASE.replace(" ro ", " ro " + option + " "))
            with self.assertRaisesRegex(ValueError, "external"):
                self.manage("disable")
        self.config.write_text(BASE)
        self.drop.write_text("custom")
        with self.assertRaisesRegex(ValueError, "project-owned"):
            self.manage("restore")
        self.assertEqual(self.drop.read_text(), "custom")
        self.generator.assert_not_called()

    def test_failed_or_partial_generation_preserves_bootable_configuration(self):
        for output in (BASE, "", BASE.replace(" ro ", " ro ipv6.disable=1 ", 1),
                       "linux /boot/vmlinuz-current root=UUID=a ipv6.disable=1"):
            self.generator.side_effect = lambda path: path.write_text(output)
            with self.assertRaises(ValueError):
                self.manage("disable")
            self.assertEqual(self.config.read_text(), BASE)
            self.assertFalse(self.drop.exists())
        self.generator.side_effect = self.render
        self.manage("disable")
        before = self.config.read_bytes()
        self.generator.side_effect = subprocess.CalledProcessError(1, ["grub-script-check"])
        with self.assertRaises(subprocess.CalledProcessError):
            self.manage("restore")
        self.assertEqual(self.config.read_bytes(), before)
        self.assertEqual(self.drop.read_text(), ipv6.CONTENT)

    def test_ipv6_rosenpass_listener_is_flagged_before_modification(self):
        toml = self.root / "etc/wireguard/rosenpass/server.toml"
        toml.parent.mkdir(parents=True)
        toml.write_text('listen = ["[::]:9999"]\n[[peers]]\n')
        with self.assertRaisesRegex(ValueError, "Rosenpass"):
            self.manage("disable")
        self.generator.assert_not_called()


class RuntimeTests(unittest.TestCase):
    def test_only_unsupported_socket_family_counts_as_disabled(self):
        with patch.object(ipv6.socket, "socket", side_effect=OSError(errno.EAFNOSUPPORT, "disabled")):
            self.assertFalse(ipv6.ipv6_available())
        with patch.object(ipv6.socket, "socket", side_effect=PermissionError):
            with self.assertRaises(PermissionError):
                ipv6.ipv6_available()

    def test_kernel_disable_flag_required_to_skip_ipv6_firewall(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            flag = root / "sys/module/ipv6/parameters/disable"
            table = root / "proc/net/if_inet6"
            for path in (flag, table):
                path.parent.mkdir(parents=True)
            with patch.object(firewall, "Path", side_effect=lambda path: root / path.lstrip("/")):
                self.assertEqual(firewall.firewall_families(), (False, True))
                flag.write_text("1\n")
                self.assertEqual(firewall.firewall_families(), (False,))
                table.touch()
                self.assertEqual(firewall.firewall_families(), (False, True))
                self.assertEqual(firewall.firewall_families(probe=True), (False, True))

    def test_confined_probe_checks_sysfs_even_before_disabling_ipv6(self):
        with patch.object(firewall, "Path") as path:
            path.return_value.exists.return_value = True
            path.return_value.read_text.side_effect = PermissionError("AppArmor denied IPv6 flag")
            self.assertEqual(firewall.firewall_families(), (False, True))
            with self.assertRaises(PermissionError):
                firewall.firewall_families(probe=True)
            path.return_value.exists.return_value = False
            with self.assertRaises(PermissionError):
                firewall.firewall_families()
