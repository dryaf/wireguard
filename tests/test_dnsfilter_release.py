"""DNS-only release transactions against disposable files and a simulated host."""

import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

import yaml
from test_dnsfilter import ROOT, templates, container_cli
from dnsfilter import recipe_hash, runtime

sys.path.insert(0, str(ROOT / "library"))
import dnsfilter_release as dns
from dnsfilter_release import run as real_run


OLD = dns.image_id(dns.digest(b"old"))
NEW = dns.image_id(dns.digest(b"new"))
CID = "c" * 64
REV = "ce31607b692053742745d29cb282612fbd72ab7b"


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(container_cli, "servers", return_value=[("vpn", "192.0.2.1", 22, {"ansible_user": "root"})]))
        self.addCleanup(os.umask, os.umask(0o077))
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = root = Path(tmp.name)
        self.enable(patch.multiple(dns, UNIT=root / "unit", CONFIG=root / "config.yml", LOCK=root / "lock",
                                   RECOVERY=root / "recovery", RECEIPT=root / "cid"))
        self.enable(patch.object(dns.time, "sleep"))
        self.health = self.enable(patch.object(dns.http.client, "HTTPConnection")).return_value.getresponse.return_value
        self.health.status = 200
        self.health.read.return_value = b"OK"
        self.enable(patch.object(dns, "run", self.run_command))
        self.recipe = (ROOT / "Dockerfile").read_text()
        self.built_recipe = recipe_hash(self.recipe)
        self.template = templates().get_template("wireguard-dnsfilter.service.j2").render(dnsfilter_image_id="IMAGE_ID")
        config = templates().get_template("dnsfilter.yml.j2").render(dnsfilter_full=False, wireguard_address="10.44.8.1/22",
                                                                   dnsfilter_block_ads=True)
        self.config = config.replace("whitelist: []", "whitelist: [keep.example] # preserve comments").encode()
        dns.CONFIG.write_bytes(self.config)
        dns.CONFIG.chmod(0o444)
        self.old_unit = self.template.replace("IMAGE_ID", OLD).encode() + b"\n"
        dns.UNIT.write_bytes(self.old_unit)
        dns.RECEIPT.write_text(CID)
        self.live = OLD
        self.previous_version = "v0.1.0"
        self.events = []
        self.failure = ""
        self.restarts = []
        self.runtime = {}
        self.drop_ins = ""
        self.reload_needed = "no"

    def enable(self, mock):
        self.addCleanup(mock.stop)
        return mock.start()

    def run_command(self, *args, **kwargs):
        self.events.append(args)
        cmd = args[:2]
        if cmd == ("systemctl", "show"):
            return f"FragmentPath={dns.UNIT}\nDropInPaths={self.drop_ins}\nNeedDaemonReload={self.reload_needed}\nActiveState=active\nSubState=running"
        if args[:3] == ("podman", "image", "exists"):
            raise RuntimeError("simulate pruned image")
        if cmd == ("podman", "image"):
            image = args[-1]
            labels = {"org.opencontainers.image.source": dns.SOURCE, "org.opencontainers.image.revision": dns.LEGACY}
            if image == NEW:
                labels.update({"org.opencontainers.image.version": "v1.0.0", "org.opencontainers.image.revision": REV,
                               dns.RECIPE_LABEL: self.built_recipe})
            elif self.previous_version == "v0.9.0":
                labels.update({"org.opencontainers.image.version": self.previous_version,
                               "org.opencontainers.image.revision": "dbe960512bda5fbaf73026ebee5972f17cd79b4e",
                               dns.RECIPE_LABEL: "b6d541833ca8dca7256e929ad7fe53d0931ae079ee781a777e8baffc50d181b9"})
            return json.dumps([dict(Id=image[7:], Config=dict(Labels=labels, Entrypoint=["/dns-filter"],
                                    Cmd=["-configFile", "/etc/dnsfilter.yml"], User="65532:65532"))])
        if cmd == ("podman", "container"):
            self.assertEqual(args[-1], CID)
            image = NEW if self.failure == "identity" else self.live
            return json.dumps([dict(Id=CID, Name=dns.NAME, State=dict(Running=True, Pid=123), Image=image[7:],
                                    Config=dict(Labels={"io.dryaf.wireguard.dnsfilter": "managed"}))])
        if args[0] == "ss":
            pid = 456 if self.failure == "socket" and self.live == NEW else 123
            sockets = [("udp", "*:1053"), ("tcp", "*:1053"), ("tcp", "127.0.0.1:18080")]
            if self.runtime:
                sockets.append(("tcp", self.runtime["dashboard_addr"]))
            return "\n".join(f"{proto} LISTEN 0 0 {addr} *:* users:((dns,pid={pid},fd=3))"
                             for proto, addr in sockets)
        if args[0] == "ip":
            return json.dumps([dict(flags=["UP"], addr_info=[dict(local="10.44.8.1", prefixlen=22)])])
        if args[0] == "iptables":
            self.assertIn("-C", args)
            self.assertEqual(args[-1], "10.44.8.1:1053")
            if self.failure == "redirect":
                raise RuntimeError("redirect missing")
        elif cmd == ("podman", "build"):
            self.assertTrue(dns.LOCK.exists())
            self.assertEqual([f.name for f in Path(args[-1]).iterdir()], ["Containerfile"])
            if self.failure == "build":
                raise RuntimeError("build failed")
            Path(next(a.split("=", 1)[1] for a in args if a.startswith("--iidfile="))).write_text(NEW)
        elif cmd == ("podman", "run"):
            for flag in ("--network=none", "--read-only", "--user=65532:65532", "--cap-drop=ALL",
                         "--security-opt=no-new-privileges", "--pull=never"):
                self.assertIn(flag, args)
            if OLD in args and self.previous_version == "v0.1.0":
                self.assertIn("-checkConfig", args)  # v0.1.0 lacks -checkPolicy
            if NEW in args and self.failure == "invalid":
                raise RuntimeError("invalid configuration")
            if "-backupDatabase" in args:
                self.assertEqual(self.events[-2][:2], ("systemctl", "stop"))
                if self.failure == "backup":
                    raise RuntimeError("SQLite backup failed")
                output = next(a.split("src=")[1].split(",")[0] for a in args if a.endswith(",dst=/backup"))
                (Path(output) / "dnsfilter.db").write_bytes((dns.DATA / "dnsfilter.db").read_bytes())
                return ""
            if self.runtime:
                self.assertTrue(any(a.endswith("dst=/var/lib/dnsfilter,readonly") for a in args))
            return json.dumps(dict(self.runtime, listen_addr="0.0.0.0:1053"))
        elif cmd == ("podman", "exec"):
            self.assertEqual(args[2:], (CID, "/dns-filter", "-checkDNS", "127.0.0.1:1053"))
            if self.live == NEW and self.failure in ("probe", "rollback"):
                raise RuntimeError("DNS probe failed")
        elif cmd == ("podman", "save"):
            data = b"old" if args[-1] == OLD else b"new"
            with tarfile.open(args[-2], "w") as archive:
                manifest = json.dumps(dict(config=dict(digest=args[-1]), layers=[])).encode()
                index = json.dumps(dict(manifests=[dict(digest="sha256:" + dns.digest(manifest))])).encode()
                for name, content in [("index.json", index), ("blobs/sha256/" + dns.digest(manifest), manifest),
                                      ("blobs/sha256/" + dns.digest(data), data)]:
                    entry = tarfile.TarInfo(name)
                    entry.size = len(content)
                    archive.addfile(entry, io.BytesIO(content))
        elif cmd == ("systemctl", "restart"):
            self.assertTrue((dns.RECOVERY / "pending/manifest.json").is_file())
            self.live = dns.unit_image(dns.UNIT.read_bytes(), self.template)
            self.restarts.append(self.live)
            if self.live == NEW and self.runtime:
                (dns.DATA / "dnsfilter.db").write_bytes(b"migrated")
                (dns.DATA / "dnsfilter.db-wal").write_bytes(b"candidate WAL")
            self.health.status = 503 if self.failure == "health" and self.live == NEW else 200
            if self.failure == "interrupt":
                raise KeyboardInterrupt
            if self.live == OLD and self.failure == "rollback":
                raise RuntimeError("old service failed")
        elif cmd not in {("systemctl", "stop"), ("systemctl", "start"), ("systemctl", "daemon-reload"), ("systemctl", "reset-failed"), ("podman", "load")}:
            self.fail(f"Unexpected command {args}")

    def command(self, operation="upgrade"):
        args = dict(operation=operation, unit=self.template, runtime=self.runtime, config_hash=dns.digest(dns.CONFIG.read_bytes()),
                    networks=["10.44.8.0/22"], recipe=self.recipe, recipe_hash=recipe_hash(self.recipe), expected="")
        preview = dns.manage(args)
        if operation == "check-update":
            return preview
        return dns.manage(dict(args, expected=preview["plan"]))

    def use_full_service(self):
        self.enable(patch.multiple(dns, DATA=self.root / "volume", SERVICE_UID=os.geteuid()))
        dns.DATA.mkdir(mode=0o700)
        (dns.DATA / "dnsfilter.db").write_bytes(b"original")
        self.previous_version = "v0.9.0"
        self.runtime = runtime(yaml.safe_load(templates().get_template("dnsfilter.yml.j2").render(
            wireguard_address="10.44.8.1/22")))
        self.template = templates().get_template("wireguard-dnsfilter.service.j2").render(
            dnsfilter_image_id="IMAGE_ID", dnsfilter_runtime_settings=self.runtime)
        dns.UNIT.write_text(self.template.replace("IMAGE_ID", OLD))

    def dashboard_override(self):
        path = self.root / "unit.d/dashboard.conf"
        path.parent.mkdir(mode=0o750)
        path.write_bytes(b"[Unit]\nRequires=wg-quick@wg0.service\nAfter=wg-quick@wg0.service\n")
        path.chmod(0o640)
        self.drop_ins = str(path)
        return path

    def test_full_service_preserves_dashboard_dependency_through_upgrade_and_rollback(self):
        self.use_full_service()
        path = self.dashboard_override()
        original = path.read_bytes()
        self.assertFalse(self.command("check-update")["changed"])
        self.assertTrue(self.command()["changed"])
        self.assertFalse(self.command()["changed"])
        self.assertTrue(self.command("rollback")["changed"])
        self.assertEqual(self.restarts, [NEW, OLD])
        self.assertEqual(path.read_bytes(), original)

    def test_reject_untrusted_or_changed_dashboard_overrides_before_activation(self):
        path = self.dashboard_override()
        with self.assertRaisesRegex(RuntimeError, "Unexpected systemd drop-in"):
            self.command("check-update")
        self.use_full_service()
        for paths in (f"{path} /etc/another.conf", "/run/systemd/system/unit.d/dashboard.conf"):
            self.drop_ins = paths
            with self.assertRaisesRegex(RuntimeError, "Unexpected systemd drop-in"):
                self.command()
        self.drop_ins = str(path)
        self.reload_needed = "yes"
        with self.assertRaisesRegex(RuntimeError, "stale"):
            self.command()
        self.reload_needed = "no"
        path.parent.chmod(0o770)
        with self.assertRaisesRegex(RuntimeError, "Unsafe systemd directory"):
            self.command()
        path.parent.chmod(0o750)
        path.chmod(0o660)
        with self.assertRaisesRegex(RuntimeError, "root-managed"):
            self.command()
        path.chmod(0o640)
        preview = self.command("check-update")
        path.write_bytes(path.read_bytes() + b"[Service]\nExecStartPre=/bin/false\n")
        with self.assertRaisesRegex(RuntimeError, "Unexpected settings"):
            dns.manage(dict(operation="upgrade", runtime=self.runtime, unit=self.template,
                            config_hash=dns.digest(self.config), expected=preview["plan"]))
        moved = path.rename(self.root / "other.conf")
        path.symlink_to(moved)
        with self.assertRaisesRegex(RuntimeError, "root-managed"):
            self.command()
        self.assertFalse(self.restarts)
        self.assertFalse(dns.LOCK.exists())

    def test_full_upgrade_and_rollback_restore_saved_database_without_mixing_journals(self):
        self.use_full_service()
        self.command()
        self.assertEqual((dns.verified_sets()[0] / "dnsfilter.db").read_bytes(), b"original")
        self.assertEqual((dns.DATA / "dnsfilter.db").read_bytes(), b"migrated")
        self.command("rollback")
        self.assertEqual((dns.DATA / "dnsfilter.db").read_bytes(), b"original")
        self.assertFalse((dns.DATA / "dnsfilter.db-wal").exists())
        self.assertTrue(list(self.root.glob("volume.previous-*/dnsfilter.db-wal")))

    def test_migration_failure_recovers_state_and_backup_failure_restarts_original(self):
        self.use_full_service()
        self.failure = "backup"
        with self.assertRaisesRegex(RuntimeError, "backup failed"):
            self.command()
        self.assertIn(("systemctl", "start", dns.NAME), self.events)
        self.failure = "probe"
        with self.assertRaisesRegex(RuntimeError, "restored and verified"):
            self.command()
        self.assertEqual((dns.DATA / "dnsfilter.db").read_bytes(), b"original")
        self.assertEqual(self.live, OLD)

    def test_full_rollback_checks_database_checksum_before_stopping(self):
        self.use_full_service()
        self.command()
        (dns.verified_sets()[0] / "dnsfilter.db").write_bytes(b"wrong")
        self.events.clear()
        with self.assertRaisesRegex(RuntimeError, "checksum mismatch"):
            self.command("rollback")
        self.assertNotIn(("systemctl", "stop", dns.NAME), self.events)

    def test_patch_release_upgrades_and_restores_v090(self):
        self.previous_version = "v0.9.0"
        preview = self.command("check-update")
        self.assertIn("v0.9.0", preview["installed"])
        self.assertIn("v1.0.0", preview["candidate"])
        self.assertTrue(self.command()["changed"])
        self.assertTrue(any(OLD in cmd and "-checkPolicy" in cmd for cmd in self.events))
        self.assertFalse(self.command()["changed"])
        self.assertTrue(self.command("rollback")["changed"])
        self.assertEqual(self.restarts, [NEW, OLD])
        self.assertEqual(dns.UNIT.read_bytes(), self.old_unit)
        self.assertEqual(dns.CONFIG.read_bytes(), self.config)

    def test_preview_upgrade_noop_and_rollback_preserve_policy(self):
        preview = self.command("check-update")
        self.assertIn("v0.1.0", preview["installed"])
        self.assertIn("v1.0.0", preview["candidate"])
        self.assertTrue(all(c[:2] in {("systemctl", "show"), ("podman", "image"), ("podman", "container")} for c in self.events))
        self.assertTrue(self.command()["changed"])
        self.assertTrue(any("-checkPolicy" in c for c in self.events))
        self.assertFalse(self.command()["changed"])
        self.assertEqual(self.restarts, [NEW])
        self.assertEqual(sum(cmd[:2] == ("podman", "build") for cmd in self.events), 1)
        self.assertEqual(dns.CONFIG.read_bytes(), self.config)
        saved = dns.verified_sets()[0]
        self.assertEqual((saved / "unit").read_bytes(), self.old_unit)
        self.assertEqual((saved / "config.yml").read_bytes(), self.config)
        dns.CONFIG.chmod(0o644)
        edited = self.config.replace(b"filter_ads: true", b"filter_ads: false")
        dns.CONFIG.write_bytes(edited)
        dns.CONFIG.chmod(0o444)
        self.command("rollback")
        self.assertEqual(dns.UNIT.read_bytes(), self.old_unit)
        self.assertEqual(dns.CONFIG.read_bytes(), edited)
        self.command()
        self.assertEqual(self.restarts, [NEW, OLD, NEW])
        self.assertEqual(len(dns.verified_sets()), 2)
        self.assertFalse(saved.exists())

    def test_reject_before_restart(self):
        for failure in ("build", "invalid", "identity", "redirect"):
            with self.subTest(failure=failure), self.assertRaises(RuntimeError):
                self.failure = failure
                self.command()
            self.assertFalse(dns.LOCK.exists())
            self.assertFalse(dns.verified_sets())
        dns.UNIT.write_bytes(self.old_unit.replace(b"--read-only", b"--privileged"))
        with self.assertRaisesRegex(RuntimeError, "Unexpected service"):
            self.command()
        self.assertEqual(self.restarts, [])

    def test_killed_compiler_reports_memory_hint_even_before_long_build_tail(self):
        error = "modernc.org/sqlite/lib: /usr/local/go/pkg/tool/linux_amd64/compile: signal: killed"
        for stdout, stderr in ((error, "x" * 800), ("", error + "x" * 800)):
            result = subprocess.CompletedProcess([], 1, stdout, stderr)
            with self.subTest(stdout=bool(stdout)), patch.object(dns.subprocess, "run", return_value=result):
                with self.assertRaisesRegex(RuntimeError, "before activation.*Memory pressure.*journalctl"):
                    real_run("podman", "build", "--target=dnsfilter-runtime")
        result = subprocess.CompletedProcess([], 1, "", "checksum failed")
        with patch.object(dns.subprocess, "run", return_value=result):
            with self.assertRaisesRegex(RuntimeError, "checksum failed"):
                real_run("podman", "build")

    def test_elapsed_message_preserves_ansible_exit_code(self):
        with patch.object(container_cli.subprocess, "Popen") as start, \
                patch.object(container_cli.time, "monotonic", side_effect=[100, 175]), \
                patch("builtins.print") as output:
            process = start.return_value.__enter__.return_value
            process.wait.side_effect = [subprocess.TimeoutExpired("ansible-playbook", 30), 2]
            with self.assertRaises(subprocess.CalledProcessError) as failed:
                container_cli.main("dnsfilter-upgrade", [])
            self.assertEqual(failed.exception.returncode, 2)
            self.assertIn("1m 15s elapsed", output.call_args.args[0])

    def test_failed_checks_restore_previous_image(self):
        for self.failure in ("probe", "socket", "health"):
            with self.assertRaisesRegex(RuntimeError, "restored and verified"):
                self.command()
            self.assertEqual(self.restarts[-2:], [NEW, OLD])
            self.assertEqual(dns.UNIT.read_bytes(), self.old_unit)
            self.assertFalse(dns.LOCK.exists())
            self.assertFalse(dns.verified_sets())

    def test_reviewed_configuration_cannot_change_before_apply(self):
        params = dict(operation="upgrade", unit=self.template, config_hash=dns.digest(self.config),
                      networks=["10.44.8.0/22"], recipe=self.recipe, recipe_hash=recipe_hash(self.recipe), expected="")
        preview = dns.manage(params)
        dns.CONFIG.chmod(0o644)
        dns.CONFIG.write_bytes(self.config + b"\n# another deployment\n")
        with self.assertRaisesRegex(RuntimeError, "policy changed"):
            dns.manage(dict(params, expected=preview["plan"]))
        self.assertFalse(dns.LOCK.exists())
        self.assertFalse(self.restarts)

    def test_security_rebuild_detection_ignores_controller_only_changes(self):
        self.command()
        self.recipe += "\n# Controller change\n"
        self.assertFalse(self.command()["changed"])
        self.recipe = self.recipe.replace("1.27.5-trixie", "1.27.6-trixie")
        self.assertIn("Update available", self.command("check-update")["message"])
        self.assertEqual(self.restarts, [NEW])

    def test_rollback_failure_retains_evidence_and_lock(self):
        self.failure = "rollback"
        with self.assertRaisesRegex(RuntimeError, "Automatic rollback failed"):
            self.command()
        self.assertTrue(dns.LOCK.exists())
        self.assertEqual((dns.RECOVERY / "pending/unit").read_bytes(), self.old_unit)
        self.assertTrue((dns.RECOVERY / "pending/image.tar").is_file())

    def test_interrupted_renewal_blocks_image_changes(self):
        (self.root / "renewal/pending").mkdir(parents=True)
        with self.assertRaisesRegex(RuntimeError, "certificate rotation"):
            self.command()
        self.assertFalse(self.restarts)

    def test_interruption_blocks_new_deployments_even_after_reboot(self):
        self.failure = "interrupt"
        with self.assertRaises(KeyboardInterrupt):
            self.command()
        with self.assertRaisesRegex(RuntimeError, "active or interrupted"):
            self.command()
        dns.LOCK.rmdir()  # reboot clears /run
        with self.assertRaisesRegex(RuntimeError, "Interrupted DNS"):
            self.command()
        self.failure = ""
        self.command("rollback")
        self.assertEqual(self.live, OLD)
        self.assertFalse((dns.RECOVERY / "pending").exists())

    def test_rollback_of_a_broken_service_preserves_the_known_good_set(self):
        self.command()
        self.failure = "probe"
        self.command("rollback")
        self.assertEqual(self.restarts, [NEW, OLD])
        self.assertEqual(len(dns.verified_sets()), 1)
        self.assertTrue(any(c[:2] == ("podman", "load") for c in self.events))

    def test_interruption_between_unit_rename_and_restart(self):
        self.failure = "interrupt"
        with self.assertRaises(KeyboardInterrupt):
            self.command()
        self.live = OLD
        self.failure = ""
        dns.LOCK.rmdir()
        self.command("rollback")
        self.assertEqual(dns.UNIT.read_bytes(), self.old_unit)

    def test_corrupt_archive_never_activated(self):
        self.command()
        (dns.verified_sets()[0] / "image.tar").write_bytes(b"tampered")
        with self.assertRaisesRegex(RuntimeError, "checksum mismatch"):
            self.command("rollback")
        self.assertEqual(self.restarts, [NEW])

    def test_incomplete_full_settings_rejected_and_all_commands_dispatch(self):
        policy = yaml.safe_load(self.config)
        self.assertEqual(runtime(policy), {})
        for key in ("database", "dashboard", "blocklists", "statistics", "profiles"):
            with self.assertRaises(ValueError):
                runtime(dict(policy, **{key: {"enabled": True}}))
        for action in ("upgrade", "check-update", "rollback"):
            with patch.object(container_cli, "run") as call:
                container_cli.main("dnsfilter-" + action, [])
                args = call.call_args.args
                self.assertEqual(args[3], "wireguard_dnsfilter.yml")
                self.assertEqual(json.loads(args[-1]), {"dnsfilter_action": action})

    def test_real_ansible_preview_uses_the_reviewed_recipe_and_unit(self):
        # Exercise Ansible module packaging, YAML parsing and the playbook's
        # exact argument types. Only temporary paths and simulated commands.
        root = self.root
        for path in ["Dockerfile", "templates", "filter_plugins", "tasks"]:
            (root / path).symlink_to(ROOT / path)
        (root / "roles/dnsfilter/tasks").mkdir(parents=True)
        (root / "library").mkdir()
        for name in ("wireguard_dnsfilter.yml", "roles/dnsfilter/tasks/release.yml"):
            data = (ROOT / name).read_text().replace("/etc/wireguard-dnsfilter/config.yml", str(dns.CONFIG))
            (root / name).write_text(data)
        module = (ROOT / "library/dnsfilter_release.py").read_text()
        mock = f"""
CONFIG = Path({str(dns.CONFIG)!r})
UNIT = Path({str(dns.UNIT)!r})
LOCK = Path({str(dns.LOCK)!r})
RECOVERY = Path({str(dns.RECOVERY)!r})
def service_state(runtime):
    return dict(ActiveState='active')
def identity(*images):
    return 'cid', 123
def inspect_image(image):
    return ('v0.1.0', LEGACY, '')
def run(*args, **kwargs):
    raise AssertionError('Unexpected command')
"""
        module = module.replace('if __name__ == "__main__":', mock + '\nif __name__ == "__main__":')
        (root / "library/dnsfilter_release.py").write_text(module)
        (root / "inventory").write_text(f"[servers]\nfixture ansible_connection=local ansible_become=false ansible_python_interpreter={sys.executable}\n")
        result = subprocess.run(["ansible-playbook", "-i", str(root / "inventory"), str(root / "wireguard_dnsfilter.yml"),
                                 "-e", "dnsfilter_action=check-update"], capture_output=True, text=True, timeout=60,
                                env=dict(os.environ, ANSIBLE_NOCOLOR="1", ANSIBLE_REMOTE_TEMP=str(root / "remote")))
        output = result.stdout + result.stderr
        self.assertEqual(result.returncode, 0, output)
        for expected in ["v0.1.0", "v1.0.0", recipe_hash(self.recipe)[:12], "changed=0", "make dnsfilter-upgrade"]:
            self.assertIn(expected, output)
        self.assertNotIn("keep.example", output)
