"""Security boundaries for dependency installation and container command dispatch."""

import io
import json
import os
from pathlib import Path
import pty
import select
import socket
import subprocess
import sys
import tempfile
import tarfile
import unittest
from unittest.mock import patch
import zipfile

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import container_cli
import dependency_lock


class SSHPreflightTests(unittest.TestCase):
    def test_preflight_requires_public_keys_and_checks_nonroot_sudo_without_passwords(self):
        endpoints = [("first", "192.0.2.1", 22, {"ansible_user": "root"}),
                     ("second", "192.0.2.2", 2222, {"ansible_user": "admin"})]
        with patch.object(container_cli, "servers", return_value=endpoints), patch.object(container_cli, "run") as command:
            for name in ("first", "second"):
                with patch.dict(os.environ, WG_SERVER=name):
                    container_cli.check_ssh()
        self.assertEqual(command.call_count, 2)
        for call in command.call_args_list:
            for setting in ("BatchMode=yes", "PasswordAuthentication=no", "KbdInteractiveAuthentication=no",
                            "Compression=no", "ForwardAgent=no", "StrictHostKeyChecking=yes", "ConnectTimeout=15"):
                self.assertIn(setting, call.args)
        self.assertEqual(command.call_args_list[0].args[-2:], ("192.0.2.1", "true"))
        self.assertEqual(command.call_args_list[1].args[-2:], ("192.0.2.2", "sudo -n true"))

    def test_preflight_propagates_authentication_failure(self):
        with patch.object(container_cli, "servers", return_value=[("vpn", "192.0.2.1", 22, {"ansible_user": "root"})]), \
                patch.object(container_cli, "run", side_effect=subprocess.CalledProcessError(255, "ssh")):
            with self.assertRaises(subprocess.CalledProcessError):
                container_cli.check_ssh()


class DependencyLockTests(unittest.TestCase):
    def test_development_entrypoint_cannot_silently_scan_only_runtime_packages(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for name in ("requirements.txt", "requirements-dev.txt"):
                (root / name).write_bytes((ROOT / name).read_bytes())
            with patch.object(dependency_lock, "ROOT", root):
                dependency_lock.check_entrypoints()
                (root / "requirements-dev.txt").write_text((root / "requirements.txt").read_text())
                with self.assertRaisesRegex(ValueError, "complete hashed lock"):
                    dependency_lock.check_entrypoints()

    def test_collection_file_aliases_are_allowed_but_cannot_redirect_extraction(self):
        for redirected in (False, True):
            with self.subTest(redirected=redirected), tempfile.TemporaryDirectory() as temporary:
                archive = Path(temporary) / "collection.tar.gz"
                with tarfile.open(archive, "w:gz") as output:
                    data = b'{"collection_info": {"namespace":"test", "name":"fixture", "version":"1.0.0"}}'
                    member = tarfile.TarInfo("MANIFEST.json")
                    member.size = len(data)
                    output.addfile(member, io.BytesIO(data))
                    link = tarfile.TarInfo("aliases/manifest")
                    link.type, link.linkname = tarfile.SYMTYPE, "../MANIFEST.json"
                    output.addfile(link)
                    if redirected:
                        output.addfile(tarfile.TarInfo("aliases/manifest/outside"))
                if redirected:
                    with self.assertRaises(ValueError):
                        dependency_lock.collection_manifest(archive)
                else:
                    self.assertEqual(dependency_lock.collection_manifest(archive)["name"], "fixture")

    def test_collection_paths_links_and_duplicate_names_are_rejected_before_galaxy(self):
        cases = (("../outside", tarfile.REGTYPE, ""), ("/outside", tarfile.REGTYPE, ""),
                 ("link", tarfile.SYMTYPE, "../../outside"), ("link", tarfile.LNKTYPE, "MANIFEST.json"),
                 ("MANIFEST.json", tarfile.REGTYPE, ""))
        for name, kind, target in cases:
            with self.subTest(name=name, kind=kind), tempfile.TemporaryDirectory() as temporary:
                archive = Path(temporary) / "collection.tar.gz"
                with tarfile.open(archive, "w:gz") as output:
                    data = b'{"collection_info": {"namespace":"test", "name":"fixture", "version":"1.0.0"}}'
                    manifest = tarfile.TarInfo("MANIFEST.json")
                    manifest.size = len(data)
                    output.addfile(manifest, io.BytesIO(data))
                    entry = tarfile.TarInfo(name)
                    entry.type, entry.linkname = kind, target
                    output.addfile(entry)
                with self.assertRaises(ValueError):
                    dependency_lock.collection_manifest(archive)

    def test_pip_hash_mode_installs_verified_wheels_and_rejects_tampering(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            wheel = root / "hash_probe-1.0-py3-none-any.whl"
            files = {
                "hash_probe.py": "VALUE = 1\n",
                "hash_probe-1.0.dist-info/METADATA": "Metadata-Version: 2.1\nName: hash-probe\nVersion: 1.0\n",
                "hash_probe-1.0.dist-info/WHEEL": "Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
                "hash_probe-1.0.dist-info/RECORD": "",
            }
            files["hash_probe-1.0.dist-info/RECORD"] = "".join(f"{name},,\n" for name in files)
            with zipfile.ZipFile(wheel, "w") as archive:
                for name, content in files.items():
                    archive.writestr(name, content)
            requirements = root / "requirements.lock"
            requirements.write_text(f"hash-probe==1.0 --hash=sha256:{dependency_lock.sha256(wheel)}\n")
            args = [sys.executable, "-m", "pip", "install", "--require-hashes", "--only-binary=:all:",
                    "--no-index", "--no-deps", "--no-compile", "--find-links", str(root), "-r", str(requirements)]
            verified = subprocess.run([*args, "--target", str(root / "verified")], text=True, capture_output=True)
            self.assertEqual(verified.returncode, 0, verified.stdout + verified.stderr)
            self.assertTrue((root / "verified/hash_probe.py").is_file())
            with wheel.open("ab") as stream:
                stream.write(b"modified after locking")
            tampered = subprocess.run([*args, "--target", str(root / "tampered")], text=True, capture_output=True)
            self.assertNotEqual(tampered.returncode, 0)
            self.assertIn("DO NOT MATCH THE HASHES", tampered.stderr)
            self.assertFalse((root / "tampered/hash_probe.py").exists())

    def test_current_locks_are_complete_and_consistent(self):
        dependency_lock.check_locks()
        dependency_lock.check_collection_constraints(json.loads((ROOT / "locks/collections.lock.json").read_text()))

    def test_changed_input_or_partial_lock_update_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "locks").mkdir()
            for name in dependency_lock.SUMMED_FILES:
                (root / name).write_bytes((ROOT / name).read_bytes())
            (root / "locks/manifest.sha256").write_bytes((ROOT / "locks/manifest.sha256").read_bytes())
            with patch.object(dependency_lock, "ROOT", root), patch.object(dependency_lock, "LOCKS", root / "locks"):
                for name in ("requirements.in", "requirements.txt", "locks/requirements.lock"):
                    with self.subTest(file=name):
                        original = (root / name).read_bytes()
                        (root / name).write_bytes(original + b"# changed\n")
                        with self.assertRaisesRegex(ValueError, "checksum mismatch"):
                            dependency_lock.check_locks()
                        (root / name).write_bytes(original)

    def test_tampered_archive_is_rejected_before_unpacking_or_installing(self):
        class Opener:
            def open(self, *args, **kwargs):
                return io.BytesIO(b"tampered collection")

        with patch.object(dependency_lock.urllib.request, "build_opener", return_value=Opener()), \
                patch.object(dependency_lock, "collection_manifest") as unpack, \
                patch.object(dependency_lock.subprocess, "run") as install:
            with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
                dependency_lock.install_collections()
            unpack.assert_not_called()
            install.assert_not_called()

    def test_missing_transitive_collection_is_rejected(self):
        data = json.loads((ROOT / "locks/collections.lock.json").read_text())
        data["collections"] = [entry for entry in data["collections"] if entry["name"] != "ansible.posix"]
        with self.assertRaisesRegex(ValueError, "Unpinned transitive collection"):
            dependency_lock.check_collection_lock(data)

    def test_incompatible_transitive_collection_is_rejected(self):
        data = json.loads((ROOT / "locks/collections.lock.json").read_text())
        hardening = next(entry for entry in data["collections"] if entry["name"] == "devsec.hardening")
        hardening["dependencies"]["ansible.posix"] = ">=999.0.0"
        with self.assertRaisesRegex(ValueError, "does not satisfy"):
            dependency_lock.check_collection_constraints(data)


class ContainerLauncherTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.engine = self.root / "engine"
        self.engine.write_text(
            f"#!{sys.executable}\n"
            "import json, pathlib, sys\n"
            "args = sys.argv[1:]\n"
            "if args == ['--version']:\n"
            "    print('Docker version test')\n"
            "elif args[0] == 'build':\n"
            "    pathlib.Path(args[args.index('--iidfile') + 1]).write_text('sha256:' + 'a' * 64)\n"
            "elif args[0] == 'run':\n"
            "    print(json.dumps(args))\n"
            "else:\n"
            "    sys.exit(1)\n"
        )
        self.engine.chmod(0o700)
        self.environment = dict(os.environ, CONTAINER_ENGINE=str(self.engine),
                                WG_INVENTORY=str(self.root / "inventory.ini"),
                                WG_KNOWN_HOSTS=str(self.root / "known_hosts"),
                                WG_CLIENTS_DIR=str(self.root / "clients"))
        self.environment.pop("WG_SSH_AUTH_SOCK", None)

    def invoke(self, command, check=True):
        return subprocess.run(["make", "--no-print-directory", command], cwd=ROOT,
                              env=self.environment, text=True, capture_output=True, check=check)

    def test_terminal_uses_compact_output_and_verbose_restores_the_full_log(self):
        log = self.root / "build"
        self.engine.write_text(self.engine.read_text().replace(
            "elif args[0] == 'build':",
            "elif args[0] == 'build':\n"
            f"    pathlib.Path({str(log)!r}).write_text(json.dumps(args))\n"
            "    print('engine notice', file=sys.stderr)\n"
            "    print('routine build output')"))
        master, slave = pty.openpty()
        self.addCleanup(os.close, master)
        self.addCleanup(os.close, slave)
        for verbose in ("0", "1"):
            with self.subTest(verbose=verbose):
                result = subprocess.run(["make", "--no-print-directory", "syntax-check", f"WG_VERBOSE={verbose}"],
                                        cwd=ROOT, env=self.environment, stdin=slave, stdout=slave,
                                        stderr=subprocess.PIPE, text=True, check=True, timeout=10)
                self.assertTrue(select.select([master], [], [], 2)[0])
                args = json.loads(os.read(master, 4096))
                self.assertEqual("--quiet" in json.loads(log.read_text()), verbose == "0")
                self.assertEqual("WG_COMPACT=1" in args, verbose == "0")
                self.assertIn("engine notice", result.stderr)
                self.assertEqual("routine build output" in result.stderr, verbose == "1")

    def test_plain_terminal_forwards_only_fixed_color_settings(self):
        master, slave = pty.openpty()
        self.addCleanup(os.close, master)
        self.addCleanup(os.close, slave)
        self.environment.update(TERM="xterm", NO_COLOR="", WG_PLAIN="0")
        for option in ("", "NO_COLOR=private-value", "WG_PLAIN=1", "TERM=dumb"):
            with self.subTest(option=option):
                command = ["make", "--no-print-directory", "syntax-check"]
                if option:
                    command.append(option)
                subprocess.run(command, cwd=ROOT, env=self.environment, stdin=slave, stdout=slave,
                               stderr=slave, check=True, timeout=10)
                self.assertTrue(select.select([master], [], [], 2)[0])
                output = os.read(master, 4096).decode()
                self.assertNotIn("private-value", output)
                args = json.loads(output.splitlines()[-1])
                self.assertIn("--tty", args)
                self.assertEqual("NO_COLOR=1" in args, bool(option))
                self.assertEqual("TERM=dumb" in args, bool(option))
                self.assertEqual("\033[" in output, not option)

    def test_build_failure_preserves_status_and_stops_before_launch(self):
        self.environment.update(WG_MENU="1", WG_VERBOSE="0")
        self.engine.write_text(self.engine.read_text().replace(
            "elif args[0] == 'build':",
            "elif args[0] == 'build':\n    assert '--quiet' in args\n    print('build details')\n    sys.exit(37)"))
        result = subprocess.run([ROOT / "scripts/container", "test"], env=self.environment,
                                text=True, capture_output=True)
        self.assertEqual(result.returncode, 37)
        self.assertIn("Image build failed (exit 37)", result.stderr)
        self.assertIn("build details", result.stderr)
        self.assertIn("WG_VERBOSE=1", result.stderr)
        self.assertEqual(result.stdout, "")

    def test_server_picker_only_mounts_the_inventory_offline(self):
        inventory = self.root / "inventory.ini"
        inventory.write_text("[servers]\none\n")
        for command in ("server-list", "menu-servers", "menu-select"):
            with self.subTest(command=command):
                args = json.loads(subprocess.check_output([ROOT / "scripts/container", command], env=self.environment))
                self.assertIn("--network=none", args)
                self.assertEqual([args[i + 1] for i, arg in enumerate(args) if arg == "--mount"],
                                 [f"type=bind,src={inventory},dst=/run/wireguard/inventory.ini,readonly"])

    def test_server_picker_only_prints_valid_aliases_and_endpoints(self):
        with patch.object(container_cli, "servers", return_value=[("one", "192.0.2.1", 22, {"secret": "value"})]), \
                patch("sys.stdout", new_callable=io.StringIO) as output:
            container_cli.main("menu-servers", [])
            self.assertEqual(output.getvalue(), "one\t192.0.2.1:22\n")
        with patch.object(container_cli, "servers", return_value=[("all", "192.0.2.1", 22, {})]):
            with self.assertRaisesRegex(ValueError, "alias"):
                container_cli.main("menu-servers", [])

    def test_tests_and_syntax_checks_have_no_network_credentials_or_host_mounts(self):
        self.environment.update(SSH_AUTH_SOCK="/sensitive/agent", CLIENT_NAME="private-name", DNS_SERVER="10.0.0.1")
        for command in ("test", "syntax-check", "deps-check", "dnsfilter-test"):
            with self.subTest(command=command):
                args = json.loads(self.invoke(command).stdout)
                self.assertIn("--network=none", args)
                self.assertIn("--read-only", args)
                self.assertIn("--cap-drop=ALL", args)
                self.assertIn("--security-opt=no-new-privileges", args)
                self.assertNotIn("--mount", args)
                self.assertNotIn("--env", args)
                self.assertEqual(args[-2:], ["sha256:" + "a" * 64, command])

    def test_audit_has_network_but_no_credentials_or_host_mounts(self):
        args = json.loads(self.invoke("audit").stdout)
        self.assertNotIn("--network=none", args)
        self.assertNotIn("--mount", args)
        self.assertNotIn("--env", args)

    def test_deployment_only_mounts_selected_files_and_client_output(self):
        (self.root / "inventory.ini").write_text("[servers]\nvpn ansible_host=192.0.2.1\n")
        (self.root / "known_hosts").write_text("verified key fixture\n")
        with socket.socket(socket.AF_UNIX) as agent:
            agent_path = str(self.root / "agent")
            agent.bind(agent_path)
            self.environment.update(SSH_AUTH_SOCK=agent_path, CLIENT_NAME="alice;echo unexpected",
                                    WG_SERVER="vpn", WG_CONFIRM_REMOVE="vpn/alice")
            args = json.loads(self.invoke("vpn-client-add").stdout)
            removal = json.loads(self.invoke("vpn-client-remove").stdout)
            self.assertIn("WG_SERVER", args)
            self.assertIn("WG_SERVER", removal)
            self.assertNotIn("WG_MENU_ENDPOINT", args)
            self.environment.update(WG_CONFIRM="dnsfilter-rollback/vpn")
            self.assertIn("WG_CONFIRM", json.loads(self.invoke("dnsfilter-rollback").stdout))
            self.assertNotIn("WG_CONFIRM", json.loads(self.invoke("dnsfilter-status").stdout))
            self.environment.update(WG_MENU="1", WG_MENU_ENDPOINT="192.0.2.1:22")
            self.assertIn("WG_MENU_ENDPOINT", json.loads(self.invoke("vpn-check").stdout))
            self.assertIn("WG_CONFIRM_REMOVE", removal)
            self.assertNotIn("WG_CONFIRM_REMOVE", args)
        mounts = [args[index + 1] for index, arg in enumerate(args) if arg == "--mount"]
        self.assertEqual(mounts, [
            f"type=bind,src={self.root}/inventory.ini,dst=/run/wireguard/inventory.ini,readonly",
            f"type=bind,src={self.root}/known_hosts,dst=/run/wireguard/known_hosts,readonly",
            f"type=bind,src={self.root}/agent,dst=/run/wireguard/ssh-agent,readonly",
            f"type=bind,src={self.root}/clients,dst=/workspace/clients",
        ])
        self.assertIn("CLIENT_NAME", args)
        self.assertIn("WG_CLIENTS_DIR", args)
        self.assertNotIn("alice;echo unexpected", args)

    def test_missing_engine_fails_without_host_fallback(self):
        self.environment["CONTAINER_ENGINE"] = str(self.root / "missing-engine")
        result = self.invoke("test", check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Container engine not found", result.stderr)

    def test_dns_controls_mount_only_inventory_trust_and_agent(self):
        (self.root / 'inventory.ini').write_text('[servers]\nvpn ansible_host=192.0.2.1\n')
        (self.root / 'known_hosts').write_text('verified key fixture\n')
        with socket.socket(socket.AF_UNIX) as agent:
            agent_path = str(self.root / 'agent')
            agent.bind(agent_path)
            self.environment.update(SSH_AUTH_SOCK=agent_path, CLIENT_NAME='unrelated', DNSFILTER='no')
            commands = ('vpn-check', 'vpn-debug', 'dnsfilter-admin-setup', 'dnsfilter-status', 'dnsfilter-logs',
                        'dnsfilter-monitor', 'dnsfilter-update-resolvers', 'dnsfilter-rollback-resolvers',
                        *container_cli.DNSFILTER_RELEASES, *container_cli.DNSFILTER_CHANGES)
            for command in commands:
                with self.subTest(command=command):
                    args = json.loads(self.invoke(command).stdout)
                    mounts = [args[index + 1] for index, arg in enumerate(args) if arg == '--mount']
                    self.assertEqual(mounts, [
                        f'type=bind,src={self.root}/inventory.ini,dst=/run/wireguard/inventory.ini,readonly',
                        f'type=bind,src={self.root}/known_hosts,dst=/run/wireguard/known_hosts,readonly',
                        f'type=bind,src={self.root}/agent,dst=/run/wireguard/ssh-agent,readonly',
                    ])
                    self.assertNotIn('DNSFILTER', args)
                    self.assertNotIn('CLIENT_NAME', args)
                    self.assertEqual(args[-1], command)

    def test_renewal_mounts_only_the_selected_alias_and_can_disable_offline(self):
        import shutil
        (self.root / "scripts").mkdir()
        for name in ("container", "terminal.sh", "renewal_timer"):
            shutil.copy2(ROOT / "scripts" / name, self.root / "scripts" / name)
        (self.root / "inventory.ini").write_text("[servers]\nvpn\n")
        (self.root / "known_hosts").write_text("fixture")
        self.environment.update(WG_SERVER="vpn", XDG_CONFIG_HOME=str(self.root / "config"))
        launcher = str(self.root / "scripts/container")
        state = self.root / ".container/renewal/vpn"
        with socket.socket(socket.AF_UNIX) as agent:
            agent.bind(str(self.root / "agent"))
            self.environment.update(SSH_AUTH_SOCK=str(self.root / "agent"))
            args = json.loads(subprocess.check_output([launcher, "dnsfilter-renew"], env=self.environment))
            self.assertIn(f"type=bind,src={state},dst=/run/wireguard/renewal", args)
            self.assertEqual(state.stat().st_mode & 0o777, 0o700)
            self.assertNotIn("INWX_PASSWORD", args)
        (state / "inwx.json").write_text("{}")
        self.environment.pop("SSH_AUTH_SOCK")
        args = json.loads(subprocess.check_output([launcher, "dnsfilter-renewal-disable"], env=self.environment))
        self.assertIn("--network=none", args)
        self.assertNotIn("ssh-agent", str(args))

    def test_local_timer_targets_one_server_and_has_no_provider_environment(self):
        manager = self.root / "systemctl"
        manager.write_text("""#!/bin/sh
echo "$@" >> "$XDG_CONFIG_HOME/commands"
test "$2" != is-enabled
""")
        manager.chmod(0o700)
        env = dict(self.environment, PATH=str(self.root) + ":" + os.environ["PATH"], WG_SERVER="vpn",
                   XDG_CONFIG_HOME=str(self.root), INWX_PASSWORD="fixture-secret")
        script = """
set -eu
source ./scripts/terminal.sh
fail() { echo "$1" >&2; exit 1; }
project_root="$PWD"
inventory="$WG_INVENTORY"
known_hosts="$WG_KNOWN_HOSTS"
engine=podman
agent_socket=/tmp/test-agent
operation="$1"
source ./scripts/renewal_timer
"""
        def invoke(operation, answer=""):
            subprocess.run(["bash", "-c", script, "timer", operation], cwd=ROOT, env=env,
                           input=answer, text=True, capture_output=True, check=True)

        unit = self.root / "systemd/user/dnsfilter-renew-vpn.service"
        invoke("dnsfilter-renewal-setup", "n\n")
        self.assertFalse(unit.exists())
        invoke("dnsfilter-renewal-setup", "y\n")
        self.assertIn("WG_SERVER=vpn", unit.read_text())
        self.assertIn("make --no-print-directory dnsfilter-renew", unit.read_text())
        self.assertNotIn("fixture-secret", unit.read_text())
        self.assertIn("Persistent=true", unit.with_suffix(".timer").read_text())
        invoke("dnsfilter-renewal-disable")
        commands = (self.root / "commands").read_text()
        self.assertIn("--user enable --now dnsfilter-renew-vpn.timer", commands)
        self.assertIn("--user disable --now dnsfilter-renew-vpn.timer", commands)

    def test_backup_launcher_limits_mounts_and_verifies_offline(self):
        import shutil
        (self.root / "scripts").mkdir()
        for name in ("container", "terminal.sh"):
            shutil.copy2(ROOT / "scripts" / name, self.root / "scripts" / name)
        (self.root / "inventory.ini").write_text("[servers]\n")
        (self.root / "known_hosts").write_text("fixture")
        with socket.socket(socket.AF_UNIX) as agent:
            agent.bind(str(self.root / "agent"))
            self.environment.update(SSH_AUTH_SOCK=str(self.root / "agent"))
            for command in ("server-backup", "server-restore", "server-backup-verify"):
                args = json.loads(subprocess.check_output([self.root / "scripts/container", command],
                                                          env=self.environment, text=True))
                mounts = [args[i + 1] for i, arg in enumerate(args) if arg == "--mount"]
                mode = "" if command == "server-backup" else ",readonly"
                self.assertEqual(mounts[-1], f"type=bind,src={self.root}/backups,dst=/workspace/backups{mode}")
                if command == "server-backup-verify":
                    self.assertIn("--network=none", args)
                    self.assertEqual(len(mounts), 1)
                    self.assertNotIn("--env", args)

    def test_native_fixture_is_rootless_isolated_and_cleaned_up_on_failure(self):
        log = self.root / "engine-calls.jsonl"
        self.engine.write_text(
            f"#!{sys.executable}\n"
            "import json, pathlib, sys\n"
            "args = sys.argv[1:]\n"
            f"with pathlib.Path({str(log)!r}).open('a') as stream: stream.write(json.dumps(args) + '\\n')\n"
            "if args == ['--version']: print('Podman version test')\n"
            "elif args[0] == 'info': print('true')\n"
            "elif args[0] == 'build': pathlib.Path(args[args.index('--iidfile') + 1]).write_text('sha256:' + 'a' * 64)\n"
            "elif args[0] == 'run': pathlib.Path(args[args.index('--cidfile') + 1]).write_text('b' * 64)\n"
            "elif args[0] == 'exec': sys.exit(17)\n"
            "elif args[0] != 'rm': sys.exit(1)\n"
        )
        result = self.invoke("integration-test", check=False)
        self.assertNotEqual(result.returncode, 0)
        calls = [json.loads(line) for line in log.read_text().splitlines()]
        run = next(args for args in calls if args[0] == "run")
        self.assertIn("--network=none", run)
        self.assertIn("--security-opt=no-new-privileges", run)
        self.assertIn("--cap-add=NET_ADMIN", run)
        self.assertNotIn("--privileged", run)
        self.assertNotIn("--mount", run)
        self.assertIn(["rm", "--force", "b" * 64], calls)
        self.assertFalse(Path(run[run.index("--cidfile") + 1]).parent.exists())

    def test_native_fixture_rejects_a_docker_engine(self):
        result = self.invoke("integration-test", check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("rootless Podman on Linux", result.stderr)

    def test_deployment_requires_verified_host_keys(self):
        (self.root / "inventory.ini").write_text("[servers]\nvpn\n")
        result = self.invoke("vpn-server-status", check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Verified SSH host keys are required", result.stderr)


class ContainerCommandTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(container_cli, "servers", return_value=[("vpn", "192.0.2.1", 22, {"ansible_user": "root"})]))

    def test_vpn_check_and_debug_dispatch_to_the_same_read_only_playbook(self):
        for command in ("vpn-check", "vpn-debug"):
            with self.subTest(command=command), patch.object(container_cli, "run") as execute:
                container_cli.main(command, [])
                execute.assert_called_once_with("ansible-playbook", "-i", container_cli.INVENTORY, "server_debug_vpn.yml", "--limit", "vpn",
                                                operation=command)

    def test_ansible_runs_filters_templates_and_local_delegation_as_non_root(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            destination = root / "wg0.conf"
            playbook = root / "probe.yml"
            playbook.write_text(yaml.safe_dump([{
                "hosts": "all", "gather_facts": False,
                "vars": {
                    "ansible_connection": "local", "ansible_python_interpreter": sys.executable,
                    "wireguard_address": "10.99.0.1/24", "wireguard_port": 51820,
                    "server_priv_key_final": "TEST_ONLY", "dns_server": "1.1.1.1",
                    "ansible_facts": {"default_ipv4": {"interface": "eth0", "address": "192.0.2.1"}},
                    "client_address": "10.99.0.2/32", "client_private_key": {"stdout": "TEST_ONLY"},
                    "server_public_key": {"stdout": "TEST_ONLY"}, "wireguard_gateway_ip": "10.99.0.1",
                },
                "tasks": [
                    {"ansible.builtin.assert": {"that": ["'phone' | wireguard_valid_client_name"]}},
                    {"ansible.builtin.command": {"argv": ["id", "-u"]}, "register": "identity", "changed_when": False},
                    {"ansible.builtin.assert": {"that": ["identity.stdout != '0'"]}},
                    {"ansible.builtin.template": {"src": str(ROOT / "templates/wg0.conf.j2"),
                                                  "dest": str(destination), "mode": "0600"},
                     "delegate_to": "localhost", "become": False},
                    {"ansible.builtin.template": {"src": str(ROOT / "templates/client.conf.j2"),
                                                  "dest": str(root / 'client.conf'), "mode": "0600"},
                     "delegate_to": "localhost", "become": False},
                ],
            }]))
            environment = dict(os.environ, ANSIBLE_FILTER_PLUGINS=str(ROOT / "filter_plugins"), ANSIBLE_INJECT_FACTS_AS_VARS='False')
            result = subprocess.run(["ansible-playbook", "-i", "fixture,", str(playbook)],
                                    cwd=ROOT, env=environment, text=True, capture_output=True)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("PrivateKey = TEST_ONLY", destination.read_text())
            self.assertEqual(destination.stat().st_mode & 0o777, 0o600)
            # A delegated task gets localhost's connection variables. This
            # fixture verifies templating with injected fact aliases disabled.
            self.assertIn('Endpoint = localhost:51820', (root / 'client.conf').read_text())
            self.assertNotIn('INJECT_FACTS_AS_VARS', result.stderr)

    def test_dns_is_validated_before_ansible_runs(self):
        for value in ("1.1.1.1 ansible_connection=local", "$(id)", "1.1.1.1;id", "2001:db8::1"):
            with self.subTest(value=value), patch.dict(os.environ, DNS_SERVER=value, DNSFILTER="no"), patch.object(container_cli, "run") as execute:
                with self.assertRaises(ValueError):
                    container_cli.main("vpn-server-setup", [])
                execute.assert_not_called()

    def test_dns_is_transported_as_json_data(self):
        with patch.dict(os.environ, DNS_SERVER="9.9.9.9", DNSFILTER="no"), patch.object(container_cli, "run") as execute:
            container_cli.main("vpn-server-setup", [])
        args = execute.call_args.args
        self.assertEqual(json.loads(args[args.index("--extra-vars") + 1]), {"dns_server": "9.9.9.9", "dnsfilter_enabled": False})

    def test_inventory_input_cannot_inject_options_through_ipv6_scope(self):
        for host in ("192.0.2.1 ansible_connection=local", "fe80::1%eth0 ansible_connection=local", "host\n[all:vars]"):
            self.assertFalse(container_cli.valid_host(host))
        for host in ("vpn.example.org", "192.0.2.1", "2001:db8::1", "fe80::1%eth0"):
            self.assertTrue(container_cli.valid_host(host))

    def test_host_key_mismatch_does_not_change_existing_trust(self):
        with tempfile.TemporaryDirectory() as directory:
            known_hosts = Path(directory) / "known_hosts"
            known_hosts.write_text("previous trusted key\n")
            endpoints = [("vpn", "192.0.2.1", 2222, {})]
            scan = subprocess.CompletedProcess([], 0, stdout="[192.0.2.1]:2222 ssh-ed25519 KEY\n")
            fingerprint = subprocess.CompletedProcess([], 0, stdout=f"256 SHA256:{'A' * 43} host (ED25519)\n")
            with patch.object(container_cli, "KNOWN_HOSTS", known_hosts), \
                    patch.object(container_cli, "servers", return_value=endpoints), \
                    patch.object(container_cli, "run", side_effect=[scan, fingerprint]), \
                    patch("builtins.input", return_value="SHA256:" + "B" * 43):
                with self.assertRaisesRegex(ValueError, "Fingerprint mismatch"):
                    container_cli.update_known_hosts(trust=True)
            self.assertEqual(known_hosts.read_text(), "previous trusted key\n")
