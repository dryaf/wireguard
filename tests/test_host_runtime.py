"""Non-root fixtures for identity, host admission and the real session probe."""
import base64
import hashlib
import fcntl
import json
import shlex
import os
import shutil
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch, Mock

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / d) for d in ("library", "files", "scripts", "filter_plugins")]
import host_account as account
import host_inspect as admission
from host_lock import lease
import host_profiles as profiles
import host_profile as profile_filter
import host_session as session
from gateway import inventory_servers, require_gateway
import container_cli as cli


def server(profile="app", **values):
    return "a", "app.example", 2222, dict(ansible_user="admin", server_profile=profile, ansible_port=2222, **values)


class HostTests(unittest.TestCase):
    def setUp(self):
        self.temp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.dict(os.environ, {}, clear=False))
        for name in ("WG_SERVER", "WG_MENU_ENDPOINT", "WG_CONFIRM"):
            os.environ.pop(name, None)

    def test_strict_resolution_and_gateway_guards(self):
        for value in ("false", "False", False):
            self.assertIs(profiles.resolve(server(server_adopt_deploy_user=value))["adopt"], False)
        for profile in ("pi", "app"):
            with self.assertRaises(ValueError):
                require_gateway(server(profile))
        for profile in ("ap", "", "vpn", None):
            with self.assertRaises(ValueError):
                profiles.resolve(server(profile))
        for key, values in {"server_deploy_user": ["", "root", "admin", "user!", "-evil"],
                            "server_adopt_deploy_user": ["no", "maybe", 1],
                            "ansible_connection": ["local"], "ansible_ssh_common_args": ["-J other"],
                            "server_pi_backup_storage": ["off"]}.items():
            for value in values:
                with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                    profiles.resolve(server(**{key: value}))
        for path in ("", "relative", "/mnt/../tmp", "/mnt//disk", "/mnt/a;id"):
            with self.assertRaises(ValueError):
                profiles.resolve(server("pi", server_pi_backup_storage="mount", server_pi_backup_mount=path))
        with patch.object(cli, "servers", return_value=[server()]):
            for command in ("server-hardening", "vpn-server-setup", "vpn-firewall-setup"):
                with self.assertRaisesRegex(ValueError, "gateway"):
                    cli.main(command, [])
            with self.assertRaisesRegex(ValueError, "gateway"):
                cli.main("playbook", ["wireguard_server_setup.yml", "--extra-vars", "server_profile=vpn"])
            for options in (["--limit", "*"], ["--limit", "a,b"], ["-e", "x=y"], ["-la", "-lb"]):
                with self.assertRaises(ValueError):
                    cli.main("host-plan", options)

    def test_real_openssh_parsing_and_agent_selection(self):
        file = self.temp / "key"
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", file], check=True)
        pub = file.with_suffix(".pub")
        key = pub.read_bytes()
        for data in (file.read_bytes(), key + key, b"restrict " + key, b"ssh-ed25519 invalid"):
            pub.write_bytes(data)
            with self.assertRaises(ValueError) as error:
                profiles.public_key(pub)
            self.assertNotIn(key.split()[1].decode(), str(error.exception))
        pub.write_bytes(key)
        with subprocess.Popen(["ssh-agent", "-D", "-a", str(self.temp / "sock")], stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL) as agent:
            try:
                agent.stdout.readline()
                os.environ["SSH_AUTH_SOCK"] = str(self.temp / "sock")
                with self.assertRaisesRegex(ValueError, "matching"):
                    profiles.public_key(pub)
                subprocess.run(["ssh-add", "-q", file], check=True)
                self.assertTrue(profiles.public_key(pub).startswith("SHA256:"))
            finally:
                agent.terminate()

    def test_plan_and_apply_review_same_spec_and_both_verification_stages(self):
        calls = []
        def run(*args, env, **kwargs):
            calls.append(json.loads(args[args.index("--extra-vars")+1])["reviewed_host"])
            staged = Path(args[args.index("-i")+1])
            self.assertEqual(staged.stat().st_mode & 0o777, 0o400)
            if "--check" not in args:
                self.assertEqual(locks.call_args.args[0], str(staged))
                Path(env["SERVER_RECEIPT"]).write_text('{"uid":1234,"ranges":{}}')
        self.enterContext(patch.object(profiles, "public_key", return_value="SHA256:test"))
        events = []
        locks = self.enterContext(patch.object(profiles, "target_lease", side_effect=lambda spec, owner, release:
                                  events.append(("release" if release else "acquire", owner))))
        verify = self.enterContext(patch.object(profiles, "verify_session",
                                   side_effect=lambda *args: events.append(("login", events[-1][1]))))
        def execute(cmd, selected=server):
            profiles.execute(cmd, server(), selected, run, "pins")
        execute("host-plan")
        for value in ("yes", "", "host-apply/pi/a", "host-apply/app/b"):
            os.environ["WG_CONFIRM"] = value
            with self.assertRaises(ValueError):
                execute("host-apply")
        os.environ["WG_CONFIRM"] = "host-apply/app/a"
        for changed in (server("pi"), server(server_deploy_user="different")):
            with self.assertRaisesRegex(ValueError, "changed"):
                execute("host-apply", lambda: changed)
        with patch.object(profiles, "public_key", side_effect=["old", "new"]), self.assertRaisesRegex(ValueError, "changed"):
            execute("host-apply")
        verify.assert_not_called()
        locks.assert_not_called()
        execute("host-apply")
        self.assertTrue(calls[0] == calls[-1] == calls[-2])
        verify.assert_called_once()
        self.assertEqual([x[0] for x in events], ["acquire", "login", "release"])
        self.assertEqual(len(set(x[1] for x in events)), 1)
        verify.side_effect = ValueError("unverified")
        with self.assertRaisesRegex(ValueError, "unverified"):
            execute("host-apply")

        self.assertEqual([x[0] for x in events[-2:]], ["acquire", "release"])
        calls.clear()
        selections = iter([server(), server(server_deploy_user="renamed")])
        with self.assertRaisesRegex(ValueError, "changed"):
            execute("host-apply", lambda: next(selections))
        self.assertEqual(len(calls), 1)
        self.assertEqual([x[0] for x in events[-2:]], ["acquire", "release"])

    def test_controller_and_filter_both_reject_connection_overrides(self):
        with patch.object(profiles, "public_key", return_value="SHA256:test"):
            for key in ("ansible_ssh_common_args", "ansible_ssh_extra_args", "ansible_connection",
                        "ansible_python_interpreter", "ansible_become_exe", "ansible_ssh_executable",
                        "ansible_password", "ansible_ssh_private_key_file"):
                with self.subTest(key=key):
                    target = server(**{key: "SENTINEL"})
                    with self.assertRaisesRegex(ValueError, "direct SSH"):
                        profiles.review(target)
                    with self.assertRaisesRegex(ValueError, "direct SSH"):
                        profile_filter.reviewed(target[0], target[3])

    def test_private_execution_inventory_round_trips_only_reviewed_fields(self):
        with patch.object(profiles, "public_key", return_value="SHA256:test"):
            for target in (server(token="SENTINEL"),
                           server("pi", server_pi_backup_storage="mount", server_pi_backup_mount="/mnt/archive",
                                  server_adopt_deploy_user=True, server_deploy_user="worker", token="SENTINEL")):
                spec = profiles.review(target)
                with tempfile.TemporaryDirectory() as work:
                    path = profiles.stage_inventory(Path(work), spec)
                    target[3]["ansible_ssh_common_args"] = "SENTINEL"
                    self.assertNotIn("SENTINEL", Path(path).read_text())
                    hosts = inventory_servers(path, lambda *args, **kw: subprocess.run(args, check=True, **kw))
                    self.assertEqual(len(hosts), 1)
                    self.assertEqual(profiles.review(hosts[0]), spec)
                    values = dict(hosts[0][3], ansible_facts={}, ansible_check_mode=True, ansible_limit=spec["alias"])
                    self.assertEqual(profile_filter.reviewed(spec["alias"], values), spec)

    def test_login_is_new_and_fails_closed(self):
        with patch.object(subprocess, "run", return_value=Mock(returncode=0, stdout='{"runtime":"passed"}')) as run:
            with self.assertRaises(ValueError):
                profiles.verify_session(profiles.resolve(server()), "/pins", {"uid": 1001}, False)
            args = run.call_args.args[0]
            self.assertEqual(args[args.index("-l")+1], "deploy")
            for arg in ("IdentitiesOnly=yes", "ControlMaster=no", "ForwardAgent=no", str(profiles.KEY), "2222"):
                self.assertIn(arg, args)
            self.assertNotIn("sudo", args)

    def test_account_file_preservation_and_idempotence(self):
        folder = self.temp / ".ssh"
        folder.mkdir(mode=0o700)
        auth = folder / "authorized_keys"
        previous = b'command="forced",restrict ssh-ed25519 different'
        key = b"ssh-ed25519 selected"
        auth.write_bytes(previous)
        auth.chmod(0o640)
        def enroll():
            return account.authorize(self.temp, os.getuid(), key, True)
        initial = auth.stat()
        with patch.object(os, "write", side_effect=InterruptedError), self.assertRaises(InterruptedError):
            enroll()
        self.assertEqual(auth.read_bytes(), previous)
        self.assertFalse(enroll())
        saved = auth.stat()
        self.assertEqual(initial.st_ino, saved.st_ino)
        self.assertTrue(enroll())
        self.assertEqual(saved.st_ino, auth.stat().st_ino)
        self.assertEqual(auth.read_bytes(), previous + b"\n" + key + b"\n")
        self.assertEqual(saved.st_mode & 0o777, 0o640)
        auth.write_bytes(b"restrict " + key)
        with self.assertRaises(ValueError):
            enroll()
        auth.unlink()
        auth.symlink_to("/dev/null")
        with self.assertRaises(OSError):
            enroll()
        folder.chmod(0o777)
        with self.assertRaises(ValueError):
            enroll()

    def test_append_race_and_abrupt_stop(self):
        folder = self.temp / ".ssh"
        folder.mkdir(mode=0o700)
        auth = folder / "authorized_keys"
        key = b"ssh-ed25519 selected"
        auth.write_bytes(b"existing\n")
        auth.chmod(0o600)
        forced = b'command="preserve",restrict ssh-ed25519 other\n'
        write = os.write
        def interleave(fd, data):
            with auth.open("ab") as other:
                other.write(forced)
            return write(fd, data)
        with patch.object(os, "write", side_effect=interleave):
            account.authorize(self.temp, os.getuid(), key, True)
        self.assertEqual(auth.read_bytes(), b"existing\n" + forced + key + b"\n")
        with auth.open() as locked:
            fcntl.flock(locked, fcntl.LOCK_EX)
            with self.assertRaises(BlockingIOError):
                account.authorize(self.temp, os.getuid(), key, True)
        auth.unlink()
        child = os.fork()
        if child == 0:
            with patch.object(os, "write", side_effect=lambda *args: os._exit(77)):
                account.authorize(self.temp, os.getuid(), key, True)
            os._exit(1)
        self.assertEqual(os.waitstatus_to_exitcode(os.waitpid(child, 0)[1]), 77)
        self.assertFalse(account.authorize(self.temp, os.getuid(), key, True))
        self.assertEqual(auth.read_bytes(), key + b"\n")

    def enrollment_fixture(self):
        key = b"ssh-ed25519 Zm9v"
        digest = base64.b64encode(hashlib.sha256(b"foo").digest()).decode().rstrip("=")
        spec = dict(profiles.resolve(server()), fingerprint="SHA256:" + digest)
        user = Mock(pw_uid=1002, pw_gecos="")
        user.pw_name = "deploy"
        self.enterContext(patch.object(account.pwd, "getpwnam", side_effect=lambda n: user if n == "deploy" else Mock(pw_name="admin")))
        state = self.temp / "server-host.deploy.enrollment"
        self.enterContext(patch.object(account, "Path", side_effect=lambda path:
                         self.temp if path == "/var/lib" else Mock(lstat=lambda: Mock(st_mode=0o40755, st_uid=0))))
        self.enterContext(patch.object(account, "safe_entry"))
        self.enterContext(patch.object(account, "validate_user"))
        self.enterContext(patch.object(account, "mappings", return_value={}))
        auth = self.enterContext(patch.object(account, "as_account", return_value=False))
        return spec, key, digest, user, state, auth

    def test_adoption_and_interrupted_creation(self):
        spec, key, digest, user, state, auth = self.enrollment_fixture()
        with self.assertRaisesRegex(ValueError, "adopt"):
            account.account(spec, key, True)
        self.assertTrue(account.account(dict(spec, adopt=True), key, True)["changed"])
        self.assertEqual(state.read_text(), "complete 1002")
        with self.assertRaisesRegex(ValueError, "revocation"):
            account.account(dict(spec, adopt=True), key, True)
        state.write_text("creating " + digest + " nonce")
        user.pw_gecos = "Server deploy nonce"
        with self.assertRaisesRegex(ValueError, "Account changed"):
            account.account(spec, key, True, {"uid": 1003})
        self.assertTrue(account.account(spec, key, True)["changed"])
        with self.assertRaisesRegex(ValueError, "revocation"):
            account.account(spec, key, True)
        auth.return_value = True
        self.assertFalse(account.account(spec, key, True)["changed"])

    def test_interruption_during_authorization_never_reinstalls_a_key(self):
        spec, key, digest, user, state, auth = self.enrollment_fixture()
        save = account.save_state
        def interrupt(path, value):
            if value.startswith("complete "):
                raise InterruptedError
            save(path, value)

        for adopt in (False, True):
            with self.subTest(adopt=adopt):
                if adopt:
                    state.unlink()
                    user.pw_gecos = ""
                else:
                    state.write_text("creating " + digest + " nonce")
                    user.pw_gecos = "Server deploy nonce"
                keys = set()
                def authorize(user, selected, install=False):
                    if install:
                        self.assertEqual(state.read_text(), "authorizing 1002 " + digest)
                        keys.add(selected)
                    return selected in keys
                auth.side_effect = authorize
                with patch.object(account, "save_state", side_effect=interrupt), self.assertRaises(InterruptedError):
                    account.account(dict(spec, adopt=adopt), key, True)
                keys.remove(key)
                for apply in (False, True):
                    with self.assertRaisesRegex(ValueError, "revocation"):
                        account.account(dict(spec, adopt=True), key, apply)
                    self.assertFalse(keys)
                # If the administrator confirms the key separately, only the
                # receipt needs finishing. No second append is permitted.
                keys.add(key)
                auth.reset_mock()
                self.assertTrue(account.account(spec, key, True)["changed"])
                auth.assert_called_once_with(user, key)
                self.assertEqual(state.read_text(), "complete 1002")

    def test_legacy_pending_receipt_is_ambiguous(self):
        spec, key, digest, user, state, auth = self.enrollment_fixture()
        state.write_text("pending " + digest + " nonce")
        user.pw_gecos = "Server deploy nonce"
        with self.assertRaisesRegex(ValueError, "revocation"):
            account.account(dict(spec, adopt=True), key, True)
        auth.assert_called_once_with(user, key)
        auth.return_value = True
        account.account(spec, key, True)
        self.assertEqual(state.read_text(), "complete 1002")

    def test_lease_concurrency_and_orphan_expiry(self):
        path = self.temp / "lock"
        lease(path, "first", False, 0)
        lease(path, "first", False, 1, verify=True)
        for owner, now in (("other", 1), ("first", 3601)):
            with self.assertRaisesRegex(ValueError, "lease"):
                lease(path, owner, False, now, verify=True)
        lease(path, "other", True, 1)
        with self.assertRaisesRegex(ValueError, "Another"):
            lease(path, "second", False, 2)
        lease(path, "second", False, 3601)
        lease(path, "first", True, 3602)
        with self.assertRaises(ValueError):
            lease(path, "third", False, 3603)
        lease(path, "second", True, 3604)
        lease(path, "third", False, 3605)

    def test_ranges_and_live_map(self):
        for entries in ([], [("a", 100000, 65535)], [("a", 100000, 65536), ("b", 165535, 100000)]):
            with self.assertRaises(ValueError):
                account.validate_ranges(entries, {"a"})
        valid = account.validate_ranges([("a", 100000, 65536)], {"a"})
        session.check_map("0 1000 1\n1 100000 65536", 1000, valid)
        for text in ("0 1000 1", "0 1000 1\n1 200000 65536"):
            with self.assertRaises(ValueError):
                session.check_map(text, 1000, valid)

    def test_platform_gateway_and_policy(self):
        admission.platform_check("pi", "debian", "13", "aarch64", "arm64", "64", "Raspberry Pi")
        for arch, bits in (("armhf", "32"), ("arm64", "32"), ("amd64", "64")):
            with self.assertRaises(ValueError):
                admission.platform_check("pi", "debian", "13", "aarch64", arch, bits, "Raspberry Pi")
        for conflict in admission.GATEWAY:
            target = self.temp / conflict
            target.parent.mkdir(parents=True, exist_ok=True)
            target.touch()
            with self.assertRaisesRegex(ValueError, "Gateway"):
                admission.inspect(self.temp, {}, False)
            target.unlink()
        self.assertEqual(admission.update_policy(self.temp, ""), "fresh")
        dump = 'APT::Periodic::Unattended-Upgrade "0";'
        self.assertEqual(admission.update_policy(self.temp, dump), "disabled")
        with self.assertRaises(ValueError):
            admission.update_policy(self.temp, dump + "\n" + dump.replace("0", "1"))

    def test_partial_gateway_policy_blocks_before_package_discovery(self):
        for path, content in (
                ("ufw/before.rules", "# BEGIN ANSIBLE WIREGUARD PRIVATE SERVICES"),
                ("ufw/before6.rules", "# END ANSIBLE WIREGUARD PRIVATE SERVICES"),
                ("ufw/before.rules", "-A ufw-before-input -j wg-private-services"),
                ("ufw/user.rules", "-A ufw-user-input -i wg0 -j ACCEPT"),
                ("ufw/user6.rules", "-A ufw6-user-input -i wg0 -j ACCEPT"),
                ("apparmor.d/local/wg-quick", "# BEGIN WIREGUARD MANAGER FIREWALL"),
                ("apparmor.d/local/usr.bin.wg-quick", "# END WIREGUARD MANAGER FIREWALL")):
            with self.subTest(path=path, marker=content):
                file = self.temp / "etc" / path
                file.parent.mkdir(parents=True, exist_ok=True)
                file.write_text(content + "\n")
                with patch.object(admission, "output") as command:
                    for verify in (True, False):
                        with self.assertRaisesRegex(ValueError, "Gateway"):
                            admission.inspect(self.temp, {}, verify)
                    command.assert_not_called()
                self.assertEqual(file.read_text(), content + "\n")
                file.unlink()
        rules = self.temp / "etc/ufw/user.rules"
        rules.write_text("-A ufw-user-input -i wg01 -j ACCEPT\n-A ufw-user-input -i eth0 -j ACCEPT\n")
        self.assertFalse(admission.gateway_policy(self.temp))

    def test_apt_interruption_and_reviewed_transaction(self):
        directory = self.temp / "etc/apt/apt.conf.d"
        directory.mkdir(parents=True)
        marker = self.temp / "var/lib/server-host-updates.pending"
        marker.parent.mkdir(parents=True)
        marker.write_text("daily-v1\n")
        self.assertEqual(admission.update_policy(self.temp, ""), "resume")
        origins = directory / "50unattended-upgrades"
        origins.write_text("// Managed by Server.\n")
        self.assertEqual(admission.update_policy(self.temp, ""), "resume")
        schedule = directory / "20auto-upgrades"
        enabled = 'APT::Periodic::Unattended-Upgrade "1";'
        schedule.write_text(enabled)
        self.assertEqual(admission.update_policy(self.temp, enabled), "resume")
        self.assertEqual(admission.update_policy(self.temp, enabled, True), "enabled")
        disabled = enabled.replace("1", "0")
        schedule.write_text(disabled)
        with self.assertRaisesRegex(ValueError, "Administrator schedule"):
            admission.update_policy(self.temp, disabled)
        marker.unlink()
        self.assertEqual(admission.update_policy(self.temp, disabled), "disabled")
        packages = ["podman", "unattended-upgrades"]
        transaction = ("Inst podman (5.4.2+ds1-1 Debian [amd64])\n"
                       "Inst libfoo [1.0] (2:1.1-1 Debian [amd64])\n"
                       "Inst unattended-upgrades (2 Debian [all])")
        with patch.object(admission, "output", side_effect=["Candidate: 5.4.2+ds1-1\nCandidate: 2", transaction]) as apt:
            args, actions = admission.package_plan(packages)
            options = ["--no-remove", "--no-install-recommends", "install"]
            self.assertEqual(args[2:], [*options, "podman=5.4.2+ds1-1", "unattended-upgrades=2"])
            self.assertEqual(apt.call_args.args[-5:], (*options, *packages))
            self.assertEqual(actions, transaction.splitlines())
            self.assertEqual(admission.transaction_versions(actions)["libfoo"], "2:1.1-1")

    def test_package_version_floors_and_preinstall_archive_check(self):
        admission.check_versions("app", {"podman": "5.10.0+ds1-1", "systemd": "257.1-1"})
        admission.check_versions("pi", {"podman": "5.4.1"})
        for name, old in (("podman", "2:5.4.1+ds-5"), ("podman", "5.4.2~rc1-1"), ("systemd", "256.99-1")):
            with self.assertRaisesRegex(ValueError, name):
                admission.check_versions("app", {name: old})
        with patch.object(admission, "output", side_effect=["Candidate: 1", "Inst another (1)"]), \
                self.assertRaisesRegex(ValueError, "transaction"):
            admission.package_plan(["required"])
        simulation = "Inst required (1)\nInst dependency (2)"
        with patch.object(admission, "output", side_effect=["Candidate: 1", simulation]):
            args, _ = admission.package_plan(["required"])
        hook = shlex.split(args[1].removeprefix("DPkg::Pre-Install-Pkgs::="))
        self.assertEqual(hook[0], "/usr/bin/python3")
        # The controller has /usr/local Python. The native test runs the
        # original command with Debian's /usr/bin/python3 through APT.
        hook[0] = sys.executable
        control = self.temp / "package/DEBIAN/control"
        control.parent.mkdir(parents=True)
        # dpkg-deb requires a traversable control directory even with umask 077.
        control.parent.chmod(0o755)
        for name, version in (("required", 1), ("dependency", 2), ("dependency", 3)):
            control.write_text(f"Package: {name}\nVersion: {version}\nArchitecture: all\n"
                               "Maintainer: Test <test@example.invalid>\nDescription: fixture\n")
            built = subprocess.run(["dpkg-deb", "--build", "--root-owner-group", control.parents[1],
                                    self.temp / f"{version}.deb"], capture_output=True, text=True)
            self.assertEqual(built.returncode, 0, built.stderr)
        for ids in ((1, 2), (2, 1), (1,), (1, 3), (1, 2, 3)):
            files = "".join(str(self.temp / f"{i}.deb") + "\n" for i in ids)
            result = subprocess.run(hook, input=files, text=True, capture_output=True)
            self.assertEqual(result.returncode == 0, sorted(ids) == [1, 2], result.stderr)

    def test_apt_unit_conflicts_stop_fresh_resume_and_enabled_policy(self):
        for unit in ("apt-daily.timer", "apt-daily-upgrade.timer", "unattended-upgrades.service"):
            for mode in ("masked", "disabled", "enabled-runtime", "failed", "custom"):
                if mode == "custom" and unit.endswith(".service"):
                    continue
                def show(*args):
                    props = dict(LoadState="loaded", UnitFileState="enabled", ActiveState="active")
                    if args[2] == unit:
                        if mode == "failed":
                            props.update(ActiveState="failed")
                        elif mode == "custom":
                            props.update(DropInPaths="/etc/systemd/system/" + unit + ".d/local.conf")
                        else:
                            props.update(UnitFileState=mode)
                    return "\n".join(f"{key}={value}" for key, value in props.items())
                with patch.object(admission, "output", side_effect=show):
                    for policy in ("fresh", "resume", "enabled"):
                        if policy == "enabled" and mode == "custom":
                            continue
                        with self.subTest(unit=unit, mode=mode, policy=policy), self.assertRaisesRegex(ValueError, unit):
                            admission.update_units(policy)
                    if mode == "failed":
                        with self.assertRaisesRegex(ValueError, unit):
                            admission.update_units("disabled")
                    else:
                        self.assertIn(unit, admission.update_units("disabled"))

    def test_missing_updater_and_static_timer_services(self):
        def show(*args):
            unit = args[2]
            if unit == "unattended-upgrades.service":
                return "LoadState=not-found\nActiveState=inactive"
            if unit.endswith(".timer"):
                return "LoadState=loaded\nUnitFileState=enabled\nActiveState=active"
            if unit == masked:
                return "LoadState=masked\nUnitFileState=masked\nActiveState=inactive"
            return "LoadState=loaded\nUnitFileState=static\nActiveState=inactive"
        with patch.object(admission, "output", side_effect=show):
            masked = None
            states = admission.update_units("fresh", installing_service=True)
            self.assertIn("not-found", states["unattended-upgrades.service"])
            with self.assertRaisesRegex(ValueError, "unattended-upgrades.service"):
                admission.update_units("enabled")
            for masked in ("apt-daily.service", "apt-daily-upgrade.service"):
                with self.assertRaisesRegex(ValueError, masked):
                    admission.update_units("fresh", installing_service=True)

    def test_update_origins_check_rendered_file_and_effective_policy(self):
        origins = self.temp / "etc/apt/apt.conf.d/50unattended-upgrades"
        origins.parent.mkdir(parents=True)
        rule = "origin=Debian,label=Debian-Security"
        expected = f'// Managed by Server.\nUnattended-Upgrade::Origins-Pattern {{\n    "{rule}";\n}};\n'
        dump = f'Unattended-Upgrade::Origins-Pattern:: "{rule}";'
        origins.write_text(expected)
        with patch.object(admission, "output", return_value="matched") as updater:
            for policy in ("resume", "enabled"):
                self.assertIn("managed", admission.check_origins(self.temp, dump, policy, expected))
                for changed in ("", dump + '\nUnattended-Upgrade::Allowed-Origins:: "Other:stable";',
                                dump.replace("Debian", "Other")):
                    with self.assertRaisesRegex(ValueError, "overridden"):
                        admission.check_origins(self.temp, changed, policy, expected)
            origins.write_text("// Managed by Server.\n")
            with self.assertRaisesRegex(ValueError, "overridden"):
                admission.check_origins(self.temp, dump, "resume", expected)
            origins.write_text("// Custom policy\n")
            self.assertIn("administrator", admission.check_origins(self.temp, dump, "enabled", expected))
            updater.return_value = "unmatched"
            with self.assertRaisesRegex(ValueError, "security origins"):
                admission.check_origins(self.temp, dump, "enabled", expected)
            with self.assertRaisesRegex(ValueError, "effective origins"):
                admission.check_origins(self.temp, "", "enabled", expected)
            self.assertEqual(admission.check_origins(self.temp, "", "disabled", expected), "schedule disabled")

    def test_application_reports_podman_controllers_independently(self):
        def tool(*args):
            if args[0] == "systemctl":
                self.assertEqual(args[1:], ("--version",))
                return "systemd 257"
            if args[:2] == ("podman", "--version"):
                return "podman version 5.4.2"
            if args[0] == "podman":
                self.assertEqual(args[1:], ("--remote=false", "info", "--format", "{{json .Host.CgroupControllers}}"))
                return json.dumps(controllers)
            return ""
        with patch.object(session, "run", side_effect=tool), patch.object(Path, "read_text", return_value="1024"):
            for controllers in (["cpu"], ["memory"], [], ["cpu", "memory"]):
                result = session.application()
                for name in ("cpu", "memory"):
                    self.assertIn(name + ("=available" if name in controllers else "=unavailable"), result)
            for controllers in (None, "cpu memory", [1]):
                with self.assertRaisesRegex(ValueError, "controllers"):
                    session.application()

    def test_storage_and_capability_failures(self):
        spec = profiles.resolve(server("pi"))
        fs = dict(source="/dev/mmcblk0p2", target="/", fstype="ext4", options="rw")
        with patch.object(session, "run", return_value=json.dumps({"filesystems": [fs]})):
            self.assertIn("inodes=", session.storage(spec, self.temp))
            with self.assertRaisesRegex(ValueError, "external"):
                session.storage(dict(spec, storage="mount", mount=str(self.temp)), self.temp)
            with patch.object(os, "statvfs", return_value=Mock(f_bavail=0, f_frsize=1, f_favail=20)), self.assertRaises(ValueError):
                session.storage(spec, self.temp)
        with patch.object(shutil, "which", return_value="/tool"), patch.object(session, "identity", return_value=self.temp), \
             patch.object(session, "runtime", return_value="ok"), \
             patch.object(session, "monitor", return_value="ok"), patch.object(session, "storage", side_effect=ValueError("disk")):
            report = session.probe(spec)
            self.assertIn("passed", report["monitoring prerequisites"])
            self.assertIn("failed", report["backup storage"])
        with patch.object(session, "run", return_value="0"), self.assertRaisesRegex(ValueError, "SQLite"):
            session.source()
        self.assertLess(session.version("podman 5.4.1"), (5, 4, 2))
        self.assertGreater(session.version("podman 5.10.1"), (5, 4, 2))

    def test_source_failure_keeps_application_report(self):
        spec = profiles.resolve(server())
        with patch.object(session, "identity", return_value=self.temp), patch.object(session, "runtime", return_value="ok"), \
             patch.object(session, "application", return_value="ok"), patch.object(session, "source") as source, \
             patch.object(shutil, "which", side_effect=lambda name: None if name == "sqlite3" else "/tool"):
            for missing in ([], ["sqlite3"]):
                report = session.probe(dict(spec, missing=missing))
                self.assertIn("passed", report["runtime"])
                self.assertIn("passed", report["application deployment"])
                self.assertIn("failed", report["backup source"])
            source.assert_not_called()

    def test_custom_store_matches_apply_and_observational_check(self):
        config = self.temp / ".config/containers/storage.conf"
        config.parent.mkdir(parents=True)
        graph = self.temp / "custom"
        graph.mkdir()
        (graph / "db.sql").touch()
        config.write_text('[storage]\ngraphroot = "$HOME/custom"\n')
        info = {"host": {"security": {"rootless": True}, "cgroupVersion": "v2", "networkBackend": "netavark"},
                "store": {"graphRoot": str(graph)}}
        def tool(*args):
            if "info" in args:
                return json.dumps(info)
            if args[0] == "podman":
                current = os.getuid() if args[-1].endswith("uid_map") else os.getgid()
                return f"0 {current} 1\n1 100000 65536"
            return ""
        spec = dict(profiles.resolve(server()), ranges={"uid": [[100000, 65536]], "gid": [[100000, 65536]]})
        with patch.dict(os.environ, {"HOME": str(self.temp)}, clear=True), patch.object(session, "quadlet"), \
             patch.object(shutil, "which", return_value="/tool"), patch.object(session, "run", side_effect=tool) as run:
            for initialize in (True, False):
                self.assertIn("rootless", session.runtime(dict(spec, initialize=initialize), self.temp))
            config.write_text('[storage]\ngraphroot = "$HOME/new"\n')
            run.reset_mock()
            with self.assertRaisesRegex(ValueError, "store unverified"):
                session.runtime(dict(spec, initialize=False), self.temp)
            self.assertFalse(any(c.args[0] == "podman" for c in run.call_args_list))
            config.write_text("[storage]\n")
            os.environ["XDG_DATA_HOME"] = str(self.temp / "data")
            self.assertEqual(session.graph_root(self.temp), self.temp / "data/containers/storage")

    def test_guard_blocks_wrong_targets_even_in_check_mode(self):
        inventory = self.temp / "hosts.ini"
        inventory.write_text("[servers]\napp ansible_connection=local ansible_become=false server_profile=app\n"
                             "pi ansible_connection=local ansible_become=false server_profile=pi\n")
        for playbook in ("server_prepare.yml", "server_host_check.yml", "server_hardening.yml",
                         "server_firewall_setup.yml", "wireguard_server_setup.yml"):
            proc = subprocess.run(["ansible-playbook", "-i", inventory, "--check", playbook],
                                  cwd=ROOT, text=True, capture_output=True, timeout=30,
                                  env=dict(os.environ, ANSIBLE_GATHERING="explicit"))
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("one direct app" if "host_check" in playbook or "prepare" in playbook
                          else "Select a VPN gateway", proc.stdout, proc.stdout + proc.stderr)
            self.assertNotIn("changed: [", proc.stdout)

    def test_account_identity_and_sudo_membership(self):
        admin = Mock(pw_uid=1000)
        user = Mock(pw_uid=1001, pw_name="deployer", pw_dir="/home/deployer", pw_shell="/bin/bash")
        self.enterContext(patch.object(account.pwd, "getpwuid", return_value=user))
        self.enterContext(patch.object(Path, "read_text", return_value="deployer:x:1001:1001::/home/deployer:/bin/bash"))
        for uid in (0, 900, 1000):
            user.pw_uid = uid
            with self.assertRaises(ValueError):
                account.validate_user(user, admin)
        user.pw_uid = 1001
        with patch.object(os, "getgrouplist", return_value=[27]), \
             patch.object(account.grp, "getgrgid", return_value=Mock(gr_name="sudo")), \
             self.assertRaisesRegex(ValueError, "privileged"):
            account.validate_user(user, admin)
        user.pw_dir = "/root"
        with self.assertRaises(ValueError):
            account.validate_user(user, admin)

    def test_observational_probe_and_bounded_failures(self):
        with patch.object(session, "run") as run, patch.object(shutil, "which", return_value="/tool"), \
             patch.object(session, "quadlet"), patch.object(Path, "is_file", side_effect=[True, False, False, False]):
            with self.assertRaisesRegex(ValueError, "store unverified"):
                session.runtime(dict(profiles.resolve(server()), initialize=False), self.temp)
            self.assertFalse(any(c.args[0] == "podman" for c in run.call_args_list))
        with patch.object(os, "access", return_value=False), self.assertRaisesRegex(ValueError, "Quadlet"):
            session.quadlet()
        with patch.object(session, "run", side_effect=["", ValueError("sandbox blocked")]), self.assertRaises(ValueError):
            session.monitor()
        with patch.object(session, "run", side_effect=["podman 5.4.1", "systemd 257"]), self.assertRaises(ValueError):
            session.application()
        with patch.object(session, "run", side_effect=["podman 5.4.2", "systemd 256"]), self.assertRaises(ValueError):
            session.application()
        with patch.object(session, "identity", side_effect=ValueError("delegate")), patch.object(session, "runtime") as runtime:
            self.assertIn("failed", session.probe(profiles.resolve(server()))["runtime"])
            runtime.assert_not_called()

    def test_new_inventory_preserves_operator_input_and_rejects_rewrite(self):
        path = self.temp / "hosts.ini"
        path.touch()
        with patch("builtins.input", side_effect=["app1", "app", "app.example", "2222", "admin", "release"]):
            profiles.initialize(path)
        content = path.read_text()
        self.assertIn("app1 ansible_host=app.example ansible_user=admin ansible_port=2222", content)
        self.assertIn("server_profile=app server_deploy_user=release", content)
        with self.assertRaises(ValueError):
            profiles.initialize(path)
        self.assertEqual(path.read_text(), content)
