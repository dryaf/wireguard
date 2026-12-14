"""Render the locked role's real template and exercise the patched client."""

from contextlib import ExitStack
import hashlib
import io
from pathlib import Path
import shlex
import shutil
import socket
import subprocess
import tempfile
import time

import yaml


def check_restore_disconnect(root, directory, args, archive):
    """Lose a real SSH connection after publication, then resume without retransmission."""
    import server_restore
    import server_state

    target = directory / "replacement"
    for subdir in ("etc", "run", "var/lib"):
        path = target / subdir
        path.mkdir(parents=True)
        shutil.chown(path, user="wg-ssh-test")
    # Run the same session code as the gateway helper, confined to a disposable
    # directory owned by the unprivileged SSH account. No sudo or live services.
    helper = """
import os, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from server_state import recovery_session
os.umask(0o077)
recovery_session(sys.stdin.buffer, sys.stdout, sys.argv[3], int(sys.argv[4]), Path(sys.argv[2]))
"""
    command = ["ssh", *args, "-T", "127.0.0.1", shlex.join([
        "/usr/bin/python3", "-I", "-c", helper, str(root / "files"), str(target),
        hashlib.sha256(archive).hexdigest(), str(len(archive)),
    ])]
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as proc:
        try:
            assert proc.stdout.readline() == b"choose\n"
            proc.stdin.write(b"firewall\nok\n" + archive)
            proc.stdin.flush()
            assert proc.stdout.readline() == b"firewall\n"
            assert proc.stdout.readline() == b"upload\n"
            assert proc.stdout.readline() == b"setup\n"
        finally:
            proc.kill()
    for _ in range(100):
        try:
            with ExitStack() as stack:
                server_state.lock(stack, target / server_state.SESSION_LOCK)
            break
        except BlockingIOError:
            time.sleep(.05)
    else:
        raise AssertionError("Gateway lock still held after SSH disconnect")
    installed = target / "etc/wireguard/phone.conf"
    before = installed.stat().st_ino, installed.read_bytes()
    actions = []
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as proc:
        server_restore.run_steps(proc, io.BytesIO(), actions.append)
    assert proc.returncode == 0 and actions == ["setup", "renewal", "verify"]
    assert before == (installed.stat().st_ino, installed.read_bytes())
    assert not (target / server_state.JOURNAL).exists()
    print("PASS: killed SSH restore resumes with the original mobile profile in place")


def run_tests(root, verified_archive):
    def run(*args, **kwargs):
        return subprocess.run(args, check=True, capture_output=True, text=True, **kwargs).stdout

    role = Path("/opt/collections/ansible_collections/devsec/hardening/roles/ssh_hardening")
    hardening = yaml.safe_load((root / "server_hardening.yml").read_text())[0]
    adapter = next(item for item in hardening["tasks"]
                   if item.get("ansible.builtin.import_role", {}).get("name") == "host_access")
    access = yaml.safe_load((root / "roles/host_access/tasks/main.yml").read_text())
    ssh_role = next(item for item in access
                    if item.get("ansible.builtin.import_role", {}).get("name") == "devsec.hardening.ssh_hardening")
    settings = dict(ssh_role["vars"], **adapter["vars"], ssh_port=22222)
    Path("/run/sshd").mkdir(exist_ok=True)
    # The real role creates its empty revocation list before reloading sshd.
    Path("/etc/ssh/revoked_keys").touch(mode=0o644)
    # basic.target deliberately omits the normal boot service that clears
    # /run/nologin. Start it before testing an actual non-root login through PAM.
    run("systemctl", "start", "systemd-user-sessions.service")
    version = subprocess.run(["ssh", "-V"], check=True, capture_output=True, text=True).stderr
    assert version.startswith("OpenSSH_10.6p1,"), version
    # StrictModes checks every ancestor of AuthorizedKeysFile; /tmp is writable
    # by other accounts, so use the disposable fixture's root-owned /etc.
    with tempfile.TemporaryDirectory(prefix="ssh-fixture-", dir="/etc") as temporary:
        directory = Path(temporary)
        directory.chmod(0o755)
        variables = dict(settings, ansible_port=22222, ansible_facts={"os_family": "Debian"},
                         ansible_managed="Integration test", ansible_role_name="devsec.hardening.ssh_hardening",
                         sshd_version="10.0", ssh_pam_support=True, ssh_kerberos_support=False,
                         ssh_listen_to=["127.0.0.1"])
        defaults = yaml.safe_load((role / "defaults/main.yml").read_text())
        play = [{"hosts": "localhost", "gather_facts": False, "vars": dict(defaults, **variables), "tasks": [
            {"ansible.builtin.template": {"src": str(role / "templates/opensshd.conf.j2"),
                                          "dest": str(directory / "sshd-{{ item }}")},
             "loop": ["root", "wg-ssh-test"], "vars": {"ansible_user": "{{ item }}"}},
        ]}]
        playbook = directory / "fixture.yml"
        playbook.write_text(yaml.safe_dump(play))
        run("ansible-playbook", "-i", "localhost,", "-c", "local", str(playbook), cwd=str(root))
        for user, root_login in (("root", "without-password"), ("wg-ssh-test", "no")):
            effective = run("/usr/sbin/sshd", "-T", "-f", str(directory / f"sshd-{user}"),
                            "-C", f"user={user},host=localhost,addr=127.0.0.1")
            options = dict(line.split(" ", 1) for line in effective.splitlines())
            expected = {"passwordauthentication": "no", "authenticationmethods": "publickey",
                        "permitrootlogin": root_login, "hostkey": "/etc/ssh/ssh_host_rsa_key", "hostkeyalgorithms": "rsa-sha2-512,rsa-sha2-256",
                        "allowusers": user, "maxauthtries": "3",
                        "clientalivecountmax": "5", "compression": "no", "allowagentforwarding": "no"}
            for key, value in expected.items():
                assert options[key] == value, (user, key, options[key], value)
        print("PASS: real sshd configuration enforces key-only login and the configured hardening values")

        # The account has no usable password. It and every key exist only in the
        # isolated fixture, which has no external network or host mounts.
        run("useradd", "--create-home", "--shell", "/bin/sh", "--password", "invalid-fixture-hash", "wg-ssh-test")
        for name in ("host", "client"):
            run("ssh-keygen", "-q", "-t", "rsa", "-N", "", "-f", str(directory / name))
        (directory / "authorized_keys").write_text((directory / "client.pub").read_text())
        (directory / "authorized_keys").chmod(0o644)
        (directory / "client.pub").chmod(0o644)
        (directory / "known_hosts").write_text("[127.0.0.1]:22222 " + (directory / "host.pub").read_text())
        server = subprocess.Popen(["/usr/sbin/sshd", "-D", "-e", "-f", str(directory / "sshd-wg-ssh-test"),
                                   "-h", str(directory / "host"),
                                   "-o", f"AuthorizedKeysFile={directory / 'authorized_keys'}"],
                                  stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
        try:
            for attempt in range(50):
                try:
                    with socket.create_connection(("127.0.0.1", 22222), timeout=0.1):
                        break
                except OSError:
                    if server.poll() is not None:
                        raise AssertionError(server.stderr.read())
                    time.sleep(0.1)
            args = ("-F", "/dev/null", "-o", "BatchMode=yes", "-o", "Compression=no", "-o", "ForwardAgent=no",
                    "-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={directory / 'known_hosts'}",
                    "-o", "Port=22222", "-o", "User=wg-ssh-test", "-i", str(directory / "client"))
            assert run("ssh", *args, "127.0.0.1", "printf ssh-ok").strip() == "ssh-ok"
            check_restore_disconnect(root, directory, args, verified_archive)
            batch = directory / "batch"
            batch.write_text(f"get {directory}/client.pub {directory}/downloaded.pub\n")
            run("sftp", *args, "-b", str(batch), "127.0.0.1")
            assert (directory / "downloaded.pub").read_bytes() == (directory / "client.pub").read_bytes()
            (directory / "known_hosts").write_text("[127.0.0.1]:22222 " + (directory / "client.pub").read_text())
            rejected = subprocess.run(["ssh", *args, "127.0.0.1", "true"], capture_output=True, text=True)
            assert rejected.returncode != 0 and "HOST IDENTIFICATION HAS CHANGED" in rejected.stderr
        except Exception:
            server.terminate()
            server.wait(timeout=10)
            print(server.stderr.read())
            raise
        finally:
            if server.poll() is None:
                server.terminate()
                server.wait(timeout=10)
            server.stderr.close()
        print("PASS: OpenSSH client executes commands, transfers with SFTP and rejects an incorrect host key")
        (directory / "known_hosts").write_text("[127.0.0.1]:22222 " + (directory / "host.pub").read_text())
        from test_native_ssh_socket import run_tests as socket_checks
        socket_checks(root, directory, args, ssh_role)
