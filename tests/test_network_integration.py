"""Explicit integration entry point; requires a disposable systemd container."""

from contextlib import contextmanager
import io
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import zipfile

from jinja2 import Environment, FileSystemLoader, StrictUndefined

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "files"), str(ROOT / "filter_plugins")]
from wireguard import FilterModule
from wireguard_firewall import OperationError, run_command
from wireguard_config import atomic_write
from wireguard_manager import WireGuardManager
from wireguard_policy import split_peers, usable_key


def check_mobile_exports(environment):
    """Use real key and QR tools even when kernel WireGuard access is unavailable."""
    def run(argv, stdin=None):
        if argv == ["wg", "show", "interfaces"]:
            return "wg0\n"
        if argv == ["wg", "show", "wg0", "listen-port"]:
            return "51820\n"
        if argv[:2] == ["ip", "-j"]:
            return '[{"addr_info":[{"family":"inet","local":"10.99.0.1","prefixlen":24}]}]'
        if argv[:2] == ["wg-quick", "strip"]:
            return Path(argv[2]).read_text()
        if argv[:2] == ["wg", "syncconf"]:
            return ""
        return run_command(argv, stdin=stdin)

    with tempfile.TemporaryDirectory() as temp:
        source = Path(temp) / "source"
        root = source / "etc/wireguard"
        root.mkdir(parents=True, mode=0o700)
        (source / "run").mkdir()
        manager = WireGuardManager(root, runner=run)
        manager.initialize_key()
        atomic_write(manager.config_path, environment.get_template("wg0.conf.j2").render(
            server_priv_key_final=(root / "privatekey").read_text().strip(),
            wireguard_address="10.99.0.1/24", wireguard_port=51820, dns_server="1.1.1.1"))
        template = root / "client.template"
        template.write_text(environment.get_template("client.conf.j2").render(
            client_address="$WG_CLIENT_ADDRESS", client_private_key={"stdout": "$WG_CLIENT_PRIVATE_KEY"},
            server_public_key={"stdout": "$WG_SERVER_PUBLIC_KEY"}, wireguard_gateway_ip="$WG_GATEWAY_IP",
            wireguard_port="$WG_SERVER_PORT", ansible_host="192.0.2.1",
        ))
        previous = None
        for rotate in (False, True):
            manager.add("phone", template, "psk", rotate_psk=rotate)
            manager.qr("phone")
            profile = (root / "phone.conf").read_bytes()
            client = split_peers(profile.decode())[1][0]
            server = split_peers(manager.server_config())[1][0]
            assert client.mode == server.mode == "psk" and usable_key(client.psk)
            assert previous != client.psk == server.psk
            previous = client.psk
            with zipfile.ZipFile(root / "phone.zip") as bundle:
                assert bundle.read("phone.conf") == profile
                assert bundle.read("phone.png") == (root / "phone.png").read_bytes()
            decoded = subprocess.check_output(["zbarimg", "--nodbus", "--quiet", "--raw", root / "phone.png"])
            assert decoded == profile + b"\n", "Mobile QR does not match the exported profile"
        sys.path.insert(0, str(ROOT / "scripts"))
        import server_backup
        import server_state

        target = Path(temp) / "target"
        (target / "etc").mkdir(parents=True)
        (target / "var/lib").mkdir(parents=True)
        stream, encrypted, verified = io.BytesIO(), io.BytesIO(), io.BytesIO()
        server_state.backup(stream, source)
        stream.seek(0)
        password = os.urandom(32)
        server_backup.encrypt(stream, encrypted, password)
        settings, timer = server_backup.verify(encrypted, password, verified)
        assert not settings["dnsfilter_enabled"] and settings["dns_server"] == "1.1.1.1" and not timer
        server_state.restore(verified, target)
        restored = WireGuardManager(target / "etc/wireguard", runner=run)
        assert restored.server_config() == manager.server_config()
        restored.qr("phone")
        assert (restored.directory / "phone.conf").read_bytes() == profile
        assert run_command(["wg", "pubkey"], stdin=(restored.directory / "privatekey").read_text()).strip() == client.key
    print("PASS: real mobile QR payload matches the profile before and after PSK rotation")
    print("PASS: encrypted gateway recovery preserves real WireGuard identity and mobile profile")
    return verified.getvalue()


@contextmanager
def rosenpass_fixture(bindir):
    # Keep the actual service sandbox and readiness command. Only the daemon
    # is replaced by a process that binds the same UDP addresses.
    from wireguard_rosenpass import listeners

    root = Path("/etc/wireguard/rosenpass")
    root.mkdir(mode=0o700)
    validator = bindir / "rosenpass"
    validator.write_text('#!/bin/sh\ntest "$1" = validate && test -s "$2"\n')
    validator.chmod(0o700)
    unit = Path("/etc/systemd/system/rosenpass.service")
    fixture = root / "listen.py"
    fixture.write_text("""import socket, sys, time
sockets = []
for family in sys.argv[1:]:
    listener = socket.socket(int(family), socket.SOCK_DGRAM)
    listener.bind(("", 9999))
    sockets.append(listener)
time.sleep(60)
""")
    families = " ".join(str(int(socket.AF_INET6 if address.startswith("[") else socket.AF_INET))
                        for address in listeners(9999))
    atomic_write(root / "port", "9999")
    template = (ROOT / "templates/rosenpass.service.j2").read_text()
    unit.write_text(template.replace("Restart=on-failure", "Restart=no").replace(
        "ExecStart=/usr/local/bin/rosenpass exchange-config /etc/wireguard/rosenpass/server.toml",
        f"ExecStart=/usr/bin/python3 {fixture} {families}"))
    try:
        run_command(["systemctl", "daemon-reload"])
        run_command(["systemctl", "enable", "--now", "rosenpass.service"])
        WireGuardManager().check_rosenpass_listener(9999)
        yield root
    finally:
        run_command(["systemctl", "disable", "--now", "rosenpass.service"])
        unit.unlink()
        validator.unlink()
        shutil.rmtree(root)
        run_command(["systemctl", "daemon-reload"])


def check_rosenpass_service(bindir):
    with rosenpass_fixture(bindir) as root:
        # Simulate removal of the final dynamic peer from wg0.conf. Exercise
        # the real ordering between wg-quick's ExecReload and its dependent.
        pid = ["systemctl", "show", "-p", "MainPID", "--value", "rosenpass.service"]
        assert int(run_command(pid)) > 0
        atomic_write(root / "server.toml", "[[peers]]\n")
        run_command(["ufw", "allow", "9999/udp", "comment", "Rosenpass"])
        run_command(["systemctl", "reload", "wg-quick@wg0"])
        assert int(run_command(pid)) == 0
        assert "peers = []" in (root / "server.toml").read_text()
        assert "ufw allow 9999/udp" not in run_command(["ufw", "show", "added"])
        assert not WireGuardManager().reconcile_service()["changed"]
        # Restore a managed dynamic peer. The systemd start must be queued
        # behind ExecReload, with the unit also enabled for a subsequent boot.
        config = root.parent / "wg0.conf"
        original = config.read_text()
        for relative in ("server/public", "server/secret", "clients/bob/public"):
            path = root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            atomic_write(path, "test key")
        key, psk = (run_command(["wg", "genpsk"]).strip() for _ in range(2))
        atomic_write(config, original + "# BEGIN ANSIBLE MANAGED BLOCK FOR bob\n"
                     f"[Peer]\n# pqc_mode: rosenpass\nPublicKey = {key}\nPresharedKey = {psk}\n"
                     "AllowedIPs = 10.99.0.4/32\n# END ANSIBLE MANAGED BLOCK FOR bob\n")
        run_command(["systemctl", "reload", "wg-quick@wg0"])
        for _ in range(100):
            state = run_command(["systemctl", "show", "-p", "ActiveState", "--value", "rosenpass.service"])
            if state.strip() == "active":
                break
            time.sleep(0.1)
        assert state.strip() == "active"
        WireGuardManager().check_rosenpass_listener(9999)
        after = run_command(pid)
        assert int(after) > 0
        assert key in (root / "server.toml").read_text()
        assert run_command(["systemctl", "is-enabled", "rosenpass.service"]).strip() == "enabled"
        assert "ufw allow 9999/udp" in run_command(["ufw", "show", "added"])
        run_command(["systemctl", "reload", "wg-quick@wg0"])
        assert run_command(pid) == after
        atomic_write(config, original)
        run_command(["systemctl", "reload", "wg-quick@wg0"])
        assert int(run_command(pid)) == 0
        assert "ufw allow 9999/udp" not in run_command(["ufw", "show", "added"])
        print("PASS: wg-quick reload controls Rosenpass membership, service and UFW without redundant restarts")
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as busy:
            busy.bind(("0.0.0.0", 9999))
            try:
                run_command(["systemctl", "start", "rosenpass.service"])
            except OperationError:
                run_command(["systemctl", "reset-failed", "rosenpass.service"])
            else:
                raise AssertionError("Occupied UDP port passed Rosenpass startup")
    print("PASS: systemd verifies the Rosenpass listener and rejects a port conflict")


def check_reload_service():
    # Exercise systemd's shipped drop-in and real manager even on builders
    # where AppArmor limits the kernel WireGuard phase.
    dropin = Path("/etc/systemd/system/wg-quick@wg0.service.d")
    dropin.mkdir()
    config = Path("/etc/wireguard/wg0.conf")
    with tempfile.TemporaryDirectory() as temp:
        fixture = Path(temp)
        for tool, command in {
            "wg": 'case "$1 $2" in "show interfaces") echo wg0;; "show wg0") :;; "syncconf wg0"|"addconf wg0") cat > "$WG_TEST_INPUT";; *) exit 1;; esac',
            "wg-quick": 'test "$1" = strip && cat "$2"',
        }.items():
            executable = fixture / tool
            executable.write_text("#!/bin/sh\n" + command + "\n")
            executable.chmod(0o700)
        atomic_write(config, "[Interface]\nListenPort = 51820\n")
        override = dropin / "fixture.conf"
        override.write_text(f"[Service]\nExecStart=\nExecStart=/bin/true\nExecStop=\nExecStop=/bin/true\n"
                            f"Environment=PATH={fixture}:/usr/bin:/bin:/usr/sbin WG_TEST_INPUT={fixture}/applied\n")
        managed = dropin / "50-wireguard-manager.conf"
        managed.write_bytes((ROOT / "files/wg0-reload.conf").read_bytes())
        try:
            run_command(["systemctl", "daemon-reload"])
            valid = config.read_text()
            key = run_command(["wg", "genkey"]).strip()
            atomic_write(config, valid + f"[Peer]\nPublicKey = {key}\n")
            try:
                run_command(["systemctl", "start", "wg-quick@wg0"])
            except OperationError:
                assert run_command(["systemctl", "show", "-p", "Result", "--value", "wg-quick@wg0"]).strip() == "exit-code"
            else:
                raise AssertionError("systemd allowed an unkeyed peer to start")
            atomic_write(config, valid)
            run_command(["systemctl", "reset-failed", "wg-quick@wg0"])
            run_command(["systemctl", "start", "wg-quick@wg0"])
            run_command(["systemctl", "reload", "wg-quick@wg0"])
            assert (fixture / "applied").read_text() == config.read_text()
            check_rosenpass_service(fixture)
        finally:
            run_command(["systemctl", "stop", "wg-quick@wg0"])
            override.unlink()
            managed.unlink()
            dropin.rmdir()
            config.unlink()
            run_command(["systemctl", "daemon-reload"])
    print("PASS: systemd rejects unkeyed startup and invokes the managed reload (simulated wg tools)")


def main():
    expected = os.environ.get("WG_RELEASE_HOST_NETNS")
    if not expected or os.geteuid() != 0 or os.readlink("/proc/self/ns/net") == expected or Path("/proc/1/comm").read_text().strip() != "systemd":
        raise SystemExit("Run only through the disposable integration container")
    environment = Environment(loader=FileSystemLoader(ROOT / "templates"), undefined=StrictUndefined)
    environment.filters.update(FilterModule().filters())
    directory = Path("/etc/wireguard")
    directory.mkdir(mode=0o700, exist_ok=True)
    config = directory / "wg0.conf"
    if config.exists():
        raise SystemExit("Integration tests require a fresh container without an existing wg0.conf")
    # Give the isolated fixture a local route for automatic WAN discovery. A
    # dummy link and --network=none cannot reach the host or the Internet.
    run_command(["ip", "link", "add", "wan0", "type", "dummy"])
    run_command(["ip", "address", "add", "192.0.2.1/24", "dev", "wan0"])
    run_command(["ip", "link", "set", "wan0", "up"])
    run_command(["ip", "-4", "route", "add", "default", "dev", "wan0"])
    from test_native_firewall import run_tests
    from test_apparmor_policy import check_profile_syntax
    check_profile_syntax()
    verified_archive = check_mobile_exports(environment)
    subprocess.run(["/usr/bin/python3", str(ROOT / "tests/test_netlink_message.py")], check=True)
    subprocess.run(["/usr/bin/python3", "/usr/local/lib/wireguard-manager/wireguard_manager.py", "check-rosenpass-unit"], check=True)
    check_reload_service()
    run_tests(environment)
    platform_checks(environment, verified_archive)
    if sys.argv[1:] == ["--firewall-only"]:
        return
    try:
        run_command(["wg", "show", "interfaces"])
    except OperationError as error:
        raise SystemExit("Native WireGuard is blocked in this test environment. Inspect host AppArmor/netlink permissions; use a compatible disposable Linux test host. No host policy was changed.") from error
    private = run_command(["wg", "genkey"]).strip()
    atomic_write(directory / "privatekey", private)
    values = dict(wireguard_address="10.99.0.1/24", wireguard_port=51820, wireguard_mtu=1280,
                  server_priv_key_final=private, ansible_facts={"default_ipv4": {"interface": "wan0"}}, dns_server="1.1.1.1")
    original = environment.get_template("wg0.conf.j2").render(**values).rstrip() + "\n"
    atomic_write(config, original)
    stage = directory / "stage"
    stage.mkdir(mode=0o700)
    candidate = stage / "wg0.conf"
    atomic_write(candidate, original)
    manager = WireGuardManager(directory)

    # Native systemd invokes the real wg-quick and the installed firewall helper.
    bindir = Path("/tmp/wg-release-bin")
    bindir.mkdir()
    marker = directory / ".inject-firewall-failure"
    wrapper = bindir / "iptables-restore"
    wrapper.write_text('''#!/usr/bin/python3
import os, pathlib, signal, subprocess, sys
data = sys.stdin.read()
marker = pathlib.Path('/etc/wireguard/.inject-firewall-failure')
if marker.exists() and '--to-destination 2.2.2.2:53' in data:
    mode = marker.read_text()
    marker.unlink()
    if mode == 'kill':
        partial = '\\n'.join(line for line in data.splitlines() if '-p tcp ' not in line) + '\\n'
        subprocess.run(['/usr/sbin/iptables-restore', *sys.argv[1:]], input=partial, text=True, check=True)
        os.kill(os.getppid(), signal.SIGKILL)
        sys.exit(0)
    data = data.replace('-j DNAT', '-j NONEXISTENT_TARGET')
result = subprocess.run(['/usr/sbin/iptables-restore', *sys.argv[1:]], input=data, text=True)
sys.exit(result.returncode)
''')
    wrapper.chmod(0o700)
    dropin = Path("/etc/systemd/system/wg-quick@wg0.service.d")
    dropin.mkdir(parents=True)
    (dropin / "50-wireguard-manager.conf").write_bytes((ROOT / "files/wg0-reload.conf").read_bytes())
    (dropin / "test.conf").write_text('[Service]\nEnvironment="PATH=/tmp/wg-release-bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"\n')
    run_command(["systemctl", "daemon-reload"])
    run_command(["iptables", "-A", "FORWARD", "-i", "wan0", "-m", "comment", "--comment", "unrelated-release-rule", "-j", "ACCEPT"])
    run_command(["systemctl", "start", "wg-quick@wg0"])
    assert "wg0" in run_command(["wg", "show", "interfaces"]).split()
    assert manager.firewall.up("1.1.1.1", "wan0") is False
    previous_rules = manager.firewall.owned_rules()
    assert sum(len(lines) for lines in previous_rules.values()) == 5

    atomic_write(candidate, environment.get_template("wg0.conf.j2").render(**dict(values, dns_server="2.2.2.2")))
    for mode in ("error", "kill"):
        marker.write_text(mode)
        try:
            manager.apply(candidate)
        except OperationError as error:
            assert "previous configuration was restored" in str(error), str(error)
        else:
            raise AssertionError("Injected failed startup was reported as successful")
        assert not marker.exists(), "Failure injection was not exercised"
        assert config.read_text() == original
        assert run_command(["systemctl", "is-active", "wg-quick@wg0"]).strip() == "active"
        assert manager.firewall.owned_rules() == previous_rules
        assert "unrelated-release-rule" in run_command(["iptables-save", "-t", "filter"])
        assert "2.2.2.2:53" not in run_command(["iptables-save", "-t", "nat"])
        print(f"PASS: native systemd/WireGuard rollback after firewall {mode}")

    atomic_write(candidate, original)
    profile_template = stage / "client.template"
    profile_template.write_text(environment.get_template("client.conf.j2").render(
        client_address="$WG_CLIENT_ADDRESS", client_private_key={"stdout": "$WG_CLIENT_PRIVATE_KEY"},
        server_public_key={"stdout": "$WG_SERVER_PUBLIC_KEY"}, wireguard_gateway_ip="$WG_GATEWAY_IP",
        wireguard_port="$WG_SERVER_PORT", ansible_host="2001:db8::1",
    ))
    manager.add("alice", profile_template, "psk")
    public = manager.profile_keys((directory / "alice.conf").read_text())[1]
    managed = config.read_text()
    (directory / "alice.conf").unlink()
    atomic_write(config, managed + f"\n[Peer]\nPublicKey = {public}\nAllowedIPs = 10.99.0.3/32\n")
    try:
        manager.remove("alice")
    except OperationError as error:
        assert "unmanaged" in str(error)
    else:
        raise AssertionError("Unmanaged duplicate bypassed revocation checks")
    assert public in run_command(["wg", "show", "wg0", "peers"]).split()
    atomic_write(config, managed)
    manager.remove("alice")
    assert public not in run_command(["wg", "show", "wg0", "peers"]).split()
    print("PASS: missing-profile revocation with real kernel peers")

    manager.add("bob", profile_template, "psk")
    public = manager.profile_keys((directory / "bob.conf").read_text())[1]
    run_command(["wg", "set", "wg0", "peer", public, "remove"])
    assert manager.apply(candidate)["changed"] is False
    assert public in run_command(["wg", "show", "wg0", "peers"]).split()
    run_command(["ip", "link", "delete", "wg0"])
    assert run_command(["systemctl", "is-active", "wg-quick@wg0"]).strip() == "active"
    manager.apply(candidate)
    assert public in run_command(["wg", "show", "wg0", "peers"]).split()
    assert manager.firewall.owned_rules() == previous_rules
    print("PASS: unchanged setup repairs peer drift and a missing interface")

    # Set a different runtime PSK, as Rosenpass would. A config reconciliation
    # must preserve it even though the persisted peer has its startup key.
    static_config = config.read_text()
    with rosenpass_fixture(bindir) as root:
        for relative in ("server/public", "server/secret", "clients/bob/public"):
            path = root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            atomic_write(path, "test key")
        atomic_write(config, static_config.replace("# pqc_mode: psk", "# pqc_mode: rosenpass"))
        negotiated = run_command(["wg", "genpsk"]).strip()
        run_command(["wg", "set", "wg0", "peer", public, "preshared-key", "/dev/stdin"], stdin=negotiated)
        run_command(["systemctl", "reload", "wg-quick@wg0"])
        assert manager.live_psks()[public] == negotiated
        assert public in (root / "server.toml").read_text()
        assert "ufw allow 9999/udp" in run_command(["ufw", "show", "added"])
        assert not manager.audit(True)["static_psk_mismatches"]
        atomic_write(config, static_config)
        assert manager.audit(True)["static_psk_mismatches"] == [public]
        run_command(["systemctl", "reload", "wg-quick@wg0"])
        assert "peers = []" in (root / "server.toml").read_text()
        assert "ufw allow 9999/udp" not in run_command(["ufw", "show", "added"])
        state = run_command(["systemctl", "show", "-p", "ActiveState,UnitFileState", "rosenpass.service"])
        assert "ActiveState=inactive" in state and "UnitFileState=disabled" in state, state
        assert not manager.reconcile_service()["changed"]
        assert not manager.audit(True)["static_psk_mismatches"]
    print("PASS: reload preserves a negotiated kernel PSK and reconciles static key drift")

    legacy = run_command(["wg", "pubkey"], stdin=run_command(["wg", "genkey"])).strip()
    run_command(["wg", "set", "wg0", "peer", legacy, "allowed-ips", "10.99.0.250/32"])
    atomic_write(config, static_config + f"\n[Peer]\nPublicKey = {legacy}\nAllowedIPs = 10.99.0.250/32\n")
    with tempfile.TemporaryDirectory() as temp:
        inventory = Path(temp) / "hosts"
        inventory.write_text("[servers]\nfixture ansible_connection=local\n")
        audit = ["ansible-playbook", "-i", str(inventory), "wireguard_disable_insecure_clients.yml"]
        for check in (True, False):
            # A full playbook stages multiple helpers and can exceed the
            # 30-second limit for individual firewall commands in an emulated VM.
            command = audit + ["--check"] if check else ["env", "WG_CONFIRM=revoke-insecure/fixture", *audit]
            result = subprocess.run(command, check=True, text=True, capture_output=True, timeout=300)
            assert legacy in result.stdout
            assert (legacy in manager.live_psks()) == check
            assert (legacy in config.read_text()) == check
            assert manager.live_psks()[public] in static_config
    print("PASS: audit playbook dry-run and targeted kernel revocation")

    run_command(["systemctl", "stop", "wg-quick@wg0"])
    assert not any(manager.firewall.owned_rules().values())
    print("PASS: service shutdown removes owned rules and preserves unrelated rules")


def platform_checks(environment, verified_archive):
    from test_native_ssh import run_tests as ssh_checks
    ssh_checks(ROOT, verified_archive)

    # A journal-only server has no auth.log. Exercise the exact jail generated
    # by the playbook with the installed daemon, including its systemd backend.
    import yaml
    block = yaml.safe_load((ROOT / "roles/dnsfilter/tasks/preflight.yml").read_text())
    port_check = next(task["ansible.builtin.command"]["argv"] for task in block
                      if task["name"] == "Check reserved ports before the first installation")
    assert not run_command(port_check).strip()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp, socket.socket() as tcp:
        udp.bind(("127.0.0.1", 1053))
        tcp.bind(("127.0.0.1", 18080))
        tcp.listen()
        ports = run_command(port_check)
        assert "127.0.0.1:1053" in ports and "127.0.0.1:18080" in ports, ports
    print("PASS: DNS preflight detects occupied UDP and TCP ports")

    hardening = yaml.safe_load((ROOT / "roles/host_access/tasks/fail2ban.yml").read_text())
    jail = next(task["copy"]["content"] for task in hardening if task["name"] == "Configure Fail2Ban to protect SSH")
    Path("/etc/fail2ban/jail.local").write_text(environment.from_string(jail).render(access_port=2222))
    run_command(["fail2ban-client", "-t"])
    run_command(["systemctl", "start", "fail2ban"])
    for attempt in range(30):
        try:
            status = run_command(["fail2ban-client", "status", "sshd"])
            break
        except OperationError:
            time.sleep(0.1)
    else:
        raise AssertionError("Fail2Ban SSH jail did not start")
    assert "Journal matches" in status
    print("PASS: Fail2Ban starts against the systemd journal")

    # Use Debian's actual unattended-upgrades matcher, not a test reimplementation.
    with tempfile.TemporaryDirectory() as temporary:
        for distribution, codename in (("Debian", "trixie"), ("Ubuntu", "noble")):
            policy = Path(temporary) / "policy"
            policy.write_text(environment.from_string((ROOT / "roles/host_updates/templates/unattended-upgrades.j2").read_text()).render(ansible_facts={"distribution": distribution}))
            code = '''
import apt_pkg, importlib.machinery, types, sys
loader = importlib.machinery.SourceFileLoader("upgrader", "/usr/bin/unattended-upgrade")
module = types.ModuleType(loader.name)
loader.exec_module(module)
distribution, codename, filename = sys.argv[1:]
module.substitute = lambda value: value.replace("${distro_id}", distribution).replace("${distro_codename}", codename)
config = apt_pkg.Configuration()
apt_pkg.read_config_file(config, filename)
patterns = list(config.value_list("Unattended-Upgrade::Origins-Pattern"))
for entry in config.value_list("Unattended-Upgrade::Allowed-Origins"):
    origin, archive = entry.split(":", 1)
    patterns.append("origin=" + origin + ",archive=" + archive)
origin = types.SimpleNamespace(origin=distribution, label="Debian-Security" if distribution == "Debian" else "Ubuntu", archive="stable-security" if distribution == "Debian" else codename + "-security", codename=codename + "-security" if distribution == "Debian" else codename, component="main", site="security.example.org")
assert any(module.match_whitelist_string(pattern, origin) for pattern in patterns), patterns
origin.origin = "Untrusted-Third-Party"
assert not any(module.match_whitelist_string(pattern, origin) for pattern in patterns)
'''
            run_command(["/usr/bin/python3", "-c", code, distribution, codename, str(policy)])
    print("PASS: Debian and Ubuntu security origins match the installed updater")

    # UFW may load its sysctl file on activation. Network sysctls are deliberately
    # read-only in this fixture; this test exercises rule loading, not forwarding.
    Path("/etc/ufw/sysctl.conf").write_text("# Integration fixture: no sysctl writes\n")
    dnsfilter_config = Path("/etc/wireguard-dnsfilter/config.yml")
    dnsfilter_config.parent.mkdir(exist_ok=True)
    dnsfilter_config.write_text(yaml.safe_dump({"dashboard": {
        "listen_addr": "10.77.0.1:18081", "admin": {"allowed_clients": ["10.77.0.2/32"]},
    }}))
    run_command(["ufw", "allow", "53"])
    run_command(["ufw", "allow", "8080/tcp"])
    # Upgrade a running legacy hook with a source-unrestricted masquerade.
    config = Path("/etc/wireguard/wg0.conf")
    helper = "/usr/local/lib/wireguard-manager/wireguard_firewall.py"
    atomic_write(config, f"[Interface]\nPostUp = {helper} up --dns 10.77.0.1 --wan auto --dns-port 1053\nPostDown = {helper} down\n")
    run_command(["ip", "link", "add", "wg0", "type", "dummy"])
    run_command(["ip", "address", "add", "10.77.0.1/24", "dev", "wg0"])
    run_command(["iptables", "-t", "nat", "-A", "POSTROUTING", "-o", "wan0", "-m", "comment",
                 "--comment", "wireguard-manager:wg0", "-j", "MASQUERADE"])
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        (root / "templates").symlink_to(ROOT / "templates", target_is_directory=True)
        (root / "files").symlink_to(ROOT / "files", target_is_directory=True)
        playbook = root / "firewall.yml"
        playbook.write_text(yaml.safe_dump([{
            "hosts": "localhost", "gather_facts": False,
            "vars": {"ansible_connection": "local", "ansible_python_interpreter": sys.executable,
                     "ssh_port": 2222, "wireguard_port": 51820},
            "tasks": [{"ansible.builtin.import_tasks": str(ROOT / "tasks" / name)}
                      for name in ("prepare_gateway_firewall.yml", "wireguard_firewall_rules.yml")],
        }]))
        for attempt in range(2):
            result = subprocess.run(["ansible-playbook", "-i", "localhost,", str(playbook)],
                                    env=dict(os.environ, ANSIBLE_FILTER_PLUGINS=str(ROOT / "filter_plugins")),
                                    text=True, capture_output=True, timeout=90)
            assert result.returncode == 0, result.stdout + result.stderr
            marker = Path("/etc/.wireguard-firewall")
            assert marker.read_text() == "Managed WireGuard gateway firewall\n"
            if attempt == 0:
                marker_stat = marker.stat()
            else:
                assert marker_stat.st_ino == marker.stat().st_ino and marker_stat.st_mtime_ns == marker.stat().st_mtime_ns
        rules = WireGuardManager(config.parent).firewall.owned_rules()
        assert "ufw allow 9999/udp" not in run_command(["ufw", "show", "added"])
        masquerades = [line for line in rules["nat"] if "-j MASQUERADE" in line]
        assert len(masquerades) == 1 and "-s 10.77.0.0/24 " in masquerades[0], masquerades
        accepts = [line for line in rules["filter"] if "-j ACCEPT" in line]
        assert len(accepts) == 2 and all("10.77.0.0/24" in line for line in accepts)
        assert WireGuardManager(config.parent).firewall.dns_egress_active()
        for executable, chain in (("iptables-save", "ufw-before-input"), ("ip6tables-save", "ufw6-before-input")):
            rules = run_command([executable, "-t", "filter"]).splitlines()
            assert any(line.startswith(":FORWARD DROP ") for line in rules), executable
            inputs = [line for line in rules if line.startswith(f"-A {chain} ")]
            assert inputs[0] == f"-A {chain} -j wg-private-services", inputs
            drops = [line for line in rules if line.startswith("-A wg-private-services ") and line.endswith(" -j DROP")]
            assert len(drops) == (5 if executable == "iptables-save" else 3), drops
            inputs = [line for line in rules if line.startswith("-A INPUT ")]
            assert all("wireguard-manager:dnsfilter" in line for line in inputs[:6]), inputs
            if executable == "iptables-save":
                guard = [line for line in inputs if "wireguard-manager:dnsfilter-web" in line]
                assert len(guard) == 4 and all("-d 10.77.0.1/32" in line for line in guard), guard
                assert all("-i wg0" in line and "-j ACCEPT" in line for line in guard[::2]), guard
                assert all("-j DROP" in line for line in guard[1::2]), guard
                assert "--dport 18443" in guard[2] and "-s 10.77.0.2/32" in guard[2], guard
    run_command([helper, "unprotect-web"])
    assert "wireguard-manager:dnsfilter-web" not in run_command(["iptables-save", "-t", "filter"])
    run_command([helper, "down"])
    config.unlink()
    run_command(["ip", "link", "delete", "wg0"])
    run_command(["ufw", "disable"])
    print("PASS: real Ansible/UFW loads IPv4 and IPv6 guards before legacy public allows")


if __name__ == "__main__":
    main()
