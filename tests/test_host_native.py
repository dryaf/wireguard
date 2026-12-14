"""Role and SSH rehearsal in the disposable systemd image. No external hosts."""
import hashlib
import lzma
import os
from pathlib import Path
import shutil
import subprocess
import sys


def run(*args, **kwargs):
    return subprocess.run(args, check=True, text=True, **kwargs)


def snapshot():
    return [subprocess.check_output([tool]) for tool in ("iptables-save", "ip6tables-save")] + [
        p.read_bytes() for p in map(Path, ("/proc/sys/net/ipv4/ip_forward", "/proc/sys/net/ipv6/conf/all/forwarding",
                                          "/etc/ssh/sshd_config"))] + [
        sorted(Path("/etc/wireguard").glob("*")), sorted(Path("/usr/local/lib/wireguard-manager").glob("*"))]


def package_fixture():
    # Build two inert local packages and their index. The test container has no
    # external network, writable host mounts or real target credentials.
    sys.path.insert(0, str(Path("library").resolve()))
    from host_inspect import package_plan

    directory = Path("/opt/host-test")
    directory.mkdir()
    sources = directory / "fixture.list"
    sources.write_text(f"deb [trusted=yes] file:{directory} ./\n")
    (Path("/etc/apt/apt.conf.d") / "99fixture").write_text(
        f'Dir::Etc::sourcelist "{sources}";\nDir::Etc::sourceparts "-";\n')

    def build(name, version, depends=""):
        control = directory / name / "DEBIAN/control"
        control.parent.mkdir(parents=True, exist_ok=True)
        metadata = (f"Package: {name}\nVersion: {version}\nArchitecture: all\n"
                    "Maintainer: Test <fixture@example.invalid>\nDescription: Host package fixture\n" + depends)
        control.write_text(metadata)
        package = directory / (name + ".deb")
        run("dpkg-deb", "--build", directory / name, package)
        return (metadata + f"Filename: {package.name}\nSize: {package.stat().st_size}\n"
                f"SHA256: {hashlib.sha256(package.read_bytes()).hexdigest()}\n\n")

    main = build("server-fixture-prerequisite", "1.0", "Depends: server-fixture-helper\n")
    for version in ("1", "2"):
        index = main + build("server-fixture-helper", version)
        (directory / "Packages.xz").write_bytes(lzma.compress(index.encode()))
        run("apt-get", "update", "--error-on=any", stdout=subprocess.DEVNULL)
        if version == "1":
            reviewed, _ = package_plan(["server-fixture-prerequisite"])

    # Change only a dependency after simulation. APT must stop before dpkg,
    # leaving both packages for the subsequent reviewed Ansible transaction.
    result = subprocess.run(["apt-get", "--yes", *reviewed], capture_output=True, text=True)
    assert result.returncode and "APT package versions changed" in result.stderr, result
    for package in ("server-fixture-prerequisite", "server-fixture-helper"):
        assert subprocess.run(["dpkg-query", "-W", package], capture_output=True).returncode
    print("PASS dependency version drift stopped before installation")


def main():
    namespace = os.environ.get("WG_RELEASE_HOST_NETNS")
    if (not namespace or os.getuid() or os.readlink("/proc/self/ns/net") == namespace
            or Path("/proc/1/comm").read_text().strip() != "systemd" or not Path("/run/.containerenv").exists()):
        raise SystemExit("Use the disposable rootless host-native-test container.")
    run("systemctl", "start", "systemd-user-sessions.service")
    Path("/run/sshd").mkdir(exist_ok=True)
    run("ssh-keygen", "-A")
    runtime = Path("/run/wireguard")
    runtime.mkdir(exist_ok=True)
    for name in ("admin", "deploy"):
        run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", runtime / name)
    root = Path("/root/.ssh")
    root.mkdir(mode=0o700, exist_ok=True)
    shutil.copyfile(runtime / "admin.pub", root / "authorized_keys")
    (runtime / "known_hosts").write_text("[127.0.0.1]:2222 " + Path("/etc/ssh/ssh_host_rsa_key.pub").read_text())
    os.environ["SSH_AUTH_SOCK"] = str(runtime / "agent")
    run("ssh-agent", "-a", os.environ["SSH_AUTH_SOCK"], stdout=subprocess.DEVNULL)
    run("ssh-add", "-q", runtime / "admin", runtime / "deploy")
    run("/usr/sbin/sshd", "-p", "2222", "-o", "UsePAM=yes", "-o", "PasswordAuthentication=no")
    package_fixture()
    # Only the image's writable layer is edited. Exercise a local APT transaction
    # and keep the real account, lock, login and role logic.
    inspect = Path("library/host_inspect.py")
    source = inspect.read_text()
    assert not Path("/usr/local/lib/wireguard-manager").exists()
    assert not Path("/etc/wireguard").exists()
    assert not shutil.which("wg") and not Path("/sys/class/net/wg0").exists()
    # Test the real gateway guard, dpkg discovery, APT policy and service checks.
    # Only the Pi hardware identity and the package list are fixture inputs.
    inspect.write_text(source.replace('platform_check(spec["profile"],', 'platform_check("app",')
                       .replace('packages = spec["packages"]', 'packages = ["bash", "openssh-server", "server-fixture-prerequisite"]'))
    # Exercise the actual loginctl task. This minimal image lacks pam_systemd
    # so it cannot start the user manager after enabling lingering.
    role = Path("roles/rootless_podman/tasks/main.yml")
    role.write_text(role.read_text().split("- name: Wait for")[0])
    schedule = Path("/etc/apt/apt.conf.d/20auto-upgrades")
    origins = schedule.with_name("50unattended-upgrades")
    for policy in (schedule, origins):
        shutil.move(policy, runtime / policy.name)
    session = Path("files/host_session.py")
    probe = session.read_text()
    # Retain actual SSH, UID/home checks, capability dispatch and reporting.
    # This image cannot run a nested Podman or PAM user session.
    probe = probe[:probe.index('    runtime = Path("/run/user")')] + probe[probe.index('    return home'):]
    session.write_text(probe.replace('if __name__ == "__main__":', """
def synthetic(*args):
    return "synthetic runtime"

runtime = application = source = monitor = storage = synthetic
shutil.which = lambda tool: "/synthetic/" + tool
if __name__ == "__main__":"""))
    for kind in ("uid", "gid"):
        Path("/etc/sub" + kind).touch()
    account = Path("library/host_account.py")
    account.write_text(account.read_text().replace("        created = True",
        '        created = True\n        if name == "testapp": raise ValueError("fixture interrupted after creation")')
        .replace("            as_account(user, key, True)",
                 '            as_account(user, key, True)\n'
                 '            if name == "testapp": raise ValueError("fixture interrupted after append")'))
    before = snapshot()
    for profile in ("app", "pi"):
        if profile == "pi":
            schedule.write_text('APT::Periodic::Unattended-Upgrade "0";\n')
            disabled = (schedule.stat().st_ino, schedule.read_bytes(), origins.stat().st_ino)
        user = "test" + profile
        home = Path("/home") / user
        (runtime / "inventory.ini").write_text(f"[servers]\nfixture ansible_host=127.0.0.1 ansible_port=2222 "
                                                f"ansible_user=root server_profile={profile} server_deploy_user={user}\n")
        os.environ["WG_CONFIRM"] = f"host-apply/{profile}/fixture"
        def invoke(action, interruption=None):
            proc = subprocess.run([sys.executable, "scripts/container_cli.py", action], text=True,
                                  stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=100)
            assert (runtime / "deploy.pub").read_text().split()[1] not in proc.stdout
            if interruption:
                assert proc.returncode and interruption in proc.stdout, proc.stdout
                return
            if proc.returncode:
                raise AssertionError(proc.stdout)
            return proc.stdout
        # A legacy firewall-only installation must block even an approved apply.
        rules = Path("/etc/ufw/before.rules" if profile == "app" else "/etc/ufw/before6.rules")
        previous = rules.read_bytes()
        try:
            rules.write_bytes(previous + b"\n# BEGIN ANSIBLE WIREGUARD PRIVATE SERVICES\n")
            invoke("host-apply", "Gateway or unfinished recovery")
            assert not home.exists() and not Path("/var/lib/server-host-updates.pending").exists()
        finally:
            rules.write_bytes(previous)
        pending = Path("/var/lib/server-host-updates.pending")
        if profile == "app":
            timer = "apt-daily-upgrade.timer"
            run("systemctl", "disable", timer)
            invoke("host-apply", "Review " + timer)
            assert not home.exists() and not pending.exists() and not schedule.exists() and not origins.exists()
            assert subprocess.getoutput("systemctl is-enabled apt-daily-upgrade.timer") == "disabled"
            run("systemctl", "enable", timer)
        preview = invoke("host-plan")
        if profile == "app":
            assert "Inst server-fixture-prerequisite" in preview, preview
        assert not home.exists()
        keys = home / ".ssh/authorized_keys"
        if profile == "app":
            for filename, boundary in (("main", "- name: Configure periodic updates"),
                                       ("runtime", "- name: Start managed automatic updates")):
                tasks = Path("roles/host_updates/tasks") / (filename + ".yml")
                contents = tasks.read_text()
                tasks.write_text(contents.replace(boundary,
                    '- ansible.builtin.fail: {msg: "fixture policy interruption"}\n\n' + boundary))
                invoke("host-apply", "fixture policy interruption")
                assert pending.exists() and origins.exists() and schedule.exists() == (filename == "runtime")
                tasks.write_text(contents)
            override = origins.with_name("99origin-override")
            override.write_text("#clear Unattended-Upgrade::Origins-Pattern;\n")
            invoke("host-apply", "Managed update origins changed")
            assert pending.exists() and not home.exists()
            override.unlink()
            invoke("host-apply", "fixture interrupted after creation")
            assert home.is_dir() and not keys.exists() and pending.exists()
            run("dpkg-query", "-W", "server-fixture-prerequisite")
            assert "server-fixture-helper" in subprocess.check_output(["apt-mark", "showauto"], text=True).split()
            invoke("host-apply", "fixture interrupted after append")
            receipt = Path(f"/var/lib/server-host.{user}.enrollment")
            assert receipt.read_text().startswith("authorizing ")
            original_key = keys.read_bytes()
            keys.write_bytes(b"")
            invoke("host-apply", "revocation")
            assert not keys.read_bytes() and receipt.read_text().startswith("authorizing ")
            # Simulate the administrator explicitly restoring the reviewed key.
            keys.write_bytes(original_key)
        test_role = Path("roles/rootless_podman/tasks/main.yml")
        original = test_role.read_text()
        fail = '- ansible.builtin.fail: {msg: "fixture interruption"}\n'
        test_role.write_text(original + fail if profile == "pi" else original.replace("---\n", "---\n" + fail))
        invoke("host-apply", "fixture interruption")
        assert keys.exists()
        assert (Path("/var/lib/systemd/linger") / user).exists() == (profile == "pi")
        test_role.write_text(original)
        invoke("host-apply")
        assert not Path("/var/lib/server-host-updates.pending").exists()
        assert not Path("/run/server-host-apply.lease").exists()
        state = (keys.stat().st_ino, keys.read_bytes(), Path("/etc/subuid").read_bytes(), Path("/etc/subgid").read_bytes())
        assert state[1].split() == (runtime / "deploy.pub").read_bytes().split()[:2]
        repeated = invoke("host-apply")
        assert "changed=0" in repeated.split("PLAY RECAP")[-1], repeated
        invoke("host-check")
        assert state == (keys.stat().st_ino, keys.read_bytes(), Path("/etc/subuid").read_bytes(), Path("/etc/subgid").read_bytes())
        assert snapshot() == before
        keys.write_bytes(b"")
        invoke("host-apply", "revocation")
        assert not keys.read_bytes()
        keys.write_bytes(state[1])
        if profile == "app":
            assert 'Unattended-Upgrade "1";' in schedule.read_text()
            assert "Debian-Security" in origins.read_text()
        else:
            assert disabled == (schedule.stat().st_ino, schedule.read_bytes(), origins.stat().st_ino)
        print(f"PASS {profile} — plan, account, key, fresh SSH, unchanged reapply and check (simulated runtime)")


if __name__ == "__main__":
    main()
