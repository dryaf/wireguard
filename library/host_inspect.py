#!/usr/bin/python
"""Read-only Debian admission, package and automatic-update checks."""

import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shlex
import stat
import subprocess

from ansible.module_utils.basic import AnsibleModule

GATEWAY = (
    "etc/.wireguard-restore.json", "etc/.wireguard-firewall", "etc/wireguard/wg0.conf",
    "etc/wireguard/privatekey", "etc/wireguard/rosenpass", "etc/wireguard-dnsfilter",
    "usr/local/lib/wireguard-manager", "etc/sysctl.d/99-vpn-forwarding.conf",
    "etc/systemd/system/wg-quick@wg0.service.d/50-wireguard-manager.conf",
    "etc/systemd/system/rosenpass.service", "etc/systemd/system/wireguard-dnsfilter.service",
    "etc/systemd/system/wireguard-dnsfilter-renew.service", "etc/systemd/system/wireguard-dnsfilter-renew.timer",
    "var/lib/wireguard-dnsfilter", "run/wireguard-dnsfilter-setup.lock", "sys/class/net/wg0",
)


def gateway_policy(root):
    # Older gateway installations can stop after UFW, before the manager
    # exists. Recognize either end of a partial block or its surviving rules.
    for relative in ("etc/ufw/before.rules", "etc/ufw/before6.rules", "etc/ufw/user.rules",
                     "etc/ufw/user6.rules", "etc/apparmor.d/local/wg-quick", "etc/apparmor.d/local/usr.bin.wg-quick"):
        path = root / relative
        try:
            mode = path.lstat().st_mode
        except FileNotFoundError:
            continue
        if not stat.S_ISREG(mode):
            raise ValueError(f"Cannot verify gateway policy in {path}. Review the file before preparation.")
        with path.open("rb") as stream:
            for line in stream:
                if (b"ANSIBLE WIREGUARD PRIVATE SERVICES" in line or b"WIREGUARD MANAGER FIREWALL" in line
                        or b"wg-private-services" in line
                        or re.search(rb"^-A\s+\S+\s+.*(?:-i|-o)\s+wg0(?:\s|$)", line)):
                    return True
    return False


def output(*args):
    return subprocess.check_output(args, text=True, timeout=30, stderr=subprocess.DEVNULL).strip()


def platform_check(profile, os_id, release, machine, userspace, bits, model):
    if (os_id, release) != ("debian", "13"):
        raise ValueError("Use Debian 13. Raspberry Pi OS variants need separate qualification.")
    arch = {"aarch64": "arm64", "x86_64": "amd64"}.get(machine)
    if not arch or userspace != arch or bits != "64":
        raise ValueError("Install matching 64-bit Debian kernel and userspace (amd64 or arm64).")
    if profile == "pi" and (arch != "arm64" or "Raspberry Pi" not in model):
        raise ValueError("Pi requires an ARM64 Raspberry Pi with a readable device tree model.")


def update_policy(root, dump, finishing=False):
    directory = root / "etc/apt/apt.conf.d"
    schedule = directory / "20auto-upgrades"
    origins = directory / "50unattended-upgrades"
    if any(p.is_symlink() for p in (schedule, origins)):
        raise ValueError("Review symlinked APT policy files.")
    settings = {}
    for key, value in re.findall(r'^APT::Periodic::([\w-]+) "([^"]*)";', dump, re.M | re.I):
        key = key.lower()
        if key in settings and settings[key] != value:
            raise ValueError("Review conflicting APT settings.")
        settings[key] = value
    upgrade = settings.get("unattended-upgrade")
    pending = root / "var/lib/server-host-updates.pending"
    if os.path.lexists(pending):
        if pending.is_symlink() or pending.read_text() != "daily-v1\n":
            raise ValueError("Review invalid pending update state.")
        if origins.exists() and not origins.read_text().startswith("// Managed by Server."):
            raise ValueError("Administrator origins appeared during setup. Review pending update state.")
        if (settings.get("enable", "1") != "1" or settings.get("update-package-lists", "1") != "1"
                or upgrade != ("1" if schedule.exists() else None)):
            raise ValueError("Administrator schedule changed during setup. Review pending update state.")
        if not schedule.exists() and not finishing:
            return "resume"
        if finishing and (not origins.exists() or not schedule.exists()):
            raise ValueError("Missing managed update files. Repeat host-apply.")
    if not settings and not schedule.exists() and not origins.exists() and "unattended-upgrade::" not in dump.lower():
        return "fresh"
    if upgrade is None and settings.get("enable") == "0":
        return "disabled"
    if upgrade not in ("0", "1") or settings.get("enable", "1") not in ("0", "1"):
        raise ValueError("Review ambiguous APT policy with apt-config dump. Set an explicit 0/1 schedule.")
    if upgrade == "1" and (settings.get("enable") == "0" or settings.get("update-package-lists") == "0"):
        raise ValueError("Review conflicting enabled and disabled APT settings.")
    if schedule.exists():
        values = re.findall(r'^\s*APT::Periodic::Unattended-Upgrade\s+"([^"]+)"', schedule.read_text(), re.M | re.I)
        if any(value != upgrade for value in values):
            raise ValueError("Another APT policy overrides 20auto-upgrades. Review apt-config dump.")
    if pending.exists() and not finishing:
        return "resume"
    return "enabled" if upgrade == "1" else "disabled"


def update_units(policy, installing_service=False):
    states = {}
    triggered = ("apt-daily.service", "apt-daily-upgrade.service")
    for unit in ("apt-daily.timer", "apt-daily-upgrade.timer", "unattended-upgrades.service", *triggered):
        raw = output("systemctl", "show", unit, "-p", "LoadState,UnitFileState,ActiveState,DropInPaths,FragmentPath")
        props = dict(line.split("=", 1) for line in raw.splitlines())
        load, enabled, active = (props.get(k, "") for k in ("LoadState", "UnitFileState", "ActiveState"))
        states[unit] = f"{load}/{enabled}/{active}"
        if active == "failed":
            raise ValueError(f"Review {unit} ({states[unit]}) before preparation. Inspect its journal.")
        if policy == "disabled":
            continue
        if unit == "unattended-upgrades.service" and load == "not-found" and installing_service:
            continue
        # APT's oneshot services normally remain static and inactive between
        # runs. A mask on either still prevents the timer doing useful work.
        if unit in triggered:
            if load != "loaded" or enabled.startswith("masked"):
                raise ValueError(f"Review {unit} ({states[unit]}) before relying on its timer.")
            continue
        if (load != "loaded" or enabled != "enabled" or active not in ("active", "inactive")
                or (policy == "enabled" and active != "active")):
            raise ValueError(f"Review {unit} ({states[unit]}) before preparation. Resolve the APT schedule conflict "
                             "or set an explicit disabled APT schedule.")
        if unit.endswith(".timer") and policy in ("fresh", "resume") and (
                props.get("DropInPaths") or props.get("FragmentPath", "").startswith(("/etc/", "/run/"))):
            raise ValueError(f"Review custom {unit} settings and configure an explicit APT schedule.")
    return states


# Use the installed updater's own pattern parser, without running its main
# function, opening a package cache or asking it to download anything.
ORIGIN_PROBE = """
import apt_pkg, importlib.machinery, types
apt_pkg.init_config()
loader = importlib.machinery.SourceFileLoader('updater', '/usr/bin/unattended-upgrade')
updater = types.ModuleType(loader.name)
loader.exec_module(updater)
rules = updater.get_allowed_origins()
security = types.SimpleNamespace(origin='Debian', label='Debian-Security', archive='stable-security',
    codename=updater.get_distro_codename() + '-security', component='main', site='security.debian.org')
matches = [updater.match_whitelist_string(rule, security) for rule in rules]
print('matched' if any(matches) else 'unmatched')
"""


def check_origins(root, dump, policy, expected, finishing=False, installing_service=False):
    path = root / "etc/apt/apt.conf.d/50unattended-upgrades"
    content = path.read_text() if path.exists() else ""
    rules = re.findall(r'^Unattended-Upgrade::(Origins-Pattern|Allowed-Origins):: "([^"]*)";', dump, re.M | re.I)
    if policy == "fresh":
        return "install managed Debian origins"
    if policy == "resume" and not path.exists():
        if rules:
            raise ValueError("Administrator origins appeared during setup. Review pending update state.")
        return "resume managed Debian origins"
    managed = finishing or policy == "resume" or content.startswith("// Managed by Server.")
    if managed:
        patterns = re.findall(r'^\s*"([^"]+)";', expected, re.M)
        if (not patterns or content.strip() != expected.strip()
                or rules != [("Origins-Pattern", rule) for rule in patterns]):
            raise ValueError("Managed update origins changed or were overridden. Review 50unattended-upgrades "
                             "and apt-config dump before retrying.")
    if policy == "disabled":
        return "schedule disabled"
    if not rules or any(not value.strip() for _, value in rules):
        raise ValueError("Enabled updates require effective origins. Review apt-config dump.")
    if not installing_service:
        try:
            matched = output("/usr/bin/python3", "-I", "-B", "-c", ORIGIN_PROBE) == "matched"
        except subprocess.SubprocessError:
            matched = False
        if not matched:
            raise ValueError("Cannot verify Debian security origins with the installed updater. Review apt-config dump.")
    owner = "managed" if managed else "administrator"
    return owner + (" origins pending package installation" if installing_service else " origins match Debian security")


# APT invokes this hook under its installation lock with one archive per
# line. Keep dependencies automatic while checking their versions too.
PACKAGE_PROBE = """
import hashlib, subprocess, sys
rows = [subprocess.check_output(['/usr/bin/dpkg-deb', '--show', path.rstrip('\\n')])
        for path in sys.stdin]
if hashlib.sha256(b''.join(sorted(rows))).hexdigest() != sys.argv[1]:
    sys.exit('APT package versions changed. Repeat host-plan.')
"""


def transaction_versions(actions):
    versions = {}
    for line in actions:
        if not line.startswith("Inst "):
            continue
        match = re.match(r"Inst (\S+)(?: \[[^]]+\])? \(([^ )]+)", line)
        if not match or match[1] in versions:
            raise ValueError("Cannot determine proposed package versions. Review APT configuration.")
        versions[match[1]] = match[2]
    return versions


def check_versions(profile, versions):
    if profile != "app":
        return
    for package, minimum in (("podman", "5.4.2"), ("systemd", "257")):
        if package in versions:
            upstream = versions[package].split(":")[-1].rsplit("-", 1)[0]
            if subprocess.run(["dpkg", "--compare-versions", upstream, "ge", minimum], timeout=10).returncode:
                raise ValueError(f"Application hosts require {package} >= {minimum}. Review the installed "
                                 f"or proposed version {versions[package]} before preparation.")


def package_plan(missing):
    if not missing:
        return [], []
    memory_only = ["-o", "Dir::Cache::pkgcache=", "-o", "Dir::Cache::srcpkgcache="]
    policy = output("apt-cache", *memory_only, "policy", *missing)
    candidates = re.findall(r"^\s*Candidate: (?!\(none\))([^\s]+)", policy, re.M)
    if len(candidates) != len(missing):
        raise ValueError("Check Debian repositories and refresh APT indexes for " + ", ".join(missing))
    options = ["--no-remove", "--no-install-recommends", "install"]
    simulation = output("apt-get", *memory_only, "--simulate", *options, *missing)
    actions = [line for line in simulation.splitlines() if line.startswith(("Inst ", "Conf ", "Remv "))]
    versions = transaction_versions(actions)
    if not set(missing) <= versions.keys() or any(line.startswith("Remv ") for line in actions):
        raise ValueError("Review the proposed APT transaction.")
    rows = [f"{name.split(':')[0]}\t{version}\n" for name, version in versions.items()]
    digest = hashlib.sha256("".join(sorted(rows)).encode()).hexdigest()
    hook = "DPkg::Pre-Install-Pkgs::=/usr/bin/python3 -I -c " + shlex.quote(PACKAGE_PROBE) + " " + digest
    return ["-o", hook, *options, *(name + "=" + versions[name] for name in missing)], actions


def inspect(root, spec, verify, finishing=False, check_only=False, expected_origins="", expected_versions=None):
    if any(os.path.lexists(root / p) for p in GATEWAY) or gateway_policy(root):
        raise ValueError("Gateway or unfinished recovery detected. Resume gateway setup or server-restore, "
                         "or migrate to a fresh host.")
    model = root / "proc/device-tree/model"
    if (root / "etc/rpi-issue").exists():
        raise ValueError("Raspberry Pi OS requires separate qualification. Use Debian 13.")
    info = platform.freedesktop_os_release()
    arch = output("dpkg", "--print-architecture")
    platform_check(spec["profile"], info["ID"], info["VERSION_ID"], platform.machine(),
                   arch, output("getconf", "LONG_BIT"),
                   model.read_text() if model.exists() else "")
    if os.getuid() or (root / "proc/1/comm").read_text().strip() != "systemd" or not (root / "sys/fs/cgroup/cgroup.controllers").is_file():
        raise ValueError("Require root or noninteractive sudo, systemd as PID 1 and cgroup v2.")
    for directory in (root, root / "home", root / "var"):
        space = os.statvfs(directory)
        if not space.f_bavail or space.f_favail == 0:
            raise ValueError(f"No free space or inodes on {directory}.")
    packages = spec["packages"] + ["unattended-upgrades"]
    listing = output("dpkg-query", "-W", "-f=${Package} ${Architecture} ${db:Status-Status} ${Version}\\n")
    installed = {name: version for name, architecture, status, version in
                 (line.split() for line in listing.splitlines() if " installed " in line)
                 if architecture in (arch, "all") and name in packages}
    missing = sorted(set(packages) - installed.keys())
    specific = {package for check in spec["checks"].values() for package in check["packages"]}
    critical = sorted(set(missing) - specific)
    if verify and critical:
        raise ValueError("Missing runtime packages: " + ", ".join(critical))
    args, actions = package_plan([] if check_only or verify else missing)
    if expected_versions is not None and installed != expected_versions:
        raise ValueError("Installed runtime package versions differ from the reviewed plan. Repeat host-plan.")
    versions = installed | {name: v for name, v in transaction_versions(actions).items() if name in packages}
    check_versions(spec["profile"], versions)
    dump = output("apt-config", "dump")
    state = update_policy(root, dump, finishing)
    installing = not (check_only or verify) and "unattended-upgrades" in missing
    # Before starting a newly installed schedule, verify the files, origins
    # and unit enablement. The final check also requires running timers.
    units = update_units("resume" if finishing and not verify else state, installing)
    origins = check_origins(root, dump, state, expected_origins, finishing, installing)
    policy_digest = hashlib.sha256(json.dumps([dump, units, expected_origins], sort_keys=True).encode()).hexdigest()
    if verify:
        if state == "resume":
            raise ValueError("Incomplete automatic updates. Repeat host-apply.")
        if state == "fresh":
            raise ValueError("Review unattended-upgrades service and APT schedule.")
    return dict(policy=state, missing=missing, install_args=args, transaction=actions,
                versions=versions, units=units, origins=origins, policy_digest=policy_digest,
                free_bytes=space.f_bavail * space.f_frsize)


def main():
    module = AnsibleModule(argument_spec=dict(spec=dict(required=True, type="dict"), verify=dict(type="bool", default=False),
                                             expected_origins=dict(required=True, type="str"),
                                             expected_versions=dict(type="dict"),
                                             check_only=dict(type="bool", default=False),
                                             finishing=dict(type="bool", default=False)),
                           supports_check_mode=True)
    os.environ["LC_ALL"] = "C"
    try:
        report = inspect(Path("/"), module.params["spec"], module.params["verify"], module.params["finishing"],
                         module.params["check_only"], module.params["expected_origins"], module.params["expected_versions"])
    except (OSError, KeyError, ValueError, subprocess.SubprocessError) as error:
        module.fail_json(msg=str(error))
    module.exit_json(changed=False, **report)


if __name__ == "__main__":
    main()
