"""Container-side commands; host Make targets never execute Python or Ansible."""

import ipaddress
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import time

from gateway import inventory_servers, known_host_name, select_server, ssh_args, update_trust, valid_host

ROOT = Path(__file__).resolve().parents[1]
INVENTORY = "/run/wireguard/inventory.ini"
KNOWN_HOSTS = Path("/run/wireguard/known_hosts")
PLAYBOOKS = {
    "vpn-server-setup": "wireguard_server_setup.yml",
    "vpn-server-status": "wireguard_server_status.yml",
    "vpn-firewall-setup": "server_firewall_setup.yml",
    "vpn-client-add": "wireguard_client_add.yml",
    "vpn-client-remove": "wireguard_client_remove.yml",
    "vpn-client-qrcode": "wireguard_client_qrcode.yml",
    "vpn-client-list": "wireguard_client_list.yml",
    "vpn-check": "server_debug_vpn.yml",
    "vpn-debug": "server_debug_vpn.yml",
    "server-hardening": "server_hardening.yml",
    "enable-auto-upgrades": "server_toggle_autoupgrades.yml",
    "disable-auto-upgrades": "server_toggle_autoupgrades.yml",
    "dnsfilter-status": "wireguard_dnsfilter.yml",
}
DNSFILTER_RELEASES = {f"dnsfilter-{action}": action for action in ("check-update", "upgrade", "rollback")}
PLAYBOOKS.update({command: "wireguard_dnsfilter.yml" for command in DNSFILTER_RELEASES})
DNSFILTER_CHANGES = {
    f"dnsfilter-{action}-{category}": {"dnsfilter_category": category, "dnsfilter_value": action == "enable"}
    for category in ("ads", "porn", "malware") for action in ("enable", "disable")
}
PLAYBOOKS.update({command: "wireguard_dnsfilter.yml" for command in DNSFILTER_CHANGES})


def run(*args, report_elapsed=False, **kwargs):
    if report_elapsed:
        # Keep Ansible's terminal and exit status. Only the remote module knows
        # which phase is active, so don't imply that a cutover has happened.
        started = time.monotonic()
        with subprocess.Popen(args, **kwargs) as process:
            while True:
                try:
                    code = process.wait(timeout=30)
                    break
                except subprocess.TimeoutExpired:
                    minutes, seconds = divmod(int(time.monotonic() - started), 60)
                    print(f"DNS upgrade · {minutes}m {seconds:02d}s elapsed · waiting for Ansible. "
                          "Keep this terminal open.", file=sys.stderr, flush=True)
        if code:
            raise subprocess.CalledProcessError(code, args)
        return subprocess.CompletedProcess(args, code)
    return subprocess.run(args, check=True, **kwargs)


def prompt(label, variable=None, default=""):
    if variable is not None and variable in os.environ:
        return os.environ[variable]
    return input(label) or default


def ask_dnsfilter():
    label = "Use dnsfilter for all VPN clients (keep saved policy, new installs include ads, malware, SQLite and a VPN dashboard)? [y/N]: "
    while True:
        answer = prompt(label, "DNSFILTER", "no").strip().lower()
        if answer in {"y", "yes"}:
            return True
        if answer in {"n", "no"}:
            return False
        if "DNSFILTER" in os.environ:
            raise ValueError("DNSFILTER must be yes or no")
        print("Please answer yes or no.")


def init():
    path = Path(INVENTORY)
    if path.stat().st_size:
        raise ValueError("Refusing to overwrite an existing inventory")
    host = prompt("Server host: ")
    user = prompt("SSH username (default: root): ", default="root")
    port = int(prompt("SSH port (default: 22): ", default="22"))
    if not valid_host(host) or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]*", user) or not 1 <= port <= 65535:
        raise ValueError("Invalid hostname, username or SSH port")
    path.write_text(f"[servers]\nvpn ansible_host={host} ansible_user={user} ansible_port={port}\n")
    print("Inventory created. Run make trust-host with the server's fingerprint from a trusted source.")


def servers():
    return inventory_servers(INVENTORY, run)


def update_known_hosts(trust):
    update_trust(trust, KNOWN_HOSTS, servers, run)


def monitor(dnsfilter_only=False, follow=True):
    server = servers()[0]
    name, host, port, variables = server
    args = ssh_command(server)
    user = variables["ansible_user"]
    print(f"{'Following logs for' if follow else 'Recent logs for'} {name} ({host}:{port})", flush=True)
    if sys.stdin.isatty():
        args.append("-t")
    journal = ["journalctl", "--no-pager", "--output=short-iso", "--lines=100"]
    if follow:
        journal.append("--follow")
    # Podman's conmon may use a separate systemd scope. Include its journal
    # records explicitly, retaining logs from containers removed after restart.
    journal.extend(["_SYSTEMD_UNIT=wireguard-dnsfilter.service", "+", "CONTAINER_NAME=wireguard-dnsfilter"])
    if not dnsfilter_only:
        journal.extend(["+", "_SYSTEMD_UNIT=wg-quick@wg0.service"])
    if user != "root":
        journal[:0] = ["sudo", "-n", "--"]
    args.extend([host, shlex.join(journal)])
    os.execvp(args[0], args)


def ssh_command(server):
    return ssh_args(server, KNOWN_HOSTS)


def check_ssh():
    for server in servers():
        name, host, port, variables = server
        args = ssh_command(server)
        user = variables["ansible_user"]
        run(*args, host, "true" if user == "root" else "sudo -n true")
        print(f"Verified key-only SSH and required administrator access: {name} ({host}:{port})")


def main(command, extra):
    if command in {"server-backup", "server-backup-verify", "server-restore",
                   "dnsfilter-renewal-setup", "dnsfilter-renew", "dnsfilter-renewal-disable"}:
        from dnsfilter_admin import renewal
        if extra or not sys.stdin.isatty():
            raise ValueError(f"Run make {command} in an interactive terminal without arguments")
        server = None if command == "server-backup-verify" else select_server(servers())
        if command.startswith("server-"):
            from server_backup import manage
            manage(command, server, ssh_command, INVENTORY)
        else:
            renewal(command, server, ssh_command, INVENTORY)
    elif command in {"dnsfilter-update-resolvers", "dnsfilter-rollback-resolvers"}:
        action = "refresh" if command == "dnsfilter-update-resolvers" else "rollback"
        run("ansible-playbook", "-i", INVENTORY, "wireguard_resolvers.yml",
            "--extra-vars", json.dumps({"dnsfilter_resolver_action": action}), *extra)
    elif command == "dnsfilter-admin-setup":
        from dnsfilter_admin import configure
        if extra:
            raise ValueError("Use make dnsfilter-admin-setup without additional playbook arguments")
        configure(servers(), ssh_command, INVENTORY)
    elif command in PLAYBOOKS:
        args = ["ansible-playbook", "-i", INVENTORY, PLAYBOOKS[command]]
        if command in {"vpn-client-add", "vpn-client-remove", "vpn-client-qrcode"}:
            os.environ["CLIENT_NAME"] = prompt("Client name: ", "CLIENT_NAME")
        if command == "vpn-server-setup":
            settings = {"dnsfilter_enabled": ask_dnsfilter()}
            if settings["dnsfilter_enabled"] and "DNSFILTER_MODE" in os.environ:
                mode = os.environ["DNSFILTER_MODE"].strip().lower()
                if mode not in ("full", "lightweight"):
                    raise ValueError("DNSFILTER_MODE must be full or lightweight")
                settings["dnsfilter_mode"] = mode
            if not settings["dnsfilter_enabled"]:
                settings["dns_server"] = str(ipaddress.IPv4Address(prompt("DNS server (default: 1.1.1.1): ", "DNS_SERVER", "1.1.1.1")))
            args.extend(["--extra-vars", json.dumps(settings)])
        if command in {"enable-auto-upgrades", "disable-auto-upgrades"}:
            args.extend(["--extra-vars", json.dumps({"enabled": "yes" if command == "enable-auto-upgrades" else "no"})])
        if command in DNSFILTER_RELEASES:
            args.extend(["--extra-vars", json.dumps({"dnsfilter_action": DNSFILTER_RELEASES[command]})])
        if command in DNSFILTER_CHANGES:
            args.extend(["--extra-vars", json.dumps({"dnsfilter_action": "update", **DNSFILTER_CHANGES[command]})])
        if command == "dnsfilter-upgrade":
            run(*args, *extra, report_elapsed=True)
        else:
            run(*args, *extra)
    elif command == "playbook":
        if not extra:
            raise ValueError("Usage: scripts/container playbook PLAYBOOK.yml [ANSIBLE_ARGS...]")
        run("ansible-playbook", "-i", INVENTORY, *extra)
    elif command == "test":
        run(sys.executable, "-m", "unittest", "discover", "-s", "tests", "-v", *extra)
    elif command == "dnsfilter-test":
        run(sys.executable, "tests/test_dnsfilter_integration.py", *extra)
    elif command == "syntax-check":
        for path in sorted((*ROOT.glob("server_*.yml"), *ROOT.glob("wireguard_*.yml"))):
            run("ansible-playbook", "-i", "localhost,", "--syntax-check", str(path))
    elif command == "audit":
        run("pip-audit", "--strict", "--require-hashes", "-r", "locks/requirements-dev.lock", *extra)
    elif command == "deps-check":
        run(sys.executable, "scripts/dependency_lock.py", "check")
        run(sys.executable, "-m", "pip", "check")
    elif command == "check-auto-upgrades":
        for shell_command in ("apt-config dump | grep 'APT::Periodic'", "systemctl status unattended-upgrades --no-pager"):
            run("ansible", "-i", INVENTORY, "servers", "-b", "-m", "ansible.builtin.shell", "-a", shell_command)
    elif command == "init":
        init()
    elif command == "check-ssh":
        check_ssh()
    elif command in {"trust-host", "clean_known_hosts"}:
        update_known_hosts(trust=command == "trust-host")
    elif command == "vpn-monitor":
        monitor()
    elif command in {"dnsfilter-logs", "dnsfilter-monitor"}:
        monitor(dnsfilter_only=True, follow=command == "dnsfilter-monitor")
    else:
        raise ValueError(f"Unknown command: {command}")


if __name__ == "__main__":
    os.chdir(ROOT)
    try:
        Path("/tmp/wireguard").mkdir(mode=0o700, exist_ok=True)
        main(sys.argv[1], sys.argv[2:])
    except KeyboardInterrupt:
        sys.exit(130)
    except subprocess.CalledProcessError as error:
        sys.exit(error.returncode)
    except (ValueError, OSError, EOFError) as error:
        sys.exit(str(error))
