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

from cli_output import configure_colors, notice, progress
from gateway import (confirm_operation, endpoint, inventory_servers, known_host_name, require_gateway, select_server, server_choices,
                     ssh_args, ssh_port, update_trust, valid_host)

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
    "server-ipv6-status": "server_ipv6.yml",
    "server-ipv6-disable": "server_ipv6.yml",
    "server-ipv6-restore": "server_ipv6.yml",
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


def run(*args, operation=None, **kwargs):
    # DNS upgrades also report elapsed time in redirected logs, as before.
    # Avoid writing over Ansible's client protection and confirmation prompts.
    may_prompt = operation == "vpn-client-add" or (
        operation in {"server-hardening", "server-ipv6-disable", "server-ipv6-restore", "vpn-firewall-setup", "dnsfilter-rollback", "dnsfilter-rollback-resolvers"}
        and not os.environ.get("WG_CONFIRM")
    )
    if operation and not may_prompt and (sys.stderr.isatty() or operation == "dnsfilter-upgrade"):
        label = "DNS upgrade" if operation == "dnsfilter-upgrade" else operation
        progress(f"{label} · starting Ansible…")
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
                    notice(f"{label} · {minutes}m {seconds:02d}s elapsed · waiting for Ansible. "
                           "Keep this terminal open.", file=sys.stderr)
        if code:
            raise subprocess.CalledProcessError(code, args)
        return subprocess.CompletedProcess(args, code)
    return subprocess.run(args, check=True, **kwargs)


def prompt(label, variable=None, default=""):
    if variable is not None and variable in os.environ:
        return os.environ[variable]
    return input(label) or default


def ask_dnsfilter():
    label = ("Use DNS filtering for VPN clients? Yes enables filtering, no switches to external DNS. "
             "Enter keeps the current route (new gateway: external DNS). [y/n/keep]: ")
    while True:
        answer = prompt(label, "DNSFILTER").strip().lower()
        if answer == "keep" or (not answer and "DNSFILTER" not in os.environ):
            return None
        if answer in {"y", "yes"}:
            return True
        if answer in {"n", "no"}:
            return False
        if "DNSFILTER" in os.environ:
            raise ValueError("DNSFILTER must be yes or no, or keep")
        notice("Answer yes, no or press Enter to keep the current DNS route.", "warning")


def ask_resolver():
    while True:
        resolver = prompt("External DNS (Enter keeps the current external resolver or uses 1.1.1.1): ",
                          "DNS_SERVER").strip()
        if not resolver and "DNS_SERVER" not in os.environ:
            return None
        try:
            return str(ipaddress.IPv4Address(resolver))
        except ipaddress.AddressValueError:
            message = "DNS_SERVER must be an IPv4 address such as 9.9.9.9."
            if "DNS_SERVER" in os.environ or not sys.stdin.isatty():
                raise ValueError(message) from None
            notice(message, "warning", file=sys.stderr)


def init():
    path = Path(INVENTORY)
    if path.stat().st_size:
        raise ValueError("Refusing to overwrite an existing inventory")
    host = prompt("Server host: ")
    user = prompt("SSH username (default: root): ", default="root")
    if not valid_host(host) or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]*", user):
        raise ValueError("Invalid hostname or SSH username")
    while True:
        try:
            port = ssh_port(prompt("SSH port (default: 22): ", default="22"))
            break
        except ValueError as error:
            notice(str(error), "warning")
    path.write_text(f"[servers]\nvpn ansible_host={host} ansible_user={user} ansible_port={port}\n")
    notice("Inventory created. Run make trust-host with the server's fingerprint from a trusted source.", "success")


def servers():
    return inventory_servers(INVENTORY, run)


def update_known_hosts(trust, extra=()):
    server = command_target(extra)
    if not trust:
        confirm_operation(server, "clean_known_hosts", "Remove saved SSH trust. Verify the fingerprint again before reconnecting.",
                          scripted=True)
    update_trust(trust, KNOWN_HOSTS, server, run)


def monitor(dnsfilter_only=False, follow=True, extra=()):
    server = command_target(extra)
    name, host, _, variables = server
    args = ssh_command(server)
    user = variables["ansible_user"]
    print(f"{'Following logs for' if follow else 'Recent logs for'} {name} ({endpoint(server)})", flush=True)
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


def check_ssh(extra=()):
    server = command_target(extra)
    if server[3].get("server_profile") in ("app", "pi"):
        from host_profiles import resolve
        resolve(server)
    name, host, _, variables = server
    args = ssh_command(server)
    user = variables["ansible_user"]
    progress(f"Checking SSH and administrator access on {name} ({endpoint(server)})…")
    run(*args, host, "true" if user == "root" else "sudo -n true")
    notice(f"Verified key-only SSH and required administrator access: {name} ({endpoint(server)})", "success")


def target_options(extra):
    """Preserve the documented --limit alias syntax without allowing a second target."""
    requested = None
    options = []
    args = iter(extra)
    for arg in args:
        if arg == "--":
            options.extend((arg, *args))
            break
        # Ansible accepts attached and grouped short options, e.g. -Clvpn.
        # Extract the selector without losing flags such as --check.
        short = re.fullmatch(r"-([vkbKCDJ]*)l(.*)", arg)
        if short:
            flags, value = short.groups()
            if flags:
                options.append("-" + flags)
            alias = value.removeprefix("=") if value else next(args, "")
        elif arg.partition("=")[0] in ("--lim", "--limi", "--limit"):
            # Normalize unambiguous long forms before checking WG_SERVER.
            _, attached, value = arg.partition("=")
            alias = value if attached else next(args, "")
        else:
            options.append(arg)
            continue
        if requested is not None:
            raise ValueError("Choose only one server.")
        requested = alias
    return requested, options


def playbook_target(extra):
    requested, options = target_options(extra)
    return select_server(servers(), requested), options


def command_target(extra):
    requested, options = target_options(extra)
    if options:
        raise ValueError("Only --limit ALIAS is supported for this command.")
    return select_server(servers(), requested)


def confirm_removal(server, client):
    name = server[0]
    if not client or not client.isprintable():
        raise ValueError("Enter a client name before confirming removal.")
    expected = f"{name}/{client}"
    answer = os.environ.get("WG_CONFIRM_REMOVE")
    if answer is None:
        if not sys.stdin.isatty():
            raise ValueError(f"Revocation requires confirmation. Set WG_CONFIRM_REMOVE={expected} to confirm.")
        notice(f"Revoke {client!r} on {name} ({endpoint(server)})? "
               "This disconnects the device and deletes its server files.", "warning")
        answer = input(f"Type {expected} to confirm, or Enter to cancel: ").strip()
    if answer != expected:
        raise ValueError("Revocation cancelled. No changes made.")
    return expected


def removal_environment(server, client, extra):
    """Allow previews and verbosity without letting extra vars replace the confirmed client."""
    preview = False
    for option in extra:
        if option in ("--check", "--diff", "--verbose"):
            preview |= option == "--check"
        elif re.fullmatch(r"-[CDv]+", option):
            preview |= "C" in option
        else:
            raise ValueError("Use CLIENT_NAME, --limit and optional --check, --diff or -v for vpn-client-remove.")
    env = os.environ.copy()
    if preview:
        env.pop("WG_CONFIRM_REMOVE", None)
    else:
        env["WG_CONFIRM_REMOVE"] = confirm_removal(server, client)
    return env


def check_syntax(path):
    # The progress line already names the playbook. Suppress only the duplicate
    # success line, keeping stderr live and forwarding unexpected stdout.
    args = ("ansible-playbook", "-i", "servers,", "--syntax-check", str(path))
    if os.environ.get("WG_COMPACT") != "1":
        return run(*args)
    result = subprocess.run(args, stdout=subprocess.PIPE, text=True)
    if result.returncode or result.stdout.strip() != f"playbook: {path}":
        print(result.stdout, end="", flush=True)
    result.check_returncode()


def main(command, extra):
    if command == "deploy-export":
        from deploy_export import export
        if extra != ["--stdout"]:
            raise ValueError("Only --stdout is supported.")
        export(inventory_servers(INVENTORY, lambda *a, **kw: run(*a, stderr=subprocess.PIPE, **kw)), KNOWN_HOSTS)
        return
    if command in {"host-plan", "host-apply", "host-check"}:
        from host_profiles import execute
        server = command_target(extra)
        try:
            execute(command, server, lambda: command_target(["--limit", server[0]]), run, KNOWN_HOSTS)
        except (ValueError, OSError, subprocess.SubprocessError):
            notice(f"Readiness unverified. Review the failed step and SSH access. Completed changes remain. "
                   f"Retry WG_SERVER={server[0]} make {command}.", "warning", file=sys.stderr)
            raise
        return
    if command in {"server-security-scan", "server-osv-scan", "podman-osv-scan"}:
        from security_collect import collect
        collect(command, command_target(extra), ssh_command)
        return
    if command in {"server-backup", "server-backup-verify", "server-restore",
                   "dnsfilter-renewal-setup", "dnsfilter-renew", "dnsfilter-renewal-disable"}:
        if command == "server-backup-verify" and extra:
            raise ValueError("Offline backup verification takes no server or arguments.")
        if command != "dnsfilter-renew" and not sys.stdin.isatty():
            raise ValueError(f"Run make {command} in an interactive terminal")
        server = None if command == "server-backup-verify" else command_target(extra)
        if server is not None:
            require_gateway(server)
        if command.startswith("server-"):
            from server_backup import manage
            manage(command, server, ssh_command, INVENTORY)
        else:
            from controller_renewal import renewal
            renewal(command, server, ssh_command)
    elif command in {"dnsfilter-update-resolvers", "dnsfilter-rollback-resolvers"}:
        action = "refresh" if command == "dnsfilter-update-resolvers" else "rollback"
        server, extra = playbook_target(extra)
        require_gateway(server)
        run("ansible-playbook", "-i", INVENTORY, "wireguard_resolvers.yml", "--limit", server[0],
            "--extra-vars", json.dumps({"dnsfilter_resolver_action": action}), *extra, operation=command)
    elif command == "dnsfilter-admin-setup":
        from dnsfilter_admin import configure
        server = command_target(extra)
        require_gateway(server)
        configure(server, ssh_command, INVENTORY)
    elif command in PLAYBOOKS:
        server, extra = playbook_target(extra)
        if command.startswith(("vpn-", "dnsfilter-")) or command == "server-hardening":
            require_gateway(server)
        if command == "vpn-server-setup":
            settings = {"dnsfilter_enabled": ask_dnsfilter()}
            if settings["dnsfilter_enabled"] and "DNSFILTER_MODE" in os.environ:
                mode = os.environ["DNSFILTER_MODE"].strip().lower()
                if mode not in ("full", "lightweight"):
                    raise ValueError("DNSFILTER_MODE must be full or lightweight")
                settings["dnsfilter_mode"] = mode
            if settings["dnsfilter_enabled"] is None:
                settings = {"wireguard_keep_dns": True}
            elif not settings["dnsfilter_enabled"]:
                resolver = ask_resolver()
                if resolver:
                    settings["dns_server"] = resolver
                else:
                    settings["wireguard_keep_resolver"] = True
        args = ["ansible-playbook", "-i", INVENTORY, PLAYBOOKS[command], "--limit", server[0]]
        if command in {"vpn-client-add", "vpn-client-remove", "vpn-client-qrcode"}:
            os.environ["CLIENT_NAME"] = client = prompt("Client name: ", "CLIENT_NAME")
            if command == "vpn-client-remove":
                env = removal_environment(server, client, extra)
                return run(*args, *extra, operation=command, env=env)
        if command == "vpn-server-setup":
            args.extend(["--extra-vars", json.dumps(settings)])
        if command.startswith("server-ipv6-"):
            args.extend(["--extra-vars", json.dumps({"server_ipv6_action": command.removeprefix("server-ipv6-")})])
        if command in {"enable-auto-upgrades", "disable-auto-upgrades"}:
            args.extend(["--extra-vars", json.dumps({"enabled": "yes" if command == "enable-auto-upgrades" else "no"})])
        if command in DNSFILTER_RELEASES:
            args.extend(["--extra-vars", json.dumps({"dnsfilter_action": DNSFILTER_RELEASES[command]})])
        if command in DNSFILTER_CHANGES:
            args.extend(["--extra-vars", json.dumps({"dnsfilter_action": "update", **DNSFILTER_CHANGES[command]})])
        run(*args, *extra, operation=command)
    elif command == "playbook":
        if not extra:
            raise ValueError("Usage: scripts/container playbook PLAYBOOK.yml [ANSIBLE_ARGS...]")
        server, extra = playbook_target(extra)
        # Generic playbooks accept arbitrary extra vars, including profile and
        # connection overrides. Runtime hosts use the restricted commands.
        require_gateway(server)
        # A limit after Ansible's end-of-options marker is a filename.
        index = extra.index("--") if "--" in extra else len(extra)
        extra[index:index] = ["--limit", server[0]]
        run("ansible-playbook", "-i", INVENTORY, *extra)
    elif command == "test":
        run(sys.executable, "-m", "unittest", "discover", "-s", "tests", "-v", *extra)
    elif command == "dnsfilter-test":
        run(sys.executable, "tests/test_dnsfilter_integration.py", *extra)
    elif command == "syntax-check":
        paths = sorted((*ROOT.glob("server_*.yml"), *ROOT.glob("wireguard_*.yml")))
        for index, path in enumerate(paths, 1):
            progress(f"[{index}/{len(paths)}] Checking {path.name}…")
            check_syntax(path)
        progress(f"Syntax checks passed for {len(paths)} playbooks.", "success")
    elif command == "audit":
        run("pip-audit", "--strict", "--require-hashes", "-r", "locks/requirements-dev.lock", *extra)
    elif command == "deps-check":
        run(sys.executable, "scripts/dependency_lock.py", "check")
        run(sys.executable, "-m", "pip", "check")
    elif command == "check-auto-upgrades":
        server = command_target(extra)
        # A deliberately disabled service is inactive. Still report a failed unit or missing package.
        status = ("systemctl status unattended-upgrades --no-pager || "
                  "(test \"$(systemctl show -p LoadState --value unattended-upgrades)\" = loaded && "
                  "test \"$(systemctl show -p ActiveState --value unattended-upgrades)\" = inactive && "
                  "apt-config dump | grep -Fx 'APT::Periodic::Unattended-Upgrade \"0\";')")
        checks = (("APT schedule", "apt-config dump | grep 'APT::Periodic'"), ("unattended-upgrades service", status))
        for index, (label, shell_command) in enumerate(checks, 1):
            progress(f"[{index}/{len(checks)}] Checking {label} on {server[0]}…")
            run("ansible", "-i", INVENTORY, "servers", "--limit", server[0], "-b", "-m", "ansible.builtin.shell", "-a", shell_command)
    elif command in {"menu-servers", "server-list"}:
        if extra:
            raise ValueError(f"{command} takes no arguments")
        for alias, server in server_choices(servers()).items():
            print(f"{alias}\t{endpoint(server)}")
    elif command == "renewal-select":
        print(command_target(extra)[0])
    elif command == "menu-select":
        if extra not in ([], ["--switch"]):
            raise ValueError("Use menu-select [--switch]")
        server = select_server(servers(), menu=True, switch=bool(extra))
        if os.environ.get("WG_WIZARD") == "vpn":
            require_gateway(server)
        if os.environ.get("WG_WIZARD") == "host":
            from host_profiles import resolve
            resolve(server)
        print(f"{server[0]}\t{endpoint(server)}")
    elif command == "host-init":
        from host_profiles import initialize
        initialize(Path(INVENTORY))
    elif command == "init":
        init()
    elif command == "check-ssh":
        check_ssh(extra)
    elif command in {"trust-host", "clean_known_hosts"}:
        update_known_hosts(trust=command == "trust-host", extra=extra)
    elif command == "vpn-monitor":
        monitor(extra=extra)
    elif command in {"dnsfilter-logs", "dnsfilter-monitor"}:
        monitor(dnsfilter_only=True, follow=command == "dnsfilter-monitor", extra=extra)
    else:
        raise ValueError(f"Unknown command: {command}")


def failure_hint(command, error):
    # SSH and Ansible arguments and captured output can contain private settings.
    program = error.cmd[0] if isinstance(error.cmd, (list, tuple)) and error.cmd else error.cmd
    if program == "ansible-inventory":
        return "Check the inventory path and the [servers] entries."
    if program == "ssh" and error.returncode == 255:
        return "Check the endpoint with make server-list, the verified host key and the keys loaded in your SSH agent."
    if command == "check-ssh":
        return "Check the SSH account and passwordless sudo for non-root users."
    if command in {"server-hardening", "server-ipv6-disable", "server-ipv6-restore", "vpn-firewall-setup"}:
        return "Keep console access open and verify SSH access before retrying. See docs/OPERATIONS.md."
    if program in ("ansible", "ansible-playbook") and error.returncode == 4:
        return "If Ansible reported UNREACHABLE, run make check-ssh for the same server."
    if command == "vpn-check":
        return "Run make vpn-debug for the full diagnostic report."
    if command == "vpn-debug":
        return "Review the failed checks above and run make vpn-server-status for the same server."
    if command == "dnsfilter-test":
        return "Review the local DNS test output above. This test uses an isolated controller."
    if command in {"dnsfilter-renew", "dnsfilter-renewal-setup"}:
        return "Check the controller SSH agent and gateway access. Retry make dnsfilter-renew after a failed transfer."
    if command == "dnsfilter-check-update":
        return "Review the release check above before running make dnsfilter-upgrade."
    if command.startswith("dnsfilter-"):
        return "Check the filter with make dnsfilter-logs for the same server."
    if program in ("ansible", "ansible-playbook"):
        return "Review the failed Ansible task above before retrying."
    return "Review the command output above."


def configure_output():
    """Only the launcher opts interactive, built-in commands into compact output."""
    configure_colors()
    if os.environ.get("WG_COMPACT") != "1":
        return
    os.environ.update(
        ANSIBLE_CALLBACK_PLUGINS=str(ROOT / "callback_plugins"),
        ANSIBLE_STDOUT_CALLBACK="vpn_summary" if os.environ.get("WG_VPN_SUMMARY") == "1" else "server_compact",
        ANSIBLE_DISPLAY_SKIPPED_HOSTS="false",
        ANSIBLE_DISPLAY_INCLUDED_HOSTS="false",
        # The pinned Ansible imports DSA on every startup, even for inventory
        # reads. Match only that dependency notice. Keep other warnings visible.
        PYTHONWARNINGS="ignore:DSA is deprecated and support will be removed in a future release. "
                       "Use a more modern signature algorithm.::ansible._internal._ssh._ssh_agent",
    )


def entrypoint(command, extra):
    try:
        Path("/tmp/wireguard").mkdir(mode=0o700, exist_ok=True)
        main(command, extra)
    except KeyboardInterrupt:
        notice(f"Interrupted {command}. Check the server state before repeating any changes.", "warning", file=sys.stderr)
        return 130
    except subprocess.CalledProcessError as error:
        code = error.returncode
        reason = f"signal {-code}" if code < 0 else f"exit {code}"
        notice(f"{command} failed ({reason}). {failure_hint(command, error)}", "error", file=sys.stderr)
        return 128 - code if code < 0 else code
    except subprocess.TimeoutExpired:
        notice(f"{command} timed out. Check access and retry.", "error", file=sys.stderr)
        return 1
    except EOFError:
        notice(f"{command} needs more input. Run it in an interactive terminal or supply the required inputs.",
               "error", file=sys.stderr)
        return 1
    except (ValueError, OSError) as error:
        notice(f"{command}: {error}", "error", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    os.chdir(ROOT)
    configure_output()
    sys.exit(entrypoint(sys.argv[1], sys.argv[2:]))
