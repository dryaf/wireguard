"""Inventory selection, host trust and verified SSH transport for the controller."""

import ipaddress
import json
import os
import sys
from pathlib import Path
import re
import shlex
import subprocess
import tempfile

from cli_output import notice


def valid_host(host):
    if not re.fullmatch(r"[A-Za-z0-9_.:%-]+", host):
        return False
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return len(host) <= 253 and all(
            re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", part)
            for part in host.rstrip(".").split(".")
        )


def ssh_port(value):
    text = str(value).strip()
    if not re.fullmatch(r"[0-9]{1,5}", text) or not 1 <= int(text) <= 65535:
        raise ValueError("Enter an SSH port between 1 and 65535 using digits only.")
    return int(text)


def confirm(question):
    while True:
        answer = input(f"{question} [y/N]: ").strip().lower()
        if answer in ("yes", "y"):
            return True
        if answer in ("no", "n", ""):
            return False
        notice("Please answer yes or no.", "warning")


def confirm_operation(server, action, effect, *, scripted=False):
    """Match one action on one inventory alias. Never accept a blanket yes."""
    expected = f"{action}/{server[0]}"
    answer = os.environ.get("WG_CONFIRM") if scripted else None
    if answer is None:
        if not sys.stdin.isatty():
            hint = f"Set WG_CONFIRM={expected} for this command." if scripted else "Use an interactive terminal."
            raise ValueError(f"Confirmation required. {hint}")
        notice(f"{effect} Server {server[0]} ({endpoint(server)}).", "warning")
        answer = input(f"Type {expected} to confirm or press Enter to cancel: ")
    if answer != expected:
        raise ValueError(f"Cancelled. Expected {expected}.")


def inventory_servers(inventory_path, run):
    result = run("ansible-inventory", "-i", inventory_path, "--list", text=True, stdout=subprocess.PIPE)
    inventory = json.loads(result.stdout)
    names, visited = set(), set()

    def visit(group):
        if group in visited:
            return
        visited.add(group)
        data = inventory.get(group, {})
        names.update(data.get("hosts", []))
        for child in data.get("children", []):
            visit(child)

    visit("servers")
    if not names:
        raise ValueError("The inventory contains no hosts in the servers group")
    result = []
    for name in sorted(names):
        variables = inventory.get("_meta", {}).get("hostvars", {}).get(name, {})
        host = str(variables.get("ansible_host", name))
        if name in inventory:
            raise ValueError(f"Inventory alias {name} is also a group. Use a unique server alias.")
        try:
            port = ssh_port(variables.get("ansible_port", 22))
        except ValueError as error:
            raise ValueError(f"Invalid ansible_port for {name}. {error}") from None
        if not valid_host(host):
            raise ValueError(f"Invalid SSH endpoint for {name}")
        result.append((name, host, port, variables))
    return result


def valid_alias(name):
    return name not in ("all", "ungrouped") and re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]*", name) is not None


def endpoint(server):
    _, host, port, _ = server
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def server_choices(servers):
    if not servers:
        raise ValueError("The inventory contains no hosts in the servers group")
    choices = {}
    for server in servers:
        name = server[0]
        if not valid_alias(name) or name in choices:
            raise ValueError("Invalid server alias in inventory. Use unique names such as vpn or staging.")
        choices[name] = server
    return choices


def prompt_server(choices, *, menu):
    # The menu captures stdout for the selected alias and endpoint.
    numbered = {}
    for index, (alias, server) in enumerate(choices.items(), 1):
        numbered[str(index)] = alias
        print(f"  {index:2}  {alias}  ({endpoint(server)})", file=sys.stderr)
    print("  Enter a number or exact alias. Use @alias for numeric names or shortcut keys.", file=sys.stderr)
    while True:
        notice("  Select server (Enter/b cancels, q quits): ", end="", file=sys.stderr)
        answer = input().strip()
        if answer.lower() == "q" and menu:
            raise SystemExit(10)  # Tell the parent menu to quit.
        if answer.lower() in ("", "b", "q"):
            raise ValueError("Server selection cancelled.")
        if answer.startswith("@"):
            alias = answer[1:]
        elif answer in numbered and answer in choices and numbered[answer] != answer:
            notice(f"  Ambiguous choice. Type @{answer} or @{numbered[answer]}.", "warning", file=sys.stderr)
            continue
        else:
            alias = numbered.get(answer, answer)
        if alias in choices:
            return alias
        notice("  Choose a listed number or alias.", "warning", file=sys.stderr)


def select_server(servers, requested=None, *, menu=False, switch=False):
    choices = server_choices(servers)
    configured = None if switch else os.environ.get("WG_SERVER")
    if requested is not None and configured is not None and requested != configured:
        raise ValueError("WG_SERVER and --limit must select the same server.")
    name = requested if requested is not None else configured
    if name is None and len(choices) == 1 and not switch:
        name = next(iter(choices))
    if name is None:
        if not menu and not sys.stdin.isatty():
            raise ValueError(f"Choose one server with WG_SERVER. Available servers: {', '.join(choices)}")
        name = prompt_server(choices, menu=menu)
    if name not in choices:
        raise ValueError(f"Choose one server by its inventory alias: {', '.join(choices)}")
    server = choices[name]
    expected = os.environ.get("WG_MENU_ENDPOINT")
    if not switch and expected is not None and expected != endpoint(server):
        raise ValueError(f"The SSH address or port for {name} changed. Press s to select the server again.")
    if not menu and expected is None and sys.stdin.isatty():
        notice(f"  Selected server: {name} ({endpoint(server)})", file=sys.stderr)
    return server


def require_gateway(server):
    if server[3].get("server_profile", "vpn") != "vpn":
        raise ValueError("Select an unprofiled or VPN gateway. Runtime hosts cannot be converted in place.")


def gateway_command(server, ssh_command, *args):
    sudo = [] if server[3]["ansible_user"] == "root" else ["sudo", "-n", "--"]
    return [*ssh_command(server), "-T", server[1], shlex.join([*sudo, *args])]


def known_host_name(host, port):
    return host if port == 22 else f"[{host}]:{port}"


def fingerprint_from_console(value):
    """Accept a SHA-256 token or one RSA ssh-keygen fingerprint line."""
    value = value.strip()
    fields = value.split()
    fingerprint = ""
    if "\n" not in value and "\r" not in value and value.count("SHA256:") == 1:
        if len(fields) == 1:
            fingerprint = fields[0]
        elif len(fields) >= 3 and fields[0].isdigit() and fields[-1] == "(RSA)":
            # Only the fingerprint field carries trust. Never search the comment
            # for a matching value or accept several pasted fingerprint records.
            fingerprint = fields[1]
    if not re.fullmatch(r"SHA256:[A-Za-z0-9+/]{43}", fingerprint):
        raise ValueError("Invalid fingerprint format: paste the SHA256:... value or one full RSA "
                         "fingerprint line from the server console; known_hosts was not changed")
    return fingerprint


def update_trust(trust, known_hosts, server, run):
    # ssh-keygen replaces files by renaming. Work on a temporary copy because
    # the persistent known_hosts file is an individual bind mount.
    with tempfile.TemporaryDirectory() as temporary:
        destination = Path(temporary) / "known_hosts"
        destination.write_bytes(known_hosts.read_bytes())
        name, host, port, _ = server
        keys = ""
        if trust:
            keys = run("ssh-keyscan", "-T", "10", "-p", str(port), "-t", "rsa", host,
                       text=True, stdout=subprocess.PIPE).stdout
            if not keys.strip():
                raise ValueError(f"No RSA host key received from {name}")
            candidate = Path(temporary) / "candidate"
            candidate.write_text(keys)
            fingerprints = run("ssh-keygen", "-E", "sha256", "-lf", str(candidate), text=True, stdout=subprocess.PIPE).stdout
            print(f"{name} ({endpoint(server)}):\n{fingerprints}", end="")
            expected = fingerprint_from_console(input(
                "Paste the fingerprint from the server console/provider (SHA256:... or full RSA line): "))
            actual = {line.split()[1] for line in fingerprints.splitlines()}
            if actual != {expected}:
                raise ValueError("Fingerprint mismatch; known_hosts was not changed")
        run("ssh-keygen", "-f", str(destination), "-R", known_host_name(host, port))
        if trust:
            with destination.open("a") as output:
                output.write("\n" + keys)
        known_hosts.write_bytes(destination.read_bytes())


def ssh_args(server, known_hosts):
    name, host, port, variables = server
    user = str(variables.get("ansible_user", ""))
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]*", user):
        raise ValueError(f"Set a valid ansible_user for {name}")
    args = ["ssh", "-o", "HostKeyAlgorithms=rsa-sha2-512,rsa-sha2-256", "-o", "BatchMode=yes", "-o", "PasswordAuthentication=no",
            "-o", "KbdInteractiveAuthentication=no", "-o", "Compression=no", "-o", "ForwardAgent=no",
            "-o", "ConnectTimeout=15", "-o", "ConnectionAttempts=1", "-o", "StrictHostKeyChecking=yes",
            "-o", f"UserKnownHostsFile={known_hosts}", "-p", str(port), "-l", user]
    args.extend(shlex.split(str(variables.get("ansible_ssh_common_args", ""))))
    return args
