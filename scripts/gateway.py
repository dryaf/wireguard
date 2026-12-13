"""Inventory selection, host trust and verified SSH transport for the controller."""

import ipaddress
import json
from pathlib import Path
import re
import shlex
import subprocess
import tempfile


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
        port = int(variables.get("ansible_port", 22))
        if not valid_host(host) or not 1 <= port <= 65535:
            raise ValueError(f"Invalid SSH endpoint for {name}")
        result.append((name, host, port, variables))
    return result


def select_server(servers):
    by_name = {s[0]: s for s in servers}
    name = next(iter(by_name)) if len(by_name) == 1 else input(f"Server ({', '.join(by_name)}): ").strip()
    if name not in by_name or name in ("all", "ungrouped") or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]*", name):
        raise ValueError("Select a single inventory server")
    return by_name[name]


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


def update_trust(trust, known_hosts, servers, run):
    # ssh-keygen replaces files by renaming. Work on a temporary copy because
    # the persistent known_hosts file is an individual bind mount.
    with tempfile.TemporaryDirectory() as temporary:
        destination = Path(temporary) / "known_hosts"
        destination.write_bytes(known_hosts.read_bytes())
        for name, host, port, _ in servers():
            keys = ""
            if trust:
                keys = run("ssh-keyscan", "-T", "10", "-p", str(port), "-t", "rsa", host,
                           text=True, stdout=subprocess.PIPE).stdout
                if not keys.strip():
                    raise ValueError(f"No RSA host key received from {name}")
                candidate = Path(temporary) / "candidate"
                candidate.write_text(keys)
                fingerprints = run("ssh-keygen", "-E", "sha256", "-lf", str(candidate), text=True, stdout=subprocess.PIPE).stdout
                print(f"{name} ({host}:{port}):\n{fingerprints}", end="")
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
