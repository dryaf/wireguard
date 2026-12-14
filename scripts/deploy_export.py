"""Render only explicit Deploy v3 endpoints. No SSH login or network discovery."""
import ipaddress
import os
from pathlib import PurePosixPath
import re
import subprocess
import sys

import yaml

from gateway import known_host_name, select_server, server_choices
from host_profiles import resolve


class InventoryDumper(yaml.SafeDumper):
    # YAML 1.1 and 1.2 disagree on scalars such as 1e3, y and n.
    def represent_str(self, data):
        ambiguous = re.match(r"^[0-9]|^[yYnN]$", data)
        return self.represent_scalar("tag:yaml.org,2002:str", data, style="'" if ambiguous else None)


InventoryDumper.add_representer(str, InventoryDumper.represent_str)


def selection(env):
    keys = [k for k in ("WG_SERVER", "DEPLOY_SERVERS") if k in env]
    if len(keys) != 1:
        raise ValueError("Set exactly one of WG_SERVER or DEPLOY_SERVERS.")
    key = keys[0]
    aliases = env[key].split(",") if key == "DEPLOY_SERVERS" else [env[key]]
    if any(not name for name in aliases) or len(set(aliases)) != len(aliases):
        raise ValueError("List each alias once without empty elements.")
    return sorted(aliases)


def check_pin(file, host, port):
    name = known_host_name(host.lower(), port)
    found = subprocess.run(["ssh-keygen", "-F", name, "-f", str(file)], capture_output=True)
    valid = False
    for line in found.stdout.splitlines():
        if line.startswith(b"#"):
            continue
        parts = line.split()
        if parts and parts[0] == b"@revoked":
            raise ValueError(f"Review revoked trust for {name}.")
        if len(parts) < 3 or parts[1] not in (b"ssh-rsa", b"ssh-ed25519", b"ecdsa-sha2-nistp256",
                                                b"ecdsa-sha2-nistp384", b"ecdsa-sha2-nistp521"):
            continue
        pin = subprocess.run(["ssh-keygen", "-lf", "-"], input=b" ".join(parts[1:3]) + b"\n", capture_output=True)
        if not pin.returncode and (parts[1] != b"ssh-rsa" or int(pin.stdout.split()[0]) >= 1024):
            valid = True
    if found.returncode or not valid:
        raise ValueError(f"No usable verified pin for {name}. Review the console fingerprint with make trust-host.")


def render(servers, aliases, pins, operator_path):
    if (operator_path.startswith("//") or not re.fullmatch(r"/[A-Za-z0-9_./+ -]+", operator_path) or operator_path.startswith("/run/wireguard/")
            or ".." in PurePosixPath(operator_path).parts or str(PurePosixPath(operator_path)) != operator_path):
        raise ValueError("Supply a clean absolute workstation path for WG_KNOWN_HOSTS.")
    choices = server_choices(servers)
    result, seen = {}, {}
    for alias in aliases:
        if alias not in choices:
            raise ValueError("Select exact aliases in [servers]. Unknown alias or group.")
        spec = resolve(choices[alias])
        host, port, user = spec["host"], spec["port"], spec["user"]
        try:
            canonical = str(ipaddress.ip_address(host))
        except ValueError:
            canonical = host.removesuffix(".").lower()
        endpoint = user, canonical, port
        if endpoint in seen:
            raise ValueError(f"Duplicate deployment endpoint for {seen[endpoint]} and {alias}.")
        seen[endpoint] = alias
        check_pin(pins, host, port)
        result[alias] = dict(host=host, user=user, ssh_port=port, ssh_known_hosts=operator_path)
    return yaml.dump(dict(version=3, servers=result), Dumper=InventoryDumper, sort_keys=False, width=4096)


def export(servers, pins):
    aliases = selection(os.environ)
    if "WG_MENU_ENDPOINT" in os.environ:
        if len(aliases) != 1:
            raise ValueError("Clear the menu selection before exporting multiple endpoints.")
        select_server(servers, aliases[0], menu=True)
    document = render(servers, aliases, pins, os.environ.get("SERVER_OPERATOR_PINS", ""))
    print("Compare aliases " + ", ".join(aliases) + " before merging.", file=sys.stderr)
    sys.stdout.write(document)
