"""Read only public interface defaults on the gateway, before setup installs helpers."""

import ipaddress
import json
from pathlib import Path
import sys


def number(value, minimum=1):
    if not value.isascii() or not value.isdecimal() or not minimum <= int(value) <= 65535:
        raise ValueError
    return int(value)


def settings(directory):
    config = directory / "wg0.conf"
    port = directory / "rosenpass/port"
    if config.is_symlink() or port.is_symlink():
        raise ValueError
    result = {}
    if port.exists():
        result["rosenpass_port"] = number(port.read_text().strip())
    if not config.exists():
        return result

    # Never send the private key, hooks or peer registry to the controller.
    values = {}
    interface = False
    seen = False
    for raw in config.read_text().splitlines():
        line = raw.partition("#")[0].strip()
        if line.startswith("["):
            interface = line.lower() == "[interface]"
            if interface and seen:
                raise ValueError
            seen |= interface
        elif interface:
            key, _, value = line.partition("=")
            key = key.strip().lower()
            if key in ("address", "listenport", "mtu"):
                if key in values:
                    raise ValueError
                values[key] = value.strip()
    address = ipaddress.IPv4Interface(values["address"])
    if address.network.prefixlen > 30 or address.ip in (address.network.network_address, address.network.broadcast_address):
        raise ValueError
    result.update(address=str(address), port=number(values["listenport"]))
    if "mtu" in values:
        result["mtu"] = number(values["mtu"], 1280)
    return result


if __name__ == "__main__":
    try:
        print(json.dumps(settings(Path("/etc/wireguard"))))
    except (OSError, ValueError, KeyError):
        sys.exit("Cannot read saved WireGuard settings. Check wg0.conf Address, ListenPort, MTU and the Rosenpass port.")
