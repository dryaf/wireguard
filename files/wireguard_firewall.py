#!/usr/bin/python3 -BES
"""Idempotent wg0 hooks; touch only rules carrying this project's ownership tag."""

import argparse
from collections import Counter
from contextlib import contextmanager
import fcntl
import ipaddress
import json
import os
from pathlib import Path
import shlex
import subprocess
import time

from wireguard import wireguard_interface, wireguard_ipv4, wireguard_number

TAG = "wireguard-manager:wg0"
DNS_TAG = "wireguard-manager:dnsfilter"
WEB_TAG = "wireguard-manager:dnsfilter-web"
DNS_PORT = 1053
HELPER = "/usr/local/lib/wireguard-manager/wireguard_firewall.py"

# Dedicated public resolver IPv4 addresses only. Never include shared CDN ranges.
# Keep the provider references in docs/OPERATIONS.md with this list.
DOH_ADDRESSES = (
    "1.1.1.1", "1.0.0.1", "1.1.1.2", "1.0.0.2", "1.1.1.3", "1.0.0.3",  # Cloudflare
    "8.8.8.8", "8.8.4.4",  # Google
    "94.140.14.14", "94.140.15.15", "94.140.14.140", "94.140.14.141",
    "94.140.14.15", "94.140.15.16",  # AdGuard
    "9.9.9.9", "149.112.112.112", "9.9.9.10", "149.112.112.10",
    "9.9.9.11", "149.112.112.11", "9.9.9.12", "149.112.112.12",  # Quad9
)


def firewall_families(*, probe=False):
    # Older profiles on dual-stack hosts may not yet allow the sysfs read.
    # Always exercise it during the confined preflight, before the next boot.
    table = Path("/proc/net/if_inet6").exists()
    if table and not probe:
        return (False, True)
    flag = Path("/sys/module/ipv6/parameters/disable")
    try:
        disabled = flag.read_text().strip() == "1"
    except FileNotFoundError:
        disabled = False
    if disabled and not table:
        return (False,)
    return (False, True)


def dns_egress_rules():
    # Only packets forwarded from peers traverse these rules. The host-network
    # DNS service and list updater originate their own requests on OUTPUT.
    rules = []
    for protocol in ("tcp", "udp"):
        reject = "tcp-reset" if protocol == "tcp" else "icmp-port-unreachable"
        suffix = f"-m comment --comment {TAG} -j REJECT --reject-with {reject}"
        match = f"-i wg0 -p {protocol} -m {protocol} --dport"
        rules.append(f"-A FORWARD {match} 853 {suffix}")
        for address in DOH_ADDRESSES:
            rules.append(f"-A FORWARD -d {address}/32 {match} 443 {suffix}")
    return rules


class OperationError(Exception):
    pass


def run_command(argv, stdin=None):
    try:
        result = subprocess.run(argv, input=stdin, text=True, capture_output=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise OperationError(f"Unable to complete {argv[0]} operation") from error
    if result.returncode:
        # A rejected WireGuard configuration can contain private key material.
        if argv[0] == "systemctl" and "wg-quick@wg0" in argv:
            raise OperationError(
                f"WireGuard service operation failed (exit {result.returncode}). "
                "Inspect: sudo journalctl -u wg-quick@wg0 -n 60 --no-pager; "
                "check the kernel journal for AppArmor DENIED messages."
            )
        raise OperationError(f"{argv[0]} operation failed (exit {result.returncode})")
    return result.stdout


def managed_policy(config):
    hooks = {key: [] for key in ("preup", "predown", "postup", "postdown")}
    for line in config.splitlines():
        key, separator, value = line.partition("=")
        if separator and key.strip().lower() in hooks:
            hooks[key.strip().lower()].append(value.strip())
    if not any(hooks.values()):
        return None
    if hooks["preup"] or hooks["predown"] or len(hooks["postup"]) != 1 or len(hooks["postdown"]) != 1:
        raise OperationError("New interface configurations must use the managed firewall hooks")
    up, down = shlex.split(hooks["postup"][0]), shlex.split(hooks["postdown"][0])
    if len(up) not in (6, 8) or up[:3] != [HELPER, "up", "--dns"] or up[4] != "--wan" or down != [HELPER, "down"]:
        raise OperationError("Unrecognized firewall hook; refusing arbitrary shell commands")
    policy = (wireguard_ipv4(up[3]), wireguard_interface(up[5]))
    if len(up) == 8:
        if up[6] != "--dns-port":
            raise OperationError("Unrecognized DNS port option")
        return (*policy, wireguard_number(up[7], 1, 65535))
    return policy


class WireGuardFirewall:
    def __init__(self, directory="/etc/wireguard", runner=run_command):
        self.directory = Path(directory)
        self.run = runner

    def wan_interface(self, wan):
        """Resolve a local route without sending packets; retain explicit legacy WANs."""
        if wan != "auto":
            return wireguard_interface(wan)
        try:
            routes = json.loads(self.run(["ip", "-j", "-4", "route", "get", "1.1.1.1"]))
            if not isinstance(routes, list) or len(routes) != 1 or routes[0].get("type", "unicast") != "unicast":
                raise ValueError("Expected one usable Internet route")
            interface = wireguard_interface(routes[0]["dev"])
            if interface == "lo":
                raise ValueError("Loopback is not a WAN")
            return interface
        except (OperationError, ValueError, KeyError, TypeError, AttributeError) as error:
            raise OperationError(
                "Cannot determine the IPv4 WAN interface. Check: ip -4 route get 1.1.1.1. "
                "Existing firewall rules were retained."
            ) from error

    def vpn_address(self):
        interfaces = json.loads(self.run(["ip", "-j", "-4", "address", "show", "dev", "wg0"]))
        addresses = [addr for interface in interfaces for addr in interface["addr_info"] if addr["family"] == "inet"]
        if len(addresses) != 1:
            raise OperationError("wg0 must have exactly one IPv4 address")
        return ipaddress.IPv4Interface(f"{addresses[0]['local']}/{addresses[0]['prefixlen']}")

    @contextmanager
    def locked(self, lock_name=".firewall.lock"):
        # This is deliberately separate from .management.lock: wg-quick invokes
        # the hooks while the parent apply process holds the management lock.
        fd = os.open(self.directory / lock_name, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        try:
            deadline = time.monotonic() + 25
            while True:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic() >= deadline:
                        raise OperationError("Another WireGuard firewall operation is still running")
                    time.sleep(0.05)
            yield
        finally:
            os.close(fd)

    def owned_rules(self, tag=TAG, ipv6=False):
        owned = {}
        for table in (("filter",) if ipv6 else ("filter", "nat")):
            owned[table] = []
            for line in self.run(["ip6tables-save" if ipv6 else "iptables-save", "-t", table]).splitlines():
                if not line.startswith("-A "):
                    continue
                fields = shlex.split(line)
                if "--comment" in fields and fields[fields.index("--comment") + 1] == tag:
                    owned[table].append(line)
        return owned

    def restore(self, rules, ipv6=False):
        text = "".join(f"*{table}\n" + "\n".join(lines) + "\nCOMMIT\n" for table, lines in rules.items() if lines)
        if text:
            self.run(["ip6tables-restore" if ipv6 else "iptables-restore", "--wait", "10", "--noflush"], stdin=text)

    def clear(self, tag=TAG, ipv6=False):
        changed = False
        # A concurrent UFW reload can remove a rule between save and restore.
        # Re-read in that case; never flush an entire table or an unowned rule.
        for attempt in range(3):
            rules = self.owned_rules(tag, ipv6)
            if not any(rules.values()):
                return changed
            changed = True
            try:
                self.restore({table: [line.replace("-A ", "-D ", 1) for line in lines] for table, lines in rules.items()}, ipv6)
            except OperationError:
                if attempt == 2:
                    raise
        if any(self.owned_rules(tag, ipv6).values()):
            raise OperationError("Unable to remove all managed WireGuard firewall rules")
        return changed

    def down(self):
        with self.locked():
            return self.clear()

    def refresh(self):
        config = self.directory / "wg0.conf"
        if not config.exists():
            return False
        # Serialize reading the selected DNS policy with apply and rollback.
        with self.locked(".management.lock"):
            if not config.exists() or not Path("/sys/class/net/wg0").exists():
                return False
            text = config.read_text()
            if HELPER not in text:
                return False
            policy = managed_policy(text)
            return self.up(*policy) if policy else False

    def check(self):
        """Exercise hook permissions without adding or deleting firewall rules."""
        self.wan_interface("auto")
        with self.locked():
            for ipv6 in firewall_families(probe=True):
                self.owned_rules(ipv6=ipv6)
                tables = ("filter",) if ipv6 else ("filter", "nat")
                self.run(["ip6tables-restore" if ipv6 else "iptables-restore", "--test", "--wait", "10", "--noflush"],
                         stdin="".join(f"*{table}\nCOMMIT\n" for table in tables))
        return False

    def protect_dns(self):
        """Keep the unprivileged DNS port private, even without UFW enabled."""
        wanted = []
        for protocol in ("udp", "tcp"):
            suffix = f"-p {protocol} -m {protocol} --dport {DNS_PORT} -m comment --comment {DNS_TAG}"
            wanted.extend([
                f"-A INPUT -i lo {suffix} -j ACCEPT",
                f"-A INPUT -i wg0 {suffix} -j ACCEPT",
                f"-A INPUT {suffix} -j DROP",
            ])
        with self.locked():
            changed = False
            # Go can use a dual-stack listener for a wildcard IPv4 address.
            # Protect both families before allowing the service to start.
            for ipv6 in firewall_families():
                current = self.owned_rules(DNS_TAG, ipv6)
                inputs = [line for line in self.run(["ip6tables-save" if ipv6 else "iptables-save", "-t", "filter"]).splitlines() if line.startswith("-A INPUT ")]
                normalized = lambda lines: [shlex.split(line) for line in lines]
                if normalized(inputs[:len(wanted)]) == normalized(wanted) and normalized(current["filter"]) == normalized(wanted):
                    continue
                # One filter-table transaction per family: do not open the port
                # while replacing a guard, even with existing public ACCEPTs.
                changes = [line.replace("-A ", "-D ", 1) for line in current["filter"]]
                changes.extend(line.replace("-A INPUT ", "-I INPUT 1 ", 1) for line in reversed(wanted))
                self.restore({"filter": changes}, ipv6)
                changed = True
            return changed

    def protect_web(self, gateway, admin=None):
        """Guard only the dashboard sockets, even on hosts without UFW."""
        gateway = wireguard_ipv4(gateway)
        listeners = [(18081, "")]
        if admin:
            listeners.append((18443, f"-s {wireguard_ipv4(admin)}/32 "))
        wanted = []
        for port, source in listeners:
            suffix = f"-p tcp -m tcp --dport {port} -m comment --comment {WEB_TAG}"
            wanted.extend([
                f"-A INPUT {source}-d {gateway}/32 -i wg0 {suffix} -j ACCEPT",
                f"-A INPUT -d {gateway}/32 {suffix} -j DROP",
            ])
        with self.locked():
            current = self.owned_rules(WEB_TAG)["filter"]
            changes = [line.replace("-A ", "-D ", 1) for line in current]
            changes.extend(line.replace("-A INPUT ", "-I INPUT 1 ", 1) for line in reversed(wanted))
            self.restore({"filter": changes})
            return True

    def unprotect_web(self):
        with self.locked():
            return self.clear(WEB_TAG)

    def unprotect_dns(self):
        with self.locked():
            ipv4 = self.clear(DNS_TAG)
            ipv6 = True in firewall_families() and self.clear(DNS_TAG, ipv6=True)
            return ipv4 or ipv6

    def dns_egress_active(self):
        # A preceding ACCEPT (including established flows) would bypass the
        # restrictions, even when every managed rule is present.
        lines = self.run(["iptables-save", "-t", "filter"]).splitlines()
        forward = [line for line in lines if line.startswith("-A FORWARD ")]
        expected = dns_egress_rules()
        return [shlex.split(line) for line in forward[:len(expected)]] == [shlex.split(line) for line in expected]

    def check_dns_egress(self):
        if not self.dns_egress_active():
            raise OperationError("VPN encrypted DNS restrictions are missing or out of order")
        return False

    def replace_owned(self, current, wanted):
        # Commit removals and additions together per table. Put only the DNS
        # rejects ahead of UFW, keeping our broad accepts behind admin policy.
        changes = {}
        for table, lines in wanted.items():
            changes[table] = [line.replace("-A ", "-D ", 1) for line in current[table]]
            guards = [line for line in lines if " -j REJECT " in line]
            changes[table].extend(line.replace("-A FORWARD ", "-I FORWARD 1 ", 1) for line in reversed(guards))
            changes[table].extend(line for line in lines if " -j REJECT " not in line)
        self.restore(changes)

    def up(self, dns, wan, dns_port=53):
        dns = wireguard_ipv4(dns)
        dns_port = wireguard_number(dns_port, 1, 65535)
        # Resolve before touching DNS guards or removing any existing rules.
        wan = self.wan_interface(wan)
        subnet = self.vpn_address().network
        if dns_port == DNS_PORT:
            self.protect_dns()
        comment = f"-m comment --comment {TAG}"
        wanted = {
            "filter": [
                *(dns_egress_rules() if dns_port == DNS_PORT else []),
                f"-A FORWARD -s {subnet} -i wg0 -o {wan} {comment} -j ACCEPT",
                f"-A FORWARD -d {subnet} -i {wan} -o wg0 -m conntrack --ctstate RELATED,ESTABLISHED {comment} -j ACCEPT",
            ],
            "nat": [
                f"-A POSTROUTING -s {subnet} -o {wan} {comment} -j MASQUERADE",
                *[f"-A PREROUTING -i wg0 -p {protocol} -m {protocol} --dport 53 {comment} -j DNAT --to-destination {dns}:{dns_port}" for protocol in ("udp", "tcp")],
            ],
        }
        with self.locked():
            current = self.owned_rules()
            normalize = lambda rules: {table: Counter(tuple(shlex.split(line)) for line in lines) for table, lines in rules.items()}
            if normalize(current) == normalize(wanted) and (dns_port != DNS_PORT or self.dns_egress_active()):
                return False
            try:
                self.replace_owned(current, wanted)
                if dns_port == DNS_PORT:
                    self.check_dns_egress()
            except (OperationError, OSError) as error:
                try:
                    # The filter table may already have committed before a NAT failure.
                    self.replace_owned(self.owned_rules(), current)
                except (OperationError, OSError) as cleanup:
                    raise OperationError("WireGuard firewall update and cleanup failed") from cleanup
                raise error
            return True


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", default="/etc/wireguard")
    commands = parser.add_subparsers(dest="operation", required=True)
    up = commands.add_parser("up")
    up.add_argument("--dns", required=True)
    up.add_argument("--wan", required=True, help="auto resolves the current IPv4 Internet route at each invocation")
    up.add_argument("--dns-port", type=int, default=53)
    commands.add_parser("down")
    commands.add_parser("check")
    commands.add_parser("check-dns-egress")
    commands.add_parser("refresh")
    web = commands.add_parser("protect-web")
    web.add_argument("--gateway", required=True)
    web.add_argument("--admin")
    commands.add_parser("unprotect-web")
    commands.add_parser("protect-dns")
    commands.add_parser("unprotect-dns")
    args = parser.parse_args()
    try:
        firewall = WireGuardFirewall(args.directory)
        if args.operation == "up":
            changed = firewall.up(args.dns, args.wan, args.dns_port)
        elif args.operation == "protect-web":
            changed = firewall.protect_web(args.gateway, args.admin)
        else:
            changed = getattr(firewall, args.operation.replace("-", "_"))()
        print(json.dumps({"ok": True, "changed": changed}))
    except (OperationError, ValueError, OSError) as error:
        parser.exit(1, f"WireGuard firewall failed: {error}\n")
