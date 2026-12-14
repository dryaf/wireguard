"""Interactive DNS administration setup. The TLS key stays on the gateway."""

import getpass
import ipaddress
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import tempfile

from cli_output import notice, progress
from gateway import confirm, confirm_operation

ADMIN = "/etc/wireguard-dnsfilter/admin"
ADMIN_HASH = re.compile(r"\$argon2id\$v=19\$m=65536,t=3,p=1\$[A-Za-z0-9+/]{22}\$[A-Za-z0-9+/]{43}")


def hostname(value):
    name = value.strip().lower().removesuffix(".")
    labels = name.split(".")
    if (len(name) > 253 or len(labels) < 2 or labels[-1].isdigit()
            or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in labels)):
        raise ValueError("Enter a DNS hostname without a scheme, port or path")
    return name


def admin_hostname(admin):
    match = re.fullmatch(r"https://([^:/]+):18443", admin.get("origin", ""))
    if not match or not admin.get("enabled"):
        raise ValueError("Enable HTTPS administration first with make dnsfilter-admin-setup")
    return hostname(match[1])


def choose_peer(output, default):
    addresses = set()
    for line in output.splitlines():
        for route in line.split()[1:]:
            if route.endswith("/32") and ":" not in route:
                addresses.add(ipaddress.IPv4Interface(route).ip)
    if not addresses:
        raise ValueError("No enrolled IPv4 /32 peers on wg0. Run make vpn-client-add first.")
    choices = [str(address) for address in sorted(addresses)]
    print("Enrolled WireGuard addresses — " + ", ".join(choices))
    if default not in choices:
        default = ""
    hint = f" [{default}]" if default else ""
    peer = input(f"Administrator device VPN IP{hint}: ").strip() or default
    if peer not in choices:
        raise ValueError("Choose an enrolled peer's individual VPN IP")
    return peer


def certificate(remote, domain, *, keep_installed=False):
    live = f"/etc/letsencrypt/live/{domain}"
    options = {}
    for kind, cert, key in (("certbot", live + "/fullchain.pem", live + "/privkey.pem"),
                            ("installed", ADMIN + "/admin.crt", ADMIN + "/admin.key")):
        if remote("test", "-s", cert, check=False).returncode == 0 and remote("test", "-s", key, check=False).returncode == 0:
            options[kind] = cert
    if options:
        default = next(iter(options))
        if "installed" in options and (keep_installed or remote(
                "test", "-s", "/etc/wireguard-dnsfilter/renewal/inwx.json", check=False).returncode == 0):
            default = "installed"
        print("Existing certificate sources — " + ", ".join(options))
        choice = input(f"Certificate source or 'issue' for a manual DNS challenge [{default}]: ").strip() or default
        if choice in options:
            remote("openssl", "x509", "-in", options[choice], "-noout", "-enddate", tty=True)
            return choice
        if choice != "issue":
            raise ValueError("Unknown certificate source")
    print(f"Certbot will request a public certificate for {domain}. Add its TXT value at "
          f"_acme-challenge.{domain} when prompted. Manual DNS certificates require manual renewal.")
    if not confirm("Install Certbot if needed and run the DNS challenge?"):
        raise ValueError("TLS setup cancelled. See docs/OPERATIONS.md for existing certificate paths.")
    if remote("test", "-x", "/usr/bin/certbot", check=False).returncode:
        remote("apt-get", "update", tty=True)
        remote("apt-get", "install", "-y", "--no-install-recommends", "certbot", tty=True)
    record = f"_acme-challenge.{domain}."
    print(f"Keep the A record. Publish the TXT value from this run at {record}\n"
          "Leave Certbot open. Before pressing Enter at the DNS challenge, check in another terminal.\n"
          f"  dig @1.1.1.1 +short TXT {record}\n"
          f"  dig @8.8.8.8 +short TXT {record}\n"
          "Wait until both answers include the exact current value. An old value alone is insufficient.",
          flush=True)
    try:
        remote("/usr/bin/certbot", "certonly", "--manual", "--preferred-challenges", "dns",
               "--cert-name", domain, "-d", domain, tty=True)
    except subprocess.CalledProcessError:
        raise ValueError("Certbot did not finish. DNS filter settings are unchanged. "
                         "For a failed TXT challenge, rerun make dnsfilter-admin-setup and "
                         "verify the value shown on the new run before continuing.") from None
    return "certbot"


def password_hash(remote, can_keep):
    print("Use a single line of 12 to 1024 bytes. Password input is hidden.", flush=True)
    hint = " (Enter keeps the existing password)" if can_keep else ""
    while True:
        password = getpass.getpass(f"New administrator password{hint}: ")
        if not password and can_keep:
            return ""
        length = len(password.encode())
        if length < 12:
            notice("Password too short. Use at least 12 bytes and try again.", "warning")
        elif length > 1024:
            notice("Password too long. Use at most 1024 bytes and try again.", "warning")
        elif "\r" in password or "\n" in password:
            notice("Use a single line and try again.", "warning")
        elif password != getpass.getpass("Confirm administrator password: "):
            notice("Passwords do not match. Enter the password again.", "warning")
        else:
            break
    # No PTY, environment variables, command line arguments or Ansible password facts.
    hashed = remote("podman", "exec", "-i", "wireguard-dnsfilter", "/dns-filter", "-hashPassword",
                    data=password + "\n").stdout.strip()
    if not ADMIN_HASH.fullmatch(hashed):
        raise ValueError("The installed DNS filter returned an unexpected password hash")
    return hashed


def installed_admin(remote):
    import yaml
    result = remote("cat", "/etc/wireguard-dnsfilter/config.yml")
    try:
        config = yaml.safe_load(result.stdout) or {}
        admin = config.get("dashboard", {}).get("admin", {})
        if not admin.get("enabled"):
            return "", ""
        domain = admin_hostname(admin)
        [network] = admin["allowed_clients"]
        client = ipaddress.IPv4Network(network)
        if client.prefixlen != 32:
            raise ValueError
        return domain, str(client.network_address)
    except (yaml.YAMLError, KeyError, TypeError, ValueError, AttributeError):
        raise ValueError("Check the installed DNS administrator hostname and client grant before continuing.") from None


def configure(server, ssh_command, inventory):
    if not sys.stdin.isatty():
        raise ValueError("Run make dnsfilter-admin-setup from an interactive terminal")
    name = server[0]
    _, host, _, variables = server
    ssh = ssh_command(server)
    sudo = [] if variables["ansible_user"] == "root" else ["sudo", "-n", "--"]

    def remote(*args, data=None, tty=False, check=True):
        return subprocess.run([*ssh, "-t" if tty else "-T", host, shlex.join([*sudo, *args])],
                              check=check, text=True, input=data, stdin=None if tty or data is not None else subprocess.DEVNULL,
                              stdout=None if tty else subprocess.PIPE)

    notice(f"Checking DNS filter on {name}…")
    report = json.loads(remote("podman", "exec", "wireguard-dnsfilter", "/dns-filter",
                               "-configFile", "/etc/dnsfilter.yml", "-checkConfig").stdout)
    if not report.get("dashboard_addr") or not report.get("database_path"):
        raise ValueError("Enable full mode first with DNSFILTER=yes DNSFILTER_MODE=full make vpn-server-setup")
    saved_domain, saved_peer = installed_admin(remote)
    default = saved_domain or variables.get("dnsfilter_admin_hostname", "")
    gateway = report["dashboard_addr"].split(":")[0]
    hint = f" [{default}]" if default else ""
    domain = hostname(input(f"Admin DNS hostname pointing to {gateway}{hint}: ") or default)
    peer = choose_peer(remote("wg", "show", "wg0", "allowed-ips").stdout, saved_peer or variables.get("dnsfilter_admin_peer"))
    approval = os.environ.copy()
    approval.pop("WG_CONFIRM", None)
    if saved_domain and (domain, peer) != (saved_domain, saved_peer):
        confirm_operation(server, "dnsfilter-admin-setup",
                          f"Replace the administrator grant for {saved_peer} at {saved_domain} with {peer} at {domain}.")
        approval["WG_CONFIRM"] = f"dnsfilter-admin-setup/{name}"
    source = certificate(remote, domain, keep_installed=domain == saved_domain)
    can_keep = remote("test", "-s", ADMIN + "/admin.hash", check=False).returncode == 0
    hashed = password_hash(remote, can_keep)
    # Pass only the hash via a mode-0600 file on the controller's temporary filesystem.
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "settings.json"
        path.touch(mode=0o600)
        path.write_text(json.dumps(dict(dnsfilter_action="admin-setup", dnsfilter_admin_peer=peer,
                                        dnsfilter_admin_hostname=domain, dnsfilter_admin_source=source,
                                        dnsfilter_new_hash=hashed, dnsfilter_admin_target=name)))
        progress(f"Applying dashboard access and TLS settings on {name}…")
        subprocess.run(["ansible-playbook", "-i", inventory, "wireguard_dnsfilter.yml",
                        "--limit", name, "--extra-vars", f"@{path}"], check=True, env=approval)
    notice(f"Connect from {peer} through WireGuard and open https://{domain}:18443/admin", "success")


def install_renewal(name, inventory):
    progress(f"Installing certificate renewal tools on {name}…")
    subprocess.run(["ansible-playbook", "-i", inventory, "wireguard_renewal.yml",
                    "--limit", name, "--extra-vars", json.dumps({"renewal_target": name})], check=True)
