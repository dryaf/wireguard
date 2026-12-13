"""Interactive DNS administration setup. The TLS key stays on the gateway."""

import getpass
import ipaddress
import json
from pathlib import Path
import re
import shlex
import subprocess
import sys
import tempfile

from gateway import gateway_command, select_server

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


def certificate(remote, domain):
    live = f"/etc/letsencrypt/live/{domain}"
    options = {}
    for kind, cert, key in (("certbot", live + "/fullchain.pem", live + "/privkey.pem"),
                            ("installed", ADMIN + "/admin.crt", ADMIN + "/admin.key")):
        if remote("test", "-s", cert, check=False).returncode == 0 and remote("test", "-s", key, check=False).returncode == 0:
            options[kind] = cert
    if options:
        default = next(iter(options))
        if "installed" in options and remote("test", "-s", "/etc/wireguard-dnsfilter/renewal/inwx.json", check=False).returncode == 0:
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
    if input("Install Certbot if needed and run the DNS challenge? [y/N]: ").strip().lower() not in ("yes", "y"):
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
            print("Password too short. Use at least 12 bytes and try again.", flush=True)
        elif length > 1024:
            print("Password too long. Use at most 1024 bytes and try again.", flush=True)
        elif "\r" in password or "\n" in password:
            print("Use a single line and try again.", flush=True)
        elif password != getpass.getpass("Confirm administrator password: "):
            print("Passwords do not match. Enter the password again.", flush=True)
        else:
            break
    # No PTY, environment variables, command line arguments or Ansible password facts.
    hashed = remote("podman", "exec", "-i", "wireguard-dnsfilter", "/dns-filter", "-hashPassword",
                    data=password + "\n").stdout.strip()
    if not ADMIN_HASH.fullmatch(hashed):
        raise ValueError("The installed DNS filter returned an unexpected password hash")
    return hashed


def configure(servers, ssh_command, inventory):
    if not sys.stdin.isatty():
        raise ValueError("Run make dnsfilter-admin-setup from an interactive terminal")
    server = select_server(servers)
    name = server[0]
    _, host, _, variables = server
    ssh = ssh_command(server)
    sudo = [] if variables["ansible_user"] == "root" else ["sudo", "-n", "--"]

    def remote(*args, data=None, tty=False, check=True):
        return subprocess.run([*ssh, "-t" if tty else "-T", host, shlex.join([*sudo, *args])],
                              check=check, text=True, input=data, stdin=None if tty or data is not None else subprocess.DEVNULL,
                              stdout=None if tty else subprocess.PIPE)

    print(f"Checking DNS filter on {name}…", flush=True)
    report = json.loads(remote("podman", "exec", "wireguard-dnsfilter", "/dns-filter",
                               "-configFile", "/etc/dnsfilter.yml", "-checkConfig").stdout)
    if not report.get("dashboard_addr") or not report.get("database_path"):
        raise ValueError("Enable full mode first with DNSFILTER=yes DNSFILTER_MODE=full make vpn-server-setup")
    default = variables.get("dnsfilter_admin_hostname", "")
    gateway = report["dashboard_addr"].split(":")[0]
    hint = f" [{default}]" if default else ""
    domain = hostname(input(f"Admin DNS hostname pointing to {gateway}{hint}: ") or default)
    peer = choose_peer(remote("wg", "show", "wg0", "allowed-ips").stdout, variables.get("dnsfilter_admin_peer"))
    source = certificate(remote, domain)
    can_keep = remote("test", "-s", ADMIN + "/admin.hash", check=False).returncode == 0
    hashed = password_hash(remote, can_keep)
    # Pass only the hash via a mode-0600 file on the controller's temporary filesystem.
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "settings.json"
        path.touch(mode=0o600)
        path.write_text(json.dumps(dict(dnsfilter_action="admin-setup", dnsfilter_admin_peer=peer,
                                        dnsfilter_admin_hostname=domain, dnsfilter_admin_source=source,
                                        dnsfilter_new_hash=hashed, dnsfilter_admin_target=name)))
        subprocess.run(["ansible-playbook", "-i", inventory, "wireguard_dnsfilter.yml",
                        "--limit", name, "--extra-vars", f"@{path}"], check=True)
    print(f"Connect from {peer} through WireGuard and open https://{domain}:18443/admin")


def install_renewal(name, inventory):
    subprocess.run(["ansible-playbook", "-i", inventory, "wireguard_renewal.yml",
                    "--limit", name, "--extra-vars", json.dumps({"renewal_target": name})], check=True)


def renewal(command, server, ssh_command, inventory):
    import yaml
    helper = "/usr/local/lib/wireguard-manager/dnsfilter_renew.py"
    if command == "dnsfilter-renewal-disable":
        if input("Stop the timer and delete stored INWX credentials? [y/N]: ").lower() != "y":
            raise ValueError("Cancelled")
        subprocess.run(gateway_command(server, ssh_command, helper, "disable"), check=True)
        return
    if command == "dnsfilter-renew":
        subprocess.run(gateway_command(server, ssh_command, helper, "renew"), check=True)
        return
    result = subprocess.run(gateway_command(server, ssh_command, "cat", "/etc/wireguard-dnsfilter/config.yml"),
                            stdout=subprocess.PIPE, check=True)
    admin = yaml.safe_load(result.stdout).get("dashboard", {}).get("admin", {})
    domain = admin_hostname(admin)
    print(f"Request a new Let's Encrypt certificate for {domain} via INWX and enable automatic renewal.\n"
          "Use a restricted INWX account. The server stores its credentials in root-only files.\n"
          "Review https://letsencrypt.org/repository/ before accepting the terms.")
    if input("Accept the subscriber agreement and proceed? [y/N]: ").lower() != "y":
        raise ValueError("Cancelled")
    email = input("ACME contact email: ").strip()
    user = input("INWX username: ").strip()
    password = getpass.getpass("INWX password: ")
    secret = getpass.getpass("INWX TOTP seed if required (Enter skips): ").strip()
    if not re.fullmatch(r"[^\s@]+@[^\s@]+", email) or not user or not password:
        raise ValueError("Email, INWX username and password are required")
    install_renewal(server[0], inventory)
    settings = dict(hostname=domain, username=user, email=email, password=password, shared_secret=secret)
    subprocess.run(gateway_command(server, ssh_command, helper, "setup"),
                   input=json.dumps(settings).encode(), check=True)
