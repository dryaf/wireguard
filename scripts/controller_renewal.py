"""Issue dashboard certificates on the controller and transfer only the TLS pair."""

import fcntl
import getpass
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile

import yaml
from cryptography import x509
from cryptography.hazmat.primitives import serialization

from cli_output import notice, progress
from dnsfilter_admin import admin_hostname
from gateway import confirm, confirm_operation, endpoint, gateway_command

STATE = Path("/run/wireguard/renewal")
HELPER = Path(__file__).resolve().parents[1] / "files/dnsfilter_renew.py"


def gateway(server, ssh_command, action, payload=None):
    command = gateway_command(server, ssh_command, "/usr/bin/python3", "-I", "-c", HELPER.read_text(), action)
    return subprocess.run(command, input=payload, stdin=subprocess.DEVNULL if payload is None else None,
                          stdout=subprocess.PIPE, check=True).stdout


def setup(server, domain):
    notice(f"Request a Let's Encrypt certificate for {domain} on this computer.\n"
           f"Store INWX credentials in a private plaintext file in .container/renewal/{server[0]}/ on this computer.\n"
           f"Send the certificate chain and its private key to {server[0]} ({endpoint(server)}) over SSH.\n"
           "A certificate change briefly restarts DNS. Review https://letsencrypt.org/repository/ before accepting.")
    if not confirm("Accept the subscriber agreement and proceed?"):
        raise ValueError("Cancelled")
    email = input("ACME contact email: ").strip()
    username = input("INWX username: ").strip()
    password = getpass.getpass("INWX password: ")
    secret = getpass.getpass("INWX TOTP seed if required (Enter skips): ").strip()
    if not re.fullmatch(r"[^\s@]+@[^\s@]+", email) or not username or not password:
        raise ValueError("Email, INWX username and password are required")
    return dict(hostname=domain, server=server[0], endpoint=endpoint(server), email=email,
                username=username, password=password, shared_secret=secret)


def load_settings(path, server, domain):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise ValueError("Expected a private, controller-owned INWX settings file (0600)")
    try:
        settings = json.loads(path.read_bytes())
        if not all(isinstance(settings[k], str) and settings[k] for k in (
                "hostname", "server", "endpoint", "email", "username", "password")):
            raise ValueError
        if not isinstance(settings.get("shared_secret", ""), str):
            raise ValueError
    except (ValueError, KeyError, TypeError):
        raise ValueError("Invalid local credentials. Repeat make dnsfilter-renewal-setup.") from None
    if (settings["server"], settings["endpoint"], settings["hostname"]) != (server[0], endpoint(server), domain):
        raise ValueError("The server or dashboard hostname changed. Review it and repeat make dnsfilter-renewal-setup.")
    return settings


def issue(settings):
    domain = settings["hostname"]
    root = STATE / "lego"
    if root.is_symlink() or (root / "certificates").is_symlink():
        raise ValueError("Unsafe local ACME directory")
    # Pass a minimal environment only to Lego. Never modify the SSH process environment.
    env = {"HOME": str(STATE), "PATH": "/usr/bin:/bin", "LEGO_EMAIL": settings["email"],
           "INWX_USERNAME": settings["username"], "INWX_PASSWORD": settings["password"]}
    if settings.get("shared_secret"):
        env["INWX_SHARED_SECRET"] = settings["shared_secret"]
    progress(f"Checking {domain} with Lego on this controller. DNS validation can take several minutes…")
    try:
        subprocess.run(["/usr/local/bin/lego", "run", "--path", str(root), "--accept-tos", "--dns", "inwx",
                        "--domains", domain, "--cert.name", domain, "--renew-days", "30"],
                       env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                       check=True, timeout=900)
    except (subprocess.SubprocessError, OSError):
        raise ValueError("Local issuance failed. Check INWX access, DNS propagation and ACME connectivity. "
                         "The gateway certificate was left unchanged.") from None
    # Serialize only verified PEM objects. Never forward a provider file or an ACME account key.
    cert = root / "certificates" / (domain + ".crt")
    key = cert.with_suffix(".key")
    try:
        if cert.is_symlink() or key.is_symlink():
            raise ValueError
        chain = x509.load_pem_x509_certificates(cert.read_bytes())
        private = serialization.load_pem_private_key(key.read_bytes(), password=None)
        if (not chain or private.public_key() != chain[0].public_key()
                or chain[0].extensions.get_extension_for_class(x509.SubjectAlternativeName)
                .value.get_values_for_type(x509.DNSName) != [domain]):
            raise ValueError
        pem = serialization.Encoding.PEM
        return (b"".join(c.public_bytes(pem) for c in chain).decode(),
                private.private_bytes(pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode())
    except (OSError, ValueError, TypeError, x509.ExtensionNotFound):
        raise ValueError("The controller certificate or key is invalid for this dashboard. Nothing was sent.") from None


def renewal(command, server, ssh_command):
    os.umask(0o077)
    path = STATE / "inwx.json"
    info = STATE.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise ValueError("Expected a private controller renewal directory (0700)")
    with (STATE / "lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ValueError("Certificate renewal is already running on this controller") from None
        if command == "dnsfilter-renewal-disable":
            if path.exists():
                confirm_operation(server, command, "Stop controller renewal and delete its local INWX settings.")
                path.unlink()
                notice("Local INWX settings removed. The installed certificate and local ACME account remain.")
            else:
                confirm_operation(server, command, "No local INWX settings. Disable legacy renewal on the gateway "
                                  "and delete its stored INWX credentials.")
                helper = "/usr/local/lib/wireguard-manager/dnsfilter_renew.py"
                subprocess.run(gateway_command(server, ssh_command, helper, "disable"), check=True)
            return
        configure = command == "dnsfilter-renewal-setup"
        if not configure and not path.exists():
            raise ValueError("Run make dnsfilter-renewal-setup on this controller first")
        response = gateway(server, ssh_command, "controller-info")
        try:
            status = json.loads(response)
            raw = status["config"].encode()
            previous = status["previous"]
            if not re.fullmatch(r"[a-f0-9]{64}", previous):
                raise ValueError
            admin = yaml.safe_load(raw).get("dashboard", {}).get("admin", {})
        except (yaml.YAMLError, AttributeError, KeyError, TypeError, ValueError):
            raise ValueError("Cannot read the gateway dashboard settings") from None
        domain = admin_hostname(admin)
        settings = setup(server, domain) if configure else load_settings(path, server, domain)
        chain, key = issue(settings)
        if configure:
            # Commit after issuance so an interrupted upload can retry without reconfiguration.
            with tempfile.TemporaryDirectory(dir=STATE) as folder:
                staged = Path(folder) / "inwx.json"
                with staged.open("x") as tmp:
                    json.dump(settings, tmp)
                    tmp.flush()
                    os.fsync(tmp.fileno())
                os.replace(staged, path)
        if hashlib.sha256(chain.encode()).hexdigest() == previous:
            notice("Certificate is current. No upload or DNS restart needed.", "success")
            return
        payload = json.dumps(dict(hostname=domain, config_hash=hashlib.sha256(raw).hexdigest(), previous=previous,
                                  chain=chain, key=key)).encode()
        progress(f"Verifying and applying the certificate on {server[0]}…")
        result = gateway(server, ssh_command, "controller-deploy", payload).strip()
        if result not in (b"installed", b"current"):
            raise ValueError("Certificate deployment could not be confirmed. Check make dnsfilter-status.")
        notice("Installed the renewed certificate." if result == b"installed"
               else "Certificate is current. DNS was not restarted.", "success")
