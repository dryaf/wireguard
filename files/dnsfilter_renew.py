#!/usr/bin/python3
"""Transactional dashboard certificate deployment and legacy gateway renewal."""

from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.request


BASE = Path("/etc/wireguard-dnsfilter")
STATE = BASE / "renewal"
ADMIN = BASE / "admin"
LOCK = Path("/run/wireguard-dnsfilter-setup.lock")
SERVICE = "wireguard-dnsfilter.service"
TIMER = "wireguard-dnsfilter-renew.timer"


def run(*args, **kwargs):
    # Never relay ACME provider responses or credentials to the journal.
    subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL, check=True, timeout=900, **kwargs)


def hostname():
    import yaml
    admin = yaml.safe_load((BASE / "config.yml").read_text()).get("dashboard", {}).get("admin", {})
    if not admin.get("enabled"):
        return None
    match = re.fullmatch(r"https://([a-z0-9][a-z0-9.-]{1,251}[a-z0-9]):18443", admin["origin"])
    if not match or ".." in match[1]:
        raise ValueError("Invalid administrator origin")
    return match[1]


def issue(settings):
    domain = settings["hostname"]
    root = STATE / "lego"
    cert = root / "certificates" / (domain + ".crt")
    key = cert.with_suffix(".key")
    env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": str(STATE),
           "INWX_USERNAME": settings["username"], "INWX_PASSWORD": settings["password"]}
    if settings.get("shared_secret"):
        env["INWX_SHARED_SECRET"] = settings["shared_secret"]
    args = ["renew", "--days", "30"] if cert.exists() and key.exists() else ["run"]
    run("/usr/bin/lego", "--path", str(root), "--accept-tos", "--email", settings["email"],
        "--dns", "inwx", "--domains", domain, *args, env=env)
    return cert, key


def validate(domain, cert, key):
    # Lego's bundled PEM contains both leaf and intermediate certificates.
    run("openssl", "verify", "-purpose", "sslserver", "-verify_hostname", domain,
        "-untrusted", str(cert), str(cert))
    run("openssl", "x509", "-in", str(cert), "-checkend", "86400", "-noout")
    ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(cert, key, password="")


def restart():
    run("systemctl", "restart", SERVICE)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    for _ in range(30):
        try:
            with opener.open("http://127.0.0.1:18080/health", timeout=2) as reply:
                if reply.read(32).strip() == b"OK":
                    run("podman", "exec", "wireguard-dnsfilter", "/dns-filter", "-configFile",
                        "/etc/dnsfilter.yml", "-checkDNS", "127.0.0.1:1053")
                    return
        except (OSError, subprocess.SubprocessError):
            pass
        time.sleep(1)
    raise RuntimeError("DNS readiness check failed")


def deploy(domain, cert, key):
    validate(domain, cert, key)
    if ADMIN.is_symlink() or any((ADMIN / name).is_symlink() for name in ("admin.crt", "admin.key")):
        raise ValueError("Unsafe credential path")
    updates = {"admin.crt": cert, "admin.key": key}
    if all(src.read_bytes() == (ADMIN / name).read_bytes() for name, src in updates.items()):
        return False
    # Stage outside the directory mounted in the container. A retained pending
    # directory also prevents an interrupted rotation losing the last pair.
    pending = STATE / "pending"
    pending.mkdir(mode=0o700)
    for name, src in updates.items():
        shutil.copy2(ADMIN / name, pending / name)
        os.chown(pending / name, 0, 65532)
        new = pending / ("new-" + name)
        shutil.copyfile(src, new)
        os.chown(new, 0, 65532)
        new.chmod(0o640)
    try:
        for name in updates:
            os.replace(pending / ("new-" + name), ADMIN / name)
        restart()
    except Exception:
        for name in updates:
            os.replace(pending / name, ADMIN / name)
        restart()
        shutil.rmtree(pending)
        raise
    shutil.rmtree(pending)
    return True


@contextmanager
def deployment_lock():
    LOCK.mkdir(mode=0o700)
    try:
        if (BASE / "recovery/pending").exists() or (STATE / "pending").exists():
            raise ValueError("Resolve the pending DNS recovery first")
        yield
    finally:
        LOCK.rmdir()


def certificate_hash():
    return hashlib.sha256((ADMIN / "admin.crt").read_bytes()).hexdigest()


def controller_deploy():
    # The controller validates the dashboard origin in this exact configuration.
    # No provider settings or ACME account data belong in the transfer.
    data = sys.stdin.buffer.read(65537)
    if len(data) > 65536:
        raise ValueError("Certificate transfer too large")
    request = json.loads(data)
    if set(request) != {"hostname", "config_hash", "previous", "chain", "key"}:
        raise ValueError("Unexpected deployment fields")
    with deployment_lock(), tempfile.TemporaryDirectory(dir=STATE) as tmp:
        if ((STATE / "inwx.json").exists() or certificate_hash() != request["previous"]
                or hashlib.sha256((BASE / "config.yml").read_bytes()).hexdigest() != request["config_hash"]):
            raise ValueError("Gateway settings changed")
        cert, key = Path(tmp) / "chain.pem", Path(tmp) / "key.pem"
        cert.write_text(request["chain"])
        key.write_text(request["key"])
        changed = deploy(request["hostname"], cert, key)
        print("installed" if changed else "current")


def main(action):
    os.umask(0o077)
    if STATE.is_symlink():
        raise ValueError("Unsafe renewal directory")
    if action == "controller-info":
        if (STATE / "inwx.json").exists():
            sys.exit("Gateway renewal configured. Disable it before enabling controller renewal.")
        if not (ADMIN / "admin.crt").is_file():
            sys.exit("Enable HTTPS administration first with make dnsfilter-admin-setup.")
        with deployment_lock():
            print(json.dumps({"config": (BASE / "config.yml").read_bytes().decode(),
                              "previous": certificate_hash()}))
        return
    STATE.mkdir(mode=0o700, exist_ok=True)
    with (STATE / "lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if action == "controller-deploy":
            return controller_deploy()
        credentials = STATE / "inwx.json"
        if action == "disable":
            run("systemctl", "disable", "--now", TIMER)
            credentials.unlink(missing_ok=True)
            return
        if action != "renew":
            raise ValueError("Unknown action")
        # Only for gateways restored from backups with legacy automation.
        settings = json.loads(credentials.read_text())
        domain = hostname()
        if not domain:
            print("Administration disabled, skipping renewal")
            return
        if domain != settings["hostname"]:
            raise ValueError("Run setup again for the active hostname")
        cert, key = issue(settings)
        with deployment_lock():
            if domain != hostname():
                raise ValueError("Administrator hostname changed during issuance")
            changed = deploy(domain, cert, key)
        print("Installed renewed certificate" if changed else "Installed certificate is current")


if __name__ == "__main__":
    try:
        main(sys.argv[1])
    except Exception as error:
        if sys.argv[1].startswith("controller-"):
            sys.exit("Certificate deployment failed. Check dashboard configuration, TLS, DNS health and pending recovery.")
        sys.exit(f"Certificate operation failed ({type(error).__name__}). Check INWX access, TLS and DNS service health, and pending recovery files.")
