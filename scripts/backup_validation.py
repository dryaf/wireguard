"""Validate verified gateway files and recover only managed deployment settings."""

from contextlib import closing
from datetime import datetime, timezone
import json
import sqlite3
import ssl
import subprocess

from cryptography import x509
import yaml

import server_state as state
from cli_output import notice
from dnsfilter import runtime
from dnsfilter_admin import ADMIN_HASH, admin_hostname
from wireguard import wireguard_address, wireguard_gateway, wireguard_number, wireguard_peer_networks
from wireguard_config import sections, one_value
from wireguard_firewall import managed_policy
from wireguard_manager import WireGuardManager
from wireguard_policy import usable_key


def network_settings(wg):
    config = (wg / "wg0.conf").read_text()
    interface, *peers = sections(config)
    if interface["section"] != "interface" or any(p["section"] != "peer" for p in peers):
        raise ValueError("Unexpected WireGuard sections")
    private = (wg / "privatekey").read_text().strip()
    if not usable_key(private) or private != one_value(interface, "privatekey"):
        raise ValueError("Server key mismatch")
    WireGuardManager(wg).validate_registry(config)
    policy = managed_policy(config)
    if not policy or len(policy) == 3 and policy[2] != 1053:
        raise ValueError("Unsupported firewall hooks")
    address = wireguard_address(one_value(interface, "address"))
    settings = dict(wireguard_address=address,
                    wireguard_port=wireguard_number(one_value(interface, "listenport"), 1, 65535),
                    wireguard_mtu=wireguard_number(one_value(interface, "mtu"), 1280, 65535),
                    dnsfilter_enabled=len(policy) == 3, dns_server=policy[0])
    rp = wg / "rosenpass/port"
    if rp.exists():
        settings["rosenpass_port"] = wireguard_number(rp.read_text().strip(), 1, 65535)
    if settings["dnsfilter_enabled"] and policy[0] != wireguard_gateway(address):
        raise ValueError("Unexpected DNS gateway")
    return settings, config


def check_database(db):
    with closing(sqlite3.connect(db.as_uri() + "?immutable=1", uri=True)) as conn:
        conn.execute("PRAGMA trusted_schema=OFF")
        if conn.execute("PRAGMA quick_check").fetchone() != ("ok",):
            raise ValueError("Invalid database")
        conn.execute("SELECT name FROM blocklists LIMIT 1")


def check_admin(directory, admin, config, settings):
    domain = admin_hostname(admin)
    cert = directory / "admin.crt"
    ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(cert, directory / "admin.key", password="")
    if not ADMIN_HASH.fullmatch((directory / "admin.hash").read_text().strip()):
        raise ValueError("Invalid administrator password hash")
    # Match the installer's OpenSSL hostname rules, including wildcard SANs.
    # Check dates separately so an old archive can still recover VPN access.
    leaf = x509.load_pem_x509_certificate(cert.read_bytes())
    names = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    if not names.get_values_for_type(x509.DNSName):
        raise ValueError("Missing DNS subject alternative name")
    subprocess.run(["openssl", "verify", "-no_check_time", "-partial_chain", "-trusted", cert,
                    "-verify_hostname", domain, cert], check=True, capture_output=True)
    now = datetime.now(timezone.utc)
    if leaf.not_valid_before_utc > now:
        raise ValueError("Certificate is not yet valid")
    if admin["allowed_clients"][0] not in wireguard_peer_networks(config):
        settings["dnsfilter_admin_peer"] = "disabled"
        notice("The DNS administrator is no longer enrolled. Recovery will leave HTTPS and renewal off. "
               "Run make dnsfilter-admin-setup to reassign access.", "warning")
    elif leaf.not_valid_after_utc <= now:
        settings["dnsfilter_admin_peer"] = "disabled"
        notice("Expired certificate. HTTPS will remain off until you run make dnsfilter-admin-setup.", "warning")
    return domain


def inspect_state(paths):
    wg, dns, data = (paths[k] for k in state.ROOTS)
    settings, config = network_settings(wg)
    db = data / "dnsfilter.db"
    if db.exists():
        check_database(db)
    domain = None
    if settings["dnsfilter_enabled"] or (dns / "config.yml").exists():
        saved = yaml.safe_load((dns / "config.yml").read_text())
        info = runtime(saved)
        settings.update(dnsfilter_mode="full" if info else "lightweight",
                        dnsfilter_admin_peer=None, dnsfilter_admin_hostname=None)
        for flag in ("ads", "porn", "malware"):
            settings["dnsfilter_block_" + flag] = saved.get("filter_" + flag, False)
        if info and not db.exists():
            raise ValueError("Missing DNS database")
        if info and settings["dnsfilter_enabled"]:
            # UFW runs before config.yml exists on the replacement gateway.
            settings["wireguard_restore_web_gateway"] = wireguard_gateway(settings["wireguard_address"])
        if "admin_addr" in info:
            domain = check_admin(dns / "admin", saved["dashboard"]["admin"], config, settings)
    credentials = dns / "renewal/inwx.json"
    if credentials.exists():
        values = json.loads(credentials.read_text())
        if domain and values["hostname"] != domain:
            raise ValueError("Renewal hostname differs from the dashboard")
        if not all(isinstance(values[k], str) and values[k] for k in ("username", "password", "email", "hostname")):
            raise ValueError("Incomplete renewal settings")
    renew = bool(domain and credentials.exists() and settings["dnsfilter_admin_peer"] != "disabled")
    return settings, renew
