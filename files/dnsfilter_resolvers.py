#!/usr/bin/python3
"""Manage the encrypted DNS source through the running filter's policy API."""

from contextlib import closing
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

SOURCE = "wg-hagezi-doh"
URL = "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/doh-onlydomains.txt"
# These exact rules continue to work when a profile skips public ad lists.
CORE = ("cloudflare-dns.com", "security.cloudflare-dns.com", "family.cloudflare-dns.com",
        "one.one.one.one", "dns.google", "dns.quad9.net", "dns.adguard-dns.com",
        "family.adguard-dns.com", "unfiltered.adguard-dns.com")
DB = Path("/var/lib/wireguard-dnsfilter/dnsfilter.db")
LOCK = Path("/run/wireguard-dnsfilter-setup.lock")


def admin(*args):
    result = subprocess.run(["podman", "exec", "wireguard-dnsfilter", "/dns-filter", "-configFile",
                             "/etc/dnsfilter.yml", "-admin", *args], capture_output=True, timeout=135, check=True)
    return json.loads(result.stdout)


def verify_source():
    # The list API deliberately omits URLs. Never enable an unrelated feed
    # that an administrator happens to have registered under our name.
    with closing(sqlite3.connect(DB.as_uri() + "?mode=ro", uri=True)) as db:
        if db.execute("SELECT location FROM blocklists WHERE name=?", (SOURCE,)).fetchone() != (URL,):
            raise ValueError("Unexpected resolver list location. Review the existing source.")


def synchronize(action, call=admin, verify=verify_source):
    def source():
        return next((row for row in call("list") if row["name"] == SOURCE), None)

    before = source()
    if before:
        verify()
        if before["format"] != "wildcard" or before["profiles_only"]:
            raise ValueError("Unexpected resolver list format or scope")
    if action == "rollback":
        if not before or not before["previous"]:
            raise ValueError("No previous encrypted DNS list revision")
        call("rollback", SOURCE)
        return source()
    # Keep explicit operator decisions (including scheduled exceptions).
    rules = {r["domain"] for r in call("rules") if r["scope"] == "exact"}
    for domain in CORE:
        if domain not in rules:
            call("deny", domain, "exact")
    if not before:
        call("add", SOURCE, "wildcard", URL)
    if not before or not before["revision"] or action == "refresh":
        call("refresh", SOURCE)
    current = source()
    if not current or not current["revision"] or not current["entries"]:
        raise ValueError("Missing or empty resolver list")
    if not current["enabled"]:
        call("enable", SOURCE)
    return source()


def main(action):
    LOCK.mkdir(mode=0o700)
    try:
        if any((Path("/etc/wireguard-dnsfilter") / area / "pending").exists() for area in ("recovery", "renewal")):
            raise ValueError("Resolve the pending DNS recovery first")
        changed = False

        def apply(*args):
            nonlocal changed
            result = admin(*args)
            changed |= args[0] not in ("list", "rules")
            return result

        row = synchronize(action, apply)
        print(f"{'Updated' if changed else 'Current'} {SOURCE} revision {row['revision']}, {row['entries']} domains")
    finally:
        LOCK.rmdir()


if __name__ == "__main__":
    try:
        main(sys.argv[1])
    except (ValueError, OSError, sqlite3.Error, subprocess.SubprocessError) as error:
        sys.exit(f"Resolver list update failed ({error}). Check full mode and source health in the dashboard.")
