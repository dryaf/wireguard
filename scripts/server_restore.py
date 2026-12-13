"""Orchestrate the replacement host one confirmed, resumable step at a time."""

import hashlib
import json
from pathlib import Path
import shutil
import subprocess

from dnsfilter_admin import install_renewal
from gateway import gateway_command
import server_state as state

PLAYBOOKS = {"firewall": "server_firewall_setup.yml", "hardening": "server_hardening.yml",
             "setup": "wireguard_server_setup.yml", "verify": "server_debug_vpn.yml"}


def gateway(server, ssh_command, *args):
    return gateway_command(server, ssh_command, "/usr/bin/python3", "-I", "-c",
                           Path(state.__file__).read_text(), *args)


def run_steps(proc, plain, execute):
    """Send an acknowledgement only after each external command succeeds."""
    with proc.stdin, proc.stdout:
        while True:
            action = proc.stdout.readline(32).decode("ascii").strip()
            if action == "complete":
                return
            if action == "choose":
                harden = input("Apply project OS hardening, key-only SSH and Fail2Ban too? [y/N]: ")
                proc.stdin.write(b"hardening\n" if harden.strip().lower() in ("y", "yes") else b"firewall\n")
            elif action == "upload":
                print("Transferring verified state to the replacement gateway.", flush=True)
                shutil.copyfileobj(plain, proc.stdin)
            elif action in PLAYBOOKS or action == "renewal":
                execute(action)
                proc.stdin.write(b"ok\n")
            else:
                raise ValueError("Recovery session ended unexpectedly. Check the gateway message.")
            proc.stdin.flush()


def recover(server, ssh_command, inventory, plain, settings, renewal):
    name, host, port, _ = server
    print(f"Restore or resume VPN, peer access and DNS state on {name} ({host}:{port}).\n"
          "Use a fresh server with console access. Recovery enables UFW and applies server setup.\n"
          "Retire the original gateway first. Peers revoked since this backup will regain access.")
    if input(f"Type RESTORE {name} to proceed: ") != f"RESTORE {name}":
        raise ValueError("Restore cancelled")

    def execute(action):
        if action == "renewal":
            if renewal and settings["dnsfilter_enabled"]:
                install_renewal(name, inventory)
                subprocess.run(gateway_command(server, ssh_command, "systemctl", "enable", "--now",
                                               "wireguard-dnsfilter-renew.timer"), check=True)
        else:
            subprocess.run(["ansible-playbook", "-i", inventory, PLAYBOOKS[action], "--limit", name,
                            "--extra-vars", json.dumps(dict(settings, wireguard_restore_target=name))], check=True)

    size = plain.seek(0, 2)
    plain.seek(0)
    digest = hashlib.file_digest(plain, "sha256").hexdigest()
    plain.seek(0)
    command = gateway(server, ssh_command, "recover", digest, str(size))
    try:
        with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as proc:
            run_steps(proc, plain, execute)
        if proc.returncode:
            raise subprocess.CalledProcessError(proc.returncode, "gateway recovery")
    except (OSError, ValueError, subprocess.SubprocessError, KeyboardInterrupt):
        print("Recovery did not finish. Resolve the reported error and rerun make server-restore with the same backup.")
        raise
    print("Check client endpoints, VPN connectivity, administrator access and revocations before use.")
