"""Orchestrate the replacement host one confirmed, resumable step at a time."""

import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess

from cli_output import notice, progress
from dnsfilter_admin import install_renewal
from gateway import endpoint, gateway_command, require_gateway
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
                harden = input("Apply OS hardening, key-only SSH and Fail2Ban, removing saved iptables rules? [y/N]: ")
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
    require_gateway(server)
    name = server[0]
    notice(f"Restore or resume VPN, peer access and DNS state on {name} ({endpoint(server)}).\n"
           "Use a fresh server with console access. Recovery enables UFW and applies server setup.\n"
           "Retire the original gateway first. Peers revoked since this backup will regain access.", "warning")
    if input(f"Type RESTORE {name} to proceed: ") != f"RESTORE {name}":
        raise ValueError("Restore cancelled")

    def execute(action):
        if action == "renewal":
            if renewal and settings["dnsfilter_enabled"]:
                progress(f"Restoring automatic certificate renewal on {name}…")
                install_renewal(name, inventory)
                subprocess.run(gateway_command(server, ssh_command, "systemctl", "enable", "--now",
                                               "wireguard-dnsfilter-renew.timer"), check=True)
        else:
            # The operator already typed RESTORE for this host and chose whether to harden it.
            env = os.environ.copy()
            env.pop("WG_CONFIRM", None)
            if action in ("hardening", "firewall"):
                target = "server-hardening" if action == "hardening" else "vpn-firewall-setup"
                env["WG_CONFIRM"] = f"{target}/{name}"
            progress(f"Recovery on {name} · running {PLAYBOOKS[action]}…")
            subprocess.run(["ansible-playbook", "-i", inventory, PLAYBOOKS[action], "--limit", name,
                            "--extra-vars", json.dumps(dict(settings, wireguard_restore_target=name))], check=True, env=env)

    progress(f"Checking recovery state on {name}…")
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
        notice("Recovery did not finish. Resolve the reported error and rerun make server-restore with the same backup.",
               "error")
        raise
    print("Check client endpoints, VPN connectivity, administrator access and revocations before use.")
