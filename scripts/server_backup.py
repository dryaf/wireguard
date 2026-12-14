"""Create, verify and select encrypted gateway archives on the controller."""

from datetime import datetime, timezone
import getpass
import os
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "files"), str(ROOT / "filter_plugins")]
import server_state as state
from backup_crypto import decrypt, encrypt
from backup_validation import inspect_state
from cli_output import notice, progress
from server_restore import gateway, recover

BACKUPS = ROOT / "backups"


def verify(source, password, plain):
    decrypt(source, plain, password)
    with tempfile.TemporaryDirectory() as tmp:
        paths = {k: Path(tmp) / k for k in state.ROOTS}
        try:
            names = state.unpack(plain, paths)
            settings, renewal = inspect_state(paths)
            settings["wireguard_restore_updates"] = state.UPDATES_OFF not in names
        except Exception:
            # YAML, JSON and key parsing errors can contain private material.
            raise ValueError("Backup contents failed VPN, DNS or credential validation.") from None
    plain.seek(0)
    return settings, renewal


def save(server, ssh_command, password):
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    dest = BACKUPS / f"{server[0]}-{stamp}-{os.urandom(4).hex()}.wgbackup"
    with tempfile.NamedTemporaryFile(dir=BACKUPS) as encrypted:
        progress(f"[1/2] Receiving and encrypting the backup from {server[0]}…")
        with subprocess.Popen(gateway(server, ssh_command, "backup"), stdout=subprocess.PIPE,
                              stdin=subprocess.DEVNULL) as proc:
            with proc.stdout:
                encrypt(proc.stdout, encrypted, password)
            if proc.wait():
                raise ValueError("Gateway backup failed. No archive published.")
        encrypted.flush()
        os.fsync(encrypted.fileno())
        progress("[2/2] Verifying the encrypted backup before saving it…")
        with tempfile.TemporaryFile() as plain:
            verify(encrypted, password, plain)
        os.link(encrypted.name, dest)
    notice(f"Verified encrypted backup saved to backups/{dest.name}", "success")


def manage(command, server, ssh_command, inventory):
    os.umask(0o077)
    if command == "server-backup":
        password = getpass.getpass("New backup passphrase (at least 16 characters): ")
        if len(password) < 16:
            raise ValueError("Use a backup passphrase of at least 16 characters.")
        if getpass.getpass("Confirm backup passphrase: ") != password:
            raise ValueError("Backup passphrases did not match. No backup was started.")
        return save(server, ssh_command, password.encode())
    files = sorted(p for p in BACKUPS.glob("*.wgbackup") if not p.is_symlink() and p.is_file())
    if not files:
        raise ValueError("No encrypted archives in backups/")
    for i, path in enumerate(files, 1):
        print(f"{i}. {path.name!r}")
    while True:
        answer = input("Backup number (Enter to cancel): ").strip()
        if not answer:
            raise ValueError("Backup selection cancelled.")
        if answer.isdecimal() and len(answer) <= len(str(len(files))) and 1 <= int(answer) <= len(files):
            break
        notice(f"Choose a backup number from 1 to {len(files)}.", "warning", file=sys.stderr)
    index = int(answer)
    password = getpass.getpass("Backup passphrase: ").encode()
    with files[index - 1].open("rb") as source, tempfile.TemporaryFile() as plain:
        progress("Authenticating the archive and checking VPN and DNS settings…")
        settings, renewal = verify(source, password, plain)
        notice("Archive authentication and state checks passed.", "success")
        if command == "server-restore":
            recover(server, ssh_command, inventory, plain, settings, renewal)
