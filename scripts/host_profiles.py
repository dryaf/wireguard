"""One reviewed, public host description for Ansible, login probes and export."""

import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import tempfile

from gateway import confirm_operation, endpoint, ssh_args, ssh_port, valid_alias, valid_host

KEY = Path("/run/wireguard/deploy.pub")
ROOT = Path(__file__).resolve().parents[1]
BASE = ("bash python3 python3-apt ca-certificates openssh-client systemd systemd-sysv libpam-systemd "
        "dbus-user-session podman crun netavark aardvark-dns uidmap passt slirp4netns fuse-overlayfs "
        "util-linux coreutils procps")
TOOLS = "bash python3 ssh ssh-keygen loginctl systemctl busctl podman newuidmap newgidmap unshare pasta slirp4netns fuse-overlayfs timeout findmnt"
PROFILES = {
    "app": dict(storage="off", checks={
        "application deployment": dict(packages=["rsync", "jq", "curl"],
                                       tools=["rsync", "jq", "flock", "sync", "curl"]),
        "backup source": dict(packages=["sqlite3"], tools=["prlimit", "sqlite3"]),
    }),
    "pi": dict(storage="home", checks={
        "monitoring prerequisites": dict(packages=["bubblewrap"], tools=["bwrap"]),
    }),
}
EXAMPLE = "app1 ansible_host=app1.example.net ansible_user=admin server_profile=app server_deploy_user=webdeploy"
SSH_FIELDS = {"ansible_host", "ansible_port", "ansible_user"}


def validate_connection(name, keys):
    if any(key.startswith("ansible_") and key not in SSH_FIELDS for key in keys):
        raise ValueError(f"{name} requires direct SSH. Remove Ansible connection and execution overrides.")


def resolve(server):
    name, host, port, values = server
    profile = values.get("server_profile")
    if profile not in ("app", "pi"):
        raise ValueError(f"{name} requires server_profile=app or pi. Review [servers], for example\n{EXAMPLE}")
    defaults = PROFILES[profile]
    if not valid_alias(name) or name.startswith("_") or len(name) > 63 or ".." in name:
        raise ValueError("Invalid Deploy alias.")
    if not isinstance(values.get("ansible_host", host), str) or not valid_host(host) or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9.:-]*", host):
        raise ValueError(f"{name} needs a direct Deploy-compatible SSH endpoint.")
    raw_port = str(values.get("ansible_port", 22))
    if ssh_port(raw_port) != port or raw_port.strip() != raw_port:
        raise ValueError("SSH port changed.")
    validate_connection(name, values)
    admin = values.get("ansible_user")
    user = values.get("server_deploy_user", "deploy")
    if not isinstance(admin, str) or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]*", admin):
        raise ValueError(f"Set ansible_user for {name}. Example\n{EXAMPLE}")
    if not isinstance(user, str) or not re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", user) or user in (admin, "root", "nobody"):
        raise ValueError("Set a distinct normal server_deploy_user.")
    adopt = values.get("server_adopt_deploy_user", False)
    if not isinstance(adopt, bool):
        if not isinstance(adopt, str) or adopt.lower() not in ("true", "false"):
            raise ValueError("server_adopt_deploy_user requires true or false.")
        adopt = adopt.lower() == "true"
    storage = values.get("server_pi_backup_storage", defaults["storage"])
    mount = values.get("server_pi_backup_mount", "")
    if profile != "pi" and any(k.startswith("server_pi_") for k in values):
        raise ValueError("Pi storage settings require server_profile=pi.")
    if storage not in ("home", "mount", "off") or (storage == "mount") != ("server_pi_backup_mount" in values):
        raise ValueError("Use home, off or mount with server_pi_backup_mount only for mount.")
    if storage == "mount" and (not isinstance(mount, str) or not re.fullmatch(r"(/[A-Za-z0-9_.-]+)+", mount)
                               or any(part in (".", "..") for part in mount.split("/"))):
        raise ValueError("Set a clean absolute backup mount path.")
    return dict(alias=name, host=host, port=port, admin=admin, user=user, profile=profile,
                adopt=adopt, storage=storage, mount=mount,
                packages=BASE.split() + [p for check in defaults["checks"].values() for p in check["packages"]],
                tools=TOOLS.split(), checks=defaults["checks"],
                capabilities=["runtime", *defaults["checks"]] + (["backup storage"] if storage != "off" else []))


def public_key(path):
    if path.stat().st_size > 16384:
        raise ValueError("Oversized public key file.")
    raw = path.read_bytes()
    if not re.fullmatch(rb"(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(?:256|384|521))[ \t]+[A-Za-z0-9+/]+=*(?:[ \t]+[^\r\n\x00]*)?\r?\n?", raw):
        raise ValueError("Supply one plain OpenSSH public key without options.")
    key = b" ".join(raw.split()[:2])
    result = subprocess.run(["ssh-keygen", "-lf", "-", "-E", "sha256"], input=key + b"\n", capture_output=True)
    if result.returncode or len(result.stdout.splitlines()) != 1:
        raise ValueError("OpenSSH rejected the deployment public key.")
    fingerprint = result.stdout.split()[1].decode("ascii")
    agent = subprocess.run(["ssh-add", "-L"], capture_output=True, timeout=15)
    if agent.returncode or not any(line.split()[:2] == key.split() for line in agent.stdout.splitlines()):
        raise ValueError("Load the matching deployment identity into the selected agent.")
    return fingerprint


def review(server):
    spec = resolve(server)
    spec["fingerprint"] = public_key(KEY)
    return spec


def verify_session(spec, known_hosts, receipt, apply):
    server = spec["alias"], spec["host"], spec["port"], {"ansible_user": spec["user"]}
    args = ssh_args(server, known_hosts) + ["-F", "/dev/null", "-S", "none", "-o", "ControlMaster=no",
                                           "-o", "IdentitiesOnly=yes", "-i", str(KEY), "-T", spec["host"],
                                           "python3 -I -"]
    # No inventory data enters the remote command. Supply JSON as a Python literal.
    data = json.dumps(dict(spec, **receipt, initialize=apply))
    program = "INPUT = " + repr(data) + "\n" + (ROOT / "files/host_session.py").read_text()
    try:
        result = subprocess.run(args, input=program, text=True, capture_output=True, timeout=150)
        report = json.loads(result.stdout)
        if not isinstance(report, dict) or not all(isinstance(v, str) for v in report.values()):
            raise ValueError("Invalid probe result.")
    except (subprocess.TimeoutExpired, ValueError):
        raise ValueError("Deployment login unverified. Check SSH policy, the selected identity and user session.") from None
    for label in ["runtime", "application deployment", "backup source", "monitoring prerequisites", "backup storage"]:
        print(f"{label} — {report.get(label, 'unverified' if label in spec['capabilities'] else 'inapplicable')}")
    if result.returncode or any(not report.get(k, "").startswith("passed") for k in spec["capabilities"]):
        raise ValueError("Correct the failed prerequisite and repeat host-check.")


def stage_inventory(directory, spec):
    # Never reparse a mutable operator inventory in an execution process.
    # Reconstruct only the direct connection and the reviewed profile fields.
    values = dict(ansible_host=spec["host"], ansible_port=spec["port"], ansible_user=spec["admin"],
                  server_profile=spec["profile"], server_deploy_user=spec["user"],
                  server_adopt_deploy_user=spec["adopt"])
    if spec["profile"] == "pi":
        values["server_pi_backup_storage"] = spec["storage"]
        if spec["storage"] == "mount":
            values["server_pi_backup_mount"] = spec["mount"]
    path = directory / "reviewed.yml"
    with path.open("x") as stream:
        json.dump({"servers": {"hosts": {spec["alias"]: values}}}, stream)
    path.chmod(0o400)
    return str(path)


def target_lease(inventory, owner, release):
    args = ["timeout", "--kill-after=5", "60", "ansible", "servers", "-i", inventory,
            "--become", "-M", str(ROOT / "library"),
            "-m", "host_lock", "-a", json.dumps({"owner": owner, "release": release})]
    subprocess.run(args, check=True)


def execute(command, server, select_again, run, known_hosts):
    spec = review(server)
    print(f"{spec['alias']} ({endpoint(server)}) profile={spec['profile']} administrator={spec['admin']} "
          f"deployment={spec['user']} key={spec['fingerprint']} storage={spec['storage']} {spec['mount']}", flush=True)
    with tempfile.TemporaryDirectory() as work:
        inventory = stage_inventory(Path(work), spec)
        receipt = Path(work) / "verified.json"

        def play(check, preview, owner=None):
            args = ["ansible-playbook", "-i", inventory, "server_host_check.yml" if check else "server_prepare.yml",
                    "--limit", spec["alias"], "--extra-vars", json.dumps({"reviewed_host": spec, "host_check_only": check})]
            env = dict(os.environ, SERVER_RECEIPT=str(receipt), SERVER_PLAN=str(receipt.with_name("plan")))
            env.pop("SERVER_LOCK", None)
            env.pop("WG_CONFIRM", None)
            if preview or check:
                args.append("--check")
            else:
                # Stop the controller before the one-hour target lease can expire.
                args[:0] = ["timeout", "--kill-after=30", "3200"]
                env.update(WG_CONFIRM=f"host-apply/{spec['profile']}/{spec['alias']}", SERVER_LOCK=owner)
            run(*args, operation=command, env=env)

        play(command == "host-check", command != "host-check")
        if command == "host-plan":
            return
        if command == "host-apply":
            confirm_operation(server, "host-apply/" + spec["profile"], "Prepare packages, updates, key and lingering.", scripted=True)
            if review(select_again()) != spec:
                raise ValueError("Reviewed inputs changed. Repeat host-plan.")
        owner = secrets.token_hex(16) if command == "host-apply" else None
        if owner:
            target_lease(inventory, owner, False)
        try:
            if owner:
                if review(select_again()) != spec:
                    raise ValueError("Reviewed inputs changed while acquiring the lease. Repeat host-plan.")
                play(False, False, owner)
            if not receipt.is_file():
                raise ValueError("Privileged verification did not complete.")
            if public_key(KEY) != spec["fingerprint"]:
                raise ValueError("Deployment identity changed. Repeat host-plan.")
            verify_session(spec, known_hosts, json.loads(receipt.read_text()), owner is not None)
        finally:
            if owner:
                target_lease(inventory, owner, True)
        print(f"{spec['alias']} passed privileged and deployment login checks for the requested capabilities.")


def initialize(path):
    if path.stat().st_size:
        raise ValueError("Existing inventory. Add another [servers] line manually.")
    name = os.environ.get("WG_SERVER") or input("Inventory alias: ")
    profile = input("Profile (app/pi): ")
    host = input("SSH host: ")
    port = ssh_port(input("SSH port [22]: ") or "22")
    admin = input("Administrator username: ")
    user = input("Separate deployment username [deploy]: ") or "deploy"
    fields = dict(ansible_host=host, ansible_user=admin, ansible_port=port,
                  server_profile=profile, server_deploy_user=user)
    resolve((name, host, port, fields))
    path.write_text("[servers]\n" + name + " " + " ".join(f"{k}={v}" for k, v in fields.items()) + "\n")
