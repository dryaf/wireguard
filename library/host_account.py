#!/usr/bin/python
"""Inspect and enroll one local, unprivileged account. Never log key material."""

import base64
import fcntl
import grp
import hashlib
import os
from pathlib import Path
import pwd
import re
import secrets
import shutil
import stat
import subprocess
import tempfile
from contextlib import ExitStack

from ansible.module_utils.basic import AnsibleModule


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def validate_ranges(entries, owners, effective=None):
    selected = [(start, size) for owner, start, size in entries if owner in owners]
    if effective is not None:
        require(not selected or sorted(selected) == sorted(effective),
                "Local and effective subordinate IDs disagree. Review NSS configuration.")
        selected = effective
    others = [(start, size) for owner, start, size in entries if owner not in owners]
    require(selected and sum(size for _, size in selected) >= 65536,
            "Allocate at least 65536 subordinate IDs before adoption. Review any existing container store first.")
    for i, (start, size) in enumerate(selected):
        require(start >= 65536 and size > 0 and start + size <= 4294967295 and
                all(start + size <= a or a + b <= start for a, b in others + selected[:i]),
                "Invalid or overlapping subordinate IDs. Resolve allocations without resetting live storage.")
    return sorted(selected)


def mappings(user):
    result = {}
    for kind in ("uid", "gid"):
        path = Path("/etc/sub" + kind)
        rows = []
        for line in path.read_text().splitlines() if path.exists() else []:
            if line and not line.startswith("#"):
                owner, start, count = line.split(":")
                rows.append((owner, int(start), int(count)))
        effective = None
        if shutil.which("getsubids"):
            args = ["getsubids"] + (["-g"] if kind == "gid" else []) + [user.pw_name]
            output = subprocess.check_output(args, text=True, timeout=10)
            effective = [tuple(map(int, line.split()[2:])) for line in output.splitlines()]
        result[kind] = validate_ranges(rows, {user.pw_name, str(user.pw_uid)}, effective)
    return result


def safe_entry(info, uid, directory):
    kind = stat.S_ISDIR if directory else stat.S_ISREG
    require(kind(info.st_mode) and info.st_uid == uid and not info.st_mode & 0o7022
            and (directory or info.st_nlink == 1), "Unsafe ownership, type or mode in deployment home/.ssh.")


def key_present(data, key):
    kind, body = key.split()
    present = False
    for line in data.splitlines():
        if line.lstrip().startswith(b"#"):
            continue
        if body in line:
            require(line.split()[:2] == [kind, body],
                    "Selected key already has options or restrictions. Review it manually.")
            present = True
    return present


def authorize(home, uid, key, install):
    # Operate as the account, pin each parent and keep the original inode.
    flags = os.O_DIRECTORY | os.O_NOFOLLOW
    with ExitStack() as handles:
        root = os.open(home, flags)
        handles.callback(os.close, root)
        safe_entry(os.fstat(root), uid, True)
        try:
            folder = os.open(".ssh", flags, dir_fd=root)
        except FileNotFoundError:
            if not install:
                return False
            os.mkdir(".ssh", 0o700, dir_fd=root)
            os.fsync(root)
            folder = os.open(".ssh", flags, dir_fd=root)
        handles.callback(os.close, folder)
        safe_entry(os.fstat(folder), uid, True)
        name = "authorized_keys"
        access = os.O_RDWR | os.O_APPEND | os.O_CREAT if install else os.O_RDONLY
        try:
            fd = os.open(name, access | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600, dir_fd=folder)
        except FileNotFoundError:
            if install:
                raise
            return False
        handles.callback(os.close, fd)
        safe_entry(os.fstat(fd), uid, False)
        lock = fcntl.LOCK_EX if install else fcntl.LOCK_SH
        fcntl.flock(fd, lock | fcntl.LOCK_NB)
        before = os.fstat(fd)
        with os.fdopen(fd, "rb", closefd=False) as source:
            data = source.read(1048577)
        require(len(data) <= 1048576, "Review oversized authorized_keys.")
        now = os.stat(name, dir_fd=folder, follow_symlinks=False)
        require(os.path.samestat(before, now) and before.st_ctime_ns == now.st_ctime_ns,
                "Concurrent key change. Review and retry.")
        safe_entry(now, uid, False)
        present = key_present(data, key)
        if present or not install:
            return present
        # A single append cannot overwrite a concurrent writer's records.
        record = (b"\n" if data and not data.endswith(b"\n") else b"") + key + b"\n"
        require(len(data) + len(record) <= 1048576, "Review oversized authorized_keys.")
        require(os.write(fd, record) == len(record), "Incomplete key append. Review and retry.")
        os.fsync(fd)
        os.fsync(folder)
        require(os.path.samestat(before, os.stat(name, dir_fd=folder, follow_symlinks=False)),
                "Key file replaced during enrollment. Review and retry.")
        return False


def as_account(user, key, install=False):
    pid = os.fork()
    if pid == 0:
        try:
            os.setgroups([])
            os.setgid(user.pw_gid)
            os.setuid(user.pw_uid)
            os._exit(0 if authorize(user.pw_dir, user.pw_uid, key, install) else 1)
        except Exception:
            os._exit(2)
    status = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
    require(status in (0, 1), "Review home/.ssh ownership, modes, symlinks and existing key restrictions.")
    return status == 0


def validate_user(user, admin):
    name = user.pw_name
    require(1000 <= user.pw_uid < 60000 and user.pw_uid != admin.pw_uid
            and pwd.getpwuid(user.pw_uid).pw_name == name
            and user.pw_dir == "/home/" + name and user.pw_shell == "/bin/bash",
            "Require a distinct normal user with Bash and a standard home.")
    local = [line.split(":") for line in Path("/etc/passwd").read_text().splitlines()]
    require([entry[0] for entry in local if int(entry[2]) == user.pw_uid] == [name],
            "Require a local account with a unique UID.")
    for gid in os.getgrouplist(name, user.pw_gid):
        group = grp.getgrgid(gid).gr_name
        privileged = {"sudo", "wheel", "admin", "docker", "lxd", "incus-admin", "libvirt", "disk", "shadow"}
        require((gid >= 1000 or group == "users") and group not in privileged,
                "Remove privileged groups before enrollment.")
    password = subprocess.check_output(["passwd", "-S", name], text=True, timeout=10).split()
    require(password[1] == "L", "Lock the account password before enrollment.")
    if shutil.which("sudo"):
        audit = subprocess.run(["sudo", "-n", "-l", "-U", name], capture_output=True, timeout=10)
        require(audit.returncode == 1 and b"not allowed" in audit.stdout + audit.stderr,
                "Review sudo access. The deployment account must have no grants.")


def save_state(path, value):
    # A user-editable account comment alone cannot authorize a retry.
    with tempfile.NamedTemporaryFile(dir=path.parent, mode="w", delete=False) as stream:
        stream.write(value)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(stream.name, path)
    directory = os.open(path.parent, os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def account(spec, key, apply, expected=None):
    name, admin = spec["user"], pwd.getpwnam(spec["admin"])
    require(re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", name) and name not in ("root", admin.pw_name),
            "Use a separate normal deployment account.")
    home_root = Path("/home").lstat()
    require(stat.S_ISDIR(home_root.st_mode) and home_root.st_uid == 0 and not home_root.st_mode & 0o022,
            "Require a real root-owned /home without group or other write access.")
    parts = key.split()
    require(len(parts) == 2, "Invalid public key.")
    fingerprint = base64.b64encode(hashlib.sha256(base64.b64decode(parts[1], validate=True)).digest()).decode().rstrip("=")
    require(spec["fingerprint"] == "SHA256:" + fingerprint, "Key changed. Repeat host-plan.")
    path = Path("/var/lib") / ("server-host." + name + ".enrollment")
    if os.path.lexists(path):
        safe_entry(path.lstat(), 0, False)
        state = path.read_text()
        require(state, "Empty enrollment receipt. Review account authorization manually.")
    else:
        state = ""
    creating = "creating " + fingerprint + " "
    created = False
    try:
        user = pwd.getpwnam(name)
    except KeyError:
        require(expected is None or expected["uid"] is None, "Account disappeared. Repeat host-plan.")
        require(not state or state.startswith(creating), "Review previous enrollment before recreating this user.")
        require(not os.path.lexists("/home/" + name), "Review the existing home before creating this user.")
        if not apply:
            return dict(changed=False, status="create user and authorize key", uid=None, authorized=False)
        state = creating + secrets.token_hex(16)
        save_state(path, state)
        marker = "Server deploy " + state.removeprefix(creating)
        subprocess.run(["useradd", "--create-home", "--user-group", "--shell", "/bin/bash",
                        "--comment", marker, "--password", "!", name], check=True, timeout=60)
        user = pwd.getpwnam(name)
        created = True
    require(created or expected is None or expected["uid"] == user.pw_uid, "Account changed. Repeat host-plan.")
    validate_user(user, admin)
    ranges = mappings(user)
    present = as_account(user, key)
    if not created and expected is not None:
        require(present == expected["authorized"] and
                {k: [list(pair) for pair in v] for k, v in ranges.items()} == expected["ranges"],
                "Authorization or mappings changed. Repeat host-plan.")
    completed = f"complete {user.pw_uid}"
    writing = f"authorizing {user.pw_uid} {fingerprint}"
    retry = state.startswith(creating) and user.pw_gecos == "Server deploy " + state.removeprefix(creating)
    # Older 'pending' receipts also covered the interval after the append.
    # They cannot prove that a missing key was never authorized.
    legacy = "pending " + fingerprint + " "
    uncertain = state == writing or (
        state.startswith(legacy) and user.pw_gecos == "Server deploy " + state.removeprefix(legacy))
    require(not state or retry or uncertain or state == completed,
            "Review enrollment identity and previous account UID.")
    if not present:
        require(not uncertain,
                "Interrupted key authorization. Review possible revocation and authorize manually before retrying.")
        require(retry or (not state and not user.pw_gecos.startswith("Server deploy ")),
                "Managed key missing. Review revocation or rotation and authorize manually.")
        require(retry or spec["adopt"] is True,
                "Existing account would gain a key. Review and set server_adopt_deploy_user=true to enroll.")
        if apply:
            # Make the intent durable before any user-owned files can change.
            # On retry only an already present, unrestricted key can finish it.
            save_state(path, writing)
            as_account(user, key, True)
    if apply and state != completed:
        save_state(path, completed)
    return dict(changed=created or (apply and (not present or state != completed)), uid=user.pw_uid, ranges=ranges,
                authorized=present or apply, enrollment=apply or state == completed,
                status="key present" if present else "add operator key")


def main():
    module = AnsibleModule(argument_spec=dict(spec=dict(type="dict", required=True),
                            expected=dict(type="dict"), public_key=dict(required=True, no_log=True),
                            enroll=dict(type="bool", default=False)),
                           supports_check_mode=True)
    os.environ["LC_ALL"] = "C"
    try:
        result = account(module.params["spec"], module.params["public_key"].encode(),
                         module.params["enroll"] and not module.check_mode, module.params["expected"])
    except (OSError, KeyError, subprocess.SubprocessError, ValueError) as error:
        reason = str(error) if isinstance(error, ValueError) else "Check local account, password, sudo and subordinate ID tools."
        module.fail_json(msg=reason)
    module.exit_json(**result)


if __name__ == "__main__":
    main()
