"""Read-only inventory helper. Sent to the selected server on Python's stdin."""

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import platform
import pwd
import re
import subprocess
import sys


def security_origin(file, distro, codename):
    """Match the distribution's security pockets, including supported ESM channels."""
    if distro == "debian":
        return (file.origin in ("Debian", "Debian-Security") and file.label == "Debian-Security"
                and file.codename in (codename, codename + "-security"))
    pockets = {
        "Ubuntu": ("-security",),
        "UbuntuESMApps": ("-apps-security", "-apps-legacy-security"),
        "UbuntuESM": ("-infra-security", "-infra-legacy-security"),
    }
    return any(file.archive == codename + suffix for suffix in pockets.get(file.origin, ()))


def security_candidates(cache, policy, apt, trusted, security, installed):
    """Respect APT policy even when a newer regular update supersedes a security build."""
    updates = []
    records = None
    for package in cache.packages:
        current = package.current_ver
        if not current:
            continue
        candidate = policy.get_candidate_ver(package)
        if not candidate or apt.version_compare(candidate.ver_str, current.ver_str) <= 0:
            continue
        reference = next((entry for entry in candidate.file_list if entry[0].id in trusted), None)
        if reference is None:
            continue
        for version in package.version_list:
            if (apt.version_compare(version.ver_str, current.ver_str) > 0
                    and apt.version_compare(version.ver_str, candidate.ver_str) <= 0
                    and any(file.id in security for file, _ in version.file_list)):
                source, source_version = installed[package.name, current.arch, current.ver_str]
                candidate_source = candidate_version = None
                if records is None and hasattr(apt, "PackageRecords"):
                    records = apt.PackageRecords(cache)
                if records is not None and records.lookup(reference):
                    candidate_source = records.source_pkg or package.name
                    candidate_version = records.source_ver or candidate.ver_str
                updates.append({"binary": package.get_fullname(True), "installed": current.ver_str,
                                "candidate": candidate.ver_str, "security_version": version.ver_str,
                                "source": source, "source_version": source_version,
                                "candidate_source": candidate_source,
                                "candidate_source_version": candidate_version,
                                "held": package.selected_state == apt.SELSTATE_HOLD})
                break
    return sorted(updates, key=lambda row: (row["held"], row["binary"]))


def apt_status(distro, codename, installed):
    """Read system repositories and policy without updating or writing package caches."""
    try:
        import apt_pkg
    except ImportError:
        return {"error": "python3-apt unavailable"}
    if not codename:
        return {"error": "unknown release codename"}
    try:
        apt_pkg.init_config()
        for key in ("pkgcache", "srcpkgcache"):
            apt_pkg.config.set("Dir::Cache::" + key, "")
        apt_pkg.init_system()
        cache = apt_pkg.Cache(None)
        sources = apt_pkg.SourceList()
        sources.read_main_list()
        trusted, security = set(), set()
        for file in cache.file_list:
            index = sources.find_index(file)
            if index and index.is_trusted:
                trusted.add(file.id)
                if security_origin(file, distro, codename):
                    security.add(file.id)
        if not security:
            return {"error": "no trusted security package index for this release"}
        updates = security_candidates(cache, apt_pkg.DepCache(cache), apt_pkg, trusted, security, installed)
        lists = Path(apt_pkg.config.find_dir("Dir::State::lists"))
        stamps = [path.stat().st_mtime for path in lists.glob(f"*_dists_{codename}-security_*")
                  if path.name.endswith(("_InRelease", "_Release"))]
        stamp = datetime.fromtimestamp(max(stamps), timezone.utc).isoformat(timespec="minutes") if stamps else None
        return {"updates": updates, "index_time": stamp}
    except (OSError, SystemError, ValueError, KeyError, AttributeError, RuntimeError):
        return {"error": "could not read APT policy or reconcile it with dpkg"}


def packages():
    release = platform.freedesktop_os_release()
    distro = release["ID"]
    version = release["VERSION_ID"]
    if distro not in ("debian", "ubuntu") or not re.fullmatch(r"[0-9]+(?:\.[0-9]+)?", version):
        raise ValueError("Unsupported distribution")
    # Keep binary-to-source mappings on the server. Signed kernel images and modules
    # can use distinct source packages for the same bootable kernel release.
    fields = (r"${db:Status-Status}\t${source:Package}\t${source:Version}\t"
              r"${Package}\t${Architecture}\t${Version}\n")
    rows = subprocess.check_output(["dpkg-query", "-W", "-f=" + fields], text=True)
    installed, kernels = {}, {}
    images = set()
    for line in rows.splitlines():
        status, name, ver, binary, arch, binary_ver = line.split("\t")
        if status != "installed":
            continue
        installed[binary, arch, binary_ver] = (name, ver)
        kernel = re.fullmatch(r"linux-(image(?:-unsigned)?|modules(?:-extra)?|headers)-([0-9].*)", binary)
        if kernel:
            kind, abi = kernel.groups()
            if kind.startswith("image"):
                images.add(abi)
            kernels.setdefault(abi, set()).add((name, ver))
    return {"os": distro, "version": version, "codename": release.get("VERSION_CODENAME"),
            "packages": list(installed.values()),
            "kernel": {"running": platform.release(), "images": {abi: sorted(kernels[abi]) for abi in sorted(images)},
                       "reboot_required": Path("/run/reboot-required").exists()},
            "apt": apt_status(distro, release.get("VERSION_CODENAME"), installed)}


def monitors(proc=Path("/proc")):
    """Podman root cannot see rootless stores. Find the owners of live conmon processes."""
    owners = {0: set()}
    for process in proc.glob("[0-9]*"):
        try:
            if (process / "comm").read_bytes().strip() != b"conmon":
                continue
            status = (process / "status").read_text()
            uid = int(next(line.split()[1] for line in status.splitlines() if line.startswith("Uid:")))
            args = (process / "cmdline").read_bytes().split(b"\0")
        except (FileNotFoundError, ProcessLookupError):
            continue
        ids = owners.setdefault(uid, set())
        for flag in (b"-c", b"--cid"):
            if flag in args:
                ids.add(args[args.index(flag) + 1].decode("ascii"))
                break
    return owners


def podman(uid, *args):
    command = ["/usr/bin/podman", *args]
    if uid == 0:
        return command
    user = pwd.getpwuid(uid)
    return ["runuser", "-u", user.pw_name, "--", "/usr/bin/env", "-i", "PATH=/usr/bin:/bin",
            f"HOME={user.pw_dir}", f"USER={user.pw_name}", f"XDG_RUNTIME_DIR=/run/user/{uid}", *command]


def inventory():
    images, errors = {}, []
    for uid, expected in monitors().items():
        try:
            output = subprocess.check_output(podman(uid, "ps", "--no-trunc", "--filter",
                                                   "status=running", "--format", "json"), text=True)
            containers = json.loads(output)
            seen = set()
            for item in containers:
                ident = item["ImageID"].removeprefix("sha256:")
                if not re.fullmatch("[a-f0-9]{64}", ident):
                    raise ValueError("Missing full image ID")
                seen.add(item["Id"])
                entry = images.setdefault(ident, {"uid": uid, "containers": []})
                entry["containers"].append(f"{uid}/{item['Names'][0]}")
            if expected - seen or (uid and not seen):
                errors.append(f"Podman inventory changed or is incomplete for UID {uid}.")
        except (OSError, ValueError, KeyError, TypeError, IndexError, subprocess.CalledProcessError):
            errors.append(f"Cannot list running Podman containers for UID {uid}.")
    return {"images": images, "errors": errors}


if __name__ == "__main__":
    os.chdir("/")  # Rootless owners may not be able to enter the SSH home directory.
    action = sys.argv[1]
    if action == "packages":
        print(json.dumps(packages()))
    elif action == "images":
        print(json.dumps(inventory()))
    elif action == "save":
        uid, ident = int(sys.argv[2]), sys.argv[3]
        if uid < 0 or not re.fullmatch("[a-f0-9]{64}", ident):
            sys.exit(2)
        command = podman(uid, "save", "--format=docker-archive", ident)
        os.execvp(command[0], command)
    else:
        sys.exit(2)
