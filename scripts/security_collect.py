"""Collect minimal dpkg metadata and immutable image archives over verified SSH."""

import json
from pathlib import Path
import re
import resource
import shutil
import subprocess

from cli_output import progress
from gateway import gateway_command
from security_changes import baseline

HELPER = Path(__file__).resolve().parents[1] / "files/security_inventory.py"
STAGE = Path("/artifacts")


def package_metadata(stage, data):
    """Use native dpkg extraction. Image scans exclude kernel packages."""
    distro, version = data["os"], data["version"]
    if distro not in ("debian", "ubuntu") or not re.fullmatch(r"[0-9]+(?:\.[0-9]+)?", version):
        raise ValueError("Unsupported distribution")
    sources = sorted({(name, ver) for name, ver in data["packages"]})
    if not sources:
        raise ValueError("Empty dpkg database")
    directory = stage / "dpkg"
    directory.mkdir()
    with (directory / "status").open("x") as status:
        for name, ver in sources:
            if not re.fullmatch(r"[a-z0-9][a-z0-9+.-]*", name) or not re.fullmatch(r"[A-Za-z0-9.+:~-]+", ver):
                raise ValueError("Invalid package metadata")
            status.write(f"Package: {name}\nStatus: install ok installed\nVersion: {ver}\nArchitecture: all\n\n")
    (stage / "os-release").write_text(f"ID={distro}\nVERSION_ID={version}\n")
    return {"id": "host", "label": "Server packages", "ecosystem": f"{distro.capitalize()}:{version}",
            "codename": data.get("codename"), "installed": len(data["packages"]), "sources": len(sources),
            "kernel": data["kernel"], "apt": data["apt"]}


def collect(command, server, ssh_command, stage=STAGE):
    helper = HELPER.read_bytes()
    manifest = {"server": server[0], "command": command, "targets": [], "errors": []}

    def remote(*args, out=subprocess.PIPE):
        ssh = gateway_command(server, ssh_command, "/usr/bin/python3", "-I", "-", *args)
        return subprocess.run(ssh, input=helper, stdout=out, check=True, timeout=1800).stdout

    failure = (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError)
    if command != "podman-osv-scan":
        progress("Reading installed packages, kernel and cached APT security updates…")
        try:
            data = json.loads(remote("packages"))
            manifest["targets"].append(package_metadata(stage, data))
        except failure:
            manifest["errors"].append("Cannot collect installed Debian or Ubuntu packages. Check SSH, sudo and dpkg.")
    if command != "server-osv-scan":
        progress("Checking running Podman containers and their owners…")
        try:
            inventory = json.loads(remote("images"))
            manifest["errors"].extend(inventory["errors"])
            images = inventory["images"]
            manifest["images"] = len(images)
            for ident, info in images.items():
                if not re.fullmatch("[a-f0-9]{64}", ident) or type(info["uid"]) is not int or info["uid"] < 0:
                    raise ValueError("Invalid image reference")
                progress(f"Transferring image {ident[:12]} over SSH…")
                path = stage / f"{ident}.tar"
                try:
                    # Bound even a corrupt stream. Keep space for the controller and reports.
                    limit = shutil.disk_usage(stage).free - 512 * 1024**2
                    if limit <= 0:
                        raise OSError("Insufficient storage")
                    previous = resource.getrlimit(resource.RLIMIT_FSIZE)
                    try:
                        resource.setrlimit(resource.RLIMIT_FSIZE, (limit, previous[1]))
                        with path.open("xb") as out:
                            remote("save", str(info["uid"]), ident, out=out)
                    finally:
                        resource.setrlimit(resource.RLIMIT_FSIZE, previous)
                    manifest["targets"].append({"id": ident, "label": ", ".join(info["containers"])})
                except failure:
                    path.unlink(missing_ok=True)
                    manifest["errors"].append(f"Cannot export {ident[:12]}. Check free space and the Podman store.")
        except failure:
            manifest["errors"].append("Cannot inventory Podman. Check SSH, sudo and Podman access.")
    previous = baseline(Path("/history"), server[0], command)
    if previous:
        (stage / "previous.json").write_text(json.dumps(previous))
    (stage / "inventory.json").write_text(json.dumps(manifest))
