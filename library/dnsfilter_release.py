#!/usr/bin/python
"""One host-local DNS transaction. No controller round trips during cutover."""

import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tarfile
import tempfile
import time

from ansible.module_utils.basic import AnsibleModule


NAME = "wireguard-dnsfilter"
UNIT = Path("/etc/systemd/system/wireguard-dnsfilter.service")
CONFIG = Path("/etc/wireguard-dnsfilter/config.yml")
RECEIPT = Path("/run/wireguard-dnsfilter/container-id")
LOCK = Path("/run/wireguard-dnsfilter-setup.lock")
RECOVERY = CONFIG.parent / "recovery"
LEGACY = "0af7f225b892b32444d9497f581ddcf237c67306"
SOURCE = "https://github.com/dryaf/dnsfilter"
RECIPE_LABEL = "io.dryaf.wireguard.recipe"
IMAGE = r"sha256:[0-9a-f]{64}"
DATA = Path("/var/lib/wireguard-dnsfilter")
SERVICE_UID = 65532
FILES = ("unit", "config.yml", "image.tar")


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def run(*argv, timeout=60):
    result = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
    if result.returncode:
        if argv[:2] == ("podman", "build"):
            output = result.stdout + "\n" + result.stderr
            killed = re.search(r"(?:compile|vet|link): signal: killed|\bOOMKilled\b|\bexit status 137\b", output)
            if killed or result.returncode in (-9, 137):
                raise RuntimeError(
                    "The DNS image build was killed before activation. The installed service was left unchanged. "
                    "Memory pressure is a likely cause. Check free -h and sudo journalctl -k --since '1 hour ago' "
                    "on the server for OOM messages before retrying make dnsfilter-upgrade."
                )
        # Never echo YAML, resolver secrets or build output containing the policy.
        detail = result.stderr.strip()[-600:] if argv[:2] != ("podman", "run") else "Check config.yml and Podman."
        raise RuntimeError(f"{' '.join(argv[:2])} failed (exit {result.returncode}). {detail}")
    return result.stdout.strip()


def digest(data):
    return hashlib.sha256(data).hexdigest()


def read(path):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid() and not info.st_mode & 0o022,
            f"Expected a regular, root-managed file at {path}. Check ownership and permissions.")
    return path.read_bytes()


def private(path):
    info = path.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid() and not info.st_mode & 0o077,
            f"Expected a private root directory (0700) at {path}.")


def sync(path):
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def image_id(value):
    value = value if value.startswith("sha256:") else "sha256:" + value
    require(re.fullmatch(IMAGE, value), "Expected an immutable Podman image ID.")
    return value


def unit_image(unit, template):
    match = re.fullmatch(re.escape(template.rstrip()).replace("IMAGE_ID", f"({IMAGE})"), unit.decode().rstrip())
    require(match, f"Unexpected service definition. Compare {UNIT} with the managed template before retrying.")
    return match.group(1)


def release(labels):
    prefix = "org.opencontainers.image."
    revision = labels.get(prefix + "revision", "")
    version = labels.get(prefix + "version", "")
    if revision == LEGACY and not version:
        version = "v0.1.0"
    require(labels.get(prefix + "source") == SOURCE and re.fullmatch("[a-f0-9]{40}", revision)
            and re.fullmatch(r"v\d+\.\d+\.\d+", version),
            "Unknown dnsfilter image. Check its OCI source, version and revision.")
    return version, revision, labels.get(RECIPE_LABEL, "")


def inspect_image(image):
    info = json.loads(run("podman", "image", "inspect", image))[0]
    config = info["Config"]
    require(image_id(info["Id"]) == image and config["Entrypoint"] == ["/dns-filter"]
            and config["Cmd"] == ["-configFile", "/etc/dnsfilter.yml"] and config["User"] == "65532:65532",
            "Wrong Podman image, entrypoint, command or user. Check the managed DNS image.")
    return release(config["Labels"])


def container_args(runtime, data=None, writable=False):
    args = ["podman", "run", "--rm", "--pull=never", "--network=none", "--read-only",
            "--user=65532:65532", "--cap-drop=ALL", "--security-opt=no-new-privileges",
            "--pids-limit=128", "--memory=768m" if runtime else "--memory=256m",
            f"--mount=type=bind,src={CONFIG},dst=/etc/dnsfilter.yml,readonly"]
    if runtime:
        args += ["--tmpfs=/tmp:rw,nosuid,nodev,noexec,size=512m",
                 f"--mount=type=bind,src={data or DATA},dst=/var/lib/dnsfilter" + ("" if writable else ",readonly")]
    return args


def validate(image, version, runtime, data=None):
    args = container_args(runtime, data)
    flags = ("-checkConfig",) if version == "v0.1.0" else ("-checkConfig", "-checkPolicy")
    for flag in flags:
        report = json.loads(run(*args, image, flag, "-configFile", "/etc/dnsfilter.yml", timeout=300))
        require(report == dict(runtime, listen_addr="0.0.0.0:1053"),
                "DNS listener, dashboard or SQLite path disagrees with managed policy.")


def backup_database(path, image, runtime):
    # The installed binary holds SQLite's exclusive service lock, includes
    # committed WAL records and checks integrity before publishing the file.
    with tempfile.TemporaryDirectory(dir=path) as tmp:
        os.chown(tmp, SERVICE_UID, SERVICE_UID)
        run(*container_args(runtime, writable=True), f"--mount=type=bind,src={tmp},dst=/backup",
            image, "-configFile", "/etc/dnsfilter.yml", "-backupDatabase", "/backup/dnsfilter.db", timeout=300)
        source = Path(tmp) / "dnsfilter.db"
        info = source.lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size > 0, "Invalid DNS database snapshot.")
        source.rename(path / "dnsfilter.db")
        os.chown(path / "dnsfilter.db", os.geteuid(), os.getegid())
        (path / "dnsfilter.db").chmod(0o600)


def stage_database(path, directory):
    db = directory / "dnsfilter.db"
    shutil.copyfile(path / "dnsfilter.db", db)
    db.chmod(0o600)
    os.chown(db, SERVICE_UID, SERVICE_UID)
    sync(db)
    os.chown(directory, SERVICE_UID, SERVICE_UID)
    sync(directory)


def restore_database(path):
    # Never mix a restored database with the candidate's journals. Preserve
    # the complete old volume, including WAL, for manual recovery.
    with tempfile.TemporaryDirectory(dir=DATA.parent) as tmp:
        incoming = Path(tmp) / "incoming"
        incoming.mkdir(mode=0o700)
        stage_database(path, incoming)
        run("systemctl", "stop", NAME, timeout=120)
        previous = DATA.with_name(f"{DATA.name}.previous-{time.time_ns()}")
        if DATA.exists():
            DATA.rename(previous)
        try:
            incoming.rename(DATA)
        except Exception:
            if previous.exists():
                previous.rename(DATA)
            raise
        sync(DATA.parent)


def check_redirects(networks, runtime):
    # -checkGateway -wg requires a port-53 listener. Our wg0 traffic is DNATed.
    interfaces = json.loads(run("ip", "-j", "-4", "address", "show", "dev", "wg0"))
    addresses = [ipaddress.ip_interface(f"{a['local']}/{a['prefixlen']}") for interface in interfaces
                 if "UP" in interface["flags"] for a in interface["addr_info"]]
    allowed = [ipaddress.IPv4Network(n) for n in networks]
    gateways = [a.ip for a in addresses if all(n.prefixlen and n.subnet_of(a.network) for n in allowed)]
    require(len(gateways) == 1, "Check wg0 and allowed_clients. Expected the managed VPN network or its subnets.")
    if runtime:
        require(runtime["dashboard_addr"] == f"{gateways[0]}:18081", "Dashboard must bind to the wg0 address.")
    for proto in ("udp", "tcp"):
        try:
            run("iptables", "-w", "10", "-t", "nat", "-C", "PREROUTING", "-i", "wg0", "-p", proto,
                "-m", proto, "--dport", "53", "-m", "comment", "--comment", "wireguard-manager:wg0",
                "-j", "DNAT", "--to-destination", f"{gateways[0]}:1053")
        except RuntimeError as error:
            raise RuntimeError(f"Cannot confirm wg0 {proto} port 53 redirect to {gateways[0]}:1053. "
                               "Run make vpn-check and review the managed rules.") from error


def service_state(runtime):
    fields = run("systemctl", "show", NAME + ".service", "--all",
                 "--property=FragmentPath,DropInPaths,ActiveState,SubState,NeedDaemonReload")
    values = dict(line.split("=", 1) for line in fields.splitlines())
    require(values.get("FragmentPath") == str(UNIT),
            f"Expected systemd to load {UNIT}. Review systemctl cat {NAME}.")
    if values.get("DropInPaths") != "":
        # Some full installations require wg0 before the dashboard can bind.
        # Match the entire loaded list and file. A filename alone is insufficient.
        override = UNIT.with_name(UNIT.name + ".d") / "dashboard.conf"
        require("dashboard_addr" in runtime and values.get("DropInPaths") == str(override),
                f"Unexpected systemd drop-in. Review systemctl cat {NAME}.")
        directory = override.parent.lstat()
        require(stat.S_ISDIR(directory.st_mode) and directory.st_uid == os.geteuid()
                and not directory.st_mode & 0o022, f"Unsafe systemd directory at {override.parent}.")
        require(read(override) == b"[Unit]\nRequires=wg-quick@wg0.service\nAfter=wg-quick@wg0.service\n",
                f"Unexpected settings in {override}. Review systemctl cat {NAME}.")
        require(values.get("NeedDaemonReload") == "no",
                f"Systemd has stale DNS settings. Review systemctl cat {NAME} before reloading.")
    return values


def identity(*images):
    cid = read(RECEIPT).decode().strip()
    require(re.fullmatch("[a-f0-9]{64}", cid), "Invalid DNS container receipt.")
    info = json.loads(run("podman", "container", "inspect", cid))[0]
    require(info["Id"] == cid and info["Name"].lstrip("/") == NAME and info["State"]["Running"]
            and image_id(info["Image"]) in images and info["Config"]["Labels"].get("io.dryaf.wireguard.dnsfilter") == "managed",
            "Container receipt, name, managed label, running state or image does not match the unit.")
    return cid, info["State"]["Pid"]


def verify(image, runtime):
    for attempt in range(10):
        try:
            cid, pid = identity(image)
            # Host networking means a successful localhost request alone isn't evidence.
            sockets = run("ss", "-H", "-lntup", "( sport = :1053 or sport = :18080 or sport = :18081 or sport = :18443 )")
            owners = {(line.split()[0], line.split()[4]) for line in sockets.splitlines() if f"pid={pid}," in line}
            require(("tcp", "127.0.0.1:18080") in owners and
                    all(any((proto, address) in owners for address in ("*:1053", "0.0.0.0:1053", "[::]:1053"))
                        for proto in ("udp", "tcp")),
                    "DNS and health sockets must belong to this container.")
            for key in ("dashboard_addr", "admin_addr"):
                if key in runtime:
                    require(("tcp", runtime[key]) in owners, "Missing managed VPN dashboard socket.")
            conn = http.client.HTTPConnection("127.0.0.1", 18080, timeout=3)
            try:
                conn.request("GET", "/health")
                response = conn.getresponse()
                require(response.status == 200 and response.read(16).strip() == b"OK", "DNS /health failed.")
            finally:
                conn.close()
            run("podman", "exec", cid, "/dns-filter", "-checkDNS", "127.0.0.1:1053", timeout=12)
            state = service_state(runtime)
            require(state["ActiveState"] == "active" and state["SubState"] == "running"
                    and state["NeedDaemonReload"] == "no" and identity(image) == (cid, pid),
                    "DNS restarted during verification or systemd has a stale definition.")
            return
        except (RuntimeError, OSError, http.client.HTTPException, subprocess.TimeoutExpired) as error:
            if attempt == 9:
                raise RuntimeError(f"DNS service, health or UDP/TCP verification failed. {error} Run make dnsfilter-logs.") from error
            time.sleep(1)


def build(params):
    with tempfile.TemporaryDirectory(dir=CONFIG.parent) as tmp:
        context = Path(tmp) / "build"
        context.mkdir()
        (context / "Containerfile").write_text(params["recipe"] + "\n")
        iid = Path(tmp) / "image-id"
        run("podman", "build", "--target=dnsfilter-runtime", "--memory=1g",
            f"--label={RECIPE_LABEL}={params['recipe_hash']}", f"--iidfile={iid}",
            f"--file={context}/Containerfile", str(context), timeout=3600)
        return image_id(iid.read_text().strip())


def verified_sets():
    return sorted((p for p in RECOVERY.glob("verified-*") if re.fullmatch(r"verified-\d+", p.name)), reverse=True)


def recovery_set(path, template):
    private(path)
    manifest = json.loads(read(path / "manifest.json"))
    files = (*FILES, "dnsfilter.db") if "dst=/var/lib/dnsfilter" in template else FILES
    for name in files:
        require(digest(read(path / name)) == manifest["checksums"][name],
                f"Recovery checksum mismatch for {path / name}. Preserve this directory and inspect backups.")
    unit = read(path / "unit")
    image = unit_image(unit, template)
    require(manifest["image"] == image, "Recovery image does not match its service unit.")
    return unit, image, tuple(manifest["release"])


def verify_archive(archive, image):
    with tarfile.open(archive) as tar:
        def blob(ref):
            expected = image_id(ref["digest"])
            data = tar.extractfile("blobs/sha256/" + expected[7:]).read()
            require(image_id(digest(data)) == expected, "Corrupt OCI image backup. Check available disk space.")
            return data

        entry, = json.load(tar.extractfile("index.json"))["manifests"]
        manifest = json.loads(blob(entry))
        require(manifest["config"]["digest"] == image, "Podman exported a different image.")
        blob(manifest["config"])
        for layer in manifest["layers"]:
            blob(layer)


def publish_pending(path, manifest, template):
    (path / "manifest.json").write_text(json.dumps(manifest))
    for name in (*manifest["checksums"], "manifest.json"):
        sync(path / name)
    sync(path)
    recovery_set(path, template)
    path.rename(RECOVERY / "pending")
    sync(RECOVERY)


def snapshot(unit, image, installed, replacement, params):
    RECOVERY.mkdir(mode=0o700, exist_ok=True)
    private(RECOVERY)
    sync(CONFIG.parent)
    with tempfile.TemporaryDirectory(dir=RECOVERY) as tmp:
        path = Path(tmp)
        (path / "unit").write_bytes(unit)
        (path / "config.yml").write_bytes(read(CONFIG))
        archive = path / "image.tar"
        run("podman", "save", "--format=oci-archive", "--output", str(archive), image, timeout=300)
        verify_archive(archive, image)
        manifest = dict(image=image, release=installed, replacement=replacement,
                        checksums={name: digest(read(path / name)) for name in FILES})
        require(manifest["checksums"]["config.yml"] == params["config_hash"] and read(UNIT) == unit,
                "The installed files changed during backup. Inspect the host and retry.")
        runtime = params.get("runtime", {})
        try:
            if runtime:
                run("systemctl", "stop", NAME, timeout=120)
                backup_database(path, image, runtime)
                manifest["checksums"]["dnsfilter.db"] = digest(read(path / "dnsfilter.db"))
            publish_pending(path, manifest, params["unit"])
        except Exception:
            if runtime:
                run("systemctl", "start", NAME, timeout=120)
                verify(image, runtime)
            raise


def restore_image(path, template, runtime):
    unit, image, expected = recovery_set(path, template)
    try:
        run("podman", "image", "exists", image)
    except RuntimeError:
        run("podman", "load", "--input", str(path / "image.tar"), timeout=300)
    require(inspect_image(image) == expected, "Saved image metadata does not match the recovery set.")
    if runtime:
        with tempfile.TemporaryDirectory(dir=CONFIG.parent) as tmp:
            stage_database(path, Path(tmp))
            validate(image, expected[0], runtime, Path(tmp))
    else:
        validate(image, expected[0], runtime)
    return unit, image


def activate(unit, image, params, restore=None):
    require(digest(read(CONFIG)) == params["config_hash"], "DNS configuration changed during deployment.")
    if restore and params.get("runtime"):
        restore_database(restore)
    with tempfile.TemporaryDirectory(dir=UNIT.parent) as tmp:
        staged = Path(tmp) / UNIT.name
        staged.write_bytes(unit)
        staged.chmod(0o644)
        sync(staged)
        os.replace(staged, UNIT)
    sync(UNIT.parent)
    run("systemctl", "daemon-reload")
    if service_state(params.get("runtime", {}))["ActiveState"] == "failed":
        run("systemctl", "reset-failed", NAME)
    run("systemctl", "restart", NAME, timeout=120)
    verify(image, params.get("runtime", {}))
    require(read(UNIT) == unit and digest(read(CONFIG)) == params["config_hash"], "DNS files changed during activation.")


def describe(value):
    version, revision, recipe = value
    return f"{version} ({revision[:12]}, build {recipe[:12] or 'legacy'})"


def pinned_release(params):
    recipe = params["recipe"]
    labels = dict(re.findall(r'(org\.opencontainers\.image\.\w+)="([^"]+)"', recipe))
    labels[RECIPE_LABEL] = params["recipe_hash"]
    candidate = release(labels)
    require(f"https://codeload.github.com/dryaf/dnsfilter/tar.gz/{candidate[1]}" in recipe,
            "The source archive and OCI revision in Dockerfile disagree.")
    return candidate


def keep_retry_target(target, current, template):
    # Never promote a broken installation. Keep a private copy of the
    # known-good target as the retry point if recovery is interrupted.
    with tempfile.TemporaryDirectory(dir=RECOVERY) as tmp:
        retry = Path(tmp) / "retry"
        shutil.copytree(target, retry)
        manifest = json.loads(read(retry / "manifest.json"))
        manifest["replacement"] = current
        publish_pending(retry, manifest, template)


def select_candidate(params, installed, pending):
    """Choose a pinned release or a verified recovery set without changing the service."""
    if params["operation"] == "rollback":
        sets = verified_sets()
        require(pending.exists() or sets, f"No verified DNS recovery set in {RECOVERY}. Nothing changed.")
        target = pending if pending.exists() else sets[0]
        _, target_id, candidate = recovery_set(target, params["unit"])
        message = f"Restore {target.name} with current config.yml. Expect a brief DNS restart."
        if params.get("runtime"):
            message += " Restore SQLite to its saved revision, including profiles, rules and statistics."
    else:
        candidate = pinned_release(params)
        require(tuple(map(int, candidate[0][1:].split("."))) >= tuple(map(int, installed[0][1:].split("."))),
                "The installed release is newer than this project pin. Use a current checkout or make dnsfilter-rollback.")
        target = target_id = None
        message = ("Build and test on the server while DNS keeps running, then briefly restart DNS. "
                   "A cold build can take several minutes (60-minute build timeout).")
        if installed == candidate:
            message = "Already current. No build or restart needed."
        elif params["operation"] == "check-update":
            message = "Update available. Run make dnsfilter-upgrade."
    return target, target_id, candidate, message


def activate_with_rollback(params, candidate_unit, target_id, candidate, target, pending):
    """Commit a verified switch or recover from the snapshot created immediately before it."""
    runtime = params.get("runtime", {})
    try:
        activate(candidate_unit, target_id, params, target)
        # A backwards clock adjustment must never rotate out the new backup.
        last = max((int(path.name.split("-")[1]) for path in verified_sets()), default=0)
        saved = RECOVERY / f"verified-{max(time.time_ns(), last + 1)}"
        pending.rename(saved)
    except Exception as failure:
        try:
            old_unit, old_id = restore_image(pending, params["unit"], runtime)
            activate(old_unit, old_id, params, pending)
        except Exception as error:
            raise RuntimeError(f"Activation failed ({failure}). Automatic rollback failed ({error}). "
                               f"Keep {pending} and {LOCK}. See DNS recovery in docs/OPERATIONS.md.") from error
        discard_pending(pending)
        sync(RECOVERY)
        raise RuntimeError(f"Activation failed ({failure}). Previous DNS service restored and verified.") from failure
    sync(RECOVERY)
    message = (f"Activated {describe(candidate)}. Service, health, UDP and TCP verified. "
               f"Previous release saved in {saved}. Use make dnsfilter-rollback to restore it.")
    try:
        for old in verified_sets()[2:]:
            shutil.rmtree(old)
    except OSError as error:
        message += f" Cleanup incomplete. Inspect {RECOVERY}. {error}"
    return dict(changed=True, message=message)


def transaction(params, apply):
    require(not (CONFIG.parent / "renewal/pending").exists(),
            "Interrupted certificate rotation. Inspect renewal/pending before changing DNS.")
    private(CONFIG.parent)
    if RECOVERY.exists():
        private(RECOVERY)
    pending = RECOVERY / "pending"
    rollback = params["operation"] == "rollback"
    runtime = params.get("runtime", {})
    require(rollback or not pending.exists(), f"Interrupted DNS change. Inspect {pending} and run make dnsfilter-rollback.")
    require(digest(read(CONFIG)) == params["config_hash"], "DNS policy changed during review. Retry with the new policy.")
    unit = read(UNIT)
    current = unit_image(unit, params["unit"])
    state = service_state(runtime)
    installed = inspect_image(current)
    target, target_id, candidate, message = select_candidate(params, installed, pending)
    if state["ActiveState"] == "active" or RECEIPT.exists():
        if pending.exists():
            # A crash can land between the unit rename and the restart, in either direction.
            replacement = image_id(json.loads(read(pending / "manifest.json"))["replacement"])
            identity(target_id, replacement)
        else:
            identity(current)
    plan = digest(json.dumps([current, installed, candidate, target_id, pending.exists(), params["config_hash"]]).encode())
    if not apply:
        return dict(changed=False, installed=f"{describe(installed)} · {state['ActiveState']}",
                    candidate=describe(candidate), plan=plan, message=message)

    require(plan == params["expected"], "DNS installation changed after preview. Run the command again.")
    check_redirects(params["networks"], runtime)
    if not rollback:
        require(state["ActiveState"] == "active", "DNS is down. Check make dnsfilter-logs or use make dnsfilter-rollback.")
        if installed == candidate:
            verify(current, runtime)
            return dict(changed=False, message=message + " Service, UDP and TCP verified.")
        target_id = build(params)
        require(inspect_image(target_id) == candidate, "Built image labels differ from the project pin. Review Dockerfile.")
        candidate_unit = unit.replace(current.encode(), target_id.encode())
        validate(target_id, candidate[0], runtime)
    else:
        candidate_unit, target_id = restore_image(target, params["unit"], runtime)

    require(read(UNIT) == unit and digest(read(CONFIG)) == params["config_hash"],
            "Service or configuration changed during validation. Inspect the host and retry.")
    if rollback and not pending.exists():
        try:
            verify(current, runtime)
        except RuntimeError:
            keep_retry_target(target, current, params["unit"])
        else:
            if target_id == current:
                return dict(changed=False, message="The recovery image is already running. Health, UDP and TCP verified.")
    if pending.exists():
        # An interrupted activation can leave systemd stopped or out of sync.
        # Never overwrite the original pending evidence with that partial state.
        activate(candidate_unit, target_id, params, target)
        discard_pending(pending)
        sync(RECOVERY)
        return dict(changed=True, message=f"Recovered {describe(candidate)}. Service, health, UDP and TCP verified.")

    validate(current, installed[0], runtime)
    if not rollback:
        verify(current, runtime)
    snapshot(unit, current, installed, target_id, params)
    return activate_with_rollback(params, candidate_unit, target_id, candidate, target, pending)


def discard_pending(pending):
    completed = RECOVERY / f"recovered-{time.time_ns()}"
    pending.rename(completed)
    shutil.rmtree(completed)


def manage(params, check_mode=False):
    apply = bool(params["expected"]) and params["operation"] != "check-update" and not check_mode
    busy = f"DNS deployment active or interrupted. Inspect {LOCK} and {RECOVERY} before retrying. See docs/OPERATIONS.md."
    if not apply:
        require(not LOCK.exists(), busy)
        return transaction(params, False)
    try:
        LOCK.mkdir(mode=0o700)
    except FileExistsError as error:
        raise RuntimeError(busy) from error
    try:
        return transaction(params, True)
    finally:
        if not (RECOVERY / "pending").exists():
            LOCK.rmdir()


def main():
    module = AnsibleModule(argument_spec=dict(
        operation=dict(required=True, choices=["check-update", "upgrade", "rollback"]),
        recipe=dict(required=True), recipe_hash=dict(required=True), unit=dict(required=True),
        config_hash=dict(required=True), networks=dict(type="list", elements="str", required=True),
        expected=dict(default=""), runtime=dict(type="dict", default={}),
    ), supports_check_mode=True)
    os.umask(0o077)
    try:
        result = manage(module.params, module.check_mode)
    except Exception as error:
        evidence = RECOVERY / "pending"
        suffix = f" Preserve {evidence} and {LOCK} for recovery." if evidence.exists() else ""
        module.fail_json(msg=f"DNS {module.params['operation']} failed. {error}{suffix}")
    module.exit_json(**result)


if __name__ == "__main__":
    main()
