"""Provision Rosenpass identities and generate configuration for version 0.2.3."""

import hashlib
import ipaddress
import json
from pathlib import Path
import re
import shutil
import socket
import tempfile
import time

from wireguard import wireguard_safe_client_name
from wireguard_config import atomic_write, read_config, sections
from wireguard_firewall import OperationError


UNIT = "rosenpass.service"
MANAGED_UNIT = "# Managed by the WireGuard project"
# Exact bytes of the project's original unit, before the ownership marker.
LEGACY_UNIT_SHA256 = "87c4a74a3768680004cb1021a61197131550ee757f5796e9648de6b94c0c30dd"


def firewall(run, port, *, enabled):
    """Manage the dedicated UDP allow without enabling UFW or reloading other policy."""
    if not shutil.which("ufw"):
        return False
    destination = f"{port}/udp"
    rule = f"ufw allow {destination}"
    # Older project firewall playbooks added this exact rule without a comment.
    # Leave source-restricted rules and other administrators' comments alone.
    rules = run(["ufw", "show", "added"]).splitlines()
    present = any(line in (rule, rule + " comment 'Rosenpass'") for line in rules)
    if present == enabled:
        return False
    if enabled:
        if any(line.startswith(rule + " comment ") for line in rules):
            raise OperationError("The Rosenpass UDP allow belongs to another service")
        run(["ufw", "allow", destination, "comment", "Rosenpass"])
    else:
        run(["ufw", "delete", "allow", destination])
    return True


def service_state(run):
    state = run(["systemctl", "show", "--property=ActiveState,UnitFileState", UNIT])
    return dict(line.split("=", 1) for line in state.splitlines() if "=" in line)


def check_service(run, *, allow_missing=False, path=Path("/etc/systemd/system/rosenpass.service")):
    if path.is_symlink() or (path.exists() and not path.is_file()):
        raise OperationError("Refusing to replace a linked or non-regular Rosenpass unit")
    if path.exists():
        content = path.read_bytes()
        if not (content.startswith(MANAGED_UNIT.encode() + b"\n") or
                hashlib.sha256(content).hexdigest() == LEGACY_UNIT_SHA256):
            raise OperationError("Existing Rosenpass service belongs to another deployment")
        fragment = run(["systemctl", "show", "--property=FragmentPath", "--value", UNIT]).strip()
        if fragment and fragment != str(path):
            raise OperationError("Loaded Rosenpass service belongs to another deployment")
        return
    if allow_missing:
        # Cover vendor units, transient units and aliases outside /etc as well.
        # Listing a specific absent unit exits nonzero on some systemd
        # versions. Query the complete lists so command failures stay fatal.
        for command in (["list-unit-files"], ["list-units", "--all"]):
            units = run(["systemctl", *command, "--plain", "--no-legend", "--no-pager"])
            if any(line.split()[:1] == [UNIT] for line in units.splitlines()):
                raise OperationError("Existing Rosenpass service belongs to another deployment")
        return
    raise OperationError("Expected a project-owned Rosenpass service")


def keypair(directory, run, *, create):
    if not directory.exists():
        if not create:
            raise OperationError("Missing established Rosenpass identity. Restore it from backup.")
        directory.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=directory.parent) as temp:
            stage = Path(temp) / "identity"
            stage.mkdir(mode=0o700)
            run(["rosenpass", "gen-keys", "--public-key", str(stage / "public"),
                 "--secret-key", str(stage / "secret")])
            for path in stage.iterdir():
                path.chmod(0o600)
            stage.rename(directory)
    for name in ("public", "secret"):
        path = directory / name
        if not path.is_file() or path.is_symlink() or not path.stat().st_size:
            raise OperationError("Incomplete Rosenpass identity. Restore the original keypair.")
        path.chmod(0o600)


def config(identity, listen, peers):
    lines = [f'public_key = {json.dumps(str(identity / "public"))}',
             f'secret_key = {json.dumps(str(identity / "secret"))}',
             f'listen = {json.dumps(listen)}']
    if not peers:
        lines.append("peers = []")
    for public, device, key, endpoint in peers:
        lines.extend(["", "[[peers]]", f"public_key = {json.dumps(str(public))}",
                      f"device = {json.dumps(device)}", f"peer = {json.dumps(key)}"])
        if endpoint:
            lines.append(f"endpoint = {json.dumps(endpoint)}")
    return "\n".join(lines) + "\n"


def listeners(port):
    if not 1 <= port <= 65535:
        raise OperationError("Invalid Rosenpass listen port")
    # Linux normally accepts IPv4 on the IPv6 wildcard. Binding both wildcard
    # sockets in that case makes Rosenpass exit with EADDRINUSE.
    ipv6 = Path("/proc/sys/net/ipv6")
    listen = [f"0.0.0.0:{port}"]
    if ipv6.exists() and (ipv6 / "conf/all/disable_ipv6").read_text().strip() == "0":
        if (ipv6 / "bindv6only").read_text().strip() == "0":
            listen.clear()
        listen.append(f"[::]:{port}")
    return listen


def wait_ready(run, port, pid, timeout=8):
    """Only accept sockets owned by the service's current main process."""
    if pid <= 0:
        raise OperationError("Rosenpass has no running main process")
    families = ["-6" if address.startswith("[") else "-4" for address in listeners(port)]
    deadline = time.monotonic() + timeout
    while True:
        if all(f"pid={pid}," in run(["ss", family, "-Hlunp", "sport", "=", f":{port}"])
               for family in families):
            return
        if time.monotonic() >= deadline or not Path(f"/proc/{pid}").exists():
            raise OperationError(f"Rosenpass failed to bind its UDP listener on port {port}")
        time.sleep(0.2)


def server_config(root, peers, port):
    entries = []
    for peer in peers:
        if peer.mode == "rosenpass":
            if not wireguard_safe_client_name(peer.name):
                raise OperationError("Rosenpass requires a named managed peer")
            public = root / "clients" / peer.name / "public"
            if not public.is_file():
                raise OperationError("Missing Rosenpass client public key")
            entries.append((public, "wg0", peer.key, None))
    return config(root / "server", listeners(port), entries)


def client_config(name, endpoint, port, server_public):
    # Pin the UDP route exception to the public endpoint's exact
    # address and port so Rosenpass can negotiate before the full tunnel works.
    host = endpoint.rsplit(":", 1)[0].strip("[]")
    addresses = socket.getaddrinfo(host, port, type=socket.SOCK_DGRAM)
    address = ipaddress.ip_address(addresses[0][4][0])
    return client_config_for_address(name, address, port, server_public)


def client_config_for_address(name, address, port, server_public):
    destination = f"[{address}]" if address.version == 6 else str(address)
    root = Path("/etc/rosenpass") / name
    toml = config(root, [], [(root / "server-public", name, server_public, f"{destination}:{port}")])
    rule = f"to {address}/{address.max_prefixlen} ipproto udp dport {port} table main"
    hooks = f"PostUp = ip -{address.version} rule add {rule}\nPreDown = ip -{address.version} rule del {rule}\n"
    return toml, hooks


def missing_client_hooks(name, profile, toml, port, server_public):
    """Repair earlier exports from the pinned endpoint, without a DNS lookup."""
    endpoint = re.search(r'^endpoint = "\[?([0-9a-fA-F.:]+)\]?:(\d+)"$', toml, re.MULTILINE)
    if not endpoint:
        raise OperationError("Cannot determine the saved Rosenpass endpoint. Restore the client backup.")
    expected, hooks = client_config_for_address(name, ipaddress.ip_address(endpoint[1]), port, server_public)
    if toml.strip() != expected.strip():
        raise OperationError("Saved Rosenpass configuration differs from the managed client. Check the client backup.")
    existing = [line.strip() for line in profile.splitlines()
                if re.match(r"^\s*(PostUp|PreDown)\s*=", line, re.IGNORECASE)
                and f"ipproto udp dport {port} " in line]
    if not existing:
        return hooks
    if existing != hooks.splitlines():
        raise OperationError("Conflicting Rosenpass route rules. Check the client backup.")
    return ""


def recover_client_config(name, profile, port, server_public):
    """Rebuild only from a single matching pair of managed route hooks."""
    routes = [line.strip() for line in profile.splitlines()
              if re.match(r"^\s*(PostUp|PreDown)\s*=", line, re.IGNORECASE)]
    if len(routes) == 2:
        match = re.fullmatch(r"PostUp = ip -[46] rule add to ([0-9a-fA-F.:]+)/.*", routes[0])
        if match:
            address = ipaddress.ip_address(match[1])
            toml, expected = client_config_for_address(name, address, port, server_public)
            if routes == expected.splitlines():
                return toml
    raise OperationError("Cannot recover client.toml without matching Rosenpass routes. Restore the client backup.")


def check_listener(run, port):
    pid = run(["systemctl", "show", "--property=MainPID", "--value", UNIT]).strip()
    if not pid.isdecimal():
        raise OperationError("Cannot determine the Rosenpass service PID")
    wait_ready(run, port, int(pid))


def reconcile(root, run, config, peers, *, activate=True, revoking=False, reloading=False):
    required = any(p.mode == "rosenpass" for p in peers)
    if not required and not (root / "port").exists():
        return False
    check_service(run)
    port = int(read_config(root / "port"))
    interface = sections(config)[0]["values"]
    if not 1 <= port <= 65535 or port in (53, 1053, 18080) or str(port) in interface.get("listenport", []):
        raise OperationError("Rosenpass requires a dedicated UDP port")
    content = server_config(root, peers, port)
    path = root / "server.toml"
    stamp = root / ".loaded"
    state = service_state(run)
    enabled = state.get("UnitFileState") == "enabled"
    active = state.get("ActiveState") == "active"
    if not required:
        # Retain the identity and port for re-enrollment. No daemon or
        # binary is needed to retire the last peer, even with wg0 down.
        stamp.unlink(missing_ok=True)
        changed = state.get("ActiveState") != "inactive" or state.get("UnitFileState") != "disabled"
        try:
            if changed:
                run(["systemctl", "disable", "--now", UNIT])
        finally:
            try:
                changed = firewall(run, port, enabled=False) or changed
            finally:
                changed = atomic_write(path, content) or changed
        return changed
    digest = hashlib.sha256(content.encode()).hexdigest()
    previous = read_config(path)
    with tempfile.TemporaryDirectory(dir=root) as directory:
        candidate = Path(directory) / "server.toml"
        atomic_write(candidate, content)
        run(["rosenpass", "validate", str(candidate)])
    changed = atomic_write(path, content)
    if not activate:
        stamp.unlink(missing_ok=True)
        return changed
    try:
        restart = changed or read_config(stamp) != digest
        if restart:
            stamp.unlink(missing_ok=True)
        if reloading:
            # Rosenpass is ordered After=wg-quick. Stop the stale daemon
            # synchronously, but let systemd start it after ExecReload exits.
            # ExecStartPost verifies the new listener before it goes active.
            if restart:
                run(["systemctl", "stop", UNIT])
            if not enabled:
                run(["systemctl", "enable", UNIT])
            if restart or not active:
                run(["systemctl", "--no-block", "start", UNIT])
        else:
            if restart:
                run(["systemctl", "restart", UNIT])
            if not enabled or not active:
                run(["systemctl", "enable", "--now", UNIT])
            check_listener(run, port)
        firewall_changed = firewall(run, port, enabled=True)
        atomic_write(stamp, digest)
        return restart or not enabled or not active or firewall_changed
    except (OperationError, OSError):
        stamp.unlink(missing_ok=True)
        # Never put a revoked identity back into the daemon's peer list.
        if changed and not revoking:
            try:
                if previous is None or "[[peers]]" not in previous:
                    if previous is None:
                        path.unlink(missing_ok=True)
                    else:
                        atomic_write(path, previous)
                    run(["systemctl", "disable", "--now", UNIT])
                    firewall(run, port, enabled=False)
                else:
                    atomic_write(path, previous)
                    run(["systemctl", "restart", UNIT])
                    check_listener(run, port)
                    atomic_write(stamp, hashlib.sha256(previous.encode()).hexdigest())
            except (OperationError, OSError) as recovery:
                raise OperationError("Rosenpass activation and recovery failed. Check rosenpass.service.") from recovery
        raise
