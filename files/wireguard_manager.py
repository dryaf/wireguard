#!/usr/bin/env python3
"""Server-side WireGuard operations. No private keys are returned or logged."""

import argparse
from contextlib import contextmanager
import fcntl
import io
import ipaddress
import json
import os
import shutil
import hashlib
from pathlib import Path
from string import Template
import tempfile
import time
import zipfile

import wireguard_rosenpass as rosenpass
from wireguard_policy import split_peers, validate_peers, usable_key, set_peer_protection, policy_findings, duplicated_psks
from wireguard import (
    wireguard_normalize_line, wireguard_peer_config,
    wireguard_next_client_address, wireguard_peer_networks,
    wireguard_safe_client_name, wireguard_valid_client_name,
)
from wireguard_firewall import OperationError, WireGuardFirewall, managed_policy, run_command


def read_config(path):
    if path.is_symlink():
        raise OperationError("Refusing to access a symlink in the WireGuard directory")
    return path.read_text() if path.exists() else None


def atomic_write(path, content):
    """Persist a private file before exposing its new name to other operations."""
    if path.is_symlink():
        raise OperationError("Refusing to overwrite a symlink")
    data = content.encode() if isinstance(content, str) else content
    current = path.read_bytes() if path.exists() else None
    if current == data:
        path.chmod(0o600)
        return False
    fd, temporary = tempfile.mkstemp(prefix=".wireguard-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        directory_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)
    return True


def sections(config):
    result = []
    current = None
    for raw_line in config.splitlines():
        line = wireguard_normalize_line(raw_line)
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            current = {"section": line[1:-1].lower(), "values": {}}
            result.append(current)
        else:
            key, separator, value = line.partition("=")
            if current is None or not separator:
                raise OperationError("Invalid WireGuard configuration")
            current["values"].setdefault(key.lower(), []).append(value)
    return result


def one_value(section, key):
    values = section["values"].get(key, [])
    if len(values) != 1 or not values[0]:
        raise OperationError(f"Expected exactly one {key} in the client configuration")
    return values[0]


def managed_block(config, name):
    lines = config.splitlines(keepends=True)
    starts = [i for i, line in enumerate(lines) if line.strip() == f"# BEGIN ANSIBLE MANAGED BLOCK FOR {name}"]
    ends = [i for i, line in enumerate(lines) if line.strip() == f"# END ANSIBLE MANAGED BLOCK FOR {name}"]
    if not starts and not ends:
        return lines, None
    if len(starts) != 1 or len(ends) != 1 or starts[0] >= ends[0]:
        raise OperationError("Incomplete or duplicate client management markers")
    return lines, (starts[0], ends[0] + 1)


class WireGuardManager:
    def __init__(self, directory="/etc/wireguard", runner=run_command, lock_timeout=60):
        self.directory = Path(directory)
        self.config_path = self.directory / "wg0.conf"
        self.rp = self.directory / "rosenpass"
        self.run = runner
        self.lock_timeout = lock_timeout
        self.firewall = WireGuardFirewall(directory, runner)

    @contextmanager
    def locked(self, read_only=False):
        # Keep the lock file: unlinking it would allow locks on different inodes.
        lock = self.directory / ".management.lock"
        if read_only and not lock.exists():
            yield
            return
        flags = os.O_RDONLY if read_only else os.O_CREAT | os.O_RDWR
        fd = os.open(lock, flags | os.O_NOFOLLOW, 0o600)
        try:
            deadline = time.monotonic() + self.lock_timeout
            while True:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic() >= deadline:
                        raise OperationError("Another WireGuard operation is still running; retry later")
                    time.sleep(0.05)
            yield
        finally:
            os.close(fd)

    def server_config(self):
        config = read_config(self.config_path)
        if config is None:
            raise OperationError("wg0.conf is missing; restore the server configuration first")
        return config

    def initialize_key(self):
        with self.locked():
            key_path = self.directory / "privatekey"
            private_key = read_config(key_path)
            if private_key is None:
                existing = read_config(self.config_path)
                if existing is not None:
                    interfaces = [part for part in sections(existing) if part["section"] == "interface"]
                    if len(interfaces) != 1:
                        raise OperationError("Cannot recover the existing server private key")
                    private_key = one_value(interfaces[0], "privatekey")
                else:
                    private_key = self.run(["wg", "genkey"]).strip()
            self.run(["wg", "pubkey"], stdin=private_key)
            return {"changed": atomic_write(key_path, private_key)}

    def reload(self):
        """Apply manual registry edits to both services without cycling wg0."""
        with self.locked():
            self.sync(require_running=True, reloading=True)

    def sync(self, require_running=False, *, reloading=False):
        if "wg0" not in self.run(["wg", "show", "interfaces"]).split():
            if require_running:
                raise OperationError("The wg0 interface is missing after service startup")
            return
        peers = self.validate_registry(self.server_config())
        stripped = self.run(["wg-quick", "strip", str(self.config_path)])
        dynamic = {peer.key for peer in peers if peer.mode == "rosenpass"}
        interface, blocks = split_peers(stripped)
        if {block.key for block in blocks} != {peer.key for peer in peers} or any(not usable_key(b.psk) for b in blocks):
            raise OperationError("Stripped WireGuard configuration lacks an enrolled identity or a valid PSK")
        try:
            if reloading:
                # Retire removed identities before pruning their WireGuard peers.
                self.reconcile_rosenpass(peers, revoking=True, reloading=True)
        finally:
            # A Rosenpass failure must not prevent live WireGuard revocation.
            self.sync_peers(stripped, interface, blocks, dynamic)

    def sync_peers(self, stripped, interface, blocks, dynamic):
        if not dynamic:
            self.run(["wg", "syncconf", "wg0", "/dev/stdin"], stdin=stripped)
            return

        live = self.live_psks()
        keyed_config = [interface]
        running_dynamic = []
        for block in blocks:
            if block.key in dynamic and usable_key(live.get(block.key, "")):
                running_dynamic.append(block)
            else:
                keyed_config.append(block.text)
        if running_dynamic:
            # Omit the PSK only in a kernel UPDATE_ONLY request. Even if an
            # external manager deletes the peer now, it cannot be recreated bare.
            update_only = []
            for block in running_dynamic:
                fields = sections(block.text)[0]["values"]
                update_only.append({k: v for k, v in fields.items() if k != "presharedkey"})
            helper = Path(__file__).with_name("wireguard_update_only.py")
            self.run(["/usr/bin/python3", "-I", str(helper)], stdin=json.dumps(update_only))
            current = self.live_psks()
            keyed_config.extend(b.text for b in running_dynamic if not usable_key(current.get(b.key, "")))
        self.run(["wg", "addconf", "wg0", "/dev/stdin"], stdin="".join(keyed_config))
        for key in live.keys() - {block.key for block in blocks}:
            self.run(["wg", "set", "wg0", "peer", key, "remove"])

    def profile_keys(self, profile):
        parsed = sections(profile)
        interfaces = [part for part in parsed if part["section"] == "interface"]
        peers = [part for part in parsed if part["section"] == "peer"]
        if len(interfaces) != 1 or len(peers) != 1:
            raise OperationError("The file is not a single-server client profile")
        private_key = one_value(interfaces[0], "privatekey")
        server_key = read_config(self.directory / "privatekey")
        if server_key is None:
            raise OperationError("The server private key is missing")
        server_public = self.run(["wg", "pubkey"], stdin=server_key).strip()
        if one_value(peers[0], "publickey") != server_public:
            raise OperationError("The client profile belongs to a different server")
        public_key = self.run(["wg", "pubkey"], stdin=private_key).strip()
        return private_key, public_key, one_value(interfaces[0], "address")

    def live_psks(self):
        return dict(line.split() for line in self.run(["wg", "show", "wg0", "preshared-keys"]).splitlines())

    def validate_registry(self, config):
        peers = validate_peers(config)
        if any(peer.mode == "rosenpass" for peer in peers):
            for name in ("public", "secret"):
                if not (self.rp / "server" / name).is_file():
                    raise OperationError("Restore the server Rosenpass identity before applying peers")
            rosenpass.server_config(self.rp, peers, int(read_config(self.rp / "port")))
        return peers

    def check_rosenpass_listener(self, port):
        pid = self.run(["systemctl", "show", "--property=MainPID", "--value", rosenpass.UNIT]).strip()
        if not pid.isdecimal():
            raise OperationError("Cannot determine the Rosenpass service PID")
        rosenpass.wait_ready(self.run, port, int(pid))

    def reconcile_service(self):
        """Upgrade a running installation without changing WireGuard or its peers."""
        with self.locked():
            peers = self.validate_registry(self.server_config())
            if any(p.mode == "rosenpass" for p in peers) and "wg0" not in self.run(["wg", "show", "interfaces"]).split():
                raise OperationError("Start wg0 before activating Rosenpass")
            return {"changed": self.reconcile_rosenpass(peers, revoking=True)}

    def reconcile_rosenpass(self, peers, *, activate=True, revoking=False, reloading=False):
        required = any(p.mode == "rosenpass" for p in peers)
        if not required and not (self.rp / "port").exists():
            return False
        rosenpass.check_service(self.run)
        port = int(read_config(self.rp / "port"))
        interface = sections(self.server_config())[0]["values"]
        if not 1 <= port <= 65535 or port in (53, 1053, 18080) or str(port) in interface.get("listenport", []):
            raise OperationError("Rosenpass requires a dedicated UDP port")
        content = rosenpass.server_config(self.rp, peers, port)
        path = self.rp / "server.toml"
        stamp = self.rp / ".loaded"
        state = rosenpass.service_state(self.run)
        enabled = state.get("UnitFileState") == "enabled"
        active = state.get("ActiveState") == "active"
        if not required:
            # Retain the identity and port for re-enrollment. No daemon or
            # binary is needed to retire the last peer, even with wg0 down.
            stamp.unlink(missing_ok=True)
            changed = state.get("ActiveState") != "inactive" or state.get("UnitFileState") != "disabled"
            try:
                if changed:
                    self.run(["systemctl", "disable", "--now", rosenpass.UNIT])
            finally:
                try:
                    changed = rosenpass.firewall(self.run, port, enabled=False) or changed
                finally:
                    changed = atomic_write(path, content) or changed
            return changed
        digest = hashlib.sha256(content.encode()).hexdigest()
        previous = read_config(path)
        with tempfile.TemporaryDirectory(dir=self.rp) as directory:
            candidate = Path(directory) / "server.toml"
            atomic_write(candidate, content)
            self.run(["rosenpass", "validate", str(candidate)])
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
                    self.run(["systemctl", "stop", rosenpass.UNIT])
                if not enabled:
                    self.run(["systemctl", "enable", rosenpass.UNIT])
                if restart or not active:
                    self.run(["systemctl", "--no-block", "start", rosenpass.UNIT])
            else:
                if restart:
                    self.run(["systemctl", "restart", rosenpass.UNIT])
                if not enabled or not active:
                    self.run(["systemctl", "enable", "--now", rosenpass.UNIT])
                self.check_rosenpass_listener(port)
            firewall_changed = rosenpass.firewall(self.run, port, enabled=True)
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
                        self.run(["systemctl", "disable", "--now", rosenpass.UNIT])
                        rosenpass.firewall(self.run, port, enabled=False)
                    else:
                        atomic_write(path, previous)
                        self.run(["systemctl", "restart", rosenpass.UNIT])
                        self.check_rosenpass_listener(port)
                        atomic_write(stamp, hashlib.sha256(previous.encode()).hexdigest())
                except (OperationError, OSError) as recovery:
                    raise OperationError("Rosenpass activation and recovery failed. Check rosenpass.service.") from recovery
            raise

    def archive(self, name):
        profile = self.directory / f"{name}.conf"
        peer = split_peers(read_config(profile))[1][0]
        files = {profile.name: profile}
        if peer.mode == "rosenpass":
            identity = self.rp / "clients" / name
            files.update({f"rosenpass/{file}": identity / file for file in ("public", "secret", "client.toml")})
            files["rosenpass/server-public"] = self.rp / "server" / "public"
        else:
            png = self.directory / f"{name}.png"
            with tempfile.TemporaryDirectory(dir=self.directory) as stage:
                image = Path(stage) / "qr.png"
                self.run(["qrencode", "-t", "PNG", "-o", str(image), "-r", str(profile)])
                atomic_write(png, image.read_bytes())
            files[png.name] = png
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            for filename, path in files.items():
                entry = zipfile.ZipInfo(filename)
                entry.external_attr = 0o600 << 16
                archive.writestr(entry, path.read_bytes(), compress_type=zipfile.ZIP_DEFLATED)
        return atomic_write(self.directory / f"{name}.zip", buffer.getvalue())

    def qr(self, name):
        if not wireguard_safe_client_name(name):
            raise OperationError("Invalid client name")
        with self.locked():
            profile = read_config(self.directory / f"{name}.conf")
            if profile is None:
                raise OperationError("Missing client profile")
            client = split_peers(profile)[1][0]
            key = self.profile_keys(profile)[1]
            peers = validate_peers(self.server_config())
            if not any(p.key == key and p.mode == client.mode == "psk" and p.psk == client.psk for p in peers):
                raise OperationError("QR export requires an enrolled static-PSK profile")
            return {"changed": self.archive(name)}

    def pending_addresses(self, exclude_name):
        """Reserve profiles persisted before an interrupted peer-config update."""
        occupied = []
        for path in self.directory.glob("*.conf"):
            if path.name in ("wg0.conf", f"{exclude_name}.conf"):
                continue
            for part in sections(read_config(path)):
                if part["section"] == "interface":
                    for value in part["values"].get("address", []):
                        for address in value.split(","):
                            occupied.append(str(ipaddress.ip_interface(address).ip))
        return occupied

    def pending_enrollment(self, public_key):
        # A saved profile alone is not evidence that its PSK was never revoked.
        identity = hashlib.sha256(public_key.encode()).hexdigest()
        return self.directory / f".enroll-{identity}"

    def protect_client(self, name, profile, block, new_profile, pqc_mode, rotate_psk, rosenpass_port,
                       *, resuming=False):
        client = split_peers(profile)[1][0]
        server = split_peers(block)[1][0]
        if any(mode and mode != pqc_mode for mode in (client.mode, server.mode)):
            raise OperationError("Remove and re-enroll the client to change its protection mode")
        client_psk = client.psk
        if pqc_mode == "psk" and not new_profile:
            # Only the registry or an exact unfinished enrollment can authorize
            # reuse. A damaged block and a stale profile must not undo rotation.
            if not rotate_psk and usable_key(server.psk):
                client_psk = server.psk
            elif rotate_psk or not resuming or not usable_key(client_psk):
                client_psk = self.run(["wg", "genpsk"]).strip()
        elif not usable_key(client_psk):
            client_psk = self.run(["wg", "genpsk"]).strip()
        server_psk = client_psk
        config_changed = False
        hooks = ""
        if pqc_mode == "rosenpass":
            # sync_peers preserves negotiated PSKs. Never let it mistake a
            # legacy shared key for a completed Rosenpass exchange.
            if not new_profile and (
                (not client.mode and usable_key(client.psk)) or
                (not server.mode and (usable_key(server.psk) or usable_key(self.live_psks().get(server.key, ""))))
            ):
                raise OperationError("Remove and re-enroll the keyed legacy client before switching to Rosenpass")
            wg_port = int(self.run(["wg", "show", "wg0", "listen-port"]).strip())
            if not 1 <= rosenpass_port <= 65535 or rosenpass_port == wg_port:
                raise OperationError("Rosenpass requires a dedicated UDP port")
            identity = self.rp / "clients" / name
            established = server.mode == "rosenpass" or (not new_profile and client.mode == "rosenpass")
            self.rp.mkdir(mode=0o700, exist_ok=True)
            rosenpass.keypair(self.rp / "server", self.run,
                              create=not established and not (self.rp / "server.toml").exists())
            rosenpass.keypair(identity, self.run, create=not established)
            saved_port = read_config(self.rp / "port")
            if saved_port is not None and int(saved_port) != rosenpass_port:
                raise OperationError("Rosenpass port differs from the deployed client configuration")
            atomic_write(self.rp / "port", str(rosenpass_port))
            server_psk = server.psk if server.mode == "rosenpass" else self.run(["wg", "genpsk"]).strip()
            if not usable_key(client_psk) or server_psk == client_psk:
                raise OperationError("Rosenpass requires distinct startup keys at each endpoint")
            client_config = identity / "client.toml"
            saved_toml = read_config(client_config)
            peer_values = [p for p in sections(profile) if p["section"] == "peer"][0]
            server_public = one_value(peer_values, "publickey")
            if new_profile or not client.mode:
                toml, hooks = rosenpass.client_config(name, one_value(peer_values, "endpoint"),
                                                     rosenpass_port, server_public)
                config_changed = atomic_write(client_config, toml)
            elif saved_toml is None:
                # The route exception pins the address originally selected
                # from DNS. Reuse it even if the hostname now resolves elsewhere.
                toml = rosenpass.recover_client_config(name, profile, rosenpass_port, server_public)
                config_changed = atomic_write(client_config, toml)
            else:
                hooks = rosenpass.missing_client_hooks(name, profile, saved_toml, rosenpass_port, server_public)
        profile = set_peer_protection(profile, pqc_mode, client_psk, interface_hooks=hooks)
        block = set_peer_protection(block, pqc_mode, server_psk)
        return profile, block, config_changed

    def reserve_dns_addresses(self, removed):
        # Dashboard history, administration and persisted profiles use tunnel
        # IPs as identities. Do not silently transfer them to a new device.
        if not Path("/var/lib/wireguard-dnsfilter").is_dir():
            return
        path = self.directory / ".dnsfilter-reserved"
        networks = set((read_config(path) or "").splitlines())
        networks.update(wireguard_peer_networks(removed))
        if networks:
            atomic_write(path, "".join(f"{n}\n" for n in sorted(networks)))

    def add(self, name, profile_template, pqc_mode, rotate_psk=False, rosenpass_port=9999):
        if pqc_mode not in ("psk", "rosenpass") or (rotate_psk and pqc_mode != "psk"):
            raise OperationError("Choose psk or rosenpass. Static PSK rotation requires psk mode.")
        if not wireguard_safe_client_name(name):
            raise OperationError("Invalid or reserved client name")
        with self.locked():
            if read_config(self.directory / f".remove-{name}.json") is not None:
                raise OperationError("Client removal is unfinished; repeat the removal before adding this name")
            if (self.directory / ".audit-revoke.json").exists():
                raise OperationError("Complete the interrupted insecure-client audit before adding peers")
            config = self.server_config()
            if "wg0" not in self.run(["wg", "show", "interfaces"]).split():
                raise OperationError("wg0 is not running; run the server setup first")
            gateway = self.firewall.vpn_address()
            profile_path = self.directory / f"{name}.conf"
            profile = read_config(profile_path)
            lines, span = managed_block(config, name)
            others = "".join(lines[:span[0]] + lines[span[1]:]) if span else config
            occupied = wireguard_peer_networks(others) + self.pending_addresses(name)
            new_profile = profile is None
            if new_profile:
                if span:
                    raise OperationError("Client peer exists but its private profile is missing; restore the profile or remove the client first")
                if not wireguard_valid_client_name(name):
                    raise OperationError("New client names must be valid interface names of at most 15 characters")
                occupied.extend((read_config(self.directory / ".dnsfilter-reserved") or "").splitlines())
                address = wireguard_next_client_address(str(gateway), occupied)
                private_key = self.run(["wg", "genkey"]).strip()
                public_key = self.run(["wg", "pubkey"], stdin=private_key).strip()
                server_private = read_config(self.directory / "privatekey")
                if server_private is None:
                    raise OperationError("The server private key is missing")
                server_public = self.run(["wg", "pubkey"], stdin=server_private).strip()
                port = int(self.run(["wg", "show", "wg0", "listen-port"]).strip())
                if not 1 <= port <= 65535:
                    raise OperationError("Invalid WireGuard listening port")
                profile = Template(read_config(Path(profile_template))).substitute(
                    WG_CLIENT_ADDRESS=address, WG_CLIENT_PRIVATE_KEY=private_key,
                    WG_SERVER_PUBLIC_KEY=server_public, WG_GATEWAY_IP=str(gateway.ip),
                    WG_SERVER_PORT=str(port), WG_PQC_MODE=pqc_mode,
                    WG_CLIENT_PSK=self.run(["wg", "genpsk"]).strip(),
                )
            else:
                private_key, public_key, address = self.profile_keys(profile)
            if any(public_key in part["values"].get("publickey", []) for part in sections(others) if part["section"] == "peer"):
                raise OperationError("The client key already has another peer entry; resolve the duplicate first")
            client_ip = ipaddress.ip_interface(address)
            if client_ip.version != 4 or client_ip.network.prefixlen != 32 or client_ip.ip not in gateway.network or client_ip.ip in (
                gateway.ip, gateway.network.network_address, gateway.network.broadcast_address,
            ):
                raise OperationError("The existing client address is not usable in the current VPN subnet")
            if any(client_ip.ip in ipaddress.ip_network(network, strict=False) for network in occupied if ipaddress.ip_network(network, strict=False).version == 4):
                raise OperationError("The client address is already reserved by another peer or profile")
            if span:
                block_peers = [part for part in sections("".join(lines[span[0]:span[1]])) if part["section"] == "peer"]
                if len(block_peers) != 1 or one_value(block_peers[0], "publickey") != public_key:
                    raise OperationError("Existing peer and client private key do not match")
                if address not in wireguard_peer_networks("".join(lines[span[0]:span[1]])):
                    raise OperationError("Existing peer and client address do not match")
                block = "".join(lines[span[0]:span[1]])
            else:
                block = (
                    f"# BEGIN ANSIBLE MANAGED BLOCK FOR {name}\n"
                    f"[Peer]\n# {name}\nPublicKey = {public_key}\nAllowedIPs = {address}\n"
                    f"# END ANSIBLE MANAGED BLOCK FOR {name}\n"
                )
            self.validate_registry(others)
            pending = self.pending_enrollment(public_key)
            resuming = (pqc_mode == "psk" and not span and not new_profile
                        and read_config(pending) == hashlib.sha256(profile.encode()).hexdigest())
            profile, block, changed = self.protect_client(
                name, profile, block, new_profile, pqc_mode, rotate_psk, rosenpass_port, resuming=resuming)
            if span:
                updated = "".join(lines[:span[0]]) + block + "".join(lines[span[1]:])
            else:
                updated = config.rstrip() + "\n\n" + block
            peers = self.validate_registry(updated)
            # Persist new private keys before publishing their peers. For an
            # existing peer commit the authoritative PSK first, so re-export
            # can recover even if the client write is interrupted.
            if not span:
                if pqc_mode == "psk":
                    atomic_write(pending, hashlib.sha256(profile.encode()).hexdigest())
                changed = atomic_write(profile_path, profile) or changed
            changed = atomic_write(self.config_path, updated) or changed
            pending.unlink(missing_ok=True)
            self.sync()
            if span:
                changed = atomic_write(profile_path, profile) or changed
            self.reconcile_rosenpass(peers)
            changed = self.archive(name) or changed
            return {"changed": changed, "address": address, "archive": str(self.directory / f"{name}.zip")}

    def remove(self, name):
        if not wireguard_safe_client_name(name):
            raise OperationError("Invalid or reserved client name")
        with self.locked():
            config = self.server_config()
            profile_path = self.directory / f"{name}.conf"
            profile = read_config(profile_path)
            public_key = self.profile_keys(profile)[1] if profile is not None else None
            lines, span = managed_block(config, name)
            if span:
                peers = [part for part in sections("".join(lines[span[0]:span[1]])) if part["section"] == "peer"]
                if len(peers) != 1:
                    raise OperationError("Expected exactly one peer in the managed client block")
                block_key = one_value(peers[0], "publickey")
                if public_key is not None and public_key != block_key:
                    raise OperationError("Client profile and managed peer disagree; refusing ambiguous revocation")
                public_key = block_key
            pending_path = self.directory / f".remove-{name}.json"
            pending = read_config(pending_path)
            if pending is not None:
                pending_key = json.loads(pending)["public_key"]
                if not isinstance(pending_key, str) or not pending_key or (public_key is not None and public_key != pending_key):
                    raise OperationError("Pending removal and current client identity disagree")
                public_key = pending_key
            if public_key is None:
                return {"changed": False}
            updated = "".join(lines[:span[0]] + lines[span[1]:]) if span else config
            if any(
                public_key in part["values"].get("publickey", [])
                for part in sections(updated) if part["section"] == "peer"
            ):
                raise OperationError("The client still has an unmanaged peer entry; remove that entry first")
            # Keep the identity across interruption even when the private profile
            # was already lost. Otherwise a retry cannot detect an unmanaged copy.
            atomic_write(pending_path, json.dumps({"public_key": public_key}))
            self.pending_enrollment(public_key).unlink(missing_ok=True)
            if span:
                self.reserve_dns_addresses("".join(lines[span[0]:span[1]]))
            changed = atomic_write(self.config_path, updated)
            # Reconcile on every retry; keep recovery files until revocation succeeds.
            running = "wg0" in self.run(["wg", "show", "interfaces"]).split()
            try:
                self.reconcile_rosenpass(split_peers(updated)[1], activate=running, revoking=True)
            finally:
                if running:
                    self.run(["wg", "set", "wg0", "peer", public_key, "remove"])
            identity = self.rp / "clients" / name
            if identity.exists():
                shutil.rmtree(identity)
            for path in (profile_path, self.directory / f"{name}.zip", self.directory / f"{name}.png"):
                if path.is_symlink():
                    raise OperationError("Refusing to remove a symlink")
                if path.exists():
                    path.unlink()
                    changed = True
            pending_path.unlink(missing_ok=True)
            return {"changed": changed}

    def audit(self, check):
        with self.locked(read_only=check):
            config = self.server_config()
            interface, peers = split_peers(config)
            live = self.live_psks()
            pending = self.directory / ".audit-revoke.json"
            targets = set(json.loads(read_config(pending) or "[]"))
            findings = policy_findings(peers)
            targets.update(findings.pop("unkeyed"))
            findings["live_shared_psk_peers"] = duplicated_psks(live.items())
            targets.update(key for key, psk in live.items() if not usable_key(psk))
            # Report drift without guessing which side of a keyed connection
            # is current. Rosenpass normally differs from its startup key.
            findings["static_psk_mismatches"] = sorted(
                peer.key for peer in peers
                if peer.mode == "psk" and peer.key in live and peer.key not in targets
                and peer.key not in findings["duplicate_identities"] and peer.psk != live[peer.key]
            )
            if not all(usable_key(key) for key in targets):
                raise OperationError("Invalid public key in live or pending revocations")
            if targets and not check:
                atomic_write(pending, json.dumps(sorted(targets)))
                for key in targets:
                    self.pending_enrollment(key).unlink(missing_ok=True)
                self.reserve_dns_addresses("".join(peer.text for peer in peers if peer.key in targets))
                retained = [peer for peer in peers if peer.key not in targets]
                atomic_write(self.config_path, interface + "".join(peer.text for peer in retained))
                try:
                    self.reconcile_rosenpass(retained, revoking=True)
                finally:
                    failed = []
                    for key in sorted(targets):
                        try:
                            self.run(["wg", "set", "wg0", "peer", key, "remove"])
                        except (OperationError, OSError):
                            failed.append(key)
                if failed:
                    atomic_write(pending, json.dumps(failed))
                    raise OperationError("Retry the audit to finish live revocation for " + ", ".join(failed))
                pending.unlink()
            return {"changed": bool(targets), "insecure_peers": sorted(targets),
                    **findings}

    def apply(self, candidate_path):
        """Run entirely on the server, including rollback after a failed start."""
        with self.locked():
            candidate = read_config(Path(candidate_path))
            if candidate is None:
                raise OperationError("Staged configuration is missing")
            parsed = sections(candidate)
            if len(parsed) != 1 or parsed[0]["section"] != "interface":
                raise OperationError("Stage only the interface; current peers are merged under the lock")
            policy = managed_policy(candidate)
            self.run(["wg", "pubkey"], stdin=one_value(parsed[0], "privatekey"))
            original = read_config(self.config_path)
            if original is not None:
                previous = sections(original)
                if not previous or previous[0]["section"] != "interface" or any(
                    part["section"] != "peer" for part in previous[1:]
                ):
                    raise OperationError("Expected one interface followed by peer sections; original configuration was retained")
            peers = wireguard_peer_config(original or "")
            updated = candidate.rstrip() + ("\n\n" + peers if peers else "") + "\n"
            configured_peers = self.validate_registry(updated)
            changed = original != updated
            interface_changed = original is not None and previous[0] != parsed[0]
            if original is not None and changed:
                atomic_write(Path(candidate_path).parent / "previous.conf", original)
            wireguard_ready = False
            try:
                if interface_changed:
                    self.run(["systemctl", "stop", "wg-quick@wg0"])
                atomic_write(self.config_path, updated)
                self.run(["systemctl", "enable", "--now", "wg-quick@wg0"])
                if "wg0" not in self.run(["wg", "show", "interfaces"]).split():
                    # A oneshot unit can remain active after the kernel interface
                    # was removed. Starting an already active unit does nothing.
                    self.run(["systemctl", "restart", "wg-quick@wg0"])
                # enable --now does not reload a running unit. Always reconcile
                # the kernel, including when a previous client sync was interrupted.
                self.sync(require_running=True)
                if policy is not None:
                    self.firewall.up(*policy)
                wireguard_ready = True
                self.reconcile_rosenpass(configured_peers)
            except (OperationError, OSError, ValueError, TypeError) as failure:
                if original is not None:
                    if wireguard_ready and not interface_changed:
                        # Only Rosenpass failed. The previous DNS and interface
                        # settings are already active, including negotiated PSKs.
                        atomic_write(self.config_path, original)
                        raise OperationError(f"Rosenpass activation failed. Existing WireGuard settings were retained. {failure}") from failure
                    try:
                        stop_failed = False
                        try:
                            self.run(["systemctl", "stop", "wg-quick@wg0"])
                        except OperationError:
                            stop_failed = True
                        # A failed wg-quick PostUp does not execute PostDown, and
                        # systemd does not run ExecStop for a failed ExecStart.
                        if policy is not None:
                            self.firewall.down()
                        atomic_write(self.config_path, original)
                        self.run(["systemctl", "start", "wg-quick@wg0"])
                        if stop_failed:
                            raise OperationError("Could not confirm that the failed service was fully stopped")
                    except (OperationError, OSError) as error:
                        raise OperationError(f"Configuration update and rollback failed; the previous file was saved in the staging directory. {failure}") from error
                    raise OperationError(f"Configuration update failed; the previous configuration was restored. {failure}") from failure
                # There was no prior VPN deployment to restore. Stop the new
                # service before Ansible withdraws the first DNS deployment.
                try:
                    self.run(["systemctl", "disable", "--now", "wg-quick@wg0"])
                finally:
                    if policy is not None:
                        self.firewall.down()
                    self.config_path.unlink(missing_ok=True)
                raise
            return {"changed": changed}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", default="/etc/wireguard")
    commands = parser.add_subparsers(dest="operation", required=True)
    commands.add_parser("initialize-key")
    commands.add_parser("validate")
    commands.add_parser("reload")
    commands.add_parser("reconcile-rosenpass")
    commands.add_parser("check-rosenpass-unit")
    commands.add_parser("wait-rosenpass").add_argument("pid", type=int)
    audit = commands.add_parser("audit")
    audit.add_argument("--check", action="store_true")
    commands.add_parser("qr").add_argument("name")
    remove = commands.add_parser("remove")
    remove.add_argument("name")
    add = commands.add_parser("add")
    add.add_argument("name")
    add.add_argument("--pqc-mode", choices=["psk", "rosenpass"], required=True)
    add.add_argument("--rotate-psk", action="store_true")
    add.add_argument("--rosenpass-port", type=int, default=9999)
    add.add_argument("--profile-template", required=True)
    apply = commands.add_parser("apply")
    apply.add_argument("candidate")
    apply.add_argument("--result", required=True)
    args = parser.parse_args()
    try:
        manager = WireGuardManager(args.directory)
        if args.operation == "initialize-key":
            result = manager.initialize_key()
        elif args.operation == "reload":
            manager.reload()
            result = {"changed": False}
        elif args.operation == "reconcile-rosenpass":
            result = manager.reconcile_service()
        elif args.operation == "check-rosenpass-unit":
            rosenpass.check_service(manager.run, allow_missing=True)
            result = {"changed": False}
        elif args.operation == "wait-rosenpass":
            rosenpass.wait_ready(manager.run, int(read_config(manager.rp / "port")), args.pid)
            result = {"changed": False}
        elif args.operation == "validate":
            peers = manager.validate_registry(read_config(manager.config_path) or "")
            result = {"changed": False, "rosenpass_required": any(p.mode == "rosenpass" for p in peers)}
        elif args.operation == "qr":
            result = manager.qr(args.name)
        elif args.operation == "audit":
            result = manager.audit(args.check)
        elif args.operation == "apply":
            result = manager.apply(args.candidate)
        elif args.operation == "add":
            result = manager.add(args.name, args.profile_template, args.pqc_mode, args.rotate_psk, args.rosenpass_port)
        else:
            result = manager.remove(args.name)
        result = dict(result, ok=True)
    except OperationError as error:
        result = {"ok": False, "error": str(error)}
    except (OSError, ValueError, KeyError, TypeError):
        result = {"ok": False, "error": "WireGuard operation failed; check file permissions and configuration"}
    if args.operation == "apply":
        atomic_write(Path(args.result), json.dumps(result))
    print(json.dumps(result))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
