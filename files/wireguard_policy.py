"""Read the peer registry without losing wg-quick options or management markers."""

import base64
from collections import Counter
from dataclasses import dataclass

from wireguard import wireguard_normalize_line
from wireguard_firewall import OperationError


def usable_key(value):
    try:
        key = base64.b64decode(value, validate=True)
    except ValueError:
        return False
    return len(key) == 32 and any(key) and base64.b64encode(key).decode() == value


@dataclass
class Peer:
    text: str
    name: str
    key: str
    psk: str
    mode: str


BEGIN = "# BEGIN ANSIBLE MANAGED BLOCK FOR "
MODE = "# pqc_mode:"


def split_peers(config):
    """Split at section headers, attaching a leading management marker to its peer."""
    lines = config.splitlines(keepends=True)
    starts = []
    for i, line in enumerate(lines):
        if wireguard_normalize_line(line).lower() == "[peer]":
            start = i
            while start and not wireguard_normalize_line(lines[start - 1]):
                start -= 1
                if lines[start].strip().startswith(BEGIN):
                    break
            # Comments belonging to the previous peer stay with it.
            starts.append(start if lines[start].strip().startswith(BEGIN) else i)
    peers = []
    for start, end in zip(starts, starts[1:] + [len(lines)]):
        block = lines[start:end]
        name = block[0].strip().removeprefix(BEGIN) if block[0].strip().startswith(BEGIN) else ""
        fields = {}
        for line in block:
            key, sep, value = wireguard_normalize_line(line).partition("=")
            if sep:
                fields.setdefault(key.lower(), []).append(value)
        keys = fields.get("publickey", [])
        if len(keys) != 1 or not usable_key(keys[0]):
            raise OperationError("Invalid or ambiguous WireGuard peer public key")
        modes = [s.strip()[len(MODE):].strip() for s in block if s.strip().startswith(MODE)]
        psks = fields.get("presharedkey", [])
        peers.append(Peer("".join(block), name, keys[0], psks[0] if len(psks) == 1 else "",
                          modes[0] if len(modes) == 1 else ""))
    return "".join(lines[:starts[0]]) if starts else config, peers


def duplicated_psks(pairs):
    keyed = [(key, psk) for key, psk in pairs if usable_key(psk)]
    counts = Counter(psk for _, psk in keyed)
    return sorted({key for key, psk in keyed if counts[psk] > 1})


def policy_findings(peers):
    identities = Counter(peer.key for peer in peers)
    return {
        "unkeyed": sorted({peer.key for peer in peers if not usable_key(peer.psk)}),
        "missing_or_invalid_mode": sorted({peer.key for peer in peers if peer.mode not in ("psk", "rosenpass")}),
        "duplicate_identities": sorted(key for key, count in identities.items() if count > 1),
        "shared_psk_peers": duplicated_psks((peer.key, peer.psk) for peer in peers),
    }


def validate_peers(config):
    _, peers = split_peers(config)
    findings = policy_findings(peers)
    if findings["unkeyed"] or findings["missing_or_invalid_mode"]:
        raise OperationError("Peer needs pqc_mode and a nonzero 256-bit PSK. Run the insecure-client audit.")
    if findings["duplicate_identities"] or findings["shared_psk_peers"]:
        raise OperationError("Duplicate peer identity or shared PSK. Assign unique keys before applying.")
    return peers


def set_peer_protection(block, mode, psk, *, interface_hooks=""):
    """Replace only the policy fields, preserving existing routes and options."""
    result = []
    for line in block.splitlines(keepends=True):
        field = wireguard_normalize_line(line).lower()
        if field.startswith("presharedkey=") or line.strip().startswith(MODE):
            continue
        if field == "[peer]" and interface_hooks:
            # Insert before the actual section, never a lookalike in a comment.
            result.extend([interface_hooks, "\n"])
        result.append(line)
        if field == "[peer]":
            result.extend([f"{MODE} {mode}\n", f"PresharedKey = {psk}\n"])
    return "".join(result)
