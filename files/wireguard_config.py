"""Private file operations and parsing shared by WireGuard and Rosenpass."""

import os
import tempfile

from wireguard import wireguard_normalize_line
from wireguard_firewall import OperationError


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
