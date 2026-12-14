#!/usr/bin/python
"""Stage a kernel-wide IPv6 policy in Debian/Ubuntu GRUB without rebooting."""

import errno
import fcntl
import ipaddress
import os
from pathlib import Path
import platform
import re
import socket
import stat
import subprocess
import tempfile

from ansible.module_utils.basic import AnsibleModule


OPTION = "ipv6.disable=1"
DROP_IN = "zz-server-ipv6.cfg"
CONTENT = '# Managed by server-ipv6-disable\nGRUB_CMDLINE_LINUX="${GRUB_CMDLINE_LINUX} ipv6.disable=1"\n'


def require(condition, message):
    if not condition:
        raise ValueError(message)


def verify_ssh(connection):
    fields = connection.split()
    try:
        if len(fields) == 4 and all(ipaddress.ip_address(fields[i]).version == 4 for i in (0, 2)):
            return
    except ValueError:
        pass
    raise ValueError("Disabling IPv6 requires an active IPv4 SSH session. Select an IPv4 inventory address.")


def ipv6_available():
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM):
            return True
    except OSError as exc:
        if exc.errno == errno.EAFNOSUPPORT:
            return False
        raise


def entries(config):
    return [line.split()[1:] for line in config.splitlines()
            if re.match(r'^\s*linux(?:efi|16)?\s+\S+', line)]


def options(args):
    return [arg for arg in args if arg.startswith("ipv6.disable=")]


def policy(lines):
    if not lines:
        return "unknown"
    if all(options(args) == [OPTION] for args in lines):
        return "disabled"
    if all(not options(args) for args in lines):
        return "default"
    return "mixed or externally configured"


def generate(destination):
    with destination.open("xb") as output:
        subprocess.run(["/usr/sbin/grub-mkconfig"], stdout=output, stderr=subprocess.PIPE,
                       timeout=120, check=True)
        output.flush()
        os.fsync(output.fileno())
    subprocess.run(["/usr/bin/grub-script-check", str(destination)], capture_output=True,
                   timeout=30, check=True)


def publish(config, drop, disable, existing):
    """Keep the live boot menu untouched until its replacement has passed validation."""
    original = config.read_bytes()
    mode = stat.S_IMODE(config.stat().st_mode)
    old = entries(original.decode())
    with tempfile.TemporaryDirectory(dir=config.parent) as stage, \
            tempfile.TemporaryDirectory(dir=drop.parent) as settings:
        candidate = Path(stage) / "grub.cfg"
        saved = Path(settings) / "setting"
        if disable and not existing:
            saved.write_text(CONTENT)
            saved.chmod(0o644)
            saved.replace(drop)
        elif not disable:
            drop.replace(saved)
        try:
            generate(candidate)
            new = entries(candidate.read_text())
            require(policy(new) == ("disabled" if disable else "default"),
                    "GRUB did not apply the requested IPv6 policy to every Linux entry. Check GRUB overrides.")
            require({line[0] for line in old} <= {line[0] for line in new},
                    "The generated boot menu would lose a kernel. Check /boot and regenerate GRUB manually.")
            require(config.read_bytes() == original, "GRUB changed during generation. Retry after updates finish.")
            candidate.chmod(mode)
            candidate.replace(config)
        except BaseException:
            if not disable:
                saved.replace(drop)
            elif not existing:
                drop.unlink()
            raise


def manage(action, connection, check, root=Path("/")):
    config = root / "boot/grub/grub.cfg"
    drop = root / "etc/default/grub.d" / DROP_IN
    require(not drop.is_symlink() and (not drop.exists() or (drop.is_file() and drop.read_text() == CONTENT)),
            "The IPv6 drop-in is not project-owned. Review /etc/default/grub.d/" + DROP_IN)
    existing = drop.exists()
    menu_present = config.is_file() and not config.is_symlink()
    lines = entries(config.read_text()) if menu_present and drop.parent.is_dir() else []
    current = policy(lines)
    running = OPTION in (root / "proc/cmdline").read_text().split()
    available = ipv6_available()
    result = dict(changed=False, ipv6_sockets="available" if available else "disabled",
                  booted_with_disable=running, grub=current, managed=existing)
    if action != "status":
        require(platform.freedesktop_os_release().get("ID") in ("ubuntu", "debian"),
                "Only Debian and Ubuntu with GRUB are supported.")
        require(menu_present, "Expected a regular, non-symlink GRUB menu at /boot/grub/grub.cfg.")
        require(drop.parent.is_dir(),
                "Missing GRUB drop-in directory /etc/default/grub.d. Check the GRUB installation.")
        require(lines, "No Linux kernel entries found in /boot/grub/grub.cfg. Check the active bootloader.")
        # grub-mkconfig sources grub.d/*.cfg independently of the optional defaults file.
        defaults = root / "etc/default/grub"
        require(not os.path.lexists(defaults) or defaults.is_file(),
                "Invalid /etc/default/grub. Expected a regular file or no file.")
        require(any(line[0].endswith("/vmlinuz-" + platform.release()) for line in lines),
                "Cannot find the running kernel in GRUB. Check the active bootloader and /boot mount.")
        require(current in ("default", "disabled") and (existing or current == "default"),
                "Conflicting or external ipv6.disable settings in GRUB. Review them before continuing.")
        disable = action == "disable"
        if disable:
            verify_ssh(connection)
            rp = root / "etc/wireguard/rosenpass/server.toml"
            if rp.is_file():
                text = rp.read_text()
                require(not ("[[peers]]" in text and "[::]:" in text),
                        "Managed Rosenpass peers depend on an IPv6 listener. Migrate their listener to IPv4 first.")
        if existing != disable or (disable and current != "disabled"):
            require(all(os.access(root / tool, os.X_OK) for tool in ("usr/sbin/grub-mkconfig", "usr/bin/grub-script-check")),
                    "Missing GRUB tools. Check the bootloader before making changes.")
            result["changed"] = True
            if check:
                result["next_step"] = "Preview only. GRUB will be regenerated and checked before installation."
                return result
            publish(config, drop, disable, existing)
            result.update(managed=disable, grub="disabled" if disable else "default")
    if result["grub"] == "unknown":
        hint = "No supported GRUB menu detected. Verify the provider boot configuration."
    elif result["grub"] == "mixed or externally configured":
        hint = "Review conflicting IPv6 boot options in GRUB."
    elif running and available:
        hint = "IPv6 sockets still work despite the boot flag. Check the kernel configuration."
    elif result["managed"] and result["grub"] != "disabled":
        hint = "The managed drop-in is missing from GRUB. Review GRUB and rerun make server-ipv6-disable."
    elif running != (result["grub"] == "disabled"):
        hint = "Reboot manually with console access, then run make server-ipv6-status and make vpn-check."
    elif running:
        hint = "Kernel IPv6 disablement verified."
    elif not available:
        hint = "IPv6 sockets are unavailable without the managed boot flag. Check other kernel settings."
    else:
        hint = "No kernel ipv6.disable=1 option is active."
    result["next_step"] = hint
    return result


def main():
    module = AnsibleModule(argument_spec=dict(
        action=dict(choices=["status", "disable", "restore"], required=True),
        connection=dict(type="str", default="", no_log=True)), supports_check_mode=True)
    try:
        lock = os.open("/etc/default", os.O_DIRECTORY | os.O_RDONLY)
        try:
            fcntl.flock(lock, fcntl.LOCK_EX)
            result = manage(module.params["action"], module.params["connection"], module.check_mode)
        finally:
            os.close(lock)
    except ValueError as exc:
        module.fail_json(msg=str(exc))
    except (OSError, subprocess.SubprocessError) as exc:
        module.fail_json(msg=f"IPv6 boot configuration failed ({type(exc).__name__}). Check GRUB tools, /boot and disk space before rebooting.")
    module.exit_json(**result)


if __name__ == "__main__":
    main()
