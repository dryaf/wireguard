"""Private state transfer helper. Runs with only the gateway's standard library."""

from contextlib import ExitStack, closing
import fcntl
import hashlib
import json
import re
import os
from pathlib import Path, PurePosixPath
import shutil
import sqlite3
import sys
import tarfile
import tempfile

JOURNAL = "etc/.wireguard-restore.json"
SESSION_LOCK = "run/wireguard-manager-restore.lock"
STEPS = ("prepare", "upload", "setup", "renewal", "verify")
ROOTS = {"wireguard": "etc/wireguard", "dns": "etc/wireguard-dnsfilter",
         "data": "var/lib/wireguard-dnsfilter"}
DATABASE = "data/dnsfilter.db"
END = "complete-v1"
UPDATES_OFF = "metadata/updates-disabled"
LIMIT = 192 * 1024 * 1024


def allowed(name):
    path = PurePosixPath(name)
    if (path.is_absolute() or path.as_posix() != name or ".." in path.parts
            or len(path.parts) < 2 or len(name) > 1024 or not name.isprintable()):
        return False
    if path.parts[0] == "wireguard":
        return path.parts[1] == ".dnsfilter-reserved" or not path.parts[1].startswith(".")
    return (name in (DATABASE, "dns/config.yml", "dns/admin/admin.crt", "dns/admin/admin.key",
                     "dns/admin/admin.hash", "dns/renewal/inwx.json")
            or name.startswith("dns/renewal/lego/"))


def snapshot(source, target):
    # The backup API includes committed WAL transactions without stopping DNS.
    # A cold WAL database must not acquire root-owned sidecars on an offline read.
    sidecars = [Path(str(source) + suffix) for suffix in ("-wal", "-shm", "-journal")]
    if source.is_symlink() or not source.is_file() or any(p.is_symlink() for p in sidecars):
        raise ValueError("Unsafe database")
    options = "?mode=ro" if any(p.exists() for p in sidecars) else "?mode=ro&immutable=1"
    # SQLite's normal creation mode depends on the caller's umask. dnsfilter
    # requires 0600. Publish the private file only after SQLite closes it.
    with tempfile.NamedTemporaryFile(dir=target.parent) as tmp:
        os.fchmod(tmp.fileno(), 0o600)
        with closing(sqlite3.connect(source.as_uri() + options, uri=True)) as live, \
                closing(sqlite3.connect(tmp.name)) as saved:
            live.execute("PRAGMA trusted_schema=OFF")
            saved.execute("PRAGMA trusted_schema=OFF")
            live.backup(saved, pages=512)
            saved.execute("PRAGMA journal_mode=DELETE")
            if saved.execute("PRAGMA quick_check").fetchone() != ("ok",):
                raise ValueError("Invalid SQLite snapshot")
        os.link(tmp.name, target)


def lock(stack, path):
    fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    stack.callback(os.close, fd)
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)


def backup(output, root=Path("/")):
    wg, dns, data = (root / path for path in ROOTS.values())
    with ExitStack() as stack:
        if any(path.is_symlink() for path in (wg, dns, data, dns / "renewal")):
            raise ValueError("Unsafe state directory")
        lock(stack, root / SESSION_LOCK)
        if (root / JOURNAL).exists():
            raise ValueError("Finish the pending restore before creating a new backup")
        lock(stack, wg / ".management.lock")
        if (dns / "renewal").exists():
            lock(stack, dns / "renewal/lock")
        guard = root / "run/wireguard-dnsfilter-setup.lock"
        guard.mkdir(mode=0o700)
        stack.callback(guard.rmdir)
        if ((dns / "recovery/pending").exists() or (dns / "renewal/pending").exists()
                or any(p.name.startswith((".remove-", ".enroll-", ".audit-revoke")) for p in wg.iterdir())):
            raise ValueError("Resolve pending operations before backup")
        archive = stack.enter_context(tarfile.open(fileobj=output, mode="w|"))
        total = 0

        def add(source, name):
            nonlocal total
            if source.is_symlink() or not source.is_file() or not allowed(name):
                raise ValueError("Unsafe backup member")
            member = tarfile.TarInfo(name)
            member.size = source.stat().st_size
            total += member.size
            if total > LIMIT:
                raise ValueError("Backup exceeds controller limit")
            member.mode = 0o600
            with source.open("rb") as stream:
                archive.addfile(member, stream)

        def collect(directory, prefix):
            for path in sorted(directory.iterdir()):
                name = prefix + "/" + path.name
                if prefix == "wireguard" and path.name.startswith(".") and path.name != ".dnsfilter-reserved":
                    continue
                if path.is_symlink():
                    raise ValueError("Unsafe state path")
                if path.is_dir():
                    collect(path, name)
                else:
                    add(path, name)

        collect(wg, "wireguard")
        for entry in ("config.yml", "admin", "renewal/inwx.json", "renewal/lego"):
            path = dns / entry
            if path.is_symlink():
                raise ValueError("Unsafe DNS state")
            if path.is_dir():
                collect(path, "dns/" + entry)
            elif path.exists():
                add(path, "dns/" + entry)
        db = data / "dnsfilter.db"
        if db.exists() or db.is_symlink():
            tmp = Path(stack.enter_context(tempfile.TemporaryDirectory()))
            snapshot(db, tmp / "snapshot")
            add(tmp / "snapshot", DATABASE)
        # Save only the managed switch. Never import arbitrary apt configuration.
        apt = root / "etc/apt/apt.conf.d/20auto-upgrades"
        if apt.is_file() and not apt.is_symlink() and 'APT::Periodic::Unattended-Upgrade "0";' in apt.read_text():
            archive.addfile(tarfile.TarInfo(UPDATES_OFF))
        archive.addfile(tarfile.TarInfo(END))


def unpack(stream, destinations):
    """Only copy regular file contents. Never apply supplied tar paths, owners or modes directly."""
    seen = set()
    total = 0
    with tarfile.open(fileobj=stream, mode="r|") as archive:
        for member in archive:
            name = member.name
            if member.type != tarfile.REGTYPE or member.size < 0 or member.sparse is not None:
                raise ValueError("Unexpected archive member")
            if name == END and member.size == 0:
                if not {"wireguard/wg0.conf", "wireguard/privatekey"} <= seen or archive.next():
                    raise ValueError("Invalid backup contents")
                return seen
            if name == UPDATES_OFF and member.size == 0 and name not in seen:
                seen.add(name)
                continue
            total += member.size
            if total > LIMIT or len(seen) >= 30000 or name in seen or not allowed(name):
                raise ValueError("Invalid archive path or size")
            seen.add(name)
            group, relative = name.split("/", 1)
            path = destinations[group] / relative
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            with archive.extractfile(member) as source, path.open("xb") as target:
                shutil.copyfileobj(source, target)
            path.chmod(0o600)
    raise ValueError("Incomplete backup")


def fresh(root=Path("/"), published=None):
    for group, dest in ROOTS.items():
        path = root / dest
        if published and group in published and path.is_dir() and not path.is_symlink():
            if path.stat().st_ino == published[group]:
                continue
        if path.is_symlink() or (path.exists() and (not path.is_dir() or any(path.iterdir()))):
            raise ValueError("Restore requires empty VPN and DNS directories")
    for marker in ("sys/class/net/wg0", "etc/systemd/system/wireguard-dnsfilter.service",
                   "etc/systemd/system/wireguard-dnsfilter-renew.timer", "etc/systemd/system/rosenpass.service",
                   "run/wireguard-dnsfilter-setup.lock"):
        if (root / marker).exists() or (root / marker).is_symlink():
            raise ValueError("Restore requires a fresh gateway")


def sync(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def checkpoint(root, record):
    path = root / JOURNAL
    with tempfile.NamedTemporaryFile(dir=path.parent, mode="w", delete=False) as out:
        json.dump(record, out)
        out.flush()
        os.fsync(out.fileno())
    os.replace(out.name, path)
    sync(path.parent)


class Upload:
    """Bound the tar reader to the authenticated payload, leaving control lines unread."""

    def __init__(self, stream, size):
        if not 0 < size <= LIMIT + 32 * 1024 * 1024:
            raise ValueError("Invalid archive length")
        self.stream = stream
        self.remaining = size
        self.digest = hashlib.sha256()

    def read(self, size):
        block = self.stream.read(min(size, self.remaining))
        if not block and self.remaining:
            raise ValueError("Interrupted archive transfer")
        self.digest.update(block)
        self.remaining -= len(block)
        return block

    def verify(self, expected):
        while self.remaining:
            self.read(65536)
        if self.digest.hexdigest() != expected:
            raise ValueError("Archive transfer checksum mismatch")


def stage_permissions(stages):
    for stage in stages.values():
        if stage.exists():
            stage.chmod(0o700)
    config = stages["dns"] / "config.yml"
    admin = stages["dns"] / "admin"
    if config.exists():
        config.chmod(0o444)
    if admin.exists():
        admin.chmod(0o750)
        os.chown(admin, 0, 65532)
        for path in admin.iterdir():
            os.chown(path, 0, 65532)
            path.chmod(0o640)
    if stages["data"].exists():
        os.chown(stages["data"], 65532, 65532)
        os.chown(stages["data"] / "dnsfilter.db", 65532, 65532)


def key_digest(wg):
    path = wg / "privatekey"
    if wg.is_symlink() or path.is_symlink() or not path.is_file():
        raise ValueError("Missing or unsafe restored server identity")
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check_partial_copy(stage, dest):
    """Before setup starts, previously moved files must still match the archive."""
    if {p.name for p in stage.iterdir()} != {p.name for p in dest.iterdir()}:
        raise ValueError("Partially restored directory contents changed")
    for source in stage.iterdir():
        installed = dest / source.name
        if installed.is_symlink() or installed.is_dir() != source.is_dir():
            raise ValueError("Unsafe partially restored path")
        if source.is_dir():
            check_partial_copy(source, installed)
        else:
            if not installed.is_file() or source.stat().st_size != installed.stat().st_size:
                raise ValueError("Partially restored file changed")
            with source.open("rb") as left, installed.open("rb") as right:
                while block := left.read(65536):
                    if block != right.read(len(block)):
                        raise ValueError("Partially restored file changed")


def persist_tree(directory):
    for path in directory.iterdir():
        if path.is_dir():
            persist_tree(path)
        else:
            sync(path)
    sync(directory)


def restore(stream, root=Path("/"), record=None):
    published = record.get("directories", {}) if record else {}
    fresh(root, published)
    with ExitStack() as stack:
        stages = {}
        for group, dest in ROOTS.items():
            parent = (root / dest).parent
            private = stack.enter_context(tempfile.TemporaryDirectory(dir=parent))
            stages[group] = Path(private) / group
        unpack(stream, stages)
        if record:
            stream.verify(record["archive"])
        stage_permissions(stages)
        fresh(root, published)
        # Journal the directory identities before rename. If power fails between
        # filesystems, the next upload can recognize exactly the roots we moved.
        pending = {}
        for group, stage in stages.items():
            if not stage.exists():
                continue
            dest = root / ROOTS[group]
            if dest.exists() and dest.stat().st_ino == published.get(group):
                if group == "wireguard" and key_digest(dest) != record["identity"]:
                    raise ValueError("The restored WireGuard identity changed. Inspect recovery state.")
                check_partial_copy(stage, dest)
                continue
            persist_tree(stage)
            pending[group] = stage
        if record:
            record["identity"] = key_digest(stages["wireguard"])
            record["directories"] = {**published, **{k: p.stat().st_ino for k, p in pending.items()}}
            checkpoint(root, record)
        moved = []
        try:
            for group, stage in pending.items():
                dest = root / ROOTS[group]
                stage.rename(dest)
                moved.append((dest, stage))
                sync(dest.parent)
        except OSError:
            for dest, stage in reversed(moved):
                dest.rename(stage)
            raise


def recovery_session(stream, output, archive, size, root=Path("/")):
    """Hold a gateway lock until diagnostics pass or the controller disconnects."""
    if not re.fullmatch("[0-9a-f]{64}", archive):
        raise ValueError("Invalid archive fingerprint")
    journal = root / JOURNAL
    with ExitStack() as stack:
        lock(stack, root / SESSION_LOCK)
        if journal.is_symlink():
            raise ValueError("Unsafe recovery checkpoint")
        if journal.exists():
            info = journal.stat()
            if not journal.is_file() or info.st_uid != os.geteuid() or info.st_mode & 0o077:
                raise ValueError("Unsafe recovery checkpoint")
            record = json.loads(journal.read_text())
            if record["archive"] != archive or record["step"] not in STEPS:
                raise ValueError("Pending recovery requires the original backup")
        else:
            fresh(root)
            record = {"archive": archive, "step": "prepare"}
        for step in STEPS[STEPS.index(record["step"]):]:
            if step == "prepare":
                fresh(root)
            elif step == "upload":
                fresh(root, record.get("directories"))
            else:
                check_installed(root, record)
            if step == "prepare" and "hardening" not in record:
                print("choose", file=output, flush=True)
                choice = stream.readline(32)
                if choice not in (b"firewall\n", b"hardening\n"):
                    raise ValueError("Missing firewall selection")
                record["hardening"] = choice == b"hardening\n"
            record["step"] = step
            checkpoint(root, record)
            action = ("hardening" if record["hardening"] else "firewall") if step == "prepare" else step
            print(action, file=output, flush=True)
            if step == "upload":
                restore(Upload(stream, size), root, record)
            elif stream.readline(32) != b"ok\n":
                raise ValueError("Recovery paused. Rerun make server-restore with the same archive.")
        check_installed(root, record)
        if "dns" in record["directories"]:
            (root / ROOTS["dns"] / ".restore-config.yml").unlink(missing_ok=True)
        journal.unlink()
        sync(journal.parent)
        print("complete", file=output, flush=True)


def check_installed(root, record):
    for group, inode in record["directories"].items():
        dest = root / ROOTS[group]
        if dest.is_symlink() or not dest.is_dir() or dest.stat().st_ino != inode:
            raise ValueError("A restored directory was replaced. Inspect recovery state.")
    if key_digest(root / ROOTS["wireguard"]) != record["identity"]:
        raise ValueError("The restored WireGuard identity changed. Inspect recovery state.")


if __name__ == "__main__":
    os.umask(0o077)
    try:
        if sys.argv[1] == "backup":
            backup(sys.stdout.buffer)
        elif sys.argv[1] == "recover":
            recovery_session(sys.stdin.buffer, sys.stdout, sys.argv[2], int(sys.argv[3]))
        else:
            raise ValueError("Unknown state operation")
    except ValueError as error:
        sys.exit(str(error))
    except Exception as error:
        sys.exit(f"State transfer failed ({type(error).__name__}). Check target, locks, storage and pending operations.")
