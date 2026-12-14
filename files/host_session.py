"""Executed over a fresh, pinned SSH connection as the deployment account."""
import json
import os
from pathlib import Path
import pwd
import re
import shutil
import subprocess
import tempfile
import tomllib


def require(ok, message):
    if not ok:
        raise ValueError(message)


def run(*args, env=None):
    try:
        proc = subprocess.run(args, timeout=15, capture_output=True, text=True, env=env)
    except (OSError, subprocess.SubprocessError):
        raise ValueError(f"{args[0]} unavailable or timed out") from None
    require(proc.returncode == 0, f"{args[0]} {args[1]} failed")
    return proc.stdout.strip()


def version(text):
    match = re.search(r"\b(\d+)\.(\d+)(?:\.(\d+))?", text)
    require(match, "cannot determine runtime version")
    return tuple(int(i or 0) for i in match.groups())


def quadlet():
    generator = next((p for p in ("/usr/lib/systemd/system-generators/podman-system-generator",
                                  "/usr/libexec/podman/quadlet") if os.access(p, os.X_OK)), None)
    require(generator, "install the executable Quadlet generator")
    with tempfile.TemporaryDirectory() as temp:
        path = Path(temp)
        target = path / "out"
        target.mkdir()
        (path / "server-probe.container").write_text("[Container]\nImage=localhost/server-probe:never\nPull=never\n")
        run(generator, "--user", str(target), env=dict(os.environ, QUADLET_UNIT_DIRS=temp))
        unit = target / "server-probe.service"
        require(unit.is_file() and "localhost/server-probe:never" in unit.read_text(), "Quadlet output missing")


def check_map(text, current, expected):
    rows = [tuple(map(int, line.split())) for line in text.splitlines()]
    require(rows and rows[0] == (0, current, 1) and sum(r[2] for r in rows) >= 65537,
            "insufficient rootless mapping")
    for _, start, size in rows[1:]:
        require(any(a <= start and start + size <= a + length for a, length in expected),
                "stale Podman namespace. Review active workloads and mappings")


def identity(spec):
    uid = os.getuid()
    account = pwd.getpwuid(uid)
    home = Path("/home") / spec["user"]
    require(uid == spec["uid"] and uid > 0 and account.pw_name == spec["user"]
            and account.pw_dir == str(home) == os.getenv("HOME") and home.stat().st_uid == uid,
            "unexpected user, UID or home")
    runtime = Path("/run/user") / str(uid)
    require(os.getenv("XDG_RUNTIME_DIR") == str(runtime) and runtime.stat().st_uid == uid,
            "check PAM and XDG_RUNTIME_DIR")
    run("systemctl", "--user", "show-environment")  # never print login environment
    require(run("loginctl", "show-user", str(uid), "-p", "Linger", "--value") == "yes", "enable lingering")
    service = f"user@{uid}.service"
    require(run("systemctl", "show", service, "-p", "Delegate", "--value") == "yes", "require cgroup delegation")
    return home


def graph_root(home):
    # Resolve the rootless store without invoking Podman on an uninitialized
    # account. System graphroot is for rootful storage.
    require(not any(os.getenv(k) for k in ("CONTAINER_HOST", "CONTAINER_CONNECTION")),
            "disable remote Podman connections for this account")
    data = Path(os.getenv("XDG_DATA_HOME") or home / ".local/share")
    config = Path(os.getenv("XDG_CONFIG_HOME") or home / ".config")
    require(data.is_absolute() and config.is_absolute(), "use absolute XDG paths")
    explicit = os.getenv("CONTAINERS_STORAGE_CONF")
    local = Path(explicit) if explicit else config / "containers/storage.conf"
    require(local.is_absolute(), "use an absolute storage configuration path")
    path = data / "containers/storage"
    for file in (local, Path("/etc/containers/storage.conf"), Path("/usr/share/containers/storage.conf")):
        if not file.exists() and not (file == local and explicit):
            continue
        with file.open("rb") as stream:
            storage = tomllib.load(stream).get("storage", {})
        value = storage.get("rootless_storage_path") or (file == local and storage.get("graphroot"))
        if value:
            require(isinstance(value, str), "review storage configuration")
            path = Path(os.path.expandvars(value))
        break
    require(path.is_absolute() and "$" not in str(path), "cannot determine rootless storage path")
    return path.resolve()


def initialized(store):
    return any((store / f).is_file() for f in ("db.sql", "libpod/bolt_state.db", "libpod/db.sql"))


def runtime(spec, home):
    missing = [tool for tool in spec["tools"] if not shutil.which(tool)]
    require(not missing, "missing login tools " + ", ".join(missing))
    require(Path("/etc/ssl/certs/ca-certificates.crt").is_file(), "missing CA bundle")
    run("unshare", "--user", "--map-current-user", "true")
    run("busctl", "--user", "--no-pager", "list")
    run("pasta", "--version")
    run("slirp4netns", "--version")
    quadlet()
    store = graph_root(home)
    if not spec["initialize"]:
        require(initialized(store), "Podman store unverified. Review storage and run host-apply")
    info = json.loads(run("podman", "--remote=false", "info", "--format", "json"))
    require(info["host"]["security"]["rootless"] is True and info["host"]["cgroupVersion"] == "v2",
            "require local rootless Podman with cgroup v2")
    graph = Path(info["store"]["graphRoot"])
    require(graph.resolve() == store and initialized(store), "review effective Podman storage configuration")
    require(graph.is_dir() and os.access(graph, os.W_OK) and info["host"]["networkBackend"] == "netavark",
            "review rootless storage and networking")
    for kind, current in (("uid", os.getuid()), ("gid", os.getgid())):
        check_map(run("podman", "--remote=false", "unshare", "cat", "/proc/self/" + kind + "_map"),
                  current, spec["ranges"][kind])
    return "rootless Podman, user manager, namespace and Quadlet"


def application():
    podman = version(run("podman", "--version"))
    systemd = int(run("systemctl", "--version").split()[1])
    require(podman >= (5, 4, 2) and systemd >= 257, "require Podman >= 5.4.2 and systemd >= 257")
    for tool in ("rsync", "curl", "jq", "flock", "timeout"):
        run(tool, "--version")
    with tempfile.TemporaryDirectory() as temp:
        run("sync", "-f", temp)
    threshold = int(Path("/proc/sys/net/ipv4/ip_unprivileged_port_start").read_text())
    # Match Deploy's image resource checks. The user manager can see more
    # controllers than the rootless engine actually exposes to containers.
    controllers = json.loads(run("podman", "--remote=false", "info", "--format", "{{json .Host.CgroupControllers}}"))
    require(isinstance(controllers, list) and all(isinstance(item, str) for item in controllers),
            "cannot verify Podman cgroup controllers")
    return ", ".join([f"{k}={'available' if k in controllers else 'unavailable'}" for k in ("cpu", "memory")] +
                     [f"{port}={'requires admin policy' if port < threshold else 'unprivileged'}" for port in (80, 443)])


def source():
    require(run("sqlite3", "-init", "/dev/null", "-batch", "-nofollow", ":memory:", "SELECT 1;") == "1",
            "require SQLite -nofollow")
    run("prlimit", "--nofile=64", "true")
    return "SQLite -nofollow and prlimit"


def monitor():
    run("ssh", "-V")
    run("bwrap", "--unshare-all", "--die-with-parent", "--new-session", "--ro-bind", "/usr", "/usr",
        "--symlink", "usr/lib", "/lib", "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
        "--", "/usr/bin/true")
    return "SSH, user bus and bubblewrap"


def storage(spec, home):
    path = Path(spec["mount"]) if spec["storage"] == "mount" else home
    require(path.is_dir() and path.resolve() == path, "missing or symlinked storage path")
    fs = json.loads(run("findmnt", "-J", "-T", str(path), "-o", "SOURCE,TARGET,FSTYPE,OPTIONS"))["filesystems"][0]
    stat = os.statvfs(path)
    free = stat.f_bavail * stat.f_frsize
    writable = os.access(path, os.W_OK | os.X_OK) and "rw" in fs["options"].split(",")
    summary = (f"{fs['source']} on {fs['target']} {fs['fstype']} writable={writable} "
               f"free bytes={free} inodes={stat.f_favail}")
    if spec["storage"] == "mount":
        require(fs["target"] == str(path) and os.path.ismount(path), "missing external mount. " + summary)
    require(fs["fstype"] == "ext4" and fs["source"].startswith("/dev/") and writable and free > 0 and stat.f_favail > 0,
            "require writable local ext4 with space. " + summary)
    return summary


def probe(spec):
    report = {}
    try:
        home = identity(spec)
        report["runtime"] = "passed — " + runtime(spec, home)
    except (KeyError, ValueError, OSError, IndexError, TypeError) as error:
        return {"runtime": "failed — " + str(error)}
    checks = {"application deployment": application, "backup source": source,
              "monitoring prerequisites": monitor, "backup storage": lambda: storage(spec, home)}
    for label in spec["capabilities"][1:]:
        try:
            requirements = spec["checks"].get(label, {})
            missing = sorted(set(requirements.get("packages", [])).intersection(spec.get("missing", [])) |
                             {tool for tool in requirements.get("tools", []) if not shutil.which(tool)})
            require(not missing, "missing prerequisites " + ", ".join(missing))
            report[label] = "passed — " + checks[label]()
        except (KeyError, ValueError, OSError, IndexError, TypeError) as error:
            report[label] = "failed — " + str(error)
    return report


if __name__ == "__main__":
    print(json.dumps(probe(json.loads(INPUT))))
