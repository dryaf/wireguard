"""OSV audit fixtures never need an SSH server, package manager or external network."""

import base64
import contextlib
from email.message import Message
import io
import json
import os
import pty
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "scripts"), str(ROOT / "files")]
import security_collect as collector
import security_inventory as inventory
import security_scan as scanner
import ubuntu_osv

IMAGE = "a" * 64
HOST = {"id": "host", "label": "Server packages", "sources": 1, "installed": 2, "ecosystem": "Debian:13"}
LOG = "Loaded Debian local db from /databases/osv-scalibr/Debian/all.zip\n"


def entry():
    package = {"ecosystem": "Debian:13", "name": "linux", "version": "1"}
    affected = [{"package": dict(package, ecosystem=f"Debian:{n}"),
                 "ranges": [{"type": "ECOSYSTEM", "events": [{"fixed": f"2-deb{n}"}]}]} for n in (12, 13)]
    return {"package": package, "groups": [{"ids": ["TEST"], "max_severity": "9.2"}],
            "vulnerabilities": [{"id": "TEST", "affected": affected}]}


class SecurityTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def test_only_installed_sources_and_versions_including_kernel(self):
        rows = ("installed\tlinux\t6.1\tlinux-image-6.1-amd64\tamd64\t6.1\n"
                "installed\tlinux\t6.1\tlinux-modules-6.1-amd64\tamd64\t6.1\n"
                "config-files\told\t1\told\tall\t1\n")
        with patch.object(inventory.platform, "freedesktop_os_release", return_value={"ID": "debian", "VERSION_ID": "13"}), \
                patch.object(inventory.platform, "release", return_value="6.1-amd64"), \
                patch.object(inventory, "apt_status", return_value={"updates": []}), \
                patch.object(subprocess, "check_output", return_value=rows) as query:
            target = collector.package_metadata(self.root, inventory.packages())
        self.assertIn("${source:Package}", query.call_args.args[0][-1])
        self.assertEqual({key: target[key] for key in HOST}, HOST)
        self.assertEqual(target["apt"], {"updates": []})
        self.assertEqual(scanner.kernel_states(target), {"Debian:13 linux 6.1": "running"})
        status = (self.root / "dpkg/status").read_text()
        self.assertEqual(status.count("Package: linux"), 1)
        self.assertNotIn("old", status)
        self.assertIn("VERSION_ID=13", (self.root / "os-release").read_text())

    def test_rootless_and_rootful_inventory_deduplicates_by_id_and_flags_unavailable_store(self):
        process = self.root / "123"
        process.mkdir()
        (process / "comm").write_text("conmon\n")
        (process / "status").write_text("Uid:\t1001\t1001\n")
        (process / "cmdline").write_bytes(b"conmon\0-c\0rootless\0")
        owners = inventory.monitors(self.root)
        self.assertEqual(owners, {0: set(), 1001: {"rootless"}})
        owners[1002] = {"missing"}
        def container(name):
            return json.dumps([{"Id": name, "ImageID": IMAGE, "Names": [name]}])
        with patch.object(inventory, "monitors", return_value=owners), \
                patch.object(inventory.pwd, "getpwuid", return_value=inventory.pwd.getpwuid(os.getuid())), \
                patch.object(subprocess, "check_output", side_effect=[container("root"), container("rootless"),
                                                                     OSError()]) as commands:
            found = inventory.inventory()
        self.assertEqual(found["images"], {IMAGE: {"uid": 0, "containers": ["0/root", "1001/rootless"]}})
        self.assertIn("1002", found["errors"][0])
        self.assertIn("runuser", commands.call_args_list[1].args[0])
        self.assertIn("status=running", commands.call_args_list[0].args[0])

    def test_collection_selects_exact_images_and_never_uses_container_names_as_commands(self):
        server = ("demo", "example.org", 22, {"ansible_user": "admin"})
        images = {IMAGE: {"uid": 1234, "containers": ["test;invalid"]}}
        def invoke(args, **kw):
            self.assertEqual(kw["input"], collector.HELPER.read_bytes())
            self.assertEqual(args[:3], ["ssh", "-T", "example.org"])
            self.assertNotIn("invalid", args[-1])
            if args[-1].endswith(" images"):
                return subprocess.CompletedProcess(args, 0, json.dumps({"images": images, "errors": []}))
            self.assertEqual(args[-1], "sudo -n -- /usr/bin/python3 -I - save 1234 " + IMAGE)
            kw["stdout"].write(b"fixture")
            return subprocess.CompletedProcess(args, 0)
        with patch.object(subprocess, "run", side_effect=invoke) as calls, \
                patch.object(shutil, "disk_usage", return_value=SimpleNamespace(free=2**30)):
            collector.collect("podman-osv-scan", server, lambda _: ["ssh"], self.root)
        self.assertEqual(calls.call_count, 2)
        self.assertEqual((self.root / (IMAGE + ".tar")).read_bytes(), b"fixture")
        self.assertEqual(json.loads((self.root / "inventory.json").read_text())["errors"], [])

    def test_fix_references_follow_the_release_and_ubuntu_lts(self):
        package = {"name": "sample", "ecosystem": "Ubuntu:26.04"}
        affected = [{"package": dict(package, ecosystem=eco),
                     "ranges": [{"type": "ECOSYSTEM", "events": [{"fixed": ver}]}]}
                    for eco, ver in (("Ubuntu:26.04:LTS", "2"), ("Ubuntu:24.04:LTS", "3"))]
        self.assertEqual(scanner.fixed_versions(package, {"test": {"affected": affected}}, ["test"]), ["2"])

    def test_clean_findings_and_no_containers_are_distinct(self):
        for label, item, expected in (("none", None, 0), ("clean", {"package": entry()["package"]}, 0),
                                      ("findings", entry(), 1)):
            directory = self.root / label
            directory.mkdir()
            targets = [] if item is None else [{"id": IMAGE, "label": "test"}]
            manifest = {"server": "test", "targets": targets, "images": len(targets), "errors": []}
            (self.root / "inventory.json").write_text(json.dumps(manifest))

            def respond(args, stdout, stderr, **kwargs):
                stdout.write(json.dumps({"results": [{"packages": [item]}]}).encode())
                stderr.write(LOG.encode())
                return subprocess.CompletedProcess(args, expected)

            with patch.object(subprocess, "check_output", return_value="osv-scanner 2.7.1"), \
                    patch.object(subprocess, "run", side_effect=respond) as run, \
                    contextlib.redirect_stdout(io.StringIO()) as output:
                self.assertEqual(scanner.run_scan(self.root, directory), expected)
            self.assertEqual(run.call_count, len(targets))
            self.assertEqual("No running Podman images" in output.getvalue(), not targets)

    def test_missing_database_no_packages_partial_coverage_and_scanner_errors_are_incomplete(self):
        data = {"results": [{"packages": [entry()]}]}
        for report, log, target, code in (({}, LOG, HOST, 0), ({"results": []}, LOG, HOST, 0),
                                         (data, LOG.replace("Debian", "GIT"), HOST, 0),
                                         (data, LOG, dict(HOST, sources=2), 1),
                                         (data, LOG, HOST, 128), (data, LOG + "could not load db", HOST, 1)):
            with self.assertRaises(ValueError):
                scanner.analyze(report, log, target, code)

    def test_ubuntu_cache_keeps_release_ranges_and_refreshes_when_database_changes(self):
        path = self.root / ubuntu_osv.ARCHIVE
        path.parent.mkdir(parents=True)
        def record(eco):
            return {"package": {"name": "sample", "ecosystem": eco},
                    "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "5"}]}]}
        def response():
            head = io.BytesIO()
            head.headers = Message()
            head.headers.add_header("X-Goog-Hash", "crc32c=abc")
            checksum = base64.b64encode(ubuntu_osv.checksum(path)).decode()
            head.headers.add_header("X-Goog-Hash", f"md5={checksum}")
            return head
        keep = [record("Ubuntu:26.04:LTS"), record("Ubuntu:26.04"), record("Ubuntu:Pro:26.04:LTS")]
        with ZipFile(path, "w") as archive:
            archive.writestr("a.json", json.dumps({"id": "test", "affected": keep + [record("Ubuntu:24.04:LTS")]}))
            archive.writestr("b.json", json.dumps({"id": "other", "affected": [record("Ubuntu:22.04")]}))
        original = path.read_bytes()
        with patch.object(ubuntu_osv, "urlopen", side_effect=[response(), response()]):
            dest = ubuntu_osv.database(self.root, "Ubuntu:26.04") / ubuntu_osv.ARCHIVE
            with patch.object(ubuntu_osv, "build_release_archive") as build:
                ubuntu_osv.database(self.root, "Ubuntu:26.04")
                build.assert_not_called()
        self.assertEqual(original, path.read_bytes())
        with ZipFile(dest) as cached:
            self.assertEqual(cached.namelist(), ["a.json"])
            self.assertEqual(json.loads(cached.read("a.json")), {"id": "test", "affected": keep})
        with ZipFile(path, "w") as archive:
            archive.writestr("update.json", json.dumps({"id": "update", "affected": keep}))
        head, body = response(), io.BytesIO(path.read_bytes())
        path.write_bytes(original)
        with patch.object(ubuntu_osv, "urlopen", side_effect=[head, body]):
            ubuntu_osv.database(self.root, "Ubuntu:26.04")
        with ZipFile(dest) as cached:
            self.assertEqual(cached.namelist(), ["update.json"])
        with patch.object(ubuntu_osv, "urlopen", return_value=response()):
            with self.assertRaisesRegex(ValueError, "No OSV records"):
                ubuntu_osv.database(self.root, "Ubuntu:24.04")

    def test_ubuntu_never_overwrites_full_database_on_bad_download(self):
        path = self.root / ubuntu_osv.ARCHIVE
        path.parent.mkdir(parents=True)
        path.write_bytes(b"old")
        head = io.BytesIO()
        head.headers = Message()
        head.headers.add_header("X-Goog-Hash", "md5=" + base64.b64encode(b"0" * 16).decode())
        with patch.object(ubuntu_osv, "urlopen", side_effect=[head, io.BytesIO(b"incomplete")]):
            with self.assertRaisesRegex(ValueError, "checksum mismatch"):
                ubuntu_osv.refresh(self.root)
        self.assertEqual(path.read_bytes(), b"old")

    def test_ubuntu_host_uses_only_prepared_database(self):
        def respond(args, stdout, stderr, env, **kwargs):
            self.assertIn("--offline", args)
            self.assertNotIn("--download-offline-databases", args)
            self.assertEqual(env["OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY"], str(self.root / "release"))
            package = dict(entry()["package"], ecosystem="Ubuntu:26.04")
            stdout.write(json.dumps({"results": [{"packages": [{"package": package}]}]}).encode())
            stderr.write(LOG.replace("Debian", "Ubuntu").encode())
            return subprocess.CompletedProcess(args, 0)
        target = dict(HOST, ecosystem="Ubuntu:26.04")
        with patch.dict(os.environ, OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=str(self.root)), \
                patch.object(ubuntu_osv, "database", return_value=self.root / "release"), \
                patch.object(subprocess, "run", side_effect=respond):
            scanner.scan(target, self.root, self.root)
            self.assertEqual(os.environ["OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY"], str(self.root))
        self.assertEqual(target["packages"], 1)

    def test_killed_scanner_explains_memory_only_with_evidence_and_continues(self):
        manifest = {"server": "test", "targets": [HOST, {"id": IMAGE, "label": "demo"}], "errors": []}
        (self.root / "inventory.json").write_text(json.dumps(manifest))

        def respond(args, stdout, stderr, **kwargs):
            if args[2] == "source":
                return subprocess.CompletedProcess(args, -9)
            stdout.write(json.dumps({"results": [{"packages": [{"package": entry()["package"]}]}]}).encode())
            stderr.write(LOG.encode())
            return subprocess.CompletedProcess(args, 0)

        for counters, reason in (((0, 1, 1), "Out of memory"), ((2, 2, 2), "SIGKILL"), ((None,) * 3, "SIGKILL")):
            directory = self.root / str(counters[0])
            directory.mkdir()
            with patch.object(scanner, "oom_kills", side_effect=counters), \
                    patch.object(subprocess, "check_output", return_value="osv-scanner 2.7.1"), \
                    patch.object(subprocess, "run", side_effect=respond), \
                    patch.dict(os.environ, WG_OSV_MEMORY_GIB="8"), \
                    contextlib.redirect_stdout(io.StringIO()) as output:
                self.assertEqual(scanner.run_scan(self.root, directory), 2)
            self.assertIn(reason, output.getvalue())
            self.assertIn("8 GiB", output.getvalue())
            self.assertIn("WG_OSV_MEMORY_GIB", (directory / "host.log").read_text())
            self.assertNotIn("database access", output.getvalue())
            report = json.loads((directory / "summary.json").read_text())
            self.assertEqual(report["targets"][0]["scanner_exit"], -9)
            self.assertEqual(report["targets"][1]["findings"], [])

    def test_server_and_images_match_offline_and_reports_remain_available_after_failure(self):
        def fake_scan(args, stdout, stderr, **kwargs):
            self.assertIn("--offline", args)
            self.assertIn("--download-offline-databases", args)
            if args[2] == "source":
                self.assertIn("--x-plugins=os/dpkg", args)
                self.assertIn("/var/lib/dpkg", args)
            else:
                self.assertIn(str(self.root / (IMAGE + ".tar")), args)
            stdout.write(json.dumps({"results": [{"packages": [entry()]}]}).encode())
            stderr.write(LOG.encode())
            return subprocess.CompletedProcess(args, 1 if args[2] == "source" else 128)
        manifest = {"server": "test", "targets": [HOST, {"id": IMAGE, "label": "demo\033[2J"}], "errors": []}
        (self.root / "inventory.json").write_text(json.dumps(manifest))
        directory = self.root / "run.test"
        directory.mkdir()
        with patch.object(subprocess, "check_output", return_value="osv-scanner 2.7.1"), \
                patch.object(subprocess, "run", side_effect=fake_scan) as scans, \
                contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(scanner.run_scan(self.root, directory), 2)
            self.assertEqual(scanner.history(self.root), 0)
        self.assertEqual(scans.call_count, 2)
        self.assertNotIn("\033[2J", output.getvalue())
        report = json.loads((directory / "summary.json").read_text())
        self.assertEqual(report["targets"][0]["findings"][0]["fixed"], ["2-deb13"])
        self.assertEqual(report["targets"][0]["counts"]["critical"], 1)
        self.assertEqual(report["targets"][0]["remediation"]["unique_groups"], 1)
        self.assertIn("incomplete", output.getvalue())

    def test_large_advisory_group_has_compact_preview_and_complete_verbose_output(self):
        ids = [f"UBUNTU-CVE-2026-{index:06d}" for index in range(854)] + ["USN-9766-1"]
        row = {"severity": "critical", "package": "Ubuntu:26.04 linux 1", "ids": ids, "fixed": ["2", "3"]}
        report = {"server": "vpn", "time": "now", "scanner": "OSV", "errors": [], "status": 1,
                  "targets": [dict(HOST, findings=[row], counts={"critical": 1}, packages=1, filtered_ids=0)]}
        original = json.dumps(report)
        with patch.dict(os.environ, WG_VERBOSE="0"), contextlib.redirect_stdout(io.StringIO()) as output:
            scanner.display(report)
        text = output.getvalue()
        self.assertIn("USN-9766-1 (+854 more)", text)
        self.assertIn("Vendor fix 2 (+1 more)", text)
        self.assertNotIn(ids[0], text)
        self.assertLess(max(map(len, text.splitlines())), 100)
        with patch.dict(os.environ, WG_VERBOSE="1"), contextlib.redirect_stdout(io.StringIO()) as output:
            scanner.display(report)
        lines = {line.strip() for line in output.getvalue().splitlines()}
        self.assertTrue(set(ids) <= lines)
        self.assertIn("Vendor fix 3", lines)
        self.assertEqual(json.dumps(report), original)
        self.assertLess(len(scanner.preview(["x" * 2000, "y"])), 70)
        self.assertNotIn("\033", scanner.preview(["id\033[2J"]))

    def test_history_distinguishes_prior_failures_by_server_and_scope(self):
        def save(number, server, command, error):
            directory = self.root / f"run.{number}"
            directory.mkdir()
            report = {"server": server, "command": command, "time": str(number), "scanner": "OSV",
                      "status": 2 if error else 0, "targets": [], "errors": [error] if error else []}
            (directory / "summary.json").write_text(json.dumps(report))

        save(1, "vpn", "server-security-scan", "superseded failure")
        save(2, "staging", "server-security-scan", "staging failure")
        save(3, "vpn", "podman-osv-scan", "image failure")
        save(4, "vpn", "server-security-scan", "")
        with patch.dict(os.environ, WG_VERBOSE="0"), contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(scanner.history(self.root), 0)
        text = output.getvalue()
        self.assertEqual(text.count("Latest ·"), 3)
        self.assertIn("Earlier · vpn · 1 · Server and Podman · incomplete", text)
        self.assertNotIn("superseded failure", text)
        self.assertIn("staging failure", text)
        self.assertIn("image failure", text)
        with patch.dict(os.environ, WG_VERBOSE="1"), contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(scanner.history(self.root), 0)
        self.assertIn("superseded failure", output.getvalue())
        self.assertIn("run.1/", output.getvalue())

    def test_history_and_scanner_have_no_access_to_ssh_or_inventory(self):
        (self.root / "scripts").mkdir()
        for name in ("container", "security_scan.sh", "terminal.sh"):
            shutil.copy2(ROOT / "scripts" / name, self.root / "scripts" / name)
        shutil.copy2(ROOT / "Makefile", self.root)
        agent = self.enterContext(socket.socket(socket.AF_UNIX))
        agent.bind(str(self.root / "agent"))
        for name in ("inventory.ini", "known_hosts"):
            (self.root / name).write_text("fixture")
        engine = self.root / "engine"
        engine.write_text(f"""#!{sys.executable}
from pathlib import Path
import json, sys
args = sys.argv[1:]
if args[0] == '--version':
    print('Podman')
elif args[0] == 'build':
    Path(args[args.index('--iidfile') + 1]).write_text('sha256:' + 'b' * 64)
elif args[0] == 'run':
    with Path('calls').open('a') as calls:
        print(json.dumps(args), file=calls)
    import os
    if 'FAKE_STATUS' in os.environ and '--memory=3g' in args:
        if 'WG_SCAN_INTERACTIVE=1' in args:
            os.environ['WG_SCAN_INTERACTIVE'] = '1'
        sys.path.insert(0, {str(ROOT / "scripts")!r})
        import security_scan
        security_scan.run_scan = lambda: int(os.environ['FAKE_STATUS'])
        sys.exit(security_scan.main(args[-1]))
""")
        engine.chmod(0o700)
        env = dict(PATH=os.environ["PATH"], CONTAINER_ENGINE=str(engine), WG_SSH_AUTH_SOCK=str(self.root / "agent"),
                   WG_KNOWN_HOSTS=str(self.root / "known_hosts"), WG_SERVER="demo")
        for operation in ("server-security-scan", "security-reports", "security-critical"):
            subprocess.run([self.root / "scripts/container", operation], env=env, check=True, capture_output=True)
        collect, scan, history, critical = (json.loads(row) for row in (self.root / "calls").read_text().splitlines())
        self.assertIn("--memory=3g", scan)
        self.assertIn("GOMEMLIMIT=2304MiB", scan)
        self.assertNotIn("--memory=3g", collect)
        self.assertIn("ssh-agent", str(collect))
        for args in (scan, history, critical):
            self.assertNotIn("ssh-agent", str(args))
            self.assertNotIn("inventory.ini", str(args))
            self.assertNotIn("known_hosts", str(args))
            self.assertEqual("WG_SERVER" in args, args is critical)
            self.assertIn("--read-only", args)
        self.assertIn("dst=/reports,readonly", str(critical))
        self.assertIn("--network=none", critical)
        self.assertIn("dst=/artifacts,readonly", str(scan))
        self.assertIn("dst=/reports,readonly", str(history))
        self.assertIn("--network=none", history)
        self.assertIn("dst=/history,readonly", str(collect))
        self.assertNotIn("dst=/history", str(scan))
        self.check_terminal_status(env)
        env["WG_OSV_MEMORY_GIB"] = "12"
        launcher = [self.root / "scripts/container", "server-osv-scan"]
        subprocess.run(launcher, env=env, check=True, capture_output=True)
        changed = json.loads((self.root / "calls").read_text().splitlines()[-1])
        self.assertIn("--memory=12g", changed)
        self.assertIn("GOMEMLIMIT=9216MiB", changed)
        for value in ("0", "03", "-1", "2g", "3+1", "", "100"):
            result = subprocess.run(launcher, env=dict(env, WG_OSV_MEMORY_GIB=value), capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(b"WG_OSV_MEMORY_GIB", result.stderr)

    def check_terminal_status(self, env):
        for command in ("server-security-scan", "server-osv-scan", "podman-osv-scan"):
            for launcher, status, expected in (("make", 1, 0), ("make", 2, 2), ("./scripts/container", 1, 1)):
                master, slave = pty.openpty()
                try:
                    result = subprocess.run([launcher, command], cwd=self.root, stdin=slave, stdout=slave,
                                            stderr=slave, env=dict(env, FAKE_STATUS=str(status)), timeout=20)
                    self.assertEqual(result.returncode, expected, (launcher, command, status))
                    if not expected:
                        self.assertNotIn(b"Error 1", os.read(master, 8192))
                finally:
                    os.close(slave)
                    os.close(master)
        for launcher, status, expected in (("make", 1, 2), ("./scripts/container", 1, 1),
                                            ("./scripts/container", 2, 2), ("make", 0, 0)):
            result = subprocess.run([launcher, command], cwd=self.root, capture_output=True,
                                    env=dict(env, FAKE_STATUS=str(status)))
            self.assertEqual(result.returncode, expected)
        subprocess.run(["make", command], cwd=self.root, capture_output=True, check=True,
                       env=dict(env, FAKE_STATUS="1", WG_MENU="1"))
