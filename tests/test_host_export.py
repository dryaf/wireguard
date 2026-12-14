"""Offline v3 handoff, including actual OpenSSH pins and Bash publication."""
import json
import os
from pathlib import Path
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from unittest.mock import patch
from deploy_export import render, selection, export as export_inventory


class ExportTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.pins = self.root / "pins"
        key = self.root / "fixture"
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key], check=True)
        self.pub = key.with_suffix(".pub").read_text()
        self.pins.write_text("[app.example]:2222 " + self.pub + "192.0.2.40 " + self.pub)
        subprocess.run(["ssh-keygen", "-H", "-f", self.pins], check=True, capture_output=True)
        self.hosts = [
            ("on", "app.example", 2222, dict(ansible_user="root", ansible_port=2222, server_profile="app",
                                              server_deploy_user="webdeploy", token="SECRET_SENTINEL")),
            ("001", "192.0.2.40", 22, dict(ansible_user="admin", server_profile="pi")),
            ("vpn", "vpn.example", 22, {})]

    def test_exact_v3_mapping_hashed_pins_and_yaml_sensitive_names(self):
        export = lambda names: render(self.hosts, selection(dict(DEPLOY_SERVERS=names)), self.pins, "/host/pins")
        document = export("on,001")
        self.assertEqual(document, export("001,on"))
        self.assertEqual(yaml.safe_load(document), {"version": 3, "servers": {
            "001": {"host": "192.0.2.40", "user": "deploy", "ssh_port": 22, "ssh_known_hosts": "/host/pins"},
            "on": {"host": "app.example", "user": "webdeploy", "ssh_port": 2222, "ssh_known_hosts": "/host/pins"}}})
        for secret in ("SECRET_SENTINEL", "server_profile", "ansible_", self.pub.split()[1]):
            self.assertNotIn(secret, document)
        for aliases in ("on,vpn", "on,bad", "on,on", "on,", "", "*", "servers"):
            with self.assertRaises(ValueError):
                export(aliases)
        for env in ({}, dict(WG_SERVER="a", DEPLOY_SERVERS="b")):
            with self.assertRaises(ValueError):
                selection(env)
        for name in ("_a", "a..b", "a" * 64):
            self.hosts.append((name, *self.hosts[1][1:]))
            with self.assertRaises(ValueError):
                export(name)
        self.hosts.append(("same", "APP.EXAMPLE.", *self.hosts[0][2:]))
        with self.assertRaisesRegex(ValueError, "on and same"):
            export("on,same")
        for path in ("relative", "/run/wireguard/known_hosts", "/path/../pins", "/tmp/$HOME"):
            with self.assertRaises(ValueError):
                render(self.hosts, ["on"], self.pins, path)
        self.pins.write_text("[app.example]:2222 ssh-rsa invalid\n")
        with self.assertRaisesRegex(ValueError, "pin"):
            export("on")

    def test_stale_menu_export(self):
        with patch.dict(os.environ, dict(WG_SERVER="on", WG_MENU_ENDPOINT="old.example:2222",
                                         SERVER_OPERATOR_PINS="/host/pins"), clear=True):
            with self.assertRaisesRegex(ValueError, "changed"):
                export_inventory(self.hosts, self.pins)

    def test_launcher_publication_private_and_no_partial_stdout(self):
        scripts = self.root / "scripts"
        scripts.mkdir()
        for name in ("container", "terminal.sh"):
            shutil.copy(ROOT / "scripts" / name, scripts)
        engine = self.root / "engine"
        engine.write_text(f"#!{sys.executable}\n" + """
import json, os, sys
from pathlib import Path
args = sys.argv[1:]
if args[0] == '--version':
    print('Docker fixture')
elif args[0] == 'build':
    Path(args[args.index('--iidfile')+1]).write_text('sha256:' + '0'*64)
    if os.getenv('REPLACE_KEY'):
        Path(os.environ['DEPLOY_PUBLIC_KEY']).write_text('changed')
    print('build chatter')
else:
    Path('args').write_text(json.dumps(args))
    for arg in args:
        if 'dst=/run/wireguard/deploy.pub' in arg:
            snapshot = Path(arg.split(',')[1].split('=',1)[1])
            assert snapshot != Path(os.environ['DEPLOY_PUBLIC_KEY'])
            assert snapshot.stat().st_mode & 0o777 == 0o400
            assert snapshot.read_text().split() == Path(os.environ['DEPLOY_PUBLIC_KEY']).read_text().split()[:2]
    print('version: 3')
    sys.exit(int(os.environ.get('STATUS', '0')))
""")
        engine.chmod(0o700)
        (self.root / "inventory.ini").write_text("SECRET_SENTINEL")
        env = dict(PATH=os.environ["PATH"], CONTAINER_ENGINE=str(engine), WG_KNOWN_HOSTS=str(self.pins),
                   WG_SERVER="on", WG_CONFIRM="SECRET_SENTINEL", DEPLOY_PUBLIC_KEY="private")
        def command(*args, **changes):
            return subprocess.run([scripts / "container", *args], env=dict(env, **changes),
                                  capture_output=True, text=True, timeout=15)
        result = command("deploy-export", "--stdout", STATUS="7")
        self.assertEqual((result.returncode, result.stdout), (7, ""))
        self.assertEqual(command("deploy-export", "--stdout").stdout, "version: 3\n")
        args = json.loads((self.root / "args").read_text())
        self.assertIn("--network=none", args)
        self.assertEqual(args.count("--mount"), 2)
        self.assertTrue(all(arg.endswith(",readonly") for arg in args if arg.startswith("type=bind")))
        for value in ("WG_CONFIRM", "SECRET_SENTINEL", "ssh-agent", "deploy.pub", "--tty"):
            self.assertNotIn(value, str(args))
        first = Path(command("deploy-export").stdout.strip())
        self.assertEqual(stat.S_IMODE(first.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(first.parent.stat().st_mode), 0o700)
        first.write_text("worker settings")
        self.assertNotEqual(first, Path(command("deploy-export").stdout.strip()))
        self.assertEqual(first.read_text(), "worker settings")
        (self.root / "exports").rename(self.root / "old")
        (self.root / "exports").symlink_to(self.root / "old")
        self.assertNotEqual(command("deploy-export").returncode, 0)
        sock = self.enterContext(socket.socket(socket.AF_UNIX))
        sock.bind(str(self.root / "agent"))
        env.update(WG_SSH_AUTH_SOCK=str(self.root / "agent"), DEPLOY_PUBLIC_KEY=str(self.root / "fixture.pub"))
        for op in ("host-plan", "host-apply", "host-check"):
            self.assertEqual(command(op).returncode, 0)
            args = json.loads((self.root / "args").read_text())
            self.assertEqual(args.count("--mount"), 4)
            self.assertEqual("WG_CONFIRM" in args, op == "host-apply")
            self.assertIn("dst=/run/wireguard/deploy.pub,readonly", str(args))
        invalid = self.root / "invalid.pub"
        for value in (self.pub + self.pub, self.pub.strip() + "\0", self.pub.strip() + "x" * 17000):
            invalid.write_text(value)
            self.assertNotEqual(command("host-plan", DEPLOY_PUBLIC_KEY=str(invalid)).returncode, 0)
        changed = command("host-plan", REPLACE_KEY="1")
        self.assertNotEqual(changed.returncode, 0)
        self.assertIn("changed during image", changed.stderr)
        self.assertNotEqual(command("host-plan", DEPLOY_PUBLIC_KEY=str(self.root / "fixture")).returncode, 0)
