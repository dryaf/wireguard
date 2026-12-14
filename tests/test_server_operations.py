"""Offline recovery, provider credential handling and certificate activation."""

import io
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import yaml
import test_dnsfilter  # install the project module search paths
import controller_renewal as local
import dnsfilter_resolvers as resolvers
import dnsfilter_renew as renew

SERVER = ("vpn", "192.0.2.1", 22, {"ansible_user": "admin"})
DOMAIN = "admin.example.test"
CREDENTIALS = dict(email="ops@example.test", hostname=DOMAIN, username="user", password="fixture-only")


def certificate(path):
    cert, key = path / "admin.crt", path / "admin.key"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:secp384r1",
                    "-nodes", "-days", "5", "-subj", "/CN=" + DOMAIN, "-addext", "subjectAltName=DNS:" + DOMAIN,
                    "-keyout", str(key), "-out", str(cert)], check=True, capture_output=True)
    return cert, key


class TemporaryRoot(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.admin = self.root / "admin"
        self.admin.mkdir()
        self.storage = self.root / "renewal"
        self.storage.mkdir()
        self.lock = self.root / "lock"
        self.patches = patch.multiple(renew, STATE=self.storage, ADMIN=self.admin, BASE=self.root, LOCK=self.lock)
        self.patches.start()
        self.addCleanup(self.patches.stop)


class RenewalTests(TemporaryRoot):
    def setUp(self):
        super().setUp()
        self.addCleanup(os.umask, os.umask(0o077))
        self.controller = self.root / "controller"
        self.controller.mkdir(mode=0o700)
        self.enterContext(patch.object(local, "STATE", self.controller))
        self.config = yaml.safe_dump(dict(dashboard=dict(admin=dict(
            enabled=True, origin=f"https://{DOMAIN}:18443")))).encode()
        (self.root / "config.yml").write_bytes(self.config)
        self.info = json.dumps(dict(config=self.config.decode(), previous="a" * 64)).encode()
        self.path = self.controller / "inwx.json"
        self.settings = dict(CREDENTIALS, shared_secret="test-seed", server="vpn", endpoint="192.0.2.1:22")

    def test_issuance_and_retry_never_pass_provider_or_account_settings_to_ssh(self):
        folder = self.controller / "lego/certificates"
        folder.mkdir(parents=True)
        cert, key = certificate(folder)
        cert.rename(folder / (DOMAIN + ".crt"))
        key.rename(folder / (DOMAIN + ".key"))
        payloads = []

        def execute(argv, **kwargs):
            if argv[0] == "/usr/local/bin/lego":
                self.assertEqual(argv[1], "run")
                self.assertEqual(argv[argv.index("--dns") + 1], "inwx")
                self.assertEqual(kwargs["env"]["INWX_PASSWORD"], CREDENTIALS["password"])
                self.assertEqual(kwargs["env"]["INWX_SHARED_SECRET"], "test-seed")
                self.assertNotIn("SSH_AUTH_SOCK", kwargs["env"])
                self.assertNotIn(CREDENTIALS["password"], str(argv))
                self.assertEqual(kwargs["stderr"], subprocess.DEVNULL)
                return
            self.assertEqual(argv[:3], ["ssh", "-T", SERVER[1]])
            self.assertTrue(argv[-1].startswith("sudo -n -- /usr/bin/python3 -I -c "))
            for secret in (CREDENTIALS["email"], CREDENTIALS["password"], "test-seed"):
                self.assertNotIn(secret, str((argv, kwargs)))
            self.assertNotIn("INWX_PASSWORD", os.environ)
            if argv[-1].endswith("controller-info"):
                return subprocess.CompletedProcess(argv, 0, stdout=self.info)
            self.assertTrue(argv[-1].endswith("controller-deploy"))
            payloads.append(json.loads(kwargs["input"]))
            if len(payloads) == 1:
                raise subprocess.CalledProcessError(255, argv)
            return subprocess.CompletedProcess(argv, 0, stdout=b"installed")

        with patch("builtins.input", side_effect=["yes", CREDENTIALS["email"], CREDENTIALS["username"]]), \
                patch("getpass.getpass", side_effect=[CREDENTIALS["password"], "test-seed"]), \
                patch.object(subprocess, "run", side_effect=execute):
            with self.assertRaises(subprocess.CalledProcessError):
                local.renewal("dnsfilter-renewal-setup", SERVER, lambda _: ["ssh"])
            self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)
            self.assertEqual(json.loads(self.path.read_text()), self.settings)
            local.renewal("dnsfilter-renew", SERVER, lambda _: ["ssh"])
        self.assertEqual(payloads[0], payloads[1])
        self.assertEqual(set(payloads[0]), {"hostname", "config_hash", "previous", "chain", "key"})
        self.assertFalse((self.storage / "inwx.json").exists())

    def test_rejects_retargeting_unsafe_files_and_issuance_errors(self):
        self.path.write_text(json.dumps(self.settings))
        for server, domain in ((SERVER, "other.test"), (("vpn", "192.0.2.2", 22, {}), DOMAIN)):
            with self.assertRaisesRegex(ValueError, "changed"):
                local.load_settings(self.path, server, domain)
        self.path.chmod(0o644)
        with self.assertRaisesRegex(ValueError, "private"):
            local.load_settings(self.path, SERVER, DOMAIN)
        self.path.chmod(0o600)
        with patch.object(local, "gateway", return_value=self.info) as remote, \
                patch.object(subprocess, "run", side_effect=subprocess.TimeoutExpired("secret", 1)):
            with self.assertRaisesRegex(ValueError, "Local issuance failed"):
                local.renewal("dnsfilter-renew", SERVER, lambda _: ["ssh"])
            self.assertEqual(remote.call_count, 1)
        with patch.object(sys.stdin, "isatty", return_value=True), \
                patch("builtins.input", return_value="dnsfilter-renewal-disable/vpn"), \
                patch.object(subprocess, "run") as remote:
            local.renewal("dnsfilter-renewal-disable", SERVER, lambda _: ["ssh"])
            remote.assert_not_called()
        self.assertFalse(self.path.exists())

    def test_current_certificate_skips_upload_even_in_unattended_mode(self):
        self.path.write_text(json.dumps(self.settings))
        info = json.dumps(dict(config=self.config.decode(), previous=hashlib.sha256(b"same").hexdigest()))
        with patch.object(local, "gateway", return_value=info) as remote, \
                patch.object(local, "issue", return_value=("same", "local-key")), \
                patch("builtins.input", side_effect=AssertionError):
            local.renewal("dnsfilter-renew", SERVER, lambda _: ["ssh"])
        self.assertEqual(remote.call_count, 1)
        self.assertEqual(remote.call_args.args[-1], "controller-info")

    def test_gateway_checks_config_before_deploy_and_never_stores_provider_settings(self):
        certificate(self.admin)
        cert, key = certificate(self.controller)
        payload = dict(hostname=DOMAIN, previous=renew.certificate_hash(), config_hash=hashlib.sha256(self.config).hexdigest(),
                       chain=cert.read_text(), key=key.read_text())

        def apply(data):
            with patch.object(sys, "stdin", io.TextIOWrapper(io.BytesIO(json.dumps(data).encode()))):
                renew.main("controller-deploy")

        with patch.dict(os.environ, SSL_CERT_FILE=str(cert)), patch.object(os, "chown"), \
                patch.object(renew, "restart") as restart:
            for invalid in (dict(payload, username="unexpected"), dict(payload, config_hash="old")):
                with self.assertRaises(ValueError):
                    apply(invalid)
            restart.assert_not_called()
            apply(payload)
            with self.assertRaisesRegex(ValueError, "changed"):
                apply(payload)
            apply(dict(payload, previous=renew.certificate_hash()))
            restart.assert_called_once()
            self.assertEqual((self.admin / "admin.key").read_bytes(), key.read_bytes())
            self.assertEqual([p.name for p in self.storage.iterdir()], ["lock"])
            self.assertFalse(self.lock.exists())

    def test_real_certificate_validation_and_rollback_on_start_failure(self):
        old = [p.read_bytes() for p in certificate(self.admin)]
        cert, key = certificate(self.storage)
        with patch.dict(os.environ, SSL_CERT_FILE=str(cert)), patch.object(os, "chown"), \
                patch.object(renew, "restart", side_effect=[RuntimeError, None, None]) as restart:
            with self.assertRaises(subprocess.CalledProcessError):
                renew.validate("other.example.test", cert, key)
            with self.assertRaises(RuntimeError):
                renew.deploy(DOMAIN, cert, key)
            self.assertEqual([p.read_bytes() for p in (self.admin / cert.name, self.admin / key.name)], old)
            self.assertFalse((self.storage / "pending").exists())
            self.assertTrue(renew.deploy(DOMAIN, cert, key))
            self.assertEqual((self.admin / key.name).stat().st_mode & 0o777, 0o640)
            self.assertFalse(renew.deploy(DOMAIN, cert, key))
            self.assertEqual(restart.call_count, 3)

    def test_legacy_renewal_must_be_disabled_before_controller_setup(self):
        settings = self.storage / "inwx.json"
        settings.write_text(json.dumps(CREDENTIALS))
        with self.assertRaisesRegex(SystemExit, "Gateway renewal configured"):
            renew.main("controller-info")
        with patch.object(renew, "run") as run:
            renew.main("disable")
            self.assertFalse(settings.exists())
            run.assert_called_with("systemctl", "disable", "--now", renew.TIMER)


class ResolverTests(unittest.TestCase):
    def test_previous_revision_and_explicit_exceptions(self):
        row = dict(name=resolvers.SOURCE, enabled=True, previous=1, revision=2, entries=12,
                   profiles_only=False, format="wildcard")
        calls = []

        def call(*args):
            calls.append(args)
            if args[0] == "list":
                return [row]
            if args[0] == "rollback":
                row["revision"] = 1
            if args[0] == "rules":
                return [dict(domain="dns.google", scope="exact", action="allow")]

        resolvers.synchronize("refresh", call, lambda: None)
        self.assertIn(("refresh", resolvers.SOURCE), calls)
        self.assertIn(("deny", "cloudflare-dns.com", "exact"), calls)
        self.assertNotIn(("deny", "dns.google", "exact"), calls)
        self.assertEqual(resolvers.synchronize("rollback", call, lambda: None)["revision"], 1)
        row["previous"] = 0
        with self.assertRaises(ValueError):
            resolvers.synchronize("rollback", call, lambda: None)
