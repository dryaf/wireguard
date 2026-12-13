"""Offline recovery, provider credential handling and certificate activation."""

import io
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
import dnsfilter_admin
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
    def test_provider_settings_only_passed_on_verified_ssh_stdin(self):
        content = yaml.safe_dump(dict(dashboard=dict(admin=dict(enabled=True, origin=f"https://{DOMAIN}:18443"))))
        result = subprocess.CompletedProcess([], 0, stdout=content.encode())
        with patch("builtins.input", side_effect=["y", CREDENTIALS["email"], CREDENTIALS["username"]]), \
                patch("getpass.getpass", side_effect=[CREDENTIALS["password"], "test-seed"]), \
                patch.object(subprocess, "run", return_value=result) as run:
            dnsfilter_admin.renewal("dnsfilter-renewal-setup", SERVER, lambda server: ["ssh"], "inventory")
            self.assertEqual(run.call_count, 3)
            for call in run.call_args_list:
                self.assertNotIn(CREDENTIALS["password"], str(call.args))
                self.assertNotIn("test-seed", str(call.args))
            self.assertIn("-T", run.call_args.args[0])
            self.assertEqual(json.loads(run.call_args.kwargs["input"]), dict(CREDENTIALS, shared_secret="test-seed"))

    def test_issue_then_renew_uses_credentials_only_in_child_environment(self):
        with patch.object(renew, "run") as run:
            cert, key = renew.issue(CREDENTIALS)
            self.assertEqual(run.call_args.args[-1], "run")
            self.assertNotIn(CREDENTIALS["password"], run.call_args.args)
            self.assertEqual(run.call_args.kwargs["env"]["INWX_PASSWORD"], CREDENTIALS["password"])
            cert.parent.mkdir(parents=True)
            cert.touch()
            key.touch()
            renew.issue(CREDENTIALS)
            self.assertEqual(run.call_args.args[-3:], ("renew", "--days", "30"))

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

    def test_setup_stores_private_settings_only_after_success_and_disable_removes_them(self):
        (self.root / "config.yml").write_text(yaml.safe_dump({"dashboard": {"admin": {
            "enabled": True, "origin": f"https://{DOMAIN}:18443"}}}))
        previous = os.umask(0o077)
        self.addCleanup(os.umask, previous)
        settings = self.storage / "inwx.json"
        with patch.object(renew, "run") as run, patch.object(renew, "deploy") as deploy:
            deploy.side_effect = ValueError
            with patch.object(sys, "stdin", io.StringIO(json.dumps(CREDENTIALS))), self.assertRaises(ValueError):
                renew.main("setup")
            self.assertFalse(settings.exists())
            self.assertFalse(self.lock.exists())
            deploy.side_effect = None
            with patch.object(sys, "stdin", io.StringIO(json.dumps(CREDENTIALS))):
                renew.main("setup")
            self.assertEqual(settings.stat().st_mode & 0o777, 0o600)
            run.assert_called_with("systemctl", "enable", "--now", renew.TIMER)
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
