"""User-facing progress and errors without a running engine or a live server."""

import io
import os
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import container_cli as cli


class ProgressTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.dict(os.environ, {}, clear=True))
        self.enterContext(patch.object(cli, "servers", return_value=[("vpn", "192.0.2.1", 22, {"ansible_user": "root"})]))
        self.enterContext(patch.object(sys.stdin, "isatty", return_value=False))
        self.output = self.enterContext(patch("sys.stdout", new_callable=io.StringIO))
        self.errors = self.enterContext(patch("sys.stderr", new_callable=io.StringIO))

    def test_terminal_progress_and_errors_respect_plain_mode_and_output_stream(self):
        self.enterContext(patch.object(self.errors, "isatty", return_value=True))
        for settings in ({}, {"NO_COLOR": "0"}, {"WG_PLAIN": "1"}, {"TERM": "dumb"}):
            with self.subTest(settings=settings), patch.dict(os.environ, {"TERM": "xterm", **settings}):
                self.errors.seek(0)
                self.errors.truncate()
                cli.progress("Waiting")
                with patch.object(cli, "main", side_effect=ValueError("Invalid input")):
                    self.assertEqual(cli.entrypoint("vpn-check", []), 1)
                if settings:
                    self.assertEqual(self.errors.getvalue(), "Waiting\nvpn-check: Invalid input\n")
                else:
                    self.assertEqual(self.errors.getvalue(),
                                     "\033[36mWaiting\033[0m\n\033[31mvpn-check: Invalid input\033[0m\n")
                cli.notice("Saved", "success")
        self.assertEqual(self.output.getvalue(), "Saved\n" * 4)

    def test_long_playbook_reports_elapsed_time_and_real_status(self):
        with patch.object(self.errors, "isatty", return_value=True), \
                patch.object(cli.subprocess, "Popen") as start, \
                patch.object(cli.time, "monotonic", side_effect=[100, 130, 162]):
            process = start.return_value.__enter__.return_value
            process.wait.side_effect = [subprocess.TimeoutExpired("ansible-playbook", 30)] * 2 + [4]
            self.assertEqual(cli.entrypoint("vpn-check", []), 4)
        self.assertEqual(self.output.getvalue(), "")
        messages = self.errors.getvalue()
        self.assertIn("vpn-check · 0m 30s elapsed", messages)
        self.assertIn("1m 02s elapsed", messages)
        self.assertIn("vpn-check failed (exit 4)", messages)
        self.assertIn("make check-ssh", messages)

    def test_no_new_progress_in_pipes_or_while_asking_for_confirmation(self):
        with patch.object(cli.subprocess, "run") as run:
            self.assertEqual(cli.entrypoint("vpn-check", []), 0)
            self.assertEqual(cli.entrypoint("check-auto-upgrades", []), 0)
            with patch.object(self.errors, "isatty", return_value=True):
                self.assertEqual(cli.entrypoint("server-hardening", []), 0)
            self.assertEqual(run.call_count, 4)
        self.assertEqual(self.output.getvalue() + self.errors.getvalue(), "")

    def test_failure_does_not_repeat_arguments_or_captured_data(self):
        error = subprocess.CalledProcessError(255, ["ssh", "private-argument"], output="private-output",
                                               stderr="private-error")
        with patch.object(cli, "main", side_effect=error):
            self.assertEqual(cli.entrypoint("check-ssh", []), 255)
        self.assertIn("SSH agent", self.errors.getvalue())
        self.assertNotIn("private-", self.errors.getvalue() + self.output.getvalue())

    def test_offline_dns_failure_does_not_direct_operators_to_a_live_server(self):
        error = subprocess.CalledProcessError(1, ["python", "tests/test_dnsfilter_integration.py"])
        with patch.object(cli, "main", side_effect=error):
            self.assertEqual(cli.entrypoint("dnsfilter-test", []), 1)
        self.assertIn("local DNS test", self.errors.getvalue())
        self.assertNotIn("make dnsfilter-logs", self.errors.getvalue())

    def test_failed_release_preview_points_to_the_check_instead_of_service_logs(self):
        error = subprocess.CalledProcessError(2, ["ansible-playbook"])
        with patch.object(cli, "main", side_effect=error):
            self.assertEqual(cli.entrypoint("dnsfilter-check-update", []), 2)
        self.assertIn("release check", self.errors.getvalue())
        self.assertNotIn("make dnsfilter-logs", self.errors.getvalue())

    def test_interruption_and_missing_input_have_distinct_errors(self):
        for error, status, message in [(KeyboardInterrupt(), 130, "Interrupted"),
                                       (subprocess.CalledProcessError(-15, ["ansible"]), 143, "signal 15"),
                                       (EOFError(), 1, "interactive terminal")]:
            with self.subTest(message=message), patch.object(cli, "main", side_effect=error):
                self.assertEqual(cli.entrypoint("vpn-server-setup", []), status)
                self.assertIn(message, self.errors.getvalue())

    def test_resolver_prompt_retries_but_invalid_environment_fails(self):
        with patch.object(sys.stdin, "isatty", return_value=True), \
                patch("builtins.input", side_effect=["invalid-input", "", "invalid-input", "9.9.9.9"]) as ask:
            self.assertIsNone(cli.ask_resolver())
            self.assertEqual(cli.ask_resolver(), "9.9.9.9")
            os.environ["DNS_SERVER"] = "invalid-input"
            with self.assertRaisesRegex(ValueError, "DNS_SERVER must be an IPv4 address"):
                cli.ask_resolver()
            self.assertEqual(ask.call_count, 4)
        self.assertNotIn("invalid-input", self.errors.getvalue())
