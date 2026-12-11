"""Only replace the project's current or original systemd unit."""

from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "files"), str(ROOT / "filter_plugins")]
from wireguard_rosenpass import OperationError, check_service, wait_ready


class UnitOwnershipTests(unittest.TestCase):
    def test_absent_vendor_transient_and_aliased_units(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "rosenpass.service"
            check_service(Mock(return_value=""), allow_missing=True, path=path)
            for results in (["rosenpass.service enabled enabled", ""], ["", "rosenpass.service loaded active running"]):
                with self.assertRaises(OperationError):
                    check_service(Mock(side_effect=results), allow_missing=True, path=path)
            path.symlink_to(path.with_name("some-other-unit"))
            with self.assertRaises(OperationError):
                check_service(Mock(), allow_missing=True, path=path)

    def test_local_unit_ownership_and_loaded_fragment(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "rosenpass.service"
            template = (ROOT / "templates/rosenpass.service.j2").read_bytes()
            legacy = b"".join(line for line in template.splitlines(keepends=True)[1:]
                              if not line.startswith(b"ExecStartPost="))
            for data in (template, legacy):
                path.write_bytes(data)
                check_service(Mock(return_value=str(path)), path=path)
                with self.assertRaises(OperationError):
                    check_service(Mock(return_value="/usr/lib/systemd/system/rosenpass.service"), path=path)
            path.write_bytes(b"[Service]\nExecStart=/bin/true\n")
            with self.assertRaises(OperationError):
                check_service(Mock(), allow_missing=True, path=path)

    @patch("wireguard_rosenpass.listeners", return_value=["0.0.0.0:9999", "[::]:9999"])
    def test_listener_must_belong_to_main_pid_in_each_family(self, _listeners):
        owned = 'users:(("rosenpass",pid=123,fd=5))'
        other = 'users:(("other",pid=1234,fd=5))'
        with self.assertRaises(OperationError):
            wait_ready(Mock(side_effect=[owned, other]), 9999, 123, timeout=0)
        with self.assertRaises(OperationError):
            wait_ready(Mock(return_value=owned), 9999, 0)
        run = Mock(return_value=owned)
        wait_ready(run, 9999, 123, timeout=0)
        self.assertEqual([call.args[0][1] for call in run.call_args_list], ["-4", "-6"])
