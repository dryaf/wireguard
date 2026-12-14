"""Read-only APT checks and OSV presentation against synthetic host inventories."""

import contextlib
import io
import json
import os
from pathlib import Path
import sys
import unittest
from types import SimpleNamespace as Record
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "scripts"), str(ROOT / "files")]
import security_advice as advice
import security_inventory as inventory
import security_scan as scanner


def finding(name, version, ids, level="high", fixed=()):
    return {"package": f"Ubuntu:26.04 {name} {version}", "ids": ids, "severity": level, "fixed": list(fixed)}


def host():
    return {"id": "host", "label": "Server packages", "ecosystem": "Ubuntu:26.04",
            "installed": 8, "packages": 4, "filtered_ids": 0,
            "kernel": {"running": "7.0-48-generic", "reboot_required": False,
                       "images": {"7.0-44-generic": [["linux", "44"]],
                                  "7.0-48-generic": [["linux-signed", "48"], ["linux", "48"]]}},
            "apt": {"index_time": "2026-12-14T00:00+00:00", "updates": [
                {"source": "library", "source_version": "1", "binary": "libtest", "installed": "1",
                 "candidate": "2", "security_version": "2", "held": False}]},
            "findings": [finding("linux", "44", ["A", "B"], "critical", ["48"]),
                         finding("linux", "44", ["C"], "critical"),
                         finding("linux", "48", ["C"], "high"),
                         finding("library", "1", ["X"], "medium"),
                         finding("other", "2", ["B", "A"], "low"),
                         finding("linux", "44", ["D"], "medium", ["48"])]}


def render(target, verbose=False):
    report = {"time": "now", "server": "test", "scanner": "OSV", "targets": [target], "errors": [], "status": 1}
    with contextlib.redirect_stdout(io.StringIO()) as text, patch.dict(os.environ, WG_VERBOSE=str(int(verbose))):
        scanner.display(report)
    return text.getvalue()


class AdviceTests(unittest.TestCase):
    def test_exact_id_sets_count_once_and_keep_highest_severity_and_raw_matches(self):
        target = host()
        raw = json.dumps(target)
        summary, rows = advice.summarize_target(target)
        self.assertEqual(summary["unique_groups"], 4)
        self.assertEqual(summary["counts"]["critical"], 2)
        self.assertEqual(summary["counts"]["medium"], 2)
        self.assertEqual(summary["with_listed_fix"], 2)
        self.assertEqual(summary["without_listed_fix"], 2)
        self.assertEqual(summary["inactive_kernel_only"], 1)
        self.assertEqual(summary["fix_matches_running_kernel"], 1)
        self.assertEqual(summary["groups_on_upgradable_sources"], 1)
        self.assertEqual(rows[0]["ids"], ["X"])
        self.assertEqual(rows[-1]["ids"], ["D"])
        self.assertEqual(next(row for row in rows if row["ids"] == ["C"])["package"], "Ubuntu:26.04 linux 48")
        self.assertEqual(raw, json.dumps(target))
        self.assertEqual(render(target, True).count("      C\n"), 2)
        self.assertEqual(raw, json.dumps(target))

    def test_inactive_kernel_is_separate_and_signed_modules_are_mapped(self):
        target = host()
        states = advice.kernel_states(target)
        self.assertEqual(states["Ubuntu:26.04 linux-signed 48"], "running")
        self.assertEqual(states["Ubuntu:26.04 linux 48"], "running")
        self.assertEqual(states["Ubuntu:26.04 linux 44"], "inactive")
        text = render(target)
        self.assertIn("Inactive kernels · 7.0-44-generic", text)
        self.assertIn("Running kernel · 7.0-48-generic", text)
        self.assertIn("libtest  1 → 2", text)
        self.assertIn("[running kernel]", text)
        self.assertNotIn("[inactive kernel]", text)
        self.assertIn("[inactive kernel]", render(target, True))
        target["kernel"]["images"]["7.0-44-generic"].append(["linux", "48"])
        self.assertEqual(advice.kernel_states(target)["Ubuntu:26.04 linux 48"], "running")

    def test_missing_kernel_or_apt_evidence_never_implies_no_updates(self):
        target = host()
        target["kernel"]["running"] = "custom"
        target["kernel"]["reboot_required"] = True
        target["apt"] = {"error": "indexes missing"}
        self.assertEqual(advice.kernel_states(target), {})
        text = render(target)
        self.assertIn("No installed image matches", text)
        self.assertIn("reboot was requested", text)
        self.assertIn("indexes missing", text)
        self.assertNotIn("Inactive kernels", text)
        del target["apt"], target["kernel"]
        self.assertIsNone(advice.summarize_target(target)[0]["groups_on_upgradable_sources"])
        self.assertIn("not recorded", render(target))
        self.assertNotIn("Cached APT security updates · 0", render(target))

    def test_held_or_different_source_version_is_not_prioritized(self):
        target = host()
        update = target["apt"]["updates"][0]
        update["held"] = True
        self.assertIn("[held]", render(target))
        self.assertEqual(advice.summarize_target(target)[0]["groups_on_upgradable_sources"], 0)
        update.update(held=False, source_version="3")
        self.assertEqual(advice.summarize_target(target)[0]["groups_on_upgradable_sources"], 0)

    def test_image_rollup_has_no_host_advice_or_data_from_other_targets(self):
        target = host()
        del target["apt"], target["kernel"]
        target["id"] = "a" * 64
        target["label"] = "test image"
        text = render(target)
        self.assertNotIn("APT", text)
        self.assertNotIn("Running kernel", text)
        self.assertIn("4 unique advisory groups", text)


class AptTests(unittest.TestCase):
    def test_origins_match_release_and_vendor(self):
        for origin, archive, expected in (("Ubuntu", "resolute-security", True),
                                          ("UbuntuESMApps", "resolute-apps-security", True),
                                          ("UbuntuESM", "resolute-infra-security", True),
                                          ("Ubuntu", "noble-security", False),
                                          ("Ubuntu", "resolute-updates", False),
                                          ("third-party", "resolute-security", False)):
            self.assertEqual(inventory.security_origin(Record(origin=origin, archive=archive),
                                                       "ubuntu", "resolute"), expected)
        debian = Record(origin="Debian", label="Debian-Security", codename="trixie-security")
        self.assertTrue(inventory.security_origin(debian, "debian", "trixie"))
        self.assertFalse(inventory.security_origin(debian, "debian", "bookworm"))

    def test_candidates_require_newer_trusted_versions_and_honor_policy(self):
        def version(n, file):
            return Record(ver_str=str(n), arch="amd64", file_list=[(Record(id=file), 0)])
        old, patch_version, newer = version(1, 0), version(2, 1), version(3, 2)
        pkg = Record(name="lib", current_ver=old, selected_state=2, get_fullname=lambda pretty: "lib",
                     version_list=[newer, patch_version, old])
        records = Record(lookup=lambda ref: ref[0].id == 2, source_pkg="source", source_ver="3-src")
        apt = Record(version_compare=lambda a, b: int(a) - int(b), SELSTATE_HOLD=2,
                     PackageRecords=lambda cache: records)

        def candidates(candidate, trusted, security):
            policy = Record(get_candidate_ver=lambda package: candidate)
            return inventory.security_candidates(Record(packages=[pkg]), policy, apt, trusted, security,
                                                 {("lib", "amd64", "1"): ("source", "1-src")})
        self.assertEqual(candidates(old, {1, 2}, {1}), [])
        self.assertEqual(candidates(newer, {1}, {1}), [])
        self.assertEqual(candidates(newer, {1, 2}, set()), [])
        result = candidates(newer, {1, 2}, {1})[0]
        self.assertEqual((result["source"], result["source_version"]), ("source", "1-src"))
        self.assertEqual((result["security_version"], result["candidate"]), ("2", "3"))
        self.assertTrue(result["held"])
        self.assertEqual((result["candidate_source"], result["candidate_source_version"]), ("source", "3-src"))

    def test_untrusted_or_missing_indexes_do_not_report_zero_updates(self):
        file = Record(id=1, origin="Ubuntu", archive="resolute-security")
        index = Record(is_trusted=False)
        sources = Record(read_main_list=lambda: True, find_index=lambda _: index)
        calls = []
        config = Record(set=lambda *args: calls.append(args), find_dir=lambda _: "/nonexistent")
        fake = Record(init_config=lambda: None, init_system=lambda: None, config=config, SourceList=lambda: sources,
                      Cache=lambda _: Record(file_list=[file], packages=[]), DepCache=lambda _: None)
        with patch.dict(sys.modules, {"apt_pkg": fake}):
            self.assertIn("error", inventory.apt_status("ubuntu", "resolute", {}))
            index.is_trusted = True
            self.assertEqual(inventory.apt_status("ubuntu", "resolute", {}), {"updates": [], "index_time": None})
        self.assertIn(("Dir::Cache::pkgcache", ""), calls)
        self.assertIn(("Dir::Cache::srcpkgcache", ""), calls)

    def test_missing_python_apt_is_explicit(self):
        with patch.dict(sys.modules, {"apt_pkg": None}):
            self.assertIn("error", inventory.apt_status("ubuntu", "resolute", {}))
