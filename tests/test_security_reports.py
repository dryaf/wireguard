"""Offline regression fixtures for vendor evidence and changes between scans."""

import contextlib
import io
import json
import os
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import security_advice as advice
import security_changes as changes
import security_scan as scanner
import ubuntu_vex as vex


def finding(*ids, version="1"):
    return {"package": f"Ubuntu:26.04 example {version}", "ids": list(ids), "fixed": [], "severity": "high"}


def target(*findings, ident="host", label="Server packages"):
    return {"id": ident, "label": label, "ecosystem": "Ubuntu:26.04", "installed": 1, "packages": 1,
            "filtered_ids": 0, "findings": list(findings)}


def report(*targets, server="vpn", command="server-security-scan"):
    return {"server": server, "command": command, "time": "now", "targets": list(targets), "scanner": "OSV",
            "errors": [], "status": int(any(t["findings"] for t in targets))}


class ReportTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def save(self, number, value):
        path = self.root / f"run.{number}"
        path.mkdir()
        (path / "summary.json").write_text(json.dumps(value))

    def test_scoped_previous_complete_scan_only_and_version_independent_pairs(self):
        self.save(1, report(target(finding("OLD"))))
        self.save(2, report(target(finding("A", "B"), finding("A", version="2"))))
        self.save(3, report(target(), server="other"))
        self.save(4, report(target(), command="server-osv-scan"))
        self.save(5, dict(report(target()), status=2, errors=["collection failed"]))
        self.save(6, {"status": 1})
        previous = changes.baseline(self.root, "vpn", "server-security-scan")
        current = report(target(finding("B", "C", version="3")))
        changes.compare(current, previous)
        self.assertEqual(current["comparison"]["run"], "run.2")
        delta = current["targets"][0]["changes"]
        self.assertEqual(delta["new"], [("Ubuntu:26.04 example", "C")])
        self.assertEqual(delta["resolved"], [("Ubuntu:26.04 example", "A")])
        self.save(7, current)
        with contextlib.redirect_stdout(io.StringIO()) as output:
            scanner.history(self.root)
        self.assertIn("1 new · 1 resolved", output.getvalue())
        self.assertIn("− Ubuntu:26.04 example · A", output.getvalue())

    def test_clean_target_can_resolve_but_missing_or_failed_target_cannot(self):
        self.save(1, report(target(finding("X")), target(finding("Y"), ident="old", label="1/app"),
                            target(finding("Z"), ident="gone", label="0/gone")))
        previous = changes.baseline(self.root, "vpn", "server-security-scan")
        current = report(target(), target(ident="updated", label="1/app"), target(ident="other", label="2/app"))
        changes.compare(current, previous)
        self.assertEqual(current["comparison"]["unmatched_previous"], ["0/gone"])
        self.assertEqual(current["targets"][1]["changes"]["previous_id"], "old")
        self.assertEqual(len(current["targets"][0]["changes"]["resolved"]), 1)
        self.assertNotIn("changes", current["targets"][2])
        incomplete = dict(report(target()), status=2, errors=["failed"])
        changes.compare(incomplete, previous)
        self.assertNotIn("comparison", incomplete)
        self.assertNotIn("changes", incomplete["targets"][0])
        first = report(target())
        changes.compare(first, None)
        self.assertIsNone(first["comparison"])

    def test_official_priority_and_vex_are_separate_from_osv_severity(self):
        package = {"ecosystem": "Ubuntu:26.04", "name": "example", "version": "1"}
        cve = "CVE-2026-1234"
        identifier = "UBUNTU-" + cve
        item = {"package": package, "groups": [{"ids": [identifier], "max_severity": "9.5"}],
                "vulnerabilities": [{"id": identifier, "severity": [
                    {"type": "Ubuntu", "score": "medium", "source": "SELF"},
                    {"type": "Ubuntu", "score": "critical", "source": "NVD"}]}]}
        host = dict(target(), sources=1)
        host.update(scanner.analyze({"results": [{"packages": [item]}]}, "Loaded Ubuntu local db from x", host, 1))
        current = report(host)
        row = host["findings"][0]
        self.assertEqual(row["severity"], "critical")
        self.assertEqual(row["ubuntu"]["priority"], "medium")
        with patch.object(vex, "database", side_effect=OSError):
            vex.enrich(current, self.root)
        self.assertIn("error", current["ubuntu_vex"])
        self.assertEqual(row["ubuntu"]["status"], "unknown")
        self.assertEqual(current["status"], 1)
        self.assertFalse(current["errors"])

        def statement(distro, arch, state):
            return {"vulnerability": {"name": cve}, "status": state,
                    "products": [{"@id": f"pkg:deb/ubuntu/example@1?arch={arch}&distro={distro}"}]}
        statements = [statement("resolute", "source", "affected"), statement("noble", "source", "fixed"),
                      statement("resolute", "amd64", "fixed")]
        archive = self.root / "example.tar.xz"
        with tarfile.open(archive, "w:xz") as handle:
            raw = json.dumps({"statements": statements}).encode()
            info = tarfile.TarInfo(f"vex/cve/2026/{cve}.json")
            info.size = len(raw)
            handle.addfile(info, io.BytesIO(raw))
        body = archive.read_bytes()

        def feed(request, timeout):
            self.assertEqual(getattr(request, "full_url", request), vex.URL)
            response = io.BytesIO(body)
            response.headers = {"ETag": "test", "Content-Length": str(len(body)), "Last-Modified": "now"}
            return response

        with patch.object(vex, "urlopen", side_effect=feed) as fetch:
            vex.enrich(current, self.root)
            vex.enrich(current, self.root)
            self.assertEqual(fetch.call_count, 3)
        self.assertEqual(row["ubuntu"]["status"], "needed")
        summary, _ = advice.summarize_target(host)
        self.assertEqual(summary["ubuntu"]["priorities"], {"medium": 1})
        with contextlib.redirect_stdout(io.StringIO()) as output:
            scanner.display(current)
        self.assertIn("medium priority · fix needed", output.getvalue())

    def test_vendor_states(self):
        for state, notes, expected in (("affected", "Fix pending publication", "pending"),
                                       ("affected", "Ubuntu Security Team decided to not fix it.", "ignored"),
                                       ("under_investigation", "Vulnerability assessment is pending.", "needs-triage"),
                                       ("under_investigation", "Remediation is deferred.", "deferred"),
                                       ("fixed", "", "released"), ("unrecognized", "", "unknown")):
            self.assertEqual(vex.status({"status": state, "status_notes": notes}), expected)

    def test_apt_requires_matching_candidate_source_and_fixed_version(self):
        row = dict(finding("A"), fixed=["2.10"])
        update = {"source": "example", "source_version": "1", "candidate_source": "example",
                  "candidate_source_version": "2.9", "held": False}
        host = dict(target(row), apt={"updates": [update]})
        for candidate, held, source, expected in (("2.9", False, "example", "no matching update"),
                                                  ("2.10", True, "example", "held"),
                                                  ("2.11", False, "other", "no matching update"),
                                                  ("2.11", False, "example", "update available")):
            update.update(candidate_source_version=candidate, held=held, candidate_source=source)
            advice.annotate_updates(host)
            self.assertEqual(row["apt_status"], expected)
            self.assertEqual(advice.summarize_target(host)[0]["apt_fixes"], {expected: 1})
        host["apt"] = {"error": "missing indexes"}
        advice.annotate_updates(host)
        self.assertEqual(row["apt_status"], "unavailable")

    def test_overview_counts_kernel_groups_changes_holds_and_shared_containers(self):
        def critical(version, identifier):
            return dict(finding(identifier, version=version), ubuntu={"priority": "critical", "status": "needed"})

        host = target(critical("1", "A"), critical("2", "A"), critical("1", "B"))
        host["kernel"] = {"running": "current", "reboot_required": True,
                          "images": {"current": [["example", "2"]], "old": [["example", "1"]]}}
        update = dict(source="example", source_version="1", held=False, installed="1", candidate="2", binary="lib")
        host["apt"] = {"updates": [update, dict(update, held=True)]}
        host["changes"] = {"new": [["pkg", "A"]], "resolved": []}
        image = target(finding("C"), ident="image", label="0/app, 1000/worker")
        image["changes"] = {"new": [], "resolved": [["pkg", "X"], ["pkg", "Y"]]}
        current = dict(report(host, image), images=1, comparison={"time": "before", "unmatched_previous": []})
        with contextlib.redirect_stdout(io.StringIO()) as output:
            scanner.display(current)
        overview = output.getvalue().split("  Compared with")[0]
        self.assertIn("Security overview", overview)
        for label, value in (("Security updates available", "1 · 1 held"), ("Critical groups (Ubuntu)", "2"),
                             ("Running kernel", "1"), ("Inactive kernels only", "1"), ("New findings", "1"),
                             ("Resolved findings", "2"), ("Affected containers", "2"), ("Reboot required", "Yes")):
            self.assertIn(f"{label} {value}", " ".join(overview.split()))
        self.assertIn("Monitor Ubuntu kernel security updates", overview)
        self.assertIn("Retain a working fallback kernel", overview)

    def test_incomplete_overview_avoids_false_zeroes(self):
        current = dict(report(target()), status=2, errors=["inventory failed"], images=0)
        with contextlib.redirect_stdout(io.StringIO()) as output:
            scanner.display(current)
        text = " ".join(output.getvalue().split())
        for label in ("Affected containers Incomplete", "Critical groups Incomplete", "Reboot required Unknown",
                      "Security updates available Unknown", "Security overview · incomplete"):
            self.assertIn(label, text)
        self.assertNotIn("Resolved findings 0", text)

    def test_critical_view_filters_scope_prioritizes_running_and_builds_safe_links(self):
        vendor = {"priority": "critical", "status": "needed"}
        old = dict(finding("UBUNTU-CVE-2025-1000"), ubuntu=vendor)
        self.save(1, report(target(old)))
        self.save(2, report(target(old), server="other"))
        inactive = dict(finding("USN-1111-1", "UBUNTU-CVE-2025-1234"), ubuntu=vendor, fixed=["2"])
        running = dict(finding("UBUNTU-CVE-2025-2222", version="2"), ubuntu=vendor)
        lower = dict(finding("UBUNTU-CVE-2025-3333"), severity="critical", ubuntu=dict(vendor, priority="medium"))
        host = target(inactive, running, lower)
        host["kernel"] = {"running": "current", "images": {"current": [["example", "2"]], "old": [["example", "1"]]}}
        fallback = dict(finding("CVE-2025-4444"), package="Debian:13 demo 1", severity="critical")
        self.save(3, report(host, target(fallback, ident="image", label="1000/app")))
        self.save(4, report(target(dict(finding("CVE-2025-42/\033[2J"), severity="critical")),
                            command="server-osv-scan"))

        def view(verbose):
            with patch.dict(os.environ, WG_SERVER="vpn", WG_VERBOSE=str(verbose)), \
                    contextlib.redirect_stdout(io.StringIO()) as output:
                self.assertEqual(scanner.history(self.root, critical_only=True), 0)
                return output.getvalue()

        output = view(0)
        self.assertIn("https://ubuntu.com/security/CVE-2025-2222", output)
        self.assertIn("https://ubuntu.com/security/notices/USN-1111-1", output)
        self.assertLess(output.index("[running kernel]"), output.index("[inactive kernel]"))
        self.assertIn("OSV critical", output)
        self.assertIn("CVE-2025-4444", output)
        self.assertNotIn("security/CVE-2025-4444", output)
        self.assertNotIn("security/CVE-2025-42", output)
        self.assertNotIn("\033", output)
        self.assertNotIn("CVE-2025-1234", output)
        verbose = view(1)
        self.assertIn("https://ubuntu.com/security/CVE-2025-1234", verbose)
        self.assertNotIn("CVE-2025-3333", verbose)
        self.assertNotIn("CVE-2025-1000", verbose)
