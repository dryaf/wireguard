"""Offline advisory matching for the selected server and its running images."""

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
from zipfile import BadZipFile

import ubuntu_osv
import ubuntu_vex
from cli_output import notice, progress
from osv_report import advisory_groups, safe, summarize
from security_advice import LEVELS, annotate_updates, kernel_states, show_counts, show_host, summarize_target
from security_changes import baseline, compare, show_changes
from security_overview import critical_groups, show_critical, show_overview

ARTIFACTS = Path("/artifacts")
REPORTS = Path("/reports")


def severity(group):
    score = group.get("max_severity")
    if not score:
        return "unrated"
    if str(score).lower() in LEVELS:
        return score.lower()
    try:
        value = float(score)
    except ValueError:
        return "unrated"
    for level, minimum in zip(LEVELS, (9, 7, 4, 0)):
        if value >= minimum:
            return level
    return "unrated"


def fixed_versions(package, advisories, ids):
    """Report vendor fix references only for this exact ecosystem and package."""
    versions = set()
    for identifier in ids:
        for affected in advisories.get(identifier, {}).get("affected", []):
            reference = affected.get("package", {})
            ecosystem = reference.get("ecosystem", "")
            # OSV normalizes the Ubuntu LTS suffix in extracted package names.
            if ecosystem.startswith("Ubuntu:"):
                ecosystem = ecosystem.removesuffix(":LTS")
            if ecosystem != package["ecosystem"] or reference.get("name") != package["name"]:
                continue
            for interval in affected.get("ranges", []):
                if interval["type"] in ("SEMVER", "ECOSYSTEM"):
                    versions.update(event["fixed"] for event in interval["events"] if event.get("fixed"))
    return sorted(versions)


def analyze(data, log, target, code):
    packages, active, filtered, _ = summarize(data)
    if code not in (0, 1) or not packages or (code == 1 and not active):
        raise ValueError("Incomplete OSV output")
    ecosystems = {eco.split(":")[0] for eco, _, _ in packages}
    loaded = set(re.findall(r"^Loaded (\S+) local db from ", log, re.M))
    if not ecosystems <= loaded or re.search(r"could not load db|failed to (?:extract|scan)|^error", log, re.I | re.M):
        raise ValueError("Missing database or incomplete extraction")
    if target["id"] == "host":
        if len(packages) != target["sources"] or {eco for eco, _, _ in packages} != {target["ecosystem"]}:
            raise ValueError("Incomplete host package coverage")
    counts = dict.fromkeys(LEVELS, 0)
    findings = []
    seen = set()
    for source in data["results"]:
        for item in source["packages"]:
            package = item["package"]
            advisories = {entry["id"]: entry for entry in item.get("vulnerabilities", [])}
            for group, ids, excluded in advisory_groups(item):
                key = (package["ecosystem"], package["name"], package["version"], tuple(sorted(ids)))
                if excluded or key in seen:
                    continue
                seen.add(key)
                level = severity(group)
                counts[level] += 1
                row = {"severity": level, "package": " ".join(key[:3]), "ids": sorted(ids),
                       "fixed": fixed_versions(package, advisories, ids)}
                if package["ecosystem"].startswith("Ubuntu:"):
                    row["ubuntu"] = ubuntu_vex.vendor_info(advisories, ids, row["fixed"])
                findings.append(row)
    findings.sort(key=lambda row: (LEVELS.index(row["severity"]), not row["fixed"], row["package"]))
    return {"packages": len(packages), "counts": counts, "findings": findings, "filtered_ids": len(filtered)}


def oom_kills():
    """Read the scanner container's cgroup v2 counter when available."""
    try:
        events = Path("/sys/fs/cgroup/memory.events").read_text()
        return int(dict(line.split() for line in events.splitlines())["oom_kill"])
    except (OSError, KeyError, ValueError):
        return None


def scan(target, artifacts, reports):
    ident = target["id"]
    if not re.fullmatch(r"host|[a-f0-9]{64}", ident):
        raise ValueError("Unexpected target")
    raw = reports / f"{ident}.json"
    log = reports / f"{ident}.log"
    mode = (["source", "--x-no-default-plugins", "--x-plugins=os/dpkg", "--recursive", "/var/lib/dpkg"]
            if ident == "host" else ["image", "--archive", str(artifacts / f"{ident}.tar")])
    env = os.environ.copy()
    refresh = ["--download-offline-databases"]
    if ident == "host" and target["ecosystem"].startswith("Ubuntu:"):
        # Never allow OSV to overwrite the release cache with the full Ubuntu database.
        try:
            root = Path(env["OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY"])
            env["OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY"] = str(ubuntu_osv.database(root, target["ecosystem"]))
        except (OSError, ValueError, KeyError, TypeError, BadZipFile) as error:
            log.write_text(f"Ubuntu database preparation failed: {safe(error)}\n")
            raise
        refresh = []
    before = oom_kills()
    with raw.open("xb") as output, log.open("xb") as errors:
        process = subprocess.run(["osv-scanner", "scan", *mode,
                                  "--offline", *refresh, "--format=json", "--all-packages"],
                                 stdout=output, stderr=errors, env=env, timeout=1800)
    target["scanner_exit"] = process.returncode
    if process.returncode == -signal.SIGKILL:
        after = oom_kills()
        reason = "Out of memory" if before is not None and after is not None and after > before else "Killed by SIGKILL"
        budget = os.getenv("WG_OSV_MEMORY_GIB", "unknown")
        message = (f"{reason} while scanning {target['label']} on the controller. "
                   f"Check available RAM and the {budget} GiB limit (WG_OSV_MEMORY_GIB).")
        with log.open("a") as output:
            print(safe(message), file=output)
        raise ChildProcessError(message)
    target.update(analyze(json.loads(raw.read_bytes()), log.read_text(errors="replace"), target, process.returncode))


def preview(values, *, advisory=False):
    """Show one representative reference even when OSV groups hundreds of IDs."""
    first = values[0]
    if advisory:
        first = next((value for value in values if value.startswith(("USN-", "DSA-", "DLA-"))), first)
    text = safe(first)
    if len(text) > 46:
        text = text[:43] + "..."
    if len(values) > 1:
        text += f" (+{len(values) - 1:,} more)"
    return text


def show_finding(row, verbose, states):
    state = states.get(row["package"])
    context = f" [{state} kernel]" if state else ""
    print(f"    {safe(row['severity'])}  {safe(row['package'])}{context}")
    if "ubuntu" in row:
        vendor = row["ubuntu"]
        status = ubuntu_vex.STATES.get(vendor["status"], "unknown")
        print(f"      Ubuntu · {safe(vendor['priority'])} priority · {status}")
    if "apt_status" in row:
        print(f"      APT · {safe(row['apt_status'])}")
    if verbose:
        vendor = row.get("ubuntu", {})
        for identifier in row["ids"]:
            priority = vendor.get("priorities", {}).get(identifier)
            state = vendor.get("cves", {}).get(identifier.removeprefix("UBUNTU-"))
            fields = [safe(identifier)]
            if priority:
                fields.append(f"Ubuntu {safe(priority)}")
            if state:
                fields.append(ubuntu_vex.STATES.get(state, "unknown"))
            print("      " + " · ".join(fields))
        for version in row["fixed"]:
            print(f"      Vendor fix {safe(version)}")
    else:
        print(f"      {preview(row['ids'], advisory=True)}")
        if row["fixed"]:
            print(f"      Vendor fix {preview(row['fixed'])}")


def display(report, *, saved=False, critical_only=False):
    verbose = os.getenv("WG_VERBOSE") == "1"
    notice(f"{safe(report['server'])} · {safe(report['time'])} · {safe(report['scanner'])}")
    groups = {t["id"]: critical_groups(t) for t in report["targets"] if "findings" in t}
    if critical_only:
        print("  Critical groups use Ubuntu priority where known and OSV severity otherwise.")
    else:
        show_overview(report, groups)
    comparison = report.get("comparison")
    if comparison and not critical_only:
        print(f"  Compared with {safe(comparison['time'])} · resolved means no longer reported")
        if comparison["unmatched_previous"]:
            notice(f"  {len(comparison['unmatched_previous'])} prior targets excluded from comparison.", "warning")
    elif "comparison" in report and not critical_only:
        print("  No previous complete scan for this server and scope.")
    if "ubuntu_vex" in report:
        vex = report["ubuntu_vex"]
        if "error" in vex:
            notice(f"  {safe(vex['error'])}", "warning")
        else:
            print(f"  Ubuntu VEX · {safe(vex['modified'])}")
    for error in report["errors"]:
        notice(f"  [INCOMPLETE] {safe(error)}", "error")
    if report.get("images") == 0 and not report["errors"]:
        notice("  No running Podman images found.")
    elif report.get("images"):
        print(f"  Running Podman images · {report['images']} distinct")
    for target in report["targets"]:
        if critical_only:
            if "findings" in target:
                show_critical(target, groups[target["id"]], verbose)
            continue
        host = target["id"] == "host"
        label = safe(target["label"])
        if host:
            label += f" ({target['installed']} installed)"
        else:
            label += f" ({safe(target['id'][:12])})"
        if "findings" not in target:
            if host:
                show_host(target, verbose)
            continue
        findings = target["findings"]
        detail = f"{label} · {target['packages']:,} package versions"
        if findings:
            notice(f"  {detail}", "warning")
        else:
            notice(f"  {detail} · no active findings", "success")
        if comparison:
            show_changes(target, verbose)
        if host:
            show_host(target, verbose)
        if findings:
            summary, representatives = summarize_target(target)
            show_counts(summary, len(findings))
            if saved and target.get("ecosystem", "").startswith("Ubuntu:") and "ubuntu" not in summary:
                print("    Ubuntu priority and status were not recorded. Run a fresh scan to collect them.")
            states = kernel_states(target)
            shown = findings if verbose else representatives[:3]
            for row in shown:
                show_finding(row, verbose, states)
            if not verbose and len(representatives) > len(shown):
                print(f"    {len(representatives) - len(shown):,} more groups in summary.json")
        if target["filtered_ids"]:
            print(f"    Filtered advisory IDs {target['filtered_ids']:,}")
    if not saved:
        if report["errors"]:
            notice("Scan incomplete. Review the saved logs and retry.", "error")
        elif report["status"] == 1:
            notice("Scan complete with findings. Review vendor updates.", "warning")
        elif report["targets"]:
            notice("OSV scan completed with no active findings.", "success")


def run_scan(artifacts=ARTIFACTS, reports=REPORTS):
    report = json.loads((artifacts / "inventory.json").read_bytes())
    report["time"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
    if not report["targets"] and report.get("images") != 0 and not report["errors"]:
        raise ValueError("Missing targets")
    report["scanner"] = subprocess.check_output(["osv-scanner", "--version"], text=True).splitlines()[0]
    progress("Checking local OSV databases. The first download can take several minutes.")
    for target in report["targets"]:
        progress(f"Scanning {safe(target['label'])}…")
        try:
            scan(target, artifacts, reports)
        except ChildProcessError as error:
            report["errors"].append(str(error))
        except subprocess.TimeoutExpired:
            report["errors"].append(f"Timed out scanning {target['label']} after 30 minutes.")
        except (ValueError, KeyError, TypeError, OSError, subprocess.SubprocessError):
            report["errors"].append(f"Cannot verify {target['label']}. Check {target['id']}.log and database access.")
    report["status"] = 2 if report["errors"] else int(any(t["findings"] for t in report["targets"]))
    root = os.getenv("OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY")
    ubuntu_vex.enrich(report, Path(root) if root else None)
    for target in report["targets"]:
        if "findings" in target:
            annotate_updates(target)
            target["remediation"], _ = summarize_target(target)
    previous = artifacts / "previous.json"
    compare(report, json.loads(previous.read_bytes()) if previous.is_file() else None)
    (reports / "summary.json").write_text(json.dumps(report, indent=2) + "\n")
    display(report)
    return report["status"]


def history(reports=REPORTS, *, critical_only=False):
    runs = sorted(reports.glob("run.*"), reverse=True)
    if not runs:
        notice("No saved reports yet. Run make server-security-scan.")
    status = 0
    selected = os.getenv("WG_SERVER") if critical_only else None
    seen = set()
    verbose = os.getenv("WG_VERBOSE") == "1"
    for directory in runs:
        path = f".container/security/reports/{safe(directory.name)}/"
        try:
            report = json.loads((directory / "summary.json").read_bytes())
            key = (report["server"], report.get("command", ""))
            if selected and key[0] != selected:
                continue
            scope = {"server-security-scan": "Server and Podman", "server-osv-scan": "Server packages",
                     "podman-osv-scan": "Podman images"}.get(key[1], "Security scan")
            result = {0: "no active findings", 1: "completed with findings", 2: "incomplete"}[report["status"]]
            earlier = key in seen
            if earlier and critical_only:
                continue
            if earlier and not verbose:
                print(f"Earlier · {safe(key[0])} · {safe(report['time'])} · {scope} · {result}")
                continue
            tone = {0: "success", 1: "warning", 2: "error"}[report["status"]]
            notice(f"{'Earlier' if earlier else 'Latest'} · {scope} · {result}", tone)
            print(path)
            if not earlier and not critical_only and "comparison" not in report and key[1]:
                compare(report, baseline(reports, *key, before=directory))
            display(report, saved=True, critical_only=critical_only)
            seen.add(key)
            print()
        except (OSError, ValueError, KeyError, TypeError, IndexError):
            print(path)
            notice("  Missing or unreadable summary. The scan may have been interrupted.", "warning")
            status = 2
    if critical_only and selected and runs and not seen:
        notice(f"No saved reports for {safe(selected)}. Run make server-security-scan.")
    if seen and not verbose and critical_only:
        notice("Show all affected versions and IDs with make security-critical WG_VERBOSE=1.")
    elif seen and not verbose:
        notice("Show all saved reports and IDs with make security-reports WG_VERBOSE=1.")
    return status


def main(operation):
    if operation in ("security-reports", "security-critical"):
        return history(critical_only=operation == "security-critical")
    result = run_scan()
    return 0 if result == 1 and os.getenv("WG_SCAN_INTERACTIVE") == "1" else result


if __name__ == "__main__":
    os.umask(0o077)
    try:
        sys.exit(main(sys.argv[1]))
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        notice("Scan incomplete. Check the inventory, scanner and local storage.", "error")
        sys.exit(2)
