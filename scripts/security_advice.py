"""Summarize OSV groups and host maintenance evidence without changing scan results."""

from collections import Counter
from functools import lru_cache
import subprocess

from ubuntu_vex import PRIORITIES, STATES
from cli_output import notice
from osv_report import safe

LEVELS = ("critical", "high", "medium", "low", "unrated")


def source_key(target, name, version):
    return f"{target['ecosystem']} {name} {version}"


@lru_cache(maxsize=4096)
def covers(installed, fix, candidate):
    """Use Debian version ordering, including epochs and backports."""
    def compare(left, operator, right):
        return subprocess.run(["dpkg", "--compare-versions", "--", left, operator, right],
                              stderr=subprocess.DEVNULL).returncode == 0
    return compare(installed, "lt", fix) and compare(candidate, "ge", fix)


def annotate_updates(target):
    if target["id"] != "host":
        return
    updates = target.get("apt", {}).get("updates")
    for row in target["findings"]:
        if not row["fixed"]:
            continue
        row["apt_status"] = "unavailable" if updates is None else "no matching update"
        for update in updates or []:
            source, installed = update["source"], update["source_version"]
            candidate = update.get("candidate_source_version")
            if (source_key(target, source, installed) != row["package"]
                    or source != update.get("candidate_source") or not candidate):
                continue
            if all(covers(installed, fix, candidate) for fix in row["fixed"]):
                row["apt_status"] = "held" if update["held"] else "update available"
                if not update["held"]:
                    break


def kernel_states(target):
    """Prefer a running match when multiple kernel flavors share one source version."""
    kernel = target.get("kernel")
    if not kernel or kernel["running"] not in kernel["images"]:
        return {}
    states = {}
    for release, sources in kernel["images"].items():
        for name, version in sources:
            key = source_key(target, name, version)
            if release == kernel["running"]:
                states[key] = "running"
            else:
                states.setdefault(key, "inactive")
    return states


def group_findings(target):
    groups = {}
    for row in target["findings"]:
        groups.setdefault(tuple(sorted(set(row["ids"]))), []).append(row)
    return groups


def summarize_target(target):
    """Use exact OSV ID sets per target. Overlapping groups can have different fixes."""
    states = kernel_states(target)
    updates = {source_key(target, update["source"], update["source_version"])
               for update in target.get("apt", {}).get("updates", []) if not update["held"]}
    groups = group_findings(target)

    def priority(row):
        return (states.get(row["package"]) == "inactive", row.get("apt_status") != "update available",
                row["package"] not in updates,
                not row["fixed"], LEVELS.index(row["severity"]), states.get(row["package"]) != "running",
                row["package"])

    counts = dict.fromkeys(LEVELS, 0)
    fixed = inactive = inactive_fixed = running_fix = update_groups = 0
    priorities, statuses, apt = Counter(), Counter(), Counter()
    representatives = []
    for matches in groups.values():
        level = min((row["severity"] for row in matches), key=LEVELS.index)
        counts[level] += 1
        has_fix = any(row["fixed"] for row in matches)
        inactive_only = all(states.get(row["package"]) == "inactive" for row in matches)
        update_groups += any(row["package"] in updates for row in matches)
        fixed += has_fix
        inactive += inactive_only
        inactive_fixed += has_fix and inactive_only
        if has_fix and inactive_only:
            running_fix += any(states.get(row["package"].rsplit(" ", 1)[0] + " " + fix) == "running"
                               for row in matches for fix in row["fixed"])
        vendors = [row["ubuntu"] for row in matches if "ubuntu" in row]
        if vendors:
            priorities[min((v["priority"] for v in vendors), key=PRIORITIES.index)] += 1
            states_seen = {v["status"] for v in vendors}
            statuses[next(iter(states_seen)) if len(states_seen) == 1 else "mixed"] += 1
        choices = {row["apt_status"] for row in matches if "apt_status" in row}
        if choices:
            apt[next(label for label in ("update available", "held", "no matching update", "unavailable")
                     if label in choices)] += 1
        representatives.append(min(matches, key=priority))
    summary = {"unique_groups": len(groups), "counts": counts, "with_listed_fix": fixed,
               "without_listed_fix": len(groups) - fixed, "inactive_kernel_only": inactive,
               "groups_on_upgradable_sources": update_groups if "updates" in target.get("apt", {}) else None,
               "inactive_kernel_only_with_fix": inactive_fixed, "fix_matches_running_kernel": running_fix}
    if priorities:
        summary["ubuntu"] = {"priorities": dict(priorities), "statuses": dict(statuses)}
    if apt:
        summary["apt_fixes"] = dict(apt)
    return summary, sorted(representatives, key=priority)


def show_host(target, verbose):
    kernel = target.get("kernel")
    if kernel:
        running, images = kernel["running"], kernel["images"]
        print(f"    Running kernel · {safe(running)}")
        if running in images:
            inactive = sorted(set(images) - {running})
            if inactive:
                print(f"    Inactive kernels · {safe(', '.join(inactive))}")
        else:
            notice("    No installed image matches the running release. Check the booted kernel.", "warning")
        if kernel["reboot_required"]:
            notice("    A reboot was requested. Review pending changes and schedule maintenance.", "warning")
    else:
        print("    Running kernel not recorded in this scan.")

    apt = target.get("apt")
    if not apt or "error" in apt:
        reason = safe(apt["error"]) if apt else "not recorded in this scan"
        notice(f"    APT security updates unavailable · {reason}", "warning")
        return
    updates = apt["updates"]
    stamp = safe(apt.get("index_time") or "date unknown")
    notice(f"    Cached APT security updates · {len(updates)} · index {stamp}", "warning" if updates else "info")
    shown = updates if verbose else updates[:3]
    for update in shown:
        held = " [held]" if update["held"] else ""
        print(f"      {safe(update['binary'])}{held}  {safe(update['installed'])} → {safe(update['candidate'])}")
    if len(shown) < len(updates):
        print(f"      {len(updates) - len(shown)} more in summary.json")
    if updates:
        notice("    Review the listed upgrades and any package holds before applying updates.", "warning")


def show_counts(summary, matches):
    total = summary["unique_groups"]
    print(f"    {total:,} unique advisory groups · {matches:,} package-version matches")
    print("    OSV severity · " + ", ".join(f"{n:,} {level}" for level, n in summary["counts"].items() if n))
    print(f"    Vendor fix listed · {summary['with_listed_fix']:,}    No fix listed · {summary['without_listed_fix']:,}")
    if "ubuntu" in summary:
        priorities = summary["ubuntu"]["priorities"]
        statuses = summary["ubuntu"]["statuses"]
        print("    Ubuntu priority · " + ", ".join(f"{priorities[p]:,} {p}" for p in PRIORITIES if p in priorities))
        labels = [f"{label.capitalize()} {statuses[s]:,}" for s, label in STATES.items() if s in statuses]
        for offset in range(0, len(labels), 3):
            prefix = "    Ubuntu status · " if not offset else "                    "
            print(prefix + " · ".join(labels[offset:offset + 3]))
    if "apt_fixes" in summary:
        fixes = summary["apt_fixes"]
        labels = [f"{label.capitalize()} {n:,}" for label, n in fixes.items()]
        print("    Listed fixes vs cached APT · " + " · ".join(labels))
    if summary["groups_on_upgradable_sources"]:
        print(f"    Groups on sources with an APT security update · {summary['groups_on_upgradable_sources']:,}")
    if summary["inactive_kernel_only"]:
        print(f"    Groups limited to inactive kernels · {summary['inactive_kernel_only']:,}")
        if summary["fix_matches_running_kernel"]:
            print(f"    Listed fixes matching the running kernel version · {summary['fix_matches_running_kernel']:,}")
        print("    Review fallback kernels before cleanup. Keep a working recovery option.")
    if summary["with_listed_fix"] > summary["inactive_kernel_only_with_fix"]:
        print("    Check listed fixes against vendor updates for the affected versions.")
