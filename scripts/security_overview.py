"""Read-only triage of active findings from a single scan snapshot."""

from collections import Counter
import re

from cli_output import notice
from osv_report import safe
from security_advice import group_findings, kernel_states
from ubuntu_vex import STATES


def critical_source(row):
    priority = row.get("ubuntu", {}).get("priority", "unknown")
    if priority != "unknown":
        return "Ubuntu" if priority == "critical" else None
    return "OSV" if row["severity"] == "critical" else None


def critical_groups(target):
    """Count each ID set once, even when both kernel versions are affected."""
    states = kernel_states(target)
    result = []
    for matches in group_findings(target).values():
        critical = [row for row in matches if critical_source(row)]
        if not critical:
            continue
        locations = {states.get(row["package"]) for row in critical}
        if "running" in locations:
            category = "running"
        elif locations == {"inactive"}:
            category = "inactive"
        else:
            category = "other"
        result.append((category, critical))
    return result


def show_overview(report, groups):
    targets = report["targets"]
    host = next((t for t in targets if t["id"] == "host"), None)
    images = [t for t in targets if t["id"] != "host"]
    incomplete = bool(report["errors"] or report["status"] == 2)
    counts = Counter(category for entries in groups.values() for category, _ in entries)
    actions = []
    notice("  Security overview" + (" · incomplete" if incomplete else ""))
    if incomplete:
        actions.append("Review the scan errors and retry before drawing conclusions.")

    def metric(name, value):
        print(f"    {name:<31} {value}")

    if host:
        updates = host.get("apt", {}).get("updates")
        if updates is None:
            metric("Security updates available", "Unknown")
            actions.append("Check APT security indexes and package policy.")
        else:
            held = sum(u["held"] for u in updates)
            available = len(updates) - held
            metric("Security updates available", f"{available:,}" + (f" · {held:,} held" if held else ""))
            if available:
                actions.append("Review the available security updates before applying them.")
            if held:
                actions.append("Review held security updates.")
    if not incomplete:
        sources = {critical_source(row) for entries in groups.values() for _, rows in entries for row in rows}
        basis = " (" + " / ".join(sorted(sources)) + ")" if sources else ""
        metric(f"Critical groups{basis}", f"{sum(counts.values()):,}")
        if host and kernel_states(host):
            metric("  Running kernel", f"{counts['running']:,}")
            metric("  Inactive kernels only", f"{counts['inactive']:,}")
            if counts["other"]:
                metric("  Other packages and images", f"{counts['other']:,}")
            if counts["running"]:
                distro = host["ecosystem"].split(":")[0]
                actions.append(f"Monitor {safe(distro)} kernel security updates.")
            if counts["inactive"]:
                actions.append("Retain a working fallback kernel.")
        elif host:
            metric("  Kernel breakdown", "Unknown")
        if counts["other"]:
            actions.append("Review critical packages and images with make security-critical.")
    else:
        metric("Critical groups", "Incomplete")

    compared = [t["changes"] for t in targets if "changes" in t]
    if compared and not incomplete:
        partial = len(compared) != len(targets) or (report.get("comparison") or {}).get("unmatched_previous")
        suffix = " · matched targets only" if partial else ""
        for key in ("new", "resolved"):
            metric(f"{key.capitalize()} findings", f"{sum(len(c[key]) for c in compared):,}{suffix}")
    elif not incomplete:
        metric("New / resolved findings", "No comparison")
    if images or "images" in report:
        # Podman inventory labels enumerate owner/name pairs sharing each image.
        affected = {name for t in images if t.get("findings") for name in t["label"].split(", ")}
        metric("Affected containers", "Incomplete" if incomplete else f"{len(affected):,}")
        if affected:
            actions.append("Review updated images for the affected containers.")
    if host:
        reboot = host.get("kernel", {}).get("reboot_required")
        metric("Reboot required", {True: "Yes", False: "No"}.get(reboot, "Unknown"))
        if reboot:
            actions.append("Review pending changes and schedule a reboot.")
    if actions:
        notice("  Recommended action" if len(actions) == 1 else "  Recommended actions")
        for action in actions:
            print(f"    {action}")


def advisory_link(identifier):
    if re.fullmatch(r"USN-[0-9]+-[0-9]+", identifier):
        return f"https://ubuntu.com/security/notices/{identifier}"
    cve = identifier.removeprefix("UBUNTU-")
    if re.fullmatch(r"CVE-[0-9]{4}-[0-9]+", cve):
        return f"https://ubuntu.com/security/{cve}"
    return safe(identifier)


def show_critical(target, groups, verbose):
    """List every critical group. Prefer one notice over hundreds of CVE links."""
    states = kernel_states(target)
    notice(f"  {safe(target['label'])} · {len(groups):,} critical groups", "warning" if groups else "info")
    def order(row):
        state = states.get(row["package"])
        return (state == "inactive", state != "running", row.get("apt_status") != "update available",
                row["package"])

    sections = {}
    selected = [row for _, matches in groups for row in (matches if verbose else [min(matches, key=order)])]
    for row in sorted(selected, key=order):
        vendor = row.get("ubuntu", {})
        context = states.get(row["package"])
        package = safe(row["package"])
        if context:
            package += f" [{context} kernel]"
        details = [package, f"{critical_source(row)} critical"]
        if vendor:
            details.append(STATES.get(vendor["status"], "unknown"))
        sections.setdefault(" · ".join(details), []).append(row)
    for title, rows in sections.items():
        print(f"    {title}")
        for row in rows:
            ubuntu = row["package"].startswith("Ubuntu:")
            priorities = row.get("ubuntu", {}).get("priorities", {})
            ids = sorted(row["ids"], key=lambda i: (not i.startswith("USN-"), priorities.get(i) != "critical", i))
            for identifier in ids if verbose else ids[:1]:
                ref = advisory_link(identifier) if ubuntu else safe(identifier)
                extra = f" (+{len(ids)-1:,} more IDs)" if not verbose and len(ids) > 1 else ""
                print(f"      {ref}{extra}")
            if row["fixed"]:
                versions = ", ".join(safe(version) for version in row["fixed"])
                apt = f" · APT · {safe(row['apt_status'])}" if row.get("apt_status") else ""
                print(f"        Vendor fix {versions}{apt}")
