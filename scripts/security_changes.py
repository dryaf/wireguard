"""Compare complete reports without sending raw history to the scanner."""

import json

from cli_output import notice
from osv_report import safe


def identities(target):
    # Versions and OSV group membership can change while a finding remains active.
    result = set()
    for row in target["findings"]:
        package, _ = row["package"].rsplit(" ", 1)
        if not isinstance(row["ids"], list) or not row["ids"]:
            raise ValueError("Missing advisory IDs")
        for identifier in row["ids"]:
            if not isinstance(identifier, str) or not identifier:
                raise ValueError("Invalid advisory ID")
            result.add((package, identifier))
    return sorted(result)


def baseline(history, server, command, *, before=None):
    for directory in sorted(history.glob("run.*"), reverse=True):
        if before is not None and directory >= before:
            continue
        path = directory / "summary.json"
        if directory.is_symlink() or path.is_symlink() or not path.is_file():
            continue
        try:
            report = json.loads(path.read_bytes())
            if (report["server"] != server or report["command"] != command
                    or report["status"] not in (0, 1) or report["errors"]):
                continue
            targets = []
            for target in report["targets"]:
                if not isinstance(target["findings"], list) or not isinstance(target["label"], str):
                    raise ValueError("Invalid target")
                targets.append({"id": target["id"], "label": target["label"],
                                "ecosystem": target.get("ecosystem"), "keys": identities(target)})
            if bool(report["status"]) != any(t["keys"] for t in targets):
                continue
            return {"time": report["time"], "run": directory.name, "targets": targets}
        except (OSError, ValueError, TypeError, KeyError, AttributeError):
            continue
    return None


def compare(report, previous):
    if report["status"] == 2:
        return
    report["comparison"] = None
    if not previous:
        return
    remaining = list(previous["targets"])
    # Match immutable images first, then replacements with the same set of owners/names.
    unmatched = []
    for by_name, targets in ((False, report["targets"]), (True, unmatched)):
        for target in targets:
            if target["id"] == "host":
                matches = [t for t in remaining if t["id"] == "host" and t["ecosystem"] == target.get("ecosystem")]
            elif by_name:
                names = sorted(target["label"].split(", "))
                matches = [t for t in remaining if t["id"] != "host" and sorted(t["label"].split(", ")) == names]
            else:
                matches = [t for t in remaining if t["id"] == target["id"]]
            if len(matches) != 1:
                if not by_name and target["id"] != "host":
                    unmatched.append(target)
                continue
            old = matches[0]
            remaining.remove(old)
            before = {tuple(key) for key in old["keys"]}
            now = set(identities(target))
            target["changes"] = {"previous_id": old["id"], "new": sorted(now - before),
                                 "resolved": sorted(before - now)}
    report["comparison"] = {"time": previous["time"], "run": previous["run"],
                            "unmatched_previous": [t["label"] for t in remaining]}


def show_changes(target, verbose):
    changes = target.get("changes")
    if changes is None:
        print("    No comparable previous target.")
        return
    new, resolved = changes["new"], changes["resolved"]
    notice(f"    Package/advisory pairs · {len(new):,} new · {len(resolved):,} resolved",
           "warning" if new else "info")
    for marker, items in (("+", new), ("−", resolved)):
        for package, identifier in items if verbose else items[:3]:
            print(f"      {marker} {safe(package)} · {safe(identifier)}")
        if not verbose and len(items) > 3:
            print(f"      {len(items) - 3:,} more in summary.json")
