"""Canonical's public OpenVEX feed, indexed locally by release, source and CVE."""

from http.client import HTTPException
import json
from lzma import LZMAError
from pathlib import Path
import re
import shutil
import tarfile
import tempfile
from urllib.parse import unquote
from urllib.request import Request, urlopen

from cli_output import progress

URL = "https://security-metadata.canonical.com/vex/vex-all.tar.xz"
# Image reports supply a version only. Prefer the actual host's os-release.
RELEASES = {"16.04": "xenial", "18.04": "bionic", "20.04": "focal", "22.04": "jammy",
            "24.04": "noble", "24.10": "oracular", "25.04": "plucky", "25.10": "questing",
            "26.04": "resolute", "26.10": "stonking", "27.04": "tenacious"}
PRIORITIES = ("critical", "high", "medium", "low", "negligible", "unknown")
STATES = {"released": "fix published", "pending": "fix pending", "needed": "fix needed",
          "deferred": "fix deferred", "ignored": "ignored", "needs-triage": "needs evaluation",
          "not_affected": "reported unaffected", "unknown": "status unknown", "mixed": "mixed statuses"}


def vendor_info(advisories, ids, fixed):
    priorities = {}
    for identifier in sorted(ids):
        scores = {str(score.get("score", "")).lower()
                  for score in advisories.get(identifier, {}).get("severity", [])
                  if score.get("type") == "Ubuntu" and score.get("source", "SELF") == "SELF"}
        priority = next((name for name in PRIORITIES if name in scores), None)
        if priority:
            priorities[identifier] = priority
    result = {"priority": min(priorities.values(), key=PRIORITIES.index, default="unknown"),
              "status": "released" if fixed else "unknown"}
    if len(ids) > 1:
        result["priorities"] = priorities
    return result


def status(statement):
    # The same OpenVEX status can have different meanings in Ubuntu's tracker.
    state = statement["status"]
    notes = " ".join(statement.get(field, "").split("CVE Notes")[0].lower()
                     for field in ("status_notes", "action_statement"))
    if state == "fixed":
        return "released"
    if state == "not_affected":
        return state
    if state == "affected":
        if "decided to not fix" in notes or "decided not to fix" in notes:
            return "ignored"
        if "work in progress" in notes or "pending publication" in notes or "awaiting publication" in notes:
            return "pending"
        return "needed"
    if state == "under_investigation":
        return "deferred" if "deferred" in notes else "needs-triage"
    return "unknown"


def index_archive(path, releases):
    result = {release: {} for release in releases}
    needles = [f"distro={release}".encode() for release in releases]
    # The archive expands to tens of GiB. Never unpack it or retain the member list.
    with tarfile.open(path, "r:xz", stream=True) as archive:
        for member in archive:
            if not member.isfile() or not member.name.startswith("vex/cve/"):
                continue
            if member.size > 64 * 1024**2:
                continue
            raw = archive.extractfile(member).read()
            if not any(needle in raw for needle in needles):
                continue
            for statement in json.loads(raw)["statements"]:
                cve = statement["vulnerability"]["name"]
                for product in statement["products"]:
                    purl = product["@id"]
                    if "arch=source" not in purl:
                        continue
                    match = re.fullmatch(r"pkg:deb/ubuntu/([^@?]+)(?:@[^?]+)?\?arch=source&distro=([a-z]+)", purl)
                    if match and match[2] in result:
                        source = unquote(match[1])
                        result[match[2]].setdefault(source, {})[cve] = status(statement)
    if not any(result.values()):
        raise ValueError("No matching Ubuntu VEX data")
    return result


def database(root, releases):
    with urlopen(Request(URL, method="HEAD"), timeout=30) as response:
        revision = response.headers["ETag"]
    cache = root / "ubuntu-vex-v1.json"
    if revision and cache.is_file():
        try:
            cached = json.loads(cache.read_bytes())
            if cached["revision"] == revision and releases <= cached["data"].keys():
                return cached
        except (ValueError, KeyError, TypeError, AttributeError):
            pass
    progress("Indexing Ubuntu remediation data locally. This can take several minutes…")
    with tempfile.TemporaryDirectory(dir=root) as work:
        path = Path(work) / "vex.tar.xz"
        with urlopen(URL, timeout=180) as response, path.open("xb") as output:
            revision = response.headers["ETag"]
            modified = response.headers["Last-Modified"]
            shutil.copyfileobj(response, output, length=1024**2)
            if output.tell() != int(response.headers["Content-Length"]):
                raise ValueError("Incomplete Ubuntu VEX archive")
        data = {"revision": revision, "modified": modified, "data": index_archive(path, releases)}
        temporary = Path(work) / "index.json"
        temporary.write_text(json.dumps(data))
        temporary.replace(cache)
        return data


def release(target, ecosystem):
    if target["id"] == "host" and target.get("codename"):
        return target["codename"]
    return RELEASES.get(ecosystem.removeprefix("Ubuntu:").removesuffix(":LTS"))


def enrich(report, root):
    rows = []
    for target in report["targets"]:
        for row in target.get("findings", []):
            if "ubuntu" not in row:
                continue
            ecosystem, source, _ = row["package"].split(" ", 2)
            if not row["fixed"]:
                rows.append((release(target, ecosystem), source, row))
    if not rows:
        return
    releases = {name for name, _, _ in rows if name}
    try:
        if not releases or not root:
            raise ValueError("Unknown release or cache")
        index = database(root, releases)
        for name, source, row in rows:
            records = index["data"].get(name, {}).get(source, {})
            matches = {key: records.get(key, "unknown") for identifier in row["ids"]
                       if (key := identifier.removeprefix("UBUNTU-")).startswith("CVE-")}
            if matches:
                states = set(matches.values())
                row["ubuntu"]["status"] = next(iter(states)) if len(states) == 1 else "mixed"
                if len(row["ids"]) > 1:
                    row["ubuntu"]["cves"] = matches
        report["ubuntu_vex"] = {"modified": index["modified"]}
    except (OSError, ValueError, KeyError, TypeError, AttributeError, EOFError, HTTPException, tarfile.TarError, LZMAError):
        report["ubuntu_vex"] = {"error": "Ubuntu VEX unavailable. Showing OSV data only."}
