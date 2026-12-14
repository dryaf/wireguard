"""Prepare the public Ubuntu OSV database one advisory at a time for host scans."""

import base64
import hashlib
import json
from pathlib import Path
import re
import shutil
import tempfile
from urllib.request import Request, urlopen
from zipfile import BadZipFile, ZIP_DEFLATED, ZipFile

from cli_output import progress

URL = "https://osv-vulnerabilities.storage.googleapis.com/Ubuntu/all.zip"
ARCHIVE = Path("osv-scalibr/Ubuntu/all.zip")


def checksum(path):
    # GCS supplies an MD5 object checksum over HTTPS. This checks cache integrity.
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "md5").digest()


def refresh(root):
    """Reuse the scanner's unmodified archive when it matches the published copy."""
    with urlopen(Request(URL, method="HEAD"), timeout=60) as response:
        headers = ",".join(response.headers.get_all("x-goog-hash", []))
    match = re.search(r"(?:^|,\s*)md5=([^,]+)", headers)
    if not match:
        raise ValueError("No Ubuntu archive checksum")
    expected = base64.b64decode(match[1], validate=True)
    path = root / ARCHIVE
    if not path.exists() or checksum(path) != expected:
        progress("Downloading the public Ubuntu advisory database…")
        path.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=root) as work:
            download = Path(work) / "download.zip"
            with urlopen(URL, timeout=180) as response, download.open("xb") as output:
                shutil.copyfileobj(response, output, length=1024**2)
            if checksum(download) != expected:
                raise ValueError("Ubuntu archive checksum mismatch")
            download.replace(path)
    return path, expected.hex().encode()


def build_release_archive(source, destination, version, revision):
    """Keep every affected package and range for this release, including LTS variants."""
    with ZipFile(source) as archive, ZipFile(destination, "x", ZIP_DEFLATED, compresslevel=1) as output:
        for member in archive.infolist():
            if not member.filename.endswith(".json"):
                continue
            advisory = json.loads(archive.read(member))
            affected = [row for row in advisory.get("affected", [])
                        if version in row["package"]["ecosystem"].split(":")]
            if affected:
                advisory["affected"] = affected
                output.writestr(member.filename, json.dumps(advisory, separators=(",", ":")))
        if not output.infolist():
            raise ValueError("No OSV records for this Ubuntu release")
        output.comment = revision


def database(root, ecosystem):
    _, version = ecosystem.split(":")
    if not re.fullmatch(r"[0-9]+\.[0-9]+", version):
        raise ValueError("Invalid Ubuntu release")
    source, revision = refresh(root)
    directory = root / f"ubuntu-{version}"
    path = directory / ARCHIVE
    if path.exists():
        try:
            with ZipFile(path) as cached:
                if cached.comment == revision and cached.infolist() and cached.testzip() is None:
                    return directory
        except BadZipFile:
            pass
    progress(f"Preparing Ubuntu {version} advisories for local matching…")
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=root) as work:
        temporary = Path(work) / "release.zip"
        build_release_archive(source, temporary, version, revision)
        temporary.replace(path)
    return directory
