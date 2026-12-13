"""Create the QR and private profile bundle under the caller's management lock."""

import io
from pathlib import Path
import tempfile
import zipfile

from wireguard_config import atomic_write, read_config
from wireguard_policy import split_peers


def export_profile(directory, name, run):
    profile = directory / f"{name}.conf"
    peer = split_peers(read_config(profile))[1][0]
    files = {profile.name: profile}
    if peer.mode == "rosenpass":
        identity = directory / "rosenpass" / "clients" / name
        files.update({f"rosenpass/{file}": identity / file for file in ("public", "secret", "client.toml")})
        files["rosenpass/server-public"] = directory / "rosenpass" / "server" / "public"
    else:
        png = directory / f"{name}.png"
        with tempfile.TemporaryDirectory(dir=directory) as stage:
            image = Path(stage) / "qr.png"
            run(["qrencode", "-t", "PNG", "-o", str(image), "-r", str(profile)])
            atomic_write(png, image.read_bytes())
        files[png.name] = png
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for filename, path in files.items():
            entry = zipfile.ZipInfo(filename)
            entry.external_attr = 0o600 << 16
            archive.writestr(entry, path.read_bytes(), compress_type=zipfile.ZIP_DEFLATED)
    return atomic_write(directory / f"{name}.zip", buffer.getvalue())
