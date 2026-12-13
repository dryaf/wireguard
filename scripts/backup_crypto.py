"""Version 1 authenticated backup envelope. Plaintext stays on the controller tmpfs."""

import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from server_state import LIMIT

MAGIC = b"WGSTATE\x01"
CHUNK = 1024 * 1024
MAX_STREAM = LIMIT + 32 * CHUNK


def key_derivation(header):
    return Scrypt(salt=header[len(MAGIC):-12], length=32, n=2**17, r=8, p=1)


def encrypt(source, dest, password):
    header = MAGIC + os.urandom(16 + 12)
    key = key_derivation(header).derive(password)
    enc = Cipher(algorithms.AES(key), modes.GCM(header[-12:])).encryptor()
    enc.authenticate_additional_data(header)
    dest.write(header)
    total = 0
    while block := source.read(CHUNK):
        total += len(block)
        if total > MAX_STREAM:
            raise ValueError("Backup exceeds controller limit")
        dest.write(enc.update(block))
    dest.write(enc.finalize() + enc.tag)


def decrypt(source, dest, password):
    length = source.seek(0, os.SEEK_END)
    source.seek(0)
    header = source.read(len(MAGIC) + 28)
    remaining = length - len(header) - 16
    if not header.startswith(MAGIC) or not 0 < remaining <= MAX_STREAM:
        raise ValueError("Invalid backup header or size")
    key = key_derivation(header).derive(password)
    dec = Cipher(algorithms.AES(key), modes.GCM(header[-12:])).decryptor()
    dec.authenticate_additional_data(header)
    while remaining:
        block = source.read(min(CHUNK, remaining))
        if not block:
            raise ValueError("Truncated backup")
        dest.write(dec.update(block))
        remaining -= len(block)
    try:
        dest.write(dec.finalize_with_tag(source.read(16)))
    except (InvalidTag, ValueError):
        raise ValueError("Backup authentication failed. Check passphrase and archive integrity.") from None
    # Nothing reads the temporary plaintext until authentication succeeds.
    dest.seek(0)
