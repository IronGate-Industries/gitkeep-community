"""Local RSA identity. Never stores or emits an unencrypted private key."""

from __future__ import annotations

import base64
import hashlib
import os
import stat
import sys
import tempfile
from pathlib import Path

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

KEY_BITS = 4096
KDF_ROUNDS = 64
KEY_NAME = "identity.key"
MAX_KEY_BYTES = 64 * 1024


class IdentityError(Exception):
    """An identity operation failed; do not replace existing keys."""


def data_dir() -> Path:
    if sys.platform == "win32":
        return Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local") / "GitKeep"
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / "GitKeep"
    xdg = os.environ.get("XDG_DATA_HOME")
    return (Path(xdg) if xdg and Path(xdg).is_absolute() else Path.home() / ".local" / "share") / "gitkeep"


def _reject_link(path: Path, info: os.stat_result) -> None:
    if stat.S_ISLNK(info.st_mode) or getattr(path, "is_junction", lambda: False)():
        raise IdentityError("Identity location must not be a symbolic link or junction.")


def _check_permissions(info: os.stat_result) -> None:
    if os.name == "posix" and (info.st_uid != os.getuid() or info.st_mode & 0o077):
        raise IdentityError("Identity permissions are too broad; restrict access to your user account.")


def inspect_directory(directory: Path, create: bool = False) -> bool:
    if create:
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        info = directory.lstat()
    except FileNotFoundError:
        return False
    _reject_link(directory, info)
    if not stat.S_ISDIR(info.st_mode):
        raise IdentityError("Identity location is not a directory.")
    _check_permissions(info)
    return True


def exists(directory: Path) -> bool:
    if not inspect_directory(directory):
        return False
    try:
        info = (directory / KEY_NAME).lstat()
    except FileNotFoundError:
        return False
    _reject_link(directory / KEY_NAME, info)
    if not stat.S_ISREG(info.st_mode):
        raise IdentityError("Identity path is not a regular file.")
    _check_permissions(info)
    return True


def _read_key(directory: Path) -> bytes:
    if not exists(directory):
        raise IdentityError("No identity found. Run gitkeep init.")
    path = directory / KEY_NAME
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0))
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise IdentityError("Identity is not a regular file.")
        _check_permissions(info)
        data = stream.read(MAX_KEY_BYTES + 1)
    if not data or len(data) > MAX_KEY_BYTES:
        raise IdentityError("Identity file is invalid. Restore it from your backup; it was not replaced.")
    return data


def load(directory: Path, passphrase: bytes) -> rsa.RSAPrivateKey:
    data = _read_key(directory)
    try:
        key = serialization.load_ssh_private_key(data, password=passphrase)
    except (ValueError, TypeError, UnsupportedAlgorithm) as exc:
        raise IdentityError("Cannot unlock identity: incorrect passphrase or damaged key. Nothing was replaced.") from exc
    if not isinstance(key, rsa.RSAPrivateKey) or key.key_size != KEY_BITS or key.public_key().public_numbers().e != 65537:
        raise IdentityError("Unsupported identity. Expected RSA-4096; existing key was not replaced.")
    return key


def create(directory: Path, passphrase: bytes) -> tuple[rsa.RSAPrivateKey, bool]:
    if len(passphrase) < 12:
        raise IdentityError("Use a strong passphrase of at least 12 characters.")
    if inspect_directory(directory):
        if exists(directory):
            return load(directory, passphrase), False
        raise IdentityError("Identity directory exists but the key is missing. Restore your backup; no new key was created.")
    key = rsa.generate_private_key(public_exponent=65537, key_size=KEY_BITS)
    protection = serialization.PrivateFormat.OpenSSH.encryption_builder().kdf_rounds(KDF_ROUNDS).build(passphrase)
    encrypted = key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH, protection
    )
    try:
        directory.mkdir(mode=0o700, parents=True, exist_ok=False)
    except FileExistsError:
        if exists(directory):
            return load(directory, passphrase), False
        raise IdentityError("Identity directory already exists. Restore the key or retry after initialization finishes.")
    inspect_directory(directory)
    # Write completely, then publish with a same-directory hard link. The link
    # fails instead of overwriting if another process creates an identity first.
    # On unsupported filesystems fail safely (do not silently downgrade).
    fd, name = tempfile.mkstemp(prefix=".identity-", dir=directory)
    try:
        with os.fdopen(fd, "wb") as stream:
            if os.name == "posix":
                os.fchmod(stream.fileno(), 0o600)
            stream.write(encrypted)
            stream.flush()
            os.fsync(stream.fileno())
        try:
            os.link(name, directory / KEY_NAME)
        except FileExistsError:
            return load(directory, passphrase), False
        except OSError as exc:
            raise IdentityError("Could not publish local identity atomically; no existing key was replaced.") from exc
        # On POSIX persist the directory entry as well as the key data.
        if os.name == "posix":
            dirfd = os.open(directory, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
            try:
                os.fsync(dirfd)
            finally:
                os.close(dirfd)
        return key, True
    finally:
        # Only remove the exact temporary filename created above.
        Path(name).unlink(missing_ok=True)


def public_key(key: rsa.RSAPrivateKey) -> str:
    return key.public_key().public_bytes(
        serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH
    ).decode("ascii")


def fingerprint(key: rsa.RSAPrivateKey) -> str:
    wire = base64.b64decode(public_key(key).split()[1], validate=True)
    return "SHA256:" + base64.b64encode(hashlib.sha256(wire).digest()).decode("ascii").rstrip("=")
