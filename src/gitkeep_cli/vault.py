"""Authenticated download index and explicitly scoped destructive reset."""
from __future__ import annotations

import contextlib
import json
import os
import stat
import tempfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import identity

INDEX_NAME = "downloads.gki"
DOWNLOADS_NAME = "downloads"
MAGIC = b"GITKEEP-INDEX\x01"
MAX_INDEX_SIZE = 16 * 1024 * 1024
OAEP = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(),
                    label=b"GitKeep download index v1")
Error = identity.IdentityError


def _node(path: Path, directory: bool | None = None) -> os.stat_result:
    info = path.lstat()
    if (stat.S_ISLNK(info.st_mode)
            or getattr(info, "st_file_attributes", 0) & 0x400
            or getattr(path, "is_junction", lambda: False)()):
        raise Error(f"Refusing to follow a link or reparse point: {path}")
    if (directory is True and not stat.S_ISDIR(info.st_mode)
            or directory is False and not stat.S_ISREG(info.st_mode)
            or directory is None and not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode))):
        raise Error(f"Unexpected file type: {path}")
    return info


def _present(path: Path) -> bool:
    try:
        path.lstat()
        return True
    except FileNotFoundError:
        return False


@contextlib.contextmanager
def state_lock(root: Path):
    """Serialize state operations without creating or replacing the identity directory."""
    root.parent.mkdir(parents=True, exist_ok=True)
    path = root.parent / (root.name + ".lock")
    if _present(path):
        _node(path, False)
    fd = os.open(path, os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
                 | getattr(os, "O_BINARY", 0), 0o600)
    locked = False
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise Error("Invalid GitKeep state lock.")
        identity._check_permissions(info)
        try:
            if os.name == "nt":
                import msvcrt
                if info.st_size == 0:
                    os.write(fd, b"0")
                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            locked = True
        except OSError as exc:
            raise Error("GitKeep state is busy. Close other GitKeep operations and try again.") from exc
        yield
    finally:
        if locked:
            if os.name == "nt":
                import msvcrt
                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
            else:
                import fcntl
                fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


def _validate_path(value: str) -> str:
    if not isinstance(value, str) or not value or len(value) > 4096:
        raise Error("Invalid download path in index.")
    path = PurePosixPath(value)
    if not path.parts or path.is_absolute() or path.as_posix() != value or any(
        p in ("", ".", "..") or p.endswith((".", " ")) or any(
            ord(c) < 32 or c in '\\:<>"|?*' for c in p) for p in path.parts
    ):
        raise Error("Download paths must be relative, normalized paths inside GitKeep.")
    return value


def _validate_entries(entries: list[str]) -> list[str]:
    if not isinstance(entries, list):
        raise Error("Invalid download index.")
    result = [_validate_path(p) for p in entries]
    if len(set(result)) != len(result):
        raise Error("Duplicate download index entry.")
    return sorted(result)


def _encrypt(key: rsa.RSAPrivateKey, entries: list[str]) -> bytes:
    plain = json.dumps({"version": 1, "files": _validate_entries(entries)},
                       ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    data_key = AESGCM.generate_key(bit_length=256)
    wrapped = key.public_key().encrypt(data_key, OAEP)
    nonce = os.urandom(12)
    header = MAGIC + wrapped + nonce
    encrypted = header + AESGCM(data_key).encrypt(nonce, plain, header)
    if len(encrypted) > MAX_INDEX_SIZE:
        raise Error("Download index exceeds the supported size.")
    return encrypted


def read_index(root: Path, key: rsa.RSAPrivateKey) -> list[str]:
    path = root / INDEX_NAME
    _node(root, True)
    info = _node(path, False)
    identity._check_permissions(info)
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0))
    with os.fdopen(fd, "rb") as stream:
        identity._check_permissions(os.fstat(stream.fileno()))
        blob = stream.read(MAX_INDEX_SIZE + 1)
    wrap_end = len(MAGIC) + key.key_size // 8
    header_end = wrap_end + 12
    if (not blob.startswith(MAGIC) or len(blob) < header_end + 16
            or len(blob) > MAX_INDEX_SIZE):
        raise Error("Invalid encrypted download index; no data was replaced.")
    try:
        wrapped = blob[len(MAGIC):wrap_end]
        nonce = blob[wrap_end:header_end]
        data_key = key.decrypt(wrapped, OAEP)
        if len(data_key) != 32:
            raise ValueError("Invalid wrapped key")
        plain = AESGCM(data_key).decrypt(nonce, blob[header_end:], blob[:header_end])
        record = json.loads(plain)
        if not isinstance(record, dict) or set(record) != {"version", "files"} or record["version"] != 1:
            raise ValueError("Unexpected index format")
        return _validate_entries(record["files"])
    except (InvalidTag, ValueError, TypeError) as exc:
        raise Error("Cannot decrypt download index: wrong key or damaged index. Nothing was replaced.") from exc


def _write_index(root: Path, key: rsa.RSAPrivateKey, entries: list[str], *, replace: bool) -> None:
    _node(root, True)
    path = root / INDEX_NAME
    if replace:
        identity._check_permissions(_node(path, False))
    encrypted = _encrypt(key, entries)
    fd, name = tempfile.mkstemp(prefix=".index-", dir=root)
    try:
        with os.fdopen(fd, "wb") as stream:
            if os.name == "posix":
                os.fchmod(stream.fileno(), 0o600)
            stream.write(encrypted)
            stream.flush()
            os.fsync(stream.fileno())
        if replace:
            _node(path, False)
            os.replace(name, path)
        else:
            os.link(name, path)  # publish without overwriting another index
    finally:
        Path(name).unlink(missing_ok=True)


def open_or_create(root: Path, key: rsa.RSAPrivateKey) -> list[str]:
    """Must hold state_lock. Migrate an existing identity without replacing it."""
    identity.inspect_directory(root)
    _node(root, True)
    folder = root / DOWNLOADS_NAME
    if _present(folder):
        _node(folder, True)
    if _present(root / INDEX_NAME):
        entries = read_index(root, key)
    else:
        if _present(folder) and any(folder.iterdir()):
            raise Error("Download index is missing while managed downloads exist; restore it or explicitly reset.")
        _write_index(root, key, [], replace=False)
        entries = []
    if not _present(folder):
        if entries:
            raise Error("Managed downloads directory is missing. Restore it or explicitly reset.")
        folder.mkdir(mode=0o700)
    _node(folder, True)
    return entries


def register_download(root: Path, key: rsa.RSAPrivateKey, relative_path: str) -> None:
    """Future transfer integration: call under state_lock after a file is downloaded."""
    relative_path = _validate_path(relative_path)
    entries = open_or_create(root, key)
    current = root / DOWNLOADS_NAME
    parts = PurePosixPath(relative_path).parts
    for n, part in enumerate(parts):
        current = current / part
        _node(current, n < len(parts) - 1)
    if relative_path not in entries:
        _write_index(root, key, entries + [relative_path], replace=True)


@dataclass(frozen=True)
class ResetPlan:
    root: Path
    files: tuple[Path, ...]
    directories: tuple[Path, ...]
    state_files: tuple[Path, ...]


def plan_reset(root: Path) -> ResetPlan | None:
    """Only inspect the dedicated app directory. Never decrypt or follow links."""
    if not identity.inspect_directory(root):
        return None
    _node(root, True)
    allowed = {identity.KEY_NAME, INDEX_NAME, DOWNLOADS_NAME}
    for item in root.iterdir():
        if item.name not in allowed:
            raise Error(f"Unexpected item in GitKeep state: {item.name}. Move it elsewhere before reset; nothing was deleted.")
    states = []
    for name in (INDEX_NAME, identity.KEY_NAME):
        path = root / name
        if _present(path):
            _node(path, False)
            states.append(path)
    files: list[Path] = []
    directories: list[Path] = []
    vault = root / DOWNLOADS_NAME
    if _present(vault):
        _node(vault, True)
        pending = [vault]
        while pending:
            directory = pending.pop()
            _node(directory, True)
            directories.append(directory)
            for item in directory.iterdir():
                info = _node(item)
                if stat.S_ISDIR(info.st_mode):
                    pending.append(item)
                else:
                    files.append(item)
    return ResetPlan(root, tuple(sorted(files)),
                     tuple(sorted(directories, key=lambda p: (-len(p.parts), str(p)))),
                     tuple(states))


def _verify_inside(root: Path, path: Path, directory: bool) -> None:
    """Revalidate every component immediately before an exact-path operation."""
    _node(root, True)
    parts = path.relative_to(root).parts
    current = root
    for n, part in enumerate(parts):
        current = current / part
        _node(current, True if n < len(parts) - 1 else directory)
    if not path.resolve(strict=True).is_relative_to(root.resolve(strict=True)):
        raise Error("Reset path escaped GitKeep state; stopped.")


def apply_reset(plan: ResetPlan, *, after_downloads=None) -> str | None:
    """Must hold state_lock and have explicit interactive confirmation."""
    if plan_reset(plan.root) != plan:
        raise Error("GitKeep files changed during confirmation; reset cancelled.")
    # Exact enumerated paths only; no shell, glob, recursive delete, or following links.
    # Preserve the identity until all managed download contents have been removed.
    for path in plan.files:
        _verify_inside(plan.root, path, False)
        path.unlink()
    for path in plan.directories:
        _verify_inside(plan.root, path, True)
        path.rmdir()
    warning = after_downloads() if after_downloads is not None else None
    for path in plan.state_files:
        _verify_inside(plan.root, path, False)
        path.unlink()
    _node(plan.root, True)
    plan.root.rmdir()
    return warning
