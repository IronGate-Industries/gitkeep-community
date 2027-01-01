"""TPM-bound identity envelope; encrypts RSA-4096 at rest using AES-GCM."""
from __future__ import annotations

import hmac
import os
from pathlib import Path
import tempfile
import uuid

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import identity, tpm

MAGIC = b"GITKEEP-TPM-ID\x01"
NAME_BYTES = len("GitKeep-") + 32
WRAP_END = len(MAGIC) + NAME_BYTES + tpm.KEY_BYTES
HEADER_END = WRAP_END + 12
LEGACY = b"-----BEGIN OPENSSH PRIVATE KEY-----"
provider_factory = tpm.WindowsTPM


def _validate(key):
    if (not isinstance(key, rsa.RSAPrivateKey) or key.key_size != identity.KEY_BITS
            or key.public_key().public_numbers().e != 65537):
        raise identity.IdentityError("Unexpected GitKeep RSA identity.")
    return key


def _parts(blob):
    if not blob.startswith(MAGIC) or len(blob) < HEADER_END + 16 or len(blob) > identity.MAX_KEY_BYTES:
        raise identity.IdentityError("Invalid TPM identity envelope; no replacement made.")
    try:
        name = blob[len(MAGIC):len(MAGIC) + NAME_BYTES].decode("ascii")
    except UnicodeDecodeError as exc:
        raise identity.IdentityError("Invalid TPM protector name.") from exc
    tpm.check_name(name)
    return name, blob[len(MAGIC) + NAME_BYTES:WRAP_END], blob[WRAP_END:HEADER_END], blob[HEADER_END:]


def unlock(blob, provider):
    name, wrapped, nonce, ciphertext = _parts(blob)
    try:
        secret = provider.unwrap(name, wrapped)
        if len(secret) != 32:
            raise ValueError("Invalid key length")
        plain = AESGCM(secret).decrypt(nonce, ciphertext, blob[:HEADER_END])
        return _validate(serialization.load_der_private_key(plain, password=None))
    except (ValueError, TypeError, InvalidTag) as exc:
        raise identity.IdentityError("TPM identity cannot be decrypted. Restore its original hardware or explicitly reset.") from exc


def _seal(key, name, provider):
    secret = AESGCM.generate_key(bit_length=256)
    wrapped = provider.wrap(name, secret)
    if len(wrapped) != tpm.KEY_BYTES:
        raise identity.IdentityError("Invalid wrapped TPM key length.")
    # Verify that the persisted hardware key is usable before replacing any file.
    if not hmac.compare_digest(secret, provider.unwrap(name, wrapped)):
        raise identity.IdentityError("TPM wrap verification failed.")
    nonce = os.urandom(12)
    header = MAGIC + name.encode("ascii") + wrapped + nonce
    der = key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption())
    return header + AESGCM(secret).encrypt(nonce, der, header)


def _publish(root, blob, *, replace):
    path = root / identity.KEY_NAME
    created_root = False
    if not replace:
        root.mkdir(mode=0o700, parents=True, exist_ok=False)
        created_root = True
    identity.inspect_directory(root)
    try:
        fd, name = tempfile.mkstemp(prefix=".identity-", dir=root)
        try:
            with os.fdopen(fd, "wb") as stream:
                if os.name == "posix":
                    os.fchmod(stream.fileno(), 0o600)
                stream.write(blob)
                stream.flush()
                os.fsync(stream.fileno())
            if replace:
                if not identity.exists(root):
                    raise identity.IdentityError("Existing identity disappeared; migration stopped.")
                os.replace(name, path)
            else:
                os.link(name, path)
        finally:
            Path(name).unlink(missing_ok=True)
    except BaseException:
        if created_root and not path.exists():
            try:
                root.rmdir()  # Only the empty directory created by this operation.
            except OSError:
                pass
        raise


def open_identity(root: Path, legacy_passphrase) -> tuple[rsa.RSAPrivateKey, str]:
    """Return key and state; migrate a legacy identity atomically, only after verified TPM wrap."""
    existing = identity.exists(root)
    if not existing and identity.inspect_directory(root):
        raise identity.IdentityError("Identity directory exists but key is missing. Restore it or explicitly reset.")
    previous = identity._read_key(root) if existing else None
    if previous is not None and not previous.startswith((MAGIC, LEGACY)):
        raise identity.IdentityError("Invalid identity file. Nothing was replaced.")
    with provider_factory() as provider:
        if previous is not None and previous.startswith(MAGIC):
            return unlock(previous, provider), "loaded"
        if previous is not None:
            # Old passphrase is used exactly once for migration; no passphrase is stored.
            key = identity.load(root, legacy_passphrase())
            state = "migrated"
        else:
            key = rsa.generate_private_key(public_exponent=65537, key_size=identity.KEY_BITS)
            state = "created"
        name = "GitKeep-" + uuid.uuid4().hex
        provider.create(name)
        published = False
        try:
            blob = _seal(key, name, provider)
            if identity.fingerprint(unlock(blob, provider)) != identity.fingerprint(key):
                raise identity.IdentityError("TPM identity verification failed.")
            if previous is not None and identity._read_key(root) != previous:
                raise identity.IdentityError("Identity changed during migration; nothing was replaced.")
            _publish(root, blob, replace=previous is not None)
            published = True
            return key, state
        finally:
            if not published:
                try:
                    provider.delete(name)
                except tpm.TPMError:
                    pass  # No user data was replaced; never clear system TPM.


def delete_protector(root: Path) -> str | None:
    """Called only during confirmed reset, after managed downloads were removed."""
    try:
        if not identity.exists(root):
            return None
        blob = identity._read_key(root)
        if not blob.startswith(MAGIC):
            return None
        name, *_ = _parts(blob)
        with provider_factory() as provider:
            unlock(blob, provider)  # Authenticate the envelope before deleting its named key.
            provider.delete(name)
    except (identity.IdentityError, OSError) as exc:
        return f"TPM protector could not be removed ({exc}). Local reset will still remove the identity file."
    return None
