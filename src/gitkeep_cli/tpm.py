"""Windows CNG TPM protector. No software provider or serial-number fallback."""
from __future__ import annotations

import ctypes as c
from ctypes import wintypes
from contextlib import contextmanager
import re
import sys

from .identity import IdentityError

PROVIDER = "Microsoft Platform Crypto Provider"
KEY_BITS = 2048  # TPM RSA protector; application identity stays RSA-4096.
KEY_BYTES = KEY_BITS // 8
SILENT = 0x40
OAEP = 0x4
HARDWARE = 0x1
ALLOW_DECRYPT = 0x1
HANDLE = c.c_size_t
DWORD = c.c_uint32
BYTE = c.c_ubyte
KEY_NAME_PATTERN = re.compile(r"GitKeep-[0-9a-f]{32}\Z")


class TPMError(IdentityError):
    pass


def check_name(name: str) -> None:
    if not isinstance(name, str) or not KEY_NAME_PATTERN.fullmatch(name):
        raise TPMError("Invalid GitKeep TPM protector name.")


class _OAEPInfo(c.Structure):
    _fields_ = [("pszAlgId", wintypes.LPCWSTR),
                ("pbLabel", c.POINTER(BYTE)), ("cbLabel", DWORD)]


class WindowsTPM:
    """Current Windows user, Microsoft Platform Crypto Provider only."""

    def __init__(self):
        if sys.platform != "win32":
            raise TPMError("A Windows TPM is required. This build does not use a software fallback.")
        try:
            self.lib = c.WinDLL("ncrypt.dll", winmode=0x800)  # System32 only
        except OSError as exc:
            raise TPMError("Windows TPM provider unavailable.") from exc
        self.provider = HANDLE()
        self._bind()
        try:
            self._check(self.lib.NCryptOpenStorageProvider(c.byref(self.provider), PROVIDER, 0), "open platform provider")
            if not self._get(self.provider, "Impl Type") & HARDWARE:
                raise TPMError("Windows platform provider is not hardware-backed; refusing software storage.")
        except BaseException:
            self.close()
            raise

    def _bind(self):
        lib = self.lib
        bindings = {
            "NCryptOpenStorageProvider": [c.POINTER(HANDLE), wintypes.LPCWSTR, DWORD],
            "NCryptCreatePersistedKey": [HANDLE, c.POINTER(HANDLE), wintypes.LPCWSTR, wintypes.LPCWSTR, DWORD, DWORD],
            "NCryptOpenKey": [HANDLE, c.POINTER(HANDLE), wintypes.LPCWSTR, DWORD, DWORD],
            "NCryptFinalizeKey": [HANDLE, DWORD],
            "NCryptSetProperty": [HANDLE, wintypes.LPCWSTR, c.POINTER(BYTE), DWORD, DWORD],
            "NCryptGetProperty": [HANDLE, wintypes.LPCWSTR, c.POINTER(BYTE), DWORD, c.POINTER(DWORD), DWORD],
            "NCryptFreeObject": [HANDLE],
            "NCryptDeleteKey": [HANDLE, DWORD],
        }
        crypto = [HANDLE, c.POINTER(BYTE), DWORD, c.c_void_p,
                  c.POINTER(BYTE), DWORD, c.POINTER(DWORD), DWORD]
        bindings.update({"NCryptEncrypt": crypto, "NCryptDecrypt": crypto})
        for name, arguments in bindings.items():
            fn = getattr(lib, name)
            fn.argtypes = arguments
            fn.restype = c.c_int32

    @staticmethod
    def _check(status, operation):
        if status:
            raise TPMError(f"TPM operation failed ({operation}, 0x{status & 0xffffffff:08X}); no software fallback.")

    def _get(self, handle, property_name):
        result = DWORD()
        size = DWORD()
        self._check(self.lib.NCryptGetProperty(handle, property_name,
                    c.cast(c.byref(result), c.POINTER(BYTE)), c.sizeof(result), c.byref(size), 0),
                    f"read {property_name}")
        if size.value != c.sizeof(result):
            raise TPMError("TPM provider returned an invalid property size.")
        return result.value

    def _set(self, handle, property_name, value):
        v = DWORD(value)
        self._check(self.lib.NCryptSetProperty(handle, property_name,
                    c.cast(c.byref(v), c.POINTER(BYTE)), c.sizeof(v), 0),
                    f"configure {property_name}")

    def _validate(self, handle):
        if self._get(handle, "Length") != KEY_BITS:
            raise TPMError("Unexpected TPM protector key length.")
        if self._get(handle, "Export Policy") != 0:
            raise TPMError("TPM protector is exportable; refusing to use it.")
        if not self._get(handle, "Key Usage") & ALLOW_DECRYPT:
            raise TPMError("TPM protector cannot decrypt.")

    def close(self):
        if self.provider.value:
            self.lib.NCryptFreeObject(self.provider)
            self.provider = HANDLE()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    @contextmanager
    def _open_key(self, name):
        check_name(name)
        key = HANDLE()
        self._check(self.lib.NCryptOpenKey(self.provider, c.byref(key), name, 0, SILENT), "open GitKeep protector")
        try:
            self._validate(key)
            yield key
        finally:
            self.lib.NCryptFreeObject(key)

    def create(self, name):
        check_name(name)
        key = HANDLE()
        finalized = False
        self._check(self.lib.NCryptCreatePersistedKey(self.provider, c.byref(key),
                    "RSA", name, 0, 0), "create non-exportable TPM protector")
        try:
            self._set(key, "Length", KEY_BITS)
            self._set(key, "Key Usage", ALLOW_DECRYPT)
            # Default policy is non-exportable; verify it after finalization.
            self._check(self.lib.NCryptFinalizeKey(key, SILENT), "finalize TPM protector")
            finalized = True
            self._validate(key)
        except BaseException:
            if finalized and self.lib.NCryptDeleteKey(key, SILENT) == 0:
                key = HANDLE()
            raise
        finally:
            if key.value:
                self.lib.NCryptFreeObject(key)

    def _crypt(self, name, data, decrypt=False):
        if (decrypt and len(data) != KEY_BYTES) or (not decrypt and len(data) != 32):
            raise TPMError("Invalid TPM protector input.")
        with self._open_key(name) as key:
            info = _OAEPInfo("SHA256", None, 0)
            source = (BYTE * len(data)).from_buffer_copy(data)
            result = (BYTE * KEY_BYTES)()
            length = DWORD()
            fn = self.lib.NCryptDecrypt if decrypt else self.lib.NCryptEncrypt
            self._check(fn(key, source, len(data), c.byref(info), result, len(result),
                           c.byref(length), SILENT | OAEP), "unwrap local key" if decrypt else "wrap local key")
            expected = 32 if decrypt else KEY_BYTES
            if length.value != expected:
                raise TPMError("Unexpected TPM result length.")
            return bytes(result[:length.value])

    def wrap(self, name, secret):
        return self._crypt(name, secret)

    def unwrap(self, name, wrapped):
        return self._crypt(name, wrapped, decrypt=True)

    def delete(self, name):
        """Remove only the unique GitKeep protector, never clear or reset the TPM."""
        check_name(name)
        key = HANDLE()
        status = self.lib.NCryptOpenKey(self.provider, c.byref(key), name, 0, SILENT)
        if status & 0xffffffff in (0x80090011, 0x80090016):
            return  # Already absent
        self._check(status, "open GitKeep protector for deletion")
        try:
            self._validate(key)
            self._check(self.lib.NCryptDeleteKey(key, SILENT), "delete GitKeep protector")
            key = HANDLE()  # On success NCryptDeleteKey frees the handle.
        finally:
            if key.value:
                self.lib.NCryptFreeObject(key)
