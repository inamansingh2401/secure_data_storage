"""Current-user DPAPI storage for the trusted-host unlock secret.

This module does not authorize automatic unlock by itself. The desktop also
requires a device arrival signal and a one-use CNG signing challenge.
"""

from __future__ import annotations

import ctypes
import hashlib
import hmac
import os
import sys
from ctypes import wintypes
from pathlib import Path

from .engine import ContainerError

_PREFIX = b"SPV1-host-secret\x00"
_MAX_BLOB = 8192
_UI_FORBIDDEN = 0x1


class _Blob(ctypes.Structure):
    _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_ubyte))]


def _input_blob(value: bytes) -> tuple[_Blob, ctypes.Array]:
    buffer = ctypes.create_string_buffer(value)
    return _Blob(len(value), ctypes.cast(buffer, ctypes.POINTER(ctypes.c_ubyte))), buffer


def _api():
    if sys.platform != "win32":
        raise ContainerError("Trusted-host credentials require Windows")
    crypt32 = ctypes.WinDLL("Crypt32.dll", use_last_error=True)
    kernel32 = ctypes.WinDLL("Kernel32.dll", use_last_error=True)
    crypt32.CryptProtectData.argtypes = [ctypes.POINTER(_Blob), ctypes.c_wchar_p,
                                        ctypes.POINTER(_Blob), ctypes.c_void_p, ctypes.c_void_p,
                                        wintypes.DWORD, ctypes.POINTER(_Blob)]
    crypt32.CryptProtectData.restype = wintypes.BOOL
    crypt32.CryptUnprotectData.argtypes = [ctypes.POINTER(_Blob), ctypes.c_void_p,
                                          ctypes.POINTER(_Blob), ctypes.c_void_p, ctypes.c_void_p,
                                          wintypes.DWORD, ctypes.POINTER(_Blob)]
    crypt32.CryptUnprotectData.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p
    return crypt32, kernel32


def _dpapi(value: bytes, entropy: bytes, *, protect: bool) -> bytes:
    crypt32, kernel32 = _api()
    data_blob, data_buffer = _input_blob(value)
    entropy_blob, entropy_buffer = _input_blob(entropy)
    result = _Blob()
    try:
        method = crypt32.CryptProtectData if protect else crypt32.CryptUnprotectData
        if not method(ctypes.byref(data_blob), None, ctypes.byref(entropy_blob),
                      None, None, _UI_FORBIDDEN, ctypes.byref(result)):
            raise ContainerError("Windows could not protect or open the host credential")
        if result.cbData > _MAX_BLOB:
            raise ContainerError("Host credential exceeds size limit")
        return ctypes.string_at(result.pbData, result.cbData)
    finally:
        ctypes.memset(data_buffer, 0, len(data_buffer))
        ctypes.memset(entropy_buffer, 0, len(entropy_buffer))
        if result.pbData:
            if not protect:
                ctypes.memset(result.pbData, 0, result.cbData)
            kernel32.LocalFree(ctypes.cast(result.pbData, ctypes.c_void_p))


def _context(container_id: bytes, registration_id: bytes) -> bytes:
    if len(container_id) != 16 or len(registration_id) != 16:
        raise ContainerError("Invalid host credential identity")
    return _PREFIX + container_id + registration_id


def protect_secret(container_id: bytes, registration_id: bytes, secret: bytes) -> bytes:
    """Protect a 256-bit secret for the signed-in Windows user."""
    context = _context(container_id, registration_id)
    if len(secret) != 32:
        raise ContainerError("Invalid host unlock secret")
    payload = context + secret
    return _dpapi(payload + hashlib.sha256(payload).digest(), context, protect=True)


def unprotect_secret(container_id: bytes, registration_id: bytes, blob: bytes) -> bytes:
    context = _context(container_id, registration_id)
    if not isinstance(blob, bytes) or not blob or len(blob) > _MAX_BLOB:
        raise ContainerError("Invalid protected host credential")
    try:
        payload = _dpapi(blob, context, protect=False)
        if (len(payload) != len(context) + 64 or
                not hmac.compare_digest(payload[:len(context)], context) or
                not hmac.compare_digest(payload[-32:], hashlib.sha256(payload[:-32]).digest())):
            raise ContainerError("Host credential is damaged or belongs to another container")
        return payload[len(context):-32]
    except ContainerError:
        raise
    except Exception as exc:
        raise ContainerError("Host credential is damaged or unavailable") from exc


class HostSecretStore:
    """Keep protected blobs under the user's LOCALAPPDATA profile directory."""

    def __init__(self):
        local_app_data = os.environ.get("LOCALAPPDATA")
        if not local_app_data:
            raise ContainerError("Local Windows user profile is unavailable")
        self.root = Path(local_app_data) / "SecurePendrivePrototype" / "host-secrets"

    def _path(self, container_id: bytes, registration_id: bytes) -> Path:
        _context(container_id, registration_id)
        return self.root / f"{container_id.hex()}-{registration_id.hex()}.dpapi"

    def save(self, container_id: bytes, registration_id: bytes, secret: bytes) -> None:
        blob = protect_secret(container_id, registration_id, secret)
        path = self._path(container_id, registration_id)
        self.root.mkdir(parents=True, exist_ok=True)
        try:
            with path.open("xb") as stream:
                stream.write(blob)
                stream.flush()
                os.fsync(stream.fileno())
        except FileExistsError as exc:
            raise ContainerError("Host credential already exists") from exc
        except Exception:
            path.unlink(missing_ok=True)
            raise

    def load(self, container_id: bytes, registration_id: bytes) -> bytes:
        path = self._path(container_id, registration_id)
        try:
            with path.open("rb") as stream:
                blob = stream.read(_MAX_BLOB + 1)
            return unprotect_secret(container_id, registration_id, blob)
        except OSError as exc:
            raise ContainerError("Host credential is missing or unreadable") from exc

    def delete(self, container_id: bytes, registration_id: bytes) -> None:
        self._path(container_id, registration_id).unlink(missing_ok=True)

    def registration_ids(self, container_id: bytes) -> list[bytes]:
        _context(container_id, bytes(16))
        if self.root.is_symlink() or (self.root.exists() and not self.root.is_dir()):
            raise ContainerError("Trusted-host secret directory is damaged")
        if not self.root.is_dir():
            return []
        matches = sorted(self.root.glob(container_id.hex() + "-*.dpapi"))
        if len(matches) > 32:
            raise ContainerError("Too many trusted-host credentials")
        identifiers = []
        for path in matches:
            suffix = path.name[len(container_id.hex()) + 1:-6]
            try:
                candidate = bytes.fromhex(suffix)
            except ValueError as exc:
                raise ContainerError("Invalid trusted-host credential filename") from exc
            if len(candidate) != 16 or path.is_symlink():
                raise ContainerError("Invalid trusted-host credential filename")
            identifiers.append(candidate)
        return identifiers
