"""Per-user Windows CNG signing key and one-use host challenge primitives.

These primitives are not an automatic-unlock authorization. A future service
must authenticate its IPC caller and signal a verified device arrival first.
"""

from __future__ import annotations

import ctypes
import hashlib
import re
import secrets
import struct
import sys
import time
from ctypes import wintypes
from dataclasses import dataclass, field

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils

from .engine import ContainerError

_PROVIDER = "Microsoft Software Key Storage Provider"
_ALGORITHM = "ECDSA_P256"
_PUBLIC_BLOB = "ECCPUBLICBLOB"
_PUBLIC_MAGIC = 0x31534345
_CHALLENGE_LABEL = b"SPV1-host-challenge\x00"
_KEY_NAME = re.compile(r"SecurePendrivePrototype-[0-9a-f]{32}-[0-9a-f]{32}\Z")
_CHALLENGE_SECONDS = 10.0


def key_name(container_id: bytes, registration_id: bytes) -> str:
    if len(container_id) != 16 or len(registration_id) != 16:
        raise ContainerError("Invalid host key identity")
    return f"SecurePendrivePrototype-{container_id.hex()}-{registration_id.hex()}"


def _dll():
    if sys.platform != "win32":
        raise ContainerError("Host signing requires Windows")
    dll = ctypes.WinDLL("Ncrypt.dll")
    handle = ctypes.c_size_t
    dword = wintypes.DWORD
    dll.NCryptOpenStorageProvider.argtypes = [ctypes.POINTER(handle), ctypes.c_wchar_p, dword]
    dll.NCryptOpenStorageProvider.restype = wintypes.LONG
    dll.NCryptCreatePersistedKey.argtypes = [handle, ctypes.POINTER(handle), ctypes.c_wchar_p,
                                             ctypes.c_wchar_p, dword, dword]
    dll.NCryptCreatePersistedKey.restype = wintypes.LONG
    dll.NCryptFinalizeKey.argtypes = [handle, dword]
    dll.NCryptFinalizeKey.restype = wintypes.LONG
    dll.NCryptSetProperty.argtypes = [handle, ctypes.c_wchar_p, ctypes.c_void_p, dword, dword]
    dll.NCryptSetProperty.restype = wintypes.LONG
    dll.NCryptOpenKey.argtypes = [handle, ctypes.POINTER(handle), ctypes.c_wchar_p, dword, dword]
    dll.NCryptOpenKey.restype = wintypes.LONG
    dll.NCryptExportKey.argtypes = [handle, handle, ctypes.c_wchar_p, ctypes.c_void_p,
                                    ctypes.c_void_p, dword, ctypes.POINTER(dword), dword]
    dll.NCryptExportKey.restype = wintypes.LONG
    dll.NCryptSignHash.argtypes = [handle, ctypes.c_void_p, ctypes.c_void_p, dword,
                                   ctypes.c_void_p, dword, ctypes.POINTER(dword), dword]
    dll.NCryptSignHash.restype = wintypes.LONG
    dll.NCryptDeleteKey.argtypes = [handle, dword]
    dll.NCryptDeleteKey.restype = wintypes.LONG
    dll.NCryptFreeObject.argtypes = [handle]
    dll.NCryptFreeObject.restype = wintypes.LONG
    return dll


def _check(status: int, operation: str) -> None:
    if status:
        raise ContainerError(f"Windows CNG {operation} failed (0x{status & 0xffffffff:08X})")


class CngSigningKey:
    """A named P-256 signing key persisted by the current user's CNG provider."""

    def __init__(self, name: str):
        if not _KEY_NAME.fullmatch(name):
            raise ContainerError("Invalid host key name")
        self.name = name

    @staticmethod
    def _public(dll, key: ctypes.c_size_t) -> bytes:
        size = wintypes.DWORD()
        _check(dll.NCryptExportKey(key, 0, _PUBLIC_BLOB, None, None, 0,
                                  ctypes.byref(size), 0), "public-key sizing")
        if size.value != 72:
            raise ContainerError("Unexpected CNG public-key size")
        output = ctypes.create_string_buffer(size.value)
        _check(dll.NCryptExportKey(key, 0, _PUBLIC_BLOB, None, output, size.value,
                                  ctypes.byref(size), 0), "public-key export")
        magic, key_size = struct.unpack_from("<II", output)
        if magic != _PUBLIC_MAGIC or key_size != 32 or size.value != 72:
            raise ContainerError("Unexpected CNG public-key format")
        point = b"\x04" + output.raw[8:72]
        ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), point)
        return point

    def create(self) -> bytes:
        dll = _dll()
        provider, key = ctypes.c_size_t(), ctypes.c_size_t()
        created = False
        try:
            _check(dll.NCryptOpenStorageProvider(ctypes.byref(provider), _PROVIDER, 0), "provider open")
            _check(dll.NCryptCreatePersistedKey(provider, ctypes.byref(key), _ALGORITHM,
                                                self.name, 0, 0), "key creation")
            created = True
            no_export = wintypes.DWORD(0)
            signing_only = wintypes.DWORD(2)
            _check(dll.NCryptSetProperty(key, "Export Policy", ctypes.byref(no_export),
                                         ctypes.sizeof(no_export), 0), "export policy")
            _check(dll.NCryptSetProperty(key, "Key Usage", ctypes.byref(signing_only),
                                         ctypes.sizeof(signing_only), 0), "key usage")
            _check(dll.NCryptFinalizeKey(key, 0), "key finalization")
            return self._public(dll, key)
        except Exception:
            if created and key.value:
                if dll.NCryptDeleteKey(key, 0) == 0:
                    key = ctypes.c_size_t()
            raise
        finally:
            if key.value:
                dll.NCryptFreeObject(key)
            if provider.value:
                dll.NCryptFreeObject(provider)

    def _open(self):
        dll = _dll()
        provider, key = ctypes.c_size_t(), ctypes.c_size_t()
        try:
            _check(dll.NCryptOpenStorageProvider(ctypes.byref(provider), _PROVIDER, 0), "provider open")
            _check(dll.NCryptOpenKey(provider, ctypes.byref(key), self.name, 0, 0), "key open")
            return dll, provider, key
        except Exception:
            if key.value:
                dll.NCryptFreeObject(key)
            if provider.value:
                dll.NCryptFreeObject(provider)
            raise

    def public_key(self) -> bytes:
        dll, provider, key = self._open()
        try:
            return self._public(dll, key)
        finally:
            dll.NCryptFreeObject(key)
            dll.NCryptFreeObject(provider)

    def sign(self, message: bytes) -> bytes:
        if not isinstance(message, bytes) or len(message) > 4096:
            raise ContainerError("Invalid host challenge")
        digest = hashlib.sha256(message).digest()
        digest_buffer = ctypes.create_string_buffer(digest)
        dll, provider, key = self._open()
        try:
            size = wintypes.DWORD()
            _check(dll.NCryptSignHash(key, None, digest_buffer, len(digest), None, 0,
                                     ctypes.byref(size), 0), "signature sizing")
            if size.value != 64:
                raise ContainerError("Unexpected CNG signature size")
            output = ctypes.create_string_buffer(size.value)
            _check(dll.NCryptSignHash(key, None, digest_buffer, len(digest), output,
                                     size.value, ctypes.byref(size), 0), "signing")
            if size.value != 64:
                raise ContainerError("Unexpected CNG signature size")
            return output.raw[:size.value]
        finally:
            dll.NCryptFreeObject(key)
            dll.NCryptFreeObject(provider)

    def delete(self) -> None:
        dll, provider, key = self._open()
        try:
            _check(dll.NCryptDeleteKey(key, 0), "key deletion")
            key = ctypes.c_size_t()
        finally:
            if key.value:
                dll.NCryptFreeObject(key)
            dll.NCryptFreeObject(provider)


def verify_signature(public_point: bytes, message: bytes, signature: bytes) -> bool:
    """Verify CNG's fixed-width r||s ECDSA signature over SHA-256(message)."""
    if (not isinstance(public_point, bytes) or not isinstance(message, bytes) or
            not isinstance(signature, bytes) or len(public_point) != 65 or len(signature) != 64):
        return False
    try:
        public = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), public_point)
        r, s = int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big")
        der = utils.encode_dss_signature(r, s)
        public.verify(der, hashlib.sha256(message).digest(),
                      ec.ECDSA(utils.Prehashed(hashes.SHA256())))
        return True
    except (InvalidSignature, ValueError):
        return False


@dataclass(slots=True)
class HostChallenge:
    container_id: bytes
    session_id: bytes
    nonce: bytes = field(default_factory=lambda: secrets.token_bytes(32))
    issued_at: float = field(default_factory=time.monotonic)
    used: bool = False

    def __post_init__(self) -> None:
        if len(self.container_id) != 16 or len(self.session_id) != 16 or len(self.nonce) != 32:
            raise ContainerError("Invalid host challenge identity")

    @property
    def message(self) -> bytes:
        return _CHALLENGE_LABEL + self.container_id + self.session_id + self.nonce

    def verify_once(self, public_point: bytes, signature: bytes) -> bool:
        if self.used or time.monotonic() - self.issued_at > _CHALLENGE_SECONDS:
            return False
        self.used = True
        return verify_signature(public_point, self.message, signature)
